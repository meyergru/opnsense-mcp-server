"""OPNsense REST API client.

Handles authentication, SSL, endpoint versioning (camelCase vs snake_case),
endpoint blocklist, and error response parsing.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any

import httpx

from opnsense_mcp.config import OPNsenseConfig
from opnsense_mcp.firewall_catalog import FIREWALL_ENDPOINTS, FIREWALL_GETS, FIREWALL_SEARCHES, FIREWALL_WRITES
from opnsense_mcp.mvc_catalog import MVC_ENDPOINTS, MVC_GETS, MVC_SEARCHES, MVC_WRITES
from opnsense_mcp.result_integrity import mark_intent, response_outcome, trace
from opnsense_mcp.tls import verification
from opnsense_mcp.transport_errors import classify_transport_error


class OperationEffect(StrEnum):
    """Impact of an OPNsense API operation, not inferred from HTTP verb."""

    READ = "read"
    DIAGNOSTIC = "diagnostic"
    WRITE = "write"


# Explicitly reviewed read-only GET operations. GET alone does not imply safety.
# Config backup can carry credentials; the remote MCP tools prohibit raw export.
READ_ONLY_GET_ENDPOINTS: frozenset[str] = frozenset(
    {
        "core.backup.download",
        "crowdsec.service.status",
        "dhcpv4.leases.search",
        "diagnostics.ping.search_jobs",
        "dnsmasq.leases.search",
        "dnsmasq.service.status",
        "dnsmasq.settings.get",
        "firewall.alias.get",
        "firewall.log",
        "firmware.info",
        "firmware.status",
        "firmware.running",
        "firmware.upgradestatus",
        "snapshots.is_supported",
        "snapshots.search",
        "snapshots.get",
        "gateway.status",
        "haproxy.service.status",
        "interface.arp",
        "interface.config",
        "interface.names",
        "interface.ndp",
        "interface.statistics",
        "ipsec.service.status",
        "kea.dhcpv4.get",
        "kea.leases4.search",
        "kea.service.status",
        "mdnsrepeater.service.status",
        "mdnsrepeater.settings.get",
        "unbound.get_dnsbl",
        "unbound.settings.get",
        "unbound.stats",
        "wireguard.service.show",
        *MVC_GETS,
        *FIREWALL_GETS,
        *{
            f"haproxy.settings.get_{name}"
            for name in (
                "frontend",
                "backend",
                "server",
                "action",
                "acl",
                "healthcheck",
                "errorfile",
                "resolver",
                "mailer",
            )
        },
    }
)

# Safe diagnostics may update ephemeral check state without installing/applying.
DIAGNOSTIC_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "firmware.status"),  # synchronous firmware probe, not upgrade
        ("POST", "firmware.audit"),  # VuXML package-CVE scan; writes only audit logs
        ("POST", "firmware.health"),  # Native integrity/dependency checks; audit logs/tmp files only
        ("POST", "diagnostics.ping.set"),
        ("POST", "diagnostics.ping.start"),
        ("POST", "diagnostics.ping.remove"),
        ("POST", "diagnostics.dns_diagnostics.set"),
        ("GET", "haproxy.service.configtest"),  # syntax validation
    }
)


# Allow read/search POST endpoints only. OPNsense uses POST for many searches.
# Never equate HTTP method alone with a write or trust endpoint name prefixes.
READ_ONLY_POST_ENDPOINTS: frozenset[str] = frozenset(
    {
        "acmeclient.certs.search",
        "core.service.search",
        "cron.search_jobs",
        "crowdsec.alerts.search",
        "crowdsec.decisions.search",
        "diagnostics.firewall.query_states",
        "dnsmasq.leases.search",
        "dnsmasq.settings.search_range",
        "dyndns.accounts.search",
        "firewall.alias.search",
        "firewall.category.search",
        "firewall.search_rule",
        "haproxy.settings.search_acls",
        "haproxy.settings.search_actions",
        "haproxy.settings.search_backends",
        "haproxy.settings.search_errorfiles",
        "haproxy.settings.search_frontends",
        "haproxy.settings.search_healthchecks",
        "haproxy.settings.search_mailers",
        "haproxy.settings.search_resolvers",
        "haproxy.settings.search_servers",
        "ipsec.sessions.phase1",
        "ipsec.sessions.phase2",
        "kea.leases4.search",
        "nat.dnat.search_rule",
        "openvpn.instances",
        "openvpn.routes",
        "openvpn.sessions",
        "routes.search",
        "unbound.search_dnsbl",
        "unbound.search_forward",
        "unbound.search_override",
        "wireguard.client.search_client",
        "wireguard.server.search_server",
        *MVC_SEARCHES,
        *FIREWALL_SEARCHES,
    }
)


# Explicit reviewed write/state-changing operations. The HTTP method alone
# grants nothing. Even writable targets deny newly introduced operations
# until they are added to this reviewed catalogue.
WRITE_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "snapshots.add"),
        ("POST", "snapshots.del"),
        *MVC_WRITES,
        *FIREWALL_WRITES,
        ("POST", "firmware.update"),
        ("POST", "firmware.upgrade"),
        ("POST", "firmware.reboot"),
        ("POST", "firewall.savepoint"),
        ("POST", "firewall.apply"),
        ("POST", "firewall.cancel_rollback"),
        ("POST", "firewall.add_rule"),
        ("POST", "firewall.set_rule"),
        ("POST", "firewall.del_rule"),
        ("POST", "firewall.toggle_rule"),
        ("POST", "firewall.alias.add"),
        ("POST", "firewall.alias.set"),
        ("POST", "firewall.alias.del"),
        ("POST", "firewall.alias.toggle"),
        ("POST", "firewall.category.add"),
        ("POST", "firewall.category.set"),
        ("POST", "firewall.category.del"),
        ("POST", "unbound.service.reconfigure"),
        ("POST", "haproxy.service.reconfigure"),
        ("POST", "diagnostics.traceroute.set"),
        ("POST", "nat.dnat.add_rule"),
        ("POST", "nat.dnat.set_rule"),
        ("POST", "nat.dnat.del_rule"),
        ("POST", "unbound.add_host_override"),
        ("POST", "unbound.set_host_override"),
        ("POST", "unbound.del_host_override"),
        ("POST", "unbound.set_dnsbl"),
        ("POST", "unbound.add_dnsbl"),
        ("POST", "unbound.del_dnsbl"),
        ("POST", "unbound.toggle_dnsbl"),
        ("POST", "unbound.update_blocklist"),
        ("POST", "unbound.service.dnsbl"),
        ("POST", "dyndns.accounts.add"),
        ("POST", "dyndns.accounts.set"),
        ("POST", "dyndns.accounts.del"),
        ("POST", "dyndns.service.reconfigure"),
        ("POST", "dnsmasq.settings.add_range"),
        ("POST", "dnsmasq.settings.set_range"),
        ("POST", "dnsmasq.settings.del_range"),
        ("POST", "dnsmasq.service.reconfigure"),
        ("POST", "mdnsrepeater.settings.set"),
        ("POST", "mdnsrepeater.service.reconfigure"),
        ("POST", "mdnsrepeater.service.start"),
        ("POST", "mdnsrepeater.service.stop"),
        # Dynamically registered HAProxy CRUD endpoints for validated types.
        *{
            ("POST", f"haproxy.settings.{verb}_{name}")
            for verb in ("add", "set", "del")
            for name in (
                "frontend",
                "backend",
                "server",
                "action",
                "acl",
                "healthcheck",
                "errorfile",
                "resolver",
                "mailer",
            )
        },
    }
)


# Narrow maintenance exception: does NOT enable other WRITE operations.
# All entries must also be in WRITE_OPERATIONS and the fixed endpoint registry.
MAINTENANCE_WRITE_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "snapshots.add"),
        ("POST", "snapshots.del"),
        ("POST", "firmware.update"),
        ("POST", "firmware.upgrade"),
        ("POST", "firmware.reboot"),
    }
)


def operation_effect(method: str, endpoint: str) -> OperationEffect:
    """Classify a specific API operation, not an endpoint path or HTTP verb.

    Missing entries default to WRITE (fail closed in read-only deployments).
    A single URL can have different effects for GET and POST, e.g. firmware
    status: GET reads cached state while POST starts a repository probe.
    """
    if (method, endpoint) in DIAGNOSTIC_OPERATIONS:
        return OperationEffect.DIAGNOSTIC
    if method == "GET" and endpoint in READ_ONLY_GET_ENDPOINTS:
        return OperationEffect.READ
    if method == "POST" and endpoint in READ_ONLY_POST_ENDPOINTS:
        return OperationEffect.READ
    if (method, endpoint) in WRITE_OPERATIONS:
        return OperationEffect.WRITE
    return OperationEffect.WRITE


# --- Dangerous endpoints that execute immediately with no confirmation ---
BLOCKED_ENDPOINTS: frozenset[str] = frozenset(
    {
        "core/system/halt",
        "core/system/reboot",
        "core/firmware/poweroff",
    }
)

# --- Endpoint registry: logical_name -> (camelCase, snake_case) ---
ENDPOINT_REGISTRY: dict[str, tuple[str, str]] = {
    # Firmware (unchanged across versions)
    "firmware.status": ("core/firmware/status", "core/firmware/status"),
    "firmware.audit": ("core/firmware/audit", "core/firmware/audit"),
    "firmware.health": ("core/firmware/health", "core/firmware/health"),
    "firmware.update": ("core/firmware/update", "core/firmware/update"),
    "firmware.upgrade": ("core/firmware/upgrade", "core/firmware/upgrade"),
    "firmware.reboot": ("core/firmware/reboot", "core/firmware/reboot"),
    "firmware.running": ("core/firmware/running", "core/firmware/running"),
    "firmware.upgradestatus": ("core/firmware/upgradestatus", "core/firmware/upgradestatus"),
    # ZFS boot-environment snapshots
    "snapshots.is_supported": ("core/snapshots/is_supported", "core/snapshots/is_supported"),
    "snapshots.search": ("core/snapshots/search", "core/snapshots/search"),
    "snapshots.get": ("core/snapshots/get", "core/snapshots/get"),
    "snapshots.add": ("core/snapshots/add", "core/snapshots/add"),
    "snapshots.del": ("core/snapshots/del", "core/snapshots/del"),
    # Diagnostics / Interfaces
    "interface.arp": (
        "diagnostics/interface/getArp",
        "diagnostics/interface/get_arp",
    ),
    "interface.statistics": (
        "diagnostics/interface/getInterfaceStatistics",
        "diagnostics/interface/get_interface_statistics",
    ),
    "interface.names": (
        "diagnostics/interface/getInterfaceNames",
        "diagnostics/interface/get_interface_names",
    ),
    "interface.ndp": (
        "diagnostics/interface/getNdp",
        "diagnostics/interface/get_ndp",
    ),
    # Firewall
    "firewall.search_rule": (
        "firewall/filter/searchRule",
        "firewall/filter/search_rule",
    ),
    "firewall.alias.search": (
        "firewall/alias/searchItem",
        "firewall/alias/search_item",
    ),
    # Unbound DNS
    "unbound.search_override": (
        "unbound/settings/searchHostOverride",
        "unbound/settings/search_host_override",
    ),
    # Core services
    "core.service.search": ("core/service/search", "core/service/search"),
    # Gateway status
    "gateway.status": ("routes/gateway/status", "routes/gateway/status"),
    # Firewall diagnostics
    "firewall.log": ("diagnostics/firewall/log", "diagnostics/firewall/log"),
    # Unbound DNS (additional)
    "unbound.search_forward": (
        "unbound/settings/searchForward",
        "unbound/settings/search_forward",
    ),
    "unbound.stats": ("unbound/diagnostics/stats", "unbound/diagnostics/stats"),
    # DHCPv4 leases
    "dhcpv4.leases.search": (
        "dhcpv4/leases/searchLease",
        "dhcpv4/leases/search_lease",
    ),
    # WireGuard
    "wireguard.service.show": ("wireguard/service/show", "wireguard/service/show"),
    # HAProxy
    "haproxy.service.status": ("haproxy/service/status", "haproxy/service/status"),
    # ACME client
    "acmeclient.certs.search": (
        "acmeclient/certificates/search",
        "acmeclient/certificates/search",
    ),
    # Cron
    "cron.search_jobs": (
        "cron/settings/searchJobs",
        "cron/settings/search_jobs",
    ),
    # Firewall savepoint/rollback
    "firewall.savepoint": ("firewall/filter/savepoint", "firewall/filter/savepoint"),
    "firewall.apply": ("firewall/filter/apply", "firewall/filter/apply"),
    "firewall.cancel_rollback": (
        "firewall/filter/cancelRollback",
        "firewall/filter/cancel_rollback",
    ),
    # Firewall rule write operations
    "firewall.add_rule": ("firewall/filter/addRule", "firewall/filter/add_rule"),
    "firewall.set_rule": ("firewall/filter/setRule", "firewall/filter/set_rule"),
    "firewall.del_rule": ("firewall/filter/delRule", "firewall/filter/del_rule"),
    "firewall.toggle_rule": (
        "firewall/filter/toggleRule",
        "firewall/filter/toggle_rule",
    ),
    # Firewall alias CRUD
    "firewall.alias.add": ("firewall/alias/addItem", "firewall/alias/add_item"),
    "firewall.alias.get": ("firewall/alias/getItem", "firewall/alias/get_item"),
    "firewall.alias.set": ("firewall/alias/setItem", "firewall/alias/set_item"),
    "firewall.alias.del": ("firewall/alias/delItem", "firewall/alias/del_item"),
    "firewall.alias.toggle": (
        "firewall/alias/toggleItem",
        "firewall/alias/toggle_item",
    ),
    # Firewall categories
    "firewall.category.search": (
        "firewall/category/searchItem",
        "firewall/category/search_item",
    ),
    "firewall.category.add": (
        "firewall/category/addItem",
        "firewall/category/add_item",
    ),
    "firewall.category.set": (
        "firewall/category/setItem",
        "firewall/category/set_item",
    ),
    "firewall.category.del": (
        "firewall/category/delItem",
        "firewall/category/del_item",
    ),
    # Service reconfigure (single-word actions — same both versions)
    "unbound.service.reconfigure": (
        "unbound/service/reconfigure",
        "unbound/service/reconfigure",
    ),
    "haproxy.service.reconfigure": (
        "haproxy/service/reconfigure",
        "haproxy/service/reconfigure",
    ),
    # Config backup
    "core.backup.download": (
        "core/backup/download/this",
        "core/backup/download/this",
    ),
    # Diagnostics — ping (job-based)
    "diagnostics.ping.set": ("diagnostics/ping/set", "diagnostics/ping/set"),
    "diagnostics.ping.start": ("diagnostics/ping/start", "diagnostics/ping/start"),
    "diagnostics.ping.search_jobs": (
        "diagnostics/ping/searchJobs",
        "diagnostics/ping/search_jobs",
    ),
    "diagnostics.ping.remove": ("diagnostics/ping/remove", "diagnostics/ping/remove"),
    # Diagnostics — traceroute (synchronous)
    "diagnostics.traceroute.set": (
        "diagnostics/traceroute/set",
        "diagnostics/traceroute/set",
    ),
    # Diagnostics — DNS lookup (synchronous)
    "diagnostics.dns_diagnostics.set": (
        "diagnostics/dns_diagnostics/set",
        "diagnostics/dns_diagnostics/set",
    ),
    # Diagnostics — PF state table
    "diagnostics.firewall.query_states": (
        "diagnostics/firewall/queryStates",
        "diagnostics/firewall/query_states",
    ),
    # Firmware info (installed packages/plugins)
    "firmware.info": ("core/firmware/info", "core/firmware/info"),
    # Interface configuration details
    "interface.config": (
        "diagnostics/interface/getInterfaceConfig",
        "diagnostics/interface/get_interface_config",
    ),
    # Kea DHCP
    "kea.leases4.search": ("kea/leases4/search", "kea/leases4/search"),
    "kea.dhcpv4.get": ("kea/dhcpv4/get", "kea/dhcpv4/get"),
    "kea.service.status": ("kea/service/status", "kea/service/status"),
    # dnsmasq DHCP/DNS
    "dnsmasq.leases.search": ("dnsmasq/leases/search", "dnsmasq/leases/search"),
    "dnsmasq.settings.get": ("dnsmasq/settings/get", "dnsmasq/settings/get"),
    "dnsmasq.service.status": ("dnsmasq/service/status", "dnsmasq/service/status"),
    # CrowdSec
    "crowdsec.service.status": ("crowdsec/service/status", "crowdsec/service/status"),
    "crowdsec.alerts.search": ("crowdsec/alerts/search", "crowdsec/alerts/search"),
    "crowdsec.decisions.search": (
        "crowdsec/decisions/search",
        "crowdsec/decisions/search",
    ),
    # Unbound settings (for inventory DNS detection)
    "unbound.settings.get": ("unbound/settings/get", "unbound/settings/get"),
    # NAT / DNAT port forwarding
    "nat.dnat.search_rule": (
        "firewall/d_nat/searchRule",
        "firewall/d_nat/search_rule",
    ),
    "nat.dnat.add_rule": (
        "firewall/d_nat/addRule",
        "firewall/d_nat/add_rule",
    ),
    "nat.dnat.set_rule": (
        "firewall/d_nat/setRule",
        "firewall/d_nat/set_rule",
    ),
    "nat.dnat.del_rule": (
        "firewall/d_nat/delRule",
        "firewall/d_nat/del_rule",
    ),
    # IPsec VPN
    "ipsec.sessions.phase1": (
        "ipsec/sessions/searchPhase1",
        "ipsec/sessions/search_phase1",
    ),
    "ipsec.sessions.phase2": (
        "ipsec/sessions/searchPhase2",
        "ipsec/sessions/search_phase2",
    ),
    "ipsec.service.status": ("ipsec/service/status", "ipsec/service/status"),
    # OpenVPN
    "openvpn.sessions": (
        "openvpn/service/searchSessions",
        "openvpn/service/search_sessions",
    ),
    "openvpn.routes": (
        "openvpn/service/searchRoutes",
        "openvpn/service/search_routes",
    ),
    "openvpn.instances": ("openvpn/instances/search", "openvpn/instances/search"),
    # Unbound DNS host override write
    "unbound.add_host_override": (
        "unbound/settings/addHostOverride",
        "unbound/settings/add_host_override",
    ),
    "unbound.set_host_override": (
        "unbound/settings/setHostOverride",
        "unbound/settings/set_host_override",
    ),
    "unbound.del_host_override": (
        "unbound/settings/delHostOverride",
        "unbound/settings/del_host_override",
    ),
    # Unbound DNSBL (DNS Blocklist)
    "unbound.search_dnsbl": (
        "unbound/settings/searchDnsbl",
        "unbound/settings/search_dnsbl",
    ),
    "unbound.get_dnsbl": (
        "unbound/settings/getDnsbl",
        "unbound/settings/get_dnsbl",
    ),
    "unbound.set_dnsbl": (
        "unbound/settings/setDnsbl",
        "unbound/settings/set_dnsbl",
    ),
    "unbound.add_dnsbl": (
        "unbound/settings/addDnsbl",
        "unbound/settings/add_dnsbl",
    ),
    "unbound.del_dnsbl": (
        "unbound/settings/delDnsbl",
        "unbound/settings/del_dnsbl",
    ),
    "unbound.toggle_dnsbl": (
        "unbound/settings/toggleDnsbl",
        "unbound/settings/toggle_dnsbl",
    ),
    "unbound.update_blocklist": (
        "unbound/settings/updateBlocklist",
        "unbound/settings/update_blocklist",
    ),
    "unbound.service.dnsbl": ("unbound/service/dnsbl", "unbound/service/dnsbl"),
    # Static routes
    "routes.search": ("routes/routes/searchroute", "routes/routes/search_route"),
    # WireGuard server/client config (read-only, for security audit)
    "wireguard.server.search_server": (
        "wireguard/server/searchServer",
        "wireguard/server/search_server",
    ),
    "wireguard.client.search_client": (
        "wireguard/client/searchClient",
        "wireguard/client/search_client",
    ),
    # HAProxy config (read-only, for security audit)
    "haproxy.settings.search_frontends": (
        "haproxy/settings/searchFrontends",
        "haproxy/settings/search_frontends",
    ),
    "haproxy.settings.search_backends": (
        "haproxy/settings/searchBackends",
        "haproxy/settings/search_backends",
    ),
    "haproxy.settings.search_servers": (
        "haproxy/settings/searchServers",
        "haproxy/settings/search_servers",
    ),
    "haproxy.settings.search_actions": (
        "haproxy/settings/searchActions",
        "haproxy/settings/search_actions",
    ),
    "haproxy.settings.search_acls": (
        "haproxy/settings/searchAcls",
        "haproxy/settings/search_acls",
    ),
    "haproxy.settings.search_healthchecks": (
        "haproxy/settings/searchHealthchecks",
        "haproxy/settings/search_healthchecks",
    ),
    "haproxy.settings.search_errorfiles": (
        "haproxy/settings/searchErrorfiles",
        "haproxy/settings/search_errorfiles",
    ),
    "haproxy.settings.search_resolvers": (
        "haproxy/settings/searchResolvers",
        "haproxy/settings/search_resolvers",
    ),
    "haproxy.settings.search_mailers": (
        "haproxy/settings/searchMailers",
        "haproxy/settings/search_mailers",
    ),
    "haproxy.service.configtest": (
        "haproxy/service/configtest",
        "haproxy/service/configtest",
    ),
    # Dynamic DNS (os-ddclient plugin)
    "dyndns.accounts.search": (
        "dyndns/accounts/searchItem",
        "dyndns/accounts/search_item",
    ),
    "dyndns.accounts.add": (
        "dyndns/accounts/addItem",
        "dyndns/accounts/add_item",
    ),
    "dyndns.accounts.set": (
        "dyndns/accounts/setItem",
        "dyndns/accounts/set_item",
    ),
    "dyndns.accounts.del": (
        "dyndns/accounts/delItem",
        "dyndns/accounts/del_item",
    ),
    "dyndns.service.reconfigure": (
        "dyndns/service/reconfigure",
        "dyndns/service/reconfigure",
    ),
    # dnsmasq DHCP ranges and service
    "dnsmasq.settings.search_range": (
        "dnsmasq/settings/searchRange",
        "dnsmasq/settings/search_range",
    ),
    "dnsmasq.settings.add_range": (
        "dnsmasq/settings/addRange",
        "dnsmasq/settings/add_range",
    ),
    "dnsmasq.settings.set_range": (
        "dnsmasq/settings/setRange",
        "dnsmasq/settings/set_range",
    ),
    "dnsmasq.settings.del_range": (
        "dnsmasq/settings/delRange",
        "dnsmasq/settings/del_range",
    ),
    "dnsmasq.service.reconfigure": (
        "dnsmasq/service/reconfigure",
        "dnsmasq/service/reconfigure",
    ),
    # mDNS Repeater (os-mdns-repeater plugin)
    "mdnsrepeater.settings.get": (
        "mdnsrepeater/settings/get",
        "mdnsrepeater/settings/get",
    ),
    "mdnsrepeater.settings.set": (
        "mdnsrepeater/settings/set",
        "mdnsrepeater/settings/set",
    ),
    "mdnsrepeater.service.status": (
        "mdnsrepeater/service/status",
        "mdnsrepeater/service/status",
    ),
    "mdnsrepeater.service.reconfigure": (
        "mdnsrepeater/service/reconfigure",
        "mdnsrepeater/service/reconfigure",
    ),
    "mdnsrepeater.service.start": (
        "mdnsrepeater/service/start",
        "mdnsrepeater/service/start",
    ),
    "mdnsrepeater.service.stop": (
        "mdnsrepeater/service/stop",
        "mdnsrepeater/service/stop",
    ),
}

# Fixed reviewed MVC resource catalogue (never model-supplied URL paths).
ENDPOINT_REGISTRY.update(MVC_ENDPOINTS)
ENDPOINT_REGISTRY.update(FIREWALL_ENDPOINTS)

_VERSION_THRESHOLD = (25, 7)

# OPNsense release that removed the firewall savepoint/rollback actions (core 17b8461).
_SAVEPOINTS_REMOVED_IN = (26, 7)


# Path suffixes are object identifiers or small, documented composite selectors.
# Prevent untrusted values from changing the endpoint route via URL normalization.
# The allowed characters cover UUIDs, IPv4/IPv6 leases, aliases, rule move
# selectors and revision identifiers; percent escapes and query delimiters
# are deliberately not accepted in caller-supplied path components.
_PATH_SUFFIX_PATTERN = re.compile(r"[A-Za-z0-9_.,:/-]+\Z")


def _validated_path_suffix(value: str) -> str:
    """Keep the effective HTTP path within the reviewed logical operation."""
    if not isinstance(value, str) or not value or not _PATH_SUFFIX_PATTERN.fullmatch(value):
        raise ValueError("Invalid API path suffix")
    if any(segment in {"", ".", ".."} for segment in value.split("/")):
        raise ValueError("Invalid API path suffix: empty or traversal segment")
    return value


class OPNsenseAPIError(Exception):
    """Raised when the OPNsense API returns an error."""

    def __init__(self, message: str, status_code: int = 0, *, code: str = "api_error") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class BlockedEndpointError(OPNsenseAPIError):
    """Raised when a blocked/dangerous endpoint is requested."""


class WriteDisabledError(OPNsenseAPIError):
    """Raised when a write operation is attempted with writes disabled."""


class SavepointError(OPNsenseAPIError):
    """Raised when a savepoint operation fails."""


def _is_missing_endpoint(exc: OPNsenseAPIError, detected_version: tuple[int, int] | None) -> bool:
    """Whether an API error is OPNsense reporting that the endpoint does not exist.

    OPNsense answers an unrouted API path with HTTP 404 and an "Endpoint not found"
    body (www/api.php). A bare 404 alone is not accepted as proof — a reverse proxy,
    WAF or maintenance page produces the same status, and treating that as "this
    version has no savepoints" would silently strip the rollback net on a firewall
    that still offers it. The body text is localised via gettext, so a 404 on a
    version known to have dropped the endpoint counts as corroboration instead.
    """
    if exc.status_code != 404:
        return False
    if "endpoint not found" in str(exc).lower():
        return True
    return detected_version is not None and detected_version >= _SAVEPOINTS_REMOVED_IN


class OPNsenseAPI:
    """Async HTTP client for the OPNsense REST API.

    Provides version-aware endpoint resolution, blocklist enforcement,
    and structured error parsing.
    """

    def __init__(self, config: OPNsenseConfig) -> None:
        self._config = config
        self._client = httpx.AsyncClient(
            base_url=config.url,
            auth=httpx.BasicAuth(config.api_key, config.api_secret),
            verify=verification(config.verify_ssl, config.additional_ca_file),
            timeout=httpx.Timeout(30.0),
            follow_redirects=False,
        )
        self._detected_version: tuple[int, int] | None = None
        self._use_snake_case: bool = False

    @property
    def detected_version(self) -> tuple[int, int] | None:
        """The OPNsense (major, minor) detected on first connect, or None."""
        return self._detected_version

    def require_writes(self) -> None:
        """Raise if write operations are disabled.

        Raises:
            WriteDisabledError: If OPNSENSE_ALLOW_WRITES is not true.
        """
        mark_intent()
        if not self._config.allow_writes:
            msg = (
                "Write operations disabled: OPNSENSE_MCP_READ_ONLY / per-site READ_ONLY "
                "(or legacy OPNSENSE_ALLOW_WRITES for stdio)."
            )
            raise WriteDisabledError(msg)

    def require_write_operation(self, endpoint: str) -> None:
        """Authorize one known POST write before tool preflight reads or network traffic."""
        mark_intent()
        if ("POST", endpoint) not in WRITE_OPERATIONS:
            raise WriteDisabledError(f"Unknown write operation: {endpoint}")
        self._authorize_operation("POST", endpoint)

    def _authorize_operation(self, method: str, endpoint: str) -> None:
        """Prevent unclassified/mutating calls before any network activity."""
        # Retain the unconditional blocklist, including for writable targets.
        # Validate registry membership and its pre-version endpoint path first.
        self._check_blocklist(self._resolve_endpoint(endpoint))
        classification = operation_effect(method, endpoint)
        if classification is OperationEffect.WRITE:
            mark_intent()
            if (method, endpoint) not in WRITE_OPERATIONS:
                raise WriteDisabledError(
                    "Unclassified API operation denied by read-only safety policy: "
                    f"{method} {endpoint} (even for writable sites)"
                )
            allowed_maintenance = (
                self._config.maintenance_enabled and (method, endpoint) in MAINTENANCE_WRITE_OPERATIONS
            )
            if not self._config.allow_writes and not allowed_maintenance:
                raise WriteDisabledError(f"{method} operation not permitted in read-only mode: {endpoint}")

    async def get(
        self,
        endpoint: str,
        *,
        path_suffix: str = "",
    ) -> dict[str, Any]:
        """Send a GET request to an OPNsense API endpoint.

        Args:
            endpoint: Logical endpoint name (e.g. "firmware.status").
            path_suffix: Optional suffix appended to the resolved path
                (e.g. a UUID for item-level GET requests).

        Returns:
            Parsed JSON response as a dict.

        Raises:
            BlockedEndpointError: If the endpoint is on the blocklist.
            OPNsenseAPIError: If the API returns an error.
        """
        self._authorize_operation("GET", endpoint)
        if path_suffix:
            path_suffix = _validated_path_suffix(path_suffix)
        await self._ensure_version_detected()
        path = self._resolve_endpoint(endpoint)
        if path_suffix:
            path = f"{path}/{path_suffix}"
        self._check_blocklist(path)
        return await self._request("GET", path)

    async def post(
        self,
        endpoint: str,
        data: dict[str, Any] | None = None,
        *,
        path_suffix: str = "",
    ) -> dict[str, Any]:
        """Send a POST request to an OPNsense API endpoint.

        Args:
            endpoint: Logical endpoint name (e.g. "firewall.search_rule").
            data: Optional JSON body to send.
            path_suffix: Optional suffix appended to the resolved path
                (e.g. a revision UUID for savepoint apply/cancel).

        Returns:
            Parsed JSON response as a dict.

        Raises:
            BlockedEndpointError: If the endpoint is on the blocklist.
            OPNsenseAPIError: If the API returns an error.
        """
        self._authorize_operation("POST", endpoint)
        if path_suffix:
            path_suffix = _validated_path_suffix(path_suffix)
        await self._ensure_version_detected()
        path = self._resolve_endpoint(endpoint)
        if path_suffix:
            path = f"{path}/{path_suffix}"
        self._check_blocklist(path)
        active = trace.get()
        if operation_effect("POST", endpoint) is not OperationEffect.WRITE or active is None:
            return await self._request("POST", path, data=data)
        index = len(active.attempts)
        active.attempts.append("unknown")
        try:
            result = await self._request("POST", path, data=data)
        except OPNsenseAPIError as exc:
            if exc.status_code in (401, 403, 404, 405) or exc.code in (
                "connect_timeout",
                "connect_error",
                "tls_hostname_mismatch",
                "tls_certificate_expired",
                "tls_certificate_not_yet_valid",
                "tls_untrusted_ca",
                "tls_certificate_invalid",
            ):
                active.attempts[index] = "blocked"
            raise
        active.attempts[index] = response_outcome(result)
        return result

    async def get_text(self, endpoint: str) -> str:
        """Send a GET request expecting a plain-text response.

        Args:
            endpoint: Logical endpoint name (e.g. "core.backup.download").

        Returns:
            Raw text response body.

        Raises:
            BlockedEndpointError: If the endpoint is on the blocklist.
            OPNsenseAPIError: If the API returns an error.
        """
        self._authorize_operation("GET", endpoint)
        await self._ensure_version_detected()
        path = self._resolve_endpoint(endpoint)
        self._check_blocklist(path)
        return await self._request_text("GET", path)

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    # --- Internal methods ---

    async def _request(
        self,
        method: str,
        path: str,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an HTTP request and parse the response."""
        try:
            if method == "GET":
                response = await self._client.get(f"/{path}")
            else:
                response = await self._client.post(f"/{path}", json=data)
        except httpx.HTTPError as exc:
            code, message = classify_transport_error(exc)
            raise OPNsenseAPIError(message, code=code) from None

        if response.status_code >= 400:
            error_msg = self._parse_error_response(response)
            raise OPNsenseAPIError(error_msg, status_code=response.status_code)

        try:
            result: dict[str, Any] = response.json()
        except (ValueError, TypeError) as exc:
            msg = f"Invalid JSON response from {path}"
            raise OPNsenseAPIError(msg) from exc

        return result

    async def _request_text(
        self,
        method: str,
        path: str,
    ) -> str:
        """Execute an HTTP request and return the raw text response."""
        try:
            if method == "GET":
                response = await self._client.get(f"/{path}")
            else:
                response = await self._client.post(f"/{path}")
        except httpx.HTTPError as exc:
            code, message = classify_transport_error(exc)
            raise OPNsenseAPIError(message, code=code) from None

        if response.status_code >= 400:
            error_msg = self._parse_error_response(response)
            raise OPNsenseAPIError(error_msg, status_code=response.status_code)

        result: str = response.text
        return result

    async def _ensure_version_detected(self) -> None:
        """Detect OPNsense version on first call (lazy, cached)."""
        if self._detected_version is not None:
            return

        path = ENDPOINT_REGISTRY["firmware.status"][0]
        self._check_blocklist(path)

        try:
            response = await self._client.get(f"/{path}")
        except httpx.HTTPError as exc:
            code, message = classify_transport_error(exc)
            raise OPNsenseAPIError(f"Version detection failed: {message}", code=code) from None

        if response.status_code >= 400:
            msg = f"Version detection failed: HTTP {response.status_code}"
            code = {401: "authentication_failed", 403: "permission_denied", 404: "endpoint_not_found"}.get(
                response.status_code, "upstream_http_error"
            )
            raise OPNsenseAPIError(msg, status_code=response.status_code, code=code)

        try:
            body: dict[str, Any] = response.json()
            # OPNsense 26.x nests product info under body["product"];
            # earlier versions put product_version at the top level.
            product = body.get("product", body)
            version_str: str = product["product_version"]
            parts = version_str.split(".")[:2]
            self._detected_version = (int(parts[0]), int(parts[1]))
        except (ValueError, TypeError, KeyError, IndexError) as exc:
            msg = "Failed to parse OPNsense version from firmware status"
            raise OPNsenseAPIError(msg) from exc

        self._use_snake_case = self._detected_version >= _VERSION_THRESHOLD

    def _resolve_endpoint(self, logical_name: str) -> str:
        """Resolve a logical endpoint name to an API path.

        Args:
            logical_name: Registry key (e.g. "interface.arp").

        Returns:
            The versioned API path string.

        Raises:
            ValueError: If the logical name is not in the registry.
        """
        entry = ENDPOINT_REGISTRY.get(logical_name)
        if entry is None:
            msg = f"Unknown endpoint: {logical_name}"
            raise ValueError(msg)
        return entry[1] if self._use_snake_case else entry[0]

    @staticmethod
    def _check_blocklist(path: str) -> None:
        """Raise if the resolved path matches a blocked endpoint.

        Checks are normalized (stripped slashes, lowercased) and match
        both exact paths and prefix patterns.
        """
        normalized = path.strip("/").lower()
        for blocked in BLOCKED_ENDPOINTS:
            if normalized == blocked or normalized.startswith(f"{blocked}/"):
                msg = f"Endpoint is blocked for safety: {blocked}"
                raise BlockedEndpointError(msg)

    @staticmethod
    def _parse_error_response(response: httpx.Response) -> str:
        """Extract a human-readable error from an OPNsense error response."""
        try:
            body: dict[str, Any] = response.json()
        except (ValueError, TypeError):
            return f"HTTP {response.status_code}"

        if "message" in body and isinstance(body["message"], str):
            return body["message"]
        if "errorMessage" in body and isinstance(body["errorMessage"], str):
            return body["errorMessage"]
        if "validations" in body and isinstance(body["validations"], dict):
            errors = [f"{field}: {err}" for field, err in body["validations"].items()]
            return f"Validation errors: {', '.join(errors)}"
        if body.get("status") == "failed":
            return "Request failed"

        return f"HTTP {response.status_code}"


SAVEPOINTS_REMOVED_MESSAGE = (
    "This OPNsense version no longer provides the firewall savepoint API "
    "(removed upstream in 26.7). Changes are applied directly and there is "
    "no 60-second auto-revert."
)


class SavepointManager:
    """Manages OPNsense firewall savepoint lifecycle.

    Provides atomic firewall changes with automatic 60-second rollback.
    Flow: create() → [make changes] → apply() → confirm() or auto-revert.

    OPNsense 26.7 removed the savepoint/rollback actions from the filter API
    (core commit 17b8461); applyAction no longer accepts a revision either.
    The manager probes once on first write and then degrades to direct-apply
    mode, so writes keep working — without a rollback net.
    """

    def __init__(self, api: OPNsenseAPI) -> None:
        self._api = api
        self._active_revision: str | None = None
        self._supported: bool | None = None

    @property
    def supported(self) -> bool | None:
        """Whether savepoints exist on this OPNsense, or None if not probed."""
        return self._supported

    async def create(self) -> str:
        """Create a firewall savepoint.

        Returns:
            The revision UUID, or an empty string when this OPNsense version
            has no savepoint API (callers then run without rollback).

        Raises:
            WriteDisabledError: If writes are disabled.
            SavepointError: If the API returns no revision.
        """
        self._api.require_writes()
        if self._supported is False:
            return ""

        try:
            result = await self._api.post("firewall.savepoint")
        except OPNsenseAPIError as exc:
            # Only the first probe may degrade. Once savepoints are known to work,
            # a later failure is a real error, not a version difference.
            if self._supported is not None or not _is_missing_endpoint(exc, self._api.detected_version):
                raise
            self._supported = False
            return ""

        revision = result.get("revision", "")
        if not isinstance(revision, str) or not revision:
            msg = "Savepoint creation returned no revision"
            raise SavepointError(msg)
        self._supported = True
        self._active_revision = revision
        return revision

    async def apply(self, revision: str) -> dict[str, Any]:
        """Apply firewall changes, with 60-second auto-revert where supported.

        Args:
            revision: The savepoint revision UUID, or an empty string to apply
                without a rollback timer (OPNsense 26.7+).

        Returns:
            API response dict.

        Raises:
            WriteDisabledError: If writes are disabled.
        """
        self._api.require_writes()
        return await self._api.post("firewall.apply", path_suffix=revision)

    async def confirm(self, revision: str) -> dict[str, Any]:
        """Cancel auto-rollback, making changes permanent.

        Args:
            revision: The savepoint revision UUID.

        Returns:
            API response dict, or a no-op status on versions without savepoints.

        Raises:
            WriteDisabledError: If writes are disabled.
        """
        self._api.require_writes()
        if self._supported is False or not revision:
            return {"status": "not_applicable", "message": SAVEPOINTS_REMOVED_MESSAGE}

        try:
            result = await self._api.post("firewall.cancel_rollback", path_suffix=revision)
        except OPNsenseAPIError as exc:
            # If a savepoint was proven to work this session, a rollback timer may be
            # armed right now. Raising is the only honest answer — reporting
            # "not_applicable" here would claim permanence while the change reverts.
            if self._supported is not None or not _is_missing_endpoint(exc, self._api.detected_version):
                raise
            self._supported = False
            return {"status": "not_applicable", "message": SAVEPOINTS_REMOVED_MESSAGE}

        if self._active_revision == revision:
            self._active_revision = None
        return result

    @property
    def active_revision(self) -> str | None:
        """The currently active savepoint revision, or None."""
        return self._active_revision
