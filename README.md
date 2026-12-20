# OPNsense MCP Server

**Current Compose update policy:** The checked-in `compose.yaml` now sets `com.centurylinklabs.watchtower.enable=true` so an externally managed Watchtower may replace the moving `:dev` image when a new build becomes available. This does **not** make the MCP server a background monitor, and does **not** change an existing Portainer container until the stack is redeployed. A version-pinned image or `watchtower.enable=false` remains the safer choice for manually audited deployments. Existing historical release notes describing manual rollouts refer to earlier versions of the template.


**Release 0.8.13** adds `opn_delete_snapshot`. Existing deployments with general write access or `OPNSENSE_MCP_MAINTENANCE_ENABLED=true` gain permission to delete inactive boot environments with explicit confirmation. Review this change before updating.

A Python [FastMCP](https://gofastmcp.com/) server for connecting MCP-compatible AI clients, including **OpenWebUI**, to several **named OPNsense firewalls** over their REST APIs. This is a fork of [lucamarien/opnsense-mcp-server](https://github.com/lucamarien/opnsense-mcp-server), with the original MIT license retained.

> [!CAUTION]
> **If you do not trust this MCP server, do not use it.**
>
> This is a **security-critical firewall management component**, not an ordinary
> read-only data connector. It holds OPNsense API credentials and may control
> firewalls that enforce its own access restrictions. A compromised server,
> dependency, deployment image, or authorized AI client can misuse legitimately
> available operations. Prompt-injected tool results can also mislead an AI
> client into invoking other permitted tools.
>
> A DMZ, container isolation, access controls and read-only defaults reduce
> exposure; **none proves that the server or its output is harmless**. Auditing
> the repository does not establish that an independently built or running
> container contains exactly the audited code. Deployment requires an explicit
> decision to trust the source, dependencies, runtime and clients. If that trust
> is not justified, **do not deploy or connect this server to any firewall**.

**152 MCP tools:** including single-site Kea, radvd, Unbound, WireGuard and Firewall 26.7 resource operations; see the [tool reference](#available-tools-152).

## MCP tool parameter contract (reviewed in 0.8.11)

All 151 site-bound tools now expose explicit parameter descriptions through
their generated MCP input schemas, not just prose in this README. A regression
test checks all 152 registered tools, including the non-site-bound
`opn_list_targets`, verifying for **every parameter** the presence of
machine-readable help and the correct JSON Schema `required` setting.
The semantic contract now also states which *output field* supplies a
downstream identifier, what a selector means, and when a list entry is
not editable. Mere nonempty parameter descriptions are insufficient.
Firmware status-polling tools additionally expose exact integer bounds:
`max_checks` and `poll_interval_seconds` must each be 1..3.

Most tools keep `site` optional *only* for a deployment configured with
exactly one target. If two or more OPNsense sites are configured, call
`opn_list_targets` and pass the exact `site` on every site-bound call.
`opn_mcp_info` is stricter: its site is always required, even for
a single-target installation.

## MCP runtime information (`opn_mcp_info`)

Call `opn_list_targets` and then `opn_mcp_info(site="opnsense.mgsoft")`
with a real site alias. **The site argument is mandatory and nonempty
from 0.8.7 onward**, even if only one firewall is configured; the
server has site-specific API client state, so there is no global default
for this diagnostic tool.

This read-only operation reports `mcp_version` (server version),
`write_mode` (general site write permission), `maintenance_mode`
(separate approved snapshot/firmware write permission), `opnsense_version`
(cached detected major.minor, possibly null), `api_style` (current API
endpoint naming), and `savepoint_support` (cached availability of
**firewall rule** automatic rollback, possibly null until probed).
It does **not** probe current firmware, verify configured API privileges,
or confirm live maintenance readiness. `write_mode=false` is compatible
with `maintenance_mode=true`; this is deliberate.

## Native firmware audit semantics (0.8.3)

- `opn_firmware_cve_audit` queries the native OPNsense/FreeBSD VuXML
  package vulnerability database. Matches apply to installed package names
  and versions, **not necessarily a reachable exploit**. Distinguish
  mysql-client from a running MySQL server, plugin use, activated services,
  code paths, and firewall exposure; client code can be vulnerable too.
- `opn_firmware_health_audit` runs OPNsense's native *file integrity and
  dependency* health check, not the configuration-heuristic
  `opn_security_audit`, and not a CVE scan. The backend runs checks using
  `pkg check -dan/-sa`; outputs may include changed files that are
  intentional administrator modifications.
- Both native audits use one global firmware operation log. MCP requires
  a fresh, operation-specific marker and completion evidence before returning
  a completed result; stale or overlapping checks are not accepted.
- Neither tool automatically repairs files, installs packages, changes
  configuration or establishes that the firewall is secure. Review anomalies
  against the actual workload and configuration.

## Architecture and configuration ownership

The recommended deployment is **one Docker container** on a separate VM, using native authenticated **Streamable HTTP**. No additional gateway, reverse proxy, worker or database is required.

```text
OpenWebUI / other MCP client
  http://mcp:8000/mcp + Authorization: Bearer <MCP_TOKEN>
                |
                v
MCP VM / Docker / FastMCP
  Compose holds OPNsense URLs and API credentials
  site="local"  -> dedicated API client/cache -> OPNsense A
  site="remote" -> dedicated API client/cache -> OPNsense B
```

**The client configures only the MCP URL and its bearer token.** OPNsense addresses and API key/secret pairs are configured on the **MCP server**, via Docker Compose environment variables. The client selects a preconfigured target by the `site` tool argument, never by a caller-supplied URL.

When multiple sites are configured, `site` is required on every OPNsense operation. With exactly one site it can be omitted. All 81 original tools accept `site`.

## Requirements / current state

- Docker/Portainer for recommended deployment, or Python **3.11+** for local stdio.
- OPNsense **24.7+** per upstream's stated compatibility; this fork targets **26.7+**, but **has not yet been live-tested against an OPNsense**.
- HTTPS reachability to each OPNsense API and a dedicated least-privilege API user/token per site.
- A firewall policy restricting the MCP VM's outbound connections to approved OPNsense IP/port pairs.

CI runs pytest, Ruff, mypy, security/dependency checks and a real Docker HTTP smoke test. The latter confirmed **401 without a bearer token** and **200 with a valid token**. These are integration tests of the MCP container, **not** of live firewall behavior or complete secret filtering.

## Quick start: Portainer / Docker Compose

1. Create separate, least-privilege **read-only API credentials** on each OPNsense firewall.
2. Review [compose.yaml](compose.yaml), then paste it into a **Portainer Web editor Stack** (not a Git-backed Stack) on your dedicated `mcp` VM.
3. Configure `OPNSENSE_SITES` and the matching `OPNSENSE_<SITE>_URL`, `_API_KEY`, `_API_SECRET`, `_VERIFY_SSL` variables in the Stack. No separate TOML or secrets files are required.
4. Generate a random 64-character hexadecimal MCP token with `openssl rand -hex 32`; enter it as `OPNSENSE_MCP_AUTH_TOKEN`.
5. Select a published image. The [release workflow](.github/workflows/publish-ghcr.yml) publishes each release under its version, the commit-specific `sha-<commit>` tag and the moving `:dev` tag. The Compose template uses `:dev`. Watchtower may update monitored containers automatically. For a manual rollout, pull and redeploy in Portainer. Pin a version or digest for controlled updates.
6. Before starting against live firewalls, enforce VM-level inbound and outbound restrictions and the OPNsense API privileges.
7. In OpenWebUI, configure a **Streamable HTTP MCP** connection to `http://<mcp-host>:8000/mcp` with header `Authorization: Bearer <MCP_TOKEN>`. Internal DNS must resolve `mcp` if you use that hostname.
8. Use `opn_list_targets()`, then a harmless check such as `opn_system_status(site="local")`.

Representative **Compose environment section** (placeholder credentials only):

```yaml
environment:
  OPNSENSE_MCP_TRANSPORT: "http"
  OPNSENSE_MCP_HOST: "0.0.0.0"
  OPNSENSE_MCP_PORT: "8000"
  OPNSENSE_MCP_MAX_RESULT_BYTES: "16384"
  OPNSENSE_MCP_READ_ONLY: "true"
  OPNSENSE_MCP_MAINTENANCE_ENABLED: "false"  # opt-in for snapshot creation/deletion, updates, upgrades and reboot
  OPNSENSE_MCP_ALLOW_SENSITIVE: "false"  # global; no raw XML export over HTTP
  OPNSENSE_MCP_AUTH_TOKEN: "replace-with-64-random-hex-characters"

  OPNSENSE_SITES: "local,remote"
  OPNSENSE_LOCAL_URL: "https://192.168.10.1/api"
  OPNSENSE_LOCAL_API_KEY: "replace-with-key"
  OPNSENSE_LOCAL_API_SECRET: "replace-with-secret"
  OPNSENSE_LOCAL_VERIFY_SSL: "true"
  # OPNSENSE_LOCAL_READ_ONLY: "true"  # optional

  OPNSENSE_REMOTE_URL: "https://192.168.20.1:10443/api"
  OPNSENSE_REMOTE_API_KEY: "replace-with-key"
  OPNSENSE_REMOTE_API_SECRET: "replace-with-secret"
  OPNSENSE_REMOTE_VERIFY_SSL: "true"
```

**Inline credentials are an explicit deployment choice.** Portainer and Docker administrators can inspect them. Keep the *real* Stack out of a public Git repository. If a credential contains `$`, escape it as `$$` in Compose. No actual credentials are present in this repository.

### Configuration reference

| Setting | Default | Purpose |
| --- | --- | --- |
| `OPNSENSE_MCP_TRANSPORT` | `stdio` | Set to `http` for native Streamable HTTP. |
| `OPNSENSE_MCP_HOST` | `127.0.0.1` | HTTP bind address; Compose explicitly uses `0.0.0.0` inside Docker. |
| `OPNSENSE_MCP_PORT` | `8000` | HTTP port. |
| `OPNSENSE_MCP_AUTH_TOKEN` | *none* | Required for HTTP; 32–256 permitted ASCII token characters. |
| `OPNSENSE_MCP_MAX_RESULT_BYTES` | `16384` | Tool response limit, 1,024–131,072 bytes. |
| `OPNSENSE_MCP_READ_ONLY` | `true` | Global read-only policy for all named targets. |
| `OPNSENSE_MCP_MAINTENANCE_ENABLED` | `false` | Opt in to five reviewed maintenance writes, including snapshot deletion. Applies to all named sites. |
| `OPNSENSE_<SITE>_READ_ONLY` | *inherits global* | Optional per-site override (`true` / `false`). |
| `OPNSENSE_MCP_ALLOW_SENSITIVE` | `false` | Allow `include_sensitive=true` in config tools; applies to all targets. |
| `OPNSENSE_SITES` | *unset* | Comma-separated names, e.g. `local,remote`. |
| `OPNSENSE_<SITE>_URL` | *required* | HTTPS URL ending in `/api`, optional nonstandard port. |
| `OPNSENSE_<SITE>_API_KEY` | *required* | API key of this target. |
| `OPNSENSE_<SITE>_API_SECRET` | *required* | API secret of this target. |
| `OPNSENSE_<SITE>_VERIFY_SSL` | `true` | Verify the HTTPS certificate. |
| `OPNSENSE_MCP_ADDITIONAL_CA_FILE` | unset | Optional absolute path to additional PEM root CA inside container, added to default CA trust; fails startup for missing/invalid file. |
| `OPNSENSE_MCP_LOG_LEVEL` | `INFO` | Python log level: `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `OPNSENSE_MCP_LOG_TOOL_CALLS` | `errors` | Audit policy: `none`, `errors`, `all`; never logs tool input/output or secrets. |

Site aliases start with a lower-case letter and may contain lower-case letters, digits, underscores and interior dots. Environment prefixes are upper-case with dots normalized to underscores: `opnsense.mgsoft` → `OPNSENSE_OPNSENSE_MGSOFT_URL` (and `_API_KEY`, `_API_SECRET`, `_VERIFY_SSL`, `_READ_ONLY`). Aliases that would normalize to the same prefix (such as `opnsense.mgsoft` and `opnsense_mgsoft`) are rejected. Named targets inherit `OPNSENSE_MCP_READ_ONLY=true` by default, with optional per-site overrides. `OPNSENSE_ALLOW_WRITES` is legacy-only and does not control named targets.

Configuration tools redact sensitive values by default. Setting
`OPNSENSE_MCP_ALLOW_SENSITIVE=true` explicitly permits `include_sensitive=true`
for all targets; enable it only when unredacted configuration data is needed.
Malformed XML is refused rather than returned without redaction.

### Local stdio mode (optional)

The upstream `stdio` mode still works for clients that start the MCP process themselves. Without `OPNSENSE_SITES`, the original `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `OPNSENSE_VERIFY_SSL` and `OPNSENSE_ALLOW_WRITES` variables remain supported.

```bash
git clone https://github.com/meyergru/opnsense-mcp-server.git
cd opnsense-mcp-server
python -m pip install -e .

OPNSENSE_URL="https://192.168.10.1/api" \
OPNSENSE_API_KEY="replace-with-key" \
OPNSENSE_API_SECRET="replace-with-secret" \
opnsense-mcp
```

Do **not** use the original author's `uhlenheide` Docker Hub image for this fork.

## Available Tools (152)

### Target selection (1 tool)

| Tool | Description |
| --- | --- |
| `opn_list_targets` | List configured site aliases, without returning addresses or credentials. |

### System (8 tools)

| Tool | Description |
| --- | --- |
| `opn_system_status` | System info and last cached firmware status (**GET**, does not trigger a fresh update check) |
| `opn_check_firmware_updates` | Refresh firmware update status via **POST** `/api/core/firmware/status` (no package installation or reboot). Queries configured mirrors, updates check metadata; can take several seconds. |
| `opn_list_services` | List all services and their running status. Params: `search`, `limit` |
| `opn_gateway_status` | Gateway availability, latency, and dpinger health checks |
| `opn_download_config` | Raw `config.xml` export; **blocked for HTTP clients**. Legacy stdio only. |
| `opn_scan_config` | Scan the full configuration, parse it into sections, and collect runtime inventory (firmware, plugins, DHCP, DNS, interfaces, services). Results are cached separately per site. Params: `force` |
| `opn_get_config_section` | Raw config-section lookup; **blocked for HTTP clients**. Legacy stdio only. |
| `opn_mcp_info` | MCP server version, write mode status, detected OPNsense version, API style, and whether firewall writes still get savepoint/rollback protection |

### ZFS snapshots (5 tools)

| Tool | Description |
| --- | --- |
| `opn_snapshot_supported` | Check whether ZFS boot-environment snapshots are available on a site. |
| `opn_list_snapshots` | List snapshots and boot/active states. Read-only. |
| `opn_get_snapshot` | Inspect an existing snapshot by UUID. Read-only. |
| `opn_create_snapshot` | Create one named snapshot. **WRITE**; verifies ZFS support, never activates it, no reboot. Caller verifies creation separately. |
| `opn_delete_snapshot` | Permanently delete one inactive ZFS boot environment by UUID. Requires write or maintenance permission and `confirm=true`. |

Use `opn_list_snapshots(site=…)` to check the name and boot state. Copy the
selected `rows[].uuid` from that site. Only `active="-"` qualifies for deletion.
The tool checks ZFS support and requires a fresh, complete list with exactly
one matching UUID. The OPNsense API account must have access to the snapshot
support, search and delete actions.

```json
{"site":"lab","uuid":"123e4567-e89b-32d3-a456-426614174000","confirm":true}
```

Check `opn_list_snapshots` again after the call. Acknowledgement
(`mutation_status="accepted"`) means OPNsense accepted the request.
If the response is lost, inspect the current state before deciding how
to proceed. Never automatically repeat a deletion.

### Firmware maintenance (10 tools)

| Tool | Description |
| --- | --- |
| `opn_firmware_cve_audit` | **Original OPNsense VuXML security audit**: starts a package vulnerability scan and polls briefly, returning known affected packages/CVEs or a job ID to continue. Allowed even for read-only sites; never installs updates. |
| `opn_firmware_cve_audit_result` | Collect a running CVE audit by job ID. Reject stale logs; only mark clean if the new scan explicitly reports zero package problems. |
| `opn_firmware_health_audit` | **Native OPNsense firmware health audit**: checks kernel/base versions, file integrity and package dependencies. Uses a bounded diagnostic operation, not configuration heuristics or VuXML CVE checks. Results do not prove full system health. |
| `opn_firmware_health_audit_result` | Collect native health audit result by job ID; rejects stale or unrelated firmware logs. Never upgrades, repairs or reboots. |
| `opn_firmware_update_running` | Read firmware backend running indicator (low-level). |
| `opn_firmware_update_progress` | Read the raw upgrade status/log (low-level). |
| `opn_monitor_firmware_update` | **Recommended monitor:** poll in a bounded call (1–3 checks), tolerate temporary network outages, report backend completion/reboot requirement, and attempt to verify the installed version. Repeat the monitor call for longer updates; it never starts updates or reboots. |
| `opn_start_firmware_update` | **MAINTENANCE WRITE:** start a regular update with `confirm=true`, confirmed idle backend, fresh `status=update`; reboot-needed updates permitted. Asynchronous job submission, not completion. |
| `opn_start_firmware_upgrade` | **MAINTENANCE WRITE:** major upgrade with `confirm=true`, confirmed idle backend, fresh `status=upgrade`. Long API outages and automatic reboot are possible. |
| `opn_reboot` | **MAINTENANCE WRITE:** explicit reboot with `confirm=true`, confirmed idle backend and `reboot` marker from firmware progress. May interrupt the MCP connection. |

The firmware monitor cannot correlate `upgradestatus` to the job UUID: a `backend_done` state is not proof that the specific requested update succeeded. The OPNsense firmware controller can itself reboot or interrupt services during updating; the MCP server cannot promise a no-reboot outcome. Compare the version and check for remaining updates after completion. Transient connection loss yields `temporarily_unreachable`, **not** an inferred update failure.

### Network (5 tools)

| Tool | Description |
| --- | --- |
| `opn_interface_stats` | Per-interface traffic statistics (bytes in/out, packets, errors) |
| `opn_arp_table` | ARP table showing IP-to-MAC address mappings |
| `opn_ndp_table` | NDP (Neighbor Discovery Protocol) table showing IPv6-to-MAC address mappings |
| `opn_ipv6_status` | IPv6 configuration and address status for all interfaces (method, live addresses, summary) |
| `opn_list_static_routes` | Configured static routes. Params: `search`, `limit` |

### Firewall (21 tools)

| Tool | Description | Writes |
| --- | --- | --- |
| `opn_list_firewall_rules` | List MVC firewall filter rules. Params: `search`, `limit` | No |
| `opn_list_firewall_aliases` | List alias definitions (IP lists, port groups, GeoIP, URLs). Params: `search`, `limit` | No |
| `opn_list_nat_rules` | List NAT port forwarding (DNAT) rules. Params: `search`, `limit` | No |
| `opn_list_firewall_categories` | List firewall rule categories and their UUIDs. Params: `search`, `limit` | No |
| `opn_firewall_log` | Recent firewall log entries with client-side filtering. Params: `source_ip`, `destination_ip`, `action`, `interface`, `limit` | No |
| `opn_confirm_changes` | Confirm pending changes, cancelling 60-second auto-rollback (OPNsense < 26.7; a no-op returning `not_applicable` on 26.7+). Params: `revision` | Yes |
| `opn_toggle_firewall_rule` | Toggle a rule's enabled/disabled state with savepoint (OPNsense < 26.7). Params: `uuid` | Yes |
| `opn_add_firewall_rule` | Create a new filter rule with savepoint (OPNsense < 26.7). Params: `action`, `direction`, `interface`, `ip_protocol`, `protocol`, `source_net`, `destination_net`, `destination_port`, `description` | Yes |
| `opn_delete_firewall_rule` | Delete a filter rule by UUID with savepoint (OPNsense < 26.7). Params: `uuid` | Yes |
| `opn_add_alias` | Create a new alias. Params: `name`, `alias_type`, `content`, `description` | Yes |
| `opn_add_nat_rule` | Create a NAT port forwarding rule with savepoint (OPNsense < 26.7). Params: `destination_port`, `target_ip`, `interface`, `protocol`, `target_port`, `description` | Yes |
| `opn_add_firewall_category` | Create a new firewall rule category. Params: `name`, `color` | Yes |
| `opn_delete_firewall_category` | Delete a firewall rule category by UUID with savepoint (OPNsense < 26.7). Params: `uuid` | Yes |
| `opn_set_rule_categories` | Assign categories to a firewall rule with savepoint (OPNsense < 26.7). Params: `uuid`, `categories` | Yes |
| `opn_add_icmpv6_rules` | Create essential ICMPv6 rules required for IPv6 operation (NDP, RA, ping6) per RFC 4890. Params: `interface` | Yes |
| `opn_update_alias` | Update an existing alias (name, content, type, description). Read-modify-write. Params: `uuid`, `name`, `content`, `description`, `alias_type`, `enabled` | Yes |
| `opn_delete_alias` | Delete an alias by UUID. Check rule references first. Params: `uuid` | Yes |
| `opn_toggle_alias` | Toggle alias enabled/disabled state. Params: `uuid` | Yes |
| `opn_update_firewall_rule` | Update filter rule fields with savepoint (OPNsense < 26.7). Params: `uuid`, `action`, `direction`, `interface`, `ip_protocol`, `protocol`, `source_net`, `source_not`, `source_port`, `destination_net`, `destination_not`, `destination_port`, `gateway`, `log`, `quick`, `sequence`, `categories`, `description`, `enabled` | Yes |
| `opn_update_nat_rule` | Update NAT port forwarding rule with savepoint (OPNsense < 26.7). Params: `uuid`, `interface`, `protocol`, `destination_port`, `target_ip`, `target_port`, `description`, `enabled` | Yes |
| `opn_delete_nat_rule` | Delete a NAT port forwarding rule by UUID with savepoint (OPNsense < 26.7). Params: `uuid` | Yes |

> **Note:** Named targets are read-only by default, but an explicit per-site `OPNSENSE_<SITE>_READ_ONLY=false` override permits reviewed write operations. On OPNsense 26.7+ firewall savepoint/automatic rollback is unavailable, regardless of transport.

### Firewall 26.7 MVC resources (18 additional tools)

| Operation | Tool | Detail |
| --- | --- | --- |
| List/get | `opn_firewall_list_objects`, `opn_firewall_get_object` | Fixed kinds: `filter`, `dnat`, `snat`, `one_to_one`, `npt`, `alias`, `category`, `group` |
| Modify one object | `opn_firewall_create_object`, `opn_firewall_patch_object`, `opn_firewall_delete_object` | Site-scoped, schema-checked, **no implicit firewall reload** |
| Flags and ordering | `opn_firewall_set_enabled`, `opn_firewall_set_logging`, `opn_firewall_move_rule` | DNAT `disabled` semantics normalized; only editable MVC rules |
| Explicit apply | `opn_firewall_apply_changes` | Requires `confirm=true`, reloads rules, **no guaranteed rollback on 26.7+** |
| Source NAT settings | `opn_firewall_get_source_nat_settings`, `opn_firewall_patch_source_nat_settings` | General settings separately from SNAT rules |
| Inspect | `opn_firewall_get_rule_stats`, `opn_firewall_get_interface_options`, `opn_firewall_alias_references`, `opn_firewall_list_alias_table`, `opn_firewall_legacy_rule_counts` | Read-only diagnostics and inventory |
| Additional apply | `opn_firewall_reconfigure_aliases`, `opn_firewall_reconfigure_groups` | Explicit confirmation required |

The regular `opn_list_firewall_rules` on OPNsense 26.7 can include legacy
(non-MVC) records; **search visibility is not permission to edit them**.
The new tools protect legacy/automatic rows from modification. For precise
controller-by-controller omissions and risks, see
[Core 26.7 API coverage](docs/core-api-coverage-26.7.md).

### DNS (13 tools)

| Tool | Description | Writes |
| --- | --- | --- |
| `opn_list_dns_overrides` | Unbound host overrides (local DNS records). Params: `search`, `limit` | No |
| `opn_list_dns_forwards` | DNS forward zones (domain-specific servers). Params: `search`, `limit` | No |
| `opn_dns_stats` | Unbound resolver statistics (queries, cache hits, uptime) | No |
| `opn_reconfigure_unbound` | Apply pending DNS resolver configuration changes | Yes |
| `opn_add_dns_override` | Add an Unbound DNS host override (A/AAAA record) and apply immediately. Params: `hostname`, `domain`, `server`, `description` | Yes |
| `opn_list_dnsbl` | List DNSBL blocklist configurations with providers and status. Params: `search`, `limit` | No |
| `opn_get_dnsbl` | Get full DNSBL configuration by UUID (providers, allowlists, settings). Params: `uuid` | No |
| `opn_set_dnsbl` | Update DNSBL settings (read-modify-write). Params: `uuid`, `enabled`, `providers`, `allowlists`, `blocklists`, `wildcards`, etc. | Yes |
| `opn_add_dnsbl_allowlist` | Add domains to DNSBL allowlist without overwriting. Params: `uuid`, `domains` | Yes |
| `opn_remove_dnsbl_allowlist` | Remove domains from DNSBL allowlist. Params: `uuid`, `domains` | Yes |
| `opn_update_dnsbl` | Reload DNSBL blocklist files and restart Unbound (no config change, recovery tool) | Yes |
| `opn_update_dns_override` | Update an Unbound DNS host override and apply immediately. Params: `uuid`, `hostname`, `domain`, `server`, `description`, `enabled` | Yes |
| `opn_delete_dns_override` | Delete an Unbound DNS host override and apply immediately. Params: `uuid` | Yes |

### DHCP (8 tools)

| Tool | Description | Writes |
| --- | --- | --- |
| `opn_list_dhcp_leases` | Active DHCPv4 leases from the ISC DHCP server | No |
| `opn_list_kea_leases` | DHCPv4 leases from the Kea DHCP server. Params: `search`, `limit` | No |
| `opn_list_dnsmasq_leases` | DHCPv4 and DHCPv6 leases from the dnsmasq DNS/DHCP server. Params: `search`, `limit` | No |
| `opn_list_dnsmasq_ranges` | Configured DHCP address ranges (both DHCPv4 and DHCPv6 with RA config). Params: `search`, `limit` | No |
| `opn_add_dnsmasq_range` | Create a new DHCP range (IPv4 or IPv6 with Router Advertisement configuration). Params: `interface`, `start_addr`, `end_addr`, `prefix_len`, `ra_mode`, `lease_time`, `description` | Yes |
| `opn_reconfigure_dnsmasq` | Apply pending dnsmasq DNS/DHCP configuration changes | Yes |
| `opn_update_dnsmasq_range` | Update a DHCP range (addresses, lease time, RA config) and apply. Params: `uuid`, `interface`, `start_addr`, `end_addr`, `prefix_len`, `ra_mode`, `lease_time`, `description`, `enabled` | Yes |
| `opn_delete_dnsmasq_range` | Delete a DHCP range by UUID and apply. Params: `uuid` | Yes |

### VPN (3 tools)

| Tool | Description |
| --- | --- |
| `opn_wireguard_status` | WireGuard tunnel and peer status (requires os-wireguard plugin) |
| `opn_ipsec_status` | IPsec VPN tunnel status — IKE (Phase 1) and ESP/AH (Phase 2) sessions |
| `opn_openvpn_status` | OpenVPN connection status — instances, sessions, and routes |

### Kea, radvd, Unbound and WireGuard MVC objects (35 tools)

The new MVC tools provide **single-site** list/get/add/patch/delete operations. Qwen selects sites and orders cross-site changes; the MCP server does not execute an implicit multi-site workflow. General writes honor the global and per-site `READ_ONLY` controls; the five explicitly allowlisted maintenance writes require their separate opt-in and never automatically reconfigure unrelated services.

| Area | Tools |
| --- | --- |
| WireGuard peers | `opn_wireguard_list_peers`, `opn_wireguard_get_peer`, `opn_wireguard_add_peer`, `opn_wireguard_patch_peer`, `opn_wireguard_delete_peer`, **`opn_wireguard_toggle_peer`** |
| WireGuard instances | `opn_wireguard_list_instances`, `opn_wireguard_get_instance`, `opn_wireguard_add_instance`, `opn_wireguard_patch_instance`, `opn_wireguard_delete_instance`, `opn_wireguard_toggle_instance` |
| WireGuard key rotation | `opn_wireguard_generate_psk` creates a 30-minute in-memory opaque reference for use in two independently ordered peer patches, without exposing the secret to Qwen |
| Kea DHCPv4/v6 | `opn_kea_list/get/add/patch/delete` (subnets, reservations, options, HA peers, IPv6 PD pools); `opn_kea_list_leases6`; `opn_kea_delete_lease` deletes runtime leases through the concrete `leases4`/`leases6` API controllers (no service restart or reconfigure) |
| radvd | `opn_radvd_list/get/add/patch/delete/toggle` |
| Unbound | `opn_unbound_list/get/add/patch/delete/toggle` (host overrides, forwards, aliases, ACLs, DNSBL) |
| Global settings | `opn_mvc_get_settings` and `opn_mvc_patch_settings` for Kea DHCPv4/v6, DDNS, control-agent, radvd, Unbound and WireGuard |
| Explicit apply | `opn_service_apply(site, service)` reconfigures only the selected service; **no CRUD operation applies automatically** |

**WireGuard enable/disable is idempotent:** OPNsense's toggle endpoint flips state rather than setting it to a desired value. The MCP helper reads the peer's current `enabled` field, then toggles only when a change is needed. It does not delete or modify other peers or instances and does not apply the pending configuration. As with other read-before-write operations, concurrent GUI changes outside MCP could race with this check.

**Status:** All endpoints and operations are source-reviewed against OPNsense Core 26.7. Full controller/plugin coverage and live-device behavior remain subject to validation before production deployment.

### HAProxy (8 tools)

HAProxy inspection and legacy administration tools (requires os-haproxy plugin). Writes are blocked for named targets.

| Tool | Description | Writes |
| --- | --- | --- |
| `opn_haproxy_status` | HAProxy service status and backend health | No |
| `opn_haproxy_search` | Search HAProxy resources by type. Params: `resource_type` (frontends/backends/servers/actions/acls/healthchecks/errorfiles/resolvers/mailers), `search`, `limit` | No |
| `opn_haproxy_get` | Get detailed configuration for a specific resource. Params: `resource_type`, `uuid` | No |
| `opn_haproxy_configtest` | Validate HAProxy configuration syntax before applying | No |
| `opn_haproxy_add` | Create a new HAProxy resource. Params: `resource_type`, `config` (dict of field values) | Yes |
| `opn_haproxy_update` | Update an existing HAProxy resource (partial updates). Params: `resource_type`, `uuid`, `config` | Yes |
| `opn_haproxy_delete` | Delete a HAProxy resource by UUID. Params: `resource_type`, `uuid` | Yes |
| `opn_reconfigure_haproxy` | Apply pending HAProxy configuration changes | Yes |

> **Note:** HAProxy changes do NOT use savepoint protection — they apply immediately on reconfigure. Always call `opn_haproxy_configtest` before `opn_reconfigure_haproxy`.

### Services (11 tools)

| Tool | Description | Writes |
| --- | --- | --- |
| `opn_list_acme_certs` | ACME/Let's Encrypt certificates and their status. Params: `search`, `limit` | No |
| `opn_list_cron_jobs` | Scheduled cron jobs. Params: `search`, `limit` | No |
| `opn_crowdsec_status` | CrowdSec security engine status and active decisions | No |
| `opn_crowdsec_alerts` | CrowdSec security alerts (detected threats). Params: `search`, `limit` | No |
| `opn_list_ddns_accounts` | Dynamic DNS accounts and their update status. Params: `search`, `limit` | No |
| `opn_add_ddns_account` | Create a new Dynamic DNS account. Params: `service`, `hostname`, `username`, `password`, `checkip`, `interface`, `description` | Yes |
| `opn_reconfigure_ddclient` | Apply pending Dynamic DNS configuration changes | Yes |
| `opn_update_ddns_account` | Update a Dynamic DNS account (password is write-only). Params: `uuid`, `service`, `hostname`, `username`, `password`, `checkip`, `interface`, `description`, `enabled` | Yes |
| `opn_delete_ddns_account` | Delete a Dynamic DNS account by UUID. Params: `uuid` | Yes |
| `opn_mdns_repeater_status` | mDNS Repeater status and configuration (enabled, interfaces, blocklist). Requires `os-mdns-repeater` plugin | No |
| `opn_configure_mdns_repeater` | Configure mDNS Repeater for cross-VLAN device discovery (HomeKit, Chromecast, AirPlay). Params: `enabled`, `interfaces` | Yes |

### Diagnostics (4 tools)

| Tool | Description |
| --- | --- |
| `opn_ping` | Ping a host from the firewall to test connectivity. Params: `host`, `count` (1-10, default 3) |
| `opn_traceroute` | Trace network path to a destination. Params: `host`, `protocol` (ICMP/UDP/TCP), `ip_version` (4/6) |
| `opn_dns_lookup` | DNS lookup from the firewall. Params: `hostname`, `server` (optional custom DNS server) |
| `opn_pf_states` | Query active PF state table. Params: `search`, `limit` (max 1000) |

### Security (2 tools)

| Tool | Description |
| --- | --- |
| `opn_security_audit` | **Heuristic configuration hardening review, NOT a CVE audit**: firmware status, firewall rules (MVC + legacy, port grouping, insecure protocols), NAT forwarding, DNS security (DNSSEC, DoT), system hardening (SSH, HTTPS, syslog), services, certificates (ACME + system + CAs), VPN (WireGuard config, IPsec, OpenVPN), HAProxy (headers, health checks), gateways. Findings tagged with PCI DSS v4.0, BSI IT-Grundschutz, NIST 800-41, CIS compliance references; these are recommendations, not independently proven exploits. |

| `opn_configuration_audit` | Clear alias for the existing heuristic `opn_security_audit`. For installed package vulnerabilities use `opn_firmware_cve_audit`. |

## Read-only policy and legacy write functions

In **named-target mode**, `OPNSENSE_MCP_READ_ONLY=true` (default) prevents all general configuration writes on every site. A separate global `OPNSENSE_MCP_MAINTENANCE_ENABLED=true` permits *only* snapshot creation, confirmed deletion of inactive snapshots, regular firmware update, major firmware upgrade and firmware reboot, all still requiring tool-specific guards and confirmation. The optional `OPNSENSE_<SITE>_READ_ONLY` setting overrides the global choice for one explicitly named target. For example, `OPNSENSE_LOCAL_READ_ONLY=false` permits write-classified operations *only on `local`* when the global setting is true. The user must deliberately opt into this risk; the MCP bearer token grants access to the entire server and is **not** a per-user authorization mechanism.

The API client explicitly classifies **operations**, not HTTP methods: a read or diagnostic operation can use GET or POST. A potentially mutating operation is denied before any network request in read-only mode, even when it uses GET. **Unknown operations are denied on all sites**, including those deliberately configured as writable. The complete reviewed operation catalogue and exceptions are described in [API operation policy](docs/api-operation-policy.md). Read-only classification includes limited diagnostics such as the firmware repository check, which refreshes probe metadata but does not install packages.

The firmware update check (`opn_check_firmware_updates`) is allowed without write permission: it refreshes metadata without installing packages. The five reviewed maintenance WRITE operations require either normal write access or the explicit `OPNSENSE_MCP_MAINTENANCE_ENABLED=true` opt-in; the latter never unlocks any other configuration changes.

Other write tools remain visible in the inherited tool catalog but are **not executable on read-only targets**. If a site is explicitly configured as writable, these tools become callable subject to the absolute endpoint blocklist, target API permissions, and individual tool checks; OPNsense 26.7+ has no automatic firewall rollback. Some state-changing diagnostics (such as job-based ping/traceroute) can also be denied by the central policy, until they have been individually reviewed.

For **legacy single-target stdio only**, the inherited `OPNSENSE_ALLOW_WRITES=true` option still exists. Do not enable this for an AI-connected production firewall. In OPNsense **26.7+**, the older savepoint/60-second rollback API was removed; potentially disruptive changes will not automatically revert.

Over HTTP, `opn_download_config` and `opn_get_config_section` return an error rather than returning arbitrary `config.xml` data. The summarized inventory tool `opn_scan_config` can still read the configuration internally.

## Security model

**Trust is a prerequisite, not a safeguard that can be added later.** This
server can administer network boundaries, including boundaries protecting its
own execution environment. No software-only control within that same trust
boundary can guarantee safety after a full compromise. Externally enforced
limits can reduce blast radius but cannot eliminate the need to trust the
administrator-facing component and its AI clients. **If you do not trust it,
do not use it.**

- **HTTP authentication:** FastMCP checks a mandatory bearer token. Clients knowing that token can potentially query **all** configured sites; individual client/site authorization has not been implemented.
- **Separate VM:** Enforce an **external** egress allowlist allowing only the selected OPNsense API IP/port pairs. Block unrestricted public Internet, other internal hosts, DNS and IPv6 paths. Never trust container-local firewall rules against malicious container code.
- **API least privilege:** Use dedicated OPNsense read-only API accounts with only the permissions required for the selected tools. OPNsense API privileges do not reliably distinguish GET from POST or harmless from mutating operations. The MCP policy adds operation-level control.
- **Output control:** FastMCP caps tool-response size (default 16 KiB); a middleware suppresses structured responses with common secret-shaped keys. These heuristics **do not prove that all secrets are removed**.
- **No direct SSH or shell:** Requests use the OPNsense REST API. The container is configured as non-root, with read-only root filesystem and dropped capabilities.
- **Update policy:** Current Compose explicitly permits Watchtower updates of moving :dev images. For controlled/audited rollouts, disable Watchtower on this container and pin a reviewed image version or digest. GHCR publication is independent of deployment.
- **Wire confidentiality:** The supplied HTTP example uses **unencrypted HTTP**, including for the bearer token. Restrict it to a trusted internal network or use TLS when required.
- **Secret exchange is a functional requirement, not universally forbidden:** See [Secret-handling boundaries](docs/secret-handling.md). Intentionally setting a DDNS password/token, provisioning a WireGuard peer on a device without MCP support (e.g. FritzBox or UniFi), changing a password or requesting a newly created API credential may require handling secret material. These operations are not inherently suspicious; the user must explicitly authorize the sensitive workflow and accept exposure to the AI client and its transport. The default output guard still prevents accidental secret-field disclosure. The current API does **not** provide a generic authorized secret-reveal tool; do not mistake documentation for an implemented capability.

This implementation is **not certified as exfiltration-proof or comprehensively secret-safe**. An external firewall boundary and least-privilege API accounts remain mandatory before using real credentials.

## IPv6 and compatibility notes

The server can inspect IPv6 interface information, NDP, routes, gateway status, VPN state, firewall rules, DNS, DHCP and HAProxy. It does not provide comprehensive native administration of IPv6 prefix delegation, `radvd`, Kea DHCPv6, or the legacy GUI's firewall rule format. Some plugin-specific read tools can expose unexpected fields and require validation before sensitive use.

The upstream server supports OPNsense 24.7+ and automatically chooses camelCase (older API) or snake_case (25.7+) endpoint variants. **This fork has not yet been validated with live OPNsense 26.7+ devices.**

## Troubleshooting

| Symptom | Likely cause / check |
| --- | --- |
| Container stays `unhealthy` and MCP port is closed | Configuration failed preflight. Check the single `CONFIGURATION ERROR` line in Portainer logs, correct the named Compose variable, and **redeploy**. With `OPNSENSE_MCP_CONFIG_ERROR_HOLD=true`, the container deliberately stays alive to prevent `restart: unless-stopped` loops. |
| HTTP 401 from `/mcp` | Missing or incorrect MCP bearer token, **not** an OPNsense API error. |
| TCP connection refused | Wrong VM hostname/port, Docker port mapping, or VM firewall. |
| OPNsense API timeout/401/403 | Check selected `site`, URL/port, TLS, outbound firewall and API privileges. |
| `site is required` | More than one named target exists; supply the site alias in the tool call. |
| Write operation denied | Expected when global or site read-only is true. `OPNSENSE_ALLOW_WRITES` does not control named targets. |
| Raw `config.xml` denied | Expected for HTTP mode. Use inventory and dedicated inspection tools. |
| Tool output suppressed/truncated | A sensitive field name or size limit was encountered; narrow the query or limit. |
| Classic or automatic firewall rules appear in search but cannot be edited | On OPNsense 26.7, search merges non-MVC rules into the view; use editable MVC object UUIDs for changes. |

A Docker TCP healthcheck proves only that the listener is reachable, not that OPNsense API calls or secret filtering work.

## Development

```bash
git clone https://github.com/meyergru/opnsense-mcp-server.git
cd opnsense-mcp-server
python -m pip install -e ".[dev]"

pytest -v
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/
```

See [OPNsense Core 26.7 API coverage and remaining gaps](docs/core-api-coverage-26.7.md), [multi-target details](docs/multi-target.md), [HTTP/Portainer deployment](docs/http-compose.md) and [CI](.github/workflows/ci.yml). CI builds the Docker image and checks the HTTP authentication handshake with no live firewall connection.

## Upstream and license

This repository originated as a fork of [lucamarien/opnsense-mcp-server](https://github.com/lucamarien/opnsense-mcp-server). Original copyright notices are retained. Licensed under **MIT**; see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).


## Optional internal CA and safe tool audit (next release)

Mount your trusted CA PEM read-only from the Docker host and set the corresponding
container path; do not modify the image or run `update-ca-certificates`:

```yaml
services:
  opnsense-mcp:
    environment:
      OPNSENSE_MCP_ADDITIONAL_CA_FILE: "/etc/mcp/ca.crt"
      OPNSENSE_MCP_LOG_LEVEL: "INFO"
      OPNSENSE_MCP_LOG_TOOL_CALLS: "all" # none | errors | all
      OPNSENSE_LOCAL_VERIFY_SSL: "true"
    volumes:
      - /YOUR/HOST/PATH/internal-ca.crt:/etc/mcp/ca.crt:ro
```

The optional CA is appended to the system trust roots. Using `VERIFY_SSL=false`
intentionally disables certificate verification even with a configured CA.
A startup `READY` line confirms that the server's targets were initialized.
Tool audit messages report **only** the tool name, validated site alias,
result category and duration. They never include API credentials, arguments,
API responses or Python exception text. Error reporting does not override
existing MCP exception masking, tool schemas, or server read-only policy.

## Actionable TLS and transport errors (0.8.2)

Errors from OPNsense version detection and API calls are classified as
`tls_hostname_mismatch`, `tls_untrusted_ca`, `tls_certificate_expired`,
`tls_certificate_invalid`, `connect_timeout`, `read_timeout`,
`authentication_failed`, `permission_denied` or other bounded categories.

The MCP caller receives `isError=true` and a structured `error.type`,
`error.message`, `error.http_status` result. Neither exception strings,
server URLs, credentials nor Python tracebacks are forwarded. Known OPNsense
API failures no longer generate raw FastMCP exception traces in normal Docker
logs; tool-audit records remain separately configurable.

This feature requires the manually published `0.8.2` image. The checked-in
Compose template deliberately retains its older pin until you explicitly
change the tag in Portainer.

## MCP consumer contract: identifiers and states (0.8.11)

Every consumer must get identifiers from real MCP tool outputs, not guess a
display label or depend on the underlying OPNsense API's conventions.

| Next argument | Exact source | Important distinction |
| --- | --- | --- |
| `site` | `opn_list_targets().sites[]` | MCP alias, not PVE site, hostname or URL |
| Kea `uuid`, `resource` | `opn_kea_list(resource).rows[].uuid`, repeat same `resource` | Object UUID is not MAC/IP or live DHCP lease ID |
| Unbound `uuid`, `resource` | `opn_unbound_list(resource).rows[].uuid`, repeat `resource` | Object ID is not DNS hostname |
| Firewall `uuid`, `kind` | `opn_firewall_list_objects(kind).rows[].uuid`, repeat `kind` | Legacy/automatic rule rows are not editable |
| ZFS snapshot `uuid` | Exact `rows[].uuid` from `opn_list_snapshots` on the same site | Not the snapshot name, not a PVE QEMU snapshot |
| WireGuard `psk_ref` | `opn_wireguard_generate_psk().psk_ref` | Opaque reference expires in 1800 seconds |

MVC get tools return the installed version's model fields; callers must
reuse exact field names when staging patches. Kea, radvd, Unbound and
WireGuard changes are staged and require a separate, explicit
`opn_service_apply`. The presence of a configured entry does not prove
that its service provides DHCP, DNS or RA on the intended interface.
Kea reservations and Kea live leases are separate resources.

Firmware has THREE independent status concepts:
`opn_check_firmware_updates().status` is repository availability
(`none`, `update`, `upgrade`); `opn_firmware_update_running().status`
reports the backend lock (`ready` free / `busy` held on 26.7);
`opn_firmware_update_progress().status` is existing job progress
(`running`, `done`, `reboot`, `error`). The backend state `ready`
does not mean an update is running, nor does `done` verify that the
target version is installed. Writes remain permission/confirmation
gated, and successful installation requires version verification.

`opn_create_snapshot` is an **OPNsense ZFS boot environment**, not a
Proxmox QEMU disk/config snapshot. Creating a ZFS boot environment
does not automatically activate it or perform a rollback.
