# Changelog

All notable changes to this project will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

## [0.8.13] - 2026-12-20

### OPNsense ZFS snapshot deletion

- Add `opn_delete_snapshot` for one inactive boot environment. Select `rows[].uuid` from `opn_list_snapshots` on the same site and pass `confirm=true`.
- **Permission change.** Sites with general writes or the existing global `OPNSENSE_MCP_MAINTENANCE_ENABLED=true` opt-in can now delete snapshots. Both permissions remain off by default.
- Check ZFS support, the full snapshot list, UUID uniqueness and `active="-"` immediately before sending the request. The server never retries a deletion automatically. Verify the resulting state with `opn_list_snapshots`.

## [0.8.12] - 2026-12-04

### Result integrity
- Add read completeness metadata without inferring absence from permission-scoped collections.
- Track reviewed mutation dispatch per MCP call; distinguish blocked, noop, accepted and unknown.
- Firmware monitoring does not claim successful completion from the shared backend log.
- Preserve existing fields, write policy and workflow preconditions; never blindly retry unknown writes.
- Recognize typed transport failures as temporary firmware monitoring outages.

## [0.8.11] - 2026-11-19

### MCP consumer interface contracts
- Declare the precise source-field provenance and selector reuse for Kea,
  Unbound, Firewall 26.7, snapshots and WireGuard PSK references in tools.
- Distinguish repository update availability, firmware backend lock and
  existing job progress; distinguish OPNsense ZFS and PVE QEMU snapshots.
- Add regression tests that inspect the actual MCP tool descriptions.
- Correct package metadata URLs to this fork; all permissions and
  operational behavior remain unchanged.

## [0.8.10] - 2026-11-18

### Firmware safety
- Fix the firmware lock preflight: upstream OPNsense 26.7 `firmware.running`
  returns `ready` when no firmware job holds the lock and `busy` otherwise.
- Accept confirmed `ready` for update, major-upgrade and explicit firmware
  reboot without broadening acceptance of unknown or busy states.
- Add regression tests covering real upstream statuses, older zero flags and
  protection against unrecognized statuses.
- No automatic installation or reboot; all existing authorization and
  confirm=true gates remain in effect.

## [0.8.9] - 2026-11-17

### Dependencies
- Allow FastMCP >=4.1,<5, including the latest 4.2.x minor updates.
- Rebuild and publish the complete multiarch images and rolling :dev tag.
- Retain existing MCP tool behavior and permission gates.

## [0.8.8] - 2026-11-17

### Dependencies and images
- Accept compatible FastMCP 4.1.x patch releases instead of pinning 4.1.6.
- Upgrade pip in both Docker build and runtime stages.
- Rebuild and publish versioned 0.8.8, commit-specific, and rolling `:dev` images.
- Preserve current MCP tool semantics and independent write authorization.

## [0.8.7] - 2026-11-17

### MCP tool contract and diagnostics
- Make the `site` argument of `opn_mcp_info` **required and nonempty**
  in the MCP tool input schema. Agents must call `opn_list_targets` and
  pass a real target alias instead of calling the tool with an ambiguous default.
- Document the six return fields and their semantics, especially that
  `maintenance_mode` is independent of `write_mode`, the reported
  firmware/API details are cached state, and `savepoint_support` refers
  to firewall rule rollback, not ZFS snapshots.
- Audit all 150 site-bound MCP tools and document every input parameter
  in a machine-readable Google-style `Args:` section. FastMCP propagates
  these descriptions into the tools exposed to OpenWebUI and Qwen.
- Describe exact search/pagination caps (mostly 500, PF states 1000),
  required object identifiers, and explicit mutation prerequisites instead
  of relying on the model to discover them from failed calls.
- Publish the firmware/audit polling limits (1..3 checks and 1..3 seconds)
  as both parameter help and Pydantic JSON-Schema min/max constraints.
- Add a catalog-wide regression test for every parameter description and
  required/optional flag, plus explicit MCP-schema bounds assertions.
- Do not change firmware, API authorization or runtime write policy.

### Release safety
- The published v0.8.6 image remains unchanged. Publication of v0.8.7
  and moving the `:dev` image alias require explicit manual approval.

## [0.8.6] - 2026-11-17

### Maintenance authorization
- Add `OPNSENSE_MCP_MAINTENANCE_ENABLED` (default `false`), an explicit
  central exception to read-only for only four reviewed POST operations:
  `snapshots.add`, `firmware.update`, `firmware.upgrade`, `firmware.reboot`.
- Keep all unrelated write operations denied while `OPNSENSE_MCP_READ_ONLY=true`.
  This global maintenance flag enables the four operations on all named sites;
  enabling it does not distinguish individual MCP users.

### Firmware and reboot tools
- Allow regular firmware updates even when the fresh status indicates reboot.
- Introduce `opn_start_firmware_upgrade` for major upgrades and
  `opn_reboot` for explicit reboot after the firmware backend reports a
  reboot marker.
- Require `confirm=true`, a confirmed idle firmware backend and a fresh
  matching update/upgrade status before starting installation.
- Preserve bounded read-only monitoring, no automatic retries, and
  separate verification of installed version and remaining updates.

### Release safety
- No Proxmox code, deployed Portainer stack, or firewall configuration changed.
- The example Compose remains pinned to previously published 0.8.5; publish
  0.8.6 manually after review and CI, then explicitly opt in to maintenance.

## [0.8.5] - 2026-11-13

### Security
- Harden optional legacy stdio configuration XML export redaction:
  sensitive XML attributes and namespaced elements are now identified.
- Include less obvious OPNsense credential fields identified in earlier
  standalone config.xml anonymization work, including `HeaderValue`,
  `p12file`, `cert_private`, `userkey`, and `tls_key`.
- Redact common Authorization/Cookie HTTP header name/value encodings while
  retaining unrelated operational headers.

### Configuration
- Use the consistent global setting `OPNSENSE_MCP_ALLOW_SENSITIVE`
  (default `false`) for legacy stdio unredacted configuration access.
- Document the disabled-by-default setting in the Portainer Compose and
  README examples.

### Tests and scope
- Add regression tests for credential fields, XML namespaces, attributes,
  and HTTP header encodings.
- Keep the HTTP-MCP prohibition on raw XML/section exports and the
  existing read-only policy unchanged.
- Preserve operational hostnames, IPs, MACs and other topology metadata:
  MCP credential redaction is not standalone backup anonymization.

## [0.8.4] - 2026-11-13

### Security

- Refuse to return configuration XML if it cannot be parsed and redacted.
- Expand sensitive configuration redaction across XML exports and structured
  sections, including nested secret containers.
- Require the explicit `OPNSENSE_ALLOW_SENSITIVE=true` setting before either
  configuration tool returns unredacted data.

### Fixed

- Reject tab characters in diagnostic hostnames.

### Release safety

- GHCR publication remains a manual action; deploying the published tag is
  still an explicit operator decision.

## [0.8.3] - 2026-11-07

### Added

- Native firmware integrity/dependency audit tools
  `opn_firmware_health_audit` and `opn_firmware_health_audit_result`,
  using the upstream /api/core/firmware/health endpoint.
- Bounded, per-site, correlation-checked progress reads. Fresh health
  marker and completion are required to avoid treating stale global logs
  as results. Firmware audits cannot overlap through the MCP client.

### Clarified

- VuXML CVE findings identify *installed package/version* advisory matches;
  they are not evidence of enabled, used or reachable vulnerable code.
  Distinguish e.g. a MySQL client library from a running MySQL server, while
  noting that client components can have vulnerabilities themselves.
- Firmware health audit examines file integrity and dependencies, NOT CVEs
  or complete operational health. No automated repairs or upgrades.
- The health POST is explicitly classified as a bounded diagnostic,
  based on the upstream health.sh script using `pkg check -dan/-sa`.

### Release safety

- Existing read-only protections remain in force; API secrets are unchanged.
- Release is a new pinned GHCR tag, not an automatic Portainer rollout.

## [0.8.2] - 2026-11-05

### Fixed

- Stop swallowing underlying TLS validation failures during automatic
  OPNsense firmware-version detection and ordinary API requests.
- Distinguish hostname/certificate mismatches, expired certificates,
  untrusted CA chains, connection/read timeouts and failed API credentials.
- Deliver sanitized, structured `isError=true` MCP tool results with stable
  error types and safe messages instead of opaque framework errors.
- Prevent FastMCP's raw traceback logs for expected OPNsense API failures,
  without suppressing unexpected programming errors.

### Security and operations

- Never return raw upstream exception text, full URLs, response bodies,
  API credentials or tracebacks to MCP clients.
- Add regression coverage for SSL/TLS classification, FastMCP error-result
  serialization, audit safety and traceback suppression.
- The published 0.8.1 image remains unchanged; 0.8.2 publication is manual
  and does not automatically deploy a container.

## [0.8.1] - 2026-11-05

### Added

- Optional `OPNSENSE_MCP_ADDITIONAL_CA_FILE` to trust a read-only-mounted
  internal CA in addition to the container's standard CA certificates.
- Configurable `OPNSENSE_MCP_LOG_LEVEL` and
  `OPNSENSE_MCP_LOG_TOOL_CALLS=none|errors|all` controls.
- Startup `READY` log entry after successful target initialization.

### Security and operations

- Tool audit records tool name, validated site alias, outcome and duration,
  but deliberately excludes tool parameters, response contents and exception
  messages containing possibly sensitive data.
- Optional CA file is validated at startup, and unreadable/malformed mounts
  are rejected before the server begins accepting requests.
- No automatic deployment; existing Portainer stacks remain pinned to 0.8.0
  until the 0.8.1 GHCR image is published and explicitly selected.

## [0.8.0] - 2026-11-05

First explicitly versioned pre-1.0 release of this multi-target OPNsense MCP fork.

### Added

- Native authenticated Streamable HTTP transport and named OPNsense targets with
  independent credentials, operation policies, connections and caches.
- Expanded reviewed MCP tooling for OPNsense 26.7 firewall MVC, Kea DHCPv4/v6,
  radvd, Unbound, WireGuard and supporting diagnostics.
- Read-only-by-default operation classification, fail-closed unknown endpoints,
  credential-field output filtering and Docker deployment hardening.
- Clear agent-facing resource enums, backend-selection guidance and a documented
  trust model: **if you do not trust this firewall-control MCP server, do not use it**.
- Documentation for intentional secret provisioning versus accidental disclosure,
  including DDNS inputs and WireGuard peers without an MCP-managed counterpart.

### Fixed

- MCP tool-result compatibility, parameter descriptions and backend ambiguity.
- Version-specific firewall savepoint behavior and WireGuard object patch semantics.
- API path suffix validation to block traversal and URL metacharacters while
  preserving valid UUID, address and composite selectors; regression coverage added.

### Release and deployment notes

- This is a **pre-1.0** release, not a claim of exhaustive OPNsense API coverage
  or security certification.
- CI covers unit tests, lint, type checking, dependency/security checks and
  authenticated Docker smoke tests. It does **not** certify live production
  firewall behavior, third-party dependencies or prompt-injection resistance.
- Reviewed production deployments should use the immutable-in-practice
  commit-specific image tag or published digest. Publishing does not automatically
  redeploy an existing Portainer stack.

## [0.4.1] - 2026-08-19

### Added

- `opn_mcp_info` reports `savepoint_support` (`true`/`false`/`null` when unprobed), so
  rollback availability can be checked before the first write instead of being discovered
  from the result of one.

### Fixed

- **Firewall:** all savepoint-protected write tools failed with `Endpoint not found` on
  OPNsense 26.7+. Upstream removed the filter savepoint/rollback actions in core commit
  `17b8461` and the re-added `applyAction()` no longer accepts a revision parameter, so
  `firewall/filter/savepoint` and `firewall/filter/cancelRollback` are gone. This broke
  `opn_add_firewall_rule`, `opn_update_firewall_rule`, `opn_delete_firewall_rule`,
  `opn_toggle_firewall_rule`, `opn_add_nat_rule`, `opn_update_nat_rule`,
  `opn_delete_nat_rule`, `opn_delete_firewall_category`, `opn_set_rule_categories`,
  `opn_add_icmpv6_rules` and `opn_confirm_changes` — the savepoint call aborted every
  write before it reached the actual endpoint.

### Changed

- `SavepointManager` probes the savepoint API once per session and degrades to
  direct-apply mode when it is absent: `create()` returns an empty revision, `apply()`
  is sent without the revision suffix, and `opn_confirm_changes` returns
  `not_applicable`. Detection is a runtime endpoint probe rather than a version gate;
  the detected version only corroborates a 404 whose error body is localised.
- Tool docstrings and result messages no longer promise a 60-second auto-revert
  unconditionally. **On OPNsense 26.7+ firewall changes apply immediately and are not
  rolled back automatically** — take a config backup before write operations.
- Degrade detection requires OPNsense's own "endpoint does not exist" answer: a bare HTTP
  404 from a reverse proxy or WAF no longer strips the rollback net, and once savepoints
  are proven to work in a session a later failure raises instead of silently downgrading.
  `opn_confirm_changes` therefore never reports `not_applicable` while a rollback timer
  from this session may still be armed.
- `opn_add_icmpv6_rules` no longer claims changes were applied when every rule creation
  failed and `apply()` was skipped.

## [0.4.0] - 2026-03-27

### Added

- **Firewall:** 6 new CRUD tools for full alias and rule lifecycle management:
  - `opn_update_alias` — update alias name, content, type, or description (read-modify-write)
  - `opn_delete_alias` — delete an alias by UUID
  - `opn_toggle_alias` — toggle alias enabled/disabled state
  - `opn_update_firewall_rule` — update any field on a filter rule (savepoint-protected)
  - `opn_update_nat_rule` — update a NAT port forwarding rule (savepoint-protected)
  - `opn_delete_nat_rule` — delete a NAT port forwarding rule (savepoint-protected)
- **DNS:** 2 new tools completing DNS override lifecycle:
  - `opn_update_dns_override` — update hostname, domain, server, or description
  - `opn_delete_dns_override` — delete a DNS host override
- **DHCP:** 2 new tools completing dnsmasq range lifecycle:
  - `opn_update_dnsmasq_range` — update range addresses, lease time, or RA config
  - `opn_delete_dnsmasq_range` — delete a DHCP range
- **Services:** 2 new tools completing DDNS account lifecycle:
  - `opn_update_ddns_account` — update DDNS account settings (password write-only)
  - `opn_delete_ddns_account` — delete a DDNS account
- 10 new API endpoint registrations with dual camelCase/snake_case support

## [0.3.5] - 2026-03-25

### Added

- **System:** `opn_mcp_info` — query MCP server version, write mode, detected OPNsense version, and API style
- **System:** MCP server version now included in protocol-level `initialize` handshake via FastMCP
- **DNS:** `opn_update_dnsbl` — reload DNSBL blocklist files and restart Unbound without config changes (manual recovery tool)

### Fixed

- **DNS:** DNSBL tools (`opn_set_dnsbl`, `opn_add_dnsbl_allowlist`, `opn_remove_dnsbl_allowlist`) now restart Unbound after regenerating blocklist files, flushing DNS cache so changes take effect immediately. Previously, old cached `0.0.0.0` entries (TTL 72000s) persisted and toggling DNSBL off→on left lists unloaded.

### Changed

- **DNS:** DNSBL tool response format changed from `{"applied": "OK"}` to `{"dnsbl_status": "OK", "service_status": "ok"}` for clearer status reporting

## [0.3.4] - 2026-03-24

### Added

- **DNS:** 5 new DNSBL (DNS Blocklist) management tools:
  - `opn_list_dnsbl` — list blocklist configurations with providers and status
  - `opn_get_dnsbl` — get full blocklist config by UUID (providers, allowlists, settings)
  - `opn_set_dnsbl` — update blocklist settings (read-modify-write, preserves unmodified fields)
  - `opn_add_dnsbl_allowlist` — add domains to allowlist without overwriting existing entries
  - `opn_remove_dnsbl_allowlist` — remove domains from allowlist
- **DNS:** 8 new API endpoints registered for Unbound DNSBL operations
- **Integration tests:** DNSBL read-only tests in live test suite, plus dedicated write round-trip test

### Changed

- **CI:** Updated GitHub Actions to Node.js 24-compatible versions (checkout v5, setup-python v6, docker/login-action v4, docker/build-push-action v7)
- **Docs:** Replaced arbitrary tool count cap with quality guidelines (no overlapping tools, clear naming)

## [0.3.3] - 2026-03-23

### Added

- **Firewall:** `opn_add_firewall_rule` now supports 8 additional parameters:
  - `destination_not` — invert destination match (e.g. `!Private_Networks` for internet-only rules)
  - `sequence` — control rule ordering within priority groups
  - `source_not` — invert source match
  - `categories` — assign category UUIDs at creation time (saves extra API roundtrip)
  - `source_port` — source port filtering
  - `log` — per-rule logging toggle
  - `gateway` — policy-based routing via specific gateway
  - `quick` — now configurable (was hardcoded to True); set False for last-match-wins logic

## [0.3.2] - 2026-03-17

### Fixed

- **Diagnostics:** `opn_dns_lookup` now sends correct API payload (`dns.settings.hostname` instead of `dns.hostname`) — lookups were silently failing with validation error
- **VPN:** `opn_ipsec_status` now uses POST for `searchPhase1`/`searchPhase2` endpoints — GET was returning empty or failed responses
- **VPN:** `opn_openvpn_status` now uses POST with pagination for all three search endpoints (instances, sessions, routes)
- **Services:** `opn_crowdsec_status` now uses POST for decisions/alerts search — consistent with `opn_crowdsec_alerts`

### Security

- **Diagnostics:** Expanded hostname validation to reject additional shell metacharacters (`(`, `)`, `{`, `}`, `<`, `>`, `'`, `"`, `\`, space)
- **Diagnostics:** `opn_dns_lookup` now validates the `server` parameter against the same injection rules as `hostname`

### Changed

- **Firewall:** `opn_firewall_log` now supports client-side filtering via `source_ip`, `destination_ip`, `action`, `interface`, and `limit` parameters — reduces context window size when investigating specific devices

## [0.3.1] - 2026-02-25

Packaging readiness and documentation sync.

### Fixed

- Version numbers synced across pyproject.toml, \_\_init\_\_.py, and CHANGELOG (was stuck at 0.1.0)
- README updated to document all 60 tools (was 57 — missing firewall categories, ICMPv6 rules, NDP table, IPv6 status)
- Narrowed broad `except Exception` to specific exceptions in `opn_ipv6_status`

### Added

- CLI entry point: `opnsense-mcp` command available after `pip install`
- `__main__.py` for `python -m opnsense_mcp` support
- PEP 561 `py.typed` marker for downstream type checking
- Test registration updated to cover all 60 tools

## [0.3.0] - 2026-02-22

Comprehensive security audit overhaul — from 4 surface-level checks to 11 in-depth security areas with compliance framework tagging.

### Changed

- **Security:** `opn_security_audit` completely rewritten with 11 audit sections (was 4):
  - **Firewall rules:** Paginated analysis (no more 500-row cap), MVC + legacy config.xml rules, broad source/destination detection, port grouping best practices (SSH isolation, mixed service detection), management port exposure on WAN, insecure protocol detection (FTP, Telnet, plaintext SMTP/POP3/IMAP/LDAP, rsh/rlogin)
  - **NAT port forwarding:** Dangerous port exposure, unrestricted sources, UDP amplification risk, insecure protocol forwarding
  - **DNS security:** DNSSEC validation, DNS-over-TLS forwarding, resolver identity/version hiding
  - **System hardening:** Web GUI HTTPS enforcement, SSH root login/password auth/default port, remote syslog configuration
  - **Services:** Expanded critical service list (7 services, was 4), CrowdSec plugin detection
  - **Certificates:** ACME + system certificate store + CA certificates (not just ACME)
  - **VPN security:** WireGuard config audit with stale peer detection, IPsec status, OpenVPN instances
  - **HAProxy security:** HTTP frontend detection, HTTPS redirect checks, backend health checks, security header audit (HSTS, X-Frame-Options, X-Content-Type-Options)
  - **Gateway health:** Down/offline detection, packet loss >5%, latency >100ms
  - **Compliance tagging:** Every finding tagged with applicable PCI DSS v4.0, BSI IT-Grundschutz, NIST SP 800-41, and CIS Benchmark controls. Manual review items listed separately.

### Added

- 6 new read-only API endpoint registrations: WireGuard server/client search, HAProxy frontend/backend/server/action search
- `_fetch_all_pages` pagination helper for unbounded rule analysis
- Port parsing, classification, and insecure protocol detection helpers
- 97 security tests (was 18)

## [0.2.0] - 2026-02-22

Expands from 35 to 41 tools with NAT port forwarding, full VPN coverage, DNS write operations, and static route visibility.

### Added

- **Firewall:** `opn_list_nat_rules` — list NAT port forwarding (DNAT) rules with search/pagination
- **Firewall:** `opn_add_nat_rule` — create NAT port forwarding rules with savepoint protection
- **VPN:** `opn_ipsec_status` — IPsec tunnel status (IKE Phase 1 + ESP/AH Phase 2)
- **VPN:** `opn_openvpn_status` — OpenVPN instances, sessions, and routes
- **DNS:** `opn_add_dns_override` — add Unbound host overrides (A/AAAA) with auto-reconfigure and input validation
- **Network:** `opn_list_static_routes` — list configured static routes with search/pagination
- 11 new API endpoint registrations with dual camelCase/snake_case support
- DNS input validation (hostname, domain, IP address regex)
- NAT protocol validation (TCP, UDP, TCP/UDP)

## [0.1.0] - 2026-02-21

Initial release with 35 tools across 9 domains.

### Added

#### Phase 1: Foundation

- Core infrastructure: config loading, API client with HTTP Basic Auth, SSL verification, 30s timeout
- OPNsense version auto-detection (camelCase for pre-25.7, snake_case for 25.7+)
- Dual endpoint registry supporting both API naming conventions
- Endpoint blocklist: `halt`, `reboot`, `poweroff`, `firmware update/upgrade` are permanently blocked
- FastMCP server with STDIO transport
- 16 read-only tools:
  - **System:** `opn_system_status`, `opn_list_services`, `opn_gateway_status`
  - **Network:** `opn_interface_stats`, `opn_arp_table`
  - **Firewall:** `opn_list_firewall_rules`, `opn_list_firewall_aliases`, `opn_firewall_log`
  - **DNS:** `opn_list_dns_overrides`, `opn_list_dns_forwards`, `opn_dns_stats`
  - **DHCP:** `opn_list_dhcp_leases`
  - **VPN:** `opn_wireguard_status`
  - **Services:** `opn_haproxy_status`, `opn_list_acme_certs`, `opn_list_cron_jobs`

#### Phase 2: Write Operations

- SavepointManager for safe firewall modifications with 60-second auto-rollback
- Write guard requiring `OPNSENSE_ALLOW_WRITES=true` environment variable
- 8 write tools:
  - **Firewall:** `opn_confirm_changes`, `opn_toggle_firewall_rule`, `opn_add_firewall_rule`, `opn_delete_firewall_rule`, `opn_add_alias`
  - **DNS:** `opn_reconfigure_unbound`
  - **Services:** `opn_reconfigure_haproxy`

#### Phase 3: Advanced Features

- **Security:** `opn_security_audit` — comprehensive firewall audit (firmware, permissive rules, disabled rules, critical services, ACME certificates)
- **Config:** `opn_download_config` — download `config.xml` with XML-aware sensitive data stripping (passwords, keys, secrets redacted by default)
- **Config:** `opn_scan_config` — session-cached full configuration scan with runtime inventory
- **Config:** `opn_get_config_section` — retrieve individual config sections as structured JSON
- **Diagnostics:** `opn_ping` (async job-based with guaranteed cleanup), `opn_traceroute`, `opn_dns_lookup`, `opn_pf_states`
- **DHCP:** `opn_list_kea_leases` — Kea DHCP server leases
- **DHCP:** `opn_list_dnsmasq_leases` — dnsmasq DNS/DHCP server leases
- **Services:** `opn_crowdsec_status`, `opn_crowdsec_alerts` — CrowdSec security engine status and alerts
- ConfigCache system for session-scoped config caching with automatic invalidation on writes
- Hostname input validation against shell metacharacter injection
- `get_text()` API client method for non-JSON responses (XML config backup)

### Security

- Bandit security scanning via Ruff (S105/S106/S107 for hardcoded credentials, S501 for SSL verification)
- Strict mypy type checking
- All tests use mocked API — no real OPNsense credentials in test suite
- 242 tests with full coverage of security-critical paths
