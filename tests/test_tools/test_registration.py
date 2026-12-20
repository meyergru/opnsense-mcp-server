"""Tests for tool registration on the MCP server."""

from __future__ import annotations


class TestToolRegistration:
    """Verify all tools are registered correctly."""

    async def test_all_expected_tools_registered(self):
        from opnsense_mcp.server import mcp

        tools = await mcp.list_tools()
        tool_names = {t.name for t in tools}
        expected = {
            # System
            "opn_system_status",
            "opn_check_firmware_updates",
            "opn_snapshot_supported",
            "opn_list_snapshots",
            "opn_get_snapshot",
            "opn_create_snapshot",
            "opn_delete_snapshot",
            "opn_firmware_update_running",
            "opn_firmware_update_progress",
            "opn_monitor_firmware_update",
            "opn_start_firmware_update",
            "opn_start_firmware_upgrade",
            "opn_reboot",
            "opn_list_targets",
            "opn_list_services",
            "opn_gateway_status",
            "opn_download_config",
            "opn_scan_config",
            "opn_get_config_section",
            "opn_mcp_info",
            # Network
            "opn_interface_stats",
            "opn_arp_table",
            "opn_ndp_table",
            "opn_ipv6_status",
            "opn_list_static_routes",
            # Firewall
            "opn_list_firewall_rules",
            "opn_list_firewall_aliases",
            "opn_firewall_log",
            "opn_firewall_list_objects",
            "opn_firewall_get_object",
            "opn_firewall_create_object",
            "opn_firewall_patch_object",
            "opn_firewall_delete_object",
            "opn_firewall_set_enabled",
            "opn_firewall_set_logging",
            "opn_firewall_move_rule",
            "opn_firewall_apply_changes",
            "opn_firewall_get_source_nat_settings",
            "opn_firewall_patch_source_nat_settings",
            "opn_firewall_get_rule_stats",
            "opn_firewall_get_interface_options",
            "opn_firewall_alias_references",
            "opn_firewall_list_alias_table",
            "opn_firewall_legacy_rule_counts",
            "opn_firewall_reconfigure_aliases",
            "opn_firewall_reconfigure_groups",
            "opn_confirm_changes",
            "opn_toggle_firewall_rule",
            "opn_add_firewall_rule",
            "opn_delete_firewall_rule",
            "opn_add_alias",
            "opn_list_nat_rules",
            "opn_add_nat_rule",
            "opn_list_firewall_categories",
            "opn_add_firewall_category",
            "opn_delete_firewall_category",
            "opn_set_rule_categories",
            "opn_add_icmpv6_rules",
            "opn_update_alias",
            "opn_delete_alias",
            "opn_toggle_alias",
            "opn_update_firewall_rule",
            "opn_update_nat_rule",
            "opn_delete_nat_rule",
            # DNS
            "opn_list_dns_overrides",
            "opn_list_dns_forwards",
            "opn_dns_stats",
            "opn_reconfigure_unbound",
            "opn_add_dns_override",
            "opn_update_dns_override",
            "opn_delete_dns_override",
            # DNSBL
            "opn_list_dnsbl",
            "opn_get_dnsbl",
            "opn_set_dnsbl",
            "opn_add_dnsbl_allowlist",
            "opn_remove_dnsbl_allowlist",
            "opn_update_dnsbl",
            # DHCP
            "opn_list_dhcp_leases",
            "opn_list_kea_leases",
            "opn_list_dnsmasq_leases",
            "opn_list_dnsmasq_ranges",
            "opn_add_dnsmasq_range",
            "opn_reconfigure_dnsmasq",
            "opn_update_dnsmasq_range",
            "opn_delete_dnsmasq_range",
            # VPN
            "opn_wireguard_status",
            "opn_ipsec_status",
            "opn_openvpn_status",
            # MVC managed WireGuard / Kea / radvd / Unbound
            "opn_wireguard_generate_psk",
            "opn_wireguard_list_peers",
            "opn_wireguard_get_peer",
            "opn_wireguard_add_peer",
            "opn_wireguard_patch_peer",
            "opn_wireguard_delete_peer",
            "opn_wireguard_toggle_peer",
            "opn_wireguard_toggle_instance",
            "opn_wireguard_list_instances",
            "opn_wireguard_get_instance",
            "opn_wireguard_patch_instance",
            "opn_wireguard_add_instance",
            "opn_wireguard_delete_instance",
            "opn_kea_list",
            "opn_kea_get",
            "opn_kea_add",
            "opn_kea_patch",
            "opn_kea_delete",
            "opn_radvd_list",
            "opn_radvd_get",
            "opn_radvd_add",
            "opn_radvd_patch",
            "opn_radvd_delete",
            "opn_radvd_toggle",
            "opn_unbound_list",
            "opn_unbound_get",
            "opn_unbound_add",
            "opn_unbound_patch",
            "opn_unbound_delete",
            "opn_unbound_toggle",
            "opn_service_apply",
            "opn_kea_list_leases6",
            "opn_kea_delete_lease",
            "opn_mvc_get_settings",
            "opn_mvc_patch_settings",
            # HAProxy
            "opn_haproxy_status",
            "opn_reconfigure_haproxy",
            "opn_haproxy_search",
            "opn_haproxy_get",
            "opn_haproxy_add",
            "opn_haproxy_update",
            "opn_haproxy_delete",
            "opn_haproxy_configtest",
            # Services
            "opn_list_acme_certs",
            "opn_list_cron_jobs",
            "opn_crowdsec_status",
            "opn_crowdsec_alerts",
            "opn_list_ddns_accounts",
            "opn_add_ddns_account",
            "opn_reconfigure_ddclient",
            "opn_update_ddns_account",
            "opn_delete_ddns_account",
            "opn_mdns_repeater_status",
            "opn_configure_mdns_repeater",
            # Security
            "opn_security_audit",
            "opn_configuration_audit",
            "opn_firmware_cve_audit",
            "opn_firmware_cve_audit_result",
            # Diagnostics
            "opn_ping",
            "opn_traceroute",
            "opn_dns_lookup",
            "opn_pf_states",
        }
        assert expected.issubset(tool_names), f"Missing tools: {expected - tool_names}"

    async def test_tool_count_matches_expected(self):
        from opnsense_mcp.server import mcp

        tools = await mcp.list_tools()
        assert len(tools) == 152, f"Expected 152 tools, got {len(tools)}"

    async def test_every_opnsense_tool_has_site_parameter(self):
        """Every site-bound tool must expose an explicit target selector."""
        from opnsense_mcp.server import mcp

        tools = await mcp.list_tools()
        for tool in tools:
            if tool.name == "opn_list_targets":
                continue
            assert "site" in tool.parameters["properties"], f"{tool.name} has no site selector"

    async def test_mcp_info_site_is_schema_required_and_nonempty(self):
        """Invalid/ambiguous target selection must fail in the tool input schema."""
        from opnsense_mcp.server import mcp

        tools = {tool.name: tool for tool in await mcp.list_tools()}
        info = tools["opn_mcp_info"]
        assert "site" in info.parameters["required"]
        assert info.parameters["properties"]["site"]["minLength"] == 1
        assert "opn_list_targets" in info.parameters["properties"]["site"]["description"]
