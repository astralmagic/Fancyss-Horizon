from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import firewall_matrix_sim as sim
from test_acl_three_match_modes import ACL_THREE_MODE_FIXTURES
from test_firewall_baseline_and_fault_inject import (
    SSCONFIG_PATH,
    build_firewall_sim_harness,
    extract_shell_functions,
)

BATCH_EXTRA_FNS = [
    "fss_fw_batch_restore_enabled",
    "fss_fw_batch_mktemp_dir",
    "fss_fw_batch_capabilities_ready",
    "fss_fw_batch_match_pattern",
    "fss_fw_filter_plugin_rules",
    "fss_fw_batch_extract_positions",
    "fss_fw_batch_resolve_bin",
    "fss_fw_batch_wait_nat_ready",
    "fss_fw_batch_snapshot_table",
    "fss_fw_batch_build_cleanup_lines",
    "fss_fw_batch_build_rollback_restore",
    "fss_fw_batch_is_plugin_chain",
    "fss_fw_batch_capture_cmd",
    "fss_fw_batch_capture_ip",
    "fss_fw_batch_prepare_candidates",
    "fss_fw_batch_validate_candidates",
    "fss_fw_has_policy_rule",
    "fss_fw_has_policy_route",
    "verify_tproxy_policy_routes",
    "verify_disabled_ipv6_cleaned",
    "fss_fw_batch_rollback_ip_ops",
    "fss_fw_cleanup_unused_policy_routes",
    "verify_firewall_batch_postchecks",
    "fss_fw_batch_rollback_committed",
    "fss_fw_batch_apply",
    "fss_apply_guarded_firewall_reload",
    "flush_ip6tables",
    "load_iptables",
    "reload_waiting_ipv6_firewall",
]


def run_bash_script(
    tmpdir: Path,
    name: str,
    script: str,
    env: dict[str, str],
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    script_path = tmpdir / f"{name}.sh"
    script_path.write_text(script, encoding="utf-8")
    return subprocess.run(
        ["bash", str(script_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_batch_harness(
    tmpdir: Path,
    dbus_kv: dict[str, str],
    extra_env: dict[str, str] | None = None,
) -> tuple[str, Path, dict[str, str]]:
    prefix, state_file, env = build_firewall_sim_harness(tmpdir, dbus_kv, extra_env=extra_env)
    extra_code = extract_shell_functions(SSCONFIG_PATH, BATCH_EXTRA_FNS)
    fw_profile_file = tmpdir / "firewall.profile"
    full_prefix = prefix + f"""
FIREWALL_PROFILE="{fw_profile_file}"
firewall_profile() {{ echo "${{ss_basic_mode:-2}}:${{ss_basic_type:-4}}:${{mangle:-1}}:${{FSS_IPV6_RUNTIME_MODE:-disabled}}"; }}
close_in_five() {{ return 1; }}
flush_ipset() {{ echo_date "CALLED:flush_ipset"; return 0; }}
{extra_code}
"""
    return full_prefix, state_file, env


class ProtectedBatchFirewallTests(unittest.TestCase):
    def test_shell_syntax_and_default_off_gate(self):
        res = subprocess.run(["sh", "-n", str(SSCONFIG_PATH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        txt = SSCONFIG_PATH.read_text(encoding="utf-8")
        self.assertIn('set_default "ss_basic_fw_batch_restore" "0"', txt)
        self.assertIn('fss_apply_guarded_firewall_reload "apply_ss_by_nat"', txt)
        self.assertIn('fss_apply_guarded_firewall_reload "reload_iptables_only"', txt)

    def test_legacy_vs_batch_full_matrix_equivalence_and_repeat_reload_hygiene(self):
        """67-B: Legacy per-rule vs Batch iptables-restore -n must produce identical verdicts & zero dupes."""
        scenarios = [
            {
                "name": "mode1_gfw_webrtc_reject",
                "dbus": {
                    "ss_basic_mode": "1",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_block_webrtc": "1",
                    "ss_basic_block_webrtc_action": "reject",
                    "ss_basic_dns_hijack": "1",
                },
            },
            {
                "name": "mode2_chn_dualstack_acl3modes",
                "dbus": {
                    "ss_basic_mode": "2",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy",
                    "ss_basic_proxy_ipv6_outbound": "follow",
                    "ss_basic_block_webrtc": "1",
                    "ss_basic_block_webrtc_action": "reject",
                    "ss_basic_dns_hijack": "1",
                    **ACL_THREE_MODE_FIXTURES["same_mac_two_ips_split"]["dbus"],
                    "ss_acl_match_3": "mac",
                    "ss_acl_ip_3": "",
                    "ss_acl_mac_3": "aa:bb:cc:dd:ee:99",
                    "ss_acl_mode_3": "0",
                    "ss_acl_port_3": "all",
                    "ss_acl_name_3": "MacDirect",
                },
            },
            {
                "name": "mode3_game_dualstack_port3334",
                "dbus": {
                    "ss_basic_mode": "3",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy_v6",
                    "ss_basic_proxy_ipv6_outbound": "node",
                    "ss_acl_default_udp": "1",
                    "ss_acl_default_quic": "1",
                    "ss_basic_dns_hijack": "1",
                },
            },
            {
                "name": "mode5_global_ipv6_reject_fw",
                "dbus": {
                    "ss_basic_mode": "5",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "reject_fw",
                    "ss_basic_dns_hijack": "0",
                },
            },
            {
                "name": "mode7_shunt_waiting_ipv6_ingress",
                "dbus": {
                    "ss_basic_mode": "7",
                    "ss_basic_shunt_ingress": "2",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "reject_fw",
                    "FSS_IPV6_WAIT_STATE": "waiting",
                    "FSS_SHUNT_IPV6_INGRESS_ACTIVE": "1",
                    "ss_basic_dns_hijack": "1",
                },
            },
        ]

        for sc in scenarios:
            with self.subTest(scenario=sc["name"]):
                # 1) Run legacy guarded reload
                with tempfile.TemporaryDirectory(prefix="fss_67b_leg_") as td_leg:
                    p_leg, sf_leg, env_leg = build_batch_harness(
                        Path(td_leg), {**sc["dbus"], "ss_basic_fw_batch_restore": "0"}
                    )
                    r_leg = run_bash_script(
                        Path(td_leg),
                        "legacy",
                        p_leg + "\nfss_apply_guarded_firewall_reload legacy_test\n",
                        env_leg,
                        timeout=60,
                    )
                    self.assertEqual(r_leg.returncode, 0, f"legacy {sc['name']}: {r_leg.stderr}")
                    st_leg = json.loads(sf_leg.read_text(encoding="utf-8"))

                # 2) Run batch guarded reload TWICE consecutively to verify idempotence & no duplicate jumps
                with tempfile.TemporaryDirectory(prefix="fss_67b_bat_") as td_bat:
                    p_bat, sf_bat, env_bat = build_batch_harness(
                        Path(td_bat), {**sc["dbus"], "ss_basic_fw_batch_restore": "1"}
                    )
                    r_bat = run_bash_script(
                        Path(td_bat),
                        "batch",
                        p_bat
                        + "\nfss_apply_guarded_firewall_reload batch_round1 || exit 1\n"
                        + "fss_apply_guarded_firewall_reload batch_round2 || exit 2\n",
                        env_bat,
                        timeout=90,
                    )
                    self.assertEqual(r_bat.returncode, 0, f"batch {sc['name']}: {r_bat.stderr}")
                    st_bat = json.loads(sf_bat.read_text(encoding="utf-8"))

                # No residual Guard in either path
                for label, st in (("legacy", st_leg), ("batch", st_bat)):
                    self.assertNotIn("FSS_FC_GUARD", st["v4"]["filter"], f"{label} residual v4 guard")
                    self.assertNotIn("FSS_FC_GUARD6", st["v6"]["filter"], f"{label} residual v6 guard")
                    # 3rd-party chains preserved and KOOLPROXY stays before SHADOWSOCKS
                    v4_pre = st["v4"]["nat"]["PREROUTING"]
                    self.assertIn("-p tcp -j KOOLPROXY", v4_pre)
                    self.assertIn("-d 203.0.113.1/32 -j VSERVER", v4_pre)
                    self.assertEqual(v4_pre.count("-p tcp -j SHADOWSOCKS"), 1, f"{label} dup SHADOWSOCKS jump: {v4_pre}")
                    self.assertLess(v4_pre.index("-p tcp -j KOOLPROXY"), v4_pre.index("-p tcp -j SHADOWSOCKS"))
                    self.assertIn("-j SECURITY", st["v4"]["filter"]["FORWARD"])
                    self.assertIn("-j MERLINKBOX_PROXY", st["v4"]["mangle"]["PREROUTING"])

                # Batch path must have actually invoked iptables-restore -n
                self.assertGreater(len(st_bat["restore_log"]), 0)
                for entry in st_bat["restore_log"]:
                    self.assertNotIn("FSS_FC_GUARD", entry["input"], "batch restore must never touch Guard")

                # 100% packet verdict equivalence across ALL 18 traffic probes
                for probe in sim.STANDARD_TRAFFIC_PROBES:
                    v_leg = sim.eval_packet(st_leg, probe)["verdict"]
                    v_bat = sim.eval_packet(st_bat, probe)["verdict"]
                    self.assertEqual(
                        v_bat,
                        v_leg,
                        f"{sc['name']} probe={probe['name']} legacy={v_leg} batch={v_bat}",
                    )

    def test_fault_injection_table2_v6_route_recovery_and_retry_convergence(self):
        """67-B: Inject v4/mangle failure, v6/nat failure, policy route failure, double failure, then retry convergence."""
        base_dbus = {
            "ss_basic_mode": "2",
            "ss_basic_proxy_ipv6": "1",
            "FSS_IPV6_RUNTIME_MODE": "tproxy",
            "ss_basic_dns_hijack": "1",
            "ss_basic_fw_batch_restore": "1",
        }
        probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}

        # Case 1: Establish valid initial rules, then inject v4/mangle restore failure on 2nd reload
        with tempfile.TemporaryDirectory(prefix="fss_67b_f1_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(tmp, base_dbus)
            r_init = run_bash_script(tmp, "init", prefix + "\nfss_apply_guarded_firewall_reload init\n", env)
            self.assertEqual(r_init.returncode, 0, r_init.stderr)

            env_fail = dict(env)
            env_fail["FSS_INJECT_FAIL_FAMILY"] = "v4"
            env_fail["FSS_INJECT_FAIL_TABLE"] = "mangle"
            env_fail["FSS_INJECT_FAIL_OP"] = "restore"
            r_fail = run_bash_script(tmp, "fail1", prefix + "\nfss_apply_guarded_firewall_reload reload_mangle_fail\n", env_fail)
            self.assertNotEqual(r_fail.returncode, 0)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertTrue(any("v4:mangle:restore" in h for h in st["fault_hits"]))
            # Guard MUST remain active; foreign traffic MUST be blocked (0 direct leaks), ignlist still direct
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertIn("FSS_FC_GUARD6", st["v6"]["filter"])
            self.assertEqual(sim.eval_packet(st, probes["v4_ignlist_tcp"])["verdict"], "DIRECT")
            self.assertEqual(sim.eval_packet(st, probes["v6_ignlist_tcp"])["verdict"], "DIRECT")
            # Clear fault and retry -> must converge cleanly with Guard removed and proxy working
            r_retry = run_bash_script(tmp, "retry", prefix + "\nfss_apply_guarded_firewall_reload retry_converge\n", env)
            self.assertEqual(r_retry.returncode, 0, r_retry.stderr)
            st_ok = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertNotIn("FSS_FC_GUARD", st_ok["v4"]["filter"])
            self.assertNotIn("FSS_FC_GUARD6", st_ok["v6"]["filter"])
            self.assertEqual(sim.eval_packet(st_ok, probes["v4_gfw_tcp"])["verdict"], "REDIRECT:3333")
            self.assertEqual(sim.eval_packet(st_ok, probes["v6_gfw_tcp"])["verdict"], "REDIRECT:3333")

        # Case 2: IPv4 succeeds, IPv6 nat restore fails -> Guard stays active on both families
        with tempfile.TemporaryDirectory(prefix="fss_67b_f2_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                base_dbus,
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "v6",
                    "FSS_INJECT_FAIL_TABLE": "nat",
                    "FSS_INJECT_FAIL_OP": "restore",
                },
            )
            r_fail = run_bash_script(tmp, "fail2", prefix + "\nfss_apply_guarded_firewall_reload v6_fail\n", env)
            self.assertNotEqual(r_fail.returncode, 0)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertIn("FSS_FC_GUARD6", st["v6"]["filter"])
            self.assertEqual(sim.eval_packet(st, probes["v6_gfw_tcp"])["verdict"], "REJECT")
            echo_txt = (tmp / "echo.log").read_text(encoding="utf-8")
            self.assertIn("禁止追加旧路径", echo_txt)
            self.assertIn("/koolshare/ss/ssconfig.sh restart", echo_txt)

        # Case 3: Policy route failure before table commit -> Guard stays active, zero tables committed
        with tempfile.TemporaryDirectory(prefix="fss_67b_f3_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                base_dbus,
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "ip_v6",
                    "FSS_INJECT_FAIL_TABLE": "route",
                    "FSS_INJECT_FAIL_OP": "add",
                },
            )
            r_fail = run_bash_script(tmp, "fail3", prefix + "\nfss_apply_guarded_firewall_reload route_fail\n", env)
            self.assertNotEqual(r_fail.returncode, 0)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertEqual(len(st["restore_log"]), 0, "No iptables-restore should run if policy route setup fails")

    def test_missing_restore_capability_falls_back_cleanly_to_guarded_legacy_path(self):
        """67-B: Missing iptables-restore --noflush falls back before touching live tables."""
        with tempfile.TemporaryDirectory(prefix="fss_67b_cap_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_mode": "2",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_fw_batch_restore": "1",
                },
            )
            # Override capability probe to return failure
            script = (
                prefix
                + "\nfss_fw_batch_capabilities_ready() { return 1; }\n"
                + "fss_apply_guarded_firewall_reload cap_fallback\n"
            )
            res = run_bash_script(tmp, "cap_fb", script, env)
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertNotIn("FSS_FC_GUARD", st["v4"]["filter"])
            probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}
            self.assertEqual(sim.eval_packet(st, probes["v4_gfw_tcp"])["verdict"], "REDIRECT:3333")
            self.assertIn("改用受保护的现有逐条装载路径", (tmp / "echo.log").read_text(encoding="utf-8"))

    def test_candidate_capture_rejects_any_guard_chain_reference(self):
        """67-B: Candidate capture must reject any attempt to declare or mutate FSS_FC_GUARD."""
        with tempfile.TemporaryDirectory(prefix="fss_67b_guard_") as td:
            tmp = Path(td)
            prefix, _, env = build_batch_harness(tmp, {"ss_basic_mode": "2"})
            script = (
                prefix
                + f'\nFSS_BATCH_DIR="{tmp}"\n'
                + "fss_fw_batch_capture_cmd v4 iptables -t filter -F FSS_FC_GUARD\n"
            )
            res = run_bash_script(tmp, "guard_ref", script, env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("违规引用保护链", (tmp / "echo.log").read_text(encoding="utf-8"))

    def test_ax86u_no_command_ipv4_only_no_ip6tables_restore_and_anytls_merlinbox(self):
        """67-B P1 regressions: no `command` builtin (AX86U), IPv4-only without ip6tables-restore, AnyTLS merlin-box."""
        with tempfile.TemporaryDirectory(prefix="fss_67b_p1_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_mode": "2",
                    "ss_basic_type": "9",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_fw_batch_restore": "1",
                    "ss_basic_dns_hijack": "1",
                },
            )
            # Remove ip6tables-restore shim AND seed MERLINKBOX_PROXY with -i br+ in mangle PREROUTING
            (tmp / "bin" / "ip6tables-restore").unlink()
            st_init = json.loads(state_file.read_text(encoding="utf-8"))
            st_init["v4"]["mangle"]["PREROUTING"].append("-i br+ -j MERLINKBOX_PROXY")
            state_file.write_text(json.dumps(st_init), encoding="utf-8")

            # Disable `command` builtin just like RT-AX86U 388.11_0 BusyBox ash
            script = (
                prefix
                + "\ncommand() { return 127; }\n"
                + "fss_apply_guarded_firewall_reload ax86u_anytls_v4only || exit 1\n"
                + "fss_apply_guarded_firewall_reload ax86u_anytls_v4only_r2 || exit 2\n"
            )
            res = run_bash_script(tmp, "ax86u_p1", script, env, timeout=60)
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}\necho={(tmp / 'echo.log').read_text()}")
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertNotIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertGreater(len(st["restore_log"]), 0)
            for entry in st["restore_log"]:
                self.assertEqual(entry["tool"], "iptables-restore", f"IPv4-only mode must not call ip6tables-restore: {entry}")
            # AnyTLS merlin-box compat chain MUST be created and hooked in mangle
            self.assertIn("FSS_ANYTLS_MB4", st["v4"]["mangle"])
            self.assertIn("-j FSS_ANYTLS_MB4", st["v4"]["mangle"]["MERLINKBOX_PROXY"])

    def test_p1_p2_route_propagation_3p_preservation_snapshot_error_and_ordered_rollback(self):
        """67-B P1/P2 regressions: v4 route failure on legacy, VSERVER 33333 / QOSO0 0x70, v6 snapshot fault, ordered rollback & stale route cleanup."""
        probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}

        # 1) P1-B1: Legacy mode (batch=0), mode 3, UDP on, inject ip_v4/route/add failure -> MUST fail & keep Guard!
        with tempfile.TemporaryDirectory(prefix="fss_67b_v4rt_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_mode": "3",
                    "mangle": "1",
                    "ss_basic_udpall": "1",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_fw_batch_restore": "0",
                },
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "ip_v4",
                    "FSS_INJECT_FAIL_TABLE": "route",
                    "FSS_INJECT_FAIL_OP": "add",
                },
            )
            res = run_bash_script(tmp, "v4_route_fail", prefix + "\nfss_apply_guarded_firewall_reload legacy_v4rt\n", env)
            self.assertNotEqual(res.returncode, 0, "Legacy mode must propagate IPv4 table 310 route failure")
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"], "Guard must remain active when table 310 route fails")

        # 2) P1-B2: Third-party VSERVER port 33333 and QOSO0 mark 0x70/0xff preserved in BOTH legacy & batch paths
        for batch_flag in ("0", "1"):
            with self.subTest(batch_flag=batch_flag), tempfile.TemporaryDirectory(prefix="fss_67b_3p_") as td:
                tmp = Path(td)
                prefix, state_file, env = build_batch_harness(
                    tmp,
                    {
                        "ss_basic_mode": "2",
                        "mangle": "1",
                        "ss_basic_proxy_ipv6": "0",
                        "FSS_IPV6_RUNTIME_MODE": "disabled",
                        "ss_basic_fw_batch_restore": batch_flag,
                    },
                )
                st0 = json.loads(state_file.read_text(encoding="utf-8"))
                vserver_rule = "-p tcp --dport 33333 -j DNAT --to-destination 192.168.50.200:33333"
                qos_rule = "-m mark --mark 0x70/0xff -j RETURN"
                st0["v4"]["nat"]["VSERVER"].append(vserver_rule)
                st0["v4"]["mangle"]["QOSO0"].append(qos_rule)
                state_file.write_text(json.dumps(st0), encoding="utf-8")

                res = run_bash_script(
                    tmp,
                    f"preserve_3p_{batch_flag}",
                    prefix
                    + "\nfss_apply_guarded_firewall_reload r1 || exit 1\n"
                    + "fss_apply_guarded_firewall_reload r2 || exit 2\n",
                    env,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                st = json.loads(state_file.read_text(encoding="utf-8"))
                self.assertIn(vserver_rule, st["v4"]["nat"]["VSERVER"])
                self.assertIn(qos_rule, st["v4"]["mangle"]["QOSO0"])

        # 3) P1-B3: Dual-stack -> IPv4 switch with 1st ip6tables -t nat -S failure must NOT leave stale SHADOWSOCKS6
        with tempfile.TemporaryDirectory(prefix="fss_67b_snap_") as td:
            tmp = Path(td)
            p_v6, state_file, env_v6 = build_batch_harness(
                tmp,
                {
                    "ss_basic_mode": "2",
                    "mangle": "1",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy",
                    "ss_basic_fw_batch_restore": "1",
                },
            )
            r_v6 = run_bash_script(tmp, "init_v6", p_v6 + "\nfss_apply_guarded_firewall_reload init_v6\n", env_v6)
            self.assertEqual(r_v6.returncode, 0, r_v6.stderr)

            # Now disable IPv6 and inject 1st ip6tables -t nat -S read failure during batch snapshot
            env_snap_fail = dict(env_v6)
            env_snap_fail["FSS_INJECT_FAIL_FAMILY"] = "v6"
            env_snap_fail["FSS_INJECT_FAIL_TABLE"] = "nat"
            env_snap_fail["FSS_INJECT_FAIL_OP"] = "-S"
            env_snap_fail["FSS_INJECT_FAIL_NTH"] = "1"
            r_sw = run_bash_script(
                tmp,
                "switch_v4_snap_fail",
                p_v6
                + '\nss_basic_proxy_ipv6="0"\nFSS_IPV6_RUNTIME_MODE="disabled"\nmangle="0"\n'
                + "fss_apply_guarded_firewall_reload switch_v4\n",
                env_snap_fail,
            )
            self.assertEqual(r_sw.returncode, 0, f"Snapshot fault should degrade cleanly to guarded legacy flush: {r_sw.stderr}")
            st_after = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertNotIn("SHADOWSOCKS6", st_after["v6"]["nat"], "Stale SHADOWSOCKS6 must be cleaned")
            self.assertEqual(sim.eval_packet(st_after, probes["v6_gfw_tcp"])["verdict"], "DIRECT")
            self.assertEqual(st_after["ip_rules_v6"], [], "Stale IPv6 table 310 rules must be cleaned")
            self.assertEqual(st_after["ip_routes_v6"], [], "Stale IPv6 table 310 routes must be cleaned")
            self.assertEqual(st_after["ip_rules_v4"], [], "Stale IPv4 table 310 rules must be cleaned when mangle=0")
            self.assertEqual(st_after["ip_routes_v4"], [], "Stale IPv4 table 310 routes must be cleaned when mangle=0")

            # Also verify pure batch-mode switch from dual-stack (mangle=1) -> IPv4-only (mangle=0) cleans table 310 routes
            r_v6_2 = run_bash_script(tmp, "reinit_v6", p_v6 + "\nfss_apply_guarded_firewall_reload reinit_v6\n", env_v6)
            self.assertEqual(r_v6_2.returncode, 0, r_v6_2.stderr)
            r_batch_sw = run_bash_script(
                tmp,
                "batch_switch_v4",
                p_v6
                + '\nss_basic_proxy_ipv6="0"\nFSS_IPV6_RUNTIME_MODE="disabled"\nmangle="0"\n'
                + "fss_apply_guarded_firewall_reload batch_switch_v4\n",
                env_v6,
            )
            self.assertEqual(r_batch_sw.returncode, 0, r_batch_sw.stderr)
            st_b = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(st_b["ip_rules_v6"], [], "Batch switch must clean stale IPv6 table 310 rules")
            self.assertEqual(st_b["ip_routes_v6"], [], "Batch switch must clean stale IPv6 table 310 routes")
            self.assertEqual(st_b["ip_rules_v4"], [], "Batch switch must clean stale IPv4 table 310 rules")
            self.assertEqual(st_b["ip_routes_v4"], [], "Batch switch must clean stale IPv4 table 310 routes")

        # 4) P2-B4: Partial commit failure preserves EXACT pre-commit rule order on rollback + rolls back newly added ip ops
        with tempfile.TemporaryDirectory(prefix="fss_67b_ord_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_mode": "2",
                    "mangle": "0",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_dns_hijack": "1",
                    "ss_basic_fw_batch_restore": "1",
                },
            )
            r1 = run_bash_script(tmp, "ord_init", prefix + "\nfss_apply_guarded_firewall_reload init\n", env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            st_before = json.loads(state_file.read_text(encoding="utf-8"))
            pre_before = list(st_before["v4"]["nat"]["PREROUTING"])
            self.assertLess(pre_before.index("-p tcp -j SHADOWSOCKS"), pre_before.index("-d 203.0.113.1/32 -j PUPNP"))

            # Now enable mangle=1 (adds new table 310 rules/routes) and fail v4/mangle restore AFTER v4/nat committed
            env_mfail = dict(env)
            env_mfail["FSS_INJECT_FAIL_FAMILY"] = "v4"
            env_mfail["FSS_INJECT_FAIL_TABLE"] = "mangle"
            env_mfail["FSS_INJECT_FAIL_OP"] = "restore"
            r2 = run_bash_script(
                tmp,
                "ord_fail",
                prefix + '\nmangle="1"\nfss_apply_guarded_firewall_reload fail_mangle\n',
                env_mfail,
            )
            self.assertNotEqual(r2.returncode, 0)
            st_rb = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertIn("FSS_FC_GUARD", st_rb["v4"]["filter"])
            self.assertEqual(
                st_rb["v4"]["nat"]["PREROUTING"],
                pre_before,
                f"Rollback must preserve exact PREROUTING order!\nbefore={pre_before}\nafter={st_rb['v4']['nat']['PREROUTING']}",
            )
            self.assertEqual(st_rb["ip_rules_v4"], [], "Newly added IPv4 table 310 rule must be rolled back on commit failure")
            self.assertEqual(st_rb["ip_routes_v4"], [], "Newly added IPv4 table 310 route must be rolled back on commit failure")

    def test_round3_review_regressions_v6_read_fail_0x70_koolproxy_guard_order_and_cleanup(self) -> None:
        probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}

        # 1) P1-1: Persistent ip6tables -t nat -S read failure when disabling IPv6 MUST fail closed & keep Guard
        for batch in ("0", "1"):
            with tempfile.TemporaryDirectory(prefix=f"fss_67b_v6fail_{batch}_") as td:
                tmp = Path(td)
                prefix, sf, env = build_batch_harness(
                    tmp,
                    {
                        "ss_basic_fw_batch_restore": batch,
                        "ss_basic_mode": "3",
                        "ss_basic_proxy_ipv6": "1",
                        "FSS_IPV6_RUNTIME_MODE": "tproxy",
                        "ss_acl_default_udp": "1",
                    },
                )
                r1 = run_bash_script(tmp, "init", prefix + "\nfss_apply_guarded_firewall_reload init\n", env)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                env_fail = dict(env)
                env_fail["FSS_INJECT_FAIL_FAMILY"] = "v6"
                env_fail["FSS_INJECT_FAIL_TABLE"] = "nat"
                env_fail["FSS_INJECT_FAIL_OP"] = "-S"
                env_fail["FSS_INJECT_FAIL_NTH"] = "0"
                r2 = run_bash_script(
                    tmp,
                    "disable_v6_fail",
                    prefix + '\nss_basic_proxy_ipv6="0"\nFSS_IPV6_RUNTIME_MODE="off"\nfss_apply_guarded_firewall_reload disable_v6\n',
                    env_fail,
                )
                self.assertNotEqual(r2.returncode, 0, f"batch={batch}: persistent v6 nat -S failure must fail closed")
                st = json.loads(sf.read_text(encoding="utf-8"))
                self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
                self.assertIn("FSS_FC_GUARD6", st["v6"]["filter"])

        # 2) P1-2: Third-party fwmark 0x70 lookup 310 must NOT satisfy 0x7 check and must be preserved
        for batch in ("0", "1"):
            with tempfile.TemporaryDirectory(prefix=f"fss_67b_mark0x70_{batch}_") as td:
                tmp = Path(td)
                prefix, sf, env = build_batch_harness(
                    tmp,
                    {
                        "ss_basic_fw_batch_restore": batch,
                        "ss_basic_mode": "3",
                        "ss_basic_proxy_ipv6": "0",
                        "FSS_IPV6_RUNTIME_MODE": "off",
                        "ss_acl_default_udp": "1",
                    },
                )
                st = json.loads(sf.read_text(encoding="utf-8"))
                st["ip_rules_v4"] = ["fwmark 0x70 lookup 310"]
                sf.write_text(json.dumps(st), encoding="utf-8")
                r = run_bash_script(tmp, "mark", prefix + "\nfss_apply_guarded_firewall_reload mark\n", env)
                self.assertEqual(r.returncode, 0, r.stderr)
                st_after = json.loads(sf.read_text(encoding="utf-8"))
                self.assertIn("fwmark 0x70 lookup 310", st_after["ip_rules_v4"])
                self.assertTrue(
                    any("fwmark 0x07" in x or "fwmark 0x7 " in x for x in st_after["ip_rules_v4"]),
                    f"Real 0x07 rule must be installed alongside 0x70: {st_after['ip_rules_v4']}",
                )
                self.assertEqual(sim.eval_packet(st_after, probes["v4_webrtc_stun"])["verdict"], "TPROXY:3333")

        # 3) P2-7: Third-party VSERVER --dport 33333 before KOOLPROXY must not shift KOOLPROXY index in batch mode
        for batch in ("0", "1"):
            with tempfile.TemporaryDirectory(prefix=f"fss_67b_kp33333_{batch}_") as td:
                tmp = Path(td)
                prefix, sf, env = build_batch_harness(
                    tmp,
                    {
                        "ss_basic_fw_batch_restore": batch,
                        "ss_basic_mode": "3",
                        "ss_basic_proxy_ipv6": "0",
                        "FSS_IPV6_RUNTIME_MODE": "off",
                        "ss_acl_default_udp": "1",
                    },
                )
                st = json.loads(sf.read_text(encoding="utf-8"))
                st["v4"]["nat"]["PREROUTING"].insert(0, "-p tcp --dport 33333 -j VSERVER")
                sf.write_text(json.dumps(st), encoding="utf-8")
                r = run_bash_script(tmp, "kp", prefix + "\nfss_apply_guarded_firewall_reload kp\n", env)
                self.assertEqual(r.returncode, 0, r.stderr)
                st_after = json.loads(sf.read_text(encoding="utf-8"))
                pre = st_after["v4"]["nat"]["PREROUTING"]
                self.assertLess(pre.index("-p tcp -j KOOLPROXY"), pre.index("-p tcp -j SHADOWSOCKS"), f"batch={batch}: {pre}")
                http_probe = dict(probes["v4_gfw_tcp"], dst_port=80)
                self.assertEqual(sim.eval_packet(st_after, http_probe)["verdict"], "REDIRECT:3000")

        # 4) P2-8: Cross-table rollback must keep FSS_FC_GUARD at rule #1 in FORWARD and OUTPUT
        with tempfile.TemporaryDirectory(prefix="fss_67b_guardpos_") as td:
            tmp = Path(td)
            prefix, sf, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_fw_batch_restore": "1",
                    "ss_basic_mode": "3",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy",
                    "ss_acl_default_udp": "1",
                },
            )
            r1 = run_bash_script(tmp, "init", prefix + "\nfss_apply_guarded_firewall_reload init\n", env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            env_fail = dict(env)
            env_fail["FSS_INJECT_FAIL_FAMILY"] = "v6"
            env_fail["FSS_INJECT_FAIL_TABLE"] = "nat"
            env_fail["FSS_INJECT_FAIL_OP"] = "restore"
            env_fail["FSS_INJECT_FAIL_NTH"] = "1"
            r2 = run_bash_script(tmp, "fail_v6_nat", prefix + "\nfss_apply_guarded_firewall_reload fail_v6_nat\n", env_fail)
            self.assertNotEqual(r2.returncode, 0)
            st_rb = json.loads(sf.read_text(encoding="utf-8"))
            self.assertEqual(st_rb["v4"]["filter"]["FORWARD"][0], "-j FSS_FC_GUARD")
            self.assertEqual(st_rb["v4"]["filter"]["OUTPUT"][0], "-j FSS_FC_GUARD_OUT")

        # 5) P2-9: Unused policy route deletion failure must fail closed & full apply_ss must clean IPv4 table 310 when mangle=0
        with tempfile.TemporaryDirectory(prefix="fss_67b_cleanup_fail_") as td:
            tmp = Path(td)
            prefix, sf, env = build_batch_harness(
                tmp,
                {
                    "ss_basic_fw_batch_restore": "1",
                    "ss_basic_mode": "3",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy",
                    "ss_acl_default_udp": "1",
                },
            )
            r1 = run_bash_script(tmp, "init", prefix + "\nfss_apply_guarded_firewall_reload init\n", env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            env_fail = dict(env)
            env_fail["FSS_INJECT_FAIL_FAMILY"] = "ip_v4"
            env_fail["FSS_INJECT_FAIL_TABLE"] = "route"
            env_fail["FSS_INJECT_FAIL_OP"] = "del"
            env_fail["FSS_INJECT_FAIL_NTH"] = "0"
            r2 = run_bash_script(
                tmp,
                "cleanup_fail",
                prefix + '\nss_basic_proxy_ipv6="0"\nFSS_IPV6_RUNTIME_MODE="off"\nmangle="0"\nfss_apply_guarded_firewall_reload cleanup\n',
                env_fail,
            )
            self.assertNotEqual(r2.returncode, 0, "Failed table 310 route deletion must fail closed")
            st = json.loads(sf.read_text(encoding="utf-8"))
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])


if __name__ == "__main__":
    unittest.main()
