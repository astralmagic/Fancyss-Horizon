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
    "fss_fw_batch_snapshot_table",
    "fss_fw_batch_build_cleanup_lines",
    "fss_fw_batch_build_rollback_restore",
    "fss_fw_batch_is_plugin_chain",
    "fss_fw_batch_capture_cmd",
    "fss_fw_batch_capture_ip",
    "fss_fw_batch_prepare_candidates",
    "fss_fw_batch_validate_candidates",
    "verify_firewall_batch_postchecks",
    "fss_fw_batch_rollback_committed",
    "fss_fw_batch_apply",
    "fss_apply_guarded_firewall_reload",
    "flush_ip6tables",
    "load_iptables",
    "reload_waiting_ipv6_firewall",
]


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
                    r_leg = subprocess.run(
                        ["bash", "-c", p_leg + "\nfss_apply_guarded_firewall_reload legacy_test\n"],
                        env=env_leg,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    self.assertEqual(r_leg.returncode, 0, f"legacy {sc['name']}: {r_leg.stderr}")
                    st_leg = json.loads(sf_leg.read_text(encoding="utf-8"))

                # 2) Run batch guarded reload TWICE consecutively to verify idempotence & no duplicate jumps
                with tempfile.TemporaryDirectory(prefix="fss_67b_bat_") as td_bat:
                    p_bat, sf_bat, env_bat = build_batch_harness(
                        Path(td_bat), {**sc["dbus"], "ss_basic_fw_batch_restore": "1"}
                    )
                    r_bat = subprocess.run(
                        [
                            "bash",
                            "-c",
                            p_bat
                            + "\nfss_apply_guarded_firewall_reload batch_round1 || exit 1\n"
                            + "fss_apply_guarded_firewall_reload batch_round2 || exit 2\n",
                        ],
                        env=env_bat,
                        capture_output=True,
                        text=True,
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
            r_init = subprocess.run(
                ["bash", "-c", prefix + "\nfss_apply_guarded_firewall_reload init\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(r_init.returncode, 0, r_init.stderr)

            env_fail = dict(env)
            env_fail["FSS_INJECT_FAIL_FAMILY"] = "v4"
            env_fail["FSS_INJECT_FAIL_TABLE"] = "mangle"
            env_fail["FSS_INJECT_FAIL_OP"] = "restore"
            r_fail = subprocess.run(
                ["bash", "-c", prefix + "\nfss_apply_guarded_firewall_reload reload_mangle_fail\n"],
                env=env_fail,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(r_fail.returncode, 0)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertTrue(any("v4:mangle:restore" in h for h in st["fault_hits"]))
            # Guard MUST remain active; foreign traffic MUST be blocked (0 direct leaks), ignlist still direct
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertIn("FSS_FC_GUARD6", st["v6"]["filter"])
            self.assertEqual(sim.eval_packet(st, probes["v4_ignlist_tcp"])["verdict"], "DIRECT")
            self.assertEqual(sim.eval_packet(st, probes["v6_ignlist_tcp"])["verdict"], "DIRECT")
            # Clear fault and retry -> must converge cleanly with Guard removed and proxy working
            r_retry = subprocess.run(
                ["bash", "-c", prefix + "\nfss_apply_guarded_firewall_reload retry_converge\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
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
            r_fail = subprocess.run(
                ["bash", "-c", prefix + "\nfss_apply_guarded_firewall_reload v6_fail\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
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
            r_fail = subprocess.run(
                ["bash", "-c", prefix + "\nfss_apply_guarded_firewall_reload route_fail\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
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
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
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
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("违规引用保护链", (tmp / "echo.log").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
