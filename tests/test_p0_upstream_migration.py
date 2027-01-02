import json
import os
import re
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
FANCYSS_DIR = REPO_ROOT / "fancyss"
BINARIES_DIR = REPO_ROOT / "binaries"


def _extract_shell_func(path: Path, func_name: str) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    m = re.search(rf"(?m)^{re.escape(func_name)}\s*\(\)\s*\{{", text)
    if not m:
        raise AssertionError(f"function {func_name} not found in {path}")
    start = m.start()
    depth = 0
    in_single = False
    in_double = False
    i = m.end() - 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and not in_single and i + 1 < len(text):
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start : i + 1]
        i += 1
    raise AssertionError(f"unterminated function {func_name} in {path}")


class TestP0BinaryUpgrades(unittest.TestCase):
    def test_node_tool_v0123_checksums_and_platform_bins(self):
        nt_dir = BINARIES_DIR / "node-tool"
        x86_bin = nt_dir / "node-tool-v0.1.23-linux-x86_64"
        if not x86_bin.is_file():
            self.skipTest("sparse checkout without binaries/node-tool v0.1.23")
        ver = subprocess.run(
            [str(x86_bin), "version"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(ver.stdout.strip(), "0.1.23")
        if not (nt_dir / "SHA256SUMS-v0.1.23").is_file() or not (FANCYSS_DIR / "bin-arm" / "node-tool").is_file():
            return
        res = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS-v0.1.23"],
            cwd=nt_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        expected_map = {
            "bin-arm": "node-tool-v0.1.23-linux-armv5te",
            "bin-hnd": "node-tool-v0.1.23-linux-armv7hf",
            "bin-hnd_v8": "node-tool-v0.1.23-linux-aarch64",
            "bin-ipq32": "node-tool-v0.1.23-linux-armv7a",
            "bin-mtk": "node-tool-v0.1.23-linux-aarch64",
            "bin-qca": "node-tool-v0.1.23-linux-armv7a",
        }
        for plat, artifact in expected_map.items():
            self.assertEqual(
                (FANCYSS_DIR / plat / "node-tool").read_bytes(),
                (nt_dir / artifact).read_bytes(),
                f"mismatch for {plat}/node-tool",
            )

    def test_anytls_zig_matches_v0112_baseline_for_ci_parity(self):
        az_dir = BINARIES_DIR / "anytls-zig"
        if not (FANCYSS_DIR / "bin-arm" / "anytls-zig").is_file():
            self.skipTest("sparse checkout without fancyss/bin-*/anytls-zig")
        expected_map = {
            "bin-arm": "anytls-zig-v0.1.12-linux-armv5te",
            "bin-hnd": "anytls-zig-v0.1.12-linux-armv7hf",
            "bin-hnd_v8": "anytls-zig-v0.1.12-linux-aarch64",
            "bin-ipq32": "anytls-zig-v0.1.12-linux-armv7a",
            "bin-mtk": "anytls-zig-v0.1.12-linux-aarch64",
            "bin-qca": "anytls-zig-v0.1.12-linux-armv7a",
        }
        for plat, artifact in expected_map.items():
            self.assertEqual(
                (FANCYSS_DIR / plat / "anytls-zig").read_bytes(),
                (az_dir / artifact).read_bytes(),
                f"mismatch for {plat}/anytls-zig",
            )

    def test_chinadns_ng_20261227_synced_and_verified(self):
        import hashlib

        cn_dir = BINARIES_DIR / "chinadns-ng"
        self.assertEqual((cn_dir / "latest.txt").read_text(encoding="utf-8").strip(), "2026.12.27")
        lines = [ln.strip() for ln in (cn_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 7, f"expected 7 chinadns-ng entries, got {len(lines)}")
        for ln in lines:
            expected, rel = ln.split(None, 1)
            self.assertTrue(rel.startswith("dist/"), f"expected dist/ prefix in {rel}")
            target = cn_dir / rel[len("dist/") :]
            self.assertTrue(target.is_file(), f"missing {target}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"sha256 mismatch for {target.name}")
        self.assertEqual(
            (FANCYSS_DIR / "bin-hnd_v8" / "chinadns-ng").read_bytes(),
            (cn_dir / "chinadns-ng+wolfssl@aarch64-linux-musl@generic+v8a@fast+lto.upx").read_bytes(),
        )
        self.assertEqual(
            (FANCYSS_DIR / "bin-hnd" / "chinadns-ng").read_bytes(),
            (cn_dir / "chinadns-ng+wolfssl@arm-linux-musleabi@generic+v7a@fast+lto.upx").read_bytes(),
        )

    def test_geotool_ipv6_compressed_export_has_no_triple_colon(self):
        geo_bin = BINARIES_DIR / "geotool" / "geotool-v1.4-linux-x86_64"
        if not geo_bin.is_file():
            self.skipTest("sparse checkout without binaries/geotool v1.4")
        geoip_dat = REPO_ROOT / "rules_ng2" / "dat" / "geoip.dat"
        res = subprocess.run(
            [str(geo_bin), "geoip-export", "-i", str(geoip_dat), "-c", "telegram", "--ipv6"],
            capture_output=True,
            text=True,
            check=True,
        )
        lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        self.assertGreater(len(lines), 0)
        for line in lines:
            self.assertNotIn(":::", line, f"invalid compressed IPv6 emitted: {line}")


class TestP0SubscribeHardening(unittest.TestCase):
    def test_keep_last_http_header_block_and_prepare_curl_bin(self):
        sub_sh = FANCYSS_DIR / "scripts" / "ss_node_subscribe.sh"
        fn_keep = _extract_shell_func(sub_sh, "sub_keep_last_http_header_block")
        fn_prep = _extract_shell_func(sub_sh, "sub_prepare_curl_bin")
        fn_dl = _extract_shell_func(sub_sh, "sub_curl_download_atomic")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            raw_hdr = td_path / "raw.hdr"
            out_hdr = td_path / "out.hdr"
            raw_hdr.write_text(
                "HTTP/1.1 302 Found\r\nLocation: https://example.com/final\r\n"
                "subscription-userinfo: upload=1; download=1; total=10\r\n\r\n"
                "HTTP/2 200\r\ncontent-type: text/plain\r\n"
                "subscription-userinfo: upload=20; download=30; total=100\r\n\r\n",
                encoding="utf-8",
            )
            fake_curl = td_path / "curl-fancyss"
            fake_curl.write_text(
                "#!/bin/sh\n"
                "out=''\nhdr=''\n"
                "while [ $# -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    -o) out=\"$2\"; shift 2 ;;\n"
                "    -D) hdr=\"$2\"; shift 2 ;;\n"
                "    -k) echo 'UNEXPECTED_INSECURE' >&2; exit 9 ;;\n"
                "    *) shift ;;\n"
                "  esac\n"
                "done\n"
                "printf 'HTTP/1.1 302 Found\\r\\nLocation: /next\\r\\n\\r\\nHTTP/1.1 200 OK\\r\\nX-Final: yes\\r\\n\\r\\n' > \"$hdr\"\n"
                "printf 'clean-body' > \"$out\"\n",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)
            dangling_link = td_path / "curl-subscribe"
            os.symlink(str(td_path / "nonexistent-target"), dangling_link)

            body_target = td_path / "body.txt"
            hdr_target = td_path / "final.hdr"
            script = (
                "#!/bin/sh\nset -e\n"
                "echo_date() { printf '%s\\n' \"$*\"; }\n"
                "run() { \"$@\"; }\n"
                f"{fn_keep}\n{fn_prep}\n{fn_dl}\n"
                f"sub_keep_last_http_header_block '{raw_hdr}' '{out_hdr}'\n"
                f"SUB_CURL_SRC='{fake_curl}'\n"
                f"SUB_CURL_BIN='{dangling_link}'\n"
                "sub_prepare_curl_bin\n"
                f"sub_curl_download_atomic direct 'https://example.com/sub' '{body_target}' '{hdr_target}' --user-agent test\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(os.readlink(dangling_link), str(fake_curl))
            self.assertEqual(body_target.read_text(encoding="utf-8"), "clean-body")
            last_hdr = out_hdr.read_text(encoding="utf-8")
            self.assertNotIn("302 Found", last_hdr)
            self.assertIn("upload=20; download=30; total=100", last_hdr)
            final_hdr = hdr_target.read_text(encoding="utf-8")
            self.assertNotIn("302 Found", final_hdr)
            self.assertIn("X-Final: yes", final_hdr)


class TestP0InstallAndJqGuard(unittest.TestCase):
    def test_curl_bin_supports_socks5_rejects_bypass_curl(self):
        install_sh = FANCYSS_DIR / "install.sh"
        fn_port = _extract_shell_func(install_sh, "curl_pick_unused_loopback_port")
        fn_probe = _extract_shell_func(install_sh, "curl_bin_supports_socks5")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Fake broken firmware curl: advertises https & proxy, but ignores --socks5-hostname and connects directly to 127.0.0.2
            bad_curl = td_path / "bad_curl"
            bad_curl.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = '-V' ]; then\n"
                "  echo 'curl 7.72.0'\n"
                "  echo 'Protocols: http https'\n"
                "  echo 'Features: HTTPS-proxy'\n"
                "  exit 0\n"
                "fi\n"
                "echo '* Trying 127.0.0.2:2...' >&2\n"
                "exit 7\n",
                encoding="utf-8",
            )
            bad_curl.chmod(0o755)

            good_curl = td_path / "good_curl"
            good_curl.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = '-V' ]; then\n"
                "  echo 'curl 8.10.0'\n"
                "  echo 'Protocols: http https'\n"
                "  echo 'Features: HTTPS-proxy'\n"
                "  exit 0\n"
                "fi\n"
                "proxy=''\n"
                "while [ $# -gt 0 ]; do\n"
                "  if [ \"$1\" = '--socks5-hostname' ]; then proxy=\"$2\"; shift 2; else shift; fi\n"
                "done\n"
                "echo \"* Trying ${proxy}...\" >&2\n"
                "exit 7\n",
                encoding="utf-8",
            )
            good_curl.chmod(0o755)

            script = (
                "#!/bin/sh\n"
                f"{fn_port}\n{fn_probe}\n"
                f"if curl_bin_supports_socks5 '{bad_curl}'; then echo BAD_PASSED; exit 1; fi\n"
                "echo \"BAD_REASON=${CURL_PROBE_LAST_REASON}\"\n"
                f"if ! curl_bin_supports_socks5 '{good_curl}'; then echo GOOD_FAILED:${{CURL_PROBE_LAST_REASON}}; exit 1; fi\n"
                "echo GOOD_PASSED\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("BAD_REASON=bypass-direct", res.stdout)
            self.assertIn("GOOD_PASSED", res.stdout)

    def test_websocketd_install_has_no_tmp_deferred_staging(self):
        install_txt = (FANCYSS_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("fancyss_deferred_websocketd", install_txt)
        self.assertIn("install_websocketd_atomic", install_txt)

    def test_ss_jq_missing_triggers_auto_close_without_jq(self):
        ss_jq = FANCYSS_DIR / "scripts" / "ss_jq.sh"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dbus_log = td_path / "dbus.log"
            stop_log = td_path / "stop.log"
            ss_log = td_path / "ss_log.txt"
            fake_bin = td_path / "bin"
            fake_bin.mkdir()
            dbus_stub = fake_bin / "dbus"
            dbus_stub.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{dbus_log}'\n",
                encoding="utf-8",
            )
            dbus_stub.chmod(0o755)
            stop_stub = td_path / "ssconfig.sh"
            stop_stub.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{stop_log}'\n",
                encoding="utf-8",
            )
            stop_stub.chmod(0o755)
            broken_jq = td_path / "broken_jq"
            os.symlink(str(td_path / "missing_jq_target"), broken_jq)

            script = (
                "#!/bin/sh\n"
                f"PATH='{fake_bin}:/bin:/usr/bin'\n"
                f"FSS_JQ_PRIMARY_BIN='{broken_jq}'\n"
                f"FSS_JQ_STOP_CMD='{stop_stub}'\n"
                f"FSS_JQ_LOG_FILE='{ss_log}'\n"
                "FSS_JQ_COUNTDOWN_SEC=0\n"
                f". '{ss_jq}'\n"
                "if fss_jq_usable /nonexistent/jq; then exit 2; fi\n"
                "fss_jq_missing_close_in_five\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            dbus_calls = dbus_log.read_text(encoding="utf-8")
            self.assertIn("set ss_basic_enable=0", dbus_calls)
            self.assertIn("set ss_basic_status=0", dbus_calls)
            self.assertEqual(stop_log.read_text(encoding="utf-8").strip(), "stop")
            log_text = ss_log.read_text(encoding="utf-8")
            self.assertIn("符号链接失效", log_text)
            self.assertIn("XU6J03M6", log_text)

    def test_ss_config_pre_start_fail_closed_preserves_service_and_emits_receipt(self):
        ss_config_sh = FANCYSS_DIR / "scripts" / "ss_config.sh"
        fn_pre = _extract_shell_func(ss_config_sh, "pre_start")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            log_file = td_path / "ss_log.txt"
            auto_close_flag = td_path / "auto_close_called"
            fake_jq_sh = td_path / "ss_jq.sh"
            fake_jq_sh.write_text(
                "FSS_JQ_HINT='test-hint'\n"
                "fss_prepare_jq() { return 1; }\n"
                "fss_jq_diag_reason() { echo 'missing'; }\n"
                f"fss_jq_missing_close_in_five() {{ touch '{auto_close_flag}'; }}\n",
                encoding="utf-8",
            )
            # Rewrite hardcoded /koolshare/scripts/ss_jq.sh and /tmp/upload/ss_log.txt in extracted function
            patched_fn = fn_pre.replace("/koolshare/scripts/ss_jq.sh", str(fake_jq_sh)).replace(
                "/tmp/upload/ss_log.txt", str(log_file)
            )
            script = (
                "#!/bin/sh\n"
                "echo_date() { printf '%s\\n' \"$*\"; }\n"
                "NODE_LOG_RECEIPT='req-42'\n"
                f"{patched_fn}\n"
                "pre_start fail_closed\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(auto_close_flag.exists(), "fail_closed mode must never call fss_jq_missing_close_in_five")
            log_txt = log_file.read_text(encoding="utf-8")
            self.assertIn("[node-request] req-42 end 1", log_txt)
            self.assertIn("XU6J03M6", log_txt)

    def test_ssconfig_jq_guard_only_auto_closes_on_start_or_restart(self):
        ssconfig_txt = (FANCYSS_DIR / "ss" / "ssconfig.sh").read_text(encoding="utf-8")
        # Extract the jq guard block right before the main ACTION dispatch
        m = re.search(
            r"case \$ACTION in\s*start\|restart\)[\s\S]*?esac",
            ssconfig_txt,
        )
        self.assertIsNotNone(m, "ssconfig.sh must separate start|restart from live/background fail-closed actions")
        block = m.group(0)
        self.assertIn("fss_jq_missing_close_in_five", block)
        self.assertIn("failover_switch)", block)
        # Ensure the live/background branch does NOT invoke fss_jq_missing_close_in_five
        parts = block.split("start_nat|")
        self.assertEqual(len(parts), 2)
        self.assertNotIn("fss_jq_missing_close_in_five", parts[1])

    def test_sub_prepare_curl_bin_replaces_wrong_executable_symlink(self):
        sub_sh = FANCYSS_DIR / "scripts" / "ss_node_subscribe.sh"
        fn_prep = _extract_shell_func(sub_sh, "sub_prepare_curl_bin")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            old_bin = td_path / "old_curl"
            new_bin = td_path / "new_curl"
            for p in (old_bin, new_bin):
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)
            link = td_path / "curl-subscribe"
            os.symlink(str(old_bin), link)
            script = (
                "#!/bin/sh\nset -e\n"
                f"{fn_prep}\n"
                f"SUB_CURL_SRC='{new_bin}'\n"
                f"SUB_CURL_BIN='{link}'\n"
                "sub_prepare_curl_bin\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(os.readlink(link), str(new_bin))


class TestP0CloudflareAndRoutingFixes(unittest.TestCase):
    def test_cloudflare_preset_split_across_meta_and_manifest(self):
        presets = json.loads((REPO_ROOT / "rules_ng2" / "meta" / "presets.json").read_text(encoding="utf-8"))
        by_id = {item["id"]: item for item in presets}
        self.assertIn("cloudflare", by_id)
        self.assertIn("cloudflare-cdn", by_id)
        self.assertEqual(by_id["cloudflare"]["site"], ["cloudflare"])
        self.assertEqual(by_id["cloudflare"]["ip"], [])
        self.assertEqual(by_id["cloudflare-cdn"]["site"], ["cloudflare"])
        self.assertEqual(by_id["cloudflare-cdn"]["ip"], ["cloudflare"])

        pkg_presets = json.loads((FANCYSS_DIR / "ss" / "rules_ng2" / "meta" / "presets.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg_presets, presets)

        counts = json.loads((REPO_ROOT / "rules_ng2" / "meta" / "rule_counts.json").read_text(encoding="utf-8"))
        self.assertEqual(counts["preset"]["cloudflare"]["ip_count"], 0)
        self.assertGreater(counts["preset"]["cloudflare"]["site_count"], 0)
        self.assertGreater(counts["preset"]["cloudflare-cdn"]["ip_count"], 0)

        manifest_text = (FANCYSS_DIR / "res" / "shunt_manifest.json.js").read_text(encoding="utf-8")
        self.assertIn('"id":"cloudflare"', manifest_text)
        self.assertIn('"id":"cloudflare-cdn"', manifest_text)

        asp_bytes = (FANCYSS_DIR / "webs" / "Module_shadowsocks.asp").read_bytes()
        self.assertTrue(asp_bytes.startswith(b"\xef\xbb\xbf"), "Module_shadowsocks.asp must keep UTF-8 BOM")
        self.assertIn('if (id == "cloudflare-cdn")', asp_bytes.decode("utf-8-sig"))

    def test_gfwlist_static_seed_helper_and_router_isolation(self):
        ssconfig = FANCYSS_DIR / "ss" / "ssconfig.sh"
        ssconfig_txt = ssconfig.read_text(encoding="utf-8")
        # router / router6 must not be matched in client GFW chains
        self.assertNotIn("SHADOWSOCKS_GFW -p tcp -m set --match-set router dst", ssconfig_txt)
        self.assertNotIn("SHADOWSOCKS_GFW -p udp -m set --match-set router dst", ssconfig_txt)
        self.assertNotIn("SHADOWSOCKS6_GFW -p tcp -m set --match-set router6 dst", ssconfig_txt)
        self.assertNotIn("SHADOWSOCKS6_GFW -p udp -m set --match-set router6 dst", ssconfig_txt)
        self.assertNotIn("SHADOWSOCKS6_BLOCK_GFW -m set --match-set router6 dst", ssconfig_txt)
        # router / router6 isolated in SHADOWSOCKS_OUT / SHADOWSOCKS6_OUT with ignlist + BCM4916-safe 0x0800 mark & POSTROUTING scrub
        idx_ign4 = ssconfig_txt.index("SHADOWSOCKS_OUT -p tcp -m set --match-set ignlist dst -j RETURN")
        idx_rot4 = ssconfig_txt.index("SHADOWSOCKS_OUT -p tcp -m set --match-set router dst -j REDIRECT")
        self.assertLess(idx_ign4, idx_rot4, "ignlist RETURN must precede router REDIRECT in SHADOWSOCKS_OUT")
        idx_ign6 = ssconfig_txt.index("SHADOWSOCKS6_OUT -p tcp -m set --match-set ignlist6 dst -j RETURN")
        idx_rot6 = ssconfig_txt.index("SHADOWSOCKS6_OUT -p tcp -m set --match-set router6 dst -j REDIRECT")
        self.assertLess(idx_ign6, idx_rot6, "ignlist6 RETURN must precede router6 REDIRECT in SHADOWSOCKS6_OUT")
        self.assertIn("SHADOWSOCKS_OUT -p tcp -m mark --mark 0x0800/0x0800 -j RETURN", ssconfig_txt)
        self.assertIn("SHADOWSOCKS_POST -m mark --mark 0x0800/0x0800 -j MARK --set-xmark 0x0/0x0800", ssconfig_txt)
        self.assertIn("SHADOWSOCKS6_OUT -p tcp -m mark --mark 0x0800/0x0800 -j RETURN", ssconfig_txt)
        self.assertIn("SHADOWSOCKS6_POST -m mark --mark 0x0800/0x0800 -j MARK --set-xmark 0x0/0x0800", ssconfig_txt)
        self.assertIn("ipset -R -!", _extract_shell_func(ssconfig, "fss_seed_gfwlist_ipsets"))

        shunt_txt = (FANCYSS_DIR / "scripts" / "ss_node_shunt.sh").read_text(encoding="utf-8")
        self.assertIn('{"tag":"direct","protocol":"freedom","settings":{},"streamSettings":{"sockopt":{"mark":2048}}}', shunt_txt)

        fn_seed = _extract_shell_func(ssconfig, "fss_write_gfwlist_static_ips")
        geo_bin = BINARIES_DIR / "geotool" / "geotool-v1.4-linux-x86_64"
        geoip_dat = REPO_ROOT / "rules_ng2" / "dat" / "geoip.dat"
        with tempfile.TemporaryDirectory() as td:
            out4 = Path(td) / "gfw4.txt"
            out6 = Path(td) / "gfw6.txt"
            script = (
                "#!/bin/sh\nset -e\n"
                f"FSS_GEOTOOL_BIN='{geo_bin}'\n"
                f"FSS_GEOIP_DAT='{geoip_dat}'\n"
                f"{fn_seed}\n"
                f"fss_write_gfwlist_static_ips 4 '{out4}'\n"
                f"fss_write_gfwlist_static_ips 6 '{out6}'\n"
            )
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            v4_lines = out4.read_text(encoding="utf-8").splitlines()
            v6_lines = out6.read_text(encoding="utf-8").splitlines()
            self.assertIn("149.154.160.0/20", v4_lines)
            self.assertIn("8.8.8.8", v4_lines)
            self.assertIn("1.1.1.1", v4_lines)
            self.assertIn("2001:67c:4e8::/48", v6_lines)
            self.assertIn("2001:4860:4860::8888", v6_lines)
            for l6 in v6_lines:
                self.assertNotIn(":::", l6)


if __name__ == "__main__":
    unittest.main()
