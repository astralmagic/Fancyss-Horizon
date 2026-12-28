"""Check the boundary between health probes, user routes and hot updates."""

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from test_ipv6_outbound import HOT_RELOAD_SH, ROOT, SHUNT_SH, extract_shell_function


class ShuntProbeTests(unittest.TestCase):
    def test_mode7_retarget_does_not_replay_unchanged_domains(self):
        # The first (unchanged) domain in the 3.6.11 failure was for #49.
        # Changing the second rule to #53 must not resubmit that domain via add-rule.
        hot = HOT_RELOAD_SH.read_text()
        script = hot[hot.index("XRAY_API_SERVER="):hot.index("exec 9>>")]
        script += "\n" + "\n".join(extract_shell_function(SHUNT_SH, name) for name in (
            "fss_shunt_emit_routing_rules_json", "fss_shunt_emit_routing_rule_line",
            "fss_shunt_json_array_from_file", "fss_shunt_make_rule_tag", "fss_shunt_write_hot_reload_state",
        ))
        rules = [
            dict(type="field", ruleTag="fss_in_socks", inboundTag=["socks-in"], outboundTag="proxy44"),
            dict(type="field", inboundTag=["api-in"], outboundTag="api"),
            dict(type="field", ruleTag="fss_rule_1_domain", domain=["domain:one.test"], outboundTag="proxy49"),
            dict(type="field", ruleTag="fss_rule_2_domain", domain=["domain:two.test"], outboundTag="proxy44"),
            dict(type="field", ruleTag="fss_default", network="tcp,udp", outboundTag="proxy44_d0"),
        ]
        config = dict(routing=dict(rules=rules), outbounds=[
            {"tag": t} for t in ("api", "proxy44", "proxy44_d0", "proxy49", "proxy49_d0")
        ])
        for fault in ("ok", "after_default", "pending", "revert", "ignored", "drift", "content", "missing"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "xray.json").write_text(json.dumps(config))
                (root / "live").write_text(json.dumps(config))
                result = subprocess.run(["sh", "-c", script + r"""
set -e
cd "$HOT_STATE_DIR"
FSS_SHUNT_RUNTIME_ACTIVE_FILE=rules
FSS_SHUNT_RUNTIME_OUTBOUND_DIR=empty
hot_require_ready() { :; }
hot_log() { echo "$*"; }
hot_proxy_domains_sig() { echo same; }
fallback=44
fss_shunt_get_effective_default_spec() { echo "${1:-$fallback}:NONE"; }
hot_node_needs_helper() { return 1; }
fss_shunt_target_outbound_tag() { echo "proxy$1" | sed 's/:NONE/_d0/'; }
fss_shunt_rule_backend() { echo text; }
fss_shunt_target_is_special() { return 1; }
fss_shunt_ipv6_override_proxy_rules() { return 1; }
fss_shunt_needs_ipv6_inbound() { return 1; }
fss_mktemp_dir() { mktemp -d "$2/$1.XXXXXX"; }
dbus() { :; }
run() { "$@"; }
hot_build_next_state() {
    printf 'rule_1|49|one.domains|custom||\nrule_2|%s|two.domains|custom||\n' "$dest" > rules
    fss_shunt_write_hot_reload_state "$HOT_NEXT_FILE"
}
hot_ensure_targets_loaded() {
    [ -z "$1" ] || return 0
    [ "$fault" != missing ] || return 0
    jq '.outbounds += [{"tag":"proxy53"}]' xray.json > injected && mv injected xray.json
}
api() {
    case "$1" in
      routing-list-rule) jq '{rules:[.routing.rules[]|{rule_tag:(.ruleTag // ""),tag:.outboundTag}]}' live ;;
      *) echo "$1" >> calls; return 1 ;;
    esac
}
xray() {
    [ "$1 $2" = "api adrules" ] || return 1
    echo adrules >> calls
    [ "$fault" = ignored ] || cp "$4" live
}
echo domain:one.test > one.domains
echo domain:two.test > two.domains
dest=44
ss_basic_shunt_rule_ts=101
hot_reload_seed
if [ "$fault" = after_default ] || [ "$fault" = pending ]; then
    fallback=49
    hot_switch_default_node "$fallback" stage
    cp applied.tsv after_switch
fi
dest=53
ss_basic_shunt_rule_ts=102
# The default switch may have committed this timestamp before the rule edit ran.
if [ "$fault" = pending ]; then echo 102 > applied_rule_ts; fi
if [ "$fault" = content ]; then echo domain:changed.test > two.domains; fi
if [ "$fault" = drift ]; then jq '.routing.rules[0].outboundTag="other"' live > drift && mv drift live; fi
hot_reload_apply
if [ "$fault" = revert ]; then
    dest=44
    hot_reload_revert
fi
"""], cwd=root, env=dict(os.environ, HOT_STATE_DIR=tmp, XRAY_RUNTIME_CONF=str(root / "xray.json"),
                        XAPI_TOOL_BIN="api", XRAY_BIN="xray", fault=fault),
                    capture_output=True, text=True, timeout=15)
                expected = json.loads(json.dumps(rules))
                calls = (root / "calls").read_text().splitlines() if (root / "calls").exists() else []
                if fault in ("after_default", "pending"):
                    # A subsequent rule-only edit must not replay the full domain lists.
                    baseline = (root / "base.tsv").read_text()
                    self.assertIn("fss_default|44:NONE|", baseline)
                    self.assertEqual((root / "after_switch").read_text(),
                                     baseline.replace("fss_default|44:NONE|", "fss_default|49:NONE|"))
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(calls, ["adrules", "adrules"])
                    expected[0]["outboundTag"] = "proxy49"
                    expected[3]["outboundTag"] = "proxy53"
                    expected[-1]["outboundTag"] = "proxy49_d0"
                elif fault == "ok":
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    expected[3]["outboundTag"] = "proxy53"
                    self.assertIn("热重载完成。", result.stdout)
                    self.assertEqual(calls, ["adrules"])
                    self.assertEqual((root / "applied_rule_ts").read_text().strip(), "102")
                elif fault == "revert":
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(calls, ["adrules", "adrules"])
                    self.assertEqual((root / "applied_rule_ts").read_text().strip(), "101")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual((root / "applied_rule_ts").read_text().strip(), "101")
                    if fault in ("drift", "missing"):
                        self.assertEqual(calls, [])
                    if fault == "ignored":
                        self.assertEqual(calls, ["adrules", "adrules"])
                    if fault == "content":
                        self.assertNotIn("adrules", calls)
                self.assertEqual(json.loads((root / "xray.json").read_text())["routing"]["rules"], expected)
                if fault != "drift":
                    self.assertEqual(json.loads((root / "live").read_text())["routing"]["rules"], expected)

    def test_apply_repeat_revert_only_touch_owned_tags(self):
        # Replacing the domain list requires staging, unlike a pure retarget.
        # Internal routes are absent from the hot state by design.
        hot = HOT_RELOAD_SH.read_text()
        script = hot[hot.index("XRAY_API_SERVER="):hot.index("exec 9>>")]
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["sh", "-c", script + r"""
hot_require_ready() { :; }
hot_log() { echo "$*"; }
hot_ensure_targets_loaded() { :; }
hot_proxy_domains_sig() { echo same; }
hot_build_next_state() { cp "$ss_basic_shunt_rules" "$HOT_NEXT_FILE"; }
hot_runtime_target_tag() { echo "proxy$1"; }
dbus() {
    if [ "$1 $2" = "get ss_basic_shunt_rules" ]; then echo original; fi
    if [ "$1" = set ]; then echo "$2" >> writes; fi
}
run() { "$@"; }
api() {
    case "$1" in
        routing-list-rule) jq -Rn '{rules:[inputs | {rule_tag:.}]}' < live ;;
        routing-add-rule) echo "$5" >> live ;;
        routing-remove-rule)
            grep -Fxq "$5" live || return 1
            grep -Fxv "$5" live > updated && mv updated live ;;
        *) return 1 ;;
    esac
}
set -e
echo '{}' > xray.json
printf '%s\n' fss_in_socks fss_in_dns_udp fss_in_status_probe fss_webrtc fss_other_domain > internal
printf '%s\n' 'fss_web_domain|2|web.domains||||prepend' 'fss_default|1|||||append' > original
sed 's/|2|web.domains/|3|changed.domains/' original > changed
cat internal > live
cut -d '|' -f1 original >> live
cp live cold
ss_basic_shunt_rules=original
ss_basic_shunt_rule_ts=100
hot_reload_seed
ss_basic_shunt_rules=changed
# A short copy is still non-empty. Do not report a successful no-op, add
# routes behind the old default or start writing the saved DBus settings.
head -1 original > "$HOT_LAST_FILE"
if hot_reload_apply; then exit 1; fi
ss_basic_shunt_rule_ts=101
if hot_reload_apply; then exit 1; fi
if hot_reload_revert; then exit 1; fi
test ! -e writes
cmp cold live
cp original "$HOT_LAST_FILE"
for ss_basic_shunt_rule_ts in 101 101 102; do
    hot_reload_apply
    cat internal > expected
    printf '%s__%s\n' fss_web_domain "$ss_basic_shunt_rule_ts" fss_default "$ss_basic_shunt_rule_ts" >> expected
    cmp expected live
    tail -2 expected > tags
    cut -d '|' -f1 "$HOT_LAST_FILE" | cmp tags -
done
hot_reload_revert
cmp cold live
echo '{"routing":{"rules":[{"ruleTag":"fss_status_probe","domain":["www.google.com"]}]}}' > xray.json
ss_basic_shunt_rule_ts=103
rc=0
hot_reload_apply || rc=$?
test "$rc" = 10
cmp cold live
"""], cwd=tmp, env=dict(os.environ, HOT_STATE_DIR=tmp, XRAY_RUNTIME_CONF="xray.json", XAPI_TOOL_BIN="api"),
                capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_stale_or_unreadable_runtime_does_not_authorize_removal(self):
        fn = "\n".join(extract_shell_function(HOT_RELOAD_SH, name) for name in (
            "hot_remaining_rule_tags", "hot_remove_runtime_rules_except",
        ))
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["sh", "-c", fn + r"""
HOT_LAST_FILE=previous
echo 'fss_default|1|||||append' > previous
echo 'fss_default__2|2|||||append' > staged
hot_remove_rules_from_file() { echo attempted; }
hot_list_all_runtime_rule_tags() { cat live; }
for tags in missing 'fss_default' 'fss_default__2' 'fss_default fss_default fss_default__2' \
    'fss_default__2 fss_default' 'fss_default__1 fss_default fss_default__2'; do
    [ "$tags" = missing ] || printf '%s\n' $tags > live
    if hot_remove_runtime_rules_except staged; then exit 1; fi
done
printf '%s\n' fss_webrtc fss_default fss_default__2 > live
printf '%s\n' 'fss_webrtc|1|x||||prepend' 'fss_default|1|||||append' > previous
if hot_remove_runtime_rules_except staged; then exit 1; fi
echo 'fss_default|1|||||append' > previous
# The API can return success without removing anything, or lose a route.
if hot_remove_runtime_rules_except staged; then exit 1; fi
hot_remove_rules_from_file() { echo fss_default__2 > live; }
if hot_remove_runtime_rules_except staged; then exit 1; fi
printf '%s\n' fss_webrtc fss_default fss_default__2 > live
hot_remove_rules_from_file() { printf '%s\n' fss_webrtc fss_default__2 > live; }
hot_remove_runtime_rules_except staged || exit 1
"""], cwd=tmp, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "attempted\n")

    @unittest.skipUnless(os.getenv("FSS_XRAY_QEMU"), "requires unpacked HND Xray and QEMU")
    def test_xray_http_probe_and_client_routes(self):
        # Keep traffic on loopback. The local address on a redirected socket is
        # 127.0.0.1 / ::1 for OUTPUT. Use 127.0.0.2 as a distinct ingress address.
        qemu = os.environ["FSS_XRAY_QEMU"]
        xray = os.environ["FSS_XRAY_BINARY"]
        version = (ROOT / "tool/status-tool/VERSION").read_text().strip()
        status_tool = ROOT / f"binaries/status-tool/status-tool-v{version}-linux-x86_64"
        emit = extract_shell_function(SHUNT_SH, "fss_shunt_emit_status_probe_route_rule")
        with tempfile.TemporaryDirectory() as tmp:
            raw = subprocess.check_output(["sh", "-ec", emit + r"""
ss_basic_proxy_ipv6=1
FSS_SHUNT_RUNTIME_OUTBOUND_DIR=$PWD
echo '{}' > 9_outbounds.json
fss_shunt_needs_ipv6_inbound() { return 0; }
fss_shunt_get_ipv6_outbound_mode() { echo node; }
fss_shunt_get_ipv6_proxy_target() { echo 9; }
fss_shunt_emit_status_probe_route_rule 1
"""], cwd=tmp, text=True)
            rules = json.loads("[" + raw + "]")
            rules += [
                {"type": "field", "domain": ["domain:google.com", "domain:google.com.hk",
                                             "domain:microsoft.com", "domain:apple.com"], "outboundTag": "user"},
                {"type": "field", "network": "tcp", "outboundTag": "fallback"},
            ]
            # Each outbound forwards to a distinct local HTTP listener.
            sinks = {}
            for tag in ("proxy1", "proxy9", "user", "fallback"):
                sock = socket.socket()
                self.addCleanup(sock.close)
                sock.bind(("127.0.0.1", 0))
                sock.listen()
                sock.settimeout(3)
                sinks[tag] = sock
            inbounds = []
            for addr, tag in [("127.0.0.1", "tproxy-in"), ("::1", "tproxy-in-v6")]:
                with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET) as reserve:
                    reserve.bind((addr, 0))
                    port = reserve.getsockname()[1]
                inbounds.append({
                    "tag": tag, "listen": addr, "port": port, "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True},
                })
            config = {"inbounds": inbounds, "routing": {"rules": rules},
                      "outbounds": [{"tag": k, "protocol": "freedom",
                                     "settings": {"redirect": "127.0.0.1:%d" % s.getsockname()[1]}}
                                    for k, s in sinks.items()]}
            path = Path(tmp) / "xray.json"

            def check(client_ip, host, expected, method="GET", agent="browser"):
                port = inbounds[int(":" in client_ip)]["port"]
                with socket.create_connection((client_ip, port), timeout=3) as client:
                    request = f"{method} /search HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n\r\n"
                    client.sendall(request.encode())
                    with sinks[expected].accept()[0] as peer:
                        peer.settimeout(3)
                        with peer.makefile("rb") as stream:
                            self.assertEqual(stream.read(len(request)), request.encode())

            for address in ("127.0.0.1", "127.0.0.2"):
                inbounds[0]["listen"] = address
                path.write_text(json.dumps(config))
                proc = subprocess.Popen([qemu, xray, "run", "-c", path], cwd=tmp)
                try:
                    for _ in range(100):
                        if proc.poll() is not None:
                            self.fail(f"Xray exited with {proc.returncode}")
                        try:
                            # A bare TCP readiness check would itself reach the fallback.
                            check(address, "unrelated.invalid", "fallback")
                            break
                        except ConnectionRefusedError:
                            time.sleep(0.1)
                    else:
                        self.fail("Xray did not start")
                    if address == "127.0.0.1":
                        # Check the actual status-tool request, including its method and UA.
                        url = f"http://127.0.0.1:{inbounds[0]['port']}/generate_204"
                        with subprocess.Popen([status_tool, "once", "--url", url, "--warmup", "0",
                                               "--attempts", "1"], stdout=subprocess.PIPE) as tool:
                            with sinks["proxy1"].accept()[0] as peer:
                                peer.settimeout(3)
                                self.assertIn(b"HEAD /generate_204", peer.recv(1024))
                                peer.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            output = tool.communicate(timeout=5)[0]
                            self.assertTrue(json.loads(output)["results"][0]["ok"], output)
                    for host in ("www.google.com", "www.google.com.hk", "storeedge.microsoft.com", "www.apple.com"):
                        check(address, host, "user")
                    check(address, "www.google.com", "user", "HEAD")
                    check(address, "www.google.com", "user", "GET", "status-tool/0.1.3")
                    check(address, "www.google.com", "proxy1" if address == "127.0.0.1" else "user",
                          "HEAD", "status-tool/0.1.3")
                    check("::1", "www.google.com", "user")
                    check("::1", "www.google.com", "proxy9", "HEAD", "status-tool/0.1.3")
                finally:
                    proc.terminate()
                    proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
