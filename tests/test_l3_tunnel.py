import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_chain_proxy import (
    HOT_RELOAD_PATH,
    NODE_COMMON_PATH,
    SHUNT_PATH,
    SUBSCRIBE_PATH,
    WEBTEST_GEN_PATH,
    b64_json,
    extract_functions,
    make_fake_dbus_harness,
)
from test_partial_reload import ROOT, SSCONFIG_PATH

HOT_SWITCH_PATH = ROOT / "fancyss" / "scripts" / "ss_xray_hot_switch.sh"
XRAY_BIN_ARM64 = ROOT / "fancyss" / "bin-hnd_v8" / "xray"

# Deterministic dummy test keys (never used in production)
WG_PRIV = "GAEQ+NpuSsJSzSmQ67XX1Wl8ZM8kZikE25vYTekxkWg="
WG_PUB = "QrTDXchblR1+VFkMh8RfcxLTW29yfOzwArtVq1rrxzg="
WG_PSK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
P256_PKCS8 = (
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgf9YaDfuFO3yzZ7GeG/"
    "WxrNCIkusc1NGxxJFtCJ28dh2hRANCAASzbRiDHe/W6cfqVhs3KuKepOWyrr70DaC0"
    "l1yYmLtUSAaGUiVZ0FwblBw6mk0QxLbcsw70qpnt+GRzCZdNFBz0"
)
P256_SEC1 = (
    "MHcCAQEEIH/WGg37hTt8s2exnhv1sazQiJLrHNTRscSRbQidvHYdoAoGCCqGSM49Aw"
    "EHoUQDQgAEs20Ygx3v1unH6lYbNyrinqTlsq6+9A2gtJdcmJi7VEgGhlIlWdBcG5Qc"
    "OppNEMS23LMO9KqZ7fhkcwmXTRQc9A=="
)
P256_SPKI = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEs20Ygx3v1unH6lYbNyrinqTlsq6+9A"
    "2gtJdcmJi7VEgGhlIlWdBcG5QcOppNEMS23LMO9KqZ7fhkcwmXTRQc9A=="
)
P384_PKCS8 = (
    "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBW6B1i8v07YEawSTYh79"
    "4KalOhIvfwp+L2uSBzQxkoEL952ICRruZhyKj7QNIYXjihZANiAAQCdlSyuh0rsY64"
    "YBwd4R0mDOsJpbulv3URN4ks8BDek4Jn1UrgjkOEPq2gN84x/qTYf35sNFa4lZwgx/"
    "icptKpSPRtH8qR71zinuYqkl2z7klXT+8WuJuAEkMc7q37l/8="
)
ED25519_PKCS8 = "MC4CAQAwBQYDK2VwBCIEIDCD9N6iraHtMT8I+tKN+rjHCiGP1FL5xLwHAuSILdfC"


def run_sh(script, env=None):
    busybox = os.environ.get("FSS_TEST_BUSYBOX", "").strip()
    cmd = [busybox, "sh", "-ec", script] if busybox else ["sh", "-ec", script]
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(cmd, capture_output=True, text=True, env=merged_env)


def xray_test_config(config_obj):
    qemu = shutil.which("qemu-aarch64")
    if not qemu or not XRAY_BIN_ARM64.is_file():
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fp:
        json.dump(config_obj, fp, ensure_ascii=False, indent=2)
        cfg_path = fp.name
    try:
        return subprocess.run(
            [qemu, str(XRAY_BIN_ARM64), "run", "-test", "-c", cfg_path],
            capture_output=True,
            text=True,
        )
    finally:
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def make_front_vless_outbound(tag="front"):
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": "front.example.com",
                    "port": 443,
                    "users": [
                        {
                            "id": "11111111-2222-3333-4444-555555555555",
                            "encryption": "none",
                        }
                    ],
                }
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "front.example.com"},
        },
    }


def wrap_xray_test_config(outbounds):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "dokodemo",
                "port": 3333,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
            }
        ],
        "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"}],
    }


class L3TunnelBuilderAndXrayTests(unittest.TestCase):
    def test_wireguard_direct_finalmask_and_xray_run_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {})
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
out1="{tmp}/wg_salamander.json"
out2="{tmp}/wg_noise.json"
out3="{tmp}/wg_custom.json"
out4="{tmp}/wg_chain.json"

L3_TAG="proxy" L3_PROTO="wireguard" L3_SERVER="2001:db8::1" L3_PORT="51820" \
L3_DOMAIN_STRATEGY="ForceIPv6" L3_REMOTE_DNS="1.1.1.1,2606:4700:4700::1111" \
WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" WG_PRESHARED_KEY="{WG_PSK}" \
WG_LOCAL_ADDR="172.16.0.2/32,2606:4700:110::2/128" WG_RESERVED="010203" \
WG_MTU="1280" WG_KEEPALIVE="25" WG_NO_KERNEL_TUN="1" \
WG_FM_MODE="salamander" WG_FM_PASS="my-secret-pass" \
fss_build_l3_outbound_json > "${{out1}}"

L3_TAG="proxy" L3_PROTO="wireguard" L3_SERVER="wg.example.com" L3_PORT="2408" \
L3_DOMAIN_STRATEGY="ForceIP" \
WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" \
WG_LOCAL_ADDR="10.0.0.2/32" WG_RESERVED="AQID" \
WG_MTU="1360" WG_KEEPALIVE="0" WG_NO_KERNEL_TUN="0" \
WG_FM_MODE="noise" \
fss_build_l3_outbound_json > "${{out2}}"

custom_fm_b64="$(printf '%s' '{{"udp":[{{"type":"salamander","settings":{{"password":"abc"}}}},{{"type":"noise","settings":{{"reset":"0","noise":[{{"rand":"10-30","delay":"5-10"}}]}}}}]}}' | base64 | tr -d '\\n')"
L3_TAG="proxy" L3_PROTO="wireguard" L3_SERVER="198.51.100.10" L3_PORT="51820" \
WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" \
WG_LOCAL_ADDR="172.16.0.2/32" \
WG_MTU="1280" WG_KEEPALIVE="25" WG_NO_KERNEL_TUN="1" \
WG_FM_MODE="custom" L3_FINALMASK_JSON="${{custom_fm_b64}}" \
fss_build_l3_outbound_json > "${{out3}}"

L3_TAG="proxy" L3_PROTO="wireguard" L3_SERVER="198.51.100.11" L3_PORT="51820" \
L3_DOMAIN_STRATEGY="ForceIP" L3_HAS_DIALER="1" \
WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" \
WG_LOCAL_ADDR="172.16.0.2/32,2606:4700:110::2/128" WG_RESERVED="1,2,3" \
WG_MTU="1280" WG_KEEPALIVE="25" WG_NO_KERNEL_TUN="0" \
WG_FM_MODE="salamander" WG_FM_PASS="skip-me" \
fss_build_l3_outbound_json > "${{out4}}"
fss_xray_inject_dialer_proxy_to_outbound_file "${{out4}}" "front"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            ob1 = json.loads((Path(tmp) / "wg_salamander.json").read_text(encoding="utf-8"))
            self.assertEqual(ob1["protocol"], "wireguard")
            self.assertEqual(ob1["settings"]["peers"][0]["endpoint"], "[2001:db8::1]:51820")
            self.assertEqual(ob1["settings"]["reserved"], [1, 2, 3])
            self.assertTrue(ob1["settings"]["noKernelTun"])
            self.assertEqual(ob1["settings"]["remoteDNS"], ["1.1.1.1", "2606:4700:4700::1111"])
            self.assertNotIn("workers", ob1["settings"])
            self.assertEqual(ob1["streamSettings"]["finalmask"]["udp"][0]["type"], "salamander")
            self.assertEqual(ob1["streamSettings"]["sockopt"]["domainStrategy"], "ForceIPv6")

            ob2 = json.loads((Path(tmp) / "wg_noise.json").read_text(encoding="utf-8"))
            self.assertEqual(ob2["settings"]["peers"][0]["endpoint"], "wg.example.com:2408")
            self.assertEqual(ob2["settings"]["reserved"], [1, 2, 3])
            self.assertFalse(ob2["settings"]["noKernelTun"])
            self.assertNotIn("keepAlive", ob2["settings"]["peers"][0])
            self.assertEqual(ob2["streamSettings"]["finalmask"]["udp"][0]["type"], "noise")

            ob3 = json.loads((Path(tmp) / "wg_custom.json").read_text(encoding="utf-8"))
            self.assertEqual(len(ob3["streamSettings"]["finalmask"]["udp"]), 2)
            self.assertEqual(ob3["streamSettings"]["finalmask"]["udp"][-1]["type"], "noise")

            ob4 = json.loads((Path(tmp) / "wg_chain.json").read_text(encoding="utf-8"))
            self.assertTrue(ob4["settings"]["noKernelTun"])
            self.assertEqual(ob4["streamSettings"]["sockopt"]["dialerProxy"], "front")
            self.assertNotIn("finalmask", ob4["streamSettings"])

            # Verify all 4 with real bundled Xray binary when qemu-aarch64 is available
            for name, obs in [
                ("wg_salamander", [ob1]),
                ("wg_noise", [ob2]),
                ("wg_custom", [ob3]),
                ("wg_chain", [ob4, make_front_vless_outbound("front")]),
            ]:
                xres = xray_test_config(wrap_xray_test_config(obs))
                if xres is not None:
                    self.assertEqual(
                        xres.returncode,
                        0,
                        f"xray run -test failed for {name}: {xres.stdout}\n{xres.stderr}",
                    )
                    self.assertIn("Configuration OK.", xres.stdout)

    def test_wireguard_validation_rejects_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {})
            bad_udphop = base64.b64encode(
                json.dumps(
                    {
                        "udp": [
                            {"type": "udphop", "settings": {"port": "20000-20010"}},
                            {"type": "salamander", "settings": {"password": "abc"}},
                        ]
                    }
                ).encode("utf-8")
            ).decode("ascii")
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"

# 1. Invalid WG key (not 44-char base64)
if L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="short" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_KEY_ACCEPTED"; exit 1
fi

# 2. Invalid reserved (>255)
if L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" WG_RESERVED="1,300,3" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_RESERVED_ACCEPTED"; exit 1
fi

# 3. Invalid MTU (<1280)
if L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" WG_MTU="400" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_MTU_ACCEPTED"; exit 1
fi

# 4. udphop not last in custom FinalMask
if L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" WG_FM_MODE="custom" L3_FINALMASK_JSON="{bad_udphop}" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_UDPHOP_ACCEPTED"; exit 1
fi

# 5. Invalid remoteDNS (non-IP domain)
if L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="{WG_PRIV}" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" L3_REMOTE_DNS="dns.google" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_RDNS_ACCEPTED"; exit 1
fi

echo "ALL_REJECTED"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("ALL_REJECTED", res.stdout)

    def test_masque_standard_and_warp_h2_h3_and_xray_run_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {})
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
out_std_h2="{tmp}/mq_std_h2.json"
out_std_h3="{tmp}/mq_std_h3.json"
out_warp_h3="{tmp}/mq_warp_h3.json"
out_warp_sec1_h2="{tmp}/mq_warp_sec1_h2.json"

L3_TAG="proxy" L3_PROTO="masque" L3_SERVER="masque.example.com" L3_PORT="443" \
L3_DOMAIN_STRATEGY="ForceIP" L3_REMOTE_DNS="1.1.1.1" \
MASQUE_MODE="standard" MASQUE_ALPN="h2" MASQUE_FINGERPRINT="chrome" \
MASQUE_HOST="masque.example.com" MASQUE_PATH="/.well-known/masque/ip/*/*/" \
MASQUE_USER="alice" MASQUE_PASS="p:w:123" \
fss_build_l3_outbound_json > "${{out_std_h2}}"
fss_xray_inject_dialer_proxy_to_outbound_file "${{out_std_h2}}" "front"

L3_TAG="proxy" L3_PROTO="masque" L3_SERVER="198.51.100.20" L3_PORT="443" \
MASQUE_MODE="standard" MASQUE_ALPN="h3" MASQUE_SNI="edge.example.com" \
MASQUE_FINGERPRINT="firefox" \
fss_build_l3_outbound_json > "${{out_std_h3}}"
fss_xray_inject_dialer_proxy_to_outbound_file "${{out_std_h3}}" "front"

L3_TAG="proxy" L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" \
L3_DOMAIN_STRATEGY="ForceIP" \
MASQUE_MODE="warp" MASQUE_ALPN="h3" MASQUE_SNI="consumer-masque.cloudflareclient.com" \
MASQUE_FINGERPRINT="chrome" \
MASQUE_USER="ignored_user" MASQUE_PASS="ignored_pass" \
MASQUE_WARP_PRIVKEY="{P256_PKCS8}" MASQUE_WARP_PUBKEY="{P256_SPKI}" \
MASQUE_LOCAL_ADDR="172.16.0.2,2606:4700:110::2" \
fss_build_l3_outbound_json > "${{out_warp_h3}}"
fss_xray_inject_dialer_proxy_to_outbound_file "${{out_warp_h3}}" "front"

L3_TAG="proxy" L3_PROTO="masque" L3_SERVER="162.159.198.2" L3_PORT="443" \
MASQUE_MODE="warp" MASQUE_ALPN="h2" MASQUE_SNI="consumer-masque.cloudflareclient.com" \
MASQUE_WARP_PRIVKEY="{P256_SEC1}" MASQUE_WARP_PUBKEY="{P256_SPKI}" \
MASQUE_LOCAL_ADDR="172.16.0.2" \
fss_build_l3_outbound_json > "${{out_warp_sec1_h2}}"
fss_xray_inject_dialer_proxy_to_outbound_file "${{out_warp_sec1_h2}}" "front"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            std_h2 = json.loads((Path(tmp) / "mq_std_h2.json").read_text(encoding="utf-8"))
            self.assertEqual(std_h2["protocol"], "masque")
            self.assertEqual(std_h2["streamSettings"]["tlsSettings"]["alpn"], ["h2"])
            self.assertEqual(std_h2["streamSettings"]["tlsSettings"]["serverName"], "masque.example.com")
            self.assertEqual(std_h2["streamSettings"]["masqueSettings"]["user"], "alice")
            self.assertEqual(std_h2["streamSettings"]["masqueSettings"]["pass"], "p:w:123")
            self.assertNotIn("warp", std_h2["streamSettings"]["masqueSettings"])
            self.assertEqual(std_h2["streamSettings"]["sockopt"]["dialerProxy"], "front")

            std_h3 = json.loads((Path(tmp) / "mq_std_h3.json").read_text(encoding="utf-8"))
            self.assertEqual(std_h3["streamSettings"]["tlsSettings"]["alpn"], ["h3"])
            self.assertEqual(std_h3["streamSettings"]["tlsSettings"]["serverName"], "edge.example.com")

            warp_h3 = json.loads((Path(tmp) / "mq_warp_h3.json").read_text(encoding="utf-8"))
            self.assertEqual(warp_h3["protocol"], "masque")
            mq_w = warp_h3["streamSettings"]["masqueSettings"]
            self.assertNotIn("user", mq_w)
            self.assertNotIn("pass", mq_w)
            self.assertEqual(mq_w["warp"]["privateKey"], P256_PKCS8)
            self.assertEqual(mq_w["warp"]["publicKey"], P256_SPKI)
            self.assertEqual(mq_w["warp"]["address"], ["172.16.0.2/32", "2606:4700:110::2/128"])
            self.assertEqual(warp_h3["streamSettings"]["tlsSettings"]["alpn"], ["h3"])

            warp_sec1 = json.loads((Path(tmp) / "mq_warp_sec1_h2.json").read_text(encoding="utf-8"))
            self.assertEqual(warp_sec1["streamSettings"]["tlsSettings"]["alpn"], ["h2"])
            self.assertEqual(warp_sec1["streamSettings"]["masqueSettings"]["warp"]["privateKey"], P256_SEC1)

            for name, ob in [
                ("std_h2", std_h2),
                ("std_h3", std_h3),
                ("warp_h3", warp_h3),
                ("warp_sec1_h2", warp_sec1),
            ]:
                xres = xray_test_config(wrap_xray_test_config([ob, make_front_vless_outbound("front")]))
                if xres is not None:
                    self.assertEqual(
                        xres.returncode,
                        0,
                        f"xray run -test failed for {name}: {xres.stdout}\n{xres.stderr}",
                    )
                    self.assertIn("Configuration OK.", xres.stdout)

    def test_masque_validation_rejects_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {})
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"

# 1. user contains ':'
if L3_PROTO="masque" L3_SERVER="masque.example.com" L3_PORT="443" MASQUE_MODE="standard" MASQUE_USER="bad:user" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_USER_ACCEPTED"; exit 1
fi

# 2. path does not start with '/'
if L3_PROTO="masque" L3_SERVER="masque.example.com" L3_PORT="443" MASQUE_MODE="standard" MASQUE_PATH="masque/ip" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "BAD_PATH_ACCEPTED"; exit 1
fi

# 3. WARP P-384 private key rejected
if L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" MASQUE_MODE="warp" MASQUE_WARP_PRIVKEY="{P384_PKCS8}" MASQUE_WARP_PUBKEY="{P256_SPKI}" MASQUE_LOCAL_ADDR="172.16.0.2" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "P384_ACCEPTED"; exit 1
fi

# 4. WARP Ed25519 private key rejected
if L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" MASQUE_MODE="warp" MASQUE_WARP_PRIVKEY="{ED25519_PKCS8}" MASQUE_WARP_PUBKEY="{P256_SPKI}" MASQUE_LOCAL_ADDR="172.16.0.2" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "ED25519_ACCEPTED"; exit 1
fi

# 5. WARP >1 IPv4 address rejected
if L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" MASQUE_MODE="warp" MASQUE_WARP_PRIVKEY="{P256_PKCS8}" MASQUE_WARP_PUBKEY="{P256_SPKI}" MASQUE_LOCAL_ADDR="172.16.0.2,172.16.0.3" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "MULTI_V4_ACCEPTED"; exit 1
fi

# 6. WARP >1 IPv6 address rejected
if L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" MASQUE_MODE="warp" MASQUE_WARP_PRIVKEY="{P256_PKCS8}" MASQUE_WARP_PUBKEY="{P256_SPKI}" MASQUE_LOCAL_ADDR="2606:4700:110::2,2606:4700:110::3" fss_build_l3_outbound_json >/dev/null 2>&1; then
  echo "MULTI_V6_ACCEPTED"; exit 1
fi

echo "ALL_MASQUE_REJECTED"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("ALL_MASQUE_REJECTED", res.stdout)


class L3EndpointAndChainRulesTests(unittest.TestCase):
    def test_endpoint_extractors_rewriters_and_hot_switch_helpers(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            wg_custom = {
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "wireguard",
                        "settings": {
                            "secretKey": WG_PRIV,
                            "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
                            "peers": [{"publicKey": WG_PUB, "endpoint": "[2001:db8::9]:51820"}],
                        },
                    }
                ]
            }
            mq_custom = {
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "masque",
                        "settings": {"address": "masque-custom.example.com", "port": 443},
                    }
                ]
            }
            nodes = {
                "1": {
                    "_schema": 2,
                    "_id": "1",
                    "type": "10",
                    "name": "WG-V6",
                    "l3_proto": "wireguard",
                    "server": "2001:db8::5",
                    "port": "51820",
                    "wg_secret_key": WG_PRIV,
                    "wg_public_key": WG_PUB,
                    "wg_local_addr": "172.16.0.2/32",
                },
                "2": {
                    "_schema": 2,
                    "_id": "2",
                    "type": "10",
                    "name": "MQ-Std",
                    "l3_proto": "masque",
                    "server": "mq.example.com",
                    "port": "443",
                    "masque_mode": "standard",
                    "masque_alpn": "h2",
                },
                "3": {
                    "_schema": 2,
                    "_id": "3",
                    "type": "4",
                    "name": "Custom-WG",
                    "xray_use_json": "1",
                    "xray_json": json.dumps(wg_custom, separators=(",", ":")),
                },
                "4": {
                    "_schema": 2,
                    "_id": "4",
                    "type": "4",
                    "name": "Custom-MQ",
                    "xray_use_json": "1",
                    "xray_json": json.dumps(mq_custom, separators=(",", ":")),
                },
            }
            kv = {"fss_data_schema": "2", "fss_node_order": "1,2,3,4"}
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)

            wg_file = Path(tmp) / "wg_ob.json"
            wg_file.write_text(json.dumps(wg_custom["outbounds"][0]), encoding="utf-8")
            mq_file = Path(tmp) / "mq_ob.json"
            mq_file.write_text(json.dumps(mq_custom["outbounds"][0]), encoding="utf-8")
            wg_cfg = Path(tmp) / "wg_cfg.json"
            wg_cfg.write_text(json.dumps(wg_custom), encoding="utf-8")

            ssconfig_fns = extract_functions(
                SSCONFIG_PATH,
                [
                    "extract_xray_outbound_server_addr",
                    "rewrite_xray_like_outbound_server",
                ],
            )
            has_hot_switch = HOT_SWITCH_PATH.exists()
            hs_fns = extract_functions(
                HOT_SWITCH_PATH,
                [
                    "hot_switch_node_eligible",
                    "hot_switch_extract_outbound_addr",
                ],
            ) if has_hot_switch else ""
            hs_lines = f"""
printf 'HS_WG=%s\\n' "$(hot_switch_extract_outbound_addr "{wg_file}")"
printf 'HS_MQ=%s\\n' "$(hot_switch_extract_outbound_addr "{mq_file}")"
hot_switch_node_eligible 1 && echo "HS_ELIG_10=yes" || echo "HS_ELIG_10=no"
""" if has_hot_switch else ""
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
{ssconfig_fns}
{hs_fns}
printf 'HP1=%s\\n' "$(fss_get_node_server_host_port 1 | tr '\\n' '|')"
printf 'HP2=%s\\n' "$(fss_get_node_server_host_port 2 | tr '\\n' '|')"
printf 'HP3=%s\\n' "$(fss_get_node_server_host_port 3 | tr '\\n' '|')"
printf 'HP4=%s\\n' "$(fss_get_node_server_host_port 4 | tr '\\n' '|')"
printf 'HOSTS=%s\\n' "$(fss_list_node_server_hosts_v2_fast | tr '\\n' ',')"
printf 'L3_IDS=%s\\n' "$(fss_l3_tunnel_ids | tr '\\n' ',')"
printf 'EXT_WG=%s\\n' "$(extract_xray_outbound_server_addr "{wg_file}")"
printf 'EXT_MQ=%s\\n' "$(extract_xray_outbound_server_addr "{mq_file}")"
{hs_lines}
rewrite_xray_like_outbound_server "{wg_cfg}" "2001:db8::99"
printf 'REWRITTEN_V6=%s\\n' "$(jq -r '.outbounds[0].settings.peers[0].endpoint' "{wg_cfg}")"
rewrite_xray_like_outbound_server "{wg_cfg}" "198.51.100.77"
printf 'REWRITTEN_V4=%s\\n' "$(jq -r '.outbounds[0].settings.peers[0].endpoint' "{wg_cfg}")"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out["HP1"].rstrip("|"), "2001:db8::5|51820")
            self.assertEqual(out["HP2"].rstrip("|"), "mq.example.com|443")
            self.assertEqual(out["HP3"].rstrip("|"), "2001:db8::9|51820")
            self.assertEqual(out["HP4"].rstrip("|"), "masque-custom.example.com|443")
            self.assertEqual(out["HOSTS"], "2001:db8::5,mq.example.com,2001:db8::9,masque-custom.example.com,")
            self.assertEqual(out["L3_IDS"], "1,2,3,4,")
            self.assertEqual(out["EXT_WG"], "2001:db8::9")
            self.assertEqual(out["EXT_MQ"], "masque-custom.example.com")
            if has_hot_switch:
                self.assertEqual(out["HS_WG"], "2001:db8::9")
                self.assertEqual(out["HS_MQ"], "masque-custom.example.com")
                self.assertEqual(out["HS_ELIG_10"], "yes")
            self.assertEqual(out["REWRITTEN_V6"], "[2001:db8::99]:51820")
            self.assertEqual(out["REWRITTEN_V4"], "198.51.100.77:51820")

    def test_d2_d3_and_udp_mux_chain_validation_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            custom_wg = {
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "wireguard",
                        "settings": {
                            "secretKey": WG_PRIV,
                            "address": ["172.16.0.2/32"],
                            "peers": [{"publicKey": WG_PUB, "endpoint": "1.1.1.1:51820"}],
                        },
                    }
                ]
            }
            custom_http = {
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "http",
                        "settings": {"servers": [{"address": "http.example.com", "port": 8080}]},
                    }
                ]
            }
            nodes = {
                # Front candidates
                "1": {"_schema": 2, "_id": "1", "type": "4", "name": "VLESS-Front", "server": "v.example.com", "port": "443"},
                "2": {"_schema": 2, "_id": "2", "type": "0", "name": "SS-Front", "server": "ss.example.com", "port": "8388", "ss_obfs": "0"},
                "3": {"_schema": 2, "_id": "3", "type": "4", "name": "HTTP-TCP-Only", "xray_use_json": "1", "xray_json": json.dumps(custom_http)},
                "4": {"_schema": 2, "_id": "4", "type": "3", "name": "VMess-Mux", "server": "vm.example.com", "port": "443", "v2ray_mux_enable": "1"},
                # L3 nodes
                "10": {"_schema": 2, "_id": "10", "type": "10", "name": "WG-Direct", "l3_proto": "wireguard", "server": "wg.example.com", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32", "wg_mtu": "1280"},
                "11": {"_schema": 2, "_id": "11", "type": "10", "name": "WG-over-SS", "l3_proto": "wireguard", "server": "wg.example.com", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32", "wg_mtu": "1420", "wg_fm_mode": "salamander", "_dialer_proxy": "2"},
                "12": {"_schema": 2, "_id": "12", "type": "10", "name": "MQ-H3-over-SS", "l3_proto": "masque", "server": "mq.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h3", "_dialer_proxy": "2"},
                "13": {"_schema": 2, "_id": "13", "type": "10", "name": "MQ-H2-over-SS", "l3_proto": "masque", "server": "mq.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h2", "_dialer_proxy": "2"},
                "14": {"_schema": 2, "_id": "14", "type": "10", "name": "MQ-H2-over-HTTP", "l3_proto": "masque", "server": "mq.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h2", "_dialer_proxy": "3"},
                "15": {"_schema": 2, "_id": "15", "type": "10", "name": "WG-over-HTTP", "l3_proto": "wireguard", "server": "wg.example.com", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32", "_dialer_proxy": "3"},
                "16": {"_schema": 2, "_id": "16", "type": "10", "name": "MQ-H3-over-HTTP", "l3_proto": "masque", "server": "mq.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h3", "_dialer_proxy": "3"},
                "17": {"_schema": 2, "_id": "17", "type": "10", "name": "WG-over-Mux", "l3_proto": "wireguard", "server": "wg.example.com", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32", "_dialer_proxy": "4"},
                # D2 violations: using type=10 or custom WG JSON as front hop
                "20": {"_schema": 2, "_id": "20", "type": "4", "name": "VLESS-over-WG", "server": "v2.example.com", "port": "443", "_dialer_proxy": "10"},
                "21": {"_schema": 2, "_id": "21", "type": "4", "name": "Custom-WG", "xray_use_json": "1", "xray_json": json.dumps(custom_wg)},
                "22": {"_schema": 2, "_id": "22", "type": "4", "name": "VLESS-over-CustomWG", "server": "v3.example.com", "port": "443", "_dialer_proxy": "21"},
                "23": {"_schema": 2, "_id": "23", "type": "4", "name": "VLESS-over-MQ", "server": "v4.example.com", "port": "443", "_dialer_proxy": "13"},
            }
            kv = {"fss_data_schema": "2", "fss_node_order": ",".join(nodes.keys())}
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)

            script = f"""
{harness}
. "{NODE_COMMON_PATH}"

# D3: WG over SS -> allow + FRONT_SS_NATIVE_UDP + WG_CHAIN_MTU_HIGH + WG_FM_SKIPPED_IN_CHAIN
fss_chain_resolve_node_hops 11 >/dev/null
printf 'W11=%s\\n' "$(printf '%s' "${{FSS_CHAIN_WARNINGS}}" | tr '\\n' ',')"

# D3: MASQUE/H3 over SS -> allow + FRONT_SS_NATIVE_UDP
fss_chain_resolve_node_hops 12 >/dev/null
printf 'W12=%s\\n' "$(printf '%s' "${{FSS_CHAIN_WARNINGS}}" | tr '\\n' ',')"

# D3: MASQUE/H2 over SS -> allow + NO FRONT_SS_NATIVE_UDP warning
fss_chain_resolve_node_hops 13 >/dev/null
printf 'W13=%s\\n' "$(printf '%s' "${{FSS_CHAIN_WARNINGS}}" | tr '\\n' ',')"

# MASQUE/H2 over TCP-only HTTP front -> allow
fss_chain_resolve_node_hops 14 >/dev/null && echo "R14=ok"

# WG over TCP-only HTTP front -> FRONT_UDP_UNSUPPORTED
if fss_chain_resolve_node_hops 15 >/dev/null 2>&1; then echo "R15=unexpected_ok"; exit 1; fi
printf 'E15=%s\\n' "${{FSS_CHAIN_ERROR_CODE}}"

# MASQUE/H3 over TCP-only HTTP front -> FRONT_UDP_UNSUPPORTED
if fss_chain_resolve_node_hops 16 >/dev/null 2>&1; then echo "R16=unexpected_ok"; exit 1; fi
printf 'E16=%s\\n' "${{FSS_CHAIN_ERROR_CODE}}"

# WG over VMess Mux front -> Warning FRONT_MUX_CONFLICT & allow
fss_chain_resolve_node_hops 17 >/dev/null
printf 'W17=%s\\n' "$(printf '%s' "${{FSS_CHAIN_WARNINGS}}" | tr '\\n' ',')"

# D2: type=10 WG as front -> L3_FRONT_DISALLOWED
if fss_chain_resolve_node_hops 20 >/dev/null 2>&1; then echo "R20=unexpected_ok"; exit 1; fi
printf 'E20=%s\\n' "${{FSS_CHAIN_ERROR_CODE}}"

# D2: custom WG JSON as front -> L3_FRONT_DISALLOWED
if fss_chain_resolve_node_hops 22 >/dev/null 2>&1; then echo "R22=unexpected_ok"; exit 1; fi
printf 'E22=%s\\n' "${{FSS_CHAIN_ERROR_CODE}}"

# D2: type=10 MASQUE as front -> L3_FRONT_DISALLOWED
if fss_chain_resolve_node_hops 23 >/dev/null 2>&1; then echo "R23=unexpected_ok"; exit 1; fi
printf 'E23=%s\\n' "${{FSS_CHAIN_ERROR_CODE}}"

# Capability split verification
fss_node_can_use_dialer_proxy 10 && echo "USE10=yes"
fss_node_can_be_dialer_proxy 10 && echo "BE10=yes" || echo "BE10=no"
fss_node_can_use_dialer_proxy 21 && echo "USE21=yes"
fss_node_can_be_dialer_proxy 21 && echo "BE21=yes" || echo "BE21=no"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertIn("FRONT_SS_NATIVE_UDP", out["W11"])
            self.assertIn("WG_CHAIN_MTU_HIGH", out["W11"])
            self.assertIn("WG_FM_SKIPPED_IN_CHAIN", out["W11"])
            self.assertIn("FRONT_SS_NATIVE_UDP", out["W12"])
            self.assertEqual(out["W13"], "")
            self.assertEqual(out["R14"], "ok")
            self.assertEqual(out["E15"], "FRONT_UDP_UNSUPPORTED")
            self.assertEqual(out["E16"], "FRONT_UDP_UNSUPPORTED")
            self.assertIn("FRONT_MUX_CONFLICT", out["W17"])
            self.assertEqual(out["E20"], "L3_FRONT_DISALLOWED")
            self.assertEqual(out["E22"], "L3_FRONT_DISALLOWED")
            self.assertEqual(out["E23"], "L3_FRONT_DISALLOWED")
            self.assertEqual(out["USE10"], "yes")
            self.assertEqual(out["BE10"], "no")
            self.assertEqual(out["USE21"], "yes")
            self.assertEqual(out["BE21"], "no")

    def test_d4_ipv6_preflight_single_node_and_mode7(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            nodes = {
                "1": {"_schema": 2, "_id": "1", "type": "10", "name": "WG-V4Only", "l3_proto": "wireguard", "server": "1.1.1.1", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32"},
                "2": {"_schema": 2, "_id": "2", "type": "10", "name": "WG-Dual", "l3_proto": "wireguard", "server": "1.1.1.1", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32,2606:4700:110::2/128"},
                "3": {"_schema": 2, "_id": "3", "type": "10", "name": "MQ-Std-V4Only", "l3_proto": "masque", "server": "mq.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h2", "masque_ip_stack": "v4only"},
                "4": {"_schema": 2, "_id": "4", "type": "10", "name": "MQ-Warp-V4Only", "l3_proto": "masque", "server": "162.159.198.1", "port": "443", "masque_mode": "warp", "masque_alpn": "h3", "masque_warp_privkey": P256_PKCS8, "masque_warp_pubkey": P256_SPKI, "masque_local_addr": "172.16.0.2"},
                "5": {"_schema": 2, "_id": "5", "type": "4", "name": "VLESS-Dual", "server": "v.example.com", "port": "443"},
            }
            kv = {
                "fss_data_schema": "2",
                "fss_node_order": "1,2,3,4,5",
                "ss_basic_proxy_ipv6": "1",
            }
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)

            ssconfig_preflight = extract_functions(SSCONFIG_PATH, ["validate_chain_proxy_preflight"])

            def mk_rule(rid, target, v6mode, v6id=""):
                return {
                    "id": rid,
                    "enabled": "1",
                    "action": "proxy",
                    "target_node_id": target,
                    "ipv6_mode": v6mode,
                    "ipv6_node_id": v6id,
                    "remark": f"rule-{rid}",
                }

            script = f"""
{harness}
KSROOT="/nonexistent"
. "{NODE_COMMON_PATH}"
. "{SHUNT_PATH}"
{ssconfig_preflight}
fss_shunt_rules_json() {{ printf '%s' "${{TEST_RULES_JSON}}"; }}
ss_basic_proxy_ipv6="1"
ss_basic_proxy_ipv6_outbound="follow"
ss_basic_proxy_ipv6_priority="fallback"
ss_basic_proxy_ipv6_node=""
ss_basic_shunt_default_node="5"

# Case A: Mode 7 explicit ipv6_node_id points to WG-V4Only -> block
TEST_RULES_JSON='{json.dumps([mk_rule("r1", "5", "node", "1")])}'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "A=ok" || echo "A=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case B: Mode 7 rule inherits ipv6 from MQ-Std-V4Only (global6 follow) -> block
TEST_RULES_JSON='{json.dumps([mk_rule("r2", "3", "inherit")])}'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "B=ok" || echo "B=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case C: Mode 7 rule has ipv6_mode=reject for WG-V4Only -> allow
TEST_RULES_JSON='{json.dumps([mk_rule("r3", "1", "reject")])}'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "C=ok" || echo "C=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case D: Global6 override points to VLESS-Dual, supersedes inherit rule on WG-V4Only -> allow
ss_basic_proxy_ipv6_outbound="node"
ss_basic_proxy_ipv6_priority="override"
ss_basic_proxy_ipv6_node="5"
TEST_RULES_JSON='{json.dumps([mk_rule("r4", "1", "inherit")])}'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "D=ok" || echo "D=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case E: Global6 node points to WARP v4-only -> block
ss_basic_proxy_ipv6_outbound="node"
ss_basic_proxy_ipv6_priority="fallback"
ss_basic_proxy_ipv6_node="4"
TEST_RULES_JSON='[]'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "E=ok" || echo "E=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case F: Dual-stack WG default node -> allow
ss_basic_proxy_ipv6_outbound="follow"
ss_basic_proxy_ipv6_priority="fallback"
ss_basic_proxy_ipv6_node=""
ss_basic_shunt_default_node="2"
TEST_RULES_JSON='[]'
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "F=ok" || echo "F=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# Case G: Single-node (mode 2) with WG-V4Only and IPv6 proxy enabled -> hard block
ss_basic_mode="2"
ssconf_basic_node="1"
ss_basic_proxy_ipv6="1"
ss_basic_proxy_ipv6_outbound="follow"
validate_chain_proxy_preflight >/dev/null 2>&1 && echo "G=ok" || echo "G=blocked"

# Case H: Single-node (mode 2) with WG-Dual and IPv6 proxy enabled -> allow
ssconf_basic_node="2"
validate_chain_proxy_preflight >/dev/null 2>&1 && echo "H=ok" || echo "H=blocked"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out["A"], "blocked:L3_NO_V6_LOCAL_ADDR")
            self.assertEqual(out["B"], "blocked:L3_NO_V6_LOCAL_ADDR")
            self.assertEqual(out["C"], "ok")
            self.assertEqual(out["D"], "ok")
            self.assertEqual(out["E"], "blocked:L3_NO_V6_LOCAL_ADDR")
            self.assertEqual(out["F"], "ok")
            self.assertEqual(out["G"], "blocked")
            self.assertEqual(out["H"], "ok")


class L3MigrationWebtestAndSubscribeTests(unittest.TestCase):
    def test_schema1_schema2_roundtrip_preserves_wg_no_kernel_tun_zero_and_b64_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            kv = {
                "fss_data_schema": "1",
                "ssconf_basic_name_1": "WG-Test",
                "ssconf_basic_type_1": "10",
                "ssconf_basic_server_1": "198.51.100.1",
                "ssconf_basic_port_1": "51820",
                "ssconf_basic_l3_proto_1": "wireguard",
                "ssconf_basic_wg_secret_key_1": base64.b64encode(WG_PRIV.encode()).decode(),
                "ssconf_basic_wg_public_key_1": WG_PUB,
                "ssconf_basic_wg_local_addr_1": "172.16.0.2/32",
                "ssconf_basic_wg_no_kernel_tun_1": "0",
                "ssconf_basic_wg_fm_mode_1": "salamander",
                "ssconf_basic_wg_fm_pass_1": base64.b64encode(b"fm-secret").decode(),
            }
            harness = make_fake_dbus_harness(store, kv)
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
v2="$(fss_node_legacy_to_v2_json 1)"
printf 'V2=%s\\n' "${{v2}}"
printf '%s' "${{v2}}" | fss_node_v2_to_legacy_script_lines 1 > "{tmp}/legacy_lines.txt"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            v2_line = [l for l in res.stdout.splitlines() if l.startswith("V2=")][0][3:]
            v2_obj = json.loads(v2_line)
            self.assertEqual(v2_obj["wg_secret_key"], WG_PRIV)
            self.assertEqual(v2_obj["wg_fm_pass"], "fm-secret")
            self.assertEqual(v2_obj["wg_no_kernel_tun"], "0")

            legacy_text = (Path(tmp) / "legacy_lines.txt").read_text(encoding="utf-8")
            self.assertIn("ssconf_basic_wg_no_kernel_tun_1='0'", legacy_text)
            self.assertIn(
                f"ssconf_basic_wg_secret_key_1='{base64.b64encode(WG_PRIV.encode()).decode()}'",
                legacy_text,
            )

    def test_webtest_gen_l3_outbound_forces_no_kernel_tun(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            nodes = {
                "1": {"_schema": 2, "_id": "1", "type": "10", "name": "WG-Test", "l3_proto": "wireguard", "server": "198.51.100.1", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32", "wg_no_kernel_tun": "0"},
                "2": {"_schema": 2, "_id": "2", "type": "10", "name": "MQ-Test", "l3_proto": "masque", "server": "masque.example.com", "port": "443", "masque_mode": "standard", "masque_alpn": "h2", "masque_user": "u1", "masque_pass": "p1"},
            }
            kv = {"fss_data_schema": "2", "fss_node_order": "1,2"}
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)
            wt_fn = extract_functions(WEBTEST_GEN_PATH, ["wt_node_get_plain", "wt_gen_l3_outbound"])
            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
wt_get_server_addr() {{ printf '%s' "$1"; }}
wt_get_out_file_path() {{ printf '{tmp}/wt%s.json' "$1"; }}
wt_apply_chain_dialer_to_outbound() {{ return 0; }}
{wt_fn}
wt_gen_l3_outbound 1 ""
wt_gen_l3_outbound 2 ""
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            wt1 = json.loads((Path(tmp) / "wt1.json").read_text(encoding="utf-8"))
            self.assertEqual(wt1["tag"], "proxy1")
            self.assertTrue(wt1["settings"]["noKernelTun"])
            wt2 = json.loads((Path(tmp) / "wt2.json").read_text(encoding="utf-8"))
            self.assertEqual(wt2["tag"], "proxy2")
            self.assertEqual(wt2["protocol"], "masque")
            self.assertEqual(wt2["streamSettings"]["tlsSettings"]["alpn"], ["h2"])

    def test_subscribe_uri_and_clash_yaml_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {"fss_data_schema": "2", "fss_node_order": ""})
            sub_fns = extract_functions(
                SUBSCRIBE_PATH,
                [
                    "sub_uri_percent_decode",
                    "sub_l3_b64_encode",
                    "sub_uri_scheme",
                    "sub_uri_body",
                    "sub_uri_query_value",
                    "sub_uri_split_host_port",
                    "sub_collect_protocol_counts_from_decoded_file",
                    "sub_log_unsupported_scheme_summary",
                    "add_l3_wg_node",
                    "add_l3_masque_node",
                    "sub_append_clash_l3_nodes",
                    "sub_prepare_canonical_identity_view_file",
                ],
            )
            # Percent-encoded WG key with '+' (%2B), '/' (%2F), '=' (%3D) to verify single-pass decoding
            wg_priv_enc = WG_PRIV.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
            wg_pub_enc = WG_PUB.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
            wg_uri = f"wg://{wg_priv_enc}@[2001:db8::10]:51820?publickey={wg_pub_enc}&address=172.16.0.2%2F32,2606:4700:110::2%2F128&reserved=1,2,3&mtu=1280&fm=salamander&fmpass=sec%2B1#My%20WG"
            mq_std_uri = "masque://alice:p%3Aw@masque.example.com:443?alpn=h2&host=masque.example.com&path=%2F.well-known%2Fmasque%2Fip%2F*%2F*%2F&stack=v4only#MQ%20H2"
            p256_priv_enc = P256_PKCS8.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
            p256_pub_enc = P256_SPKI.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
            mq_warp_uri = f"masque://warp@162.159.198.1:443?alpn=h3&sni=consumer-masque.cloudflareclient.com&privkey={p256_priv_enc}&pubkey={p256_pub_enc}&address=172.16.0.2,2606:4700:110::2#WARP%20H3"

            uri_file = Path(tmp) / "uris.txt"
            uri_file.write_text("\n".join([wg_uri, mq_std_uri, mq_warp_uri]) + "\n", encoding="utf-8")

            # C7: include multi-line nested lists (dns:, alpn:, reserved:) inside block proxy item!
            clash_file = Path(tmp) / "clash.yaml"
            clash_file.write_text(
                f"""proxies:
  - name: "Clash-WG"
    type: wireguard
    server: 198.51.100.5
    port: 51820
    private-key: "{WG_PRIV}"
    public-key: "{WG_PUB}"
    ip: 172.16.0.2/32
    ipv6: 2606:4700:110::2/128
    dns:
      - 1.1.1.1
      - 2606:4700:4700::1111
    reserved:
      - 1
      - 2
      - 3
    mtu: 1280
    persistent-keepalive: 30
    fm-mode: salamander
    fm-pass: "yaml-obfs"
  - {{name: "Clash-MQ-H2", type: masque, server: masque.example.com, port: 443, alpn: [h2], username: "u1", password: "p1", sni: "masque.example.com", ip-stack: "v4only"}}
""",
                encoding="utf-8",
            )
            existing_jsonl = Path(tmp) / "out.jsonl"
            existing_jsonl.write_text(
                json.dumps({"type": "4", "name": "Existing-VLESS", "server": "v.example.com", "port": "443"}) + "\n",
                encoding="utf-8",
            )

            # C7: Base64-encoded URI subscription file parsed by sub_append_clash_l3_nodes fallback
            b64_sub_file = Path(tmp) / "b64_sub.txt"
            b64_sub_file.write_text(
                base64.b64encode((wg_uri + "\n" + mq_std_uri + "\n").encode("utf-8")).decode("ascii"),
                encoding="utf-8",
            )
            b64_out_jsonl = Path(tmp) / "b64_out.jsonl"
            b64_out_jsonl.write_text("", encoding="utf-8")

            script = f"""
{harness}
. "{NODE_COMMON_PATH}"
DIR="{tmp}"
SUB_MODE="2"
SUB_ACTIVE_PROFILE_ID="prof-9"
SUB_SOURCE_SCOPE="sub"
SUB_AIRPORT_IDENTITY="air-9"
SUB_LINK_HASH="hash-9"
sub_log_node_success() {{ :; }}
json_init() {{ : > "{tmp}/.json_kv"; }}
json_add_string() {{
  printf '%s\\t%s\\n' "$1" "$2" >> "{tmp}/.json_kv"
}}
json_write_object() {{
  local out="$1"
  jq -Rn 'reduce inputs as $l ({{}}; ($l | split("\\t")) as $p | if ($p|length)>=2 and $p[0]!="" then .[$p[0]] = ($p[1:] | join("\\t")) else . end)' -c < "{tmp}/.json_kv" >> "$out"
}}
{sub_fns}

set +e
counts_lite="$(sub_collect_protocol_counts_from_decoded_file "{uri_file}" "lite")"
unsup="$(sub_log_unsupported_scheme_summary "{uri_file}")"
set -e
printf 'COUNTS_LITE=%s\\n' "${{counts_lite}}"
printf 'UNSUP=%s\\n' "${{unsup}}"

add_l3_wg_node "$(sub_uri_body '{wg_uri}')" 3 "{tmp}/uri_out.jsonl"
add_l3_masque_node "$(sub_uri_body '{mq_std_uri}')" 3 "{tmp}/uri_out.jsonl"
add_l3_masque_node "$(sub_uri_body '{mq_warp_uri}')" 3 "{tmp}/uri_out.jsonl"

sub_prepare_canonical_identity_view_file "{tmp}/uri_out.jsonl" "{tmp}/uri_norm.jsonl" "air-1" "sub" "hash-1" "subscribe"

sub_append_clash_l3_nodes "{clash_file}" "{existing_jsonl}" "TestGroup" "abcd"
sub_prepare_canonical_identity_view_file "{existing_jsonl}" "{tmp}/clash_norm.jsonl" "air-9" "sub" "hash-9" "subscribe"

sub_append_clash_l3_nodes "{b64_sub_file}" "{b64_out_jsonl}" "B64Group" "ef01"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out_lines = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out_lines["COUNTS_LITE"].split()[-1], "3")
            self.assertEqual(out_lines["UNSUP"], "")

            # C2: legacy JSONL stores Base64-encoded secrets (matching add_naive_node / add_tuic_node)
            def b64d(v):
                return base64.b64decode(v.encode("ascii")).decode("utf-8")

            uri_objs = [json.loads(l) for l in (Path(tmp) / "uri_out.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(uri_objs), 3)
            self.assertEqual(uri_objs[0]["type"], "10")
            self.assertEqual(uri_objs[0]["l3_proto"], "wireguard")
            self.assertEqual(b64d(uri_objs[0]["wg_secret_key"]), WG_PRIV)
            self.assertEqual(uri_objs[0]["wg_public_key"], WG_PUB)
            self.assertEqual(b64d(uri_objs[0]["wg_fm_pass"]), "sec+1")
            self.assertEqual(uri_objs[0]["server"], "2001:db8::10")
            self.assertEqual(uri_objs[0]["name"], "My WG")

            self.assertEqual(uri_objs[1]["l3_proto"], "masque")
            self.assertEqual(uri_objs[1]["masque_mode"], "standard")
            self.assertEqual(uri_objs[1]["masque_alpn"], "h2")
            self.assertEqual(b64d(uri_objs[1]["masque_pass"]), "p:w")
            self.assertEqual(uri_objs[1]["masque_ip_stack"], "v4only")

            self.assertEqual(uri_objs[2]["l3_proto"], "masque")
            self.assertEqual(uri_objs[2]["masque_mode"], "warp")
            self.assertEqual(b64d(uri_objs[2]["masque_warp_privkey"]), P256_PKCS8)
            self.assertEqual(uri_objs[2]["masque_warp_pubkey"], P256_SPKI)

            # C2: Schema 2 normalize decodes all L3 secrets once to raw plaintext!
            uri_norm = [json.loads(l) for l in (Path(tmp) / "uri_norm.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(uri_norm[0]["wg_secret_key"], WG_PRIV)
            self.assertEqual(uri_norm[0]["wg_fm_pass"], "sec+1")
            self.assertEqual(uri_norm[1]["masque_pass"], "p:w")
            self.assertEqual(uri_norm[2]["masque_warp_privkey"], P256_PKCS8)

            # C7: Clash YAML nested multi-line lists (dns:, reserved:) preserved without truncating proxy!
            merged = [json.loads(l) for l in existing_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(merged), 3)
            self.assertEqual(merged[0]["name"], "Existing-VLESS")
            self.assertEqual(merged[1]["name"], "Clash-WG")
            self.assertEqual(merged[1]["wg_local_addr"], "172.16.0.2/32,2606:4700:110::2/128")
            self.assertEqual(merged[1]["l3_remote_dns"], "1.1.1.1,2606:4700:4700::1111")
            self.assertEqual(merged[1]["wg_reserved"], "1,2,3")
            self.assertEqual(merged[1]["wg_keepalive"], "30")
            self.assertEqual(merged[1]["wg_fm_mode"], "salamander")
            self.assertEqual(b64d(merged[1]["wg_fm_pass"]), "yaml-obfs")
            self.assertEqual(merged[1]["_profile_id"], "prof-9")
            self.assertEqual(merged[2]["name"], "Clash-MQ-H2")
            self.assertEqual(merged[2]["masque_alpn"], "h2")
            self.assertEqual(merged[2]["masque_user"], "u1")
            self.assertEqual(b64d(merged[2]["masque_pass"]), "p1")
            self.assertEqual(merged[2]["masque_ip_stack"], "v4only")

            clash_norm = [json.loads(l) for l in (Path(tmp) / "clash_norm.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(clash_norm[1]["wg_secret_key"], WG_PRIV)
            self.assertEqual(clash_norm[1]["wg_fm_pass"], "yaml-obfs")
            self.assertEqual(clash_norm[2]["masque_pass"], "p1")

            # C7: Base64 URI subscription fallback
            b64_objs = [json.loads(l) for l in b64_out_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(b64_objs), 2)
            self.assertEqual(b64_objs[0]["l3_proto"], "wireguard")
            self.assertEqual(b64_objs[1]["l3_proto"], "masque")

    def test_pure_jq_without_od_single_line_pem_and_hot_switch_normalize(self):
        """Verify C4/C5 (zero od dependency + single-line PEM), M1/M2 (stderr error + zero /tmp leak), and v3.6.13 hot_switch_normalize_outbound_file."""
        with tempfile.TemporaryDirectory() as tmp:
            # Build a restricted bin dir containing sh/jq/sed/awk/tr/grep/base64/rm/mv/cat/mktemp/chmod — explicitly NO od!
            no_od_bin = Path(tmp) / "bin"
            no_od_bin.mkdir()
            for tool in ("sh", "busybox", "which", "jq", "sed", "awk", "tr", "grep", "base64", "rm", "mv", "cat", "mktemp", "chmod", "cut", "head", "tail", "wc", "sort", "uniq", "printf", "touch"):
                src = shutil.which(tool)
                if src:
                    (no_od_bin / tool).symlink_to(src)
            self.assertFalse((no_od_bin / "od").exists())

            store = Path(tmp) / "dbus.store"
            harness = make_fake_dbus_harness(store, {})
            single_line_pem = f"-----BEGIN EC PRIVATE KEY----- {P256_SEC1[:32]} {P256_SEC1[32:]} -----END EC PRIVATE KEY-----"
            has_hot_switch = HOT_SWITCH_PATH.is_file()
            hs_norm = extract_functions(HOT_SWITCH_PATH, ["hot_switch_normalize_outbound_file"]) if has_hot_switch else ""
            wg_ob_path = Path(tmp) / "wg_hs.json"
            wg_ob_path.write_text(
                json.dumps({
                    "tag": "proxy1",
                    "protocol": "wireguard",
                    "settings": {
                        "secretKey": WG_PRIV,
                        "address": ["172.16.0.2/32"],
                        "noKernelTun": False,
                        "peers": [{"publicKey": WG_PUB, "endpoint": "[2001:db8::42]:51820"}],
                    },
                }),
                encoding="utf-8",
            )
            hs_call = (
                f'hot_switch_normalize_outbound_file "{wg_ob_path}" "{tmp}/wg_hs_norm.json" "front_hop" "{tmp}/wg_hs_addr.txt" "proxy1"'
                if has_hot_switch
                else ":"
            )
            script = f"""
export PATH="{no_od_bin}"
{harness}
. "{NODE_COMMON_PATH}"
{hs_norm}

# C5: Reserved Base64 (URL-safe & unpadded) with NO od in PATH
res_b64="$(fss_l3_normalize_reserved "AQID")"
printf 'RES_B64=%s\\n' "${{res_b64}}"

# C4: Single-line PEM normalizes to raw Base64 DER with NO od in PATH
norm_priv="$(fss_l3_normalize_p256_b64 "{single_line_pem}")"
printf 'NORM_PRIV=%s\\n' "${{norm_priv}}"

# Build WARP outbound using single-line PEM and verify emitted privateKey has zero PEM armor
L3_TAG="proxy" L3_PROTO="masque" L3_SERVER="162.159.198.1" L3_PORT="443" \
MASQUE_MODE="warp" MASQUE_ALPN="h3" MASQUE_SNI="consumer-masque.cloudflareclient.com" \
MASQUE_WARP_PRIVKEY="{single_line_pem}" MASQUE_WARP_PUBKEY="{P256_SPKI}" \
MASQUE_LOCAL_ADDR="172.16.0.2" \
fss_build_l3_outbound_json > "{tmp}/warp_pem.json"

# M2: Error inside $(...) is emitted on stderr
err_out="$(L3_PROTO="wireguard" L3_SERVER="1.2.3.4" L3_PORT="51820" WG_SECRET_KEY="bad" WG_PUBLIC_KEY="{WG_PUB}" WG_LOCAL_ADDR="10.0.0.2/32" fss_build_l3_outbound_json 2>&1 >/dev/null || true)"
printf 'ERR_STDERR=%s\\n' "${{err_out}}"

# v3.6.13 hot_switch_normalize_outbound_file on WireGuard with dialerProxy (when present)
{hs_call}
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out["RES_B64"], "1,2,3")
            self.assertEqual(out["NORM_PRIV"], P256_SEC1)
            self.assertIn("L3_FIELD_INVALID", out["ERR_STDERR"])

            warp_obj = json.loads((Path(tmp) / "warp_pem.json").read_text(encoding="utf-8"))
            self.assertEqual(warp_obj["streamSettings"]["masqueSettings"]["warp"]["privateKey"], P256_SEC1)

            if has_hot_switch:
                wg_hs = json.loads((Path(tmp) / "wg_hs_norm.json").read_text(encoding="utf-8"))
                self.assertEqual(wg_hs["tag"], "proxy1")
                self.assertTrue(wg_hs["settings"]["noKernelTun"])
                self.assertEqual(wg_hs["streamSettings"]["sockopt"]["dialerProxy"], "front_hop")
                self.assertEqual((Path(tmp) / "wg_hs_addr.txt").read_text(encoding="utf-8").strip(), "2001:db8::42")

    def test_c6_webtest_single_node_and_m4_proc_status_support_type10(self):
        wt_src = (ROOT / "fancyss" / "scripts" / "ss_webtest.sh").read_text(encoding="utf-8")
        ps_src = (ROOT / "fancyss" / "scripts" / "ss_proc_status.sh").read_text(encoding="utf-8")
        self.assertIn("0|3|4|5|8|10)", wt_src, "C6: ss_webtest.sh test_single_node must handle type=10")
        self.assertIn('current_type}" == "10"', ps_src, "M4: ss_proc_status.sh GET_PROG_STAT must recognize type=10")
        self.assertIn("fss_any_l3_tunnel_nodes", ps_src, "C1: ss_proc_status.sh must bypass node-tool stat for type=10")

    def test_m3_shunt_preflight_override_default_and_follow_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            nodes = {
                "1": {"_schema": 2, "_id": "1", "type": "10", "name": "WG-V4", "l3_proto": "wireguard", "server": "1.1.1.1", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32"},
                "2": {"_schema": 2, "_id": "2", "type": "4", "name": "VLESS", "server": "v.example.com", "port": "443"},
            }
            kv = {"fss_data_schema": "2", "fss_node_order": "1,2", "fss_node_current": "1", "ss_basic_proxy_ipv6": "1"}
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)
            rule_follow = json.dumps([{"id": "r2", "enabled": "1", "action": "proxy", "target_node_id": "2", "ipv6_mode": "follow", "remark": "follow-rule"}])
            script = f"""
{harness}
KSROOT="/nonexistent"
. "{NODE_COMMON_PATH}"
. "{SHUNT_PATH}"
fss_shunt_rules_json() {{ printf '%s' "${{TEST_RULES_JSON}}"; }}
ss_basic_proxy_ipv6="1"
ss_basic_proxy_ipv6_outbound="follow"
ss_basic_proxy_ipv6_priority="fallback"
ss_basic_proxy_ipv6_node=""
ss_basic_shunt_default_node="2"

# M3a: override_default_id arg blocks switching default to IPv4-only L3 node 1
TEST_RULES_JSON='[]'
fss_shunt_validate_l3_ipv6_preflight "1" >/dev/null 2>&1 && echo "OVR=ok" || echo "OVR=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# M3b: inherit rule referencing stale numeric id but valid canonical target_node_identity -> resolves to node 1 & blocks
id1="$(fss_get_node_identity_by_id 1)"
TEST_RULES_JSON="$(jq -nc --arg id1 "${{id1}}" '[{{"id":"r1","enabled":"1","action":"proxy","target_node_id":"99","target_node_identity":$id1,"ipv6_mode":"inherit","remark":"ident-rule"}}]' )"
fss_shunt_validate_l3_ipv6_preflight >/dev/null 2>&1 && echo "IDENT=ok" || echo "IDENT=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"

# M3c: ipv6_mode=follow when active system node (override=1) is IPv4-only L3 -> blocks
TEST_RULES_JSON='{rule_follow}'
fss_shunt_validate_l3_ipv6_preflight "1" >/dev/null 2>&1 && echo "FOLLOW=ok" || echo "FOLLOW=blocked:${{FSS_L3_IPV6_ERROR_CODE}}"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out["OVR"], "blocked:L3_NO_V6_LOCAL_ADDR")
            self.assertEqual(out["IDENT"], "blocked:L3_NO_V6_LOCAL_ADDR")
            self.assertEqual(out["FOLLOW"], "blocked:L3_NO_V6_LOCAL_ADDR")

    def test_hot_switch_type10_eligibility_addr_and_d4_guard(self):
        self.assertTrue(HOT_SWITCH_PATH.is_file(), "ss_xray_hot_switch.sh must exist on next/4.0")
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "dbus.store"
            nodes = {
                "1": {"_schema": 2, "_id": "1", "type": "10", "name": "WG-V4", "l3_proto": "wireguard", "server": "wg.example.invalid", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32"},
                "2": {"_schema": 2, "_id": "2", "type": "10", "name": "WG-Dual", "l3_proto": "wireguard", "server": "2001:db8::42", "port": "51820", "wg_secret_key": WG_PRIV, "wg_public_key": WG_PUB, "wg_local_addr": "172.16.0.2/32,fd00::2/128"},
            }
            kv = {"fss_data_schema": "2", "fss_node_order": "1,2", "fss_node_current": "2", "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_outbound": "follow"}
            for nid, obj in nodes.items():
                kv[f"fss_node_{nid}"] = b64_json(obj)
            harness = make_fake_dbus_harness(store, kv)
            wg_v6_ob = Path(tmp) / "wg_v6.json"
            wg_v6_ob.write_text(json.dumps({"protocol": "wireguard", "settings": {"peers": [{"endpoint": "[2001:db8::42]:51820"}]}}), encoding="utf-8")
            wg_dom_ob = Path(tmp) / "wg_dom.json"
            wg_dom_ob.write_text(json.dumps({"protocol": "wireguard", "settings": {"peers": [{"endpoint": "wg.example.invalid:51820"}]}}), encoding="utf-8")
            script = f"""
{harness}
FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1
FSS_XRAY_HOT_SWITCH_LIB_ONLY=1
. "{NODE_COMMON_PATH}"
. "{HOT_SWITCH_PATH}"
hot_switch_require_ready() {{ return 0; }}
hot_switch_ensure_state_dir() {{ return 0; }}
hot_switch_node_eligible 1 && echo "ELIG1=yes" || echo "ELIG1=no"
hot_switch_node_eligible 2 && echo "ELIG2=yes" || echo "ELIG2=no"
printf 'ADDR_V6=%s\\n' "$(hot_switch_extract_outbound_addr "{wg_v6_ob}")"
printf 'ADDR_DOM=%s\\n' "$(hot_switch_extract_outbound_addr "{wg_dom_ob}")"
d4_log="$(hot_switch_single_node 1 2>&1 || printf 'RC=%s' "$?")"
printf 'D4_OUT=%s\\n' "$(printf '%s' "${{d4_log}}" | tr '\\n' ' ')"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(out["ELIG1"], "yes")
            self.assertEqual(out["ELIG2"], "yes")
            self.assertEqual(out["ADDR_V6"], "2001:db8::42")
            self.assertEqual(out["ADDR_DOM"], "wg.example.invalid")
            self.assertIn("L3_NO_V6_LOCAL_ADDR", out["D4_OUT"])
            self.assertIn("RC=1", out["D4_OUT"])

    def test_ssconfig_firewall_profile_hot_switch_and_failover_v6_modes(self):
        ssconf_src = SSCONFIG_PATH.read_text(encoding="utf-8")
        fp_fns = extract_functions(SSCONFIG_PATH, ["firewall_profile", "firewall_profile_matches"])
        self.assertIn("0|3|4|5|8|10)", ssconf_src, "ssconfig.sh must include type=10 in firewall_profile_matches and Tier 1b hot-switch")
        self.assertIn("3|4|5|8|10)", ssconf_src, "ssconfig.sh firewall_profile must map type=10 to xray")
        self.assertIn('_fo_v6_mode}" = "follow"', ssconf_src, "failover_switch D4 check must only block when IPv6 outbound mode is follow")
        script = f"""
{fp_fns}
ipv6_proxy_has_rule_policy() {{ return 1; }}
ipv6_proxy_runtime_mode() {{ printf 'tproxy_v6'; }}
ss_basic_mode=2
mangle=1
ss_basic_proxy_ipv6=0
ss_basic_type=4
printf 'FP4=%s\\n' "$(firewall_profile)"
ss_basic_type=10
printf 'FP10=%s\\n' "$(firewall_profile)"
"""
        res = run_sh(script)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        out = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
        self.assertEqual(out["FP4"], "2:xray:1")
        self.assertEqual(out["FP10"], "2:xray:1")


if __name__ == "__main__":
    unittest.main()
