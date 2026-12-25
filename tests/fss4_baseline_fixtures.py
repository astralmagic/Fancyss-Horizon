#!/usr/bin/env python3
"""Deterministic 3.6.10 fixed dataset generator, canonical SHA-256 digester, and zero-secret scanner.

Wave 2B (#93 PR1): provides reproducible, zero-secret test datasets for:
  - 4 packages x 2 storage schemas x 4 lifecycle paths (32 combinations, with explicit deduplication)
  - 4 scale tiers (0, 1, 50, 500 nodes) across Full (9 protocols) and Lite (6 protocols)
  - Shunt ceiling fixture (16 rules, 8 distinct target nodes, live 8-hop _dialer_proxy chain, 9-hop & cycle negatives)
  - Epic #80 R12 shared baseline snapshot (Schema 1 & Schema 2, including TV ACL entry)
  - All 10 Phase 0 internal methods: deterministic request / response / error / rejection sample envelopes

All hosts/IPs strictly use RFC 5737 / RFC 3849 / RFC 2606 documentation-only ranges and redacted placeholders.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

PACKAGES: tuple[str, ...] = ("hnd_full", "hnd_lite", "hnd_v8_full", "hnd_v8_lite")
PACKAGE_META: dict[str, dict[str, str]] = {
    "hnd_full": {"platform": "hnd", "edition": "full", "arch": "armv7hf", "tarball": "fancyss_hnd_full.tar.gz"},
    "hnd_lite": {"platform": "hnd", "edition": "lite", "arch": "armv7hf", "tarball": "fancyss_hnd_lite.tar.gz"},
    "hnd_v8_full": {"platform": "hnd_v8", "edition": "full", "arch": "aarch64", "tarball": "fancyss_hnd_v8_full.tar.gz"},
    "hnd_v8_lite": {"platform": "hnd_v8", "edition": "lite", "arch": "aarch64", "tarball": "fancyss_hnd_v8_lite.tar.gz"},
}

SCHEMAS: tuple[str, ...] = ("schema1", "schema2")
LIFECYCLES: tuple[str, ...] = ("fresh_install", "upgrade_369", "upgrade_3610", "clear_and_restore")
SCALE_TIERS: dict[str, int] = {
    "scale_0": 0,
    "scale_1": 1,
    "scale_50": 50,
    "scale_500": 500,
}

# Exact protocol mapping from fancyss/res/fss4-nav.js & Module_shadowsocks.asp:
# Full = 9 protocols (0,1,3,4,5,6,7,8,9); Lite = 6 protocols (0,1,3,4,5,8); Full-only = 6 (NaïveProxy), 7 (TUIC), 9 (AnyTLS).
PROTOCOLS: dict[str, dict[str, Any]] = {
    "0": {"code": "ss", "name": "Shadowsocks (SS)", "fullOnly": False, "shunt": True, "front": True, "udp": True},
    "1": {"code": "ssr", "name": "ShadowsocksR (SSR)", "fullOnly": False, "shunt": False, "front": False, "udp": True},
    "3": {"code": "vmess", "name": "VMess", "fullOnly": False, "shunt": True, "front": True, "udp": True},
    "4": {"code": "vless", "name": "VLESS", "fullOnly": False, "shunt": True, "front": True, "udp": True},
    "5": {"code": "trojan", "name": "Trojan", "fullOnly": False, "shunt": True, "front": True, "udp": True},
    "6": {"code": "naive", "name": "NaïveProxy", "fullOnly": True, "shunt": False, "front": False, "udp": False},
    "7": {"code": "tuic", "name": "TUIC", "fullOnly": True, "shunt": False, "front": False, "udp": True},
    "8": {"code": "hy2", "name": "Hysteria2 (HY2)", "fullOnly": False, "shunt": True, "front": True, "udp": True},
    "9": {"code": "anytls", "name": "AnyTLS", "fullOnly": True, "shunt": False, "front": False, "udp": False},
}
FULL_PROTOCOL_TYPES: tuple[str, ...] = ("0", "1", "3", "4", "5", "6", "7", "8", "9")
LITE_PROTOCOL_TYPES: tuple[str, ...] = ("0", "1", "3", "4", "5", "8")
FULL_ONLY_PROTOCOL_TYPES: tuple[str, ...] = ("6", "7", "9")
SHUNT_COMPATIBLE_PROTOCOL_TYPES: tuple[str, ...] = ("0", "3", "4", "5", "8")

# Fields base64-encoded individually under Schema 1 (matches ss_node_common.sh / ss_fss4_snapshot.sh).
B64_SCHEMA1_FIELDS: tuple[str, ...] = ("password", "naive_pass", "v2ray_json", "xray_json", "tuic_json")

# Real 5 internal optimization keys (ss_fss4_backup.sh:9 / test_fss4_snapshot.py:1238-1242).
INTERNAL_OPTIMIZATION_KEYS: tuple[str, ...] = (
    "ss_basic_fw_batch_restore",
    "ss_basic_fp_reuse_dnsmasq",
    "ss_basic_fp_reuse_chnroute",
    "ss_basic_fp_reuse_xray",
    "ss_basic_fp_reuse_airport_dns",
)

# 3.6.10 keys + 5 real internal optimization switches that must remain absent on 3.6.9 upgrade fixtures.
UPGRADE_369_ABSENT_KEYS: tuple[str, ...] = (
    "ss_acl_match_1",
    "ss_basic_node_ipv4_only",
    "ss_basic_shunt_rules",
) + INTERNAL_OPTIMIZATION_KEYS

SHUNT_MAX_RULES = 16
SHUNT_MAX_TARGETS = 8
FRONT_CHAIN_MAX_HOPS = 8

PHASE0_METHODS: tuple[str, ...] = (
    "snapshot.read",
    "refs.plan",
    "input.stage",
    "change.preview",
    "change.confirm",
    "change.query",
    "routes.compile",
    "routes.trace",
    "health.evaluate",
    "health.handoff",
)

# 16 real built-in preset IDs from fancyss/res/shunt_manifest.json.js for shunt_ceiling.
CEILING_PRESET_IDS: tuple[str, ...] = (
    "claude",
    "openai",
    "gemini",
    "ai",
    "telegram",
    "twitter",
    "discord",
    "github",
    "google",
    "apple",
    "youtube",
    "netflix",
    "disney",
    "spotify",
    "steam",
    "chnlist",
)

# Documentation-only IPv4/IPv6 networks (RFC 5737 strict vs general non-public for router docs).
_RFC5737_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_ALLOWED_IPV4_NETS = _RFC5737_IPV4_NETS + (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_RFC3849_IPV6_NET = ipaddress.ip_network("2001:db8::/32")
_DOC_IPV4_POOL: tuple[str, ...] = ("192.0.2", "198.51.100", "203.0.113")

SENSITIVE_KEYS: frozenset[str] = frozenset({
    "password",
    "pass",
    "hy2_pass",
    "hy2_obfs_pass",
    "naive_pass",
    "anytls_pass",
    "trojan_uuid",
    "xray_uuid",
    "v2ray_uuid",
    "uuid",
    "token",
    "sub_url",
    "grantId",
    "secret",
    "private_key",
    "tuic_json",
    "xray_json",
    "v2ray_json",
})

_SCHEMA1_SENSITIVE_KEY_RE = re.compile(
    r"^ssconf_basic_(?:password|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|trojan_uuid|xray_uuid|v2ray_uuid|sub_url|tuic_json|xray_json|v2ray_json)_\d+$"
)

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_CRED_URL_RE = re.compile(r"https?://[^\s'\"<>]*@[^\s'\"<>]+", re.IGNORECASE)
_TOKEN_URL_RE = re.compile(
    r"https?://[^\s'\"<>]*(?:[?&](?:token|key|secret|pass|password|auth|access_token|api_key)=[^&\s'\"<>]+)",
    re.IGNORECASE,
)
_PROXY_URI_RE = re.compile(
    r"\b(?:ss|ssr|vmess|vless|trojan|hysteria2|hy2|tuic|naive\+https|anytls|socks5)://[A-Za-z0-9_@\[\]=+%-][^\s'\"<>`)]*",
    re.IGNORECASE,
)
_HTTP_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(/[^\s'\"<>]*)?", re.IGNORECASE)
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[A-Za-z0-9._-]{16,})\b"
)
_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
# Matches standard IPv6 as well as `::`-prefixed public IPv6 such as `::2606:4700:1` without false-matching `foo::bar`.
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9_:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![A-Za-z0-9_:])")
_REAL_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_B64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_ALLOWED_REPO_URL_PREFIXES: tuple[str, ...] = (
    "https://github.com/astralmagic/Fancyss-Horizon",
    "https://github.com/astralmagic/fancyss_hnd_LTS",
    "https://github.com/hq450/fancyss",
)


def b64e(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def canonical_json(obj: Any) -> str:
    """Serialize obj into canonical key-sorted UTF-8 JSON for stable hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of canonical JSON representation."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def attach_digest(record: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of record with canonical datasetDigest computed over all other fields."""
    body = {k: v for k, v in record.items() if k != "datasetDigest"}
    out = copy.deepcopy(body)
    out["datasetDigest"] = canonical_sha256(body)
    return out


def doc_ipv4(index: int) -> str:
    """Deterministic RFC 5737 documentation-only IPv4 address for index >= 1."""
    if index < 1:
        raise ValueError(f"index must be >= 1, got {index}")
    zero_based = index - 1
    net_idx = (zero_based // 250) % len(_DOC_IPV4_POOL)
    host = (zero_based % 250) + 1
    return f"{_DOC_IPV4_POOL[net_idx]}.{host}"


def doc_ipv6(index: int) -> str:
    """Deterministic RFC 3849 documentation-only IPv6 address."""
    return f"2001:db8::{index:x}"


def doc_mac(index: int) -> str:
    """Deterministic locally administered unicast MAC address (02:00:00:xx:yy:zz)."""
    b3 = (index >> 16) & 0xFF
    b4 = (index >> 8) & 0xFF
    b5 = index & 0xFF
    return f"02:00:00:{b3:02x}:{b4:02x}:{b5:02x}"


def synthetic_uuid(locator: int) -> str:
    """Deterministic nil-prefix documentation placeholder UUID (never a live UUIDv4)."""
    return f"00000000-0000-0000-0000-{locator:012d}"


def set_schema_current_failover(
    kv: dict[str, str],
    schema: str,
    current_id: str,
    backup_id: str | None = None,
    *,
    current_identity: str | None = None,
    backup_identity: str | None = None,
) -> None:
    """Set Schema 1 or Schema 2 current/failover pointer keys consistently."""
    if schema == "schema2":
        kv["fss_node_current"] = current_id
        if backup_id is not None:
            kv["fss_node_failover_backup"] = backup_id
    else:
        kv["ssconf_basic_node"] = current_id
        if backup_id is not None:
            kv["ss_failover_s4_3"] = backup_id
    if current_identity is not None:
        kv["fss_node_current_identity"] = current_identity
    if backup_identity is not None:
        kv["fss_node_failover_identity"] = backup_identity


def sanitize_record(obj: Any) -> Any:
    """Return a deep copy with sensitive fields (including base64-encoded node blobs) redacted."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in SENSITIVE_KEYS or _SCHEMA1_SENSITIVE_KEY_RE.match(str(k)):
                out[k] = "<REDACTED>"
            elif isinstance(k, str) and re.match(r"^fss_node_\d+$", k) and isinstance(v, str):
                try:
                    decoded = json.loads(base64.b64decode(v, validate=True).decode("utf-8"))
                    out[k] = b64e(canonical_json(sanitize_record(decoded)))
                except Exception:
                    out[k] = "<REDACTED>"
            else:
                out[k] = sanitize_record(v)
        return out
    if isinstance(obj, list):
        return [sanitize_record(x) for x in obj]
    return obj


def _is_printable_text(text: str) -> bool:
    return bool(text) and all((ch in ("\t", "\n", "\r") or ord(ch) >= 0x20) for ch in text)


def _scan_string(
    text: str,
    path: str,
    findings: list[dict[str, str]],
    *,
    allow_repo_urls: bool,
    decode_b64: bool,
    strict_rfc5737_only: bool,
) -> None:
    if _PEM_RE.search(text):
        findings.append({"kind": "private_key_pem", "path": path, "sample": "BEGIN PRIVATE KEY"})
    if _CRED_URL_RE.search(text):
        findings.append({"kind": "url_with_credentials", "path": path, "sample": _CRED_URL_RE.search(text).group(0)[:80]})
    if _TOKEN_URL_RE.search(text):
        findings.append({"kind": "url_with_secret_query", "path": path, "sample": _TOKEN_URL_RE.search(text).group(0)[:80]})
    for m in _PROXY_URI_RE.finditer(text):
        findings.append({"kind": "proxy_uri", "path": path, "sample": m.group(0)[:80]})
    if _SECRET_TOKEN_RE.search(text):
        findings.append({"kind": "secret_token_pattern", "path": path, "sample": _SECRET_TOKEN_RE.search(text).group(0)[:32]})
    for m in _HTTP_URL_RE.finditer(text):
        full_url = m.group(0)
        host = m.group(1).lower()
        if host.endswith(".invalid") or host.endswith(".example"):
            continue
        if allow_repo_urls and any(
            full_url == pfx or full_url.startswith(pfx + "/")
            for pfx in _ALLOWED_REPO_URL_PREFIXES
        ):
            continue
        findings.append({"kind": "live_http_url", "path": path, "sample": full_url[:80]})
    for m in _REAL_UUID_RE.finditer(text):
        findings.append({"kind": "non_synthetic_uuid", "path": path, "sample": m.group(0)})
    allowed_v4 = _RFC5737_IPV4_NETS if strict_rfc5737_only else _ALLOWED_IPV4_NETS
    for m in _IPV4_RE.finditer(text):
        raw_ip = m.group(1)
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address) and not any(addr in net for net in allowed_v4):
            findings.append({"kind": "non_doc_public_ipv4", "path": path, "sample": raw_ip})
    for m in _IPV6_RE.finditer(text):
        raw_ip6 = m.group(1)
        if not raw_ip6 or raw_ip6 in ("::", ":::"):
            continue
        parts = raw_ip6.split(":")
        # Skip MAC addresses (6 colon-separated 2-hex-digit octets) or time strings (HH:MM:SS)
        if len(parts) == 6 and all(len(p) == 2 for p in parts):
            continue
        if len(parts) == 3 and all(p.isdigit() and len(p) == 2 for p in parts):
            continue
        try:
            addr6 = ipaddress.ip_address(raw_ip6)
        except ValueError:
            continue
        if isinstance(addr6, ipaddress.IPv6Address) and addr6 not in _RFC3849_IPV6_NET and not addr6.is_loopback and not addr6.is_unspecified:
            findings.append({"kind": "non_doc_ipv6", "path": path, "sample": raw_ip6})
    if decode_b64 and len(text) >= 16 and len(text) % 4 == 0 and _B64_CANDIDATE_RE.match(text):
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except Exception:
            decoded = ""
        if _is_printable_text(decoded):
            _scan_string(
                decoded,
                f"{path}<b64>",
                findings,
                allow_repo_urls=allow_repo_urls,
                decode_b64=False,
                strict_rfc5737_only=strict_rfc5737_only,
            )


def scan_secrets(
    obj_or_text: Any,
    *,
    allow_repo_urls: bool = False,
    decode_base64: bool = True,
    strict_rfc5737_only: bool = False,
) -> list[dict[str, str]]:
    """Scan nested JSON structures or plain text for credentials, private keys, proxy URIs, live URLs, real UUIDs, or public IPs."""
    findings: list[dict[str, str]] = []

    def walk(val: Any, path: str) -> None:
        if isinstance(val, str):
            _scan_string(
                val,
                path,
                findings,
                allow_repo_urls=allow_repo_urls,
                decode_b64=decode_base64,
                strict_rfc5737_only=strict_rfc5737_only,
            )
        elif isinstance(val, dict):
            for k, v in val.items():
                walk(v, f"{path}.{k}")
        elif isinstance(val, (list, tuple)):
            for i, item in enumerate(val):
                walk(item, f"{path}[{i}]")

    walk(obj_or_text, "$")
    return findings


def make_synthetic_node(
    locator: int,
    identity: str,
    proto_type: str,
    *,
    profile_id: str = "",
    name: str | None = None,
    use_ip_server: bool = False,
    dialer_proxy: str = "",
    dialer_proxy_identity: str = "",
) -> dict[str, Any]:
    """Construct a deterministic, zero-secret logical node record matching real 3.6.10 / ss_fss4_snapshot.sh fields."""
    ptype = str(proto_type)
    if ptype not in PROTOCOLS:
        raise ValueError(f"unsupported protocol type: {ptype}")
    pcode = PROTOCOLS[ptype]["code"]
    host = doc_ipv4(locator) if use_ip_server else f"node-{locator:03d}.example.invalid"
    node: dict[str, Any] = {
        "_schema": 2,
        "_id": str(locator),
        "_rev": 1,
        "_b64_mode": "raw",
        "_identity": identity,
        "_profile_id": profile_id,
        "_source": "subscribe" if profile_id else "manual",
        "type": ptype,
        "name": name if name is not None else f"{pcode.upper()}-{locator:03d}",
    }
    if profile_id:
        node["_source_scope"] = f"profile_{profile_id}"
        node["_airport_identity"] = f"airport_{profile_id.lower()}"
        node["sub_url"] = f"redacted://sub-{profile_id.lower()}.invalid/placeholder"
    if dialer_proxy:
        node["_dialer_proxy"] = str(dialer_proxy)
        if dialer_proxy_identity:
            node["_dialer_proxy_identity"] = str(dialer_proxy_identity)

    if ptype == "0":
        node.update({"server": host, "port": "8388", "method": "aes-256-gcm", "password": "REDACTED_PLACEHOLDER_SS"})
    elif ptype == "1":
        # Real SSR fields matching ss_fss4_snapshot.sh:291
        node.update({
            "server": host,
            "port": "8388",
            "method": "aes-256-cfb",
            "rss_protocol": "origin",
            "rss_obfs": "plain",
            "password": "REDACTED_PLACEHOLDER_SSR",
        })
    elif ptype == "3":
        node.update({
            "server": host,
            "port": "443",
            "v2ray_uuid": synthetic_uuid(locator),
            "v2ray_network": "ws",
            "v2ray_network_security": "tls",
        })
    elif ptype == "4":
        node.update({
            "server": host,
            "port": "443",
            "xray_prot": "vless",
            "xray_uuid": synthetic_uuid(locator),
            "xray_network": "tcp",
            "xray_network_security": "tls",
        })
    elif ptype == "5":
        # Real Trojan fields matching ss_fss4_snapshot.sh:298
        node.update({
            "server": host,
            "port": "443",
            "trojan_uuid": "REDACTED_PLACEHOLDER_TROJAN",
            "trojan_sni": f"node-{locator:03d}.example.invalid",
            "trojan_ai": "0",
        })
    elif ptype == "6":
        node.update({
            "naive_prot": "https",
            "naive_server": host,
            "naive_port": "443",
            "naive_user": "placeholder_user",
            "naive_pass": "REDACTED_PLACEHOLDER_NAIVE",
        })
    elif ptype == "7":
        tuic_obj = {
            "relay": {
                "server": f"{host}:443",
                "uuid": synthetic_uuid(locator),
                "password": "REDACTED_PLACEHOLDER_TUIC",
            }
        }
        node.update({"tuic_json": canonical_json(tuic_obj)})
    elif ptype == "8":
        node.update({
            "hy2_server": host,
            "hy2_port": "443",
            "hy2_pass": "REDACTED_PLACEHOLDER_HY2",
            "hy2_sni": f"node-{locator:03d}.example.invalid",
        })
    elif ptype == "9":
        node.update({
            "anytls_server": host,
            "anytls_port": "443",
            "anytls_pass": "REDACTED_PLACEHOLDER_ANYTLS",
            "anytls_sni": f"node-{locator:03d}.example.invalid",
            "anytls_ai": "0",
        })
    return node


def encode_nodes_to_kv(
    nodes: list[dict[str, Any]],
    schema: str,
    *,
    include_native_identity: bool = True,
    omit_schema_key: bool = False,
) -> dict[str, str]:
    """Encode logical node list into Schema 1 (ssconf_basic_*_<id>) or Schema 2 (fss_node_<id>) KV map."""
    if schema not in SCHEMAS:
        raise ValueError(f"unsupported schema: {schema}")
    kv: dict[str, str] = {}
    locs = [int(n["_id"]) for n in nodes]
    if schema == "schema2":
        kv["fss_data_schema"] = "2"
        kv["fss_node_order"] = ",".join(str(x) for x in locs)
        kv["fss_node_next_id"] = str((max(locs) + 1) if locs else 1)
        for n in nodes:
            kv[f"fss_node_{n['_id']}"] = b64e(canonical_json(n))
    else:
        if not omit_schema_key:
            kv["fss_data_schema"] = "1"
        for n in nodes:
            loc = int(n["_id"])
            for k, v in n.items():
                if v is None or v == "":
                    continue
                if k.startswith("_"):
                    if k in ("_dialer_proxy", "_dialer_proxy_identity"):
                        kv[f"ssconf_basic_{k}_{loc}"] = str(v)
                    elif include_native_identity and k in ("_identity", "_profile_id"):
                        kv[f"ssconf_basic_{k}_{loc}"] = str(v)
                    continue
                kv[f"ssconf_basic_{k}_{loc}"] = b64e(str(v)) if k in B64_SCHEMA1_FIELDS else str(v)
    return kv


def _make_uid_map(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for n in nodes:
        ident = str(n["_identity"])
        src = str(n.get("_profile_id") or "local")
        out.append({
            "locator": int(n["_id"]),
            "uid": f"{src}:{ident}",
            "source": src,
            "identity": ident,
        })
    return out


def _lifecycle_nodes(edition: str, count: int = 3) -> list[dict[str, Any]]:
    """Deterministic small node set appropriate to Full or Lite edition."""
    types = ("4", "8", "9") if edition == "full" else ("4", "8", "0")
    nodes: list[dict[str, Any]] = []
    for idx in range(count):
        loc = (2, 8, 41)[idx] if idx < 3 else idx + 50
        ptype = types[idx % len(types)]
        prof = "A" if idx < 2 else ""
        nodes.append(make_synthetic_node(loc, f"u{loc}", ptype, profile_id=prof))
    return nodes


def build_matrix_entry(package_id: str, schema: str, lifecycle: str) -> dict[str, Any]:
    """Build one entry of the 4-package x 2-schema x 4-lifecycle (32-combination) fixed matrix."""
    if package_id not in PACKAGE_META:
        raise ValueError(f"unknown package: {package_id}")
    if schema not in SCHEMAS:
        raise ValueError(f"unknown schema: {schema}")
    if lifecycle not in LIFECYCLES:
        raise ValueError(f"unknown lifecycle: {lifecycle}")

    meta = PACKAGE_META[package_id]
    edition = meta["edition"]
    entry_id = f"{package_id}__{schema}__{lifecycle}"

    # #93 deduplication rule: fresh install initializes Schema 2 directly; Schema 1 is upgrade/restore legacy-only.
    if lifecycle == "fresh_install" and schema == "schema1":
        return attach_digest({
            "id": entry_id,
            "package": package_id,
            "platform": meta["platform"],
            "edition": edition,
            "arch": meta["arch"],
            "tarball": meta["tarball"],
            "schema": schema,
            "lifecycle": lifecycle,
            "applicable": False,
            "notApplicableReason": "4.0 fresh install initializes Schema 2 directly; Schema 1 is legacy upgrade/restore only.",
            "scope": "not_applicable",
            "nodeCount": 0,
            "protocolsUsed": [],
            "uidMap": [],
            "kv": {},
            "expected": {"status": "not_applicable"},
            "recordTemplate": {
                "firmware": "TBD",
                "packageDigest": "TBD",
                "resourceDigest": "TBD",
                "operation": "fresh_install (deduplicated)",
                "expected": "N/A - fresh install uses Schema 2",
                "observed": "not_applicable",
                "evidence": "",
                "status": "not_applicable",
            },
        })

    if lifecycle == "fresh_install":
        kv = encode_nodes_to_kv([], "schema2")
        kv.update({
            "ss_basic_enable": "0",
            "ss_basic_mode": "7",
            "ss_basic_dns_plan": "1",
            "ss_basic_proxy_ipv6": "0",
            "ss_basic_block_webrtc": "0",
            "ss_basic_node_ipv4_only": "0",
            "ss_failover_enable": "0",
            "ss_basic_version_local": "3.6.10",
        })
        return attach_digest({
            "id": entry_id,
            "package": package_id,
            "platform": meta["platform"],
            "edition": edition,
            "arch": meta["arch"],
            "tarball": meta["tarball"],
            "schema": schema,
            "lifecycle": lifecycle,
            "applicable": True,
            "notApplicableReason": "",
            "scope": "fresh_zero_node_init",
            "nodeCount": 0,
            "protocolsUsed": [],
            "uidMap": [],
            "kv": kv,
            "expected": {
                "state": "empty",
                "autoEnable": False,
                "writesOnOpen": 0,
                "defaultLanding": "#welcome",
            },
            "recordTemplate": {
                "firmware": "TBD",
                "packageDigest": "TBD",
                "resourceDigest": "TBD",
                "operation": "fresh_install_open_readonly",
                "expected": "0 nodes, disabled, Schema 2 initialized, 0 writes on open",
                "observed": "TBD",
                "evidence": "",
                "status": "untested",
            },
        })

    nodes = _lifecycle_nodes(edition, count=3)
    protocols_used = sorted({n["type"] for n in nodes})
    uid_map = _make_uid_map(nodes)

    if lifecycle == "upgrade_369":
        kv = encode_nodes_to_kv(nodes, schema, include_native_identity=(schema == "schema2"), omit_schema_key=(schema == "schema1"))
        kv.update({
            "ss_basic_enable": "1",
            "ss_basic_mode": "2",
            "ss_basic_dns_plan": "1",
            "ss_basic_proxy_ipv6": "0",
            "ss_basic_block_webrtc": "0",
            "ss_basic_version_local": "3.6.9",
            "ss_acl_default_mode": "0",
            "ss_acl_default_ports": "22,80,443,8080,8443",
            "ss_acl_ip_1": doc_ipv4(26),
            "ss_acl_mac_1": doc_mac(0x26),
            "ss_acl_mode_1": "2",
            "ss_acl_port_1": "all",
        })
        set_schema_current_failover(kv, schema, "2", "8")
        # Guarantee all 3.6.9 absent keys (3.6.10 additions + 5 real internal optimization keys) are strictly omitted.
        for absent in UPGRADE_369_ABSENT_KEYS:
            kv.pop(absent, None)
        return attach_digest({
            "id": entry_id,
            "package": package_id,
            "platform": meta["platform"],
            "edition": edition,
            "arch": meta["arch"],
            "tarball": meta["tarball"],
            "schema": schema,
            "lifecycle": lifecycle,
            "applicable": True,
            "notApplicableReason": "",
            "scope": "upgrade_from_3.6.9_missing_optional_keys",
            "nodeCount": len(nodes),
            "protocolsUsed": protocols_used,
            "absentKeys": list(UPGRADE_369_ABSENT_KEYS),
            "uidMap": uid_map,
            "kv": kv,
            "expected": {
                "snapshotState": "needs_review",
                "preserveLegacyMode": "2",
                "nodeV4OnlyEffective": False,
                "aclMatchEffective": "auto",
                "internalOptimizationsEffective": "00000",
                "backfillOnOpen": 0,
            },
            "recordTemplate": {
                "firmware": "TBD",
                "packageDigest": "TBD",
                "resourceDigest": "TBD",
                "operation": "upgrade_369_open_and_cancel",
                "expected": "Missing 3.6.10 keys and 5 internal optimization keys stay absent on open/cancel; effective defaults preserved",
                "observed": "TBD",
                "evidence": "",
                "status": "untested",
            },
        })

    if lifecycle == "upgrade_3610":
        rules = [
            {
                "id": "netflix",
                "preset": "netflix",
                "enabled": 1,
                "target_node_id": "2",
                "target_node_identity": "u2",
                "dialer_node_id": "",
                "dialer_node_identity": "",
                "ipv6_mode": "node",
                "ipv6_node_id": "8",
                "ipv6_node_identity": "u8",
            },
            {
                "id": "chnlist",
                "preset": "chnlist",
                "enabled": 1,
                "target_node_id": "DIRECT",
                "target_node_identity": "",
                "dialer_node_id": "",
                "dialer_node_identity": "",
                "ipv6_mode": "inherit",
                "ipv6_node_id": "",
                "ipv6_node_identity": "",
            },
        ]
        kv = encode_nodes_to_kv(nodes, schema, include_native_identity=True)
        kv.update({
            "ss_basic_enable": "1",
            "ss_basic_mode": "7",
            "ss_basic_dns_plan": "1",
            "ss_basic_proxy_ipv6": "1",
            "ss_basic_block_webrtc": "1",
            "ss_basic_block_webrtc_action": "proxy",
            "ss_basic_block_webrtc_node": "",
            "ss_basic_block_webrtc_ipv6": "0",
            "ss_basic_node_ipv4_only": "0",
            "ss_basic_shunt_default_node": "2",
            "ss_basic_shunt_default_node_identity": "u2",
            "ss_basic_shunt_rules": b64e(canonical_json(rules)),
            "ss_basic_version_local": "3.6.10",
            "ss_acl_default_mode": "0",
            "ss_acl_default_mode_format": "2",
            "ss_acl_default_ports": "22,80,443,8080,8443",
            # All 4 ss_acl_match variants: empty(auto), mac, ip, ip_mac
            "ss_acl_ip_1": doc_ipv4(26),
            "ss_acl_mac_1": doc_mac(0x26),
            "ss_acl_match_1": "",
            "ss_acl_mode_1": "7",
            "ss_acl_port_1": "all",
            "ss_acl_ip_2": "",
            "ss_acl_mac_2": doc_mac(0x27),
            "ss_acl_match_2": "mac",
            "ss_acl_mode_2": "7",
            "ss_acl_port_2": "443",
            "ss_acl_ip_3": "198.51.100.0/24",
            "ss_acl_mac_3": "",
            "ss_acl_match_3": "ip",
            "ss_acl_mode_3": "0",
            "ss_acl_port_3": "all",
            "ss_acl_ip_4": "203.0.113.10",
            "ss_acl_mac_4": doc_mac(0x28),
            "ss_acl_match_4": "ip_mac",
            "ss_acl_mode_4": "7",
            "ss_acl_port_4": "80,443",
        })
        set_schema_current_failover(kv, schema, "2", "8", current_identity="u2", backup_identity="u8")
        return attach_digest({
            "id": entry_id,
            "package": package_id,
            "platform": meta["platform"],
            "edition": edition,
            "arch": meta["arch"],
            "tarball": meta["tarball"],
            "schema": schema,
            "lifecycle": lifecycle,
            "applicable": True,
            "notApplicableReason": "",
            "scope": "upgrade_from_3.6.10_full_keys",
            "nodeCount": len(nodes),
            "protocolsUsed": protocols_used,
            "aclMatchModesCovered": ["", "mac", "ip", "ip_mac"],
            "uidMap": uid_map,
            "kv": kv,
            "expected": {
                "snapshotState": "ready",
                "state": "needs_review",
                "inferFollow": False,
                "writesOnOpen": 0,
                "aclMatchPreserved": ["", "mac", "ip", "ip_mac"],
            },
            "recordTemplate": {
                "firmware": "TBD",
                "packageDigest": "TBD",
                "resourceDigest": "TBD",
                "operation": "upgrade_3610_open_and_preview",
                "expected": "All 3.6.10 keys, 4 ACL match modes, and shunt rules preserved with 0 writes on open",
                "observed": "TBD",
                "evidence": "",
                "status": "untested",
            },
        })

    # clear_and_restore: both schemas retained because 4.0 supports clearing & restoring legacy Schema 1 backups
    # and native Schema 2 JSON backups; post-clear Schema 1 removes fss_data_schema (matching ss_node_common.sh:1770)
    # and both reset the 5 real internal optimization keys to "0" (matching ss_fss4_backup.sh:368).
    before_kv = encode_nodes_to_kv(nodes, schema, include_native_identity=True)
    before_kv.update({
        "ss_basic_enable": "1",
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_default_node_identity": "u2",
        "ss_basic_version_local": "3.6.10",
    })
    set_schema_current_failover(before_kv, schema, "2", "8", current_identity="u2", backup_identity="u8")

    after_clear_kv = encode_nodes_to_kv([], schema, omit_schema_key=(schema == "schema1"))
    after_clear_kv.update({
        "ss_basic_enable": "0",
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_version_local": "3.6.10",
    })
    for opt_k in INTERNAL_OPTIMIZATION_KEYS:
        after_clear_kv[opt_k] = "0"

    recovery_digest = canonical_sha256(before_kv)
    backup_format = "json" if schema == "schema2" else "legacy"
    return attach_digest({
        "id": entry_id,
        "package": package_id,
        "platform": meta["platform"],
        "edition": edition,
        "arch": meta["arch"],
        "tarball": meta["tarball"],
        "schema": schema,
        "lifecycle": lifecycle,
        "applicable": True,
        "notApplicableReason": "",
        "scope": f"clear_all_with_verified_recovery_point_and_{backup_format}_restore",
        "dedupNote": (
            "Both schemas retained for clear_and_restore because 4.0 supports legacy Schema 1 and native Schema 2 "
            "backup/restore; post-clear Schema 1 removes fss_data_schema (ss_node_common.sh:1770) and both reset "
            "the 5 internal optimization keys to '0' (ss_fss4_backup.sh:368)."
        ),
        "nodeCount": len(nodes),
        "protocolsUsed": protocols_used,
        "uidMap": uid_map,
        "kv": before_kv,
        "beforeClearKv": before_kv,
        "afterClearKv": after_clear_kv,
        "expectedAfterRestoreKv": before_kv,
        "recoveryPoint": {
            "id": f"rp_{package_id}_{schema}",
            "format": backup_format,
            "verified": True,
            "kvDigest": recovery_digest,
            "retainOnClearFailure": True,
        },
        "expected": {
            "snapshotState": "ready",
            "postClearState": "empty",
            "clearFirstForbidden": True,
            "recoveryPointVerifiedBeforeCommit": True,
            "restoreRoundtripExact": True,
            "rollbackFailEntersProtected": True,
        },
        "recordTemplate": {
            "firmware": "TBD",
            "packageDigest": "TBD",
            "resourceDigest": "TBD",
            "operation": f"clear_and_{backup_format}_restore_with_recovery_point",
            "expected": "Recovery point verified before clear; post-clear resets 5 opt keys; restore reproduces exact node order/UIDs/settings",
            "observed": "TBD",
            "evidence": "",
            "status": "untested",
        },
    })


def build_package_schema_lifecycle_matrix() -> list[dict[str, Any]]:
    """Generate all 4 packages x 2 schemas x 4 lifecycles = 32 fixed baseline datasets."""
    return [
        build_matrix_entry(pkg, schema, lifecycle)
        for pkg in PACKAGES
        for schema in SCHEMAS
        for lifecycle in LIFECYCLES
    ]


def build_scale_dataset(tier: str, *, edition: str = "full", schema: str = "schema2") -> dict[str, Any]:
    """Generate one of the 4 deterministic scale datasets (0, 1, 50, 500 nodes) for Full or Lite."""
    if tier not in SCALE_TIERS:
        raise ValueError(f"unknown scale tier: {tier}")
    if edition not in ("full", "lite"):
        raise ValueError(f"unknown edition: {edition}")
    if schema not in SCHEMAS:
        raise ValueError(f"unknown schema: {schema}")

    count = SCALE_TIERS[tier]
    allowed_types = FULL_PROTOCOL_TYPES if edition == "full" else LITE_PROTOCOL_TYPES
    nodes: list[dict[str, Any]] = []

    if count == 1:
        nodes.append(make_synthetic_node(1, "u1", "4", profile_id="", name="Single-VLESS-001", use_ip_server=True))
    elif count > 1:
        manual_count = max(1, count // 5) if count <= 50 else count // 10
        sub_count = count - manual_count
        prof_a_count = sub_count // 2
        for i in range(1, count + 1):
            ptype = allowed_types[(i - 1) % len(allowed_types)]
            if i <= manual_count:
                prof = ""
            elif i <= manual_count + prof_a_count:
                prof = "A"
            else:
                prof = "B"
            nodes.append(
                make_synthetic_node(
                    locator=i,
                    identity=f"u{i}",
                    proto_type=ptype,
                    profile_id=prof,
                    use_ip_server=(i % 3 == 0),
                )
            )

    kv = encode_nodes_to_kv(nodes, schema, include_native_identity=True)
    kv.update({
        "ss_basic_enable": "0" if count == 0 else "1",
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_version_local": "3.6.10",
    })
    if count >= 1:
        first_shunt = next((n for n in nodes if PROTOCOLS[n["type"]]["shunt"]), nodes[0])
        set_schema_current_failover(kv, schema, first_shunt["_id"], current_identity=first_shunt["_identity"])
        kv["ss_basic_shunt_default_node"] = first_shunt["_id"]
        kv["ss_basic_shunt_default_node_identity"] = first_shunt["_identity"]

    protocol_counts: dict[str, int] = {}
    for n in nodes:
        protocol_counts[n["type"]] = protocol_counts.get(n["type"], 0) + 1

    profiles = sorted({n["_profile_id"] for n in nodes if n.get("_profile_id")})
    return attach_digest({
        "id": f"{tier}__{edition}__{schema}",
        "tier": tier,
        "edition": edition,
        "schema": schema,
        "nodeCount": len(nodes),
        "allowedProtocolTypes": list(allowed_types),
        "protocolCounts": protocol_counts,
        "subscriptionProfiles": profiles,
        "kv": kv,
        "uidMap": _make_uid_map(nodes),
    })


def _distinct_rule_target_ids(rules: list[dict[str, Any]]) -> set[str]:
    """Count distinct active node target IDs across both IPv4 target_node_id and IPv6 ipv6_node_id."""
    special = {"", "DIRECT", "REJECT", "NONE", "direct", "reject", "none"}
    targets: set[str] = set()
    for r in rules:
        if str(r.get("enabled", 1)) != "1":
            continue
        t4 = str(r.get("target_node_id", "") or "")
        if t4 not in special:
            targets.add(t4)
        if str(r.get("ipv6_mode", "")) == "node":
            t6 = str(r.get("ipv6_node_id", "") or "")
            if t6 not in special:
                targets.add(t6)
    return targets


def _shunt_ceiling_kv(nodes: list[dict[str, Any]], rules: list[dict[str, Any]], schema: str) -> dict[str, str]:
    kv = encode_nodes_to_kv(nodes, schema, include_native_identity=True)
    kv.update({
        "ss_basic_enable": "1",
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_shunt_default_node": "101",
        "ss_basic_shunt_default_node_identity": "u101",
        "ss_basic_shunt_rules": b64e(canonical_json(rules)),
        "ss_basic_version_local": "3.6.10",
    })
    set_schema_current_failover(kv, schema, "101", "102", current_identity="u101", backup_identity="u102")
    return kv


def build_shunt_ceiling_dataset(schema: str = "schema2") -> dict[str, Any]:
    """Generate the #93 shunt ceiling dataset: 16 active rules, 8 distinct targets, live 8-hop _dialer_proxy chain, and negatives."""
    if schema not in SCHEMAS:
        raise ValueError(f"unknown schema: {schema}")

    # 8 distinct shunt-compatible target nodes (locators 101..108)
    target_nodes: list[dict[str, Any]] = []
    for idx in range(SHUNT_MAX_TARGETS):
        loc = 101 + idx
        ptype = SHUNT_COMPATIBLE_PROTOCOL_TYPES[idx % len(SHUNT_COMPATIBLE_PROTOCOL_TYPES)]
        target_nodes.append(
            make_synthetic_node(loc, f"u{loc}", ptype, profile_id="A", name=f"Target-{idx + 1:02d}")
        )

    # Live front-dialer chain: 201 (outermost) <- 202 <- 203 <- 204 <- 205 <- 206 <- 207 (7 front hops),
    # wired via rules[0] (landing 101, dialer_node_id="207") -> total 8 hops [B:u201..B:u207, A:u101]!
    chain_front_7: list[dict[str, Any]] = []
    for i in range(FRONT_CHAIN_MAX_HOPS - 1):  # 201..207
        loc = 201 + i
        prev_loc = str(loc - 1) if i > 0 else ""
        prev_ident = f"u{loc - 1}" if i > 0 else ""
        chain_front_7.append(
            make_synthetic_node(
                loc,
                f"u{loc}",
                "4",
                profile_id="B",
                name=f"Hop-{i + 1:02d}",
                dialer_proxy=prev_loc,
                dialer_proxy_identity=prev_ident,
            )
        )

    active_nodes = target_nodes + chain_front_7
    valid_chain_uids = [f"B:u{201 + i}" for i in range(FRONT_CHAIN_MAX_HOPS - 1)] + ["A:u101"]

    # 16 active shunt rules across the 8 distinct target nodes (locators 101..108, including explicit IPv6 target on rule 2)
    rules: list[dict[str, Any]] = []
    for idx, preset_id in enumerate(CEILING_PRESET_IDS):
        target = target_nodes[idx % SHUNT_MAX_TARGETS]
        ipv6_target = target_nodes[(idx + 1) % SHUNT_MAX_TARGETS] if idx == 1 else None
        rules.append({
            "id": f"rule_{idx + 1:02d}_{preset_id}",
            "preset": preset_id,
            "enabled": 1,
            "target_node_id": target["_id"],
            "target_node_identity": target["_identity"],
            "dialer_node_id": "207" if idx == 0 else "",
            "dialer_node_identity": "u207" if idx == 0 else "",
            "ipv6_mode": "node" if ipv6_target else "inherit",
            "ipv6_node_id": ipv6_target["_id"] if ipv6_target else "",
            "ipv6_node_identity": ipv6_target["_identity"] if ipv6_target else "",
        })

    kv = _shunt_ceiling_kv(active_nodes, rules, schema)

    # Runnable 9-hop negative counterexample: add hop 208 -> 207 and point rules[0] dialer to 208 -> 9 hops total!
    hop_208 = make_synthetic_node(208, "u208", "4", profile_id="B", name="Hop-08-Overflow", dialer_proxy="207", dialer_proxy_identity="u207")
    nodes_9hop = copy.deepcopy(active_nodes) + [hop_208]
    rules_9hop = copy.deepcopy(rules)
    rules_9hop[0]["dialer_node_id"] = "208"
    rules_9hop[0]["dialer_node_identity"] = "u208"
    invalid_9hop_uids = [f"B:u{201 + i}" for i in range(FRONT_CHAIN_MAX_HOPS)] + ["A:u101"]

    # Runnable cycle negative counterexample: 101 <-> 102 dialer cycle
    nodes_cycle = copy.deepcopy(active_nodes)
    nodes_cycle[0]["_dialer_proxy"] = "102"
    nodes_cycle[0]["_dialer_proxy_identity"] = "u102"
    nodes_cycle[1]["_dialer_proxy"] = "101"
    nodes_cycle[1]["_dialer_proxy_identity"] = "u101"
    rules_cycle = copy.deepcopy(rules)
    rules_cycle[0]["dialer_node_id"] = ""
    rules_cycle[0]["dialer_node_identity"] = ""

    # Negative counterexamples: 17 rules (ROW_LIMIT) and 9 targets (TARGET_LIMIT with node 109 in kv & uidMap)
    extra_17th_rule = {
        "id": "rule_17_overflow",
        "preset": "proxy",
        "enabled": 1,
        "target_node_id": "101",
        "target_node_identity": "u101",
        "dialer_node_id": "",
        "dialer_node_identity": "",
        "ipv6_mode": "inherit",
        "ipv6_node_id": "",
        "ipv6_node_identity": "",
    }
    ninth_target_node = make_synthetic_node(109, "u109", "4", profile_id="A", name="Target-09-Overflow")
    nodes_9targets = copy.deepcopy(active_nodes) + [ninth_target_node]
    nine_target_rules = copy.deepcopy(rules[:SHUNT_MAX_TARGETS]) + [{
        "id": "rule_09_target_overflow",
        "preset": "google",
        "enabled": 1,
        "target_node_id": "109",
        "target_node_identity": "u109",
        "dialer_node_id": "",
        "dialer_node_identity": "",
        "ipv6_mode": "inherit",
        "ipv6_node_id": "",
        "ipv6_node_identity": "",
    }]

    distinct_targets = _distinct_rule_target_ids(rules)
    return attach_digest({
        "id": f"shunt_ceiling__{schema}",
        "schema": schema,
        "activeRuleCount": len(rules),
        "distinctTargetCount": len(distinct_targets),
        "targetNodeIds": sorted(distinct_targets, key=int),
        "rules": rules,
        "kv": kv,
        "uidMap": _make_uid_map(active_nodes),
        "frontChainValid8Hops": {
            "hops": valid_chain_uids,
            "depth": len(valid_chain_uids),
            "edges": [{"node": valid_chain_uids[i], "dialer": valid_chain_uids[i - 1]} for i in range(1, len(valid_chain_uids))],
            "allowed": True,
            "expectedCode": "OK",
        },
        "frontChainInvalid9Hops": {
            "hops": invalid_9hop_uids,
            "depth": len(invalid_9hop_uids),
            "edges": [{"node": invalid_9hop_uids[i], "dialer": invalid_9hop_uids[i - 1]} for i in range(1, len(invalid_9hop_uids))],
            "kv": _shunt_ceiling_kv(nodes_9hop, rules_9hop, schema),
            "uidMap": _make_uid_map(nodes_9hop),
            "allowed": False,
            "expectedCode": "CHAIN_DEPTH",
        },
        "frontChainInvalidCycle": {
            "hops": ["A:u101", "A:u102", "A:u101"],
            "edges": [
                {"node": "A:u101", "dialer": "A:u102"},
                {"node": "A:u102", "dialer": "A:u101"},
            ],
            "kv": _shunt_ceiling_kv(nodes_cycle, rules_cycle, schema),
            "uidMap": _make_uid_map(nodes_cycle),
            "allowed": False,
            "expectedCode": "CHAIN_CYCLE",
        },
        "ruleLimitCounterexample": {
            "ruleCount": len(rules) + 1,
            "rules": rules + [extra_17th_rule],
            "kv": _shunt_ceiling_kv(active_nodes, rules + [extra_17th_rule], schema),
            "allowed": False,
            "expectedCode": "ROW_LIMIT",
        },
        "targetLimitCounterexample": {
            "distinctTargetCount": len(_distinct_rule_target_ids(nine_target_rules)),
            "extraNode": ninth_target_node,
            "rules": nine_target_rules,
            "kv": _shunt_ceiling_kv(nodes_9targets, nine_target_rules, schema),
            "uidMap": _make_uid_map(nodes_9targets),
            "allowed": False,
            "expectedCode": "TARGET_LIMIT",
        },
    })


def build_r12_baseline(schema: str = "schema2", edition: str = "full") -> dict[str, Any]:
    """Generate exact Epic #80 R12 shared baseline snapshot with zero secrets and real TV ACL entry."""
    if schema not in SCHEMAS:
        raise ValueError(f"unknown schema: {schema}")
    if edition not in ("full", "lite"):
        raise ValueError(f"unknown edition: {edition}")

    nodes = [
        make_synthetic_node(2, "u2", "4", profile_id="A", name="R12-A:u2"),
        make_synthetic_node(8, "u8", "3", profile_id="A", name="R12-A:u8"),
        make_synthetic_node(41, "u41", "8", profile_id="A", name="R12-A:u41"),
    ]
    rules = [
        {
            "id": "video",
            "enabled": 1,
            "target_node_id": "2",
            "target_node_identity": "u2",
            "dialer_node_id": "",
            "dialer_node_identity": "",
            "ipv6_mode": "node",
            "ipv6_node_id": "41",
            "ipv6_node_identity": "u41",
            "domain": "video.invalid",
        }
    ]
    tv_ip = doc_ipv4(26)
    tv_ip6 = doc_ipv6(0x26)
    tv_mac = doc_mac(0x26)

    kv = encode_nodes_to_kv(nodes, schema, include_native_identity=True)
    kv.update({
        "ss_basic_enable": "1",
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_proxy_ipv6": "1",
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_default_node_identity": "u2",
        "ss_basic_shunt_rules": b64e(canonical_json(rules)),
        "ss_basic_block_webrtc": "1",
        "ss_basic_block_webrtc_action": "proxy",
        "ss_basic_block_webrtc_node": "",
        "ss_basic_block_webrtc_ipv6": "0",
        "ss_basic_version_local": "3.6.10",
        # Real TV ACL entry matching Epic #80 R12 specification
        "ss_acl_default_mode": "0",
        "ss_acl_default_mode_format": "2",
        "ss_acl_default_ports": "22,80,443,8080,8443",
        "ss_acl_name_1": "TV",
        "ss_acl_ip_1": tv_ip,
        "ss_acl_mac_1": tv_mac,
        "ss_acl_match_1": "",
        "ss_acl_mode_1": "7",
        "ss_acl_port_1": "443",
    })
    if schema == "schema2":
        kv["fss_node_next_id"] = "42"
    set_schema_current_failover(kv, schema, "2", "8", current_identity="u2", backup_identity="u8")

    return attach_digest({
        "id": f"r12_baseline__{edition}__{schema}",
        "snapshotId": "R12",
        "baselineVersion": "3.6.10",
        "edition": edition,
        "schema": schema,
        "identities": ["A:u2", "A:u8", "A:u41"],
        "epoch": {
            "savedRevision": 12,
            "loadedRevision": 12,
            "bootId": "B1",
            "wanEpoch": 4,
            "runEpoch": 7,
            "resourceDigest": "rules1",
            "capabilityDigest": "cap1",
        },
        "roles": {
            "system": {"owner": "sys", "role": "system", "family": "both", "binding": "fixed", "uid": "A:u2", "locator": 2},
            "backup": {"owner": "bk", "role": "backup", "family": "both", "binding": "fixed", "uid": "A:u8", "locator": 8},
            "fallback": {"owner": "def", "role": "fallback", "family": "both", "binding": "fixed", "uid": "A:u2", "locator": 2},
            "video4": {"owner": "video", "role": "service", "family": "4", "binding": "fixed", "uid": "A:u2", "locator": 2},
            "video6": {"owner": "video", "role": "service", "family": "6", "binding": "fixed", "uid": "A:u41", "locator": 41},
            "webrtc4": {"owner": "rtc", "role": "webrtc", "family": "4", "binding": "follow", "uid": None, "locator": None},
        },
        "deviceTv": {
            "name": "TV",
            "ip": tv_ip,
            "ipv6": tv_ip6,
            "mac": tv_mac,
            "mode": 7,
            "transport": "tcp",
            "port": 443,
            "domain": "video.invalid",
        },
        "uidMap": _make_uid_map(nodes),
        "kv": kv,
    })


def _fault_envelope(
    method: str,
    code: str,
    path: str,
    retry: str,
    *,
    request_id: str | None = None,
    expected: Any = None,
    observed: Any = None,
) -> dict[str, Any]:
    return {
        "v": 1,
        "method": method,
        "kind": "error",
        "data": {
            "code": code,
            "path": path,
            "retry": retry,
            "writes": 0,
            "requestId": request_id,
            "expected": expected,
            "observed": observed,
        },
    }


def build_phase0_method_envelopes() -> dict[str, dict[str, Any]]:
    """Build deterministic, zero-secret v1 request/response/error/rejection sample envelopes for all 10 Phase 0 methods (#93)."""
    epoch_r12 = {
        "bootId": "B1",
        "wanEpoch": 4,
        "runEpoch": 7,
        "savedRevision": 12,
        "loadedRevision": 12,
        "resourceDigest": "rules1",
        "capabilityDigest": "cap1",
    }
    raw: dict[str, dict[str, Any]] = {
        "snapshot.read": {
            "issue": 106,
            "request": {
                "v": 1, "method": "snapshot.read", "kind": "request",
                "data": {"schema": 2, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": epoch_r12},
            },
            "response": {
                "v": 1, "method": "snapshot.read", "kind": "response",
                "data": {"state": "ready", "snapshotId": "R12", "epoch": epoch_r12, "nodes": ["A:u2", "A:u8", "A:u41"], "writes": 0},
            },
            "error": _fault_envelope("snapshot.read", "CONFLICT", "storage", "retry_read", expected="digest_a", observed="digest_b"),
            "rejection": _fault_envelope("snapshot.read", "INVALID_REQUEST", "data.schema", "preview", expected="1|2", observed="9"),
        },
        "refs.plan": {
            "issue": 106,
            "request": {
                "v": 1, "method": "refs.plan", "kind": "request",
                "data": {"snapshotId": "R12", "epoch": epoch_r12, "op": "delete", "subjects": ["A:u2"], "candidateId": None, "nextEdition": None, "draftRefs": []},
            },
            "response": {
                "v": 1, "method": "refs.plan", "kind": "response",
                "data": {"allowed": False, "requiresConfirm": False, "impactedOwners": ["sys", "def", "video", "rtc"], "losses": [], "writes": 0},
            },
            "error": _fault_envelope("refs.plan", "CONFLICT", "snapshot", "retry_read", expected="R12", observed="R13"),
            "rejection": _fault_envelope("refs.plan", "IN_USE", "nodes.A:u2", "repair", expected="0_refs", observed="4_refs"),
        },
        "input.stage": {
            "issue": 107,
            "request": {
                "v": 1, "method": "input.stage", "kind": "request",
                "data": {"scope": "backup.restore", "contentType": "application/json", "sizeBytes": 512, "contentDigest": "sha256:placeholder_input_01"},
            },
            "response": {
                "v": 1, "method": "input.stage", "kind": "response",
                "data": {"inputHandle": "handle_opaque_01", "format": "json", "digest": "sha256:placeholder_input_01", "businessWrites": 0},
            },
            "error": _fault_envelope("input.stage", "NO_SPACE", "staging", "free_space", expected=">=2048B", observed="512B"),
            "rejection": _fault_envelope("input.stage", "INVALID_INPUT", "input.payload", "reupload", expected="valid_backup_data", observed="non_data_script"),
        },
        "change.preview": {
            "issue": 107,
            "request": {
                "v": 1, "method": "change.preview", "kind": "request",
                "data": {
                    "baseRevision": 12, "epoch": epoch_r12, "op": "save", "scope": ["dns.plan"],
                    "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
                    "inputHandle": None, "grantId": None,
                },
            },
            "response": {
                "v": 1, "method": "change.preview", "kind": "response",
                "data": {"planId": "P17", "planDigest": "d1", "ttlSec": 300, "op": "save", "writes": ["ss_basic_dns_plan"], "effect": "save_only"},
            },
            "error": _fault_envelope("change.preview", "CONFLICT", "baseRevision", "repreview", expected=12, observed=13),
            "rejection": _fault_envelope("change.preview", "SCOPE_DENIED", "scope", "narrow_scope", expected=["dns.plan"], observed=["profile:A"]),
        },
        "change.confirm": {
            "issue": 107,
            "request": {
                "v": 1, "method": "change.confirm", "kind": "request",
                "data": {"requestId": "U17", "planId": "P17", "planDigest": "d1", "baseRevision": 12, "epoch": epoch_r12},
            },
            "response": {
                "v": 1, "method": "change.confirm", "kind": "response",
                "data": {"requestId": "U17", "state": "loaded", "savedRevision": 13, "loadedRevision": 13, "runs": 1},
            },
            "error": _fault_envelope("change.confirm", "EXPIRED", "plan.ttl", "repreview", request_id="U17", expected="<300s", observed="301s"),
            "rejection": _fault_envelope("change.confirm", "ID_REUSED", "requestId", "new_request_id", request_id="U17", expected="d1", observed="d2"),
        },
        "change.query": {
            "issue": 107,
            "request": {
                "v": 1, "method": "change.query", "kind": "request",
                "data": {"requestId": "U17"},
            },
            "response": {
                "v": 1, "method": "change.query", "kind": "response",
                "data": {"requestId": "U17", "state": "old_running", "savedRevision": 13, "loadedRevision": 12, "autoApply": False, "autoRetry": False},
            },
            "error": _fault_envelope("change.query", "NOT_FOUND", "requestId", "none", request_id="U99", expected="known_task", observed="missing"),
            "rejection": _fault_envelope("change.query", "INVALID_REQUEST", "data.requestId", "fix_id", expected="canonical_id", observed="../bad"),
        },
        "routes.compile": {
            "issue": 108,
            "request": {
                "v": 1, "method": "routes.compile", "kind": "request",
                "data": {"snapshotId": "R12", "epoch": epoch_r12, "schema": 2, "view": "saved", "edition": "full"},
            },
            "response": {
                "v": 1, "method": "routes.compile", "kind": "response",
                "data": {"tableId": "T12", "evidence": "predicted", "ruleCount": 1, "distinctTargets": 2, "writes": 0},
            },
            "error": _fault_envelope("routes.compile", "NO_NODE_A", "nodes.A:u2.dns", "fix_node_dns", expected="A_record", observed="AAAA_only"),
            "rejection": _fault_envelope("routes.compile", "ROW_LIMIT", "rules", "trim_rules", expected="<=16", observed="17"),
        },
        "routes.trace": {
            "issue": 108,
            "request": {
                "v": 1, "method": "routes.trace", "kind": "request",
                "data": {
                    "tableId": "T12", "epoch": epoch_r12,
                    "probe": {"source4": doc_ipv4(26), "source6": doc_ipv6(0x26), "mac": doc_mac(0x26), "transport": "tcp", "port": 443, "domain": "video.invalid"},
                },
            },
            "response": {
                "v": 1, "method": "routes.trace", "kind": "response",
                "data": {"tableId": "T12", "evidence": "predicted", "v4Outbound": "A:u2", "v6Outbound": "A:u41", "entered": True},
            },
            "error": _fault_envelope("routes.trace", "TABLE_EXPIRED", "tableId", "recompile", expected="T12@rules1", observed="T11@rules0"),
            "rejection": _fault_envelope("routes.trace", "ACL_INVALID", "probe.match", "fix_acl", expected="auto|mac|ip|ip_mac", observed="bad_enum"),
        },
        "health.evaluate": {
            "issue": 109,
            "request": {
                "v": 1, "method": "health.evaluate", "kind": "request",
                "data": {"snapshotId": "R12", "epoch": epoch_r12, "eventId": "E17", "mode": "auto", "systemFailures": 3, "candidateUid": "A:u8"},
            },
            "response": {
                "v": 1, "method": "health.evaluate", "kind": "response",
                "data": {"eventId": "E17", "decision": "handoff", "targetUid": "A:u8", "followScope": ["sys", "rtc.4"], "fixedUntouched": ["def", "video.4", "video.6"]},
            },
            "error": _fault_envelope("health.evaluate", "RUNNER_ERROR", "runner", "retry_runner", expected="listener_ready", observed="no_listener"),
            "rejection": _fault_envelope("health.evaluate", "NO_CANDIDATE", "candidates", "wait_valid_sample", expected=">=1_eligible", observed="0_eligible"),
        },
        "health.handoff": {
            "issue": 109,
            "request": {
                "v": 1, "method": "health.handoff", "kind": "request",
                "data": {"eventId": "E17", "requestId": "U18", "epoch": epoch_r12, "fromUid": "A:u2", "toUid": "A:u8", "authorizedScope": ["sys", "rtc.4"]},
            },
            "response": {
                "v": 1, "method": "health.handoff", "kind": "response",
                "data": {"requestId": "U18", "accepted": True, "state": "loaded", "newSystem": "A:u8", "newBackup": "A:u2", "cooldownSec": 60},
            },
            "error": _fault_envelope("health.handoff", "STALE_EPOCH", "epoch.wanEpoch", "discard", request_id="U18", expected=5, observed=4),
            "rejection": _fault_envelope("health.handoff", "UNAUTHORIZED_SCOPE", "authorizedScope", "notify_only", request_id="U18", expected="authorized_follow_only", observed="fixed_override"),
        },
    }
    out: dict[str, dict[str, Any]] = {}
    for method in PHASE0_METHODS:
        out[method] = attach_digest({"method": method, **raw[method]})
    return out


def build_all_baseline_digests() -> dict[str, str]:
    """Return canonical digest map for all fixed matrix, scale, ceiling, R12, and Phase 0 envelope datasets."""
    digests: dict[str, str] = {}
    for entry in build_package_schema_lifecycle_matrix():
        digests[entry["id"]] = entry["datasetDigest"]
    for edition in ("full", "lite"):
        for tier in SCALE_TIERS:
            ds = build_scale_dataset(tier, edition=edition, schema="schema2")
            digests[ds["id"]] = ds["datasetDigest"]
    for schema in SCHEMAS:
        c = build_shunt_ceiling_dataset(schema=schema)
        digests[c["id"]] = c["datasetDigest"]
        r12 = build_r12_baseline(schema=schema, edition="full")
        digests[r12["id"]] = r12["datasetDigest"]
    for method, env_pack in build_phase0_method_envelopes().items():
        digests[f"envelope__{method}"] = env_pack["datasetDigest"]
    return digests


def build_summary() -> dict[str, Any]:
    """Generate concise deterministic summary of all baseline datasets and strict secret scan status."""
    matrix = build_package_schema_lifecycle_matrix()
    applicable = [e for e in matrix if e["applicable"]]
    not_applicable = [e for e in matrix if not e["applicable"]]
    scale_objs = [
        build_scale_dataset(tier, edition=edition, schema="schema2")
        for edition in ("full", "lite")
        for tier in SCALE_TIERS
    ]
    scales = {
        f"{ds['edition']}:{ds['tier']}": {
            "nodeCount": ds["nodeCount"],
            "protocols": sorted(ds["protocolCounts"].keys()),
            "datasetDigest": ds["datasetDigest"],
        }
        for ds in scale_objs
    }
    ceiling = build_shunt_ceiling_dataset("schema2")
    r12 = build_r12_baseline("schema2", "full")
    envelopes = build_phase0_method_envelopes()

    all_payloads = {
        "matrix": matrix,
        "scales": scale_objs,
        "ceiling": ceiling,
        "r12": r12,
        "envelopes": envelopes,
    }
    leaks = scan_secrets(all_payloads, allow_repo_urls=False, decode_base64=True, strict_rfc5737_only=True)
    return {
        "baselineVersion": "3.6.10",
        "matrixTotal": len(matrix),
        "matrixApplicable": len(applicable),
        "matrixNotApplicable": len(not_applicable),
        "notApplicableIds": [e["id"] for e in not_applicable],
        "scales": scales,
        "shuntCeiling": {
            "activeRuleCount": ceiling["activeRuleCount"],
            "distinctTargetCount": ceiling["distinctTargetCount"],
            "validChainHops": ceiling["frontChainValid8Hops"]["depth"],
            "invalidChainHops": ceiling["frontChainInvalid9Hops"]["depth"],
            "datasetDigest": ceiling["datasetDigest"],
        },
        "r12Baseline": {
            "snapshotId": r12["snapshotId"],
            "identities": r12["identities"],
            "savedRevision": r12["epoch"]["savedRevision"],
            "loadedRevision": r12["epoch"]["loadedRevision"],
            "datasetDigest": r12["datasetDigest"],
        },
        "phase0MethodEnvelopes": {
            "count": len(envelopes),
            "methods": list(envelopes.keys()),
        },
        "secretLeakCount": len(leaks),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fancyss 4.0 deterministic 3.6.10 baseline fixture generator")
    parser.add_argument("--summary", action="store_true", help="Print JSON summary of all generated baseline datasets")
    parser.add_argument("--dump-digests", action="store_true", help="Print canonical SHA-256 digests of all baseline datasets")
    args = parser.parse_args(argv)
    if args.dump_digests:
        print(json.dumps(build_all_baseline_digests(), indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    print(json.dumps(build_summary(), indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
