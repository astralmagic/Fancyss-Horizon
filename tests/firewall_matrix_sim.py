from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
from pathlib import Path
from typing import Any


BUILTIN_CHAINS = {
    "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
}


def empty_net_state() -> dict[str, Any]:
    state: dict[str, Any] = {
        "v4": {},
        "v6": {},
        "ipsets": {},
        "ip_rules_v4": [],
        "ip_routes_v4": [],
        "ip_rules_v6": [],
        "ip_routes_v6": [],
        "cmd_log": [],
        "restore_log": [],
        "fault_hits": [],
        "cmd_counts": {},
    }
    for fam in ("v4", "v6"):
        for tbl, chains in BUILTIN_CHAINS.items():
            state[fam][tbl] = {c: [] for c in chains}
    return state


def seed_third_party_chains(state: dict[str, Any]) -> None:
    """Seed representative firmware and 3rd-party chains that fancyss must preserve."""
    state["v4"]["nat"]["VSERVER"] = ["-p tcp --dport 8443 -j DNAT --to-destination 192.168.50.200:8443"]
    state["v4"]["nat"]["PUPNP"] = ["-p udp --dport 3074 -j DNAT --to-destination 192.168.50.201:3074"]
    state["v4"]["nat"]["KOOLPROXY"] = ["-p tcp --dport 80 -j REDIRECT --to-ports 3000"]
    state["v4"]["nat"]["PREROUTING"] = [
        "-d 203.0.113.1/32 -j VSERVER",
        "-p tcp -j KOOLPROXY",
        "-d 203.0.113.1/32 -j PUPNP",
    ]
    state["v4"]["mangle"]["QOSO0"] = ["-j RETURN"]
    state["v4"]["mangle"]["MERLINKBOX_PROXY"] = ["-p tcp -j RETURN"]
    state["v4"]["mangle"]["PREROUTING"] = ["-j MERLINKBOX_PROXY"]
    state["v4"]["filter"]["SECURITY"] = ["-m state --state INVALID -j DROP"]
    state["v4"]["filter"]["FORWARD"] = ["-j SECURITY"]

    state["v6"]["nat"]["PREROUTING"] = ["-d 2001:db8::1/128 -j ACCEPT"]
    state["v6"]["mangle"]["MERLINKBOX_PROXY_V6"] = ["-p tcp -j RETURN"]
    state["v6"]["mangle"]["PREROUTING"] = ["-j MERLINKBOX_PROXY_V6"]
    state["v6"]["filter"]["SECURITY6"] = ["-m state --state INVALID -j DROP"]
    state["v6"]["filter"]["FORWARD"] = ["-j SECURITY6"]


def seed_default_ipsets(state: dict[str, Any]) -> None:
    """Seed representative IPv4/IPv6 ipsets used during packet simulation."""
    sets = {
        "ignlist": {"type": "hash:net", "family": "inet", "entries": ["127.0.0.0/8", "192.168.50.0/24", "198.51.100.10"]},
        "white_static": {"type": "hash:net", "family": "inet", "entries": ["203.0.113.50"]},
        "white_list": {"type": "hash:net", "family": "inet", "entries": ["203.0.113.60"]},
        "black_static": {"type": "hash:net", "family": "inet", "entries": ["198.51.100.200"]},
        "black_list": {"type": "hash:net", "family": "inet", "entries": ["198.51.100.201"]},
        "chnlist": {"type": "hash:net", "family": "inet", "entries": ["114.114.114.114"]},
        "chnroute": {"type": "hash:net", "family": "inet", "entries": ["114.0.0.0/8", "223.5.5.0/24"]},
        "gfwlist": {"type": "hash:net", "family": "inet", "entries": ["142.250.190.14"]},
        "router": {"type": "hash:net", "family": "inet", "entries": ["8.8.8.8"]},
        "ignlist6": {"type": "hash:net", "family": "inet6", "entries": ["::1/128", "fe80::/10", "2001:db8:ffff::10"]},
        "white_static6": {"type": "hash:net", "family": "inet6", "entries": ["2001:db8:1::50"]},
        "white_list6": {"type": "hash:net", "family": "inet6", "entries": ["2001:db8:1::60"]},
        "black_static6": {"type": "hash:net", "family": "inet6", "entries": ["2001:db8:2::200"]},
        "black_list6": {"type": "hash:net", "family": "inet6", "entries": ["2001:db8:2::201"]},
        "chnlist6": {"type": "hash:net", "family": "inet6", "entries": ["2400:3200::1"]},
        "chnroute6": {"type": "hash:net", "family": "inet6", "entries": ["2400:3200::/32"]},
        "gfwlist6": {"type": "hash:net", "family": "inet6", "entries": ["2607:f8b0:4005:80b::200e"]},
        "router6": {"type": "hash:net", "family": "inet6", "entries": ["2001:4860:4860::8888"]},
        "fss_shunt_rule6": {"type": "hash:net", "family": "inet6", "entries": ["2606:4700:4700::1111"]},
        "fss_shunt_dns_net6": {"type": "hash:net", "family": "inet6", "entries": ["2606:4700::/32"]},
    }
    state["ipsets"].update(sets)


# Python executable script implementing stateful iptables/ip6tables/restore/ipset/ip mocks + fault injection.
STATEFUL_NET_SHIM_PY = r'''#!/usr/bin/env python3
import json
import os
import re
import shlex
import sys
from pathlib import Path

STATE_FILE = Path(os.environ["FSS_SIM_STATE"])
TOOL = Path(sys.argv[0]).name

BUILTIN_CHAINS = {
    "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
}


def load_state():
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save_state(st):
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2), encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def should_inject_fault(st, family, table, op):
    inj_fam = os.environ.get("FSS_INJECT_FAIL_FAMILY", "")
    inj_tbl = os.environ.get("FSS_INJECT_FAIL_TABLE", "")
    inj_op = os.environ.get("FSS_INJECT_FAIL_OP", "")
    inj_nth = int(os.environ.get("FSS_INJECT_FAIL_NTH", "0") or "0")
    if not (inj_fam or inj_tbl or inj_op):
        return False
    if inj_fam and inj_fam != family:
        return False
    if inj_tbl and inj_tbl != table:
        return False
    if inj_op and inj_op != op:
        return False
    key = f"{family}:{table}:{op}"
    cnt = st["cmd_counts"].get(key, 0) + 1
    st["cmd_counts"][key] = cnt
    if inj_nth > 0 and cnt != inj_nth:
        save_state(st)
        return False
    st["fault_hits"].append(f"{TOOL}:{key}#{cnt}")
    save_state(st)
    return True


def normalize_rule_tokens(tokens):
    # Normalize minor formatting differences (e.g., --dport 443, -j CHAIN)
    out = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        out.append(tok)
        i += 1
    return " ".join(out)


def apply_ipt_op(tables, family, table, args, st):
    if table not in tables:
        return 1, f"Table {table} does not exist"
    tmap = tables[table]
    if not args:
        return 1, "missing op"
    op = args[0]

    if should_inject_fault(st, family, table, op):
        return 1, f"injected fault {family}/{table}/{op}"

    if op == "-N":
        chain = args[1]
        if chain in tmap:
            return 1, f"Chain already exists: {chain}"
        tmap[chain] = []
        return 0, ""
    if op == "-F":
        if len(args) >= 2:
            chain = args[1]
            if chain not in tmap:
                return 1, f"No chain by that name: {chain}"
            tmap[chain] = []
        else:
            for c in list(tmap.keys()):
                tmap[c] = []
        return 0, ""
    if op == "-X":
        if len(args) >= 2:
            chain = args[1]
            if chain not in tmap or chain in BUILTIN_CHAINS[table]:
                return 1, f"Cannot delete chain: {chain}"
            # Refuse deleting referenced or non-empty chain
            if tmap[chain]:
                return 1, f"Directory not empty: {chain}"
            for c, rules in tmap.items():
                for r in rules:
                    toks = shlex.split(r)
                    for idx, tk in enumerate(toks):
                        if tk in ("-j", "-g") and idx + 1 < len(toks) and toks[idx + 1] == chain:
                            return 1, f"Too many links: {chain} referenced in {c}"
            del tmap[chain]
        return 0, ""
    if op == "-E":
        old_c, new_c = args[1], args[2]
        if old_c not in tmap or new_c in tmap:
            return 1, f"Cannot rename {old_c} -> {new_c}"
        tmap[new_c] = tmap.pop(old_c)
        # Update references to renamed chain (matches kernel iptables -E behavior)
        for c, rules in tmap.items():
            updated = []
            for r in rules:
                toks = shlex.split(r)
                for idx, tk in enumerate(toks):
                    if tk in ("-j", "-g") and idx + 1 < len(toks) and toks[idx + 1] == old_c:
                        toks[idx + 1] = new_c
                updated.append(" ".join(toks))
            tmap[c] = updated
        return 0, ""
    if op == "-A":
        chain = args[1]
        if chain not in tmap:
            return 1, f"No chain: {chain}"
        rule = normalize_rule_tokens(args[2:])
        tmap[chain].append(rule)
        return 0, ""
    if op == "-I":
        chain = args[1]
        if chain not in tmap:
            return 1, f"No chain: {chain}"
        if len(args) >= 3 and args[2].isdigit():
            pos = max(0, int(args[2]) - 1)
            rule = normalize_rule_tokens(args[3:])
        else:
            pos = 0
            rule = normalize_rule_tokens(args[2:])
        tmap[chain].insert(min(pos, len(tmap[chain])), rule)
        return 0, ""
    if op == "-D":
        chain = args[1]
        if chain not in tmap:
            return 1, f"No chain: {chain}"
        if len(args) == 3 and args[2].isdigit():
            idx = int(args[2]) - 1
            if 0 <= idx < len(tmap[chain]):
                tmap[chain].pop(idx)
                return 0, ""
            return 1, "Index out of range"
        rule = normalize_rule_tokens(args[2:])
        try:
            tmap[chain].remove(rule)
            return 0, ""
        except ValueError:
            return 1, f"Bad rule: {rule}"
    if op == "-C":
        chain = args[1]
        if chain not in tmap:
            return 1, f"No chain: {chain}"
        rule = normalize_rule_tokens(args[2:])
        return (0, "") if rule in tmap[chain] else (1, "No matching rule")
    if op == "-S":
        lines = []
        target_chains = [args[1]] if len(args) >= 2 else list(tmap.keys())
        for c in target_chains:
            if c not in tmap:
                return 1, f"No chain: {c}"
            if c in BUILTIN_CHAINS[table]:
                lines.append(f"-P {c} ACCEPT")
            else:
                lines.append(f"-N {c}")
        for c in target_chains:
            for r in tmap[c]:
                lines.append(f"-A {c} {r}")
        return 0, "\n".join(lines) + ("\n" if lines else "")
    if op in ("-L", "-nvL", "-nL", "-vL"):
        line_nums = "--line-numbers" in args
        clean = [a for a in args[1:] if not a.startswith("-")]
        target_chains = [clean[0]] if clean else list(tmap.keys())
        lines = []
        for c in target_chains:
            if c not in tmap:
                return 1, f"No chain: {c}"
            lines.append(f"Chain {c} (policy ACCEPT)")
            lines.append("num   pkts bytes target     prot opt in     out     source               destination")
            for idx, r in enumerate(tmap[c], 1):
                if line_nums:
                    lines.append(f"{idx:<5d} 0    0     {r}")
                else:
                    lines.append(f"0    0     {r}")
        return 0, "\n".join(lines) + "\n"
    return 0, ""


def handle_iptables(family):
    st = load_state()
    raw_args = sys.argv[1:]
    if raw_args == ["--version"]:
        print("iptables v1.4.21 (fancyss-sim)")
        return 0
    if "--help" in raw_args:
        print("iptables --wait")
        return 0

    st["cmd_log"].append(f"{TOOL} " + " ".join(raw_args))

    # Strip -w / -w N
    args = []
    i = 0
    table = "filter"
    while i < len(raw_args):
        a = raw_args[i]
        if a == "-t" and i + 1 < len(raw_args):
            table = raw_args[i + 1]
            i += 2
            continue
        if a == "-w":
            if i + 1 < len(raw_args) and raw_args[i + 1].isdigit():
                i += 2
            else:
                i += 1
            continue
        if a in ("-n", "-v", "--wait"):
            i += 1
            continue
        args.append(a)
        i += 1

    # Merge combined -nvL style if present
    rc, out = apply_ipt_op(st[family], family, table, args, st)
    if rc == 0 and args and args[0] not in ("-S", "-L", "-nvL", "-nL", "-vL", "-C"):
        save_state(st)
    if out:
        if rc == 0:
            sys.stdout.write(out)
        else:
            sys.stderr.write(out + "\n")
    return rc


def handle_restore(family):
    st = load_state()
    raw_args = sys.argv[1:]
    if raw_args == ["--version"]:
        print("iptables-restore v1.4.21 (fancyss-sim)")
        return 0
    if "--help" in raw_args:
        print("Usage: iptables-restore [--noflush] [--wait]")
        return 0

    noflush = ("-n" in raw_args) or ("--noflush" in raw_args)
    stdin_text = sys.stdin.read()
    st["restore_log"].append({"tool": TOOL, "args": raw_args, "input": stdin_text})

    # Per-table atomic commit (matches real iptables-restore semantics!)
    current_table = None
    staged = None
    for raw_line in stdin_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            current_table = line[1:]
            if current_table not in st[family]:
                sys.stderr.write(f"Unknown table: {current_table}\n")
                return 1
            if should_inject_fault(st, family, current_table, "restore"):
                sys.stderr.write(f"injected restore fault {family}/{current_table}\n")
                return 1
            if noflush:
                staged = json.loads(json.dumps(st[family][current_table]))
            else:
                staged = {c: [] for c in BUILTIN_CHAINS[current_table]}
            continue
        if line == "COMMIT":
            if current_table is None or staged is None:
                sys.stderr.write("COMMIT without table\n")
                return 1
            st[family][current_table] = staged
            save_state(st)
            current_table = None
            staged = None
            continue
        if line.startswith(":"):
            if current_table is None or staged is None:
                return 1
            chain_name = line[1:].split()[0]
            if chain_name not in staged:
                staged[chain_name] = []
            elif not noflush:
                staged[chain_name] = []
            else:
                # Real iptables-restore -n flushes a user chain redeclared with :CHAIN - [0:0]
                if chain_name not in BUILTIN_CHAINS[current_table]:
                    staged[chain_name] = []
            continue
        if current_table is None or staged is None:
            sys.stderr.write(f"Rule outside table: {line}\n")
            return 1
        toks = shlex.split(line)
        rc, err = apply_ipt_op({current_table: staged}, family, current_table, toks, st)
        if rc != 0:
            sys.stderr.write(f"restore error on {current_table}: {line}: {err}\n")
            return 1
    save_state(st)
    return 0


def handle_ipset():
    st = load_state()
    args = sys.argv[1:]
    if args == ["--version"]:
        print("ipset v6.38 (fancyss-sim)")
        return 0
    st["cmd_log"].append("ipset " + " ".join(args))

    # Strip -! / -exist
    clean = [a for a in args if a not in ("-!", "-exist")]
    if not clean:
        return 0
    op = clean[0]
    if should_inject_fault(st, "ipset", clean[1] if len(clean) > 1 else "*", op):
        sys.stderr.write(f"injected ipset fault {op}\n")
        return 1

    sets = st["ipsets"]
    if op == "create":
        name = clean[1]
        stype = clean[2] if len(clean) > 2 else "hash:net"
        fam = "inet6" if "inet6" in clean else "inet"
        if name not in sets:
            sets[name] = {"type": stype, "family": fam, "entries": []}
        save_state(st)
        return 0
    if op == "add":
        name, val = clean[1], clean[2]
        if name not in sets:
            return 1
        if val not in sets[name]["entries"]:
            sets[name]["entries"].append(val)
        save_state(st)
        return 0
    if op == "flush":
        name = clean[1]
        if name in sets:
            sets[name]["entries"] = []
            save_state(st)
            return 0
        return 1
    if op == "destroy":
        name = clean[1]
        if name in sets:
            del sets[name]
            save_state(st)
            return 0
        return 1
    if op == "swap":
        a, b = clean[1], clean[2]
        if a not in sets or b not in sets:
            return 1
        sets[a], sets[b] = sets[b], sets[a]
        save_state(st)
        return 0
    if op in ("-R", "restore"):
        for raw_line in sys.stdin.read().splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            toks = [t for t in shlex.split(line) if t not in ("-!", "-exist")]
            if not toks:
                continue
            sub = toks[0]
            if should_inject_fault(st, "ipset", toks[1] if len(toks) > 1 else "*", sub):
                sys.stderr.write(f"injected ipset restore fault {sub}\n")
                return 1
            if sub == "create":
                fam = "inet6" if "inet6" in toks else "inet"
                sets.setdefault(toks[1], {"type": toks[2] if len(toks) > 2 else "hash:net", "family": fam, "entries": []})
            elif sub == "add" and len(toks) >= 3:
                if toks[1] in sets and toks[2] not in sets[toks[1]]["entries"]:
                    sets[toks[1]]["entries"].append(toks[2])
            elif sub == "flush" and len(toks) >= 2 and toks[1] in sets:
                sets[toks[1]]["entries"] = []
            elif sub == "destroy" and len(toks) >= 2 and toks[1] in sets:
                del sets[toks[1]]
            elif sub == "swap" and len(toks) >= 3 and toks[1] in sets and toks[2] in sets:
                sets[toks[1]], sets[toks[2]] = sets[toks[2]], sets[toks[1]]
        save_state(st)
        return 0
    if op == "list":
        terse = "-t" in clean
        names = [a for a in clean[1:] if not a.startswith("-")]
        targets = names if names else list(sets.keys())
        out = []
        for n in targets:
            if n not in sets:
                return 1
            info = sets[n]
            out.append(f"Name: {n}")
            out.append(f"Type: {info['type']}")
            out.append(f"Header: family {info['family']} hashsize 1024 maxelem 65536")
            out.append(f"Number of entries: {len(info['entries'])}")
            if not terse:
                out.append("Members:")
                for e in info["entries"]:
                    out.append(e)
        sys.stdout.write("\n".join(out) + ("\n" if out else ""))
        return 0
    return 0


def handle_ip():
    st = load_state()
    args = sys.argv[1:]
    st["cmd_log"].append("ip " + " ".join(args))
    v6 = False
    if args and args[0] == "-6":
        v6 = True
        args = args[1:]
    elif args and args[0] == "-4":
        args = args[1:]
    if not args:
        return 0
    sub = args[0]
    action = args[1] if len(args) > 1 else ""
    fam = "v6" if v6 else "v4"

    if sub == "addr" and v6:
        print("    inet6 2001:db8::1/64 scope global")
        return 0

    if should_inject_fault(st, f"ip_{fam}", sub, action):
        sys.stderr.write(f"injected ip fault {fam}/{sub}/{action}\n")
        return 1

    rules_key = "ip_rules_v6" if v6 else "ip_rules_v4"
    routes_key = "ip_routes_v6" if v6 else "ip_routes_v4"

    if sub == "rule":
        if action in ("show", "list", ""):
            want_tbl = ""
            if "table" in args:
                tidx = args.index("table")
                if tidx + 1 < len(args):
                    want_tbl = args[tidx + 1]
            for r in st[rules_key]:
                if want_tbl and not re.search(rf"(?:^|\s)(?:lookup|table)\s+{re.escape(want_tbl)}(?:\s|$)", r):
                    continue
                print(r)
            return 0
        if action == "add":
            entry = " ".join(args[2:])
            # Normalize fwmark 0x07 -> fwmark 0x7 lookup 310 (matching real ip rule show)
            norm = re.sub(r"\bfwmark\s+0x07(?=\s|/|$)", "fwmark 0x7", entry)
            norm = re.sub(r"\btable\s+", "lookup ", norm)
            if norm not in st[rules_key]:
                st[rules_key].append(norm)
            save_state(st)
            return 0
        if action == "del":
            entry = " ".join(args[2:])
            norm = re.sub(r"\bfwmark\s+0x07(?=\s|/|$)", "fwmark 0x7", entry)
            norm = re.sub(r"\btable\s+", "lookup ", norm)
            st[rules_key] = [r for r in st[rules_key] if r != norm and r != entry]
            save_state(st)
            return 0
    if sub == "route":
        if action in ("show", "list", ""):
            want_tbl = ""
            if "table" in args:
                tidx = args.index("table")
                if tidx + 1 < len(args):
                    want_tbl = args[tidx + 1]
            for r in st[routes_key]:
                if want_tbl and not re.search(rf"(?:^|\s)table\s+{re.escape(want_tbl)}(?:\s|$)", r):
                    continue
                print(r)
            return 0
        if action in ("add", "replace"):
            entry = " ".join(args[2:])
            if entry not in st[routes_key]:
                st[routes_key].append(entry)
            save_state(st)
            return 0
        if action in ("del", "flush"):
            if action == "flush":
                st[routes_key] = []
            else:
                entry = " ".join(args[2:])
                st[routes_key] = [r for r in st[routes_key] if r != entry]
            save_state(st)
            return 0
    return 0


def main():
    if TOOL == "iptables":
        return handle_iptables("v4")
    if TOOL == "ip6tables":
        return handle_iptables("v6")
    if TOOL == "iptables-restore":
        return handle_restore("v4")
    if TOOL == "ip6tables-restore":
        return handle_restore("v6")
    if TOOL == "ipset":
        return handle_ipset()
    if TOOL == "ip":
        return handle_ip()
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def install_net_shims(bin_dir: Path, state_file: Path, state: dict[str, Any] | None = None) -> None:
    """Install stateful iptables/ip6tables/restore/ipset/ip mock binaries into bin_dir."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    if state is None:
        state = empty_net_state()
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    for name in ("iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ipset", "ip"):
        p = bin_dir / name
        p.write_text(STATEFUL_NET_SHIM_PY, encoding="utf-8")
        p.chmod(0o755)


def _ip_in_ipset(ip_str: str, ipset_name: str, state: dict[str, Any]) -> bool:
    info = state.get("ipsets", {}).get(ipset_name)
    if not info:
        return False
    ip_obj = ipaddress.ip_address(ip_str)
    for entry in info.get("entries", []):
        net = ipaddress.ip_network(entry, strict=False)
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


def _port_matches(dport: int, spec: str) -> bool:
    for part in spec.split(","):
        if ":" in part:
            lo, hi = part.split(":", 1)
            if int(lo) <= dport <= int(hi):
                return True
        else:
            if dport == int(part):
                return True
    return False


def _mark_matches(pkt_mark: int, spec: str) -> bool:
    if "/" in spec:
        val_s, mask_s = spec.split("/", 1)
        val = int(val_s, 0)
        mask = int(mask_s, 0)
        return (pkt_mark & mask) == (val & mask)
    return pkt_mark == int(spec, 0)


def _rule_matches(rule_str: str, pkt: dict[str, Any], state: dict[str, Any]) -> tuple[bool, str, str]:
    toks = shlex.split(rule_str)
    i = 0
    target = ""
    target_args: list[str] = []
    while i < len(toks):
        tk = toks[i]
        neg = False
        if tk == "!":
            neg = True
            i += 1
            tk = toks[i]
        if tk in ("-j", "-g"):
            target = toks[i + 1]
            target_args = toks[i + 2 :]
            break
        if tk == "-p":
            val = toks[i + 1]
            ok = pkt["proto"] == val
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "-s":
            net = ipaddress.ip_network(toks[i + 1], strict=False)
            src_ip = ipaddress.ip_address(pkt["src_ip"])
            ok = src_ip.version == net.version and src_ip in net
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "-d":
            net = ipaddress.ip_network(toks[i + 1], strict=False)
            dst_ip = ipaddress.ip_address(pkt["dst_ip"])
            ok = dst_ip.version == net.version and dst_ip in net
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "-i":
            pat = toks[i + 1]
            iface = pkt.get("in_iface", "br0")
            if pat.endswith("+"):
                ok = iface.startswith(pat[:-1])
            else:
                ok = iface == pat
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "-m":
            i += 2
            continue
        if tk in ("--dport", "--dports"):
            ok = _port_matches(pkt["dst_port"], toks[i + 1])
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "--mac-source":
            ok = pkt.get("src_mac", "").lower() == toks[i + 1].lower()
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "--match-set":
            set_name = toks[i + 1]
            direction = toks[i + 2]
            ip_val = pkt["dst_ip"] if direction == "dst" else pkt["src_ip"]
            ok = _ip_in_ipset(ip_val, set_name, state)
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 3
            continue
        if tk == "--mark":
            ok = _mark_matches(pkt.get("mark", 0), toks[i + 1])
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        if tk == "--state":
            # Simulation assumes NEW packets; INVALID never matches
            ok = toks[i + 1] != "INVALID"
            if neg:
                ok = not ok
            if not ok:
                return False, "", ""
            i += 2
            continue
        i += 1
    return True, target, " ".join(target_args)


def _eval_chain(tmap: dict[str, list[str]], chain: str, pkt: dict[str, Any], state: dict[str, Any], depth: int = 0) -> tuple[str, str]:
    if depth > 12 or chain not in tmap:
        return "CONTINUE", ""
    for r in tmap[chain]:
        matched, target, targs = _rule_matches(r, pkt, state)
        if not matched or not target:
            continue
        if target == "RETURN":
            return "RETURN", chain
        if target in ("ACCEPT", "DROP", "REJECT", "REDIRECT", "TPROXY", "DNAT", "MARK"):
            detail = target
            if target == "REDIRECT" and "--to-ports" in targs:
                port = targs.split("--to-ports", 1)[1].strip().split()[0]
                detail = f"REDIRECT:{port}"
            elif target == "TPROXY" and "--on-port" in targs:
                port = targs.split("--on-port", 1)[1].strip().split()[0]
                detail = f"TPROXY:{port}"
            elif target == "DNAT" and ("--to-destination" in targs or "--to " in targs):
                key = "--to-destination" if "--to-destination" in targs else "--to "
                dest = targs.split(key, 1)[1].strip().split()[0]
                detail = f"DNAT:{dest}"
            elif target == "MARK" and "--set-mark" in targs:
                mk = targs.split("--set-mark", 1)[1].strip().split()[0]
                detail = f"MARK:{mk}"
            return detail, chain
        # Jump to user chain
        verdict, hit_chain = _eval_chain(tmap, target, pkt, state, depth + 1)
        if verdict not in ("RETURN", "CONTINUE"):
            return verdict, hit_chain
    return "CONTINUE", chain


def _has_tproxy_policy_route(state: dict[str, Any], fam: str) -> bool:
    rules = state.get("ip_rules_v6" if fam == "v6" else "ip_rules_v4", [])
    routes = state.get("ip_routes_v6" if fam == "v6" else "ip_routes_v4", [])
    rule_mark_re = re.compile(r"(?:^|\s)fwmark\s+0x0?7(?:/0x[fF]{8})?(?:\s|$)")
    rule_tbl_re = re.compile(r"(?:^|\s)(?:lookup|table)\s+310(?:\s|$)")
    has_rule = any(rule_mark_re.search(r) and rule_tbl_re.search(r) for r in rules)
    route_tbl_re = re.compile(r"(?:^|\s)table\s+310(?:\s|$)")
    if fam == "v6":
        route_dst_re = re.compile(r"(?:^|\s)local\s+(?:::/0|default)\s+dev\s+lo(?:\s|$)")
    else:
        route_dst_re = re.compile(r"(?:^|\s)local\s+(?:0\.0\.0\.0/0|default)\s+dev\s+lo(?:\s|$)")
    has_route = any(route_dst_re.search(r) and route_tbl_re.search(r) for r in routes)
    return has_rule and has_route


def eval_packet(state: dict[str, Any], pkt: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a packet across mangle/nat/filter in Netfilter hook order.

    Returns dict with keys: verdict, hit_table, hit_chain (and rule_hit/route_ok for TPROXY/MARK).
    """
    fam = pkt["family"]
    hook = pkt.get("hook", "PREROUTING")
    if hook == "PREROUTING":
        # 1. mangle/PREROUTING (UDP TPROXY & WebRTC proxy)
        v, hc = _eval_chain(state[fam]["mangle"], "PREROUTING", pkt, state)
        if v.startswith("TPROXY:"):
            route_ok = _has_tproxy_policy_route(state, fam)
            verdict = v if route_ok else f"MISSING_ROUTE:{v}"
            return {"verdict": verdict, "rule_hit": v, "route_ok": route_ok, "hit_table": "mangle", "hit_chain": hc}
        # 2. nat/PREROUTING (TCP REDIRECT & DNS DNAT)
        v, hc = _eval_chain(state[fam]["nat"], "PREROUTING", pkt, state)
        if v.startswith(("REDIRECT:", "DNAT:")):
            return {"verdict": v, "hit_table": "nat", "hit_chain": hc}
        # 3. filter/FORWARD (Fail-Closed Guard, QUIC REJECT, WebRTC REJECT, IPv6 BLOCK)
        v, hc = _eval_chain(state[fam]["filter"], "FORWARD", pkt, state)
        if v in ("REJECT", "DROP"):
            return {"verdict": v, "hit_table": "filter", "hit_chain": hc}
        return {"verdict": "DIRECT", "hit_table": "none", "hit_chain": "FORWARD"}
    if hook == "OUTPUT":
        v, hc = _eval_chain(state[fam]["mangle"], "OUTPUT", pkt, state)
        if v.startswith("MARK:"):
            route_ok = _has_tproxy_policy_route(state, fam)
            verdict = v if route_ok else f"MISSING_ROUTE:{v}"
            return {"verdict": verdict, "rule_hit": v, "route_ok": route_ok, "hit_table": "mangle", "hit_chain": hc}
        v, hc = _eval_chain(state[fam]["nat"], "OUTPUT", pkt, state)
        if v.startswith("REDIRECT:"):
            return {"verdict": v, "hit_table": "nat", "hit_chain": hc}
        v, hc = _eval_chain(state[fam]["filter"], "OUTPUT", pkt, state)
        if v in ("REJECT", "DROP"):
            return {"verdict": v, "hit_table": "filter", "hit_chain": hc}
        return {"verdict": "DIRECT", "hit_table": "none", "hit_chain": "OUTPUT"}
    raise ValueError(f"Unsupported hook: {hook}")


# Shared traffic probe vectors reused by 67-A baseline & 67-B batch equivalence tests.
STANDARD_TRAFFIC_PROBES = [
    # Direct LAN/node bypass (ignlist)
    {"name": "v4_ignlist_tcp", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "198.51.100.10", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # GFW / foreign TCP
    {"name": "v4_gfw_tcp", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "142.250.190.14", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # China direct TCP
    {"name": "v4_chn_tcp", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "114.114.114.114", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # Black static TCP
    {"name": "v4_black_tcp", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "198.51.100.200", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # White static TCP
    {"name": "v4_white_tcp", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "203.0.113.50", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # UDP 443 (QUIC) foreign
    {"name": "v4_gfw_quic", "family": "v4", "proto": "udp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "142.250.190.14", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # UDP DNS hijack
    {"name": "v4_dns_hijack", "family": "v4", "proto": "udp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "8.8.8.8", "dst_port": 53, "in_iface": "br0", "hook": "PREROUTING"},
    # UDP WebRTC STUN port 3478
    {"name": "v4_webrtc_stun", "family": "v4", "proto": "udp", "src_ip": "192.168.50.50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "142.250.190.14", "dst_port": 3478, "in_iface": "br0", "hook": "PREROUTING"},
    # Explicit ACL IP-only direct client (same MAC as .11)
    {"name": "v4_acl_ip_direct", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.10", "src_mac": "aa:bb:cc:dd:ee:01", "dst_ip": "142.250.190.14", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # Explicit ACL IP-only proxy client (same MAC as .10)
    {"name": "v4_acl_ip_proxy", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.11", "src_mac": "aa:bb:cc:dd:ee:01", "dst_ip": "142.250.190.14", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # Explicit ACL MAC-only direct client
    {"name": "v4_acl_mac_direct", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.77", "src_mac": "aa:bb:cc:dd:ee:99", "dst_ip": "142.250.190.14", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # Router OUTPUT to router ipset
    {"name": "v4_output_router", "family": "v4", "proto": "tcp", "src_ip": "192.168.50.1", "src_mac": "", "dst_ip": "8.8.8.8", "dst_port": 443, "in_iface": "lo", "hook": "OUTPUT"},
    # IPv6 foreign TCP
    {"name": "v6_gfw_tcp", "family": "v6", "proto": "tcp", "src_ip": "2001:db8::50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "2607:f8b0:4005:80b::200e", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # IPv6 ignlist6 TCP
    {"name": "v6_ignlist_tcp", "family": "v6", "proto": "tcp", "src_ip": "2001:db8::50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "2001:db8:ffff::10", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # IPv6 MAC-only direct client
    {"name": "v6_acl_mac_direct", "family": "v6", "proto": "tcp", "src_ip": "2001:db8::77", "src_mac": "aa:bb:cc:dd:ee:99", "dst_ip": "2607:f8b0:4005:80b::200e", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
    # IPv6 WebRTC STUN
    {"name": "v6_webrtc_stun", "family": "v6", "proto": "udp", "src_ip": "2001:db8::50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "2607:f8b0:4005:80b::200e", "dst_port": 3478, "in_iface": "br0", "hook": "PREROUTING"},
    # IPv6 DNS hijack
    {"name": "v6_dns_hijack", "family": "v6", "proto": "udp", "src_ip": "2001:db8::50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "2001:4860:4860::8888", "dst_port": 53, "in_iface": "br0", "hook": "PREROUTING"},
    # IPv6 per-rule shunt target
    {"name": "v6_shunt_rule", "family": "v6", "proto": "tcp", "src_ip": "2001:db8::50", "src_mac": "aa:bb:cc:dd:ee:50", "dst_ip": "2606:4700:4700::1111", "dst_port": 443, "in_iface": "br0", "hook": "PREROUTING"},
]
