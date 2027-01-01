"""Exercise the actual mode-7 rule builders with the dev.43 gstatic overlap."""
import re
import subprocess
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / "fancyss/ss/ssconfig.sh").read_text()


def rules(family, mode):
    body = re.search(r"^init_shunt_chain_v%d\(\) \{.*?^\}" % family, SOURCE, re.M | re.S)[0]
    run = """
get_shunt_ingress_mode() { echo "$mode"; }
get_tproxy_port6() { echo 3334; }
ensure_chain() { :; }
ensure_chain6() { :; }
append_if_not_exists() { echo "$*"; }
append_if_not_exists6() { echo "$*"; }
mangle=1
mode=%s
%s
init_shunt_chain_v%d
""" % (mode, body, family)
    return subprocess.check_output(["sh", "-ec", run], text=True).splitlines()


def verdict(lines, table, names):
    for line in lines:
        if line.split()[0] != table:
            continue
        matches = re.findall(r"(! )?--match-set (\w+) dst", line)
        if all((name in names) != bool(neg) for neg, name in matches):
            return line.split(" -j ")[1].split()[0]
    raise AssertionError((table, lines))


class ShuntOverlap(unittest.TestCase):
    def test_generated_chains(self):
        for family in (4, 6):
            suffix = "6" if family == 6 else ""
            for mode in (2, 5):
                lines = rules(family, mode)
                for table, proxy in (("nat", "REDIRECT"), ("mangle", "TPROXY"), ("filter", "REJECT")):
                    def check(names, expected):
                        with self.subTest(family=family, mode=mode, table=table, sets=names):
                            self.assertEqual(verdict(lines, table, {n + suffix for n in names.split()}), expected)
                    check("router chnlist", proxy)
                    check("router", proxy)
                    check("chnlist", "RETURN" if mode == 2 else proxy)
                    check("router chnlist chnroute", "RETURN" if mode == 2 else proxy)
                    check("router chnlist white_list", "RETURN")
                    check("router chnlist white_static", "RETURN")
                    check("black_list chnlist", proxy)


if __name__ == "__main__":
    unittest.main()
