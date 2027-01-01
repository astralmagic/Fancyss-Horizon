"""#299. Reproduce a 7,156,649 / 21,330,314-byte interruption without network or device writes."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = (ROOT / "ssh-beta/upgrade-hnd-full.sh.in").read_text(encoding="utf-8")
URL = "https://github.com/astralmagic/Fancyss-Horizon/releases/download/beta-4.0.0-dev.45-hnd-full-m4/fancyss_hnd_full.tar.gz"
SIZE = 21_330_314
CUT = 7_156_649


def source_contract():
    assert "url=" + URL + "\n" in LAUNCHER
    assert "--proto '=https' --proto-redir '=https'" in LAUNCHER
    assert "-C - " in LAUNCHER and "--max-time 240 " not in LAUNCHER
    assert "--max-filesize 33554432" in LAUNCHER
    assert "reserve=98304" in LAUNCHER and "reserve - cached / 1024" in LAUNCHER
    assert LAUNCHER.count('/bin/sh "$live/install.sh"') == 1
    assert LAUNCHER.index('hash_file "$archive"') < LAUNCHER.index("tar -xzf") < LAUNCHER.index('mkdir "$handoff"')
    assert LAUNCHER.index("download || die") < LAUNCHER.index('hash_file "$archive"')
    assert LAUNCHER.index('mkdir "$lock"') < LAUNCHER.index("private_cache || die")
    assert 'cache=/tmp/fss4-ssh-hnd-full-$archive_hash' in LAUNCHER
    for key, name in (("service", "ss/ssconfig.sh"), ("installer", "install.sh")):
        content = (ROOT / "fancyss" / name).read_bytes()
        assert key + "_hash=" + hashlib.sha256(content).hexdigest() in LAUNCHER
        if key == "service":
            assert "$4~/^" + hashlib.md5(content).hexdigest() + ":" in LAUNCHER
    print("PASS SSH source, digest pins, HTTPS and handoff order")


def extract(name):
    match = re.search(r"^" + name + r"\(\) \{.*?^}", LAUNCHER, flags=re.M | re.S)
    assert match, name
    return match.group() + "\n"


MOCK = r"""
import os
from pathlib import Path
import sys
a = sys.argv
assert a[1] == "-q" and a[a.index("-C")+1] == "-" and a[-1] == os.environ["URL"]
assert a[a.index("--proto")+1] == a[a.index("--proto-redir")+1] == "=https"
assert int(a[a.index("--max-time")+1]) >= 1200
out = Path(a[a.index("-o")+1])
offset = out.stat().st_size if out.exists() else 0
with open("calls", "a") as log:
    log.write(str(offset) + "\n")
case = os.environ["CASE"]
cut = 7156649
if case == "offline":
    sys.exit(28)
if case == "timeout" and offset == 0:
    out.write_bytes(Path("payload").read_bytes()[:cut])
    sys.exit(28)
if case in ("late33","late416") and offset:
    if len(Path("calls").read_text().splitlines()) < 4:
        sys.exit(28)
    print("416" if case=="late416" else "200", end="")
    sys.exit(22 if case=="late416" else 33)
if case == "ignore" and offset:
    print("200", end="")
    sys.exit(33)
if case == "range416" and offset:
    print("416", end="")
    sys.exit(22)
if case == "bad":
    out.write_bytes(b"bad")
else:
    with open("payload", "rb") as src, out.open("ab") as dst:
        src.seek(offset)
        dst.write(src.read())
print("206" if offset else "200", end="")
"""


def exercise(shell):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work = root / "work"
        work.mkdir(mode=0o700)
        (root / "bin").mkdir()
        curl = root / "bin/curl-fancyss"
        curl.write_text("#!" + sys.executable + "\n" + MOCK)
        curl.chmod(0o700)
        data = (bytes(range(256)) * (SIZE // 256 + 1))[:SIZE]
        (root/"payload").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        script = "umask 077\nnative_sum=1\nwork=work\nks=.\ncache=cache\npart=cache/part\n"
        script += "url=" + URL + "\narchive_hash=" + digest + "\n"
        script += "die() { echo \"$*\" >&2; exit 1; }\nsleep() { :; }\n"
        script += "".join(extract(f) for f in ["hash_file","private_cache","safe_part","download"])
        script += 'private_cache && download && [ "$(hash_file "$part")" = "$archive_hash" ]\n'
        calls = root / "calls"
        cache = root / "cache"
        part = cache / "part"

        def run(case, offsets, ok=True):
            calls.unlink(missing_ok=True)
            result = subprocess.run([*shell, "-s"], cwd=root, input=script, capture_output=True, text=True,
                                    timeout=30, env=dict(os.environ, CASE=case, URL=URL))
            observed = [int(x) for x in calls.read_text().splitlines()] if calls.exists() else []
            assert (result.returncode == 0) == ok and observed == offsets, (
                shell, case, result.returncode, observed, result.stdout, result.stderr)
            if ok:
                assert hashlib.sha256(part.read_bytes()).hexdigest() == digest
            print("PASS", *shell, case, observed)

        def seed(contents):
            part.unlink(missing_ok=True)
            part.write_bytes(contents)
            part.chmod(0o600)

        run("timeout", [0, CUT])
        run("reuse", [])
        seed(data[:CUT])
        run("offline", [CUT] * 4, False)
        assert part.stat().st_size == CUT
        run("next-invocation", [CUT])
        for late in ["late33","late416"]:
            seed(data[:CUT])
            run(late, [CUT]*4+[0])
        for case in ["range416", "ignore", "changed"]:
            seed(b"X"*CUT if case == "changed" else data[:CUT])
            run(case, [CUT, 0])
        part.unlink()
        run("bad", [0], False)
        assert not part.exists()
        part.symlink_to(root / "payload")
        run("symlink", [], False)
        part.unlink()
        os.link(root / "payload", part)
        run("hardlink", [], False)
        part.unlink()
        seed(data[:CUT])
        cache.chmod(0o755)
        run("public-dir", [], False)
        assert (root / "payload").read_bytes() == data


if __name__ == "__main__":
    source_contract()
    if os.name == "nt" and not shutil.which("sh"):
        print("SKIP POSIX-only download fixture on Windows")
    else:
        for interpreter in [["sh"], ["busybox", "ash"]]:
            exercise(interpreter)
