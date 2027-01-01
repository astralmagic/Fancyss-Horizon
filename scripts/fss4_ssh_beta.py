"""Bind the opt-in dev.45 SSH kit to a verified M4 artifact. Never run the installer."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "4.0.0-dev.45"
NAME = "fancyss_hnd_full.tar.gz"
SCRIPT = "upgrade-hnd-full.sh"


def check(ok, problem):
    if not ok:
        raise ValueError(problem)


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def prepare(directory, report, output):
    data = json.loads(report.read_text(encoding="utf-8"))
    source = data["candidate"]
    check(data["mode"] == "offline" and data["publish"] is False, "unexpected report")
    check(source["version"] == VERSION and source["repository"] == "astralmagic/Fancyss-Horizon", "unexpected version or project")
    for key in ("ref", "sha", "run_id"):
        name = {"sha": "commit", "run_id": "run"}.get(key, key)
        check(source[name] == os.environ["GITHUB_" + key.upper()], "CI identity mismatch: " + key)
    check(set(source["packages"]) == {"hnd_full", "hnd_lite", "hnd_v8_full", "hnd_v8_lite"}, "four packages required")
    for variant, expected in source["packages"].items():
        check(digest(directory / ("fancyss_" + variant + ".tar.gz")) == expected, "package changed: " + variant)
    package = directory / NAME
    template = (ROOT / "ssh-beta" / (SCRIPT + ".in")).read_text(encoding="utf-8")
    check(template.count("__ARCHIVE_SHA256__") == 1, "missing digest marker")
    launcher = template.replace("__ARCHIVE_SHA256__", source["packages"]["hnd_full"])
    with tarfile.open(package, "r:gz") as tar:
        names = set()
        for member in tar:
            check(member.name not in names and (member.isfile() or member.isdir()), "duplicate member or unexpected type")
            names.add(member.name)
            check((member.name == "shadowsocks" or member.name.startswith("shadowsocks/")) and
                  ".." not in member.name.split("/"), "unexpected archive layout")
        for label, path in [("installer", "install.sh"), ("service", "ss/ssconfig.sh")]:
            h = hashlib.sha256(tar.extractfile("shadowsocks/" + path).read()).hexdigest()
            check(label + "_hash=" + h + "\n" in launcher, "unreviewed change in " + path)
        for ext in ("js", "css"):
            files = list((ROOT / "fancyss/res").glob("fss4-ux*." + ext))
            check(len(files) == (9 if ext == "js" else 4), "unexpected UX inventory")
            for file in files:
                check(tar.extractfile("shadowsocks/res/" + file.name).read() == file.read_bytes(), "asset changed: " + file.name)
    output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(package, output / NAME)
    script = output / SCRIPT
    script.write_bytes(launcher.encode("utf-8"))
    for shell in [["sh"], ["busybox", "ash"]]:
        subprocess.run([*shell, "-n", str(script)], check=True)
    subprocess.run([sys.executable, "-E", str(ROOT / "tests/ssh_beta_hnd_full.py"), str(output / NAME)], check=True)
    shutil.copyfile(ROOT / "ssh-beta/README.md", output / "README.md")
    (output / "SHA256SUMS").write_text("".join(f"{digest(output / f)}  {f}\n" for f in (NAME, SCRIPT, "README.md")), encoding="ascii")
    print((output / "SHA256SUMS").read_text(), end="")


if __name__ == "__main__":
    prepare(*(Path(p).resolve() for p in sys.argv[1:]))
