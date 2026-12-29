"""Offline smoke checks for the one-shot SSH wrapper. No real device writes."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

src = (Path(__file__).resolve().parents[1]/"ssh-beta"/"upgrade-hnd-full.sh").read_text()
archive = Path(sys.argv[1]).resolve()
assert hashlib.sha256(archive.read_bytes()).hexdigest() == "8ac20e6af6301c4c6852e735b4771ce51565f67648b4c69a6f9646a7dbd610be"
with tarfile.open(archive, "r:gz") as payload:
    for m in payload:
        assert (m.name == "shadowsocks" or m.name.startswith("shadowsocks/"))
        assert ".." not in Path(m.name).parts and (m.isdir() or m.isfile())
    assert payload.extractfile("shadowsocks/ss/version").read().strip() == b"4.0.0-dev.37"
    assert payload.extractfile("shadowsocks/.valid").read().strip() == b"hnd"

def executable(path, text):
    path.write_text("#!/bin/sh\n" + text + "\n")
    path.chmod(0o755)

def exercise(shell, case):
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        mock = root/"mock"
        ks = root/"koolshare"
        temp = root/"tmp"
        for folder in [mock, ks/"webs", ks/"scripts", ks/"ss", ks/"bin", temp]:
            folder.mkdir(parents=True)
        (ks/"scripts/base.sh").touch()
        (ks/"ss/version").write_text("3.6.13\n")
        arch = "hnd_v8" if case=="wrong_arch" else "hnd"
        kind = "lite" if case=="wrong_type" else "full"
        (ks/"webs/Module_shadowsocks.asp").write_text(f'var PKG_ARCH="{arch}"\nvar PKG_TYPE="{kind}"\n')
        for prog in [mock/"skipd", ks/"bin/httpdb"]:
            executable(prog, "exit 99")
        executable(mock/"id", 'if [ "$SCENARIO" = unprivileged ]; then echo 1000; else echo 0; fi')
        executable(mock/"uname", 'case "$1" in -m) echo armv7l;; -r) echo 4.19.183;; esac')
        executable(mock/"df", """
case "$*" in
    *tmp*) echo "fs 100000 10 $TMP_FREE 0% /tmp";;
    *) echo "fs 100000 10 95000 0% /jffs";;
esac""")
        executable(mock/"dbus", """
[ "$1" = get ] || [ "$1" = list ] || { touch "$TESTROOT/wrote"; exit 1; }
case "$1/$2" in
    get/ss_basic_version_local|get/softcenter_module_shadowsocks_version) cat "$TESTROOT/koolshare/ss/version" ;;
    get/softcenter_module_shadowsocks_install) echo 4 ;;
    get/softcenter_module_shadowsocks_name) echo shadowsocks ;;
    get/ss_basic_enable) echo "$ENABLED" ;;
    get/fss_data_schema) case "$SCENARIO" in schema2|bad_order) echo 2;; *) echo 1;; esac ;;
    get/fss_node_current) echo 2 ;;
    get/fss_node_order) if [ "$SCENARIO" = bad_order ]; then echo 3; else echo 2; fi ;;
    list/fss_node_) echo fss_node_2=eyJ0eXBlIjo0fQ== ;;
    get/ssconf_basic_node) echo "$CURRENT" ;;
    list/ssconf_basic_name_) echo ssconf_basic_name_2=fixture ;;
    list/ssconf_basic_type_) echo ssconf_basic_type_2=4 ;;
esac""")
        executable(ks/"bin/curl-fancyss", """
echo called > "$TESTROOT/download"
[ "$SCENARIO" != offline ] || exit 28
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then cp "$SOURCE" "$2"; exit $?; fi
    shift
done
exit 1""")
        executable(mock/"handoff", """
echo yes >> "$TESTROOT/calls"
[ "$SCENARIO" != fail ] || exit 7
[ "$SCENARIO" != lost ] || exit 0
printf '4.0.0-dev.37\\n' > "$TESTROOT/koolshare/ss/version"
cp "$TESTROOT/tmp/shadowsocks/ss/ssconfig.sh" "$TESTROOT/koolshare/ss/ssconfig.sh"
dir="$TESTROOT/koolshare/configs/fancyss/install-v1"
mkdir -p "$dir"
service=disabled
[ "$ENABLED" != 1 ] || service=restart_returned
sum=040dedb3283d32a52a244768499f40e5
[ "$SCENARIO" != wrong_receipt ] || sum=deadbeef
printf '600-12 4.0.0-dev.37 %s %s:abcd returned verified %s unchanged\\n' "$ENABLED" "$sum" "$service" > "$dir/latest"
""")
        local = archive
        if case=="corrupt":
            local = root/"corrupt"
            local.write_bytes(b"not a package")
        if case=="busy":
            (temp/"fancyss_update.lock").mkdir()
        if case=="dirty":
            (temp/"shadowsocks").mkdir()
            (temp/"shadowsocks/keep").write_text("user")
        if case=="old":
            (ks/"ss/version").write_text("3.6.10")
        if case=="stale":
            last = ks/"configs/fancyss/install-v1/latest"
            last.parent.mkdir(parents=True)
            last.write_text("600-12 4.0.0-dev.37 1 hash:boot returned verified restart_returned unchanged\n")
        # Map absolute fixture paths before inserting the temp directory prefix.
        target = src.replace("/tmp", "%TEMP%").replace("/koolshare", "%KS%")
        target = target.replace("/usr/bin/skipd", "%MOCK%/skipd")
        target = target.replace("PATH=%KS%/bin:", "PATH=%MOCK%:%KS%/bin:")
        target = target.replace('install_check_nodes "$pkg/bin/jq"', "install_check_nodes /usr/bin/jq")
        assert target.count('sh "$live/install.sh"') == 1
        target = target.replace('sh "$live/install.sh"', '"%MOCK%/handoff"')
        # BusyBox ash can prefer its built-in applets to executables on PATH.
        # Keep the real UID/architecture/space checks, supplying only fixture inputs.
        target = "".join(f'{cmd}() {{ "%MOCK%/{cmd}" "$@"; }}\\n' for cmd in ("id","uname","df")) + target
        target = target.replace("%TEMP%", str(temp)).replace("%KS%", str(ks)).replace("%MOCK%", str(mock))
        test = root/"script.sh"
        test.write_text(target)
        env = dict(os.environ, TESTROOT=raw, ENABLED="0" if case=="disabled" else "1",
                   SOURCE=str(local), SCENARIO=case, CURRENT="77" if case=="node" else "2",
                   TMP_FREE="2100" if case=="space" else "97000")
        args = ["install", str(local)]
        if case in ("check", "offline"): args = []
        if case=="status": args = ["status"]
        if case=="apply": args = ["install"]
        r = subprocess.run([*shell, str(test), *args], env=env, cwd=root, text=True, capture_output=True, timeout=60)
        msg = (shell, case, r.returncode, r.stdout[-550:], r.stderr[-250:])
        assert (r.returncode == 0) == (case in ("check", "apply", "disabled", "status", "schema2")), msg
        assert not (root/"wrote").exists(), msg
        assert (temp/"fancyss_update.lock").exists() == (case=="busy"), msg
        assert not list(temp.glob("fss4-0adf5a8.*")), msg
        assert (root/"download").exists() == (case in ("check", "offline", "apply")), msg
        calls = (root/"calls").read_text().splitlines() if (root/"calls").exists() else []
        assert calls == (["yes"] if case in ("apply", "disabled", "lost", "fail", "stale", "schema2", "wrong_receipt") else []), msg
        if case=="unprivileged": assert "管理员 SSH" in r.stderr, msg
        if case=="dirty": assert (temp/"shadowsocks/keep").read_text()=="user"
        if case in ("node","bad_order"): assert "节点清单" in r.stdout+r.stderr, msg
        if case=="corrupt": assert "SHA-256" in r.stderr, msg
        print("PASS", " ".join(shell), case, flush=True)

for shell in [["sh"], ["busybox","ash"]]:
    for scenario in ["check","status","wrong_type","wrong_arch","old","space","busy","dirty","corrupt",
                     "offline","node","fail","lost","stale","apply","disabled","schema2","bad_order","wrong_receipt","unprivileged"]:
        exercise(shell, scenario)
