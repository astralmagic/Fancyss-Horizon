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
assert "command -v" not in src and "id -u" not in src
archive = Path(sys.argv[1]).resolve()
assert hashlib.sha256(archive.read_bytes()).hexdigest() == "644c636dc4cf1644345b4c6fbc49e332b5eb27519c32f73cc43dee96705589ef"

def base_fingerprint(archive):
    rows = []
    skip = {"shadowsocks/ss/version", "shadowsocks/scripts/ss_fss4_dig.sh",
            "shadowsocks/scripts/ss_fss4_status_read.sh", "shadowsocks/scripts/ss_fss4_update_read.sh"}
    with tarfile.open(archive, "r:gz") as payload:
        for m in payload:
            if m.name in skip:
                continue
            assert m.isdir() or m.isfile()
            digest = "-" if m.isdir() else hashlib.sha256(payload.extractfile(m).read()).hexdigest()
            rows.append(f"{m.name}\t{m.mode:o}\t{digest}\n")
    return hashlib.sha256("".join(sorted(rows)).encode()).hexdigest()

# dev.37 from the original push and dev.38 must match outside the four fixes.
assert base_fingerprint(archive) == "42234cf4172218193de1ce9ac4df48e3fbee91ebf3e5140d37965b383ac39c8b", "unreviewed change in package"
with tarfile.open(archive, "r:gz") as payload:
    assert hashlib.sha256(payload.extractfile("shadowsocks/scripts/ss_fss4_status_read.sh").read()).hexdigest() == "081e62210e9454e3d31401ffc6896123bb20c60b6919e9a69521dc63ea076039"
    assert hashlib.sha256(payload.extractfile("shadowsocks/scripts/ss_fss4_dig.sh").read()).hexdigest() == "2f4581d6b1ed56462359312bb05011dd69f157252d95abd0ab0809218ed97563"
    assert hashlib.sha256(payload.extractfile("shadowsocks/scripts/ss_fss4_update_read.sh").read()).hexdigest() == "ff1ffe55ce7b39b9eb7713319c1d1ed4545769c52224da645548eb7544baca6f"
    assert hashlib.sha256(payload.extractfile("shadowsocks/ss/version").read()).hexdigest() == "77f28bb70af33d9845f675b45ab5844264c960b6f00193757c0a82c77b901385"
    for m in payload:
        assert (m.name == "shadowsocks" or m.name.startswith("shadowsocks/"))
        assert ".." not in Path(m.name).parts and (m.isdir() or m.isfile())
    assert payload.extractfile("shadowsocks/ss/version").read().strip() == b"4.0.0-dev.38"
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
        (mock/"status").write_text({"unprivileged":"Uid:\t0\t1000\t0\t0\n","no_uid":"Name:\tsh\n",
                                    "invalid_uid":"Uid:\t0\tbad\t0\t0\n"}.get(case, "Uid:\t0\t0\t0\t0\n"))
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
        # Reproduce the router's two names without touching a device.
        sbin = mock/"usr-sbin"
        sbin.mkdir()
        executable(sbin/"memaccess", 'touch "$TESTROOT/wrong-sh"; exit 95')
        (sbin/"sh").symlink_to("memaccess")
        assert shutil.which("sh", path=f"{sbin}:/usr/bin:/sbin:/bin") == str(sbin/"sh")
        if case == "shadow":
            (ks/"bin/sh").symlink_to(sbin/"memaccess")
        executable(mock/"child", 'touch "$TESTROOT/child-ran"')
        live = temp/"shadowsocks"
        recovering = case.startswith("resume")
        if recovering and case!="resume_missing":
            if case=="resume_link":
                (root/"other").mkdir()
                live.symlink_to(root/"other")
            else:
                with tarfile.open(archive, "r:gz") as prior:
                    prior.extractall(temp, filter="data")
                if case=="resume_changed":
                    (live/"scripts/ss_node_common.sh").write_text("changed")
                if case=="resume_extra":
                    (live/".unknown").write_text("private")
                if case=="resume_symlink":
                    shutil.copy(live/"bin/xray",root/"copy")
                    (live/"bin/xray").unlink()
                    (live/"bin/xray").symlink_to(root/"copy")
                if case=="resume_partial":
                    (live/"bin/xray").unlink()
                if case=="resume_receipt":
                    known = ks/"configs/fancyss/install-v1/latest"
                    known.parent.mkdir(parents=True)
                    known.write_text("600-12 4.0.0-dev.38 1 hash:boot returned verified restart_returned unchanged\n")
                if case=="resume_busy":
                    (temp/"fancyss_update.lock").mkdir()
                if case=="resume":
                    (live/"install.sh").chmod(0o600)
        executable(mock/"handoff", """
[ "$0" = "$TESTROOT/tmp/shadowsocks/install.sh" ] || exit 91
[ "$(which sh)" = /bin/sh ] || exit 92
sh "$TESTROOT/mock/child" || exit 93
echo yes >> "$TESTROOT/calls"
[ "$SCENARIO" != fail ] || exit 7
[ "$SCENARIO" != lost ] || exit 0
printf '4.0.0-dev.38\\n' > "$TESTROOT/koolshare/ss/version"
cp "$TESTROOT/tmp/shadowsocks/ss/ssconfig.sh" "$TESTROOT/koolshare/ss/ssconfig.sh"
dir="$TESTROOT/koolshare/configs/fancyss/install-v1"
mkdir -p "$dir"
service=disabled
[ "$ENABLED" != 1 ] || service=restart_returned
sum=040dedb3283d32a52a244768499f40e5
[ "$SCENARIO" != wrong_receipt ] || sum=deadbeef
printf '600-12 4.0.0-dev.38 %s %s:abcd returned verified %s unchanged\\n' "$ENABLED" "$sum" "$service" > "$dir/latest"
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
            last.write_text("600-12 4.0.0-dev.38 1 hash:boot returned verified restart_returned unchanged\n")
        # Map absolute fixture paths before inserting the temp directory prefix.
        target = src.replace("/tmp", "%TEMP%").replace("/koolshare", "%KS%")
        target = target.replace("/proc/$$/status", "%MOCK%/status")
        target = target.replace("/usr/bin/skipd", "%MOCK%/skipd")
        target = target.replace("PATH=%KS%/bin:", "PATH=%MOCK%:%KS%/bin:")
        target = target.replace('install_check_nodes "$pkg/bin/jq"', "install_check_nodes /usr/bin/jq")
        target = target.replace(":/usr/sbin:", ":%MOCK%/usr-sbin:/usr/sbin:")
        # Keep the exact interpreter invocation, replacing only the final payload
        # in our private fixture after verification; never run the real installer.
        assert target.count('/bin/sh "$live/install.sh"') == 1
        marker = "echo '开始安装，请保持供电与 SSH 连接。'"
        assert target.count(marker)==1
        target = target.replace(marker, 'cp "%MOCK%/handoff" "$live/install.sh" || exit 97\n' + marker)
        # BusyBox ash can prefer its built-in applets to executables on PATH.
        # Keep the real UID/architecture/space checks, supplying only fixture inputs.
        target = "".join(f'{cmd}() {{ "%MOCK%/{cmd}" "$@"; }}\n' for cmd in ("uname","df")) + target
        target = target.replace("%TEMP%", str(temp)).replace("%KS%", str(ks)).replace("%MOCK%", str(mock))
        if case == "no_flock":
            target = 'flock() { return 1; }\n' + target
        test = root/"script.sh"
        test.write_text(target)
        env = dict(os.environ, TESTROOT=raw, ENABLED="0" if case=="disabled" else "1",
                   SOURCE=str(local), SCENARIO=case, CURRENT="77" if case=="node" else "2",
                   TMP_FREE="2100" if case=="space" else "97000")
        args = ["install", str(local)]
        if recovering: args=["resume-check" if case=="resume_check" else "resume", str(local)]
        if case=="resume": args=["resume"]
        if case in ("check", "offline"): args = []
        if case=="status": args = ["status"]
        if case=="apply": args = ["install"]
        r = subprocess.run([*shell, str(test), *args], env=env, cwd=root, text=True, capture_output=True, timeout=60)
        msg = (shell, case, r.returncode, r.stdout[-550:], r.stderr[-250:])
        assert (r.returncode == 0) == (case in ("check", "apply", "disabled", "status", "schema2", "resume_check", "resume")), msg
        assert not (root/"wrote").exists(), msg
        assert (temp/"fancyss_update.lock").exists() == (case in ("busy","resume_busy")), msg
        assert not list(temp.glob("fss4-e65d016.*")), msg
        assert (root/"download").exists() == (case in ("check", "offline", "apply", "resume")), msg
        calls = (root/"calls").read_text().splitlines() if (root/"calls").exists() else []
        assert calls == (["yes"] if case in ("apply", "disabled", "lost", "fail", "stale", "schema2", "wrong_receipt", "resume") else []), msg
        assert not (root/"wrong-sh").exists(), msg
        assert (root/"child-ran").exists() == bool(calls), msg
        saved = list(temp.glob("fss4-previous-e65d016.*"))
        assert len(saved)==(1 if case=="resume" else 0), msg
        if case=="resume":
            prev = saved[0]/"shadowsocks/install.sh"
            assert (prev.stat().st_mode & 0o777)==0o600, msg
            assert hashlib.sha256(prev.read_bytes()).hexdigest() in src, msg
        if recovering and case not in ("resume","resume_missing"):
            assert live.exists(), msg
        if case=="resume_changed": assert (live/"scripts/ss_node_common.sh").read_text()=="changed", msg
        if case=="resume_symlink": assert (live/"bin/xray").is_symlink(), msg
        if case=="resume_check": assert "原暂存目录与官方包" in r.stdout and "仅预检" in r.stdout, msg
        if case=="shadow": assert "系统解释器路径异常" in r.stderr, msg
        if case=="no_flock": assert "文件锁" in r.stderr, msg
        if case in ("unprivileged","invalid_uid","no_uid"): assert "管理员 SSH" in r.stderr, msg
        if case=="dirty": assert (temp/"shadowsocks/keep").read_text()=="user"
        if case in ("node","bad_order"): assert "节点清单" in r.stdout+r.stderr, msg
        if case=="corrupt": assert "SHA-256" in r.stderr, msg
        print("PASS", " ".join(shell), case, flush=True)

for shell in [["sh"], ["busybox","ash"]]:
    for scenario in ["check","status","wrong_type","wrong_arch","old","space","busy","dirty","corrupt",
                     "offline","node","fail","lost","stale","apply","disabled","schema2","bad_order","wrong_receipt","unprivileged","invalid_uid","no_uid","no_flock",
                     "shadow","resume_missing","resume_link","resume_busy","resume_receipt","resume_extra",
                     "resume_partial","resume_changed","resume_symlink","resume_check","resume"]:
        exercise(shell, scenario)
