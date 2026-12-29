#!/bin/sh
# Fancyss Horizon · opt-in HND Full beta · e65d016
# Launcher v2: check / install / resume-check / resume [local archive] / status.
PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
export PATH
unset FSS_INSTALL_KS_ROOT FSS_INSTALL_DATA_ROOT xri_data xri_bin ENV BASH_ENV
umask 077
old=3.6.13
version=4.0.0-dev.38
url=https://github.com/astralmagic/Fancyss-Horizon/releases/download/beta-4.0.0-dev.38-hnd-full-e65d016/fancyss_hnd_full.tar.gz
archive_hash=644c636dc4cf1644345b4c6fbc49e332b5eb27519c32f73cc43dee96705589ef
installer_hash=edfecd0f3f8576c64bbf00c18794aed1e7bddd4a5457d751792ace2c7d159f70
service_hash=f6f4bbc378e6d756814b26302438bd89ca296b5c52098fa9e4a5f76652593bc0
receipt=/koolshare/configs/fancyss/install-v1/latest
ks=/koolshare
live=/tmp/shadowsocks
lock=/tmp/fancyss_update.lock
work=/tmp/fss4-e65d016.$$
mode="${1:-check}"
die() { printf '%s\n' "$*" >&2; exit 1; }
hash_file() {
    local out
    if [ "$native_sum" = 1 ]; then
        out="$(sha256sum "$1")" || return 1
    elif out="$(busybox sha256sum "$1" 2>/dev/null)"; then
        :
    else
        out="$(openssl dgst -sha256 "$1")" || return 1
        out="${out##* }"
    fi
    printf '%s\n' "${out%% *}"
}
show_status() {
    printf '文件版本 %s | 插件登记 %s | 软件中心 %s | 启用值 %s\n' \
        "$(cat "$ks/ss/version" 2>/dev/null)" "$(dbus get ss_basic_version_local)" \
        "$(dbus get softcenter_module_shadowsocks_version)" "$(dbus get ss_basic_enable)"
    if [ -f "$receipt" ] && [ ! -L "$receipt" ]; then
        awk 'NR==1 && $1~/^[0-9]+-[0-9]+$/ && NF==8 {print "任务", $1, $2, $5, $6, $7, $8}' "$receipt"
    fi
}
registered() {
    [ "$(cat "$ks/ss/version" 2>/dev/null)" = "$1" ] &&
    [ "$(dbus get ss_basic_version_local)" = "$1" ] &&
    [ "$(dbus get softcenter_module_shadowsocks_version)" = "$1" ] &&
    [ "$(dbus get softcenter_module_shadowsocks_install)" = 4 ] &&
    [ "$(dbus get softcenter_module_shadowsocks_name)" = shadowsocks ]
}
package_type() {
    local web="$1/webs/Module_shadowsocks.asp"
    [ -f "$web" ] && [ ! -L "$web" ] &&
    [ "$(sed -n 's/^var PKG_ARCH="\([^"]*\)".*/\1/p' "$web")" = hnd ] &&
    [ "$(sed -n 's/^var PKG_TYPE="\([^"]*\)".*/\1/p' "$web")" = full ]
}
# Never dispatch sh from /usr/sbin: on some Merlin targets it is memaccess.
check_shell() {
    [ -x /bin/sh ] && [ "$(which sh 2>/dev/null)" = /bin/sh ] ||
        die '系统解释器路径异常，停止安装。'
}
# A failed v1 launch can leave a complete, unconsumed archive in /tmp.
# Treat that directory strictly as data. Never source or execute its files.
check_leftover() (
    [ -d "$live" ] && [ ! -L "$live" ] && cd "$live" || exit 1
    find . -print > "$work/seen" && LC_ALL=C sort "$work/seen" > "$work/seen.list" || exit 1
    cd "$pkg" || exit 1
    find . -print > "$work/expected" && LC_ALL=C sort "$work/expected" > "$work/expected.list" || exit 1
    list_sum="$(hash_file "$work/expected.list")" && [ -n "$list_sum" ] &&
        [ "$(hash_file "$work/seen.list")" = "$list_sum" ] || exit 1
    # Walk only paths from the newly verified package, parents first.
    count=0
    while IFS= read -r rel; do
        [ ! -L "$live/$rel" ] || exit 1
        if [ -d "$rel" ]; then
            [ -d "$live/$rel" ] || exit 1
        else
            [ -f "$rel" ] && [ -f "$live/$rel" ] || exit 1
            a="$(hash_file "$rel")" && [ -n "$a" ] &&
                b="$(hash_file "$live/$rel")" && [ "$a" = "$b" ] || exit 1
            count=$((count + 1))
        fi
    done < "$work/expected.list"
    [ "$count" -gt 0 ] || exit 1
    printf '原暂存目录与官方包的路径、类型及 %s 个文件内容一致。\n' "$count"
)
eligible() {
    check_shell
    registered "$old" && package_type "$ks" || die '仅适用于登记一致的 3.6.13 HND Full。'
    case "$(uname -m)" in armv7l|aarch64) ;; *) die '处理器架构不匹配。';; esac
    case "$(uname -r)" in 4.1.*|4.19.*) ;; *) die '当前内核不在 HND 安装器的支持范围。';; esac
    if [ "$resume" = 1 ]; then
        [ -d "$live" ] && [ ! -L "$live" ] && [ ! -e "$receipt" ] && [ ! -L "$receipt" ] ||
            die '仅可接手未启动且没有安装回执的原暂存目录。请先核对 status。'
    else
        [ ! -e "$live" ] && [ ! -L "$live" ] || die "已有暂存目录 $live，先查 status，勿重复安装。"
    fi
    for p in /tmp/fancyss_xray_install.lock /tmp/fancyss_self_update_installing /tmp/fancyss_pending_websocketd_restart; do
        [ ! -e "$p" ] && [ ! -L "$p" ] || die "检测到已有任务或残留 $p，请核对后再试。"
    done
    if [ -e "$receipt" ] || [ -L "$receipt" ]; then
        [ -f "$receipt" ] && [ ! -L "$receipt" ] &&
            awk 'NR==1 && NF==8 && $1~/^[0-9]+-[0-9]+$/ && $5=="returned" && $6=="verified" {ok=1} END {exit !(ok && NR==1)}' "$receipt" ||
            die '上次的安装回执未确认完成，请先核对。'
    fi
}
download() {
    local curl="$ks/bin/curl-fancyss"
    [ -x "$curl" ] || curl=curl
    "$curl" -q -4fsSL --proto '=https' --proto-redir '=https' \
        --connect-timeout 12 --max-time 240 --retry 2 --retry-delay 2 \
        -o "$archive" "$url"
}
cleanup() {
    [ "$held" = 1 ] && rmdir "$lock" 2>/dev/null
    rm -rf "$work"
}
case "$mode" in
    status) show_status; exit 0 ;;
    check|install) resume=0 ;;
    resume-check|resume) resume=1 ;;
    *) die '用法：/bin/sh upgrade-hnd-full-v2.sh check|install|resume-check|resume [本地包的绝对路径]，或 status。' ;;
esac
[ "$#" -le 2 ] || die '参数过多。'
uid="$(awk '$1=="Uid:" && $3~/^[0-9]+$/{print $3; exit}' /proc/$$/status)" && [ "$uid" = 0 ] || die '需要路由器管理员 SSH 会话。'
[ -r "$ks/scripts/base.sh" ] && [ -x "$ks/bin/httpdb" ] && [ -x /usr/bin/skipd ] ||
    die '软件中心环境不完整。'
for cmd in dbus tar awk grep sed md5sum flock; do which "$cmd" >/dev/null 2>&1 || die "缺少命令 $cmd"; done
eligible
native_sum=0
which sha256sum >/dev/null 2>&1 && native_sum=1
enabled="$(dbus get ss_basic_enable)" || die '无法读取原启停值。'
case "$enabled" in 0|1) ;; *) die '原启停值异常。';; esac
before="$(awk 'NR==1{print $1}' "$receipt" 2>/dev/null)"
free="$(df -Pk /tmp | awk 'END{if ($4~/^[0-9]+$/) print $4}')"
[ -n "$free" ] && [ "$free" -ge 65536 ] || die '请先确保 /tmp 可用空间至少 64 MiB。'
mkdir "$work" || die '无法创建私有临时目录。'
held=0
trap 'cleanup' EXIT
trap 'exit 2' HUP INT TERM
mkdir "$lock" || die '有其他升级任务，保留其锁。'
held=1
(flock -n 9) 9>"$work/flock.test" || die '固件不支持安装器所需的文件锁。'
archive="$work/hnd-full.tgz"
if [ "$#" = 2 ]; then
    case "$2" in /*) ;; *) die '请使用本地包绝对路径。';; esac
    [ -f "$2" ] && [ ! -L "$2" ] && cp "$2" "$archive" || die '无法读取本地包。'
else
    echo '从独立 Beta 预发布版本下载 HND Full…'
    download || die '下载失败。可用 SCP 传入已校验的同一安装包。'
fi
[ "$(hash_file "$archive")" = "$archive_hash" ] || die '安装包 SHA-256 不匹配，未解压。'
(umask 022; tar -xzf "$archive" -C "$work") || die '解压失败。'
rm -f "$archive"
pkg="$work/shadowsocks"
[ "$(hash_file "$pkg/install.sh")" = "$installer_hash" ] &&
    [ "$(hash_file "$pkg/ss/ssconfig.sh")" = "$service_hash" ] &&
    [ "$(cat "$pkg/ss/version")" = "$version" ] && package_type "$pkg" ||
    die '目标文件、版本或包型不符。'
# Only import named, read-only helpers from the byte-pinned candidate.
awk '/^(md5_file|install_check_payload|install_check_nodes|install_fs_avail_kb|install_path_size_kb|install_path_size_kb_strict|install_reclaimable_jffs_kb|install_reclaimable_data_kb|install_data_offload_bins|precheck_install_space)\(\)[[:space:]]*\{/ {keep=1; n++}
     keep {print}
     /^}/ {keep=0}
     END {if(n!=10 || keep) exit 1}' "$pkg/install.sh" > "$work/preflight.sh" || die '预检函数不完整。'
(
    TMPDIR="$work"
    PKG_ARCH=hnd PKG_TYPE=full PKG_NAME=fancyss
    echo_date() { printf '%s\n' "$*"; }
    . "$work/preflight.sh" || exit 1
    install_check_payload "$pkg" || die '关键文件或包型检查失败。'
    install_check_nodes "$pkg/bin/jq" "$enabled" || die '节点清单、顺序、主备引用或存储格式检查失败。'
    precheck_install_space readonly "$pkg" || exit 1
) || die '预检未通过，尚未执行安装。'
if [ "$resume" = 1 ]; then
    check_leftover || die '原暂存目录不完整、内容有变化或无法核对，已保留现场，未执行安装。'
fi
echo "预检通过：$old → $version HND Full，原启用值 $enabled。"
[ "$mode" = install ] || [ "$mode" = resume ] || { echo '仅预检，未运行安装脚本。'; exit 0; }
eligible
now="$(dbus get ss_basic_enable)" && [ "$now" = "$enabled" ] || die '启停状态已变，请重新检查。'
if [ "$resume" = 1 ]; then
    saved=/tmp/fss4-previous-e65d016.$$
    mkdir "$saved" && mv "$live" "$saved/shadowsocks" ||
        die '无法隔离原暂存目录，停止安装。'
    echo "原暂存目录保留在 $saved/shadowsocks。仅启动重新校验的新副本。"
fi
mkdir "$live" || die '安装目录已被占用。'
mv "$pkg"/.valid "$pkg"/* "$live"/ || die '暂存交接失败，保留现场，请勿重试。'
[ "$(hash_file "$live/install.sh")" = "$installer_hash" ] || die '交接后文件异常，请保留现场。'
echo '开始安装，请保持供电与 SSH 连接。'
(umask 022; cd /tmp && /bin/sh "$live/install.sh")
rc=$?
show_status
[ "$rc" = 0 ] || die "安装器返回 $rc，保留现场，请先查原任务，勿重复安装。"
registered "$version" && package_type "$ks" &&
    [ "$(hash_file "$ks/ss/ssconfig.sh")" = "$service_hash" ] &&
    [ "$(dbus get ss_basic_enable)" = "$enabled" ] &&
    [ -f "$receipt" ] && [ ! -L "$receipt" ] &&
    awk -v old="$before" -v ver="$version" -v en="$enabled" '
        NR==1 && NF==8 && $1~/^[0-9]+-[0-9]+$/ && $1!=old && $2==ver && $3==en &&
        $4~/^040dedb3283d32a52a244768499f40e5:([a-f0-9-]+|unknown)$/ &&
        $5=="returned" && $6=="verified" && $7==(en==1?"restart_returned":"disabled") &&
        ($8=="unchanged" || $8=="pending") {ok=1}
        END {exit !(ok && NR==1)}' "$receipt" ||
    die '安装结果待核对，请勿重复执行。'
echo '文件、登记、原启停和新任务回执已核对。请另行核实管理通信、DNS 和客户端实际出口。'
