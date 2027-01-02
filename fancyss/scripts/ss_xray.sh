#!/bin/sh

# fancyss script for asuswrt/merlin based router with software center

source /koolshare/scripts/base.sh
. /koolshare/scripts/ss_xray_install.sh
eval $(dbus export ss_basic_)
alias echo_date='echo 【$(TZ=UTC-8 date -R +%Y%m%d\ %X)】:'
run(){
	env -i PATH=${PATH} "$@"
}
run_bg(){
	env -i PATH=${PATH} "$@" >/dev/null 2>&1 &
}
XRAY_CONFIG_FILE="/koolshare/ss/xray.json"
url_main="https://raw.githubusercontent.com/astralmagic/Fancyss-Horizon/lts/binaries/xray"

# arm hnd hnd_v8 qca mtk
pkg_arch=$(dbus get ss_basic_pkg_arch)
[ -n "${pkg_arch}" ] || pkg_arch=$(cat /koolshare/webs/Module_shadowsocks.asp | tr -d '\r' | grep -Eo "PKG_ARCH=.+" | awk -F"=" '{print $2}' |sed 's/"//g')
case $pkg_arch in
arm)
	ARCH=armv5
	;;
hnd)
	ARCH=armv7
	;;
hnd_v8)
	ARCH=arm64
	;;
qca)
	ARCH=armv7
	;;
mtk|ipq64)
	ARCH=arm64
	;;
ipq32)
	ARCH=armv7
	;;
esac

# get xray location
_TARGET_FILE=$(readlink /koolshare/bin/xray)
if [ -z "${_TARGET_FILE}" ];then
	_TARGET_FILE=/koolshare/bin/xray
fi

get_latest_version(){
	local VERSION_FILE=$1
	rm -rf /tmp/xray_latest_info.txt
	echo_date "检测Xray最新版本..."
	curl --connect-timeout 8 -fsSL "${url_main}/${VERSION_FILE}.txt" > /tmp/xray_latest_info.txt
	if [ "$?" == "0" ];then
		if [ -z "$(cat /tmp/xray_latest_info.txt)" ];then
			echo_date "获取Xray最新版本信息失败！"
			failed_warning_xray
		fi
		XVERSION=$(tr -d '\r\n' < /tmp/xray_latest_info.txt | sed 's/^v//')
		if ! printf '%s' "${XVERSION}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z._-]+)?$';then
			echo_date "获取Xray最新版本信息格式异常！"
			failed_warning_xray
		fi
		
		echo_date "检测到Xray最新版本：${XVERSION}"
		if [ ! -f "${_TARGET_FILE}" ];then
			echo_date "xray安装文件丢失！重新下载！"
			CUR_VER="0"
		else
			CUR_VER=$(run "${_TARGET_FILE}" -version 2>/dev/null | head -n 1 | cut -d " " -f2 | sed 's/^v//')
			[ -z "${CUR_VER}" ] && CUR_VER="0"
			echo_date "当前已安装Xray版本：${CUR_VER}"
		fi
		XVERSION_CMP="${XVERSION%%-*}"
		CUR_VER_CMP="${CUR_VER%%-*}"
		COMP=$(versioncmp "${CUR_VER_CMP}" "${XVERSION_CMP}")
		if [ "${COMP}" == "1" ];then
			[ "${CUR_VER}" != "0" ] && echo_date "Xray已安装版本号低于更新版本，开始更新程序..."
			update_now "v${XVERSION}"
		elif [ "${COMP}" == "-1" ];then
			echo_date "Xray已安装版本号高于受控源版本，不执行自动降级！"
			XRAY_LOCAL_VER=$(run "${_TARGET_FILE}" -version 2>/dev/null | head -n 1 | cut -d " " -f2)
			[ -n "${XRAY_LOCAL_VER}" ] && dbus set ss_basic_xray_version="${XRAY_LOCAL_VER}"
		else
			XRAY_LOCAL_VER=$(run "${_TARGET_FILE}" -version 2>/dev/null | head -n 1 | cut -d " " -f2)
			[ -n "${XRAY_LOCAL_VER}" ] && dbus set ss_basic_xray_version="${XRAY_LOCAL_VER}"
			echo_date "Xray已安装版本号等于更新版本，退出更新程序!"
		fi
	else
		echo_date "获取Xray最新版本信息失败！"
		failed_warning_xray
	fi
}

failed_warning_xray(){
	echo_date "获取Xray最新版本信息失败！请检查到你的网络！"
	exit 1
}

update_now(){
	local tmp="/tmp/xray-update.$$" expected
	[ -n "$ARCH" ] && mkdir -m 700 "$tmp" || return 1
	echo_date "下载并校验 Xray $1 ($ARCH)..."
	if ! curl -4fsSL --retry 2 --connect-timeout 8 --max-time 30 "$url_main/$1/md5sum.txt" -o "$tmp/md5sum.txt" ||
	   ! curl -4fsSL --retry 2 --connect-timeout 8 --max-time 120 "$url_main/$1/xray_$ARCH" -o "$tmp/xray"; then
		echo_date "Xray 下载失败，保留原核心。"
		rm -rf "$tmp"
		return 1
	fi
	expected=$(awk -v name="xray_$ARCH" '$2 == name {print $1}' "$tmp/md5sum.txt")
	if [ -z "$expected" ] || [ "$(xri_digest "$tmp/xray")" != "$expected" ]; then
		echo_date "Xray 校验失败，保留原核心。"
		rm -rf "$tmp"
		return 1
	fi
	if ! xri_stage "$tmp/xray" || [ "$xri_md5" != "$expected" ]; then
		echo_date "Xray 写入或执行检查失败，保留原核心。"
		rm -rf "$tmp"
		return 1
	fi
	rm -rf "$tmp"
	install_binary
}

install_binary(){
	local info old_cfg_ok=0 new_cfg_ok=0 asset_dir="${XRAY_ASSET_DIR:-/koolshare/ss/rules_ng2/dat}"
	if [ -s "$XRAY_CONFIG_FILE" ] && [ -x "$xri_bin" ]; then
		if [ -d "$asset_dir" ]; then
			run env "xray.location.asset=$asset_dir" "$xri_bin" run -test -c "$XRAY_CONFIG_FILE" >/dev/null 2>&1 && old_cfg_ok=1
		else
			run "$xri_bin" run -test -c "$XRAY_CONFIG_FILE" >/dev/null 2>&1 && old_cfg_ok=1
		fi
	fi
	# Rename first. Existing processes keep the old inode until stopped.
	if ! xri_activate; then
		echo_date "Xray 安装失败，正在回滚核心。"
		return 1
	fi
	if [ "$old_cfg_ok" = "1" ]; then
		if [ -d "$asset_dir" ]; then
			run env "xray.location.asset=$asset_dir" "$xri_bin" run -test -c "$XRAY_CONFIG_FILE" >/dev/null 2>&1 && new_cfg_ok=1
		else
			run "$xri_bin" run -test -c "$XRAY_CONFIG_FILE" >/dev/null 2>&1 && new_cfg_ok=1
		fi
		if [ "$new_cfg_ok" != "1" ]; then
			echo_date "Xray 新核心无法兼容当前配置 ${XRAY_CONFIG_FILE}，正在回滚至原核心。"
			trap - EXIT HUP INT TERM
			xri_rollback || return 1
			return 1
		fi
	fi
	if [ -n "$(pidof xray)" ]; then
		[ -f "/koolshare/perp/xray/rc.main" ] && perpctl d xray >/dev/null 2>&1
		rm -rf /koolshare/perp/xray
		killall xray >/dev/null 2>&1
		sleep 1
		if [ -n "$(pidof xray)" ] || ! start_xray; then
			echo_date "Xray 重启失败，尝试恢复原核心。"
			trap - EXIT HUP INT TERM
			xri_rollback || return 1
			if [ -x "$xri_bin" ] && [ -z "$(pidof xray)" ]; then
				start_xray || echo_date "原核心启动失败，请检查运行配置。"
			fi
			return 1
		fi
	fi
	xri_commit
	info=$(run "$xri_bin" -version | head -n 1)
	dbus set ss_basic_xray_version="$(echo "$info" | cut -d " " -f2)"
	dbus set ss_basic_xray_date="$(echo "$info" | cut -d " " -f5)"
	echo_date "Xray 二进制文件更新成功。"
}

start_xray() {
	# tfo start
	if [ "$ss_basic_tfo" == "1" ]; then
		echo_date 开启tcp fast open支持.
		echo 3 >/proc/sys/net/ipv4/tcp_fastopen
	fi
	# xray start
	if [ "${ss_basic_xguard}" == "1" ];then
		echo_date "开启Xray主进程 + Xray守护..."
		# use perp to start xray
		mkdir -p /koolshare/perp/xray/
		cat >/koolshare/perp/xray/rc.main <<-EOF
			#!/bin/sh
			source /koolshare/scripts/base.sh
. /koolshare/scripts/ss_xray_install.sh
			CMD="xray run -c /koolshare/ss/xray.json"
			
			exec 2>&1
			exec \$CMD
			
		EOF
		chmod +x /koolshare/perp/xray/rc.main
		chmod +t /koolshare/perp/xray/
		run perpctl -u xray >/dev/null 2>&1
	else
		echo_date "开启Xray主进程..."
		cd /koolshare/bin
		run_bg xray run -c $XRAY_CONFIG_FILE
	fi
	local XPID
	local i=25
	until [ -n "$XPID" ]; do
		i=$(($i - 1))
		XPID=$(pidof xray)
		if [ -z "$XPID" ] && [ "$i" -lt 1 ]; then
			echo_date "Xray进程启动失败！"
			return 1
		fi
		usleep 250000
	done
	echo_date Xray启动成功，pid：$XPID
}

case $2 in
2)
	true > /tmp/upload/ss_log.txt
	http_response "$1"
	echo_date "===================================================================" | tee -a /tmp/upload/ss_log.txt
	echo_date "                xray程序更新" | tee -a /tmp/upload/ss_log.txt
	echo_date "===================================================================" | tee -a /tmp/upload/ss_log.txt
	(get_latest_version latest_3) >> /tmp/upload/ss_log.txt 2>&1
	status=$?
	[ "$status" = 0 ] || echo_date "Xray 更新失败。" | tee -a /tmp/upload/ss_log.txt
	echo_date "===================================================================" | tee -a /tmp/upload/ss_log.txt
	echo XU6J03M6 | tee -a /tmp/upload/ss_log.txt
	exit "$status"
	;;
esac
