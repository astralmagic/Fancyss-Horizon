#!/bin/sh

# fancyss script for asuswrt/merlin based router with software center

source /koolshare/scripts/ss_base.sh
alias echo_date='echo 【$(TZ=UTC-8 date -R +%Y%m%d\ %X)】:'
main_url=""  # 4.0 internal builds have no remote plugin feed.

# --------------------------------------
# 6.x.4708			2.6.36.4		arm
# 7.14.114.x		2.6.36.4		arm
# hnd				4.1.27			hnd hnd_v8
# axhnd 			4.1.51			hnd hnd_v8
# axhnd.675x 		4.1.52			hnd hnd_v8
# p1axhnd.675x		4.1.27			hnd hnd_v8
# 5.04axhnd.675x	4.19.183		hnd hnd_v8
# qca (RT-AX89X)	4.4.60			qca
# mtk (TX-AX6000)	5.4.182			mtk
# --------------------------------------

run(){
	env -i PATH="${PATH}" "$@"
}

# arm hnd hnd_v8 qca mtk
PLATFORM=$(get_pkg_arch)
PKGTYPE=$(get_pkg_type)
MD5NAME=md5_${PLATFORM}_${PKGTYPE}
PACKAGE=fancyss_${PLATFORM}_${PKGTYPE}
VERSION=version.json.js

# Read back installed contents independently of installer output and WS markers.
verify_update_install(){
	local expected="$1" sum="$2" got
	[ -n "$expected" ] && [ -n "$sum" ] &&
	[ "$(cat /koolshare/ss/version)" = "$expected" ] &&
	got="$(md5sum /koolshare/ss/ssconfig.sh)" && [ "${got%% *}" = "$sum" ] &&
	[ "$(dbus get ss_basic_version_local)" = "$expected" ] &&
	[ "$(dbus get softcenter_module_shadowsocks_version)" = "$expected" ] &&
	[ "$(dbus get softcenter_module_shadowsocks_install)" = 4 ] &&
	[ "$(dbus get softcenter_module_shadowsocks_name)" = shadowsocks ]
}

check_update_payload(){
	local web=/tmp/shadowsocks/webs/Module_shadowsocks.asp
	[ -n "$fancyss_version_online" ] && [ -s /tmp/shadowsocks/ss/ssconfig.sh ] &&
	[ "$(cat /tmp/shadowsocks/ss/version)" = "$fancyss_version_online" ] &&
	[ "$(tr -d '\r' < "$web" | sed -n 's/^var PKG_ARCH="\([^"]*\)".*/\1/p')" = "$PLATFORM" ] &&
	[ "$(tr -d '\r' < "$web" | sed -n 's/^var PKG_TYPE="\([^"]*\)".*/\1/p')" = "$PKGTYPE" ]
}

install_fancyss(){
	echo_date "开始解压压缩包..."
	local status
	if ! tar -ztf shadowsocks.tar.gz > /tmp/fancyss_update_files.$$ ||
	   ! awk '/(^\/|(^|\/)\.\.(\/|$))/ {exit 1}' /tmp/fancyss_update_files.$$; then
		echo_date "更新包损坏或包含非法路径，已中止安装！"
		rm -f /tmp/fancyss_update_files.$$
		return 1
	fi
	rm -f /tmp/fancyss_update_files.$$
	if ! rm -rf /tmp/shadowsocks || ! tar -zxf shadowsocks.tar.gz ||
	   [ ! -s /tmp/shadowsocks/bin/xray ] || [ ! -s /tmp/shadowsocks/install.sh ]; then
		echo_date "解压失败或缺少 Xray，保留原安装。"
		return 1
	fi
	local expected_sum
	check_update_payload || { echo_date "更新包版本、架构、包型或服务脚本不符，未安装。"; return 1; }
	expected_sum="$(md5sum /tmp/shadowsocks/ss/ssconfig.sh)" || return 1
	echo_date "开始安装更新文件..."
	echo "$$" >/tmp/fancyss_self_update_installing || return 1
	sh /tmp/shadowsocks/install.sh
	status=$?
	[ "$status" = 0 ] || echo_date "安装脚本执行失败（$status），请检查上方日志！"
	[ "$status" = 0 ] || return "$status"
	verify_update_install "$fancyss_version_online" "${expected_sum%% *}" || {
		echo_date "文件或登记回读不一致，请先核对原任务，勿重复安装。"
		return 1
	}
	echo_date "安装文件和登记已回读，请另行核验服务与管理通信。"
}

restart_websocketd_after_update(){
	[ -f "/tmp/fancyss_pending_websocketd_restart" ] && return 0
	rm -f /tmp/fancyss_self_update_installing >/dev/null 2>&1
	rm -rf /tmp/fancyss_deferred_websocketd >/dev/null 2>&1
	return 0
}

update_ss(){
	[ -n "$main_url" ] || {
		echo_date "4.0 内部构建仅支持已核验的离线安装包。"
		return 1
	}
	echo_date "更新过程中请不要刷新本页面或者关闭路由等，不然可能导致问题！"
	echo_date "检查科学上网插件更新，使用主服务器：github"
	echo_date "检测主服务器在线版本号..."
	echo_date "地址：${main_url}/${VERSION}"
	
	if [ ! -L "/tmp/curl-update" ];then
		ln -sf /koolshare/bin/curl-fancyss /tmp/curl-update
	fi

	SOCKS5_OPEN=$(fss_socks5_open_bin 2>/dev/null)
	if [ -n "${SOCKS5_OPEN}" ];then
		run /tmp/curl-update -4s -L --connect-timeout 5 --max-time 120 --retry 3 --retry-delay 1 -x socks5h://127.0.0.1:23456 "${main_url}/${VERSION}" >/tmp/version.json.js
	else
		run /tmp/curl-update -4s -L --connect-timeout 5 --max-time 120 --retry 3 --retry-delay 1 "${main_url}/${VERSION}" >/tmp/version.json.js
	fi	
	
	if [ "$?" != "0" ];then
		echo_date "没有检测到主服务器在线版本号，访问github服务器可能有点问题！"
		return 1
	fi
	run jq --tab . /tmp/version.json.js >/dev/null 2>&1
	if [ "$?" != "0" ];then
		echo_date "在线版本号获取错误！请检测你的网络！"
		return 1
	fi
	
	fancyss_version_online=$(cat /tmp/version.json.js | run jq -r '.version')
	echo_date "检测到主服务器在线版本号：${fancyss_version_online}"
	dbus set ss_basic_version_web="${fancyss_version_online}"
	if [ "$(versioncmp ${ss_basic_version_local} ${fancyss_version_online})" == "1" ];then
		fancyss_md5_online=$(cat /tmp/version.json.js | run jq -r ".${MD5NAME} // empty")
		if [ -z "${fancyss_md5_online}" ] || [ "${fancyss_md5_online}" = "null" ];then
			echo_date "受控更新源未提供当前平台（${PACKAGE}）的预构建更新包，退出插件更新！"
			return 0
		fi
		echo_date "主服务器在线版本号：${fancyss_version_online} 高于本地版本号：${ss_basic_version_local}，开始更新！"
		cd /tmp || return 1
		rm -rf /tmp/${PACKAGE}.tar.gz
		echo_date "开启下载进程，从主服务器上下载更新包..."
		echo_date "下载链接：${main_url}/${PACKAGE}.tar.gz"
		if [ -n "${SOCKS5_OPEN}" ];then
			run /tmp/curl-update -4 -L --connect-timeout 5 --max-time 120 --retry 3 --retry-delay 1 -x socks5h://127.0.0.1:23456 "${main_url}/${PACKAGE}.tar.gz" --output "/tmp/${PACKAGE}.tar.gz"
		else
			run /tmp/curl-update -4 -L --connect-timeout 5 --max-time 120 --retry 3 --retry-delay 1 "${main_url}/${PACKAGE}.tar.gz" --output "/tmp/${PACKAGE}.tar.gz"
		fi
		
		if [ "$?" != "0" ];then
			rm -rf "/tmp/${PACKAGE}.tar.gz"
			wget -t 3 --timeout=5 "${main_url}/${PACKAGE}.tar.gz"
		fi
		
		if [ "$?" != "0" ];then
			echo_date "下载失败！请检查你的网络！"
			return 1
		fi
		echo_date "${PACKAGE}.tar.gz 下载成功！"
		mv "${PACKAGE}.tar.gz" shadowsocks.tar.gz || return 1
		fancyss_size_download=$(ls -lh /tmp/shadowsocks.tar.gz |awk '{print $5}')
		fancyss_md5_download=$(md5sum /tmp/shadowsocks.tar.gz | sed 's/ /\n/g'| sed -n 1p)
		echo_date "安装包大小：${fancyss_size_download}"
		echo_date "安装包md5校验值：${fancyss_md5_download}"
		echo_date "安装包在线md5：${fancyss_md5_online}"
		if [ "${fancyss_md5_download}" != "${fancyss_md5_online}" ]; then
			rm -f /tmp/shadowsocks.tar.gz
			echo_date "更新包md5校验不一致！估计是下载的时候出了什么状况，请等待一会儿再试..."
			return 1
		else
			echo_date "更新包md5校验一致！ 开始安装！..."
			install_fancyss
			local install_status=$?
			rm -rf /tmp/shadowsocks /tmp/shadowsocks.tar.gz
			return "$install_status"
		fi
	else
		echo_date "主服务器在线版本号：${fancyss_version_online} 不高于本地版本号：${ss_basic_version_local}，无需更新！"
		echo_date "退出插件更新!"
	fi
}


case $2 in
update)
	# Disabled feeds must not truncate logs or discard an offline install's recovery state.
	if [ -z "$main_url" ]; then
		http_response "$1"
		echo_date "4.0 内部构建仅支持已核验的离线安装包。"
		exit 1
	fi
	mkdir -p /tmp/upload
	if ! mkdir /tmp/fancyss_update.lock 2>/dev/null; then
		http_response "$1"
		exit 1
	fi
	[ -f /tmp/fancyss_pending_websocketd_restart ] || true > /tmp/upload/ss_log.txt
	http_response "$1"
	(
		trap 'rmdir /tmp/fancyss_update.lock' EXIT
		[ ! -f /tmp/fancyss_pending_websocketd_restart ] || exit 1
		update_ss >> /tmp/upload/ss_log.txt 2>&1
		status=$?
		[ "$status" = 0 ] || echo_date "插件更新失败。" >> /tmp/upload/ss_log.txt
		echo XU6J03M6 >> /tmp/upload/ss_log.txt
		restart_websocketd_after_update
		exit "$status"
	) &
	;;
esac
