#!/bin/sh
# Shared by the package installer and the standalone updater. Keep staged
# files on the destination filesystem so mv is a rename, never a copy.
xri_bin=/koolshare/bin/xray
xri_data=/data/xray
xri_lock=/tmp/fancyss_xray_install.lock

xri_digest(){
	local line
	line=$(md5sum "$1") || return 1
	[ -n "$line" ] || return 1
	printf '%s\n' "${line%% *}"
}

xri_verify(){
	local info
	[ -f "$1" ] && [ -x "$1" ] && [ "$(xri_digest "$1")" = "$xri_md5" ] || return 1
	info=$(env -i PATH="$PATH" "$1" -version 2>&1) || return 1
	case "$info" in
		"Xray "*) return 0 ;;
		*) return 1 ;;
	esac
}

xri_cleanup(){
	[ -n "$xri_dir" ] && rm -rf "$xri_dir"
	[ -n "$xri_data_dir" ] && rm -rf "$xri_data_dir"
	rmdir "$xri_lock" 2>/dev/null
}

xri_rollback(){
	local failed=0
	if [ "$xri_swapped" = 1 ]; then
		if [ "$xri_old" = 1 ]; then
			mv -f "$xri_stage_dir/old" "$xri_target" || failed=1
		else
			rm -f "$xri_target" || failed=1
		fi
	fi
	if [ "$xri_linked" = 1 ]; then
		rm -f "$xri_bin" || failed=1
	fi
	if [ "$failed" = 1 ]; then
		echo_date "Xray 回滚失败，保留现场：$xri_stage_dir"
		rmdir "$xri_lock" 2>/dev/null
		return 1
	fi
	xri_cleanup
}

xri_stage_file(){
	cp "$1" "$2/new" && chmod 755 "$2/new" && xri_verify "$2/new"
}

xri_stage(){
	local src="$1" avail need
	[ -s "$src" ] && [ ! -L "$src" ] || return 1
	mkdir "$xri_lock" || { echo_date "已有 Xray 安装任务，请稍后再试。"; return 1; }
	xri_dir="" xri_data_dir="" xri_swapped=0 xri_linked=0 xri_old=0 xri_reuse=0
	trap 'xri_rollback' EXIT
	trap 'exit 1' HUP INT TERM
	xri_md5=$(xri_digest "$src") || return 1
	if [ -L "$xri_bin" ] && { [ "$(readlink "$xri_bin")" != "$xri_data" ] || [ -L "$xri_data" ]; }; then
		echo_date "不覆盖自定义 Xray 链接：$xri_bin"
		return 1
	fi
	[ ! -d "$xri_bin" ] || return 1
	if xri_verify "$xri_bin"; then
		xri_reuse=1
		echo_date "Xray 校验一致且可执行，保留现有核心。"
		return 0
	fi

	mkdir -m 700 "$xri_bin.install.$$" || return 1
	xri_dir="$xri_bin.install.$$"
	avail=$(df -Pk | awk '$NF == "/data" {print $4; exit}')
	need=$(du -k "$src" | awk '{print $1}')
	# Keep an existing regular JFFS installation in place. Never follow
	# arbitrary links on /data. A failed offload falls back to JFFS.
	if { [ ! -e "$xri_bin" ] || [ -L "$xri_bin" ]; } &&
	   [ ! -L "$xri_data" ] && [ ! -d "$xri_data" ] &&
	   [ -n "$avail" ] && [ -n "$need" ] && [ "$avail" -gt "$((need + 256))" ] &&
	   mkdir -m 700 "$xri_data.install.$$"; then
		xri_data_dir="$xri_data.install.$$"
		if xri_stage_file "$src" "$xri_data_dir" &&
		   { [ -L "$xri_bin" ] || ln -s "$xri_data" "$xri_dir/link"; }; then
			xri_stage_dir=$xri_data_dir
			xri_target=$xri_data
			return 0
		fi
		echo_date "Xray 写入 /data 或创建链接失败，尝试直接安装到 JFFS。"
		rm -rf "$xri_data_dir"
		xri_data_dir=""
	fi
	xri_stage_dir=$xri_dir
	xri_target=$xri_bin
	xri_stage_file "$src" "$xri_stage_dir"
}

xri_activate(){
	if [ "$xri_reuse" = 1 ]; then
		xri_verify "$xri_bin"
		return
	fi
	# Backup a regular file without a second full copy on flash.
	if [ -L "$xri_target" ]; then
		ln -s "$xri_data" "$xri_stage_dir/old" || return 1
		xri_old=1
	elif [ -e "$xri_target" ]; then
		ln "$xri_target" "$xri_stage_dir/old" || return 1
		xri_old=1
	fi
	xri_swapped=1
	mv -f "$xri_stage_dir/new" "$xri_target" || { xri_swapped=0; return 1; }
	if [ "$xri_target" = "$xri_data" ] && [ -L "$xri_dir/link" ]; then
		xri_linked=1
		mv -f "$xri_dir/link" "$xri_bin" || { xri_linked=0; return 1; }
	fi
	xri_verify "$xri_bin"
}

xri_commit(){
	trap - EXIT HUP INT TERM
	if [ "$xri_reuse" != 1 ] && [ "$xri_target" = "$xri_bin" ] && [ -L "$xri_stage_dir/old" ]; then
		rm -f "$xri_data"
	fi
	xri_cleanup
}
