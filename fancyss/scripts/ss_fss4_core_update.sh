#!/bin/sh
# #299. Library for the authenticated bridge only. No URL, shell command,
# checksum, architecture, filesystem name or DBus value comes from the UI.
xr_fail() {
	fss4_br_emit_fault "$method" "$1" coreUpdate preview 0 "$rid" "" ""
	exit 0
}
xr_unknown() {
	fss4_br_emit_fault "$method" UNKNOWN coreUpdate query null "$rid" "" ""
	exit 0
}
xr_private() {
	fss4_br_check_dir_path "$1" "$2" && { [ -n "$root" ] || [ "$(ls -nd "$1" | awk '{print $3}')" = 0 ]; }
}
xr_regular() {
	[ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ]
}
xr_space() {
	local n=""
	n="$(df -Pk "$1" | awk 'END {print $(NF-2)}')" || return 1
	case "$n" in ""|*[!0-9]*) return 1 ;; esac
	[ "$n" -ge $((bytes / 1024 + 1025)) ]
}
xr_off() {
	local status="" p="" rc=""
	[ "$(rt_value ss_basic_enable)" = 0 ] && status="$(rt_value ss_basic_status)" || return 1
	case "$status" in ""|0) ;; *) return 1 ;; esac
	p="$(pidof xray 2>/dev/null)"; rc=$?
	[ "$rc" = 1 ] && [ -z "$p" ]
}
xr_session() {
	local now=""
	now="$(fss4_br_now_epoch)" && [ -f "$sess_file" ] && [ ! -L "$sess_file" ] &&
		[ "$(fss4_br_boot_id)" = "$boot_id" ] && [ "$now" -ge "$sess_created" ] &&
		[ "$now" -lt $((sess_created + FSS4_BR_TTL_SEC)) ] && ! fss4_br_legacy_busy
}
xr_package() {
	local page="$root/koolshare/webs/Module_shadowsocks.asp" vf="$root/koolshare/ss/version"
	xr_regular "$page" && xr_regular "$vf" || return 1
	plugin="$(cat "$vf")" && [ "$plugin" = "$(rt_value ss_basic_version_local)" ] || return 1
	case "$plugin" in ""|[!0-9]*|*[!0-9a-zA-Z+._-]*) return 1 ;; esac
	arch="$(sed -n 's/^var PKG_ARCH="\([a-z_0-9]*\)".*/\1/p' "$page")"
	edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$page")"
	case "$edition" in full|lite) ;; *) return 1 ;; esac
	# Catalog pinned to the audited release in the source tree. The test
	# recomputes both digests from the checked-out ARM binaries.
	version=26.11.9
	revision=34e5969e8f4149a5ad87b90bdadb8061cfa67a62
	case "$arch" in
		hnd) cpu=armv7; bytes=7183428; expected=d407c82b0c37bf8a4d033c2b991118eb08ade5d7f8b59963683fac96ee69e826 ;;
		hnd_v8) cpu=arm64; bytes=7240700; expected=da9e6a82ee820bd1001a79c18f7b89568ff632df5c456478ee453e4536c07950 ;;
		*) return 1 ;;
	esac
}
xr_locate() {
	local bin=""
	bin="$(fss4_br_resolve_safe_path "$root/koolshare/bin")" && [ -d "$bin" ] || return 1
	if [ -z "$root" ]; then
		case "$bin" in /koolshare/bin|/jffs/.koolshare/bin) ;; *) return 1 ;; esac
	fi
	place=bin; target="$bin/xray"
	if [ -L "$target" ]; then
		# Keep a trailing newline in a malicious symlink from being stripped
		# by command substitution. Never unlink or repoint this entry.
		[ "$(readlink "$target" && printf '#')" = "$(printf '/data/xray\n#')" ] || return 1
		place=data; target="$root/data/xray"
	fi
	dir="${target%/*}"
	stage="$dir/.fss4-core-$rid"
	[ -d "$dir" ] && ! fss4_path_has_symlink "$target" || return 1
	if [ -e "$target" ]; then
		xr_regular "$target" && [ -x "$target" ] || return 1
		[ -n "$root" ] || [ "$(ls -nd "$target" | awk '{print $3}')" = 0 ] || return 1
		case "$(fss4_stat_mode "$target")" in 755|750|700) ;; *) return 1 ;; esac
		layout=installed
	elif [ "$place" = data ]; then
		layout=dangling
	else
		# An unrelated /data/xray is not ours to adopt or replace.
		layout=missing
	fi
	if [ "$layout" != installed ]; then xr_repair_dir || return 1; fi
}
xr_repair_dir() {
	[ -w "$dir" ] && [ -x "$dir" ] && [ ! -L "$dir" ] || return 1
	[ -n "$root" ] || [ "$(ls -nd "$dir" | awk '{print $3}')" = 0 ] || return 1
	case "$(fss4_stat_mode "$dir")" in 7[015][015]) ;; *) return 1 ;; esac
	# Avoid filling the hidden root filesystem when /data failed to mount.
	if [ "$place" = data ]; then
		awk '$2=="/data" && $3!="tmpfs" && $3!="ramfs" && $4~/^rw(,|$)/ {ok++}
			END {exit ok!=1}' "$root/proc/mounts" || return 1
	fi
	xr_inode "$dir" >/dev/null
}
xr_inode() {
	stat -c '%d:%i' "$1" 2>/dev/null | awk '/^[0-9]+:[1-9][0-9]*$/ {print;ok++} END {exit ok!=1}'
}
xr_linked() {
	local inode=""
	xr_private "$stage" 0 && xr_regular "$stage/xray" && xr_regular "$target" &&
		inode="$(xr_inode "$stage/xray")" && [ -n "$inode" ] && [ "$inode" = "$(xr_inode "$target")" ]
}
xr_version() {
	local info=""
	info="$(env -i PATH="$PATH" "$1" -version 2>/dev/null)" || return 1
	printf '%s\n' "$info" | awk 'NR==1 && $1=="Xray" {
		sub(/^v/,"",$2);sub(/-.*/,"",$2)
		if ($2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ && length($2)<=30) print $2
	}'
}
xr_read() {
	local v="" present=false
	v="$(rt_value ss_basic_xray_version)" || return 1
	case "$v" in *[!a-zA-Z0-9.+_-]*) return 1 ;; esac
	[ "${#v}" -le 64 ] || return 1
	if [ -n "$v" ] || fss4_br_dbus_key_exists ss_basic_xray_version; then present=true; fi
	"$jq" -cn --arg value "$v" --argjson exists "$present" '{value:$value,exists:$exists}'
}
xr_context() {
	local reg="" previous="" old=""
	xr_package && xr_locate && reg="$(xr_read)" || return 1
	if [ "$layout" = installed ]; then
		previous="$(rt_sha < "$target")" && old="$(xr_version "$target")" && [ -n "$old" ] || return 1
	fi
	"$jq" -cn --arg arch "$arch" --arg version "$version" --arg current "$old" --arg place "$place" \
		--argjson bytes "$bytes" --arg edition "$edition" --arg plugin "$plugin" --argjson reg "$reg" \
		--arg previous "$previous" --arg next "$expected" --arg layout "$layout" '
		{arch:$arch,edition:$edition,plugin:$plugin,place:$place,reg:$reg,previous:$previous,next:$next,
		 summary:({version:$version,current:$current,arch:$arch,bytes:$bytes} +
			(if $layout=="installed" then {} else {repair:$layout} end))}'
}
xr_verified() {
	xr_regular "$1" && [ "$(wc -c < "$1")" -eq "$bytes" ] && [ "$(rt_sha < "$1")" = "$expected" ]
}
# Only the exact pinned payload is retained. curl -C refuses to append a
# whole response from a server ignoring Range; restart once with the
# remaining time budget. Partial transfers never become executable.
xr_fetch() {
	local curl="$root/koolshare/bin/curl-fancyss" rc="" status="" start="" now="" size="" seconds="" attempt=0
	[ -x "$curl" ] && [ ! -L "$payload" ] || return 1
	start="$(fss4_br_now_epoch)" || return 1
	while [ "$attempt" -lt 2 ]; do
		attempt=$((attempt + 1))
		size=0
		if [ -e "$payload" ]; then
			[ -f "$payload" ] || return 1
			size="$(wc -c < "$payload")" || return 1
			if [ "$size" -eq "$bytes" ] && xr_verified "$payload"; then return 0; fi
			if [ "$size" -ge "$bytes" ]; then rm -f "$payload" || return 1; size=0; fi
		fi
		now="$(fss4_br_now_epoch)" && [ "$now" -ge "$start" ] || return 1
		seconds=$((start + 65 - now)); [ "$seconds" -gt 0 ] || return 1
		set --; [ "$size" -eq 0 ] || set -- --continue-at -
		status="$(
			ulimit -f $((bytes / 512 + 1)) || exit 1
			env -i PATH="$PATH" "$curl" -q --proto '=https' --fail --silent --connect-timeout 8 \
				--max-time "$seconds" --max-filesize "$bytes" "$@" --output "$payload" --write-out '%{http_code}' \
				"https://raw.githubusercontent.com/astralmagic/Fancyss-Horizon/$revision/binaries/xray/v26.11.9-676eaf6/xray_$cpu"
		)"; rc=$?
		case "$rc:$status" in
		0:200|0:206)
			if { [ "$size" -eq 0 ] || [ "$status" = 206 ]; } && xr_verified "$payload"; then return 0; fi ;;
		18:*|28:*|56:*) return 1 ;;
		33:*|*:416) ;;
		*) return 1 ;;
		esac
		rm -f "$payload" || return 1
		[ "$size" -gt 0 ] || return 1
	done
	return 1
}
xr_preview() {
	local now=""
	if [ "$layout" = installed ] && "$jq" -e '.summary | (.current|split(".")|map(tonumber)) >= (.version|split(".")|map(tonumber))' "$w/base" >/dev/null; then
		"$jq" -c --arg m "$method" --arg id "$rid" '
			{v:1,kind:"response",method:$m,data:{requestId:$id,state:"current",writes:0,summary}}' "$w/base"
		exit 0
	fi
	xr_space "$slot" || xr_fail DOWNLOAD_SPACE
	xr_space "$dir" || xr_fail CORE_SPACE
	rm -f "$plan" || xr_fail DURABILITY_UNAVAILABLE
	xr_fetch || xr_fail DOWNLOAD_FAILED
	xr_off && xr_session && xr_context > "$w/live" && cmp -s "$w/base" "$w/live" || xr_fail REPLAN
	now="$(fss4_br_now_epoch)" &&
		"$jq" -c --arg id "$rid" --arg op "$sess_op" --arg boot "$boot_id" --argjson at "$now" '
			{requestId:$id,operator:$op,boot:$boot,at:$at,base:.}' "$w/base" > "$w/next" &&
		fss4_br_atomic_copy_json "$plan" "$w/next" && digest="$(rt_sha < "$plan")" || xr_fail DURABILITY_UNAVAILABLE
	"$jq" -c --arg m "$method" --arg id "$rid" --arg digest "$digest" '
		{v:1,kind:"response",method:$m,data:{requestId:$id,state:"ready",writes:0,summary,digest:$digest}}' "$w/base"
	exit 0
}

xr_reply() {
	local file="$1" held=false
	if xr_regular "$active" && "$jq" -e --arg id "$rid" '.requestId==$id' "$active" >/dev/null &&
		fss4_br_probe_lock_free "$lock"; then held=true; fi
	"$jq" -ce --arg op "$sess_op" --arg id "$rid" --arg m "$method" --argjson held "$held" '
		select(.requestId==$id and .operator==$op and (.state|IN("running","updated","restored","protected"))) |
		{v:1,method:$m,kind:"response",data:{requestId,state:(if $held then "protected" else .state end),
		 summary:.base.summary}}' "$file" || xr_fail NOT_FOUND
	exit 0
}
xr_query() {
	local now=""
	if xr_regular "$task"; then xr_reply "$task"; fi
	if xr_regular "$active" && "$jq" -e --arg id "$rid" '.requestId==$id' "$active" >/dev/null; then xr_reply "$active"; fi
	fss4_br_probe_lock_free "$lock" || xr_fail BUSY
	if xr_private "$slot" 0 && xr_regular "$plan"; then
		now="$(fss4_br_now_epoch)" || xr_fail TOOL_UNAVAILABLE
		"$jq" -e --arg id "$rid" --arg op "$sess_op" --arg boot "$boot_id" --argjson now "$now" '
			.requestId==$id and .operator==$op and .boot==$boot and .at+180>$now' "$plan" >/dev/null && xr_fail PENDING
	fi
	xr_fail NOT_FOUND
}
# Coexist with the legacy binary installer. The bridge writer lock is held
# before this marker is acquired. Only clean our own interrupted transaction.
xr_legacy() {
	if mkdir -m 700 "$legacy" 2>/dev/null; then
		printf '%s\n' "$rid" > "$legacy/owner" || { rmdir "$legacy" 2>/dev/null; return 1; }
	else
		[ "$method" = coreUpdate.recover ] && xr_private "$legacy" 0 &&
			xr_regular "$legacy/owner" && [ "$(cat "$legacy/owner")" = "$rid" ] || return 1
	fi
}
xr_unlock() {
	xr_private "$legacy" 0 && xr_regular "$legacy/owner" && [ "$(cat "$legacy/owner")" = "$rid" ] &&
		rm -f "$legacy/owner" && rmdir "$legacy"
}
# Re-resolve inside a subshell. A changed link must never redirect the
# following rollback, receipt cleanup or sync to a different filesystem.
xr_matches() (
	local reg="" location="$target"
	xr_off && xr_locate && [ "$location" = "$target" ] && reg="$(xr_read)" || exit 1
	[ "$old_layout" = installed ] || xr_repair_dir || exit 1
	case "$1" in
	updated)
		[ "$layout" = installed ] && xr_verified "$target" && [ "$(xr_version "$target")" = "$version" ] &&
			[ "$reg" = "$new_reg" ] ;;
	restored)
		[ "$layout" = "$old_layout" ] && [ "$reg" = "$old_reg" ] || exit 1
		if [ "$layout" = installed ]; then
			[ "$(rt_sha < "$target")" = "$old_sha" ] && [ "$(xr_version "$target")" = "$old_version" ]
		fi ;;
	*) exit 1 ;;
	esac
)
xr_load_base() {
	old_layout="$("$jq" -er --arg place "$place" '
		select(.place==$place) |
		if (.summary|has("repair")) then
			select(.previous=="" and .summary.current=="" and
				((.summary.repair=="missing" and .place=="bin") or (.summary.repair=="dangling" and .place=="data"))) |
			.summary.repair
		else
			select((.previous|test("^[a-f0-9]{64}\\z")) and (.summary.current|test("^[0-9]+\\.[0-9]+\\.[0-9]+\\z"))) |
			"installed"
		end' "$w/base")" &&
	old_sha="$("$jq" -er .previous "$w/base")" &&
		old_reg="$("$jq" -ce '.reg|select((.exists|type=="boolean") and (.value|test("^[0-9a-zA-Z._+-]{0,64}\\z")))' "$w/base")" &&
		new_reg="$("$jq" -cn --arg version "$version" '{value:$version,exists:true}')" &&
		old_version="$("$jq" -er .summary.current "$w/base")"
}
xr_restore() (
	local value="" reg="" sha="" location="$target"
	# Check every affected field before reversing the first. Never replace
	# another updater's file or revert an unrelated registration change.
	xr_off && xr_locate && [ "$location" = "$target" ] && ! fss4_br_legacy_busy &&
		reg="$(xr_read)" || exit 1
	if [ "$old_layout" != installed ]; then
		# No prior file. Only undo our own publication, never an independent
		# installation of the very same release. Leave the link itself alone.
		if [ "$layout" = "$old_layout" ]; then xr_matches restored; exit $?; fi
		[ "$layout" = installed ] && xr_repair_dir && xr_linked && xr_verified "$target" || exit 1
	else
		[ "$layout" = installed ] && sha="$(rt_sha < "$target")" || exit 1
		if [ "$sha" != "$old_sha" ]; then
			[ "$sha" = "$expected" ] && xr_private "$stage" 0 && xr_regular "$stage/old" &&
				[ "$(rt_sha < "$stage/old")" = "$old_sha" ] || exit 1
		fi
	fi
	if [ "$reg" != "$old_reg" ]; then
		[ "$reg" = "$new_reg" ] || exit 1
		if "$jq" -e .reg.exists "$w/base" >/dev/null; then
			value="$("$jq" -er .reg.value "$w/base")" &&
				dbus set "ss_basic_xray_version=$value" >/dev/null 2>&1 || exit 1
		else
			dbus remove ss_basic_xray_version >/dev/null 2>&1 || exit 1
		fi
	fi
	if [ "$old_layout" != installed ]; then
		xr_off && xr_locate && [ "$location" = "$target" ] && xr_repair_dir &&
			[ "$(xr_read)" = "$old_reg" ] && xr_verified "$target" && xr_linked &&
			rm -f "$target" && fss4_br_sync_path "$dir" || exit 1
	elif [ "$sha" != "$old_sha" ]; then
		xr_off && [ "$(rt_sha < "$target")" = "$expected" ] &&
			mv -f "$stage/old" "$target" && fss4_br_sync_path "$dir" || exit 1
	fi
	xr_matches restored
)
xr_finish() {
	local state="$1"
	"$jq" -c --arg state "$state" '.state=$state' "$active" > "$w/receipt" &&
		fss4_br_atomic_copy_json "$task" "$w/receipt" && cmp -s "$task" "$w/receipt" || xr_unknown
	if [ "$state" != protected ]; then
		if [ -e "$stage" ] || [ -L "$stage" ]; then
			xr_private "$stage" 0 || xr_unknown
			if [ "$old_layout" = installed ]; then rm -f "$stage/old" || xr_unknown
			else rm -f "$stage/xray" || xr_unknown; fi
			rm -f "$stage/new" && rmdir "$stage" || xr_unknown
		fi
		xr_unlock && rm -f "$active" && fss4_br_sync_path "$txn" || xr_unknown
	else
		xr_unlock || xr_unknown
	fi
	xr_reply "$task"
}
xr_recover() {
	local name="" state=running
	xr_regular "$active" || { [ ! -f "$task" ] || xr_reply "$task"; xr_fail NOT_FOUND; }
	for name in workspace.active restore.active retarget.active rule-update.active guard.json; do
		[ ! -e "$txn/$name" ] && [ ! -L "$txn/$name" ] || xr_fail PROTECTED
	done
	xr_package && xr_locate && rt_valid_json "$active" &&
		"$jq" -ce --arg id "$rid" --arg op "$sess_op" --arg arch "$arch" --arg plugin "$plugin" \
			--arg place "$place" --arg edition "$edition" --arg expected "$expected" '
			select(.state=="running" and .requestId==$id and .operator==$op and
				.base.arch==$arch and .base.plugin==$plugin and .base.edition==$edition and
				.base.place==$place and .base.next==$expected) | .base' "$active" > "$w/base" &&
		digest="$("$jq" -er .digest "$active")" &&
		"$jq" -c 'del(.state,.digest)' "$active" > "$w/original" &&
		[ "$(rt_sha < "$w/original")" = "$digest" ] && xr_load_base || xr_fail PROTECTED
	if [ -e "$task" ]; then
		xr_regular "$task" && state="$("$jq" -er --slurpfile src "$active" '
			select(del(.state)==($src[0]|del(.state)))|.state|select(IN("updated","restored","protected"))' "$task")" ||
			xr_fail PROTECTED
	fi
	xr_legacy || xr_fail BUSY
	trap '' HUP PIPE
	# A delayed recovery must not undo a verified terminal success.
	case "$state" in
		updated|restored) xr_matches "$state" || { xr_unlock; xr_fail PROTECTED; } ;;
		*) if xr_restore; then state=restored; else state=protected; fi ;;
	esac
	xr_finish "$state"
}
xr_install() {
	# The new file is checked twice before execution. The recovery link
	# stays on the same filesystem and survives a reboot during activation.
	mkdir -m 700 "$stage" || return 1
	if [ "$old_layout" = installed ]; then
		ln "$target" "$stage/old" && [ "$(rt_sha < "$stage/old")" = "$old_sha" ] || return 1
	fi
	cp "$payload" "$stage/new" && xr_verified "$stage/new" && chmod 755 "$stage/new" &&
		[ "$(xr_version "$stage/new")" = "$version" ] && fss4_br_sync_path "$stage/new" &&
		fss4_br_sync_path "$stage" && fss4_br_sync_path "$dir" && xr_session && xr_matches restored || return 1
	if [ "$old_layout" = installed ]; then
		mv -f "$stage/new" "$target" || return 1
	else
		# link(2) publishes without replacing a concurrently created entry.
		# Keep the other name in the private stage as proof of ownership.
		mv "$stage/new" "$stage/xray" && fss4_br_sync_path "$stage" &&
			ln "$stage/xray" "$dir/" && xr_linked || return 1
	fi
	fss4_br_sync_path "$dir" && xr_verified "$target" && [ "$(xr_version "$target")" = "$version" ] &&
		xr_off && xr_session && [ "$(xr_read)" = "$old_reg" ] &&
		{ [ "$old_layout" = installed ] || xr_linked; } &&
		dbus set "ss_basic_xray_version=$version" >/dev/null 2>&1 && xr_matches updated &&
		{ [ "$old_layout" = installed ] || xr_linked; }
}
xr_confirm() {
	local now=""
	now="$(fss4_br_now_epoch)" && xr_regular "$plan" && [ "$(rt_sha < "$plan")" = "$digest" ] &&
		"$jq" -e --arg id "$rid" --arg op "$sess_op" --arg boot "$boot_id" --argjson now "$now" \
			--slurpfile base "$w/base" '.requestId==$id and .operator==$op and .boot==$boot and
			.at<=$now and .at+180>$now and .base==$base[0]' "$plan" >/dev/null && xr_load_base || xr_fail REPLAN
	xr_verified "$payload" || xr_fail VERIFY_FAILED
	xr_space "$dir" || xr_fail CORE_SPACE
	[ ! -e "$stage" ] && [ ! -L "$stage" ] || xr_fail DURABILITY_UNAVAILABLE
	xr_legacy || xr_fail BUSY
	trap '' HUP PIPE
	"$jq" -c --arg digest "$digest" '.+{state:"running",digest:$digest}' "$plan" > "$w/start" &&
		fss4_br_atomic_copy_json "$active" "$w/start" && cmp -s "$active" "$w/start" || {
			xr_unlock
			[ ! -e "$active" ] || xr_unknown
			xr_fail DURABILITY_UNAVAILABLE
		}
	if xr_install; then xr_finish updated
	elif xr_restore; then xr_finish restored
	else xr_finish protected; fi
}
fss4_core_update() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; rid=""; digest=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || xr_fail TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || xr_fail TOOL_UNAVAILABLE
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	rid="$("$jq" -er '.data.requestId|select(type=="string" and test("^XR_[a-f0-9]{32}\\z"))' "$w/env.raw")" || xr_fail INVALID_REQUEST
	"$jq" -e --arg m "$method" '
		keys==["data","kind","method","v"] and .method==$m and .kind=="request" and .v==1 and
		(.data|if $m=="coreUpdate.confirm" then keys==["digest","requestId"] and
			(.digest|type=="string" and test("^[a-f0-9]{64}\\z"))
		 else ($m|IN("coreUpdate.preview","coreUpdate.query","coreUpdate.recover")) and keys==["requestId"] end)
	' "$w/env.raw" >/dev/null || xr_fail INVALID_REQUEST
	hash="$(fss4_br_id_key "$rid")" || xr_fail TOOL_UNAVAILABLE
	task="$txn/recovery/xr-$hash.receipt"; active="$txn/core-update.active"
	slot="$root/tmp/fss4-core-update-v1"; plan="$slot/plan"; legacy="$root/tmp/fancyss_xray_install.lock"
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || xr_fail TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || xr_fail DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" && [ ! -L "$task" ] && [ ! -L "$active" ] &&
		fss4_br_check_dir_path "$txn/recovery" 0 || xr_fail DURABILITY_UNAVAILABLE
	if [ "$method" = coreUpdate.query ]; then xr_query; fi
	if [ "$method" = coreUpdate.confirm ]; then
		digest="$("$jq" -er .data.digest "$w/env.raw")" || xr_fail INVALID_REQUEST
	fi
	exec 9>>"$lock" || xr_fail BUSY
	"$FSS4_BR_FLOCK" -n 9 || xr_fail BUSY
	FSS4_BR_TXN_ROOT="$txn"
	if [ -f "$task" ] && [ "$method" != coreUpdate.recover ]; then
		[ "$method" = coreUpdate.confirm ] &&
			"$jq" -e --arg digest "$digest" '.digest==$digest' "$task" >/dev/null || xr_fail CONFLICT
		xr_reply "$task"
	fi
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] &&
		[ ! -e "$root/tmp/fancyss_update.lock" ] && [ ! -L "$root/tmp/fancyss_update.lock" ] || xr_fail BUSY
	fss4_br_find_blocker "$txn" "" >/dev/null && xr_fail BUSY
	xr_session || xr_fail BUSY
	xr_off || xr_fail SERVICE_ACTIVE
	if [ "$method" = coreUpdate.recover ]; then xr_recover; fi
	fss4_br_guard_blocks "$txn" && xr_fail PROTECTED
	[ ! -e "$legacy" ] && [ ! -L "$legacy" ] || xr_fail BUSY
	xr_package || xr_fail TOOL_UNAVAILABLE
	xr_locate || xr_fail CORE_UNTRUSTED
	xr_context > "$w/base" || xr_fail STALE_RULES
	xr_private "$slot" 1 && [ ! -L "$plan" ] && fss4_br_check_free_space "$txn" || xr_fail DURABILITY_UNAVAILABLE
	payload="$slot/xray-$cpu"
	if [ "$method" = coreUpdate.preview ]; then xr_preview; fi
	xr_confirm
)
