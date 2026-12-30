#!/bin/sh
# #126 private, read-only reader. Standard input is a single #107 request ID.
# No installer, package code, process control, general path arguments or DBus setters.
set -eu
LC_ALL=C
export LC_ALL
fail() { printf '{"ok":false,"code":"%s","businessWrites":0}\n' "$1"; exit 1; }
root=
if [ "${FSS4_TEST_MODE:-0}" = 1 ]; then
	root="${FSS4_TEST_ROOT:-}"
	case "$root" in /tmp/*) ;; *) fail INVALID_ROOT ;; esac
fi
ks="$root/jffs/.koolshare"
txn="$ks/configs/fancyss/txn-v1"
state="$txn/real-state.json"
IFS= read -r rid || fail INVALID_TASK
case "$rid" in ''|*[!a-zA-Z0-9_-]*) fail INVALID_TASK ;; esac
[ "${#rid}" -le 64 ] || fail INVALID_TASK
# Use the effective UID from procfs on firmware without the id applet.
reader_uid="$(awk '$1=="Uid:" && $3~/^[0-9]+$/{print $3; exit}' /proc/$$/status)" && [ -n "$reader_uid" ] || fail UNTRUSTED_STAGE
stage="$txn/update-read/$rid"
meta="$stage/manifest.json"
regular() { [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] && [ "$(readlink -f "$1")" = "$1" ]; }
sha() { local line; line="$(sha256sum < "$1")" || return 1; printf '%s' "${line%% *}"; }
size() { stat -c '%s' "$1"; }
free() { df -Pk "$1" | awk 'NR==2 && $4 ~ /^[0-9]+$/ {printf "%.0f", $4*1024; found=1} END{if(!found)exit 1}'; }
# Validate a stable process and its own listening socket. Never infer management
# availability from some other listener on the expected port.
ws_owner() {
	local pid inode fd target start proc="$root/proc"
	pid="$(cat "$root/var/run/fancyss-websocketd.pid" 2>/dev/null)" || return 1
	case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
	[ "$(readlink "$proc/$pid/exe")" = "$(readlink -f "$ks/bin/websocketd")" ] &&
		[ -x "$ks/bin/websocketd" ] || return 1
	start="$(awk '$2=="(websocketd)" && $22 ~ /^[0-9]+$/ {print $22}' "$proc/$pid/stat")" || return 1
	[ -n "$start" ] || return 1
	local sockets= found
	for target in "$proc/net/tcp" "$proc/net/tcp6"; do
		[ -r "$target" ] || continue
		found="$(awk '$2 ~ /:0323$/ && $4=="0A" {if ($10 !~ /^[1-9][0-9]*$/) exit 1; print $10}' "$target")" || return 1
		sockets="$sockets $found"
	done
	# A second IPv4/IPv6 listener is acceptable only if owned by the same daemon.
	set -- $sockets
	[ "$#" -gt 0 ] && [ "$#" -le 8 ] || return 1
	for inode do
		found=no
		for fd in "$proc/$pid"/fd/*; do
			if [ "$(readlink "$fd" 2>/dev/null)" = "socket:[$inode]" ]; then found=yes; break; fi
		done
		[ "$found" = yes ] || return 1
	done
	printf '%s-%s-%s' "$pid" "$start" "$*"
}

# Keep process evidence independent of the saved switch and installer result.
install_observe() {
	files=unknown; reg=unknown; intent=unknown
	if regular "$ks/ss/ssconfig.sh" && regular "$ks/ss/version" &&
		[ "$(cat "$ks/ss/version")" = "$version" ] &&
		[ "$(md5sum < "$ks/ss/ssconfig.sh" | awk '{print $1}')" = "$digest" ]; then files=verified; fi
	if [ "$(dbus get ss_basic_version_local)" = "$version" ] &&
		[ "$(dbus get softcenter_module_shadowsocks_version)" = "$version" ] &&
		[ "$(dbus get softcenter_module_shadowsocks_install)" = 4 ] &&
		[ "$(dbus get softcenter_module_shadowsocks_name)" = shadowsocks ]; then reg=verified; fi
	case "$(dbus get ss_basic_enable || true)" in 0) intent=disabled ;; 1) intent=enabled ;; esac
}

install_query() {
	local dir="$ks/configs/fancyss/install-v1" path row latest=no ws=unknown files=unknown reg=unknown
	local intent=unknown core=unknown prior xray owner
	local id version enabled digest phase registration service comm extra first boot live epoch=unknown
	printf '%s\n' "$rid" | grep -Eq '^[0-9]{1,20}-[0-9]{1,10}$' || fail INVALID_TASK
	[ "$(readlink -f "$dir")" = "$dir" ] && [ "$(stat -c '%a' "$dir")" = 700 ] &&
		[ "$(stat -c '%u' "$dir")" = "$reader_uid" ] || fail UNTRUSTED_STAGE
	path="$dir/$rid"
	if [ ! -e "$path" ] && [ ! -L "$path" ]; then path="$dir/latest"; fi
	regular "$path" && [ "$(size "$path")" -lt 512 ] && [ "$(stat -c '%a' "$path")" = 600 ] || fail TASK_UNKNOWN
	row="$(cat "$path")" || fail TASK_UNKNOWN
	[ "$(printf '%s\n' "$row" | wc -l)" -eq 1 ] || fail INVALID_RECEIPT
	IFS=' ' read -r id version enabled digest phase registration service comm extra <<EOF
$row
EOF
	[ "$id" = "$rid" ] || fail TASK_UNKNOWN
	case "$digest" in
		*:*) boot="${digest#*:}"; digest="${digest%%:*}"
			live="$(cat "$root/proc/sys/kernel/random/boot_id" 2>/dev/null)" || live=
			if printf '%s\n' "$boot" "$live" | grep -Ec '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' | grep -qx 2; then
				if [ "$boot" = "$live" ]; then epoch=same; else epoch=changed; fi
			fi ;;
	esac
	[ -z "$extra" ] && [ "${#digest}" = 32 ] || fail INVALID_RECEIPT
	case "$digest" in *[!a-f0-9]*) fail INVALID_RECEIPT ;; esac
	case "$version" in ''|*[!a-zA-Z0-9.+_-]*) fail INVALID_RECEIPT ;; esac
	case "$enabled" in 0|1) ;; *) fail INVALID_RECEIPT ;; esac
	case "$phase" in prepared|files_failed|files_verified|returned|repair) ;; *) fail INVALID_RECEIPT ;; esac
	case "$registration" in pending|verified|repair) ;; *) fail INVALID_RECEIPT ;; esac
	case "$service" in pending|unknown|disabled|restart_returned|failed) ;; *) fail INVALID_RECEIPT ;; esac
	case "$comm" in unchanged|pending|failed|unknown) ;; *) fail INVALID_RECEIPT ;; esac
	# History is immutable. Never attribute today's files or processes to an older task.
	if regular "$dir/latest" && [ "$(cat "$dir/latest")" = "$row" ]; then
		latest=yes
		. "$(dirname "$0")/ss_fss4_runtime.sh" || fail PROCESS_UNKNOWN
		install_observe
		prior="$files $reg $intent"
		first="$(ws_owner 2>/dev/null)" || first=
		xray="$(fss4_rt_owner 2>/dev/null)" || xray=
		if [ -n "$first$xray" ]; then sleep 1; fi
		if [ -n "$first" ] && owner="$(ws_owner 2>/dev/null)" && [ "$owner" = "$first" ]; then ws=listening; fi
		if [ -n "$xray" ] && owner="$(fss4_rt_owner 2>/dev/null)" && [ "$owner" = "$xray" ]; then core=listening; fi
		install_observe
		[ "$prior" = "$files $reg $intent" ] || fail TASK_CHANGED
		[ "$(cat "$dir/latest")" = "$row" ] && [ "$(cat "$path")" = "$row" ] || fail TASK_CHANGED
	fi
	jq -cn --arg boot "$epoch" --arg id "$id" --arg ver "$version" --arg en "$enabled" --arg phase "$phase" \
		--arg reg "$registration" --arg srv "$service" --arg comm "$comm" --arg latest "$latest" \
		--arg files "$files" --arg currentReg "$reg" --arg ws "$ws" --arg core "$core" --arg intent "$intent" \
		'{v:1,method:"install.query",kind:"response",data:{requestId:$id,version:$ver,originalEnabled:($en=="1"),
			bootRelation:$boot,interrupted:($boot=="changed" and ($phase=="prepared" or $phase=="files_verified")),
		  phase:$phase,registration:$reg,service:$srv,communication:$comm,current:($latest=="yes"),
			filesNow:$files,registrationNow:$currentReg,websocketNow:$ws,xrayNow:$core,enableNow:$intent,nextAction:"reconcile",writes:0}}'
}
if [ "${1:-}" = install-query ]; then install_query; exit 0; fi

# Only the transaction owner can provision trust anchors. Never read a manifest from an archive.
for dir in "$txn" "$txn/update-read" "$stage"; do
	[ "$(readlink -f "$dir")" = "$dir" ] && [ "$(stat -c '%a' "$dir")" = 700 ] || fail UNTRUSTED_STAGE
	[ "$(stat -c '%u' "$dir")" = "$reader_uid" ] || fail UNTRUSTED_STAGE
done
for file in "$state" "$meta" "$stage/archive" "$stage/config" "$stage/dependencies"; do
	regular "$file" || fail FILE_MISSING
done
[ "$(size "$meta")" -le 32768 ] || fail INVALID_MANIFEST
pin="$(sha "$meta")"
jq -es --arg rid "$rid" '
	def hash: type=="string" and test("^[a-f0-9]{64}$");
	length==1 and (.[0] |
	.requestId==$rid and (.scope=="package" or .scope=="xray" or .scope=="rules") and
	(.version|type=="string" and test("^[0-9][0-9A-Za-z.+_-]{0,62}$")) and
	(.archive|hash) and (.config|hash) and (.dependencies|hash) and
	(.files|type=="object") and
	(if .scope=="xray" then (.files|keys)==["xray"]
	elif .scope=="rules" then (.files|keys)==["rules"]
	else (.files|keys)==["plugin","websocketd","xray"] end) and
	all(.files[]; (.current|hash) and (.candidate|hash)))' "$meta" >/dev/null || fail INVALID_MANIFEST
asp="$ks/webs/Module_shadowsocks.asp"
regular "$asp" && regular "$ks/ss/version" || fail FILE_MISSING
arch="$(sed -n 's/^var PKG_ARCH="\([a-z0-9_]*\)".*/\1/p' "$asp")"
edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$asp")"
case "$arch:$edition" in hnd:full|hnd:lite|hnd_v8:full|hnd_v8:lite) ;; *) fail PACKAGE_UNKNOWN ;; esac
version="$(cat "$ks/ss/version")"
case "$version" in ''|*[!a-zA-Z0-9.+_-]*) fail VERSION_UNKNOWN ;; esac
rev="$(jq -er 'select(.schema==1)|.savedRevision|numbers|select(.>=0 and floor==.)' "$state")" || fail REVISION_UNKNOWN
jq -e --arg a "$arch" --arg e "$edition" --arg v "$version" --argjson r "$rev" '
	.arch==$a and .edition==$e and .currentVersion==$v and .savedRevision==$r' "$meta" >/dev/null || fail BASELINE_CHANGED
# Hash the sorted private capture in memory. Never export original lines or put them in argv.
config_hash() {
	local values prefix part sum
	values=
	for prefix in ss_ ssconf_ fss_ ; do
		part="$(dbus list "$prefix")" || return 1
		values="$values
$part"
	done
	sum="$(printf '%s\n' "$values" | awk 'NF' | sort | sha256sum)" || return 1
	printf '%s' "${sum%% *}"
}
cfg="$(config_hash)" || fail CONFIG_UNKNOWN
enable="$(dbus get ss_basic_enable)" || fail CONFIG_UNKNOWN
case "$enable" in 1) enabled=true ;; 0) enabled=false ;; *) fail CONFIG_UNKNOWN ;; esac
[ "$(sha "$stage/config")" = "$cfg" ] || fail CONFIG_CHANGED
archive="$(sha "$stage/archive")"
deps="$(sha "$stage/dependencies")"
jq -e --arg a "$archive" --arg c "$cfg" --arg d "$deps" '
	.archive==$a and .config==$c and .dependencies==$d' "$meta" >/dev/null || fail RECOVERY_MISMATCH
data=false; dfree=0
if [ -d "$root/data" ] && [ ! -L "$root/data" ] && [ "$(stat -c %d "$root/data")" != "$(stat -c %d "$root/jffs")" ]; then
	data=true; dfree="$(free "$root/data")" || fail CAPACITY_UNKNOWN
fi
jfree="$(free "$root/jffs")" && tfree="$(free "$root/tmp")" || fail CAPACITY_UNKNOWN
# Treat a foreign PID (or several competing PIDs) as ambiguous, never as the current service.
running() {
	local p path
	p="$(pidof "$1" 2>/dev/null)" || { [ "$?" = 1 ] || return 1; printf false; return; }
	case "$p" in ''|*[!0-9]*) return 1 ;; esac
	path="$(readlink -f "$root/proc/$p/exe")" || return 1
	[ "$path" = "$(readlink -f "$ks/bin/$1")" ] || return 1
	printf true
}
service="$(running xray)" && ws="$(running websocketd)" || fail PROCESS_UNKNOWN
rows='[]'
for key in $(jq -r '.files|keys[]' "$meta"); do
	case "$key" in
		plugin) live="$ks/ss/ssconfig.sh" ;;
		websocketd) live="$ks/bin/websocketd" ;;
		xray) live="$ks/bin/xray" ;;
		rules) live="$ks/ss/rules/gfwlist.gz" ;;
		*) fail INVALID_MANIFEST ;;
	esac
	mount=/jffs
	if [ -L "$live" ]; then
		[ "$data" = true ] && [ "$key" = xray ] && [ "$(readlink -f "$live")" = "$root/data/xray" ] || fail UNTRUSTED_PATH
		live="$root/data/xray"; mount=/data
	fi
	new="$stage/new-$key"; old="$stage/old-$key"
	regular "$live" && regular "$new" && regular "$old" || fail FILE_MISSING
	[ "$(stat -c '%d:%i' "$old")" != "$(stat -c '%d:%i' "$live")" ] || fail ROLLBACK_ALIAS
	if [ "$key" = xray ] || [ "$key" = websocketd ]; then
		[ -x "$new" ] && [ -x "$old" ] && [ -x "$live" ] || fail CORE_NOT_EXECUTABLE
		for elf in "$live" "$new"; do
			signature="$(od -An -t x1 -N 20 "$elf" | tr -d ' \n')"
			case "$arch:$signature" in hnd:7f454c460101????????????????????????2800|hnd_v8:7f454c460201????????????????????????b700) ;; *) fail CORE_INCOMPATIBLE ;; esac
		done
	fi
	ch="$(sha "$live")"; nh="$(sha "$new")"
	[ "$ch" = "$(sha "$old")" ] || fail ROLLBACK_MISSING
	jq -e --arg k "$key" --arg h "$ch" --arg n "$nh" '.files[$k]|.current==$h and .candidate==$n' "$meta" >/dev/null || fail FILE_MISMATCH
	rows="$(printf '%s' "$rows" | jq -c --arg k "$key" --arg a "$arch" --arg m "$mount" --arg h "$ch" --arg n "$nh" \
		--argjson b "$(size "$live")" --argjson z "$(size "$new")" '. + [{id:$k,arch:$a,present:true,currentPresent:true,executable:($k=="xray" or $k=="websocketd"),
			currentMount:$m,installMount:$m,currentSha256:$h,rollbackSha256:$h,rollbackVerified:true,sha256:$n,expectedSha256:$n,currentBytes:$b,bytes:$z}]')"
done
[ "$pin" = "$(sha "$meta")" ] && [ "$cfg" = "$(config_hash)" ] && [ "$rev" = "$(jq -r .savedRevision "$state")" ] || fail BASELINE_CHANGED
[ "$service" = "$(running xray)" ] && [ "$ws" = "$(running websocketd)" ] || fail PROCESS_UNKNOWN
jq -c --argjson rows "$rows" --argjson enabled "$enabled" --argjson run "$service" --argjson ws "$ws" \
	--argjson j "$jfree" --argjson t "$tfree" --argjson d "$dfree" --argjson data "$data" \
	--argjson size "$(size "$stage/archive")" --argjson reserve "$(size "$stage/config")" --arg pin "$pin" '
	{scope,requestId,manifestDigest:$pin,readOnly:true,businessWrites:0,dataAvailable:$data,freeBytes:{"/jffs":$j,"/tmp":$t,"/data":$d},
	current:{arch,edition,version:.currentVersion,enabled:$enabled,serviceRunning:$run,websocketdRunning:$ws,configVerified:true,configDigest:.config,savedRevision},
	candidate:{arch,edition,version,manifestVerified:true,archiveBytes:$size,sha256:.archive,expectedSha256:.archive,files:$rows,fileCount:($rows|length)},
	recovery:{verified:true,version:.currentVersion,configDigest:.config,configBytes:$reserve,dependenciesVerified:true,sha256:.dependencies}}' "$meta"
