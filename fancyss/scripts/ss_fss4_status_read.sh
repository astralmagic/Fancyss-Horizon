#!/bin/sh
# #83, #85. Sourced after ss_fss4_runtime.sh. Private inputs stay local.
fss4_status_producer() (
	root="$(fss4_rt_root)" || exit 1
	owner=
	for mode in daemon serve; do
		file="$root/var/run/status-tool.pid"
		[ "$mode" = daemon ] || file="$root/var/run/status-tool-serve.pid"
		[ -f "$file" ] && [ ! -L "$file" ] || continue
		pid="$(cat "$file")" || exit 1
		case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
		dir="$root/proc/$pid"
		[ -d "$dir" ] || continue
		case "$(readlink "$dir/exe")" in /koolshare/bin/status-tool|/jffs/.koolshare/bin/status-tool) ;; *) exit 1 ;; esac
		start="$(awk '$2=="(status-tool)" && $22 ~ /^[0-9]+$/ {print $22}' "$dir/stat")"
		[ -n "$start" ] && [ -z "$owner" ] || exit 1
		tr '\000' '\n' < "$dir/cmdline" | awk -v mode="$mode" '
			NR==2 && $0==mode { found=1 }
			/^--(foreign-proxy|state-file)=/ { bad=1 }
			$0=="--foreign-proxy" { n++; if (getline>0 && $0=="socks5://127.0.0.1:23456") proxy++ }
			$0=="--state-file" { m++; if (getline>0 && $0=="/tmp/upload/ss_status_daemon.json") state++ }
			END { exit !(!bad && found && n==1 && m==1 && proxy==1 && state==1) }
		' || exit 1
		owner="$mode $pid $start"
	done
	[ -n "$owner" ] && printf '%s\n' "$owner"
)

# A replaced producer can inherit a file still within the ten-second TTL.
# Linux stat field 22 uses USER_HZ (100 on HND ARM); btime and mtime have
# one-second precision. Discard the ambiguous first second of either process.
fss4_status_after_start() (
	hz="$(getconf CLK_TCK 2>/dev/null)" || {
		case "$(uname -m)" in armv*|aarch64) hz=100 ;; *) exit 1 ;; esac
	}
	boot="$(awk '$1=="btime" && $2 ~ /^[1-9][0-9]*$/ {print $2}' "$root/proc/stat")" || exit 1
	printf '%s\n' "$1" "$2" | awk -v hz="$hz" -v stamp="$3" -v boot="$boot" '
		NR==1 { if (NF!=3 || $3 !~ /^[0-9]+$/) bad=1; producer=$3 }
		NR==2 { if (NF!=4 || $2 !~ /^[0-9]+$/) bad=1; core=$2 }
		END {
			if (bad || NR!=2 || hz !~ /^[1-9][0-9]*$/) exit 1
			start=(producer+0 > core+0 ? producer : core)
			if (boot !~ /^[1-9][0-9]*$/ || stamp <= boot + start / hz + 1) exit 1
		}
	' || exit 1
)

# Derive freshness window from the producer's configured --interval-ms when present;
# fall back to 10s when the producer omits an explicit interval.
fss4_status_max_age() (
	dir="$1"
	ms="$(tr '\000' '\n' < "$dir/cmdline" | awk '
		/^--interval-ms=/ { sub(/^--interval-ms=/, ""); val=$0; n++; next }
		$0=="--interval-ms" { n++; if (getline>0) val=$0; else val="" }
		END { if (n==1 && val ~ /^[0-9]+$/ && val+0>=1000 && val+0<=60000) print val+0 }
	')"
	if [ -n "$ms" ]; then
		age=$(( (ms / 1000) * 2 + 10 ))
		[ "$age" -gt 150 ] && age=150
		[ "$age" -lt 10 ] && age=10
		printf '%s\n' "$age"
	else
		printf '10\n'
	fi
)

# $1 private output path. Verify the producer and Xray on both sides of
# the copy. The public file must also match a private grant for #109.
fss4_status_capture() (
	out="$1"
	root="$(fss4_rt_root)" || exit 1
	path="$root/tmp/upload/ss_status_daemon.json"
	p="$(fss4_status_producer)" && x="$(fss4_rt_owner)" && [ -n "$x" ] || exit 1
	set -- $p
	p_mode="$1"; p_pid="$2"
	max_age="$(fss4_status_max_age "$root/proc/$p_pid")" || max_age=10
	uid="$(awk '$1=="Uid:" && $3~/^[0-9]+$/{print $3; exit}' /proc/$$/status)" && [ -n "$uid" ] || exit 1
	[ -f "$path" ] && [ ! -L "$path" ] && [ "$(readlink -f "$path")" = "$path" ] &&
		[ "$(stat -c %s "$path")" -le 131072 ] && [ "$(stat -c %u "$path")" = "$uid" ] || exit 1
	case "$(stat -c %a "$path")" in 600|640|644) ;; *) exit 1 ;; esac
	first="$(stat -c %i:%s:%Y "$path")" && stamp="${first##*:}" || exit 1
	cp "$path" "$out" && [ -s "$out" ] && cmp -s "$out" "$path" &&
		[ "$first" = "$(stat -c %i:%s:%Y "$path")" ] && [ "$p" = "$(fss4_status_producer)" ] &&
		[ "$x" = "$(fss4_rt_owner)" ] || exit 1
	now="$(date +%s)"
	[ "$stamp" -le "$now" ] && [ "$((now - stamp))" -lt "$max_age" ] || exit 1
	# The daemon timestamps the start of the cycle. A touched file or a
	# slow probe completed after a restart must not renew an older sample.
	at="$("${jq_bin:-jq}" -ers '
		select(length==1) | .[0].updated_at_ms |
		select(type=="number" and .>0 and .<9007199254740992 and .==floor) |
		. / 1000 | floor' "$out")" || exit 1
	[ "$at" -le "$stamp" ] && [ "$((now - at))" -lt "$max_age" ] || exit 1
	fss4_status_after_start "$p" "$x" "$at" || exit 1
	if [ "$max_age" -gt 10 ]; then
		printf '%s %s %s\n' "$p_mode" "$at" "$max_age"
	else
		printf '%s %s\n' "$p_mode" "$at"
	fi
) 2>/dev/null

# connectivity-probe (design 7.3): fixed DBus test URLs, no public state writes.

# Local bounded runner supporting GNU timeout, busybox timeout and busybox timeout -t.
fss4_conn_bounded() {
	local secs="$1"
	shift
	case "$secs" in ''|*[!0-9]*) return 127 ;; esac
	if timeout "$secs" /bin/sh -c ':' >/dev/null 2>&1; then
		timeout "$secs" "$@"
	elif busybox timeout "$secs" /bin/sh -c ':' >/dev/null 2>&1; then
		busybox timeout "$secs" "$@"
	else
		busybox timeout -t "$secs" "$@"
	fi
}

fss4_conn_bin() {
	local root="$1" name="$2" p=""
	for p in "$root/koolshare/bin/$name" "$root/jffs/.koolshare/bin/$name"; do
		if [ -f "$p" ] && [ ! -L "$p" ] && [ -x "$p" ]; then
			printf '%s\n' "$p"
			return 0
		fi
	done
	return 1
}

fss4_conn_file_sane() (
	[ -f "$1" ] && [ ! -L "$1" ] || exit 1
	sz="$(stat -c %s "$1" 2>/dev/null)" || exit 1
	case "$sz" in ''|*[!0-9]*) exit 1 ;; esac
	[ "$sz" -gt 0 ] && [ "$sz" -le 131072 ]
) 2>/dev/null

fss4_conn_simple() (
	jq_bin="$1"; state="$2"
	now="$(date +%s)" || exit 1
	case "$now" in ''|*[!0-9]*) exit 1 ;; esac
	"$jq_bin" -cn --arg s "$state" --argjson at "$now" \
		'{schema:1,writes:0,state:$s,at:$at,exit:null,china:null,foreign4:null,foreign6:null}'
)

# Whitelist projection: only fixed keys and enum reasons leave this filter.
# Never emit url, remote_addr, raw error strings or process tokens.
# max_age > 0 additionally enforces file freshness on updated_at_ms.
fss4_conn_project() {
	local jq_bin="$1" file="$2" exit_mode="$3" pv6="$4" max_age="$5" now
	now="$(date +%s)" || return 1
	case "$now" in ''|*[!0-9]*) return 1 ;; esac
	case "$pv6" in 0|1) ;; *) pv6=0 ;; esac
	case "$max_age" in ''|*[!0-9]*) max_age=0 ;; esac
	"$jq_bin" -ce --arg exit "$exit_mode" --argjson v6 "$pv6" \
		--argjson now "$now" --argjson maxAge "$max_age" '
		def unknown: {result:"unknown",ms:null,reason:null};
		def item_ms:
			if (.elapsed_ms|type)=="number" and .elapsed_ms >= 0 then (.elapsed_ms|floor) else 0 end;
		def item_reason:
			(.error // "") as $raw |
			(if ($raw|type)=="string" then ($raw|ascii_downcase) else "" end) as $d |
			(.status_code) as $sc |
			if ($d | test("timeout|timedout")) then "timeout"
			elif ($d | test("name|dns")) then "dns"
			elif ($d | test("refused")) then "refused"
			elif ($d | test("unreachable|reset")) then "network"
			elif ($d | startswith("socks")) then "proxy"
			elif (($sc|type)=="number" and $sc >= 100 and $sc <= 599 and $sc != 200 and $sc != 204) or ($d | test("status|http")) then "http"
			else "other" end;
		def map_item:
			if type != "object" or (.ok|type) != "boolean" then unknown
			elif .ok == true and (.status_code == 200 or .status_code == 204) then
				{result:"ok",ms:item_ms,reason:null}
			else
				{result:"failed",ms:item_ms,reason:item_reason}
			end;
		def sample($name):
			[.results[] | select(type=="object" and .name==$name)] as $hits |
			if ($hits|length) != 1 then unknown else ($hits[0] | map_item) end;
		select(type=="object" and (.results|type)=="array" and (.results|length) <= 64 and
			(.updated_at_ms|type)=="number" and .updated_at_ms > 0 and
			.updated_at_ms < 9007199254740992 and (.updated_at_ms|floor) == .updated_at_ms) |
		(.updated_at_ms / 1000 | floor) as $at |
		if $maxAge > 0 and (($now - $at) < -5 or ($now - $at) > $maxAge) then error("stale")
		else
			{schema:1,writes:0,state:"ok",at:$at,exit:$exit,
				china:sample("china"),
				foreign4:(if $exit=="direct" then null else sample("foreign4") end),
				foreign6:(if $exit=="proxy" and $v6==1 then sample("foreign6") else null end)}
		end
	' "$file"
}

# Process ownership token kept only in shell variables by the caller.
# Plain single-node SOCKS inbound is 127.0.0.1:23456 (0x5BA0) and redir 3333
# (0x0D05), matching ss_status.sh/ss_status_daemon.sh foreign-proxy and
# fss4_rt_plain_owner/fss4_rt_single.
fss4_conn_owner_token() (
	local jq_bin="$1" mode="$2" root jq out core relay kind node
	root="$(fss4_rt_root)" || exit 1
	jq="$jq_bin"
	if [ "$mode" = "7" ]; then
		out="$(fss4_rt_owner)" || exit 1
		[ -n "$out" ] || exit 1
		printf 'o:%s\n' "$out"
		exit 0
	fi
	out="$(fss4_rt_single)" || out=""
	if [ -n "$out" ]; then
		printf 's:%s\n' "$out"
		exit 0
	fi
	core=xray; relay=xray
	node="$(fss4_rt_single_node 2>/dev/null)" || node=""
	if [ -n "$node" ]; then
		kind="$(printf '%s' "$node" | "$jq_bin" -r '.type // empty' 2>/dev/null || true)"
		case "$kind" in
		1) core=rss-local; relay=rss-redir ;;
		6) core=naive; relay=ipt2socks ;;
		7) core=tuic-client; relay=ipt2socks ;;
		9) core=anytls-zig; relay=ipt2socks ;;
		esac
	fi
	out="$(fss4_rt_plain_owner "$core" "$relay")" || exit 1
	[ -n "$out" ] || exit 1
	printf 'p:%s\n' "$out"
) 2>/dev/null

# Verify serve pid file, executable and exact probe arguments; emit "pid start".
fss4_conn_serve_producer() (
	root="$(fss4_rt_root)" || exit 1
	file="$root/var/run/status-tool-serve.pid"
	[ -f "$file" ] && [ ! -L "$file" ] || exit 1
	pid="$(cat "$file")" || exit 1
	case "$pid" in ''|0|*[!0-9]*) exit 1 ;; esac
	dir="$root/proc/$pid"
	[ -d "$dir" ] || exit 1
	case "$(readlink "$dir/exe")" in
		/koolshare/bin/status-tool|/jffs/.koolshare/bin/status-tool) ;;
		"$root/koolshare/bin/status-tool") ;;
		*) exit 1 ;;
	esac
	[ -r "$dir/stat" ] && [ -r "$dir/cmdline" ] || exit 1
	start="$(awk '{ line=$0; if (sub(/^[^ ]* \(.*\) /, "", line) != 1) exit 1;
		n=split(line, a, " "); if (a[1]=="Z" || n<20 || a[20] !~ /^[0-9]+$/) exit 1; print a[20] }' "$dir/stat")" || exit 1
	[ -n "$start" ] || exit 1
	sz="$(wc -c < "$dir/cmdline")" || exit 1
	[ "$sz" -gt 0 ] && [ "$sz" -le 65536 ] || exit 1
	tr '\000' '\n' < "$dir/cmdline" | awk -v root="$root" '
		NR==2 && $0=="serve" { found=1 }
		/^--(foreign-proxy|state-file)=/ { bad=1 }
		$0=="--foreign-proxy" { n++; if (getline>0 && $0=="socks5://127.0.0.1:23456") proxy++ }
		$0=="--state-file" { m++; if (getline>0 && ($0=="/tmp/upload/ss_status_daemon.json" || $0==root"/tmp/upload/ss_status_daemon.json")) state++ }
		END { exit !(NR>=2 && !bad && found && n==1 && m==1 && proxy==1 && state==1) }
	' || exit 1
	printf '%s %s\n' "$pid" "$start"
) 2>/dev/null

fss4_conn_max_age() (
	root="$1"
	pidfile="$root/var/run/status-tool.pid"
	if [ -f "$pidfile" ] && [ ! -L "$pidfile" ]; then
		pid="$(cat "$pidfile" 2>/dev/null)"
		case "$pid" in
		''|*[!0-9]*) ;;
		*)
			if [ -r "$root/proc/$pid/cmdline" ]; then
				ms="$(fss4_status_max_age "$root/proc/$pid" 2>/dev/null || true)"
				case "$ms" in
				''|*[!0-9]*) ;;
				*) [ "$ms" -lt 30 ] && ms=30; printf '%s\n' "$ms"; exit 0 ;;
				esac
			fi ;;
		esac
	fi
	case "$(rt_value ss_basic_interval)" in
		3) age=30 ;;
		4) age=53 ;;
		5) age=101 ;;
		*) age=30 ;;
	esac
	printf '%s\n' "$age"
) 2>/dev/null

# Run one probe and emit only projected whitelist JSON on stdout. Domain
# failures return 2 so the caller turns them into state:"not_ready".
fss4_conn_probe_into() (
	local jq_bin="$1" w="$2" pk="$3" exit_mode="$4" pv6="$5" curl="$6" furl="$7" root src sf max_age
	root="$(fss4_rt_root)" || exit 1
	case "$curl" in http://*|https://*) ;; *) exit 2 ;; esac
	[ "${#curl}" -le 2048 ] || exit 2
	case "$furl" in http://*|https://*) ;; *) exit 2 ;; esac
	[ "${#furl}" -le 2048 ] || exit 2
	if [ "$pk" = "once" ]; then
		tool="$(fss4_conn_bin "$root" status-tool)" || exit 2
		if [ "$exit_mode" = "direct" ]; then
			# Other traffic is direct: probe china directly and never open a proxy connection.
			fss4_conn_bounded 11 "$tool" once --url "$curl" --name china --mode direct --timeout-ms 8000 --format json \
				>"$w/state.json" 2>/dev/null || exit 2
		else
			# status-tool v0.1.4 with --proxy-ipv6 1 emits foreign4 plus foreign6 and
			# sends foreign4 direct in v0.1.4 while foreign6 checks the extra family;
			# passing --foreign-proxy fixed matches ss_status_daemon.sh and design 7.3.
			fss4_conn_bounded 11 "$tool" daemon --china-url "$curl" --foreign-url "$furl" --proxy-ipv6 "$pv6" \
				--foreign-proxy "socks5://127.0.0.1:23456" --state-file "$w/state.json" \
				--legacy-file "$w/legacy.txt" --once >"$w/stdout.json" 2>/dev/null || exit 2
		fi
		src="$w/state.json"
		fss4_conn_file_sane "$src" || src="$w/stdout.json"
		fss4_conn_file_sane "$src" || exit 2
		fss4_conn_project "$jq_bin" "$src" "$exit_mode" "$pv6" 0 && exit 0
		exit 2
	fi
	if [ "$pk" = "daemon" ]; then
		sf="$root/tmp/upload/ss_status_daemon.json"
		fss4_conn_file_sane "$sf" || exit 2
		max_age="$(fss4_conn_max_age "$root")"
		fss4_conn_project "$jq_bin" "$sf" "$exit_mode" "$pv6" "$max_age" && exit 0
		exit 2
	fi
	# serve mode: trigger via statusctl and read structured state file (legacy text ignored).
	ctl="$(fss4_conn_bin "$root" statusctl)" || exit 2
	sock="$root/tmp/status-tool.sock"
	[ -S "$sock" ] || [ -f "$sock" ] || exit 2
	p0="$(fss4_conn_serve_producer)" || exit 2
	sf="$root/tmp/upload/ss_status_daemon.json"
	pre_ms=""
	if fss4_conn_file_sane "$sf"; then
		pre_ms="$("$jq_bin" -er '.updated_at_ms | select(type=="number" and .>0 and .==floor) | tostring' "$sf" 2>/dev/null || true)"
		case "$pre_ms" in ''|*[!0-9]*) pre_ms="" ;; esac
	fi
	fss4_conn_bounded 10 "$ctl" --socket-path "$sock" --timeout-ms 8000 probe-once >/dev/null 2>&1 || exit 2
	n=0; ok=0
	while [ "$n" -lt 4 ]; do
		if fss4_conn_file_sane "$sf"; then
			post_ms="$("$jq_bin" -er '.updated_at_ms | select(type=="number" and .>0 and .==floor) | tostring' "$sf" 2>/dev/null || true)"
			case "$post_ms" in
			''|*[!0-9]*) ;;
			*) if [ -z "$pre_ms" ] || [ "$post_ms" != "$pre_ms" ]; then ok=1; break; fi ;;
			esac
		fi
		n=$((n + 1))
		if [ "$n" -lt 4 ]; then sleep 0.2; fi
	done
	[ "$ok" = 1 ] || exit 2
	cp "$sf" "$w/snap.json" 2>/dev/null || exit 2
	p1="$(fss4_conn_serve_producer)" || exit 2
	[ "$p0" = "$p1" ] || exit 2
	fss4_conn_project "$jq_bin" "$w/snap.json" "$exit_mode" "$pv6" 0 && exit 0
	exit 2
)

fss4_conn_locked_probe() (
	local jq_bin="$1" w="$2" pk="$3" exit_mode="$4" pv6="$5" mode="$6" curl="$7" furl="$8" before="$9"
	local root ldir="" lock_bin="" after="" lock_owned=0
	root="$(fss4_rt_root)" || exit 1
	trap 'if [ "$lock_owned" = 1 ] && [ -n "$ldir" ]; then rm -rf "$ldir"; fi' EXIT
	lock_bin="$(fss4_pick_flock 2>/dev/null || true)"
	if [ -n "$lock_bin" ] && [ -x "$lock_bin" ]; then
		if ! "$lock_bin" -n 9; then
			fss4_conn_simple "$jq_bin" busy
			return 0
		fi
		printf '%s\n' "$$" > "$root/tmp/fss4-connectivity-probe.lock" 2>/dev/null || true
	else
		ldir="$root/tmp/fss4-connectivity-probe.lock.d"
		if ! (umask 077; mkdir "$ldir" 2>/dev/null); then
			stale="$(cat "$ldir/pid" 2>/dev/null || true)"
			stale_mv=""
			case "$stale" in
			'') ;;
			*[!0-9]*) stale_mv="yes" ;;
			*) kill -0 "$stale" 2>/dev/null || stale_mv="yes" ;;
			esac
			if [ -n "$stale_mv" ]; then
				claim="$ldir.stale.$$"
				if mv "$ldir" "$claim" 2>/dev/null; then rm -rf "$claim" 2>/dev/null || true; fi
			fi
			if ! (umask 077; mkdir "$ldir" 2>/dev/null); then
				fss4_conn_simple "$jq_bin" busy
				return 0
			fi
		fi
		lock_owned=1
		printf '%s\n' "$$" > "$ldir/pid"
	fi
	if fss4_conn_probe_into "$jq_bin" "$w" "$pk" "$exit_mode" "$pv6" "$curl" "$furl" > "$w/probe.json" 9>&- && [ -s "$w/probe.json" ]; then
		after="$(fss4_conn_owner_token "$jq_bin" "$mode" 9>&-)" || after=""
		if [ -z "$after" ] || [ "$after" != "$before" ]; then
			fss4_conn_simple "$jq_bin" not_ready
		else
			cat "$w/probe.json"
		fi
	else
		fss4_conn_simple "$jq_bin" not_ready
	fi
	return 0
)

fss4_connectivity_probe() (
	umask 077
	jq_bin="${1:-}"
	if [ -z "$jq_bin" ] || [ ! -x "$jq_bin" ]; then jq_bin="$(command -v "$jq_bin" 2>/dev/null || true)"; fi
	if [ -z "$jq_bin" ] || [ ! -x "$jq_bin" ]; then jq_bin="$(fss4_pick_jq 2>/dev/null || true)"; fi
	[ -n "$jq_bin" ] && [ -x "$jq_bin" ] || exit 1
	root="$(fss4_rt_root)" || exit 1
	jq="$jq_bin"
	[ -n "${FSS4_BR_SHA:-}" ] || FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	if ! type rt_value >/dev/null 2>&1; then rt_value() { dbus get "$1" 2>/dev/null; }; fi
	if ! type rt_sha >/dev/null 2>&1; then
		rt_sha() {
			if type fss4_sha256_stdin >/dev/null 2>&1; then fss4_sha256_stdin "${FSS4_BR_SHA:-}"
			else sha256sum | awk '{print $1}'; fi
		}
	fi
	if ! type rt_hash >/dev/null 2>&1; then rt_hash() { printf '%s' "$1" | rt_sha; }; fi

	base="${FSS4_BR_WORK:-}"
	if [ -z "$base" ] || [ ! -d "$base" ]; then base="${TMPDIR:-/tmp}"; fi
	if type fss4_mktemp_dir >/dev/null 2>&1; then
		w="$(fss4_mktemp_dir fss4-conn "$base")" || exit 1
	else
		w="$(mktemp -d "${base%/}/fss4-conn.XXXXXX")" || exit 1
	fi
	[ -n "$w" ] && [ -d "$w" ] || exit 1
	chmod 700 "$w" 2>/dev/null || true
	trap 'rm -rf "$w"' EXIT
	trap 'exit 1' HUP INT TERM

	[ "$(rt_value ss_basic_enable)" = "1" ] || { fss4_conn_simple "$jq_bin" disabled; exit 0; }

	mode="$(rt_value ss_basic_mode)"
	def_node="$(rt_value ss_basic_shunt_default_node)"
	# Mode 7 stores its default exit in ss_basic_shunt_default_node (unified or
	# legacy). Non-7 single-node SOCKS 23456 routes straight to the proxy outbound
	# (fss4_rt_single verifies no fss_default override), so exit is proxy.
	exit_mode=proxy
	if [ "$mode" = "7" ] && [ "$def_node" = "DIRECT" ]; then exit_mode=direct; fi
	proxy_ipv6="$(rt_value ss_basic_proxy_ipv6)"
	pv6=0
	if [ "$exit_mode" = "proxy" ] && [ "$proxy_ipv6" = "1" ]; then pv6=1; fi

	curl="$(rt_value ss_basic_curl)"
	furl="$(rt_value ss_basic_furl)"
	[ -n "$curl" ] || curl="http://connectivitycheck.platform.hicloud.com/generate_204"
	[ -n "$furl" ] || furl="http://www.google.com/generate_204"
	case "$curl" in http://*|https://*) ;; *) fss4_conn_simple "$jq_bin" not_ready; exit 0 ;; esac
	case "$furl" in http://*|https://*) ;; *) fss4_conn_simple "$jq_bin" not_ready; exit 0 ;; esac

	status_mode="$(rt_value ss_basic_status_mode)"
	failover="$(rt_value ss_failover_enable)"
	if [ "$failover" = "1" ] || [ "$status_mode" = "daemon" ]; then pk=daemon
	elif [ "$status_mode" = "once" ]; then pk=once
	else pk=serve; fi

	before="$(fss4_conn_owner_token "$jq_bin" "$mode")" || before=""
	if [ -z "$before" ]; then fss4_conn_simple "$jq_bin" unsupported; exit 0; fi

	[ -d "$root/tmp" ] || mkdir -p "$root/tmp" 2>/dev/null || true
	lock_file="$root/tmp/fss4-connectivity-probe.lock"
	[ ! -L "$lock_file" ] || { fss4_conn_simple "$jq_bin" busy; exit 0; }

	fss4_conn_locked_probe "$jq_bin" "$w" "$pk" "$exit_mode" "$pv6" "$mode" "$curl" "$furl" "$before" \
		9>>"$lock_file" > "$w/result.json" 2>/dev/null || exit 1
	"$jq_bin" -ce '
		select(type=="object" and .schema==1 and .writes==0 and
			(.state|IN("ok","busy","disabled","not_ready","unsupported")) and
			(.at|type)=="number" and .at >= 0 and (.at|floor) == .at) |
		{schema:1,writes:0,state,at,exit,china,foreign4,foreign6}
	' "$w/result.json"
)
