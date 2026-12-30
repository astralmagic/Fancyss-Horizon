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
