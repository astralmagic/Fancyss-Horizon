#!/bin/sh
# #85 internal read-only observations, sourced by the bridge. Never source
# ss_base or the reload script here. They also perform initialization.
fss4_rt_root() {
	case "${FSS4_TEST_MODE:-0}:${FSS4_TEST_ROOT:-}" in
		1:/tmp/*) printf '%s' "$FSS4_TEST_ROOT" ;;
		1:*) return 1 ;;
		*) printf '' ;;
	esac
}

# Require the same identified Xray process to own BOTH loopback listeners.
# Refuse wildcard / competing listeners and recycled PIDs. Return a private
# identity token only to the caller, never include it in the response.
fss4_rt_owner() (
	root="$(fss4_rt_root)" || exit 1
	proc="$root/proc"
	ports="$(awk '
		$4=="0A" && $2 ~ /:(2765|5BA0)$/ {
			if ($2 !~ /^0100007F:/ || $10 !~ /^[1-9][0-9]*$/) bad=1
			if ($2 ~ /:2765$/) { api=$10; a++ } else { socks=$10; s++ }
		}
		END { if (bad || a!=1 || s!=1 || api==socks) exit 1; print api, socks }
	' "$proc/net/tcp" "$proc/net/tcp6")" || exit 1
	for comm in "$proc"/[0-9]*/comm; do
		[ -r "$comm" ] && IFS= read -r name < "$comm" && [ "$name" = xray ] || continue
		dir="${comm%/*}"
		exe="$(readlink "$dir/exe")" || continue
		case "$exe" in /data/xray|/koolshare/bin/xray|/jffs/.koolshare/bin/xray) ;; *) continue ;; esac
		start="$(awk '$2=="(xray)" && $22 ~ /^[0-9]+$/ {print $22}' "$dir/stat")" || continue
		[ -n "$start" ] || continue
		# Enumerate descriptors in a single process, no per-socket fork.
		if ls -l "$dir/fd/" | awk -v a="socket:[${ports% *}]" -v b="socket:[${ports#* }]" '
			$NF==a { api=1 } $NF==b { socks=1 } END { exit !(api && socks) }
		'; then
			printf '%s\n' "$dir $start $ports"
			exit 0
		fi
	done
	exit 1
)

# Use the same ordered rule_tag/tag projection as hot_routes_match_runtime.
# The API cannot verify match conditions, endpoint identities or LAN access.
fss4_rt_bounded() {
	# Some firmware images expose only the old BusyBox timeout -t form.
	if timeout 2 /bin/sh -c ':' >/dev/null 2>&1; then
		timeout 2 "$@"
	elif busybox timeout 2 /bin/sh -c ':' >/dev/null 2>&1; then
		busybox timeout 2 "$@"
	else
		busybox timeout -t 2 "$@"
	fi
}
fss4_rt_compare() (
	root="$(fss4_rt_root)" || exit 1
	config="$root/koolshare/ss/xray.json"
	[ -f "$config" ] && [ ! -L "$config" ] && [ "$(wc -c < "$config")" -le 4194304 ] || exit 1
	tool="$root/koolshare/bin/xapi-tool"
	[ -x "$tool" ] || exit 1
	raw="$(fss4_rt_bounded "$tool" routing-list-rule --server 127.0.0.1:10085)" || exit 1
	[ "${#raw}" -le 524288 ] || exit 1
	printf '%s\n' "$raw" | "$1" -ces --slurpfile config "$config" '
		if length!=1 or ($config|length)!=1 then error("count") else .[0] end |
		.rules as $live | $config[0].routing.rules as $disk |
		if ([$live,$disk] | all(type=="array" and length>0 and length<=8192)) and
			($live | all(type=="object" and (.rule_tag|type)=="string" and (.tag|type)=="string" and .tag!="")) and
			($disk | all(type=="object" and ((.ruleTag // "")|type)=="string" and (.outboundTag|type)=="string" and .outboundTag!=""))
		then {
			order:(if ($disk|map({rule_tag:(.ruleTag // ""),tag:.outboundTag}))==$live then "matched" else "different" end),
			rules:($live|length),outbounds:($live|map(.tag)|unique|length)
		} else error("shape") end'
)

# Ask Xray for cumulative counters without resetting them. Only count
# distinct proxy tags in the live, ordered projection. Never emit a tag.
fss4_rt_traffic() (
	jq_bin="$1"; config="$2"; root="$(fss4_rt_root)" || exit 1
	raw="$(fss4_rt_bounded "$root/koolshare/bin/xapi-tool" stats-query --server 127.0.0.1:10085 --pattern 'outbound>>>')" || exit 1
	[ "${#raw}" -le 524288 ] || exit 1
	printf '%s\n' "$raw" | "$jq_bin" -ces --slurpfile config "$config" '
		def uint: type=="number" and .>=0 and floor==. and .<=9007199254740991;
		select(length==1 and ($config|length)==1) | .[0] |
		# Native xapi-tool returns summary + stats without wrapper flags.
		# Never use its grand total: it includes unrelated/direct tags.
		select((.stats|type)=="object" and
			(if has("ok") or has("enabled") then .ok==1 and .enabled==1 else .summary.traffic_ready==1 end) and
			(if (.summary|type)=="object" and (.summary|has("traffic_ready")) then .summary.traffic_ready==1 else true end)) |
		.stats as $stats |
		[$config[0].routing.rules[].outboundTag | select(test("^proxy([0-9]+(_d[0-9]+)?)?\\z"))] |
		group_by(.) as $groups | [$groups[] | $stats[.[0]]] |
		select(length>0 and all((.uplink|uint) and (.downlink|uint))) |
		{targets:length,shared:([$groups[]|select(length>1)]|length),
			upload:(map(.uplink)|add),download:(map(.downlink)|add)} |
		select((.upload|uint) and (.download|uint))'
)

# Read only the verified owner's metrics, not the first process named xray.
fss4_rt_metrics() (
	root="$(fss4_rt_root)" || exit 1
	dir="$1"; start="$2"
	hz="$(getconf CLK_TCK 2>/dev/null)" || {
		case "$(uname -m)" in armv*|aarch64) hz=100 ;; *) exit 1 ;; esac
	}
	awk -v start="$start" -v hz="$hz" '
		NR==1 && $1 ~ /^[0-9]+([.][0-9]+)?$/ { up=$1; clock=1 }
		$1=="VmRSS:" && $2 ~ /^[0-9]+$/ && $3=="kB" { rss=$2; count++ }
		END {
			if (!clock || count!=1 || hz !~ /^[1-9][0-9]*$/ || start !~ /^[0-9]+$/ || up<start/hz) exit 1
			printf "{\"uptime\":%.0f,\"rssKiB\":%.0f}", int(up-start/hz), rss
		}' "$root/proc/uptime" "$dir/status"
)

fss4_rt_samples() (
	jq_bin="$1"; work="${2:-}"
	[ -n "$work" ] && [ -d "$work" ] || exit 1
	info="$(fss4_status_capture "$work/observed")" || exit 1
	set -- $info
	src="$1"; at="$2"; max_age="${3:-0}"
	"$jq_bin" -ces --arg source "$src" --argjson at "$at" --argjson maxAge "$max_age" '
		def result($key):
			[.results[] | objects | select(.name==$key)] |
			if length!=1 then "unknown"
			elif .[0].ok==true and (.[0].status_code==200 or .[0].status_code==204)
				and (.[0].elapsed_ms|type)=="number" and .[0].elapsed_ms>=0 then "ok"
			elif .[0].ok==false and (.[0].status_code|type)=="number" then "failed"
			else "unknown" end;
		select(length==1 and (.[0].results|type)=="array") | .[0] |
		{source:$source,at:$at,china:result("china"),foreign4:result("foreign4"),foreign6:result("foreign6")} +
		(if $maxAge > 10 then {maxAge:$maxAge} else {} end)' "$work/observed"
)

fss4_runtime_read() (
	jq_bin="$1"
	owner=null; traffic=null; samples=null; metrics=null
	detail='{"order":"unknown","rules":null,"outbounds":null}'
	if before="$(fss4_rt_owner)" && [ -n "$before" ]; then
		root="$(fss4_rt_root)" || exit 1
		config="$root/koolshare/ss/xray.json"
		digest=
		if [ -f "$config" ] && [ ! -L "$config" ]; then digest="$(sha256sum < "$config")" || digest=; fi
		readback="$(fss4_rt_compare "$jq_bin")" || readback="$detail"
		if [ -n "$digest" ] && printf '%s' "$readback" | "$jq_bin" -e '.order=="matched"' >/dev/null; then
			traffic="$(fss4_rt_traffic "$jq_bin" "$config")" || traffic=null
			if [ "$readback" != "$(fss4_rt_compare "$jq_bin")" ] ||
				[ "$digest" != "$(sha256sum < "$config")" ]; then
				readback="$detail"; traffic=null
			fi
		fi
		samples="$(fss4_rt_samples "$jq_bin" "${2:-}")" || samples=null
		# Only internal, whitespace-free values from fss4_rt_owner.
		set -- $before
		if [ "$#" = 4 ]; then metrics="$(fss4_rt_metrics "$1" "$2")" || metrics=null; fi
		if after="$(fss4_rt_owner)" && [ "$before" = "$after" ]; then
			owner=true
			detail="$readback"
		else
			traffic=null; samples=null; metrics=null
		fi
	fi
	"$jq_bin" -cn --argjson owner "$owner" --argjson detail "$detail" --argjson now "$(date +%s)" \
		--argjson metrics "$metrics" --argjson traffic "$traffic" --argjson samples "$samples" '
		$detail + {schema:1,kind:"xray-observation",sampledAt:$now,listenerOwner:$owner,
			metrics:$metrics,traffic:$traffic,samples:$samples,writes:0}'
) 2>/dev/null
