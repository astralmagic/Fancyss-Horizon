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
		END { if (bad || a!=1 || s!=1 || api==s) exit 1; print api, socks }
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
fss4_rt_compare() (
	root="$(fss4_rt_root)" || exit 1
	config="$root/koolshare/ss/xray.json"
	[ -f "$config" ] && [ ! -L "$config" ] && [ "$(stat -c %s "$config")" -le 4194304 ] || exit 1
	tool="$root/koolshare/bin/xapi-tool"
	[ -x "$tool" ] || exit 1
	raw="$(timeout 2 "$tool" routing-list-rule --server 127.0.0.1:10085)" || exit 1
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

fss4_runtime_read() (
	jq_bin="$1"
	owner=null
	detail='{"order":"unknown","rules":null,"outbounds":null}'
	if before="$(fss4_rt_owner)" && [ -n "$before" ]; then
		readback="$(fss4_rt_compare "$jq_bin")" || readback="$detail"
		if after="$(fss4_rt_owner)" && [ "$before" = "$after" ]; then
			owner=true
			detail="$readback"
		fi
	fi
	"$jq_bin" -cn --argjson owner "$owner" --argjson detail "$detail" --argjson now "$(date +%s)" '
		$detail + {schema:1,kind:"xray-observation",sampledAt:$now,listenerOwner:$owner,writes:0}'
) 2>/dev/null
