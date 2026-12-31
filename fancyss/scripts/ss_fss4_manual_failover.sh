#!/bin/sh
# #296. Only called by an authenticated workspace transaction with the writer
# lock held. A saved backup is a preference, never a grant to move traffic.

# Only the operator's current, private speed receipt is evidence. Recompute
# both witnesses in the device clock domain, including immediately before
# journalling the write. The request supplies no times, RTTs or result flags.
ux_manual_sample() (
	local dir="$root/tmp/fss4-speed-v1" owner="" file="" epoch="" src="" key="" now="" sample=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_speed.sh" || return 1
	owner="$(rt_hash "$sess_op")" && [ -n "$owner" ] && fss4_br_check_dir_path "$dir" 0 || return 1
	[ -n "$root" ] || [ "$(ls -nd "$dir" | awk '{print $3}')" = 0 ] || return 1
	file="$dir/$owner.json"
	[ -f "$file" ] && [ ! -L "$file" ] && [ -f "$dir/control" ] && [ ! -L "$dir/control" ] || return 1
	exec 7<"$dir/control" || return 1
	"$FSS4_BR_FLOCK" -s -n 7 && rt_valid_json "$file" || return 1
	sample="$("$jq" -er .sample "$w/params")" &&
		key="$("$jq" -cj '.target|[.id,.uid,.source,.identity,.blob]' "$w/params" | rt_sha)" &&
		epoch="$(sp_epoch)" && [ -n "$epoch" ] &&
		src="$(sp_fingerprint "$file")" && [ -n "$src" ] &&
		now="$(fss4_br_now_epoch)" || return 1
	"$jq" -e --arg id "$sample" --arg epoch "$epoch" --arg src "$src" --arg key "$key" \
		--argjson now "$now" --slurpfile req "$w/params" '
		.requestId==$id and .epoch==$epoch and .source==$src and .state=="done" and
		(.url|IN("gstatic","google","cloudflare")) and
		(.at|type=="number" and .==floor and .<=$now and $now-.<900) and
		.completed==.total and .total==(.results|length) and
		([.results[]|select(.id==$req[0].target.id)] | length==1 and
			(.[0]|.binding==$key and .status=="ok" and (.ms|type=="number" and .==floor and .>=0)))
	' "$file" >/dev/null
)

ux_manual_nodes() (
	local input="$w/params" role="" id=""
	for role in before target; do
		id="$("$jq" -er ".$role.id" "$input")" && rt_node "$id" "$role" || return 1
		# A speed result for a native node cannot prove a chain or a custom
		# outbound. Both directions must remain eligible for another check.
		"$jq" -e '[._dialer_proxy,._clash_dialer_proxy_raw,._dialer_proxy_identity,.v2ray_use_json,.xray_use_json,.ss_obfs] |
			all(.[];(. // "" | tostring | IN("","0")))' "$w/node" >/dev/null || return 1
	done
)

ux_manual_prepare() {
	local old="" new="" ident="" uid="" follow=false plain=false hot=""
	[ "$schema:$enable" = 2:1 ] && [ "$(rt_value ss_basic_proxy_ipv6)" != 1 ] || ux_fault SERVICE_NOT_READY
	# A legacy monitor may still have an automatic recovery policy saved.
	# Do not restart it with a different backup.
	if [ "$(rt_value ss_failover_enable)" = 1 ]; then
		grep -q '^status_alert_tick()' "$root/koolshare/scripts/ss_status_main.sh" || ux_fault TOOL_UNAVAILABLE
	fi
	ux_manual_nodes || ux_fault INVALID_CHAIN
	old="$("$jq" -er .before.id "$w/params")" && ident="$("$jq" -er .before.identity "$w/params")" &&
		uid="$("$jq" -er .before.uid "$w/params")" && new="$("$jq" -er .target.id "$w/params")" || ux_fault INVALID_REQUEST
	[ "$(rt_value fss_node_failover_backup)" = "$new" ] &&
		[ "$(rt_value fss_node_failover_identity)" = "$("$jq" -er .target.uid "$w/params")" ] || ux_fault IDENTITY_MISMATCH
	if [ "$mode" = 7 ]; then
		[ "$(rt_value ss_basic_shunt_unified)" = 1 ] &&
			[ "$(rt_value ss_basic_shunt_default_node)" = "$old" ] &&
			[ "$(rt_value ss_basic_shunt_default_node_identity)" = "$ident" ] &&
			[ -z "$(rt_value ss_basic_shunt_default_dialer_node)$(rt_value ss_basic_shunt_default_dialer_node_identity)" ] ||
			ux_fault INVALID_CHAIN
	else
		[ "$(rt_value fss_node_current)" = "$old" ] && [ "$(rt_value fss_node_current_identity)" = "$ident" ] ||
			ux_fault IDENTITY_MISMATCH
		hot="$(rt_value ss_basic_xray_node_hot_switch)" || ux_fault BASE_NOT_LOADED
		case "$hot" in ""|0) plain=true ;; 1) ;; *) ux_fault BASE_NOT_LOADED ;; esac
	fi
	if [ "$(rt_value ss_basic_block_webrtc):$(rt_value ss_basic_block_webrtc_action)" = 1:proxy ] &&
		[ -z "$(rt_value ss_basic_block_webrtc_node)$(rt_value ss_basic_block_webrtc_node_identity)" ]; then follow=true; fi
	# Plain Xray changes its primary outbound in place. sp_epoch and ux_running
	# verify fss4_rt_single (endpoint, sockets, configuration and generation)
	# on both sides of the swap. Preserve every existing rule in this mode.
	# With a routing API, rebind only the dedicated followers, never fixed rules.
	"$jq" -ceS --arg old "proxy$old" --arg new "proxy$new" --arg mode "$mode" \
		--argjson follow "$follow" --argjson plain "$plain" '
		def moves: (.ruleTag|IN("fss_default","fss_in_socks","fss_in_status_probe","fss_in_dns_udp")) or
			($follow and .ruleTag=="fss_webrtc");
		if $plain then
			select((.outbounds[0].tag // "")|IN("","proxy")) |
			(.routing.rules // []) | select(type=="array" and all(.[];.ruleTag!="fss_default"))
		else
			select([.outbounds[]|select(.tag==$old)]|length==1) |
			.routing.rules |
			select(([.[]|select(.ruleTag=="fss_default")]|length==1) and
				($mode!="7" or ([.[]|select(.ruleTag=="fss_in_socks")]|length==1)) and
				all(.[]|select(moves);.outboundTag==$old)) |
			map(if moves then .outboundTag=$new else . end)
		end
	' "$config" > "$w/manual-expected" || ux_fault BASE_NOT_LOADED
	ux_manual_sample || ux_fault SAMPLE_EXPIRED
	ux_stage fss_node_failover_backup "$old" && ux_stage fss_node_failover_identity "$uid" || ux_fault DURABILITY_UNAVAILABLE
}

ux_manual_verify() {
	if [ "$mode" != 7 ]; then
		[ "$(rt_value fss_node_current)" = "$("$jq" -er .target.id "$w/params")" ] &&
			[ "$(rt_value fss_node_current_identity)" = "$("$jq" -er .target.identity "$w/params")" ] || return 1
	fi
	ux_manual_nodes &&
		[ "$(rt_value fss_node_failover_backup)" = "$("$jq" -er .before.id "$w/params")" ] &&
		[ "$(rt_value fss_node_failover_identity)" = "$("$jq" -er .before.uid "$w/params")" ] &&
		"$jq" -ceS '.routing.rules // []' "$config" > "$w/manual-loaded" && cmp -s "$w/manual-expected" "$w/manual-loaded"
}
