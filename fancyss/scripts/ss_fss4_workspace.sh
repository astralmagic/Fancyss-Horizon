#!/bin/sh
# #275. Loaded only after the bridge has verified the WS session + envelope.
# Reuse the writer, service ownership proof and node identity checks. Browser
# input is a typed action, never a list of DBus keys or a shell command.
ux_fault() {
	fss4_br_emit_fault "$method" "$1" workspace preview 0 "${rid:-}" "" ""
	exit 0
}
ux_validate() {
	"$jq" -ce '
		def hash: type=="string" and test("^[0-9a-f]{64}\\z");
		def text: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def node: type=="object" and keys==["blob","id","identity","source","uid"] and
			(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
			(.uid|text) and (.source|text) and (.identity|text) and (.blob=="" or (.blob|hash));
		def bit: .=="0" or .=="1";
		def dest: (.target=="DIRECT" or (.target|node)) and
			(.front=="" or .front=="NONE" or (.front|node)) and
			(if .target=="DIRECT" then .front=="" else
				if (.front|type)=="object" then (.front.uid!=.target.uid and .front.id!=.target.id) else true end end);
		def order: type=="string" and length<=16384 and test("^[1-9][0-9]{0,8}(,[1-9][0-9]{0,8})*\\z");
		select(keys==["data","kind","method","v"] and .v==1 and .kind=="request") |
		.method as $m | .data |
		select(.requestId|type=="string" and test("^UX_[a-zA-Z0-9_-]{5,70}\\z")) |
		select(if $m=="workspace.query" or $m=="workspace.recover" then keys==["requestId"] else
			keys==["action","base","params","requestId","schema"] and
			(.schema==1 or .schema==2) and (.base|hash) and (.action as $a | .params |
				if $a=="preferences" then
					keys==["dragable","node_cards","noserver","qrcode","row","tablet"] and
					(.row|type=="string" and test("^(1[0-9]|2[0-7])\\z")) and (del(.row)|all(.[];bit))
				elif $a=="order" then keys==["after","before","binding"] and
					(.before|order) and (.after|order) and (.binding|hash) and .before!=.after and
					((.before|split(",")|sort)==(.after|split(",")|sort)) and
					(.before|split(",")|length==(unique|length) and length<=512)
				elif $a=="exit" then keys==["front","target"] and dest
				elif $a=="manualFailover" then keys==["before","front","sample","target"] and
					(.before|node) and (.target|node) and .front=="" and
					.before.id!=.target.id and .before.uid!=.target.uid and
					(.sample|type=="string" and test("^SP_[A-Za-z0-9_-]{8,70}\\z"))
				elif $a=="mode" then keys==["front","ingress","mode","target"] and dest and
					(.mode|IN("1","2","3","5","7")) and (.ingress|IN("2","5"))
				elif $a=="power" then keys==["enable","target"] and (.enable|bit) and
					(if .enable=="0" then .target=="" else .target=="DIRECT" or (.target|node) end)
				elif $a=="restart" then keys==[] and type=="object"
				elif $a=="ruleSchedule" or $a=="speedSchedule" then type=="object"
				elif $a=="checks" then
					type=="object" and length>0 and all(to_entries[];
						.key as $k | .value |
						if $k=="ss_basic_status_mode" then IN("serve","once","")
						elif $k=="ss_basic_interval" then IN("1","2","3","4","5")
						elif $k=="ss_failover_s5" then IN("1000","2000","3000","4000")
						elif $k=="ss_basic_furl" then IN("http://www.google.com/generate_204","http://www.gstatic.com/generate_204","http://developer.google.cn/generate_204","http://connectivitycheck.gstatic.com/generate_204","http://edge.microsoft.com/captiveportal/generate_204","http://cp.cloudflare.com","http://captive.apple.com","http://www.google.com","http://www.google.com.hk","http://www.google.com.tw")
						elif $k=="ss_basic_curl" then IN("http://www.baidu.com","http://www.sina.com","http://www.weibo.com","http://www.163.com","http://connect.rom.miui.com/generate_204","http://connectivitycheck.platform.hicloud.com/generate_204","http://wifi.vivo.com.cn/generate_204","http://www.apple.com/library/test/success.html","http://www.msftconnecttest.com/connecttest.txt")
						else false end)
				elif $a=="rule" or $a=="preset" then type=="object"
				elif $a=="schedule" or $a=="performance" or $a=="list" or $a=="device" then type=="object"
				elif $a=="family" or $a=="subDefaults" or $a=="upstreams" then type=="object"
				elif $a=="profile" then type=="object" and
					(.id|type=="string" and test("^[A-Za-z0-9_]{1,32}\\z") and .!="ids" and (endswith("_state")|not)) and
					(.op|IN("add","edit","remove","sync"))
				elif $a=="batchNodes" then type=="object" and keys==["at","rows"] and (tojson|utf8bytelength<=49152) and
					(.at|type=="string" and test("^[0-9]{13}\\z")) and
					(.rows|type=="array" and length>=1 and length<=12 and length==(unique_by(.id)|length) and
						all(.[];type=="object" and keys==["before","fields","id","identity","uid"] and
							(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and (.fields|type=="object") and
							(if .before=="" then .identity=="" and .uid=="" else
								(.before|hash) and (.identity|text) and (.uid|text) end)))
				elif $a=="localNode" or $a=="removeNode" then type=="object" and (.id|type=="string" and test("^[1-9][0-9]{0,8}\\z"))
				else false end)
			end)
	' "$w/env.raw" > "$input"
}

# Deterministic per-action projection. Keep in sync with fss4-ux-tasks.js.
ux_projection() {
	local k="" v=""
	: > "$w/projection" || return 1
	for k in $keys; do
		if [ "${1:-}" = recover ] && grep -qx "$k" "$w/touched"; then
			v="$("$jq" -er --arg k "$k" '.[]|select(.key==$k)|.before' "$w/image")" || return 1
		else
			v="$(rt_value "$k")" || return 1
		fi
		case "$v" in *'
'*) return 1 ;; esac
		printf '%s\n' "$v" >> "$w/projection" || return 1
	done
	if [ "$action" = device ]; then
		if [ "${1:-}" = recover ]; then
			ux_acl_projection > "$w/live-acl" && "$jq" -Rrs --slurpfile fields "$w/image" '
				reduce (split("\n")[]|select(length>0)) as $line
					({}; ($line|index("=")) as $i | .[$line[:$i]]=$line[$i+1:]) |
				reduce ($fields[0][]|select(.key|startswith("ss_acl_"))) as $f (.; .[$f.key]=$f.before) |
				to_entries | sort_by(.key)[] | select(.value!="") | .key+"="+.value
			' "$w/live-acl" >> "$w/projection" || return 1
		else
			ux_acl_projection >> "$w/projection" || return 1
		fi
	fi
	case "$schema:$action" in
	1:localNode|1:removeNode|1:batchNodes) ux_legacy_projection "${1:-}" >> "$w/projection" || return 1 ;;
	esac
	rt_sha < "$w/projection"
}

ux_extra_node_key() {
	case "$schema:$action" in
	1:localNode|1:removeNode|1:batchNodes) ux_legacy_key "$1" ;;
	2:batchNodes) ux_batch_key "$1" ;;
	2:localNode|2:removeNode) [ -n "$node_id" ] && [ "$1" = "fss_node_$node_id" ] ;;
	2:profile)
		[ "${profile_op:-}" = sync ] || return 1
		case "$1" in
		fss_node_order|fss_node_next_id|fss_node_catalog_ts|fss_node_config_ts) return 0 ;;
		fss_node_[1-9]*) case "${1#fss_node_}" in *[!0-9]*) return 1 ;; esac; [ "${#1}" -le 18 ] ;;
		*) return 1 ;;
		esac ;;
	*) return 1 ;;
	esac
}

ux_stage() {
	# Only the fixed keys selected below can be staged. Preserve empty vs
	# absent on rollback. Numbered copies stay inside the private work dir.
	local k="$1" prior="" exists=false
	case " $keys " in
	*" $k "*) ;;
	*) ux_extra_node_key "$k" || return 1 ;;
	esac
	prior="$(rt_value "$k")" || return 1
	if [ -n "$prior" ] || fss4_br_dbus_key_exists "$k"; then exists=true; fi
	[ "$prior" != "$2" ] || return 0
	printf '%s' "$prior" > "$w/prior" && printf '%s' "$2" > "$w/candidate" || return 1
	"$jq" -cn --arg key "$k" --rawfile before "$w/prior" --rawfile after "$w/candidate" --argjson exists "$exists" \
		'{key:$key,before:$before,after:$after,exists:$exists}' >> "$w/changes" || return 1
}

ux_schema() {
	case "$(rt_value fss_data_schema)" in
	2) [ "$schema" = 2 ] ;;
	1|"") [ "$schema" = 1 ] ;;
	*) return 1 ;;
	esac
}
ux_nodes() {
	local id="" blob="" identity="" hash="" order=""
	order="$(rt_value fss_node_order)" || return 1
	[ "$schema" = 2 ] && [ "$order" = "$("$jq" -r .params.before "$input")" ] || return 1
	: > "$w/node-hashes" || return 1
	for id in $(printf '%s' "$order" | tr ',' ' '); do
		blob="$(rt_value "fss_node_$id")" || return 1
		[ -n "$blob" ] || return 1
		identity="$(printf '%s' "$blob" | "$jq" -Rejr --arg id "$id" '@base64d|fromjson|
			select((._schema|tostring)=="2" and (._id|tostring)==$id) |
			(._uid // ._identity // .identity)|select(type=="string" and length>0 and (test("[[:cntrl:]]")|not))')" || return 1
		hash="$(rt_hash "$blob")" || return 1
		printf '%s\n' "$hash" >> "$w/node-hashes" || return 1
	done
	[ "$(rt_hash "$(awk 'NR>1{printf ","}{printf "%s",$0}' "$w/node-hashes")")" = "$("$jq" -r .params.binding "$input")" ]
}

ux_target() {
	local id="" role="" node_input="$input" target_mode="" single=""
	"$jq" -ce .params "$input" > "$w/params" || return 1
	input="$w/params"
	case "$action" in
	mode) target_mode="$("$jq" -er .mode "$input")" || return 1 ;;
	exit|power) target_mode="$(rt_value ss_basic_mode)" || return 1 ;;
	esac
	case "$target_mode" in 1|2|3|5) single="$edition" ;; esac
	for role in target front; do
		id="$("$jq" -r ".$role | if type==\"object\" then .id else empty end" "$input")"
		[ -n "$id" ] || continue
		rt_node "$id" "$role" "$single" || return 1
	done
	input="$node_input"
}

ux_configure() {
	local k="" current="" front="" ident="" fn="" target="" fid="" ingress="" rule_data=""
	: > "$w/changes" || return 1
	reload=no
	case "$action" in
	upstreams) ux_upstreams_prepare; return $? ;;
	profile)
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_profiles.sh" || return 1
		ux_profile_prepare
		return $? ;;
	schedule|performance|subDefaults|ruleSchedule|speedSchedule)
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_schedule.sh" || return 1
		if [ "$action" = speedSchedule ]; then ux_speed_schedule; return $?; fi
		if [ "$action" = ruleSchedule ]; then ux_rule_schedule; return $?; fi
		if [ "$action" = subDefaults ]; then ux_sub_defaults; return $?; fi
		[ "$action" != schedule ] || cron_job=ss_reboot
		ux_schedule_prepare
		return $? ;;
	batchNodes)
		if [ "$schema" = 1 ]; then ux_legacy_batch; else ux_batch_prepare; fi
		return $? ;;
	localNode|removeNode)
		if [ "$action" = removeNode ]; then ux_local_remove_prepare; return $?; fi
		ux_local_prepare
		return $? ;;
	checks)
		for k in $keys; do
			"$jq" -e --arg k "$k" '.params|has($k)' "$input" >/dev/null || continue
			target="$("$jq" -er --arg k "$k" '.params[$k]' "$input")" || return 1
			ux_stage "$k" "$target" || return 1
		done
		return 0 ;;
	preferences)
		for k in $keys; do
			ux_stage "$k" "$("$jq" -er ".params.${k#ss_basic_}" "$input")" || return 1
		done
		return 0 ;;
	order)
		ux_nodes || ux_fault IDENTITY_MISMATCH
		ux_stage fss_node_order "$("$jq" -er .params.after "$input")"
		return $? ;;
	esac
	mode="$(rt_value ss_basic_mode)"
	enable="$(rt_value ss_basic_enable)"
	case "$enable" in 1) reload=yes ;; 0|"") enable=0 ;; *) return 1 ;; esac
	case "$action" in
	device|list) ux_devices_prepare; return $? ;;
	family) ux_family_prepare; return $? ;;
	esac
	case "$action" in
	rule|preset)
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_edit.sh" || return 1
		ux_rule_prepare
		return $? ;;
	esac
	[ -f "$service" ] && [ ! -L "$service" ] || ux_fault TOOL_UNAVAILABLE
	if [ "$action" = restart ]; then
		[ "$enable" = 1 ] || ux_fault SERVICE_NOT_READY
		return 0
	fi
	if [ "$action" = power ]; then
		next_enable="$("$jq" -r .params.enable "$input")"
		[ "$next_enable" != "$enable" ] || ux_fault REPLAN
		ux_stage ss_basic_enable "$next_enable" || return 1
		reload=yes
		[ "$next_enable" = 1 ] || return 0
	fi
	ux_target || ux_fault IDENTITY_MISMATCH
	[ "$action" != manualFailover ] || ux_manual_prepare
	target="$("$jq" -r '.params.target|if type=="object" then .id else . end' "$input")"
	ident="$("$jq" -r '.params.target|if type=="object" then .identity else "" end' "$input")"
	front="$("$jq" -r '.params.front|if type=="object" then .id else . // "" end' "$input")"
	fid="$("$jq" -r '.params.front|if type=="object" then .identity else "" end' "$input")"
	if [ "$action" = mode ]; then
		mode="$("$jq" -r .params.mode "$input")"
		ux_stage ss_basic_mode "$mode" || return 1
		if [ "$mode" = 7 ]; then
			ingress="$("$jq" -r .params.ingress "$input")"
			ux_stage ss_basic_shunt_ingress_mode "$ingress" || return 1
		fi
	fi
	case "$mode" in 1|2|3|5|7) ;; *) return 1 ;; esac
	if [ "$target" != DIRECT ]; then
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_edit.sh" || return 1
		if [ "$mode" = 7 ] && [ "$action" = power ] && [ "$(rt_value ss_basic_shunt_unified)" = 1 ]; then
			front="$(rt_value ss_basic_shunt_default_dialer_node)"
			fid="$(rt_value ss_basic_shunt_default_dialer_node_identity)"
		fi
		if [ "$mode" != 7 ] && "$jq" -e '.type|IN("1","6","7","9")' "$w/target" >/dev/null; then
			[ -z "$front" ] || ux_fault INVALID_CHAIN
			if [ "$schema" = 2 ]; then
				"$jq" -e '[._dialer_proxy,._dialer_proxy_identity,._clash_dialer_proxy_raw,._dialer_proxy_unresolved] |
					all(.[]; (. // ""|tostring|IN("","0")))' "$w/node" >/dev/null || ux_fault INVALID_CHAIN
			else
				[ -z "$(rt_value "ssconf_basic__dialer_proxy_$target")" ] || ux_fault INVALID_CHAIN
			fi
		else
			ux_rule_chain "$target" "$ident" "$front" "$fid" || ux_fault INVALID_CHAIN
		fi
	fi
	if [ "$action" = power ]; then
		if [ "$mode" = 7 ] && [ "$(rt_value ss_basic_shunt_unified)" = 1 ]; then
			current="$(rt_value ss_basic_shunt_default_node)"
			fn="$(rt_value ss_basic_shunt_default_node_identity)"
		elif [ "$schema" = 2 ]; then
			current="$(rt_value fss_node_current)"
			fn="$(rt_value fss_node_current_identity)"
			[ -n "$fn" ] || fn="$(rt_value fss_current_node_identity)"
		else current="$(rt_value ssconf_basic_node)"; fi
		[ "$target" = "$current" ] && { [ -z "$fn" ] || [ "$fn" = "$ident" ]; } || ux_fault IDENTITY_MISMATCH
	elif [ "$mode" = 7 ]; then
		# An older runtime ignores the unification flag. Never acknowledge
		# migration on such a package, even if the service is currently off.
		[ -f "$root/koolshare/scripts/ss_node_shunt.sh" ] &&
			grep -q '^fss_shunt_unified_identity_matches()' "$root/koolshare/scripts/ss_node_shunt.sh" ||
			ux_fault TOOL_UNAVAILABLE
		ux_stage ss_basic_shunt_default_node "$target" &&
			ux_stage ss_basic_shunt_default_node_identity "$ident" &&
			ux_stage ss_basic_shunt_default_dialer_node "$front" &&
			ux_stage ss_basic_shunt_default_dialer_node_identity "$fid" &&
			ux_stage ss_basic_shunt_unified 1 || return 1
	else
		[ "$target" != DIRECT ] && [ -z "$front" ] || return 1
		ux_stage ssconf_basic_node "$target" || return 1
		if [ "$schema" = 2 ]; then
			ux_stage fss_node_current "$target" && ux_stage fss_node_current_identity "$ident" || return 1
		fi
	fi
	if [ "$mode" = 7 ]; then
		rule_data="$(rt_value ss_basic_shunt_rules)" || return 1
		# DIRECT needs a concrete IPv4 rule target for ss_base initialization.
		printf '%s' "$rule_data" | "$jq" -Re --arg target "$target" '
			@base64d | fromjson | type=="array" and any(.[];
				(.enabled|tostring|IN("0","false")|not) and (.id|type=="string" and length>0) and
				($target!="DIRECT" or (.target_node_id|tostring|test("^[1-9][0-9]{0,8}\\z"))))
		' >/dev/null || ux_fault EMPTY_RULES
	fi
	return 0
}

ux_receipt() {
	"$jq" -cn --arg requestId "$rid" --arg state "$1" --arg owner "$sess_op" --arg digest "$digest" \
		--arg action "$action" --arg schema "$schema" --arg savedHash "$saved" --arg journal "$journal" \
		--arg nodeId "${node_id:-}" --arg nodeHash "${node_hash:-}" --arg profileId "${profile_id:-}" \
		'{requestId:$requestId,state:$state,owner:$owner,digest:$digest,journal:$journal,action:$action,schema:($schema|tonumber),savedHash:$savedHash} +
		(if $action=="localNode" then {nodeId:$nodeId,nodeHash:$nodeHash}
		 elif $action=="removeNode" then {nodeId:$nodeId}
		 elif $action=="batchNodes" then {nodeHash:$nodeHash}
		 elif $action=="profile" then {profileId:$profileId} + (if $nodeHash!="" then {nodeHash:$nodeHash} else {} end)
		 else {} end)' \
		> "$w/result" && fss4_br_atomic_copy_json "${2:-$task}" "$w/result"
}
ux_reply() {
	local orphan=false
	if [ "$method" = workspace.query ] && fss4_br_probe_lock_free "$lock" &&
		{ "$jq" -e '.state=="running"' "$task" >/dev/null ||
			{ [ -f "$active" ] && [ ! -L "$active" ] && "$jq" -e --arg id "$rid" '.requestId==$id' "$active" >/dev/null; }; }; then
		orphan=true
	fi
	"$jq" -ce --arg m "$method" --arg op "$sess_op" --arg rid "$rid" --argjson orphan "$orphan" '
		select(.owner==$op and .requestId==$rid and (.state|IN("running","saved","applied","restored","protected"))) |
		if $orphan then .state="protected" else . end |
		{v:1,method:$m,kind:"response",data:({requestId,state,action,schema,savedHash} +
			(if .action=="localNode" then {nodeId,nodeHash} elif .action=="removeNode" then {nodeId}
			elif .action=="batchNodes" then {nodeHash}
			elif .action=="profile" then {profileId} + (if .nodeHash then {nodeHash} else {} end)
			else {} end))}
	' "$task" || ux_fault UNKNOWN
}

ux_routes_digest() {
	"$jq" -ceS '.routing.rules|map([(.ruleTag // ""),.outboundTag])' "$config" > "$w/tags" && rt_sha < "$w/tags"
}
ux_running() {
	local owner="" tag="" internal="" front="" id="" mode="" evidence="" routes="" dns_proof="" dns_plan=""
	if [ "$(rt_value ss_basic_enable)" != 1 ]; then
		[ "$action" != upstreams ] || return 1
		[ "$(rt_value ss_basic_status)" != 1 ] && awk '
			$4=="0A" && $2 ~ /:(2765|5BA0|0D05)$/ {bad=1} END {exit bad?1:0}
		' "$root/proc/net/tcp" "$root/proc/net/tcp6"
		return $?
	fi
	[ "$(rt_value ss_basic_status)" = 1 ] || return 1
	mode="$(rt_value ss_basic_mode)" || return 1
	case "$mode" in
	7)
		owner="$(fss4_rt_owner)" && [ -n "$owner" ] || return 1
		fss4_rt_compare "$jq" > "$w/live" && "$jq" -e '.order=="matched"' "$w/live" >/dev/null || return 1
		routes="$(ux_routes_digest)" || return 1 ;;
	1|2|3|5)
		evidence="$(fss4_rt_single)" || return 1
		owner="${evidence% *}"; routes="${evidence#* }" ;;
	*) return 1 ;;
	esac
	dns_plan="$(rt_value ss_basic_dns_plan)" || return 1
	if [ "$action" = upstreams ]; then
		dns_proof="$(fss4_rt_upstream "$dns_plan")" || return 1
	fi
	fss4_br_verify_dns_3stage "$dns_plan" || return 1
	if [ "$mode" = 7 ]; then
		[ "$(fss4_rt_owner)" = "$owner" ] || return 1
	else
		[ "$(fss4_rt_single)" = "$evidence" ] || return 1
	fi
	if [ "$action" = upstreams ]; then
		[ -n "$dns_proof" ] && [ "$(fss4_rt_upstream "$dns_plan")" = "$dns_proof" ] || return 1
		# DNS must change generation. An explicitly reused Xray must retain
		# its verified routing, and rollback also binds the DNS fingerprint.
		if [ "$1" = apply ]; then
			if [ "$owner" = "${old_owner%:*}" ]; then
				[ "$(rt_value ss_basic_fp_reuse_xray)" = 1 ] && [ "$routes" = "${old_routes%:*}" ] || return 1
			fi
			[ "${dns_proof% *}" != "${old_owner##*:}" ] &&
				[ "${dns_proof#* }" != "${old_routes##*:}" ] || return 1
		fi
		owner="$owner:${dns_proof% *}"
		routes="$routes:${dns_proof#* }"
	fi
	if [ "$1" = before ]; then
		old_routes="$routes"
		old_owner="$owner"
		case "$action" in device|list) ux_devices_snapshot before || return 1 ;; esac
		[ "$action" != family ] || ux_family_snapshot before || return 1
		return 0
	fi
	if [ "$1" = restore ]; then
		[ -n "$old_routes" ] && [ "$routes" = "$old_routes" ] || return 1
		case "$action" in device|list) ux_devices_snapshot restore || return 1 ;; esac
		[ "$action" != family ] || ux_family_snapshot restore || return 1
		return 0
	fi
	[ "$owner" != "$old_owner" ] || return 1
	if [ "$mode" = 7 ] && [ "$(rt_value ss_basic_shunt_unified)" = 1 ]; then
		id="$(rt_value ss_basic_shunt_default_node)"
		front="$(rt_value ss_basic_shunt_default_dialer_node)"
		case "$id" in
		DIRECT) tag=direct; internal=reject ;;
		""|*[!0-9]*|0*) return 1 ;;
		*) tag="proxy$id"
			case "$front" in
			"") ;;
			NONE|none) tag="${tag}_d0" ;;
			*[!0-9]*|0*) return 1 ;;
			*) tag="${tag}_d$front" ;;
			esac
			internal="$tag" ;;
		esac
		"$jq" -e --arg out "$tag" --arg via "$internal" '
			.routing.rules as $r |
			([$r[]|select(.ruleTag=="fss_default")|.outboundTag]==[$out]) and
			([$r[]|select(.ruleTag=="fss_in_socks")|.outboundTag]==[$via]) and
			([$r[]|select(.ruleTag=="fss_in_status_probe" or .ruleTag=="fss_in_dns_udp")]|all(.outboundTag==$via)) and
			([.outbounds[]|select(.tag==$out)]|length==1) and ([.outbounds[]|select(.tag==$via)]|length==1)
		' "$config" >/dev/null || return 1
	fi
	case "$action" in
	exit|mode|power) ux_target || return 1 ;;
	manualFailover) ux_target && ux_manual_verify || return 1 ;;
	ruleUpdate) [ -n "$old_routes" ] && [ "$routes" = "$old_routes" ] || return 1 ;;
	rule|preset) ux_rule_verify || return 1 ;;
	device|list) ux_devices_verify || return 1 ;;
	family) ux_family_verify || return 1 ;;
	esac
	return 0
}
ux_service() {
	local verb=restart
	[ "$(rt_value ss_basic_enable)" = 1 ] || verb=stop
	/bin/sh "$service" "$verb" 9>&- </dev/null >/dev/null 2>&1 && ux_running "$1"
}

# dbus save imports exported names matching its prefix. Use an empty child
# environment and exactly one validated key. No node bytes in process arguments.
# Unsupported firmware must fail readback, never retry via dbus set.
ux_write() {
	if ux_extra_node_key "$1" ||
		{ [ "$action" = profile ] && { [ "$1" = "ss_subprof_$profile_id" ] || [ "$1" = "ss_subprof_${profile_id}_state" ]; }; }; then
		if [ -z "$2" ] && [ "${3:-}" != restore ] &&
			{ [ "$action" = removeNode ] || [ "${profile_op:-}" = remove ] || [ "$schema:$action" = 1:localNode ]; }; then
			dbus remove "$1" >/dev/null 2>&1 && ! fss4_br_dbus_key_exists "$1"
			return $?
		fi
		printf '%s\n' "$2" | env -i PATH="$PATH" /bin/sh -c '
			IFS= read -r value && export "$1=$value" && exec dbus save "$1"
		' fss4-node "$1" 9>&- >/dev/null 2>&1
	else
		dbus set "$1=$2" >/dev/null 2>&1
	fi
}
ux_apply_fields() {
	local key="" before="" after=""
	while IFS= read -r key; do
		before="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.before' "$w/image")" || return 1
		after="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.after' "$w/image")" || return 1
		[ "$(rt_value "$key")" = "$before" ] && ! fss4_br_legacy_busy || return 1
		printf '%s\n' "$key" >> "$w/touched" || return 1
		ux_write "$key" "$after" && [ "$(rt_value "$key")" = "$after" ] || return 1
		if [ "$action" = localNode ] && [ "$key" = "fss_node_$node_id" ]; then
			node_hash="$(rt_hash "$after")" || return 1
		fi
	done < "$w/fields"
}
ux_restore() {
	local key="" now="" before="" after=""
	fss4_br_legacy_busy && return 1
	awk '{a[NR]=$0} END{for(i=NR;i>0;i--) print a[i]}' "$w/touched" > "$w/reverse" || return 1
	while IFS= read -r key; do
		before="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.before' "$w/image")" || return 1
		after="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.after' "$w/image")" || return 1
		now="$(rt_value "$key")" || return 1
		[ "$now" = "$before" ] || [ "$now" = "$after" ] || return 1
		if [ "$now" = "$before" ] && [ -n "$before" ]; then continue; fi
		if "$jq" -e --arg k "$key" '.[]|select(.key==$k)|.exists' "$w/image" >/dev/null; then
			ux_write "$key" "$before" restore || return 1
		else
			dbus remove "$key" >/dev/null 2>&1 || return 1
			! fss4_br_dbus_key_exists "$key" || return 1
		fi
		[ "$(rt_value "$key")" = "$before" ] || return 1
	done < "$w/reverse"
	[ -z "$cron_job" ] || ux_schedule_apply restore || return 1
	[ "$reload" = no ] || ux_service restore || return 1
	[ "$(ux_projection)" = "$base" ] && ux_schema
}
# Profile metadata alone cannot attest a multi-row sync. Verify all staged
# node fields against one fresh snapshot and bind the receipt to that list.
ux_sync_readback() {
	if [ "$schema:$action" = 1:batchNodes ]; then ux_legacy_batch_readback; return $?; fi
	dbus list fss_node_ > "$w/sync-live" 2>/dev/null &&
		"$jq" -Rnej --slurpfile image "$w/image" '
			[inputs|select(test("^fss_node_([1-9][0-9]*|order|next_id|catalog_ts|config_ts)="))
			  | index("=") as $i | {key:.[:$i], value:.[($i+1):]}] |
			select(length==(unique_by(.key)|length)) | from_entries as $live |
			select(all($image[0][]|select(.key|startswith("fss_node_")); .after==$live[.key])) |
			$live | to_entries | sort_by(.key) | map(.key+"="+.value+"\n") | join("")
		' "$w/sync-live" > "$w/sync-proof" && node_hash="$(rt_sha < "$w/sync-proof")" && [ -n "$node_hash" ]
}
ux_apply() {
	local key="" state=protected
	[ -f "$w/old-devices" ] || : > "$w/old-devices" || ux_fault DURABILITY_UNAVAILABLE
	[ -f "$w/family-before" ] || : > "$w/family-before" || ux_fault DURABILITY_UNAVAILABLE
	"$jq" -rs 'map(.key)|.[]' "$w/changes" > "$w/fields" &&
		"$jq" -cs . "$w/changes" > "$w/image" &&
		"$jq" -cn --arg requestId "$rid" --arg base "$base" --arg routes "$old_routes" --slurpfile fields "$w/image" \
			--arg boot "$boot_id" --arg op "$profile_op" --arg job "$cron_job" --arg reload "$reload" \
			--rawfile cron "$w/schedule.before" --rawfile next "$w/schedule.after" \
			--rawfile device "$w/old-devices" --rawfile family "$w/family-before" \
			'{requestId:$requestId,base:$base,boot:$boot,routes:$routes,fields:$fields[0],cron:$cron,
			  next:$next,job:$job,op:$op,reload:$reload,device:$device,family:$family}' > "$w/backup" &&
		fss4_br_atomic_copy_json "$backup" "$w/backup" &&
		cmp -s "$backup" "$w/backup" && journal="$(rt_sha < "$backup")" && [ -n "$journal" ] &&
		: > "$w/touched" || ux_fault DURABILITY_UNAVAILABLE
	[ "$(ux_projection)" = "$base" ] && ux_schema || ux_fault STALE_RULES
	fss4_br_legacy_busy && ux_fault BUSY
	[ "$action" != manualFailover ] || ux_manual_sample || ux_fault SAMPLE_EXPIRED
	# The active marker is itself a private running receipt. If interrupted
	# before the indexed copy, the original request can still be recovered.
	ux_receipt running "$active" && fss4_br_atomic_copy_json "$task" "$active" || {
		fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""
		return 0
	}
	trap '' HUP PIPE
	if ux_apply_fields && saved="$(ux_projection)" && [ -n "$saved" ] &&
		{ [ "$schema:$action" != 2:localNode ] || { [ -n "$node_hash" ] && [ "$(rt_hash "$(rt_value "fss_node_$node_id")")" = "$node_hash" ]; }; } &&
		{ [ "$schema:$action" != 2:removeNode ] || ! fss4_br_dbus_key_exists "fss_node_$node_id"; } &&
		{ [ -z "$cron_job" ] || ux_schedule_apply apply; } &&
		{ [ "$reload" = no ] || ux_service apply; } &&
		{ { [ "$profile_op" != sync ] && [ "$action" != batchNodes ]; } || ux_sync_readback; } &&
		ux_schema && [ "$(ux_projection)" = "$saved" ] &&
		{ [ -z "$ux_grant" ] || ux_profile_publish_grant; }; then
		state=saved
		[ "$reload" = no ] || state=applied
	elif ux_restore; then
		state=restored; saved="$base"
	else
		fss4_br_set_guard_and_verify active "$rid" WORKSPACE_FAILED "$w/guard-state"
	fi
	if ux_receipt "$state"; then
		[ "$state" = protected ] || { rm -f "$active" && fss4_br_sync_path "$txn"; } || {
			fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""
			return 0
		}
		ux_reply
	else
		fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""
	fi
}

# Recovery accepts the original request ID only. Nothing supplied by the
# caller selects DBus keys, saved values, jobs, commands or snapshot paths.
ux_recovery_load() {
	local file="" marker="$w/marker"
	if [ ! -e "$active" ] && [ ! -L "$active" ]; then
		[ -f "$task" ] || ux_fault NOT_FOUND
		ux_reply; exit 0
	fi
	for file in "$active" "$backup"; do
		[ -f "$file" ] && [ ! -L "$file" ] && [ "$(fss4_stat_mode "$file")" = 600 ] || return 1
	done
	cp "$active" "$marker" && cp "$backup" "$w/backup" && rt_valid_json "$marker" && rt_valid_json "$w/backup" || return 1
	journal="$(rt_sha < "$w/backup")" && [ -n "$journal" ] || return 1
	"$jq" -e --arg rid "$rid" --arg op "$sess_op" --arg hash "$journal" '
		.requestId==$rid and .owner==$op and .journal==$hash and .state=="running" and
		(.schema==1 or .schema==2) and (.digest|test("^[0-9a-f]{64}\\z"))' "$marker" >/dev/null || return 1
	recovering=running
	if [ -e "$task" ]; then
		[ -f "$task" ] && [ ! -L "$task" ] && rt_valid_json "$task" || return 1
		recovering="$("$jq" -er --slurpfile marker "$marker" '
			select(del(.savedHash,.state,.nodeHash)==($marker[0]|del(.savedHash,.state,.nodeHash))) |
			.state|select(IN("running","protected","saved","applied","restored"))' "$task")" || return 1
	fi
	# Never clear another writer's protection or reconcile it as our own.
	for file in "$txn/restore.active" "$txn/core-update.active" "$txn/retarget.active" "$txn/rule-update.active" "$txn/inflight.json"; do
		[ ! -e "$file" ] && [ ! -L "$file" ] || return 1
	done
	[ ! -L "$guard" ] || return 1
	if [ -e "$guard" ]; then
		[ -f "$guard" ] && rt_valid_json "$guard" && "$jq" -e --arg rid "$rid" '
			.schema==1 and .requestId==$rid and .reason=="WORKSPACE_FAILED" and .state=="active"
		' "$guard" >/dev/null && cp "$guard" "$w/own-guard" || return 1
	fi
	"$jq" -e --arg rid "$rid" '
		.requestId==$rid and (.base|test("^[0-9a-f]{64}\\z")) and (.reload|IN("yes","no")) and
		(.fields|type=="array" and length==(unique_by(.key)|length) and all(.[];
			(.key|test("^[A-Za-z0-9_]+\\z")) and (.exists|type=="boolean") and
			(.before|type=="string") and (.after|type=="string") and .before!=.after))
	' "$w/backup" >/dev/null || return 1
	digest="$("$jq" -er .digest "$marker")" && schema="$("$jq" -er .schema "$marker")" &&
		action="$("$jq" -er .action "$marker")" && base="$("$jq" -er .base "$w/backup")" &&
		reload="$("$jq" -er .reload "$w/backup")" && old_routes="$("$jq" -er .routes "$w/backup")" &&
		cron_job="$("$jq" -er .job "$w/backup")" || return 1
	"$jq" -ce --slurpfile m "$marker" '
		{params:{id:($m[0].nodeId // $m[0].profileId // ""),op:.op}}' "$w/backup" > "$input" &&
		"$jq" -ce .fields "$w/backup" > "$w/image" &&
		"$jq" -r '.[].key' "$w/image" > "$w/touched" &&
		"$jq" -jr .device "$w/backup" > "$w/old-devices" &&
		"$jq" -jr .family "$w/backup" > "$w/family-before" &&
		"$jq" -jr .cron "$w/backup" > "$w/schedule.before" &&
		"$jq" -jr .next "$w/backup" > "$w/schedule.after"
}

ux_recovery_check() {
	local key="" now="" current=""
	[ "$action" != list ] || ux_lists_recover || return 1
	[ "$schema:$action" != 1:batchNodes ] || ux_legacy_batch_recover || return 1
	if [ "$action" = profile ]; then
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_profiles.sh" || return 1
		# Hold the subscription lock across preflight and compensation.
		local method=workspace.confirm
		ux_profile_guard "$profile_id" || return 1
	fi
	# Preflight the entire image before the first compensating write. A third
	# value, changed untouched field or unexpected cron line needs manual repair.
	while IFS= read -r key; do
		case " $keys " in
		*" $key "*) ;;
		*) case "$action:$key" in
			device:ss_acl_*) ;;
			*) ux_extra_node_key "$key" || return 1 ;;
			esac ;;
		esac
		now="$(rt_value "$key")" && printf '%s' "$now" > "$w/current" &&
			"$jq" -e --arg key "$key" --rawfile v "$w/current" --arg state "$recovering" '
				.[]|select(.key==$key) |
				if $state=="applied" or $state=="saved" then .after==$v
				elif $state=="restored" then .before==$v
				else .before==$v or .after==$v end
			' "$w/image" >/dev/null || return 1
	done < "$w/touched"
	[ "$(ux_projection recover)" = "$base" ] || return 1
	if [ -n "$cron_job" ]; then
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_schedule.sh" || return 1
		ux_schedule_read "$w/schedule.recovery" || return 1
		case "$recovering" in
		saved|applied) cmp -s "$w/schedule.after" "$w/schedule.recovery" || return 1 ;;
		restored) cmp -s "$w/schedule.before" "$w/schedule.recovery" || return 1 ;;
		*) cmp -s "$w/schedule.before" "$w/schedule.recovery" ||
			cmp -s "$w/schedule.after" "$w/schedule.recovery" || return 1 ;;
		esac
		: > "$w/schedule.touched" || return 1
	fi
	! fss4_br_legacy_busy
}

ux_recovery_finish() {
	ux_recovery_check || ux_fault PROTECTED
	trap '' HUP PIPE
	case "$recovering" in
	running|protected)
		if ! ux_restore; then
			ux_receipt protected || { fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""; exit 0; }
			ux_reply; exit 0
		fi
		saved="$base"
		ux_receipt restored || { fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""; exit 0; } ;;
	*)
		# A crash after the terminal receipt must never undo a successful commit.
		[ "$(ux_projection)" = "$("$jq" -er .savedHash "$task")" ] || ux_fault PROTECTED
		case "$recovering:$reload" in
			applied:yes) ux_running before || ux_fault PROTECTED ;;
			restored:yes) ux_running restore || ux_fault PROTECTED ;;
		esac ;;
	esac
	if [ -f "$w/own-guard" ]; then
		cmp -s "$w/own-guard" "$guard" && rm -f "$guard" || ux_fault PROTECTED
	fi
	[ ! -e "$guard" ] && [ ! -L "$guard" ] && cmp -s "$active" "$w/marker" &&
		rm -f "$active" && fss4_br_sync_path "$txn" || ux_fault PROTECTED
	ux_reply; exit 0
}

fss4_workspace() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; input="$w/workspace"
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || ux_fault TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || ux_fault TOOL_UNAVAILABLE
	service="$root/koolshare/ss/ssconfig.sh"; config="$root/koolshare/ss/xray.json"
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	rid="$("$jq" -r '.data.requestId|select(type=="string" and test("^UX_[a-zA-Z0-9_-]{5,70}\\z"))' "$w/env.raw" 2>/dev/null)"
	ux_validate || ux_fault INVALID_REQUEST
	rid="$("$jq" -er .requestId "$input")" || ux_fault INVALID_REQUEST
	hash="$(fss4_br_id_key "$rid")" || ux_fault TOOL_UNAVAILABLE
	task="$txn/recovery/ux-$hash.receipt"
	active="$txn/workspace.active"; backup="$txn/recovery/workspace.json"; guard="$txn/guard.json"
	fss4_br_check_dir_path "$txn/recovery" 0 && [ ! -L "$task" ] || ux_fault DURABILITY_UNAVAILABLE
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || ux_fault TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || ux_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && [ ! -L "$lock" ] && ! fss4_path_has_symlink "$lock" || ux_fault DURABILITY_UNAVAILABLE
	if [ "$method" = workspace.query ]; then
		if [ ! -f "$task" ]; then
			[ -f "$active" ] && [ ! -L "$active" ] &&
				"$jq" -e --arg id "$rid" --arg op "$sess_op" '.requestId==$id and .owner==$op' "$active" >/dev/null || ux_fault NOT_FOUND
			task="$active"
		fi
		ux_reply; exit 0
	fi
	exec 9>>"$lock" || ux_fault BUSY
	"$FSS4_BR_FLOCK" -n 9 || ux_fault BUSY
	FSS4_BR_TXN_ROOT="$txn"
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] || ux_fault UNAUTHORIZED
	saved=""; old_routes=""; old_owner=""; node_id=""; node_hash=""; journal=""
	cron_job=""; profile_id=""; profile_op=""; recovering=""; ux_grant=""
	if [ "$method" = workspace.recover ]; then
		ux_recovery_load || ux_fault PROTECTED
	else
		digest="$("$jq" -cS . "$input" | rt_sha)" || ux_fault TOOL_UNAVAILABLE
		if [ -f "$task" ]; then
			[ "$method" = workspace.confirm ] && [ "$("$jq" -r .digest "$task")" = "$digest" ] || ux_fault CONFLICT
			ux_reply; exit 0
		fi
		fss4_br_guard_blocks "$txn" && ux_fault PROTECTED
		schema="$("$jq" -er .schema "$input")"; action="$("$jq" -er .action "$input")"
		base="$("$jq" -er .base "$input")"
	fi
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] || ux_fault BUSY
	fss4_br_find_blocker "$txn" >/dev/null && ux_fault BUSY
	fss4_br_legacy_busy && ux_fault BUSY
	fss4_br_check_free_space "$txn" || ux_fault DURABILITY_UNAVAILABLE
	ux_schema || ux_fault STALE_RULES
	edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$root/koolshare/webs/Module_shadowsocks.asp")"
	case "$edition" in full|lite) ;; *) ux_fault TOOL_UNAVAILABLE ;; esac
	case "$action" in
	preferences) keys="ss_basic_row ss_basic_node_cards ss_basic_noserver ss_basic_qrcode ss_basic_tablet ss_basic_dragable" ;;
	order) keys=fss_node_order ;;
	speedSchedule) keys="ss_basic_lt_cru_opts ss_basic_lt_cru_time ss_basic_latency_val ss_basic_enable" ;;
	ruleSchedule) keys="ss_basic_rule_update ss_basic_rule_update_time ss_basic_gfwlist_update ss_basic_chnlist_update ss_basic_chnroute_update ss_basic_enable" ;;
	upstreams)
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_upstreams.sh" || ux_fault TOOL_UNAVAILABLE
		keys="$(ux_upstreams_keys)" && [ -n "$keys" ] || ux_fault TOOL_UNAVAILABLE ;;
	profile)
		profile_id="$("$jq" -er .params.id "$input")" || ux_fault INVALID_REQUEST
		profile_op="$("$jq" -er .params.op "$input")" || ux_fault INVALID_REQUEST
		keys="ss_subprof_ids ss_subprof_$profile_id ss_subprof_${profile_id}_state" ;;
	subDefaults) keys="ssr_subscribe_mode ss_basic_hy2_up_speed ss_basic_hy2_dl_speed ss_basic_hy2_tfo_switch ss_basic_hy2_cg_opt ss_basic_sub_ai ss_basic_sub_node_log ss_basic_sub_keep_info_node ss_basic_online_links_proxy ss_basic_online_ua ss_basic_exclude ss_basic_include ss_adv_sub ss_basic_node_update ss_basic_node_update_day ss_basic_node_update_hr ss_subprof_ids" ;;
	checks) keys="ss_basic_status_mode ss_basic_interval ss_failover_s5 ss_basic_furl ss_basic_curl" ;;
	schedule) keys="ss_reboot_check ss_basic_week ss_basic_day ss_basic_inter_min ss_basic_inter_hour ss_basic_inter_day ss_basic_inter_pre ss_basic_custom ss_basic_time_hour ss_basic_time_min ss_basic_enable" ;;
	performance) keys="ss_basic_mcore ss_basic_tfo ss_basic_shunt_hot_reload ss_basic_xray_node_hot_switch ss_basic_nonetcheck ss_basic_nochnipcheck ss_basic_nofrnipcheck ss_basic_noruncheck ss_basic_mode ss_basic_shunt_unified" ;;
	batchNodes|localNode|removeNode)
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_local_node.sh" || ux_fault TOOL_UNAVAILABLE
		keys="fss_node_catalog_ts fss_node_config_ts"
		[ "$schema" != 2 ] || keys="fss_node_order fss_node_next_id $keys"
		[ "$action" = batchNodes ] || node_id="$("$jq" -er .params.id "$input")" || ux_fault INVALID_REQUEST ;;
	*)
		keys="ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node"
		[ "$schema" != 2 ] || keys="$keys fss_node_current fss_node_current_identity fss_node_order"
		case "$action" in rule|preset) keys="$keys ss_basic_shunt_rule_ts" ;; esac
		case "$action" in
		manualFailover)
			[ "$schema" = 2 ] || ux_fault INVALID_REQUEST
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_manual_failover.sh" || ux_fault TOOL_UNAVAILABLE
			keys="$keys fss_node_failover_backup fss_node_failover_identity ss_failover_enable ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity" ;;
		device|list|family)
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_devices.sh" || ux_fault TOOL_UNAVAILABLE
			keys="$keys ss_basic_udpall ss_wan_white_ip ss_wan_white_domain ss_wan_black_ip ss_wan_black_domain ss_basic_block_quic ss_basic_dns_hijack"
			if [ "$action" = family ]; then
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_edit.sh" || ux_fault TOOL_UNAVAILABLE
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_family.sh" || ux_fault TOOL_UNAVAILABLE
				keys="$keys ss_basic_proxy_ipv6_node_identity ss_basic_proxy_ipv6_priority ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity ss_basic_block_webrtc_ports ss_basic_block_webrtc_ipv6"
			fi ;;
		esac
		;;
	esac
	[ "$method" != workspace.recover ] || ux_recovery_finish
	[ "$(ux_projection)" = "$base" ] || ux_fault STALE_RULES
	: > "$w/schedule.before" && : > "$w/schedule.after" || ux_fault DURABILITY_UNAVAILABLE
	ux_configure || ux_fault INVALID_REQUEST
	[ -s "$w/changes" ] || [ "$action" = restart ] ||
		{ [ -n "$cron_job" ] && ! cmp -s "$w/schedule.before" "$w/schedule.after"; } || ux_fault REPLAN
	if [ "$reload" = yes ]; then
		ux_running before || ux_fault BASE_NOT_LOADED
	fi
	fingerprint="$({ printf '%s\n' "$tok_hash $boot_id $digest $edition" "$old_routes" "$old_owner"; cat "$w/changes" "$w/schedule.before"; printf '\n'; cat "$w/schedule.after"; } | rt_sha)" || ux_fault TOOL_UNAVAILABLE
	now="$(fss4_br_now_epoch)" || ux_fault TOOL_UNAVAILABLE
	plan="$txn/recovery/workspace.plan"
	[ "${ux_local_cron:-}" != 1 ] || plan="$FSS4_BR_WORK/cron.plan"
	if [ "$method" = workspace.preview ]; then
		if [ "$action:$profile_op" = profile:sync ]; then
			"$jq" -es 'length==1 and (.[0] | keys==["added","kept","removed","updated"] and
				all(.[];type=="number" and .>=0 and .==floor) and .removed==0)' "$w/sync-summary" >/dev/null || ux_fault INVALID_REQUEST
		else
			printf 'null\n' > "$w/sync-summary" || ux_fault DURABILITY_UNAVAILABLE
		fi
		"$jq" -cn --arg hash "$fingerprint" --argjson at "$now" --arg id "$rid" '{hash:$hash,at:$at,requestId:$id}' > "$w/plan" &&
			fss4_br_atomic_copy_json "$plan" "$w/plan" || ux_fault DURABILITY_UNAVAILABLE
		"$jq" -cn --arg id "$rid" --arg action "$action" --arg reload "$reload" --slurpfile summary "$w/sync-summary" \
			'{v:1,method:"workspace.preview",kind:"response",data:({requestId:$id,action:$action,state:"ready",writes:0,reload:$reload}+
				(if $summary[0]==null then {} else {summary:$summary[0]} end))}'
		exit 0
	fi
	[ -f "$plan" ] && [ ! -L "$plan" ] && cp "$plan" "$w/plan" &&
		"$jq" -e --arg hash "$fingerprint" --argjson now "$now" '.hash==$hash and .at<=$now and .at+120>$now' "$w/plan" >/dev/null || ux_fault REPLAN
	ux_apply
)
