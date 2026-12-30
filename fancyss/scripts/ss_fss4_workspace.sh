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
		select(if $m=="workspace.query" then keys==["requestId"] else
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
				elif $a=="mode" then keys==["front","ingress","mode","target"] and dest and
					(.mode|IN("1","2","3","5","7")) and (.ingress|IN("2","5"))
				elif $a=="power" then keys==["enable","target"] and (.enable|bit) and
					(if .enable=="0" then .target=="" else .target=="DIRECT" or (.target|node) end)
				elif $a=="restart" then keys==[] and type=="object"
				elif $a=="rule" or $a=="preset" then type=="object"
				else false end)
			end)
	' "$w/env.raw" > "$input"
}

# Deterministic per-action projection. Keep in sync with fss4-ux-tasks.js.
ux_projection() {
	local k="" v=""
	: > "$w/projection" || return 1
	for k in $keys; do
		v="$(rt_value "$k")" || return 1
		case "$v" in *'
'*) return 1 ;; esac
		printf '%s\n' "$v" >> "$w/projection" || return 1
	done
	rt_sha < "$w/projection"
}

ux_stage() {
	# Only the fixed keys selected below can be staged. Preserve empty vs
	# absent on rollback. Numbered copies stay inside the private work dir.
	local k="$1" prior="" exists=false
	case " $keys " in *" $k "*) ;; *) return 1 ;; esac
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
	local id="" role="" node_input="$input"
	"$jq" -ce .params "$input" > "$w/params" || return 1
	input="$w/params"
	for role in target front; do
		id="$("$jq" -r ".$role | if type==\"object\" then .id else empty end" "$input")"
		[ -n "$id" ] || continue
		rt_node "$id" "$role" || return 1
	done
	input="$node_input"
}

ux_configure() {
	local k="" current="" front="" ident="" fn="" target="" fid="" ingress="" rule_data=""
	: > "$w/changes" || return 1
	reload=no
	case "$action" in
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
		ux_rule_chain "$target" "$ident" "$front" "$fid" || ux_fault INVALID_CHAIN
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
		printf '%s' "$rule_data" | "$jq" -Re '@base64d|fromjson|type=="array" and any(.[];(.enabled|tostring|IN("0","false")|not) and (.id|type=="string" and length>0))' >/dev/null || ux_fault EMPTY_RULES
	fi
	return 0
}

ux_receipt() {
	"$jq" -cn --arg requestId "$rid" --arg state "$1" --arg owner "$sess_op" --arg digest "$digest" \
		--arg action "$action" --arg schema "$schema" --arg savedHash "$saved" \
		'{requestId:$requestId,state:$state,owner:$owner,digest:$digest,action:$action,schema:($schema|tonumber),savedHash:$savedHash}' \
		> "$w/result" && fss4_br_atomic_copy_json "$task" "$w/result"
}
ux_reply() {
	local orphan=false
	if "$jq" -e '.state=="running"' "$task" >/dev/null && [ "$method" = workspace.query ] && fss4_br_probe_lock_free "$lock"; then
		orphan=true
	fi
	"$jq" -ce --arg m "$method" --arg op "$sess_op" --arg rid "$rid" --argjson orphan "$orphan" '
		select(.owner==$op and .requestId==$rid and (.state|IN("running","saved","applied","restored","protected"))) |
		if .state=="running" and $orphan then .state="protected" else . end |
		{v:1,method:$m,kind:"response",data:{requestId,state,action,schema,savedHash}}
	' "$task" || ux_fault UNKNOWN
}

ux_routes_digest() {
	"$jq" -ceS '.routing.rules|map([(.ruleTag // ""),.outboundTag])' "$config" > "$w/tags" && rt_sha < "$w/tags"
}
ux_running() {
	local owner="" tag="" internal="" front="" id="" mode=""
	if [ "$(rt_value ss_basic_enable)" != 1 ]; then
		[ "$(rt_value ss_basic_status)" != 1 ] && awk '
			$4=="0A" && $2 ~ /:(2765|5BA0)$/ {bad=1} END {exit bad?1:0}
		' "$root/proc/net/tcp" "$root/proc/net/tcp6"
		return $?
	fi
	[ "$(rt_value ss_basic_status)" = 1 ] || return 1
	owner="$(fss4_rt_owner)" && [ -n "$owner" ] || return 1
	fss4_rt_compare "$jq" > "$w/live" && "$jq" -e '.order=="matched"' "$w/live" >/dev/null || return 1
	fss4_br_verify_dns_3stage "$(rt_value ss_basic_dns_plan)" || return 1
	[ "$(fss4_rt_owner)" = "$owner" ] || return 1
	if [ "$1" = before ]; then
		old_routes="$(ux_routes_digest)" || return 1
		old_owner="$owner"
		return 0
	fi
	if [ "$1" = restore ]; then
		[ -n "$old_routes" ] && [ "$(ux_routes_digest)" = "$old_routes" ]
		return $?
	fi
	[ "$owner" != "$old_owner" ] || return 1
	mode="$(rt_value ss_basic_mode)"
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
	if [ "$mode" != 7 ]; then
		id="$(rt_value ssconf_basic_node)"
		[ "$schema" != 2 ] || id="$(rt_value fss_node_current)"
		"$jq" -e --arg out "proxy$id" '
			([.routing.rules[]|select(.ruleTag=="fss_default")|.outboundTag]==[$out]) and
			([.outbounds[]|select(.tag==$out)]|length==1)' "$config" >/dev/null || return 1
	fi
	case "$action" in
	exit|mode|power) ux_target || return 1 ;;
	rule|preset) ux_rule_verify || return 1 ;;
	esac
	return 0
}
ux_service() {
	local verb=restart
	[ "$(rt_value ss_basic_enable)" = 1 ] || verb=stop
	/bin/sh "$service" "$verb" 9>&- </dev/null >/dev/null 2>&1 && ux_running "$1"
}

ux_apply_fields() {
	local key="" before="" after=""
	while IFS= read -r key; do
		before="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.before' "$w/image")" || return 1
		after="$("$jq" -er --arg k "$key" '.[]|select(.key==$k)|.after' "$w/image")" || return 1
		[ "$(rt_value "$key")" = "$before" ] && ! fss4_br_legacy_busy || return 1
		printf '%s\n' "$key" >> "$w/touched" || return 1
		dbus set "$key=$after" >/dev/null 2>&1 && [ "$(rt_value "$key")" = "$after" ] || return 1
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
		if "$jq" -e --arg k "$key" '.[]|select(.key==$k)|.exists' "$w/image" >/dev/null; then
			dbus set "$key=$before" >/dev/null 2>&1 || return 1
		else
			dbus remove "$key" >/dev/null 2>&1 || return 1
			! fss4_br_dbus_key_exists "$key" || return 1
		fi
		[ "$(rt_value "$key")" = "$before" ] || return 1
	done < "$w/reverse"
	[ "$reload" = no ] || ux_service restore || return 1
	[ "$(ux_projection)" = "$base" ] && ux_schema
}
ux_apply() {
	local key="" state=protected backup="$txn/recovery/workspace.json" active="$txn/workspace.active"
	"$jq" -rs 'map(.key)|.[]' "$w/changes" > "$w/fields" &&
		"$jq" -cs . "$w/changes" > "$w/image" &&
		"$jq" -cn --arg requestId "$rid" --arg base "$base" --arg routes "$old_routes" --slurpfile fields "$w/image" \
			'{requestId:$requestId,base:$base,routes:$routes,fields:$fields[0]}' > "$w/backup" &&
		fss4_br_atomic_copy_json "$backup" "$w/backup" &&
		cmp -s "$backup" "$w/backup" && : > "$w/touched" || ux_fault DURABILITY_UNAVAILABLE
	[ "$(ux_projection)" = "$base" ] && ux_schema || ux_fault STALE_RULES
	fss4_br_legacy_busy && ux_fault BUSY
	fss4_br_atomic_copy_json "$active" "$w/plan" || ux_fault DURABILITY_UNAVAILABLE
	ux_receipt running || { rm -f "$active"; ux_fault DURABILITY_UNAVAILABLE; }
	trap '' HUP PIPE
	if ux_apply_fields && saved="$(ux_projection)" && [ -n "$saved" ] &&
		{ [ "$reload" = no ] || ux_service apply; } &&
		ux_schema && [ "$(ux_projection)" = "$saved" ]; then
		state=saved
		[ "$reload" = no ] || state=applied
	elif ux_restore; then
		state=restored; saved="$base"
	else
		fss4_br_set_guard_and_verify active "$rid" WORKSPACE_FAILED "$w/guard-state"
	fi
	if ux_receipt "$state"; then
		[ "$state" = protected ] || rm -f "$active"
		ux_reply
	else
		fss4_br_emit_fault "$method" UNKNOWN workspace query null "$rid" "" ""
	fi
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
	fss4_br_check_dir_path "$txn/recovery" 0 && [ ! -L "$task" ] || ux_fault DURABILITY_UNAVAILABLE
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || ux_fault TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || ux_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && [ ! -L "$lock" ] && ! fss4_path_has_symlink "$lock" || ux_fault DURABILITY_UNAVAILABLE
	if [ "$method" = workspace.query ]; then
		[ -f "$task" ] || ux_fault NOT_FOUND
		ux_reply; exit 0
	fi
	exec 9>>"$lock" || ux_fault BUSY
	"$FSS4_BR_FLOCK" -n 9 || ux_fault BUSY
	FSS4_BR_TXN_ROOT="$txn"
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] || ux_fault UNAUTHORIZED
	digest="$("$jq" -cS . "$input" | rt_sha)" || ux_fault TOOL_UNAVAILABLE
	if [ -f "$task" ]; then
		[ "$method" = workspace.confirm ] && [ "$("$jq" -r .digest "$task")" = "$digest" ] || ux_fault CONFLICT
		ux_reply; exit 0
	fi
	fss4_br_guard_blocks "$txn" && ux_fault PROTECTED
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] || ux_fault BUSY
	fss4_br_find_blocker "$txn" >/dev/null && ux_fault BUSY
	fss4_br_legacy_busy && ux_fault BUSY
	fss4_br_check_free_space "$txn" || ux_fault DURABILITY_UNAVAILABLE
	schema="$("$jq" -er .schema "$input")"; action="$("$jq" -er .action "$input")"
	base="$("$jq" -er .base "$input")"; saved=""; old_routes=""; old_owner=""
	ux_schema || ux_fault STALE_RULES
	edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$root/koolshare/webs/Module_shadowsocks.asp")"
	case "$edition" in full|lite) ;; *) ux_fault TOOL_UNAVAILABLE ;; esac
	case "$action" in
	preferences) keys="ss_basic_row ss_basic_node_cards ss_basic_noserver ss_basic_qrcode ss_basic_tablet ss_basic_dragable" ;;
	order) keys=fss_node_order ;;
	*)
		keys="ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node"
		[ "$schema" != 2 ] || keys="$keys fss_node_current fss_node_current_identity fss_node_order"
		case "$action" in rule|preset) keys="$keys ss_basic_shunt_rule_ts" ;; esac
		;;
	esac
	[ "$(ux_projection)" = "$base" ] || ux_fault STALE_RULES
	ux_configure || ux_fault INVALID_REQUEST
	[ -s "$w/changes" ] || [ "$action" = restart ] || ux_fault REPLAN
	if [ "$reload" = yes ]; then
		[ -x "$root/koolshare/bin/xapi-tool" ] || ux_fault TOOL_UNAVAILABLE
		ux_running before || ux_fault BASE_NOT_LOADED
	fi
	fingerprint="$({ printf '%s\n' "$tok_hash $boot_id $digest $edition" "$old_routes" "$old_owner"; cat "$w/changes"; } | rt_sha)" || ux_fault TOOL_UNAVAILABLE
	now="$(fss4_br_now_epoch)" || ux_fault TOOL_UNAVAILABLE
	plan="$txn/recovery/workspace.plan"
	if [ "$method" = workspace.preview ]; then
		"$jq" -cn --arg hash "$fingerprint" --argjson at "$now" --arg id "$rid" '{hash:$hash,at:$at,requestId:$id}' > "$w/plan" &&
			fss4_br_atomic_copy_json "$plan" "$w/plan" || ux_fault DURABILITY_UNAVAILABLE
		"$jq" -cn --arg id "$rid" --arg action "$action" \
			'{v:1,method:"workspace.preview",kind:"response",data:{requestId:$id,action:$action,state:"ready",writes:0}}'
		exit 0
	fi
	[ -f "$plan" ] && [ ! -L "$plan" ] && cp "$plan" "$w/plan" &&
		"$jq" -e --arg hash "$fingerprint" --argjson now "$now" '.hash==$hash and .at<=$now and .at+120>$now' "$w/plan" >/dev/null || ux_fault REPLAN
	ux_apply
)
