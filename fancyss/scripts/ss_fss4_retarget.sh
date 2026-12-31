#!/bin/sh
# Sourced inside authenticated fss4_br_rpc. The client supplies no rule document,
# service command, path, encoded node or credentials. Only change an existing
# enabled proxy exit. DNS revisions and the mock shunt executor are independent.
rt_fault() {
	fss4_br_emit_fault "$method" "$1" retarget preview 0 "${rid:-}" "" ""
	exit 0
}
rt_sha() { fss4_sha256_stdin "$FSS4_BR_SHA"; }
rt_value() { dbus get "$1" 2>/dev/null; }
rt_hash() { printf '%s' "$1" | rt_sha; }
rt_valid_json() {
	[ "$("$jq" --stream -n "$FSS4_DUPKEY_JQ" "$1" 2>/dev/null)" = false ] &&
		"$jq" -es 'length==1' "$1" >/dev/null
}
rt_state() {
	[ "$(rt_value ss_basic_enable)" = 1 ] && [ "$(rt_value ss_basic_status)" = 1 ] &&
		[ "$(rt_value ss_basic_mode)" = 7 ] || return 1
	case "$(rt_value fss_data_schema)" in
	2) [ "$schema" = 2 ] || return 1 ;;
	1|"") [ "$schema" = 1 ] || return 1 ;;
	*) return 1 ;;
	esac
	[ "$(rt_value ss_basic_proxy_ipv6)" = 1 ] || [ "$family" = 4 ] || return 1
	[ -f "$service" ] && [ ! -L "$service" ] && [ -x "$root/koolshare/bin/xapi-tool" ] || return 1
	[ -f "$root/koolshare/webs/Module_shadowsocks.asp" ] || return 1
	edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$root/koolshare/webs/Module_shadowsocks.asp")"
	case "$edition" in full|lite) ;; *) return 1 ;; esac
}
# Bind the browser's exact stored node to its current identity. In schema 1
# refuse anonymous legacy records instead of treating a reused number as a UID.
rt_node() {
	local id="$1" role="$2" raw="" ident="" type="" obfs="" source="" uid="" key=""
	if [ "$schema" = 2 ]; then
		case ",$(rt_value fss_node_order)," in *",$id,"*) ;; *) return 1 ;; esac
		raw="$(rt_value "fss_node_$id")" || return 1
		[ -n "$raw" ] && [ "$(rt_hash "$raw")" = "$("$jq" -r ".$role.blob" "$input")" ] || return 1
		printf '%s' "$raw" | "$jq" -Rjr '@base64d' > "$w/node" || return 1
		rt_valid_json "$w/node" || return 1
		"$jq" -ce --arg id "$id" '
			select((._id|tostring)==$id and (._schema|tostring)=="2") |
			{identity:(._identity // .identity),type:(.type|tostring),obfs:(.ss_obfs // ""),
			 source:(if (._profile_id // "")!="" then ._profile_id
				elif (._source_scope // "")!="" and ._source_scope!="local" then ._source_scope
				elif (._source // "")!="" and ._source!="manual" then ._source else "local" end),
			 uid:(._uid // .uid // "")}' "$w/node" > "$w/meta" || return 1
	else
		ident="$(rt_value "ssconf_basic__identity_$id")"
		[ -n "$ident" ] || ident="$(rt_value "ssconf_basic_identity_$id")"
		type="$(rt_value "ssconf_basic_type_$id")"
		obfs="$(rt_value "ssconf_basic_ss_obfs_$id")"
		source="$(rt_value "ssconf_basic_group_$id")"
		if [ -n "$source" ]; then source="group:$source"; else source=local; fi
		"$jq" -cn --arg identity "$ident" --arg source "$source" --arg type "$type" --arg obfs "$obfs" \
			'{identity:$identity,source:$source,type:$type,obfs:$obfs,uid:""}' > "$w/meta" || return 1
	fi
	"$jq" -ce --arg role "$role" --arg single "${3:-}" --slurpfile req "$input" '
		$req[0][$role] as $n |
		select(.identity==$n.identity and .source==$n.source and
			(if .uid!="" then .uid elif (.identity|contains(":")) then .identity else .source+":"+.identity end)==$n.uid) |
		select((.type|IN("3","4","5","8")) or (.type=="0" and ((.obfs|tostring)|IN("","0","http"))) or
			($role=="target" and ($single|IN("full","lite")) and
				(.type=="1" or ($single=="full" and (.type|IN("6","7","9"))))))
	' "$w/meta" > "$w/$role"
}
rt_build() {
	raw="$(rt_value ss_basic_shunt_rules)" || return 1
	[ -n "$raw" ] && [ "$(rt_hash "$raw")" = "$("$jq" -r .base "$input")" ] || return 1
	printf '%s' "$raw" | "$jq" -Rjr '@base64d' > "$w/old" || return 1
	rt_valid_json "$w/old" || return 1
	"$jq" -ce --slurpfile req "$input" '
		$req[0] as $r | (if $r.family==4 then "target_node" else "ipv6_node" end) as $k |
		select(type=="array" and length>0 and (map(.id)|unique|length)==length) |
		select([.[]|select(.id==$r.rule)]|length==1) |
		map(if .id!=$r.rule then . else
			if ((.enabled|tostring)|IN("0","false")) or
				($r.family==6 and .ipv6_mode!="node") or
				($r.family==4 and ((.action // "proxy")!="proxy")) or
				((.[($k+"_id")]|tostring)!=$r.before.id) or
				((.[($k+"_identity")] // "") as $i|$i!="" and $i!=$r.before.identity) or
				((.[($k+"_uid")] // "") as $u|$u!="" and $u!=$r.before.uid)
			then error("stale") else
				.[($k+"_id")]=$r.after.id | .[($k+"_identity")]=$r.after.identity |
				if has($k+"_uid") then .[($k+"_uid")]=$r.after.uid else . end
			end end)
	' "$w/old" > "$w/next" || return 1
	front="$("$jq" -r --arg id "$rule" --arg fam "$family" '.[]|select(.id==$id)|
		(if $fam=="4" then .dialer_node_id else .ipv6_dialer_node_id end) // ""' "$w/old")"
	case "$front" in
	"") suffix="" ;;
	NONE|none) suffix="_d0" ;;
	*) case "$front" in *[!0-9]*|0*|"$to") return 1 ;; esac
		suffix="_d$front" ;;
	esac
	next="$("$jq" -jr '@base64' "$w/next")" || return 1
	[ -n "$next" ] && [ "${#next}" -le 65515 ]
}
# Verify both listener owners, current API order, and the exact changed tag
# (including a per-rule dialer). Process existence alone never proves a move.
rt_loaded() {
	local tag="proxy$1$suffix" owner="" file="$root/koolshare/ss/xray.json"
	owner="$(fss4_rt_owner)" && [ -n "$owner" ] || return 1
	fss4_rt_compare "$jq" > "$w/live" && "$jq" -e '.order=="matched"' "$w/live" >/dev/null || return 1
	"$jq" -e --arg id "$rule" --arg tag "$tag" --arg family "$family" '
		(if $family=="6" then "_v6" else "" end) as $f |
		[.routing.rules[]|select(.ruleTag==("fss_"+$id+"_domain"+$f) or .ruleTag==("fss_"+$id+"_ip"+$f))] as $rows |
		($rows|length)>0 and ($rows|all(.outboundTag==$tag)) and
		([.outbounds[]|select(.tag==$tag)]|length)==1
	' "$file" >/dev/null && [ "$(fss4_rt_owner)" = "$owner" ]
}
rt_receipt() {
	"$jq" -cn --arg requestId "$rid" --arg state "$1" --arg owner "$sess_op" --arg digest "$digest" --arg saved "$(rt_hash "$next")" \
		'{requestId:$requestId,state:$state,owner:$owner,digest:$digest,savedHash:$saved}' > "$w/result" &&
		fss4_br_atomic_copy_json "$task" "$w/result"
}
rt_reply() {
	"$jq" -ce --arg m "$method" --arg op "$sess_op" --arg rid "$rid" '
		select(.owner==$op and .requestId==$rid and (.state|IN("running","applied","restored","protected"))) |
		{v:1,method:$m,kind:"response",data:{requestId:.requestId,state:.state,savedHash:.savedHash}}' "$task" || rt_fault UNKNOWN
}
rt_restart() {
	# Do not leak the writer descriptor to a daemon spawned by ssconfig.
	/bin/sh "$service" restart 9>&- </dev/null >/dev/null 2>&1 &&
		rt_state && rt_node "$from" before && rt_node "$to" after && rt_loaded "$1" && [ "$(rt_value ss_basic_shunt_rules)" = "$2" ]
}
rt_apply() {
	# No later operation can overwrite the recovery point until this transaction
	# has a terminal receipt. Loss of the socket must not trigger a second write.
	backup="$txn/recovery/retarget.json"
	printf '%s' "$raw" | "$jq" -Rsc --arg id "$rid" '{requestId:$id,rules:.}' > "$w/backup" &&
		fss4_br_atomic_copy_json "$backup" "$w/backup" &&
		[ "$("$jq" -r .rules "$backup")" = "$raw" ] || rt_fault DURABILITY_UNAVAILABLE
	fss4_br_atomic_copy_json "$txn/retarget.active" "$w/plan" || rt_fault DURABILITY_UNAVAILABLE
	rt_receipt running || { rm -f "$txn/retarget.active"; rt_fault DURABILITY_UNAVAILABLE; }
	trap '' HUP PIPE
	state=protected
	if [ "$(rt_value ss_basic_shunt_rules)" = "$raw" ] &&
		dbus set "ss_basic_shunt_rules=$next" >/dev/null 2>&1 &&
		[ "$(rt_value ss_basic_shunt_rules)" = "$next" ] &&
		rt_restart "$to" "$next"; then
		state=applied
	else
		current="$(rt_value ss_basic_shunt_rules)"
		if [ "$current" = "$next" ] && ! fss4_br_legacy_busy && dbus set "ss_basic_shunt_rules=$raw" >/dev/null 2>&1 &&
			[ "$(rt_value ss_basic_shunt_rules)" = "$raw" ] && rt_restart "$from" "$raw"; then
			state=restored
		elif [ "$current" = "$raw" ] && rt_state && rt_loaded "$from"; then
			state=restored
		fi
	fi
	if [ "$state" = protected ]; then
		fss4_br_set_guard_and_verify active "$rid" RETARGET_FAILED "$w/guard-state"
	fi
	if rt_receipt "$state"; then
		[ "$state" = protected ] || rm -f "$txn/retarget.active"
		rt_reply
	else
		fss4_br_emit_fault "$method" UNKNOWN retarget query null "$rid" "" ""
	fi
}
fss4_retarget() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; input="$w/change"
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || rt_fault TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || rt_fault TOOL_UNAVAILABLE
	service="$root/koolshare/ss/ssconfig.sh"
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	"$jq" -ce '
		def hash: type=="string" and length==64 and test("^[0-9a-f]+$");
		def ident: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def node: keys==["blob","id","identity","source","uid"] and
			(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
			(.identity|ident) and (.source|ident) and (.uid|ident) and (.blob=="" or (.blob|hash));
		select(keys==["data","kind","method","v"] and .v==1 and .kind=="request") |
		.method as $m | .data |
		select((.requestId|type=="string" and test("^RT_[a-zA-Z0-9_-]{8,70}\\z")) and
			(if $m=="shunt.query" then keys==["requestId"]
			else keys==["after","base","before","family","requestId","rule","schema"] and
			(.schema==1 or .schema==2) and (.base|hash) and (.family==4 or .family==6) and
			(.rule|type=="string" and test("^[a-zA-Z0-9_.:-]{1,96}\\z")) and
			(.before|node) and (.after|node) and .before.id!=.after.id and .before.uid!=.after.uid end))
	' "$w/env.raw" > "$input" || rt_fault INVALID_REQUEST
	rid="$("$jq" -r .requestId "$input")"
	hash="$(fss4_br_id_key "$rid")" || rt_fault TOOL_UNAVAILABLE
	task="$txn/recovery/rt-$hash.receipt"
	[ ! -L "$task" ] || rt_fault DURABILITY_UNAVAILABLE
	if [ "$method" = shunt.query ]; then
		[ -f "$task" ] || rt_fault NOT_FOUND
		# If a reboot interrupted the writer, fail closed instead of polling for ever.
		if [ "$("$jq" -r .state "$task")" = running ]; then
			FSS4_BR_FLOCK="$(fss4_pick_flock)" || rt_fault TOOL_UNAVAILABLE
			lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || rt_fault DURABILITY_UNAVAILABLE
			if fss4_br_probe_lock_free "$lock" && "$jq" -e --arg op "$sess_op" --arg id "$rid" \
				'.state=="running" and .owner==$op and .requestId==$id' "$task" >/dev/null; then
				"$jq" -cn --arg id "$rid" '{v:1,method:"shunt.query",kind:"response",data:{requestId:$id,state:"protected"}}'
				exit 0
			fi
		fi
		rt_reply; exit 0
	fi
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || rt_fault TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || rt_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && [ ! -L "$lock" ] && ! fss4_path_has_symlink "$lock" || rt_fault DURABILITY_UNAVAILABLE
	exec 9>>"$lock" || rt_fault BUSY
	"$FSS4_BR_FLOCK" -n 9 || rt_fault BUSY
	FSS4_BR_TXN_ROOT="$txn"
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] || rt_fault UNAUTHORIZED
	digest="$("$jq" -cS . "$input" | rt_sha)" || rt_fault TOOL_UNAVAILABLE
	if [ -f "$task" ]; then
		[ "$method" = shunt.confirm ] && [ "$("$jq" -r .digest "$task")" = "$digest" ] || rt_fault CONFLICT
		rt_reply; exit 0
	fi
	fss4_br_guard_blocks "$txn" && rt_fault PROTECTED
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] || rt_fault BUSY
	fss4_br_find_blocker "$txn" >/dev/null && rt_fault BUSY
	fss4_br_legacy_busy && rt_fault BUSY
	fss4_br_check_dir_path "$txn/recovery" 0 && fss4_br_check_free_space "$txn" || rt_fault DURABILITY_UNAVAILABLE
	schema="$("$jq" -r .schema "$input")"; rule="$("$jq" -r .rule "$input")"; family="$("$jq" -r .family "$input")"
	from="$("$jq" -r .before.id "$input")"; to="$("$jq" -r .after.id "$input")"
	rt_state || rt_fault SERVICE_NOT_READY
	rt_node "$from" before && rt_node "$to" after || rt_fault IDENTITY_MISMATCH
	rt_build || rt_fault STALE_RULES
	rt_loaded "$from" || rt_fault BASE_NOT_LOADED
	now="$(fss4_br_now_epoch)" || rt_fault TOOL_UNAVAILABLE
	plan="$txn/recovery/retarget.plan"
	fingerprint="$({ echo "$tok_hash $boot_id $digest $edition"; cat "$w/before" "$w/after" "$root/koolshare/ss/xray.json"; } | rt_sha)" || rt_fault TOOL_UNAVAILABLE
	if [ "$method" = shunt.preview ]; then
		"$jq" -cn --arg hash "$fingerprint" --argjson at "$now" '{hash:$hash,at:$at}' > "$w/plan" &&
			fss4_br_atomic_copy_json "$plan" "$w/plan" || rt_fault DURABILITY_UNAVAILABLE
		"$jq" -cn --arg id "$rid" '{v:1,method:"shunt.preview",kind:"response",data:{requestId:$id,state:"ready",writes:0}}'
		exit 0
	fi
	[ -f "$plan" ] && [ ! -L "$plan" ] && cp "$plan" "$w/plan" &&
		"$jq" -e --arg hash "$fingerprint" --argjson now "$now" '.hash==$hash and .at<=$now and .at+120>$now' "$w/plan" >/dev/null || rt_fault REPLAN
	fss4_br_legacy_busy && rt_fault BUSY
	rt_state && rt_node "$from" before && rt_node "$to" after || rt_fault IDENTITY_MISMATCH
	rt_apply
)
