#!/bin/sh
# Private, on-router configuration checkpoint. This surface has no restore,
# upload, download or clear operation. It never accepts data, paths or keys.
ck_fault() {
	fss4_br_emit_fault "$method" "$1" checkpoint preview 0 "$rid" "" ""
	exit 0
}
ck_unknown() {
	fss4_br_emit_fault "$method" UNKNOWN checkpoint query null "$rid" "" ""
	exit 0
}
ck_file() {
	[ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] &&
		[ "$(wc -c < "$1")" -le 4194304 ] && [ "$(fss4_stat_mode "$1")" = 600 ]
}
# Bind new points to the originating router without sending a LAN address
# to the browser. Older/unidentified points remain inspectable only.
ck_device() {
	local mac=""
	IFS= read -r mac < "$root/sys/class/net/br0/address" || return 1
	printf '%s\n' "$mac" | grep -Eq '^[0-9a-fA-F][02468aAcCeE](:[0-9a-fA-F]{2}){5}$' &&
		[ "$mac" != 00:00:00:00:00:00 ] && rt_hash "fss4-checkpoint-v1:$mac"
}
ck_environment() {
	local asp="$root/koolshare/webs/Module_shadowsocks.asp" vf="$root/koolshare/ss/version"
	[ -f "$asp" ] && [ ! -L "$asp" ] && [ -f "$vf" ] && [ ! -L "$vf" ] || return 1
	arch="$(sed -n 's/^var PKG_ARCH="\([a-z_0-9]*\)".*/\1/p' "$asp")"
	edition="$(sed -n 's/^var PKG_TYPE="\([a-z]*\)".*/\1/p' "$asp")"
	case "$arch" in hnd|hnd_v8) ;; *) return 1 ;; esac
	case "$edition" in full|lite) ;; *) return 1 ;; esac
	version="$(cat "$vf")" || return 1
	case "$version" in ""|[!0-9]*|*[!0-9a-zA-Z+._-]*) return 1 ;; esac
	[ "${#version}" -le 64 ]
}

# Read only persistent namespaces. Never evaluate shell exports or put raw
# values into argv. Reject ambiguous line boundaries, duplicate keys, orphan
# entries and mismatched node indices. Keep both saved legacy roles intact.
ck_capture() {
	ck_environment || return 1
	(
		ulimit -f 8192 || exit 1
		dbus list ss_ && dbus list ssconf_basic_ && dbus list fss_ && dbus list ssr_subscribe_mode
	) > "$w/list" 2>/dev/null && [ "$(wc -c < "$w/list")" -le 4194304 ] || return 1
	"$jq" -RcSne --arg version "$version" --arg arch "$arch" --arg edition "$edition" '
		def check($ok): if $ok then . else error("invalid checkpoint") end;
		def ids: if .==null or .=="" then [] else split(",") end;
		def numberId: type=="string" and test("^[1-9][0-9]{0,8}\\z");
		def bound($nodes;$id;$identity):
			if ($id|numberId) then
				any($nodes[]; .id==$id and (($identity//"")=="" or .identity==$identity))
			else true end;
		def blob:
			. as $s | @base64d | check((@base64)==$s) | fromjson |
			check(type=="object" and (has("__proto__") or has("constructor") or has("prototype")|not));
		def persistent:
			test("^ss_basic_(mode|block_resov|block_webrtc(_(action|ipv6|node|node_identity|ports))?|block_quic|chng(_[a-zA-Z0-9_]+)?|smrt(_[a-zA-Z0-9_]+)?|chnlist_update|chnroute_update|gfwlist_update|curl|furl|custom|day|dig_opt(_usr)?|dns_hijack|dns_plan|dns_serverx|dragable|exclude|include|fp_reuse_(airport_dns|chnroute|dnsmasq|xray)|fw_batch_restore|hy2_(cg_opt|dl_speed|tfo_switch|up_speed)|inter_(day|hour|min|pre)|interval|latency_val|lt_(cru_opts|cru_time|web_time)|mcore|node_(cards|card_order|ipv4_only|update|update_day|update_hr)|no(chnipcheck|frnipcheck|netcheck|runcheck|server|cdnscheck|fdnscheck|timecheck)|online_links_proxy|online_ua|proxy_ipv6(_(node|node_identity|outbound|priority|dialer))?|proxy_newb|qrcode|row|rule_update(_time)?|shunt_(rules|rule_backend|unified|custom_presets|ingress_mode|hot_reload|default_(dialer_)?node(_identity)?)|smartdns_rule|add_ispdns|status_mode|sub_(ai|keep_info_node|node_log|insecure)|tablet|tfo|time_hour|time_min|udp|udpall|udpgpt|udpoff|week|xray_node_hot_switch)\\z") or
			test("^ss_(wan_(black|white)_(ip|domain)|dnsmasq(_cus)?|adv_sub|online_links|online_(hash|group)_[0-9]+|subprof_ids|reboot_check|failover_(enable|c[1-5]|s[1-5](_[1-3])?|node_identity))\\z") or
			test("^ss_acl_(default_(mode|mode_format|ports?|udp|quic)|(match|ip|mac|name|mode|port|udp|quic)_[1-9][0-9]*)\\z") or
			test("^fss_((current|failover)_node_identity|data_schema)\\z") or
			IN("ssconf_basic_node","ssr_subscribe_mode","ss_basic_enable");
		def legacy:
			test("^ssconf_basic_[a-zA-Z0-9_]+_[1-9][0-9]{0,8}\\z") and
			(test("^ssconf_basic__?(server_ip|latency|ping|session|token|grant|authorization)_[0-9]+\\z")|not);
		reduce (inputs|select(length>0)) as $line ({};
			($line|index("=")) as $pos | ($line[:$pos]) as $k |
			check($pos!=null and ($k|test("^(ss_|ssconf_basic_|fss_|ssr_)[a-zA-Z0-9_.-]+\\z"))
				and ($line|test("[[:cntrl:]]")|not) and (has($k)|not)) |
			.[$k]=$line[$pos+1:]) |
		check(.ss_basic_version_local==$version and .fss_data_migrating!="1" and
			(.ss_basic_mode|test("^[0-9]+\\z")) and (.ss_basic_enable|IN("0","1"))) |
		. as $db | (.fss_data_schema // "") as $s | check($s|IN("","1","2")) |
		(if $s=="2" then 2 else 1 end) as $schema |
		(.ss_subprof_ids|ids) as $profiles |
		check(($profiles|length)<=128 and ($profiles|length)==($profiles|unique|length) and
			all($profiles[]; test("^[a-zA-Z0-9_.-]{1,64}\\z") and .!="ids" and (endswith("_state")|not)) and
			([keys[] | select(startswith("ss_subprof_") and .!="ss_subprof_ids" and (endswith("_state")|not))
				| ltrimstr("ss_subprof_")] | sort)==($profiles|sort)) |
		(reduce $profiles[] as $p ({}; ("ss_subprof_"+$p) as $k |
			check(($db[$k]|blob|.id)==$p) | .[$k]=$db[$k])) as $subs |
		([keys[]|select(test("^fss_node_[0-9]+\\z"))|ltrimstr("fss_node_")]) as $blobs |
		(with_entries(select(.key|persistent))) as $global |
		(if $schema==2 then
			(.fss_node_order|ids) as $order |
			check(($order|sort)==($blobs|sort) and ($order|length)<=512 and all($order[];numberId)) |
			[ $order[] as $id | ($db["fss_node_"+$id]|blob) |
				check((._id|tostring)==$id and (._schema|tostring)=="2" and (.name|type=="string" and length>0)
					and .type!=null and (has("token") or has("session") or has("grant") or has("authorization")|not)) |
				{id:$id,identity:(._identity // .identity // ""),uid:(._uid // .uid // ""),
				 source:(._profile_id // ._source_scope // ._source // "")} ] as $nodes |
			{nodes:$nodes, current:(.fss_node_current // ""), spare:(.fss_node_failover_backup // ""),
			 kv:with_entries(select(.key|test("^fss_node_([0-9]+|current|current_identity|failover_backup|failover_identity|order|next_id)\\z")))}
		else
			check(($blobs|length)==0) | with_entries(select(.key|legacy)) as $legacy |
			([$legacy|keys[]|split("_")[-1]]|unique) as $ids | check(($ids|length)<=512) |
			[ $ids[] as $id | check(($legacy["ssconf_basic_name_"+$id] // "")!="" and
				($legacy["ssconf_basic_type_"+$id] // "")!="") |
				{id:$id,identity:($legacy["ssconf_basic__identity_"+$id] // $legacy["ssconf_basic_identity_"+$id] // ""),
				 uid:($legacy["ssconf_basic__uid_"+$id] // ""),source:($legacy["ssconf_basic_group_"+$id] // "")} ] as $nodes |
			{nodes:$nodes,current:(.ssconf_basic_node // ""),spare:(.ss_failover_s4_3 // ""),kv:$legacy}
		end) as $point |
		($point.nodes|map(.id)) as $ids |
		($point.nodes|map(select(.identity!="")|[.source,.identity])) as $identities |
		($point.nodes|map(select(.uid!="")|.uid)) as $uids |
		($db.ss_basic_shunt_default_node // "") as $fallback |
		check(all($point.nodes[]; (.identity|type)=="string" and (.uid|type)=="string")) |
		check(($identities|unique|length)==($identities|length) and ($uids|unique|length)==($uids|length)) |
		check(((($ids|length)==0 and $point.current=="") or ($ids|index($point.current))!=null) and
			(($db.ssconf_basic_node // "")=="" or $db.ssconf_basic_node==$point.current) and
			($point.spare=="" or ($ids|index($point.spare))!=null) and
			bound($point.nodes;$fallback;$db.ss_basic_shunt_default_node_identity) and
			bound($point.nodes;$db.ss_basic_shunt_default_dialer_node;$db.ss_basic_shunt_default_dialer_node_identity) and
			bound($point.nodes;$point.current;if $schema==2 then $db.fss_node_current_identity else $db.fss_current_node_identity end) and
			bound($point.nodes;$point.spare;if $schema==2 then $db.fss_node_failover_identity else $db.fss_failover_node_identity end)) |
		($global+$point.kv+$subs) as $kv |
		{meta:{version:$version,arch:$arch,edition:$edition,schema:$schema,nodes:($ids|length),fields:($kv|length),
			missing:($point.nodes|map(select(.identity=="" and .uid==""))|length),
			legacySplit:($db.ss_basic_mode=="7" and $db.ss_basic_shunt_unified!="1" and
				($fallback|numberId) and $point.current!=$fallback)},kv:$kv}
	' "$w/list" > "$1" && [ -s "$1" ] && [ "$(wc -c < "$1")" -le 3145728 ]
}

ck_read() {
	ck_capture "$w/first" && ck_capture "$w/image" && cmp -s "$w/first" "$w/image" &&
		image_hash="$(rt_sha < "$w/image")"
}
ck_space() {
	local free="" bytes="" old=0
	fss4_br_check_free_space "$txn" || return 1
	free="$(df -Pk "$txn" | awk 'END{print $(NF-2)}')" || return 1
	case "$free" in ""|*[!0-9]*) return 1 ;; esac
	bytes="$(wc -c < "$w/image")" || return 1
	if [ -f "$current" ]; then old="$(wc -c < "$current")" || return 1; fi
	[ "$free" -gt $(((bytes + old) / 1024 + 2050)) ]
}
# A single file holds the complete private payload and its checksum. Require
# canonical byte-for-byte encoding as well as validating the payload checksum.
ck_verify() {
	local file="$1" sum=""
	ck_file "$file" &&
		"$jq" -ceS '.payload' "$file" > "$w/readback" &&
		sum="$(rt_sha < "$w/readback")" &&
		"$jq" -ce --arg hash "$sum" '
			select(.sha256==$hash and .payload.format==1 and
				(.payload.requestId|test("^CK_[0-9a-f]{32}\\z")) and (.payload.operator|type=="string") and
				(.payload.created|type=="number") and (.payload.digest|test("^[a-f0-9]{64}\\z"))) |
			{sha256,payload}' "$file" > "$w/canonical" && cmp -s "$file" "$w/canonical"
}
ck_reply() {
	local file="$1" matches=null compatible=null actual=""
	ck_verify "$file" || ck_fault CORRUPT
	"$jq" -e --arg op "$sess_op" '.payload.operator==$op' "$file" >/dev/null || ck_fault FORBIDDEN
	if [ "$method" = checkpoint.confirm ]; then
		"$jq" -e --arg hash "$digest" '.payload.digest==$hash' "$file" >/dev/null || ck_fault CONFLICT
	fi
	if [ -n "$image_hash" ] || ck_read; then
		actual="$("$jq" -ceS .payload.image "$file" | rt_sha)" || ck_fault CORRUPT
		matches=false; [ "$actual" != "$image_hash" ] || matches=true
		compatible="$("$jq" -c --slurpfile current "$w/image" '
			def pkg: [.arch,.edition,.version,.schema];
			(.payload.image.meta|pkg)==($current[0].meta|pkg)' "$file")" || ck_fault CORRUPT
	fi
	"$jq" -c --arg m "$method" --arg rid "$rid" --argjson matches "$matches" --argjson compatible "$compatible" '
		.payload as $p | $p.image.meta as $meta |
		{v:1,kind:"response",method:$m,data:{requestId:$rid,state:"verified",created:$p.created,
			matches:$matches,compatible:$compatible,summary:($meta|{version,arch,edition,schema,nodes,fields,missing,legacySplit})}}
	' "$file"
	exit 0
}
ck_lookup() {
	local file=""
	for file in "$current" "$previous"; do
		if [ "$rid" = CK_previous ] && [ "$file" != "$previous" ]; then continue; fi
		if [ "$rid" = CK_latest ] && [ "$file" != "$current" ]; then continue; fi
		[ -f "$file" ] || continue
		if [ "$file:$rid" = "$current:CK_latest" ] || [ "$file:$rid" = "$previous:CK_previous" ] ||
			"$jq" -e --arg rid "$rid" '.payload.requestId==$rid' "$file" >/dev/null; then
			[ "$method" != checkpoint.preview ] || ck_fault CONFLICT
			ck_reply "$file"
		fi
	done
	if [ "$method" = checkpoint.query ]; then
		case "$rid" in CK_latest|CK_previous) ck_fault NOT_FOUND ;; esac
		if ck_file "$plan" && "$jq" -e --arg rid "$rid" --arg op "$sess_op" --arg boot "$boot_id" --argjson now "$now" '
			.requestId==$rid and .operator==$op and .boot==$boot and .at+180>$now' "$plan" >/dev/null; then ck_fault PENDING; fi
		ck_fault NOT_FOUND
	fi
}
ck_preview() {
	local rotates=false
	[ ! -f "$previous" ] || rotates=true
	"$jq" -cn --arg id "$rid" --arg op "$sess_op" --arg boot "$boot_id" --argjson now "$now" \
		--arg img "$image_hash" --arg before "$before" --arg prior "$prior" --arg device "$device" '
		{requestId:$id,operator:$op,boot:$boot,at:$now,image:$img,before:$before,prior:$prior,device:$device}
	' > "$w/plan" && fss4_br_atomic_copy_json "$plan" "$w/plan" && digest="$(rt_sha < "$plan")" || ck_fault DURABILITY_UNAVAILABLE
	"$jq" -c --arg m "$method" --arg rid "$rid" --arg digest "$digest" --argjson rotates "$rotates" '
		{v:1,kind:"response",method:$m,data:{requestId:$rid,state:"ready",digest:$digest,writes:0,
			rotates:$rotates,summary:.meta}}' "$w/image"
	exit 0
}
ck_publish() {
	local seal=""
	ck_file "$plan" && [ "$(rt_sha < "$plan")" = "$digest" ] &&
		"$jq" -e --arg op "$sess_op" --arg id "$rid" --arg boot "$boot_id" --argjson now "$now" \
			--arg img "$image_hash" --arg before "$before" --arg prior "$prior" --arg device "$device" '
			.operator==$op and .requestId==$id and .boot==$boot and .at<=$now and .at+180>$now and
			.image==$img and .before==$before and .prior==$prior and .device==$device' "$plan" >/dev/null || ck_fault REPLAN
	"$jq" -cS --arg id "$rid" --arg op "$sess_op" --arg hash "$digest" --argjson now "$now" \
		--arg device "$device" '
		{format:1,requestId:$id,operator:$op,device:$device,created:$now,digest:$hash,image:.}' "$w/image" > "$w/payload" &&
		seal="$(rt_sha < "$w/payload")" && "$jq" -c --arg hash "$seal" '{sha256:$hash,payload:.}' "$w/payload" > "$w/new" &&
		ck_verify "$w/new" || ck_fault DURABILITY_UNAVAILABLE
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] &&
		! fss4_br_legacy_busy && ! fss4_br_guard_blocks "$txn" || ck_fault BUSY
	trap '' HUP PIPE
	if [ -n "$before" ]; then
		fss4_br_atomic_copy_json "$previous" "$current" && cmp -s "$previous" "$current" && ck_verify "$previous" || ck_unknown
	fi
	fss4_br_atomic_copy_json "$current" "$w/new" && cmp -s "$current" "$w/new" && ck_verify "$current" || ck_unknown
	ck_reply "$current"
}
fss4_checkpoint() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; rid=""; digest=""; image_hash=""; before=""; prior=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || ck_fault TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || ck_fault TOOL_UNAVAILABLE
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	rid="$("$jq" -er '.data.requestId|select(type=="string" and test("^CK_([0-9a-f]{32}|latest|previous)\\z"))' "$w/env.raw")" || ck_fault INVALID_REQUEST
	"$jq" -e --arg m "$method" '
		keys==["data","kind","method","v"] and .method==$m and .kind=="request" and .v==1 and
		(.data| if $m=="checkpoint.query" then keys==["requestId"]
			else (.requestId|test("^CK_[a-f0-9]{32}\\z")) and
				(if $m=="checkpoint.preview" then keys==["requestId"]
				else $m=="checkpoint.confirm" and keys==["digest","requestId"] and
					(.digest|type=="string" and test("^[0-9a-f]{64}\\z")) end) end)
	' "$w/env.raw" >/dev/null || ck_fault INVALID_REQUEST
	# The same approved digest is required both for publication and for
	# a duplicate confirmation that resolves to an existing receipt.
	if [ "$method" = checkpoint.confirm ]; then
		digest="$("$jq" -er .data.digest "$w/env.raw")" || ck_fault INVALID_REQUEST
	fi
	current="$txn/recovery/checkpoint.current"; previous="$txn/recovery/checkpoint.previous"; plan="$txn/recovery/checkpoint.plan"
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || ck_fault TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || ck_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" && [ ! -L "$lock" ] &&
		fss4_br_check_dir_path "$txn/recovery" 0 || ck_fault DURABILITY_UNAVAILABLE
	if [ "$method" = checkpoint.query ]; then
		if [ -f "$lock" ]; then
			exec 9<"$lock" || ck_fault BUSY
			"$FSS4_BR_FLOCK" -s -n 9 || ck_fault BUSY
		fi
	else
		exec 9>>"$lock" || ck_fault BUSY
		"$FSS4_BR_FLOCK" -n 9 || ck_fault BUSY
	fi
	for file in "$current" "$previous" "$plan"; do
		if [ "$method" = checkpoint.query ]; then
			if [ "$rid" = CK_previous ] && [ "$file" != "$previous" ]; then continue; fi
			if [ "$rid" = CK_latest ] && [ "$file" != "$current" ]; then continue; fi
		fi
		[ ! -L "$file" ] && { [ ! -e "$file" ] || ck_file "$file"; } || ck_fault DURABILITY_UNAVAILABLE
	done
	now="$(fss4_br_now_epoch)" || ck_fault TOOL_UNAVAILABLE
	ck_lookup
	fss4_br_guard_blocks "$txn" && ck_fault PROTECTED
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] && ! fss4_br_legacy_busy || ck_fault BUSY
	fss4_br_find_blocker "$txn" "" >/dev/null && ck_fault BUSY
	if [ -f "$current" ]; then
		ck_verify "$current" && before="$(rt_sha < "$current")" || ck_fault CORRUPT
		"$jq" -e --arg op "$sess_op" '.payload.operator==$op' "$current" >/dev/null || ck_fault FORBIDDEN
	fi
	if [ -f "$previous" ]; then
		ck_verify "$previous" && prior="$(rt_sha < "$previous")" || ck_fault CORRUPT
		"$jq" -e --arg op "$sess_op" '.payload.operator==$op' "$previous" >/dev/null || ck_fault FORBIDDEN
	fi
	ck_read || ck_fault STALE_RULES
	ck_space || ck_fault DURABILITY_UNAVAILABLE
	device="$(ck_device 2>/dev/null)" || device=""
	if [ "$method" = checkpoint.preview ]; then ck_preview; fi
	ck_publish
)
