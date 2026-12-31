#!/bin/sh
# #292 / #293. Library only. No dispatch by $1, ACTION, HTTP or WS.
# A cron job explicitly sources this library, then calls ux_sync_due.
# Manual and scheduled writes share workspace locks, journals and readback.

ux_sync_job() {
	# Also used by subprof_rebuild_cron_jobs. Validate *all* fields before
	# constructing the fixed command, including inactive fields in old DBus.
	"$jq" -er --arg id "$1" '
		def n($a;$b): type=="string" and test("^(0|[1-9][0-9]?)\\z") and (tonumber >= $a and tonumber <= $b);
		def list($a;$b): type=="string" and length<=90 and
			(split(",")|length>0 and length==(unique|length) and all(.[];n($a;$b)));
		select(.id==$id and ($id|test("^[a-zA-Z0-9_]{1,20}\\z")) and
			(.url|type=="string" and startswith("https://"))) |
		.schedule | select(.native==true and .enabled==true and
			(.hour|n(0;23)) and (.minute|n(0;59)) and (.week|list(1;7)) and (.day|list(1;31)) and
			(.interval_unit|IN("1","2","3")) and
			(.interval_unit as $unit|.interval_value|n(1;({"1":59,"2":23,"3":30}[$unit]))) and
			((.custom_hours=="" and .type!="5") or (.custom_hours|list(0;23)))) |
		(if .type=="1" then "\(.minute) \(.hour) * * *"
		elif .type=="2" then "\(.minute) \(.hour) * * \(.week|split(",")|map(if .=="7" then "0" else . end)|join(","))"
		elif .type=="3" then "\(.minute) \(.hour) \(.day) * *"
		elif .type=="4" then
			if .interval_unit=="1" then "*/\(.interval_value) * * * *"
			elif .interval_unit=="2" then "\(.minute) */\(.interval_value) * * *"
			# BusyBox starts */N at day zero. Match the preview and gate from day one.
			else (.interval_value|tonumber) as $step |
				(if $step==1 then "*" else [range(1;32;$step)|tostring]|join(",") end) as $days |
				"\(.minute) \(.hour) \($days) * *" end
		elif .type=="5" then "\(.minute) \(.custom_hours) * * *" else empty end) +
		" sleep 0; . /koolshare/scripts/ss_fss4_sync.sh && ux_sync_due "+$id
	' "$2" > "$3" 2>/dev/null
}

ux_sync_authorized() {
	local id="$1" hash="$2" minute="" ticket="" request="" receipt=""
	[ "$(rt_value ss_basic_enable)" = 1 ] || return 1
	ticket="$txn/recovery/profile-$id-$hash.ticket"
	[ "${#hash}" = 64 ] && [ -f "$ticket" ] && [ ! -L "$ticket" ] &&
		request="$("$jq" -er --arg hash "$hash" 'select(.hash==$hash) | .requestId |
			select(type=="string" and test("^UX_[a-zA-Z0-9_-]{5,70}\\z"))' "$ticket")" &&
		receipt="$(rt_hash "$request")" || return 1
	# A crash between grant publication and the terminal receipt, or a
	# compensated write, must never authorize a future automatic import.
	receipt="$txn/recovery/ux-$receipt.receipt"
	[ -f "$receipt" ] && [ ! -L "$receipt" ] &&
		"$jq" -e --arg id "$id" --arg req "$request" --arg owner "$sess_op" '
			.action=="profile" and .profileId==$id and .requestId==$req and
			.owner==$owner and .schema==2 and .state=="saved"' "$receipt" >/dev/null || return 1
	ux_sync_job "$id" "$w/profile-old" "$w/due" && cmp -s "$w/due" "$w/profile-cron" || return 1
	if [ "$method" = workspace.confirm ]; then
		[ -f "$w/due-checked" ] && [ "$(cat "$w/due-checked")" = "$hash" ]
		return $?
	fi
	minute="$(date '+%M %H %d %w %s')" || return 1
	awk -v now="$minute" '
		function due(expr,value,min,items,i,n) {
			if (expr=="*") return 1
			if (expr~/^[*]\//) return ((value-min)%substr(expr,3))==0
			n=split(expr,items,",")
			for(i=1;i<=n;i++) if (items[i]+0==value+0) return 1
			return 0
		}
		{if(split(now,t," ")!=5 || !due($1,t[1],0) || !due($2,t[2],0) ||
			!due($3,t[3],1) || !due($5,t[4],0)) exit 1}
	' "$w/due" || return 1
	# Mark the minute under the workspace writer lock even on failed downloads.
	minute=$((${minute##* } / 60))
	ticket="$txn/recovery/profile-$id.minute"
	[ ! -L "$ticket" ] && { [ ! -e "$ticket" ] || [ "$(cat "$ticket")" -lt "$minute" ]; } || return 1
	printf '%s' "$minute" > "$ticket" && printf '%s' "$hash" > "$w/due-checked"
}

ux_sync_transport() {
	local policy="" default_policy="" agent="" mode="" target="" via="" owner=""
	default_policy="$(rt_value ss_basic_online_links_proxy)" && agent="$(rt_value ss_basic_online_ua)" || return 1
	"$jq" -er --arg proxy "$default_policy" --arg ua "$agent" '
		(.download.policy // "auto") as $policy |
		(if $policy=="inherit" then ({"1":"proxy","2":"direct"}[$proxy] // "auto") else $policy end) as $path |
		select($path|IN("auto","direct","proxy")) |
		(if .ua.mode=="custom" then .ua.custom
		 elif .ua.mode=="inherit" then ({"1":"curl","2":"v2rayn","3":"v2rayng","4":"shadowrocket"}[$ua] // "default")
		 elif .ua.mode=="auto" then "default" else (.ua.preset // "default") end) as $agent |
		select(($agent|type=="string" and test("^[A-Za-z0-9 ._/():+,-]{1,200}\\z")) and
			(.url|type=="string" and utf8bytelength<=2048 and
			test("^https://([A-Za-z0-9.-]+|\\[[a-fA-F0-9:]+\\])(:[1-9][0-9]{0,4})?([/?][^[:space:][:cntrl:]#<>\"\\\\]*)?\\z") and
			(test("%(0[aAdD]|00)")|not))) |
		$path, ("url = "+(.url|@json)),
		(if $agent=="curl" then empty else "user-agent = "+((if $agent=="default" then "fancyss|curl|v2rayN" else $agent end)|@json) end)
	' "$w/profile-old" > "$w/curl-config" 2>/dev/null || return 1
	IFS= read -r policy < "$w/curl-config" || return 1
	via=direct
	if [ "$policy" != direct ] && [ "$(rt_value ss_basic_enable)" = 1 ]; then
		mode="$(rt_value ss_basic_mode)" || return 1
		case "$mode" in
		7)
			[ "$(rt_value ss_basic_shunt_unified)" = 1 ] || return 1
			target="$(rt_value ss_basic_shunt_default_node)" || return 1 ;;
		1|2|3|5)
			# This proof covers both listeners, the active node and its config.
			# Bind both digests to the plan, including for non-Xray services.
			[ "$(rt_value ss_basic_status)" = 1 ] &&
				owner="$(fss4_rt_single)" && [ -n "$owner" ] || return 1
			via=proxy ;;
		*) return 1 ;;
		esac
		if [ "$mode" = 7 ] && [ "$target" != DIRECT ]; then
			case "$target" in ""|0*|*[!0-9]*) return 1 ;; esac
			[ "$(rt_value ss_basic_status)" = 1 ] && owner="$(fss4_rt_owner)" && [ -n "$owner" ] || return 1
			"$jq" -e --arg tag "proxy$target" '
				[.routing.rules[]|select(.ruleTag=="fss_default")|.outboundTag] as $out |
				($out|length==1) and ($out[0]==$tag or ($out[0]|startswith($tag+"_d"))) and
				([.routing.rules[]|select(.ruleTag=="fss_in_socks")|.outboundTag]==$out) and
				([.outbounds[]|select(.tag==$out[0])]|length==1)
			' "$config" >/dev/null 2>&1 || return 1
			via=proxy
		fi
	fi
	[ "$policy" != proxy ] || [ "$via" = proxy ] || return 1
	printf '%s\n' "$via" "$owner" "$target" > "$w/via"
}

ux_sync_fetch() {
	local id="$1" bin="$root/koolshare/bin" path="" code="" digest="" opts=""
	local mode="" tfo="" cc="" ai="" keep="" up="" dl="" include="" exclude=""
	[ -x "$bin/curl-fancyss" ] && [ -x "$bin/sub-tool" ] && IFS= read -r path < "$w/via" || return 1
	set -- --noproxy '*' --proxy ''
	[ "$path" != proxy ] || set -- --noproxy '' --proxy socks5h://127.0.0.1:23456
	# Credentials are read from stdin. Do not follow redirects or inherit a
	# proxy, curlrc, cookies, HTTP debug flags or a downgraded TLS policy.
	code="$(sed '1d' "$w/curl-config" | "$bin/curl-fancyss" -q --config - -g "$@" --proto '=https' \
		--max-time 30 --connect-timeout 8 --max-filesize 4194304 --silent --fail \
		--output "$w/feed" --write-out '%{http_code}' 2>/dev/null)" || return 1
	[ "$code" = 200 ] && [ -s "$w/feed" ] && [ "$(wc -c < "$w/feed")" -le 4194304 ] || return 1
	digest="$("$jq" -jr '.url' "$w/profile-old" | md5sum | cut -c1-4)" && [ "${#digest}" = 4 ] || return 1
	opts="$("$jq" -er '
		[(.subscribe_mode // "2"),(.hy2.tfo_switch // "2"),(.hy2.cg_opt // "bbr"),
		 (if .flags.allow_insecure then "1" else "0" end),(if .filter.keep_info_node==false then "0" else "1" end),
		 (.hy2.up // ""),(.hy2.dl // ""),(.filter.include // ""),(.filter.exclude // "")] |
		select((.[0]|IN("1","2","3","5")) and (.[1]|IN("0","1","2")) and (.[2]|IN("reno","bbr","brutal","force-brutal")) and
			all(.[5:7][];test("^([1-9][0-9]{0,5})?\\z")) and
			all(.[7:][];type=="string" and length<=300 and (test("[[:cntrl:]]|://")|not))) | join("\u001f")
	' "$w/profile-old")" || return 1
	IFS="$(printf '\037')" read -r mode tfo cc ai keep up dl include exclude <<EOF
$opts
EOF
	set -- parse-uri-lines --input "$w/feed" --output "$w/parsed" --format fancyss --mode "$mode" --pkg-type "$edition" \
		--profile-id "$id" --airport-identity "profile_$id" --source-scope "profile_$id" --source-url-hash "$digest" \
		--sub-ai "$ai" --hy2-tfo-switch "$tfo" --hy2-cg-opt "$cc" --keep-info-node "$keep" \
		--log-output "$w/parse-log" --log-level summary --summary-output "$w/parse-summary"
	[ -z "$include" ] || set -- "$@" --include-pattern "$include"
	[ -z "$exclude" ] || set -- "$@" --exclude-pattern "$exclude"
	[ -z "$up" ] || set -- "$@" --hy2-up "$up"
	[ -z "$dl" ] || set -- "$@" --hy2-dl "$dl"
	"$bin/sub-tool" "$@" >/dev/null 2>&1 && [ -s "$w/parsed" ] && [ "$(wc -c < "$w/parsed")" -le 1048576 ]
}

# Read every schema-2 row, not just the selected source. Reject orphaned
# rows, stale order, cross-profile tags and ambiguous identity matches.
ux_sync_inventory() {
	local id="$1" order="" next=""
	order="$(rt_value fss_node_order)" && next="$(rt_value fss_node_next_id)" || return 1
	dbus list fss_node_ > "$w/sync-list" 2>/dev/null || return 1
	"$jq" -RnecS --arg order "$order" --arg next "$next" --arg id "$id" '
		(if $order=="" then [] else $order|split(",") end) as $ids |
		select($ids|length<=512 and length==(unique|length) and all(.[];test("^[1-9][0-9]{0,8}\\z"))) |
		[inputs|select(test("^fss_node_[0-9]+="))|index("=") as $i |
			.[9:$i] as $k | .[($i+1):]|@base64d|fromjson |
			if (._schema|tostring)=="2" and (._id|tostring)==$k and (._identity|type=="string" and length>0) and
				((._profile_id!=$id and ._source_scope!=("profile_"+$id) and ._source_scope!=$id) or
				 (._profile_id==$id and ._source_scope==("profile_"+$id) and ._source=="subscribe"))
			then . else error("invalid inventory") end] | sort_by(._id|tostring) as $rows |
		select(($ids|sort)==($rows|map(._id|tostring))) |
		(($ids|map(tonumber)|max // 0)+1) as $min |
		(if ($next=="" or $next=="0") then $min else ($next|select(test("^[1-9][0-9]{0,8}\\z"))|tonumber) end) as $cursor |
		select($cursor>=$min) | {order:$ids,next:$cursor,rows:$rows}
	' "$w/sync-list" > "$w/inventory" 2>/dev/null
}

ux_sync_candidates() {
	local id="$1" at="$2"
	# sub-tool emits legacy fancyss JSONL. Decode the same protocol fields
	# as ss_node_subscribe's schema-2 writer. Never import row IDs, role
	# assignments, references, raw JSON overrides or ownership from a feed.
	"$jq" -sceS --arg id "$id" --arg edition "$edition" --argjson at "$at" --slurpfile inv "$w/inventory" '
		def check($ok): if $ok then . else error("invalid feed") end;
		def decode($k): if has($k) and ._b64_mode!="raw" then .[$k] |= @base64d else . end;
		def host: type=="string" and length<=253 and test("^[a-zA-Z0-9_.:-]+\\z");
		def port: tostring|test("^[1-9][0-9]{0,4}\\z") and tonumber<=65535;
		def ports: type=="string" and length>0 and length<=1024 and
			all(split(",")[]; split("-") |
				(length==1 or length==2) and all(.[];port) and
				(length==1 or (.[0]|tonumber)<=(.[1]|tonumber)));
		def endpoint:
			if .type=="8" then (.hy2_server|host) and (.hy2_port|ports)
			elif .type=="9" then (.anytls_server|host) and (.anytls_port|port)
			elif .type=="6" then (.naive_server|host) and (.naive_port|port)
			elif .type=="7" then (.tuic_json|fromjson|.relay.server|type=="string" and test("^[a-zA-Z0-9_.:\\[\\]-]+:[0-9]+\\z"))
			else (.server|host) and (.port|port) end;
		def clean:
			check(._profile_id==$id and ._source_scope==("profile_"+$id) and
				(._source // "subscribe")=="subscribe" and
				(._identity_primary|test("^[a-f0-9]{8}\\z")) and (._identity_secondary|test("^[a-f0-9]{8}\\z")) and
				._identity==(._identity_primary+"_"+._identity_secondary) and
				(.name|type=="string" and length>0 and length<=128) and
				((.type|IN("0","1","3","4","5","8")) or ($edition=="full" and (.type|IN("6","7","9")))) and
				(._dialer_proxy // "")=="" and (._clash_dialer_proxy_raw // "")=="" and
				(.xray_json // "")=="" and (.v2ray_json // "")=="" and
				(.xray_use_json|tostring)!="1" and (.v2ray_use_json|tostring)!="1") |
			with_entries(select(.value!="" and .value!=null and
				((.key|startswith("_")|not) or (.key|IN("_identity","_identity_primary","_identity_secondary",
					"_source_scope","_source_url_hash","_profile_id","_airport_identity","_b64_mode"))))) |
			decode("password")|decode("naive_pass")|decode("tuic_json")|
			check(endpoint and all(to_entries[]; (.key|test("^[a-zA-Z0-9_]+\\z")) and
				(.value|type=="string" and (test("[[:cntrl:]]")|not)))) |
			(if .type=="4" then .xray_prot=(.xray_prot // "vless") else . end) |
			del(.server_ip,.latency,.ping,.uid) + {_source:"subscribe",_schema:2,_identity_ver:"1",_b64_mode:"raw"};
		$inv[0] as $catalog | ($catalog.rows|map(select(._profile_id==$id))) as $old |
		check(length>0 and length<=512) | map(clean) |
		check((map(._identity_primary)|unique|length)==length and (map(._identity_secondary)|unique|length)==length) |
		reduce .[] as $node ({next:$catalog.next,order:$catalog.order,add:0,update:0,writes:[]};
			[$old[]|select(._identity_primary==$node._identity_primary or ._identity_secondary==$node._identity_secondary)] as $hits |
			check(($hits|length)<=1 and all($catalog.rows[]; ._profile_id==$id or ._identity!=$node._identity)) |
			$hits[0] as $prior |
			if $prior!=null and $prior._identity==$node._identity then .
			else
				(if $prior==null then .next|tostring else $prior._id|tostring end) as $row |
				($node+{_id:$row,_rev:(($prior._rev // 0|tonumber)+1),
					_created_at:($prior._created_at // ($at*1000)),_updated_at:($at*1000)}) as $payload |
				check(($payload|tojson|@base64|length)<=8192 and
					all($catalog.rows[]; (._dialer_proxy|tostring)!=$row and ._dialer_proxy_identity!=$payload._identity and
						($prior==null or ._dialer_proxy_identity!=$prior._identity))) |
				.writes+=[{before:$prior,doc:$payload}] |
				if $prior==null then .add+=1 | .order+=[$row] | .next+=1 else .update+=1 end
			end) |
		check((.order|length)<=512 and .next<1000000000 and (.writes|tojson|utf8bytelength)<=196608) |
		{writes,order:(.order|join(",")),next,summary:{added:.add,updated:.update,removed:0,kept:(($old|length)-.update)}}
	' "$w/parsed" > "$w/candidates" 2>/dev/null
}

ux_sync_stage() {
	local id="$1" at="$2" n="" row="" old="" payload="" meta="" index=0
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_local_node.sh" || return 1
	"$jq" -ce '.summary' "$w/candidates" > "$w/sync-summary" || return 1
	n="$("$jq" -er '.writes|length' "$w/candidates")" || return 1
	while [ "$index" -lt "$n" ]; do
		"$jq" -ce --argjson i "$index" '.writes[$i]' "$w/candidates" > "$w/pair" &&
			"$jq" -ce '.doc' "$w/pair" > "$w/sync-node" && row="$("$jq" -er '._id' "$w/sync-node")" || return 1
		ux_local_unreferenced "$row" "$w/sync-node" || return 1
		old="$(rt_value "fss_node_$row")" || return 1
		if "$jq" -e '.before!=null' "$w/pair" >/dev/null; then
			printf '%s' "$old" | "$jq" -Rce '@base64d|fromjson' > "$w/old-row" &&
				"$jq" -e --slurpfile old "$w/old-row" '.before==$old[0] and (.before._dialer_proxy // "")==""' "$w/pair" >/dev/null &&
				ux_local_unreferenced "$row" "$w/old-row" || return 1
		else
			[ -z "$old" ] && ! fss4_br_dbus_key_exists "fss_node_$row" || return 1
		fi
		payload="$("$jq" -er 'tojson|@base64' "$w/sync-node")" && ux_stage "fss_node_$row" "$payload" || return 1
		index=$((index+1))
	done
	if [ "$n" -gt 0 ]; then
		meta="$("$jq" -er '.order' "$w/candidates")" && ux_stage fss_node_order "$meta" &&
			meta="$("$jq" -er '.next' "$w/candidates")" && ux_stage fss_node_next_id "$meta" &&
			ux_local_revisions || return 1
	fi
	[ -s "$w/profile-state" ] || printf '{}' > "$w/profile-state" || return 1
	meta="$("$jq" -er --arg id "$id" --argjson at "$at" --slurpfile summary "$w/sync-summary" '
		.+{id:$id,version:1,last_ok_ts:$at,last_error_ts:0,last_error:"",sync_summary:$summary[0]}|tojson|@base64
	' "$w/profile-state")" && [ "${#meta}" -le 8192 ] && ux_stage "ss_subprof_${id}_state" "$meta"
}

ux_sync_failure() {
	# Only a locally approved scheduler may record a failed check. A manual
	# preview that failed never creates a confirmable "no changes" plan.
	local id="$1" at="$2" meta=""
	[ "${ux_local_cron:-}" = 1 ] && : > "$w/changes" || return 1
	[ -s "$w/profile-state" ] || printf '{}' > "$w/profile-state" || return 1
	printf '{"added":0,"updated":0,"removed":0,"kept":0}\n' > "$w/sync-summary" &&
		meta="$("$jq" -er --arg id "$id" --argjson at "$at" '
			.+{id:$id,version:1,last_error_ts:$at,last_error:"SYNC_FAILED"}|tojson|@base64
		' "$w/profile-state")" && [ "${#meta}" -le 8192 ] && ux_stage "ss_subprof_${id}_state" "$meta"
}

ux_profile_sync() {
	local id="$1" cache="" binding="" at="" now="" hash=""
	[ "$schema" = 2 ] && "$jq" -e '.enabled==true and (.url|startswith("https://"))' "$w/profile-old" >/dev/null || return 1
	if [ "${ux_local_cron:-}" = 1 ]; then
		hash="$("$jq" -er '.params.before' "$input")" && ux_sync_authorized "$id" "$hash" || return 1
		cache="$w/cron-candidate"
	else
		cache="$root/tmp/fss4-sync-v1"
		fss4_br_check_dir_path "$cache" 1 && [ "$(stat -c %u "$cache")" = "$(stat -c %u "$w")" ] || return 1
		cache="$cache/preview"
	fi
	now="$(fss4_br_now_epoch)" || return 1
	if [ "$method" = workspace.confirm ] && [ "${ux_local_cron:-}" = 1 ] && [ -s "$w/sync-failure" ]; then
		ux_sync_failure "$id" "$(cat "$w/sync-failure")"
		return $?
	fi
	if [ "$method" = workspace.preview ]; then
		rm -f "$cache" || return 1
		if ! ux_sync_transport || ! cp "$w/via" "$w/download-via" || ! ux_sync_fetch "$id"; then
			printf '%s' "$now" > "$w/sync-failure" && ux_sync_failure "$id" "$now"
			return $?
		fi
	fi
	ux_sync_transport && ux_sync_inventory "$id" || return 1
	if [ "$method" = workspace.preview ]; then
		cmp -s "$w/download-via" "$w/via" || return 1
	fi
	binding="$({ printf '%s\n' "$id" "$tok_hash" "$boot_id" "$digest" "$edition"; cat "$w/inventory" "$w/via"; } | rt_sha)" || return 1
	if [ "$method" = workspace.preview ]; then
		at="$now"
		if ! ux_sync_candidates "$id" "$at" || ! ux_sync_stage "$id" "$at"; then
			printf '%s' "$now" > "$w/sync-failure" && ux_sync_failure "$id" "$now"
			return $?
		fi
		"$jq" -ce --arg binding "$binding" --argjson at "$at" '{binding:$binding,at:$at,plan:.}' \
			"$w/candidates" > "$w/preview" && fss4_br_atomic_copy_json "$cache" "$w/preview"
	else
		# One protected, single-use candidate, scoped like workspace.plan.
		# Recheck inventory + ownership and stage identical bytes, no re-fetch.
		[ -f "$cache" ] && [ ! -L "$cache" ] && cp "$cache" "$w/preview" || return 1
		at="$("$jq" -er --arg binding "$binding" --argjson now "$now" '
			select(.binding==$binding and .at<=$now and .at+120>$now)|.at
		' "$w/preview")" && rm -f "$cache" &&
			"$jq" -ce '.plan' "$w/preview" > "$w/candidates" && ux_sync_stage "$id" "$at"
	fi
}

# Never mint or expose a web session. This local request is constrained to
# one pre-authorized profile. Both workspace phases revalidate the schedule,
# profile ticket, inventory and guard, with a separate private plan.
ux_sync_tick() (
	umask 077
	[ "$0" = /koolshare/scripts/ss_fss4_sync.sh ] || exit 1
	FSS4_SKIP_BASE_SH=1
	. /koolshare/scripts/ss_fss4_bridge.sh &&
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" &&
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_workspace.sh" || exit 1
	FSS4_BR_JQ="$(fss4_pick_jq)" && FSS4_BR_SHA="$(fss4_pick_sha256)" && FSS4_BR_FLOCK="$(fss4_pick_flock)" &&
		FSS4_BR_WORK="$(fss4_mktemp_dir fss4-cron)" || exit 1
	trap 'rm -rf "$FSS4_BR_WORK"' EXIT
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; action=profile; ux_local_cron=1
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)")" &&
		fss4_br_check_dir_path "$txn" 0 && fss4_br_check_dir_path "$txn/recovery" 0 || exit 1
	id="$1"
	keys="ss_subprof_ids ss_subprof_$id ss_subprof_${id}_state"
	base="$(ux_projection)" && boot_id="$(fss4_br_boot_id)" && sess_op="$(fss4_br_get_operator)" &&
		before="$(rt_hash "$(rt_value "ss_subprof_$id")")" && state="$(rt_value "ss_subprof_${id}_state")" || exit 1
	[ -z "$state" ] || state="$(rt_hash "$state")" || exit 1
	sess_file="$w/local"
	printf '%s\n' "$boot_id" "$id" "$base" "$w" > "$sess_file" && tok_hash="$(rt_sha < "$sess_file")" || exit 1
	for method in workspace.preview workspace.confirm; do
		"$jq" -cn --arg m "$method" --arg id "$id" --arg base "$base" --arg old "$before" --arg state "$state" \
			--arg request "UX_cron_$tok_hash" '
			{v:1,method:$m,kind:"request",data:{requestId:$request,action:"profile",schema:2,base:$base,
				params:{op:"sync",id:$id,fields:{},before:$old,stateBefore:$state}}}' > "$w/env.raw" || exit 1
		# Several profiles can share a cron minute. Retry only a proven
		# pre-write lock conflict, never an interrupted or ambiguous commit.
		attempt=0
		while :; do
			fss4_workspace > "$w/reply" || exit 1
			"$jq" -e --arg m "$method" --arg id "UX_cron_$tok_hash" '
				.kind=="error" and .method==$m and .data.requestId==$id and
				.data.code=="BUSY" and .data.writes==0' "$w/reply" >/dev/null || break
			[ "$attempt" -lt 15 ] || exit 1
			attempt=$((attempt + 1))
			sleep 2
		done
		"$jq" -e --arg method "$method" '.kind=="response" and .method==$method and
			.data.state==(if $method=="workspace.preview" then "ready" else "saved" end)' "$w/reply" >/dev/null || exit 1
	done
	[ ! -e "$w/sync-failure" ]
)

ux_sync_due() {
	case "$1" in ""|*[!A-Za-z0-9_]*) return 1 ;; esac
	[ "${#1}" -le 20 ] && [ -z "${HTTP_UPGRADE:-}${REMOTE_ADDR:-}${ACTION:-}${REQUEST_METHOD:-}" ] || return 1
	env -i PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin \
		/bin/sh -c '. "$0" && ux_sync_tick "$1"' /koolshare/scripts/ss_fss4_sync.sh "$1" >/dev/null 2>&1
}
