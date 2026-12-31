#!/bin/sh
# Local, stopped-service settings restore. Only the bridge can source this
# code after authenticating a request. No client data becomes a DBus value,
# key, command, path, URL, legacy handler call or service action.

rs_fault() {
	fss4_br_emit_fault "$method" "$1" restore preview 0 "$rid" "" ""
	exit 0
}
rs_result() {
	"$jq" -cn --arg m "$method" --arg rid "$rid" --arg s "$1" '
		{v:1,kind:"response",method:$m,data:{requestId:$rid,state:$s}}'
	exit 0
}
rs_unknown() {
	fss4_br_emit_fault "$method" UNKNOWN restore query null "$rid" "" ""
	exit 0
}
rs_same_session() {
	local epoch=""
	ck_file "$sess_file" && [ "$(fss4_br_boot_id)" = "$boot_id" ] &&
		epoch="$(fss4_br_now_epoch)" && [ "$epoch" -ge "$sess_created" ] &&
		[ $((epoch - sess_created)) -lt "$FSS4_BR_TTL_SEC" ] &&
		"$jq" -e --arg op "$sess_op" --arg boot "$boot_id" --argjson t "$sess_created" '
			.operatorId==$op and .bootId==$boot and (.createdAtEpoch|tonumber)==$t' "$sess_file" >/dev/null &&
		[ "$(ck_device)" = "$device" ] && fss4_br_ws_available
}
rs_stopped() {
	local status="" file="" name=""
	[ "$(rt_value ss_basic_enable)" = 0 ] && status="$(rt_value ss_basic_status)" || return 1
	case "$status" in 0|"") ;; *) return 1 ;; esac
	for file in "$root"/proc/[0-9]*/comm; do
		[ -r "$file" ] && IFS= read -r name < "$file" || continue
		[ "$name" != xray ] || return 1
	done
	awk '$4=="0A" && $2 ~ /:(2765|5BA0|0D05)$/ {bad=1} END{exit bad?1:0}' \
		"$root/proc/net/tcp" "$root/proc/net/tcp6"
}
rs_cron() {
	cru l > "$w/crontab" 2>/dev/null && rt_sha < "$w/crontab"
}
rs_clear() {
	local file=""
	for file in "$txn"/*.active "$txn/inflight.json" "$txn/guard.json"; do
		[ "$file" != "$active" ] || continue
		[ ! -e "$file" ] && [ ! -L "$file" ] || return 1
	done
	! fss4_br_legacy_busy && ! fss4_br_find_blocker "$txn" "" >/dev/null
}
# Take the same legacy interlocks as existing writers. Preview and query
# only probe them; confirmation holds shared locks through compensation.
rs_interlock() {
	local names="" a="" b="" c=""
	names="$(fss4_br_legacy_lock_list)" || return 1
	set -f; set -- $names; set +f
	[ "$#" = 3 ] || return 1
	a="$(fss4_br_resolve_safe_path "$1")" && b="$(fss4_br_resolve_safe_path "$2")" &&
		c="$(fss4_br_resolve_safe_path "$3")" || return 1
	for file in "$a" "$b" "$c"; do
		[ -n "$file" ] && ! fss4_path_has_symlink "$file" && [ ! -L "$file" ] &&
			{ [ ! -e "$file" ] || [ -f "$file" ]; } || return 1
	done
	exec 5>>"$a" 6>>"$b" 7>>"$c" || return 1
	"$FSS4_BR_FLOCK" -s -n 5 && "$FSS4_BR_FLOCK" -s -n 6 && "$FSS4_BR_FLOCK" -s -n 7
}

# No partial restore. Require all non-restorable keys (node payloads,
# stable identities, bindings, DNS, grants, profiles, schedules and routes)
# to be identical. Never restore an old enabled bit. Independently validate
# both sides of every mutable field, including the values used for rollback.
rs_changes() {
	"$jq" -ce --slurpfile goal "$w/goal" '
		def group($k):
			if $k|test("^ss_basic_(row|node_cards|noserver|qrcode|tablet|dragable)\\z") then "preferences"
			elif $k|IN("ss_basic_status_mode","ss_basic_interval","ss_failover_s5") then "checks"
			elif $k|test("^ss_basic_(mcore|tfo|shunt_hot_reload|xray_node_hot_switch|no(netcheck|chnipcheck|frnipcheck|runcheck))\\z") then "performance"
			elif $k|test("^ss_acl_(default_(ports|udp|quic)|(port|udp|quic|name)_[1-9][0-9]{0,8})\\z") then "devices"
			elif $k|test("^ss_wan_(black|white)_(ip|domain)\\z") then "lists"
			else error("unrestorable") end;
		def ports: .=="all" or (split(",")|length>0 and length<=15 and all(.[];
			test("^[1-9][0-9]{0,4}\\z") and tonumber<=65535));
		def host: test("^[a-zA-Z0-9_.-]{1,253}\\z") and
			(split(".")|all(.[]; length>0 and length<=63 and (startswith("-") or endswith("-")|not)));
		def ipv4: split(".")|length==4 and all(.[];test("^(0|[1-9][0-9]{0,2})\\z") and (tonumber<=255));
		def ipv6: split("::") as $g | ($g|length)<=2 and
			([$g[]|select(length>0)|split(":")[]] |
				all(.[];test("^[a-fA-F0-9]{1,4}\\z")) and (if ($g|length)==1 then length==8 else length<8 end));
		def address: type=="string" and test("^[a-fA-F0-9.:]+(/[1-9][0-9]{0,2})?\\z") and
			(split("/") as $p | (($p[1] // "1")|tonumber) as $n |
			if $p[0]|contains(":") then $n<=128 and ($p[0]|ipv6) else $n<=32 and ($p[0]|ipv4) end);
		def list($k): . as $v | @base64d |
			(@base64)==$v and (split("\n")|all(.[]; .=="" or (if $k|endswith("_ip") then address else host end)));
		def valid($k):
			type=="string" and utf8bytelength<=16384 and (test("[[:cntrl:]]")|not) and
			(if $k=="ss_basic_row" then test("^(1[0-9]|2[0-7])\\z")
			elif $k=="ss_basic_interval" then IN("1","2","3","4","5")
			elif $k=="ss_basic_status_mode" then IN("once","serve")
			elif $k=="ss_failover_s5" then IN("1000","2000","3000","4000")
			elif $k|test("^ss_acl_(default_ports|port_)") then ports
			elif $k|startswith("ss_acl_name_") then test("^[a-zA-Z0-9_ .()一-鿿㐀-䶿-]{1,64}\\z")
			elif $k|startswith("ss_wan_") then list($k)
			else IN("0","1") end);
		. as $base | $goal[0] as $next |
		select(.meta==$next.meta and .meta.missing==0 and .kv.ss_basic_enable=="0" and
			(.kv|keys)==($next.kv|keys)) |
		[.kv|keys[] as $k | select(.[$k]!=$next.kv[$k]) |
			if (.[$k]|valid($k)) and ($next.kv[$k]|valid($k))
			then {key:$k,before:.[$k],after:$next.kv[$k],group:group($k)}
			else error("unsupported value") end] | select(length<=96 and (tojson|utf8bytelength)<=262144)
	' "$w/image" > "$w/changes" 2>/dev/null
}
rs_plan() {
	case "$slot" in latest) source="$txn/recovery/checkpoint.current" ;;
		previous) source="$txn/recovery/checkpoint.previous" ;;
		*) rs_fault INVALID_REQUEST ;;
	esac
	[ -e "$source" ] || rs_fault NOT_FOUND
	ck_verify "$source" && source_sum="$(rt_sha < "$source")" || rs_fault CORRUPT
	"$jq" -ceS --arg device "$device" --arg owner "$sess_op" '
		select(.payload.device==$device and .payload.operator==$owner and
			(.payload.image.kv.ss_basic_enable|IN("0","1"))) |
		.payload.image | .kv.ss_basic_enable="0"
	' "$source" > "$w/goal" || rs_fault INCOMPATIBLE
	ck_read && rs_changes || rs_fault INCOMPATIBLE
	"$jq" -e 'length>0' "$w/changes" >/dev/null || rs_fault NO_CHANGES
	# Keep a verified preimage of every changed field, never use the
	# currently selected slot or a live DBus value as rollback input.
	goal_hash="$(rt_sha < "$w/goal")" && cron="$(rs_cron)" && [ -n "$cron" ] || rs_fault TOOL_UNAVAILABLE
	current="$source"; ck_space || rs_fault DURABILITY_UNAVAILABLE
	rs_clear && rs_stopped && [ "$(rt_sha < "$source")" = "$source_sum" ] || rs_fault BUSY
	rs_same_session && fss4_br_check_dns_query 53 || rs_fault NETWORK_UNVERIFIED
	"$jq" -cn --arg rid "$rid" --arg slot "$slot" --arg base "$image_hash" --arg goal "$goal_hash" \
		--arg device "$device" --arg op "$sess_op" --arg boot "$boot_id" \
		--arg cron "$cron" --arg source "$source_sum" '
		{requestId:$rid,slot:$slot,base:$base,goal:$goal,device:$device,owner:$op,
		 boot:$boot,cron:$cron,source:$source}' > "$w/binding" || rs_fault DURABILITY_UNAVAILABLE
}
rs_preview() {
	"$jq" -c --argjson now "$now" '.+{at:$now}' "$w/binding" > "$w/new" &&
		fss4_br_atomic_copy_json "$plan" "$w/new" && cmp -s "$plan" "$w/new" &&
		digest="$(rt_sha < "$plan")" || rs_fault DURABILITY_UNAVAILABLE
	"$jq" -c --arg m "$method" --arg rid "$rid" --arg slot "$slot" --arg digest "$digest" \
		--slurpfile rows "$w/changes" '
		(reduce $rows[0][] as $row ({preferences:0,checks:0,performance:0,devices:0,lists:0};
			.[$row.group]+=1)) as $counts |
		.payload as $p | {v:1,kind:"response",method:$m,data:{requestId:$rid,state:"ready",writes:0,digest:$digest,
		 summary:($p.image.meta|{nodes,fields,legacySplit,changed:($rows[0]|length),created:$p.created,slot:$slot,counts:$counts})}}
	' "$source"
	exit 0
}

# The active marker is the interruption guard. It is durable before the
# first business write and cannot be cleared without the exact preimage,
# original operator and request, a verified end state and a durable receipt.
rs_marker() {
	ck_file "$active" && cp "$active" "$w/marker" &&
		"$jq" -e --arg rid "$rid" --arg op "$sess_op" '
			.requestId==$rid and .owner==$op and
			(.journal|test("^[0-9a-f]{64}\\z")) and (.digest|test("^[0-9a-f]{64}\\z"))
		' "$w/marker" >/dev/null
}
rs_lookup() {
	local state="" record=""
	if [ -e "$receipt" ]; then
		ck_file "$receipt" && state="$("$jq" -er --arg rid "$rid" --arg op "$sess_op" '
			select(.requestId==$rid and .owner==$op) | .state | select(IN("saved","restored"))
		' "$receipt")" || rs_fault CORRUPT
		record="$receipt"
	fi
	if rs_marker; then
		[ "$method" != restore.preview ] || rs_fault CONFLICT
		if [ "$method" = restore.confirm ]; then
			[ "$digest" = "$("$jq" -er .digest "$w/marker")" ] || rs_fault CONFLICT
		fi
		if [ "$method" = restore.recover ]; then
			if [ -n "$state" ]; then
				"$jq" -e --slurpfile m "$w/marker" 'del(.state)==$m[0]' "$receipt" >/dev/null || rs_result protected
			fi
			terminal="$state"
			return 0
		fi
		if fss4_br_probe_lock_free "$lock"; then rs_result protected; else rs_result running; fi
	fi
	if [ -n "$state" ]; then
		[ "$method" != restore.preview ] || rs_fault CONFLICT
		if [ "$method" = restore.confirm ]; then
			[ "$digest" = "$("$jq" -er .digest "$record")" ] || rs_fault CONFLICT
		fi
		rs_result "$state"
	fi
	case "$method" in
	restore.query)
		if ck_file "$plan" && "$jq" -e --arg rid "$rid" --arg op "$sess_op" --argjson now "$now" '
			.requestId==$rid and .owner==$op and .at+180>$now' "$plan" >/dev/null; then rs_fault PENDING; fi
		rs_fault NOT_FOUND ;;
	restore.recover) rs_fault NOT_FOUND ;;
	esac
}
rs_finish() {
	local state="$1"
	cmp -s "$active" "$w/marker" &&
		"$jq" -c --arg state "$state" '.+{state:$state}' "$w/marker" > "$w/receipt" &&
		fss4_br_atomic_copy_json "$receipt" "$w/receipt" && cmp -s "$receipt" "$w/receipt" &&
		cmp -s "$active" "$w/marker" && rm -f "$active" && fss4_br_sync_path "$txn" || rs_unknown
	rs_result "$state"
}

# In each direction compare the exact old value and read back the new one.
# No configuration data in command arguments, logs or public paths.
rs_write() {
	local direction="$1" key="" old="" value="" current_value=""
	if [ "$direction" = rollback ]; then
		"$jq" -r '.changes|reverse[]|.key' "$w/undo" > "$w/keys" || return 1
	else
		"$jq" -r '.changes[].key' "$w/undo" > "$w/keys" || return 1
	fi
	while IFS= read -r key; do
		case "$key" in ""|*[!a-zA-Z0-9_]*) return 1 ;; esac
		"$jq" -er --arg key "$key" --arg dir "$direction" '
			.changes[]|select(.key==$key)|
			if $dir=="rollback" then .after,.before else .before,.after end
		' "$w/undo" > "$w/pair" &&
			{ IFS= read -r old && IFS= read -r value; } < "$w/pair" || return 1
		current_value="$(rt_value "$key")" || return 1
		if [ "$direction" = rollback ] && [ "$current_value" = "$value" ]; then continue; fi
		[ "$current_value" = "$old" ] && rs_stopped && ! fss4_br_legacy_busy &&
			cmp -s "$active" "$w/marker" || return 1
		printf '%s\n' "$value" | env -i PATH="$PATH" /bin/sh -c '
			IFS= read -r value && export "$1=$value" && exec dbus save "$1"
		' fss4-restore "$key" 5>&- 6>&- 7>&- 9>&- >/dev/null 2>&1 || return 1
		current_value="$(rt_value "$key")" && [ "$current_value" = "$value" ] || return 1
	done < "$w/keys"
}
rs_verified() {
	ck_read && [ "$image_hash" = "$1" ] && [ "$(rs_cron)" = "$cron" ] &&
		rs_stopped && rs_clear && rs_same_session && fss4_br_check_dns_query 53
}
rs_recover() {
	local expected="" base="" hash=""
	# Under lock, never overwrite a third value or compensate an unrelated
	# change. Reconstruct BOTH canonical projections from the mixed image.
	rs_clear && rs_stopped && ck_file "$backup" && cp "$backup" "$w/undo" &&
		hash="$(rt_sha < "$w/undo")" &&
		"$jq" -e --arg hash "$hash" --arg device "$device" --slurpfile m "$w/marker" '
			$m[0].journal==$hash and .requestId==$m[0].requestId and .owner==$m[0].owner and
			.digest==$m[0].digest and .device==$device and
			(.changes|type=="array" and length>0 and length<=96 and length==(unique_by(.key)|length))
		' "$w/undo" >/dev/null && cmp -s "$active" "$w/marker" || rs_result protected
	base="$("$jq" -er .base "$w/undo")" && goal_hash="$("$jq" -er .goal "$w/undo")" &&
		cron="$("$jq" -er .cron "$w/undo")" && [ "$(rs_cron)" = "$cron" ] || rs_result protected
	# A crash after a terminal receipt was persisted is a cleanup-only case.
	case "$terminal" in
	saved|restored)
		expected="$base"; [ "$terminal" != saved ] || expected="$goal_hash"
		rs_verified "$expected" || rs_result protected
		rs_finish "$terminal" ;;
	esac
	ck_read && "$jq" -e --slurpfile undo "$w/undo" '
		.kv as $live|all($undo[0].changes[]; $live[.key]==.before or $live[.key]==.after)
	' "$w/image" >/dev/null || rs_result protected
	for side in before after; do
		"$jq" -ceS --arg side "$side" --slurpfile undo "$w/undo" '
			reduce $undo[0].changes[] as $field (.; .kv[$field.key]=$field[$side])
		' "$w/image" > "$w/$side" || rs_result protected
	done
	[ "$(rt_sha < "$w/before")" = "$base" ] && [ "$(rt_sha < "$w/after")" = "$goal_hash" ] &&
		cp "$w/before" "$w/image" && cp "$w/after" "$w/goal" && rs_changes &&
		"$jq" -e --slurpfile diff "$w/changes" '.changes==$diff[0]' "$w/undo" >/dev/null &&
		rs_write rollback && rs_verified "$base" || rs_result protected
	rs_finish restored
}
rs_commit() {
	local sum=""
	# A freshly authenticated connection is allowed. The operator and boot
	# are part of the plan, along with both full images and the slot digest.
	ck_file "$plan" && [ "$(rt_sha < "$plan")" = "$digest" ] &&
		"$jq" -e --argjson now "$now" --slurpfile binding "$w/binding" '
			.at<=$now and .at+180>$now and del(.at)==$binding[0]
		' "$plan" >/dev/null || rs_fault REPLAN
	"$jq" -c --arg digest "$digest" --slurpfile diff "$w/changes" '
		.+{digest:$digest,changes:$diff[0]}' "$w/binding" > "$w/undo" &&
		fss4_br_atomic_copy_json "$backup" "$w/undo" && cmp -s "$backup" "$w/undo" &&
		sum="$(rt_sha < "$backup")" && [ -n "$sum" ] &&
		"$jq" -cn --arg rid "$rid" --arg owner "$sess_op" --arg journal "$sum" --arg digest "$digest" '
			{requestId:$rid,owner:$owner,journal:$journal,digest:$digest}
		' > "$w/marker" || rs_fault DURABILITY_UNAVAILABLE
	rs_clear && ! fss4_br_guard_blocks "$txn" && rs_stopped && rs_same_session &&
		[ "$(rs_cron)" = "$cron" ] && [ "$(rt_sha < "$source")" = "$source_sum" ] &&
		ck_capture "$w/last" && cmp -s "$w/image" "$w/last" || rs_fault REPLAN
	trap '' HUP PIPE
	fss4_br_atomic_copy_json "$active" "$w/marker" && cmp -s "$active" "$w/marker" || rs_unknown
	if rs_write apply && rs_verified "$goal_hash"; then rs_finish saved; fi
	rs_recover
}

fss4_restore() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; rid=""; digest=""; terminal=""; slot=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || rs_fault TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || rs_fault TOOL_UNAVAILABLE
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	rid="$("$jq" -er '.data.requestId|select(type=="string" and test("^RS_[0-9a-f]{32}\\z"))' "$w/env.raw")" ||
		rs_fault INVALID_REQUEST
	"$jq" -e --arg method "$method" '
		keys==["data","kind","method","v"] and .v==1 and .kind=="request" and .method==$method and
		(.data|if $method=="restore.preview" then keys==["requestId","slot"] and (.slot|IN("latest","previous"))
		 elif $method=="restore.confirm" then keys==["digest","requestId"] and
			(.digest|type=="string" and test("^[0-9a-f]{64}\\z"))
		 else ($method|IN("restore.query","restore.recover")) and keys==["requestId"] end)
	' "$w/env.raw" >/dev/null || rs_fault INVALID_REQUEST
	plan="$txn/recovery/restore.plan"; receipt="$txn/recovery/$rid.receipt"
	active="$txn/restore.active"; backup="$txn/recovery/restore.undo"
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || rs_fault TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || rs_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" && [ ! -L "$lock" ] &&
		fss4_br_check_dir_path "$txn/recovery" 0 || rs_fault DURABILITY_UNAVAILABLE
	if [ "$method" != restore.query ]; then
		exec 9>>"$lock" || rs_fault BUSY
		"$FSS4_BR_FLOCK" -n 9 || rs_fault BUSY
	fi
	for file in "$active" "$backup" "$plan" "$receipt"; do
		[ ! -L "$file" ] && { [ ! -e "$file" ] || ck_file "$file"; } || rs_fault DURABILITY_UNAVAILABLE
	done
	now="$(fss4_br_now_epoch)" || rs_fault TOOL_UNAVAILABLE
	if [ "$method" = restore.confirm ]; then digest="$("$jq" -er .data.digest "$w/env.raw")" || rs_fault INVALID_REQUEST; fi
	rs_lookup
	device="$(ck_device)" && [ -n "$device" ] || rs_fault INCOMPATIBLE
	if [ "$method" = restore.recover ]; then
		rs_interlock || rs_fault BUSY
		trap '' HUP PIPE
		rs_recover
	fi
	fss4_br_guard_blocks "$txn" && rs_fault PROTECTED
	rs_clear || rs_fault BUSY
	rs_stopped || rs_fault SERVICE_ACTIVE
	if [ "$method" = restore.preview ]; then
		slot="$("$jq" -er .data.slot "$w/env.raw")" || rs_fault INVALID_REQUEST
		rs_plan
		rs_preview
	fi
	ck_file "$plan" && [ "$(rt_sha < "$plan")" = "$digest" ] &&
		slot="$("$jq" -er --arg rid "$rid" --arg op "$sess_op" --arg boot "$boot_id" '
			select(.requestId==$rid and .owner==$op and .boot==$boot)|.slot
		' "$plan")" || rs_fault REPLAN
	rs_interlock || rs_fault BUSY
	rs_plan
	rs_commit
)
