#!/bin/sh
# Sourced only from the authenticated RPC bridge. Download once to a private
# RAM slot. Only confirmation may create a recovery point and install files.
ru_fail() {
	fss4_br_emit_fault "$method" "$1" ruleUpdate preview 0 "$rid" "" ""
	exit 0
}
ru_source() {
	local file="$1" out="$2" limit="$3" status="" now="" seconds=""
	now="$(fss4_br_now_epoch)" && [ "$now" -ge "$started" ] || return 1
	seconds=$((started + 80 - now))
	[ "$seconds" -gt 0 ] || return 1
	[ "$seconds" -le 25 ] || seconds=25
	# Do not read curlrc, follow redirects or honor a URL supplied by a client.
	# Limit writes even when Transfer-Encoding is chunked on older curl builds.
	status="$(
		# BusyBox ash and dash count 512-byte blocks.
		ulimit -f $(((limit + 511) / 512)) || exit 1
		"$curl" -q --proto '=https' --silent --fail --max-filesize "$limit" --connect-timeout 8 \
			--max-time "$seconds" --output "$out" --write-out '%{http_code}' \
			"https://raw.githubusercontent.com/astralmagic/Fancyss-Horizon/lts/rules_ng/$file"
	)" && [ "$status" = 200 ] && [ -s "$out" ] && [ "$(wc -c < "$out")" -le "$limit" ]
}
ru_manifest() {
	rt_valid_json "$1" && "$jq" -e --rawfile files "$w/files" '
		def digits: tostring | test("^[0-9]{1,12}\\z");
		. as $m | all(($files|split("\n")[]|select(length>0)); . as $file |
			$m[$file|split(".")[0]] |
			.name==$file and (.date|type=="string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}\\z")) and
			(.md5|type=="string" and test("^[0-9a-f]{32}\\z")) and (.count|digits)) and
			(.chnroute.count_ip|digits)
	' "$1" >/dev/null
}
ru_hash_file() {
	[ -s "$1" ] && [ -f "$1" ] && [ ! -L "$1" ] && rt_sha < "$1"
}
ru_inventory() {
	local folder="$1" name="" sum=""
	: > "$w/inventory" || return 1
	for name in $files rules.json.js; do
		sum="$(ru_hash_file "$folder/$name")" && [ "${#sum}" = 64 ] &&
			printf '%s %s\n' "$sum" "$name" >> "$w/inventory" || return 1
	done
	rt_sha < "$w/inventory"
}
ru_context() {
	local key="" value=""
	: > "$w/values" || return 1
	for key in fss_data_schema ss_basic_version_local ss_basic_enable ss_basic_mode ss_basic_dns_plan \
		ssconf_basic_node fss_node_current fss_node_current_identity ss_basic_shunt_default_node \
		ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ss_basic_shunt_default_dialer_node_identity \
		ss_basic_shunt_rules ss_basic_shunt_unified ss_basic_shunt_custom_presets ss_basic_proxy_ipv6 \
		fss_node_config_ts fss_node_catalog_ts; do
		value="$(rt_value "$key")" && printf '%s\000' "$value" >> "$w/values" || return 1
	done
	rt_sha < "$w/values"
}
ru_capacity() {
	local available="" needed="" old_size="" file="" total=0
	available="$(df -Pk "$1" | awk 'END{print $(NF-2)}')" || return 1
	case "$available" in ""|*[!0-9]*) return 1 ;; esac
	needed="$(du -sk "$stage" | awk 'NR==1{print $1}')" || return 1
	case "$needed" in ""|*[!0-9]*) return 1 ;; esac
	for file in $files rules.json.js; do
		old_size="$(wc -c < "$live/$file")" || return 1
		[ "$old_size" -le 2097152 ] || return 1
		total=$((total + old_size / 1024 + 1))
	done
	[ "$available" -gt $((needed + total + 2048)) ]
}
ru_live() {
	[ "$(rt_value ss_basic_enable)" = "$enabled" ] || return 1
	if [ "$enabled" = 0 ]; then ux_running before; return $?; fi
	# ux_running checks the API only for shunt and hot-switch Xray.
	[ -f "$service" ] && [ ! -L "$service" ] && ux_running before
}
ru_owner() {
	local current=""
	case "$(rt_value ss_basic_mode)" in
	7) fss4_rt_owner ;;
	1|2|3|5)
		current="$(fss4_rt_single)" && [ -n "$current" ] || return 1
		printf '%s\n' "${current% *}" ;;
	*) return 1 ;;
	esac
}
ru_collect() {
	local key="" name="" expected="" actual="" staged=""
	ru_source rules.json.js "$w/online" 65536 && ru_manifest "$w/online" || return 1
	# Only the published filenames below may enter the filesystem. Preserve
	# local-only entries and the separately managed adslist unchanged.
	"$jq" -c --slurpfile remote "$w/online" --rawfile files "$w/files" '
		reduce ($files|split("\n")[]|select(length>0)|split(".")[0]) as $k
			(.; if .[$k].date > $remote[0][$k].date then error("older batch") else .[$k]=$remote[0][$k] end)
	' "$live/rules.json.js" > "$stage/rules.json.js" || return 1
	: > "$w/changes" || return 1
	for name in $files; do
		key="${name%.*}"
		expected="$("$jq" -er --arg k "$key" '.[$k].md5' "$stage/rules.json.js")" || return 1
		actual="$(md5sum "$live/$name")" || return 1
		staged="$stage/$name"
		if [ "${actual%% *}" = "$expected" ]; then
			cp "$live/$name" "$staged" || return 1
			"$jq" -e --arg k "$key" --slurpfile old "$live/rules.json.js" '.[$k]==$old[0][$k]' "$w/online" >/dev/null && continue
		else
			ru_source "$name" "$staged" 2097152 || return 1
			actual="$(md5sum "$staged")" && [ "${actual%% *}" = "$expected" ] || return 1
			case "$name" in
			*.gz) (ulimit -f 8192 && gzip -dc "$staged" > "$w/plain") && [ -s "$w/plain" ] || return 1
				rm -f "$w/plain" || return 1 ;;
			esac
		fi
		printf '%s\n' "$name" >> "$w/changes" || return 1
	done
}
ru_preview() {
	local source_hash="" base="" context="" after="" now=""
	curl="$root/koolshare/bin/curl-fancyss"
	[ -x "$curl" ] || ru_fail TOOL_UNAVAILABLE
	ru_manifest "$live/rules.json.js" && base="$(ru_inventory "$live")" && context="$(ru_context)" || ru_fail STALE_RULES
	# Only one preview slot. A newer preview invalidates the old digest.
	rm -f "$plan" || ru_fail DURABILITY_UNAVAILABLE
	ru_collect || ru_fail DOWNLOAD_FAILED
	after="$(ru_inventory "$live")" && [ "$after" = "$base" ] && [ "$(ru_context)" = "$context" ] || ru_fail STALE_RULES
	if [ ! -s "$w/changes" ]; then
		"$jq" -cn --arg m "$method" --arg id "$rid" \
			'{v:1,kind:"response",method:$m,data:{requestId:$id,state:"unchanged",writes:0}}'
		exit 0
	fi
	ru_capacity "$live" && ru_capacity "$txn" || ru_fail DURABILITY_UNAVAILABLE
	ru_live || ru_fail BASE_NOT_LOADED
	source_hash="$(ru_inventory "$stage")" && now="$(fss4_br_now_epoch)" &&
		"$jq" -cn --arg id "$rid" --arg op "$sess_op" --arg boot "$boot_id" --arg old "$base" \
			--arg new "$source_hash" --arg config "$context" --arg at "$now" --arg owner "$old_owner" \
			--arg routes "$old_routes" --argjson enabled "$enabled" --rawfile changes "$w/changes" \
			'{requestId:$id,operator:$op,boot:$boot,before:$old,after:$new,context:$config,at:($at|tonumber),
			 owner:$owner,routes:$routes,reload:($enabled==1),files:($changes|split("\n")|map(select(length>0)))}' > "$plan" &&
		digest="$(ru_hash_file "$plan")" || ru_fail DURABILITY_UNAVAILABLE
	"$jq" -c --arg m "$method" --arg hash "$digest" \
		'{v:1,kind:"response",method:$m,data:{requestId,state:"ready",writes:0,reload,files,digest:$hash}}' "$plan"
	exit 0
}
ru_reply() {
	local reply="$1" held=false
	if [ -f "$active" ] &&
		"$jq" -e --arg id "$rid" '.requestId==$id' "$active" >/dev/null &&
		fss4_br_probe_lock_free "$lock"; then held=true; fi
	"$jq" -ce --arg m "$method" --arg op "$sess_op" --arg id "$rid" --argjson held "$held" '
		select(.operator==$op and .requestId==$id and
			(.state|IN("running","saved","applied","restored","protected"))) |
		{v:1,kind:"response",method:$m,data:{requestId,state:(if $held then "protected" else .state end),files,digest,stats}}
	' "$reply" || ru_fail NOT_FOUND
	exit 0
}
ru_query() {
	# If a confirmation disappeared before the write marker, don't let the
	# client forget it while the corresponding plan can still be accepted.
	if [ -f "$task" ]; then ru_reply "$task"; fi
	if [ -f "$active" ]; then ru_reply "$active"; fi
	if [ -d "$slot" ]; then
		fss4_br_check_dir_path "$slot" 0 && [ -f "$slot/control" ] && [ ! -L "$slot/control" ] &&
			[ ! -L "$plan" ] || ru_fail DURABILITY_UNAVAILABLE
		exec 7<"$slot/control" || ru_fail BUSY
		"$FSS4_BR_FLOCK" -s -n 7 || ru_fail BUSY
		if [ -f "$task" ]; then ru_reply "$task"; fi
		if [ -f "$active" ]; then ru_reply "$active"; fi
		if [ -f "$plan" ]; then
			now="$(fss4_br_now_epoch)" || ru_fail TOOL_UNAVAILABLE
			"$jq" -e --arg op "$sess_op" --arg id "$rid" --arg boot "$boot_id" --argjson t "$now" '
				.operator==$op and .requestId==$id and .boot==$boot and .at+180>$t
			' "$plan" >/dev/null && ru_fail PENDING
		fi
	fi
	ru_fail NOT_FOUND
}
ru_receipt() {
	"$jq" -cn --slurpfile plan "$plan" --slurpfile current "$live/rules.json.js" \
		--arg state "$1" --arg digest "$digest" '
		$plan[0] | {requestId,operator,files,state:$state,digest:$digest,
		 stats:(if ($state=="saved" or $state=="applied") then
			($current[0] | {gfwlist:{date:.gfwlist.date,count:.gfwlist.count},
			 chnlist:{date:.chnlist.date,count:.chnlist.count},chnroute:{date:.chnroute.date,count:.chnroute.count,count_ip:.chnroute.count_ip}})
		 else null end)}
	' > "$w/result" && fss4_br_atomic_copy_json "$2" "$w/result"
}
ru_backup() {
	local file=""
	fss4_br_check_dir_path "$backup" 1 || return 1
	for file in $files rules.json.js; do
		[ ! -L "$backup/$file" ] && [ ! -d "$backup/$file" ] &&
			cp "$live/$file" "$backup/$file" && fss4_br_sync_path "$backup/$file" || return 1
	done
	[ "$(ru_inventory "$backup")" = "$before" ] &&
		fss4_br_atomic_copy_json "$backup/plan" "$plan" && fss4_br_sync_path "$backup"
}
ru_replace() {
	local src="$1" dest="$2" scratch="$live/.rule-$rid"
	[ ! -L "$scratch" ] && [ ! -e "$scratch" ] && [ ! -L "$dest" ] &&
		cp "$src" "$scratch" && chmod 644 "$scratch" && cmp -s "$src" "$scratch" &&
		fss4_br_sync_path "$scratch" && mv -f "$scratch" "$dest" && fss4_br_sync_path "$live" &&
		cmp -s "$src" "$dest"
}
ru_install() {
	local file=""
	: > "$w/replaced" || return 1
	while IFS= read -r file; do
		cmp -s "$live/$file" "$backup/$file" && printf '%s\n' "$file" >> "$w/replaced" &&
			ru_replace "$stage/$file" "$live/$file" || return 1
	done < "$w/install"
	[ "$(ru_inventory "$live")" = "$after" ] && [ "$(ru_context)" = "$context" ] || return 1
	if [ "$enabled" = 1 ]; then
		[ -n "$old_owner" ] && [ "$(ru_owner)" = "$old_owner" ] || return 1
		restarted=yes
		/bin/sh "$service" restart 9>&- 7>&- </dev/null >/dev/null 2>&1 &&
			ux_running apply || return 1
	else
		ru_live || return 1
	fi
	[ "$(ru_inventory "$live")" = "$after" ] && [ "$(ru_context)" = "$context" ]
}
ru_restore() {
	local file="" failed_owner="" restored_owner=""
	[ "$(ru_inventory "$backup")" = "$before" ] || return 1
	rm -f "$live/.rule-$rid" || return 1
	awk '{a[NR]=$0} END{for (i=NR;i>0;i--)print a[i]}' "$w/replaced" > "$w/reverse" || return 1
	while IFS= read -r file; do
		cmp -s "$backup/$file" "$live/$file" && continue
		# A third writer's change must never be overwritten.
		cmp -s "$stage/$file" "$live/$file" && ru_replace "$backup/$file" "$live/$file" || return 1
	done < "$w/reverse"
	[ "$(ru_inventory "$live")" = "$before" ] && [ "$(ru_context)" = "$context" ] || return 1
	if [ "$enabled" = 1 ]; then
		if [ "$restarted" = yes ]; then
			failed_owner="$(ru_owner)" || failed_owner=""
			/bin/sh "$service" restart 9>&- 7>&- </dev/null >/dev/null 2>&1 &&
				restored_owner="$(ru_owner)" && [ -n "$restored_owner" ] &&
				[ "$restored_owner" != "$failed_owner" ] && [ "$restored_owner" != "$old_owner" ] || return 1
		fi
		ux_running restore || return 1
	else
		ru_live || return 1
	fi
	[ "$(ru_inventory "$live")" = "$before" ] && [ "$(ru_context)" = "$context" ]
}
ru_confirm() {
	local before="" after="" context="" restarted=no state=protected now=""
	[ "$(ru_hash_file "$plan")" = "$digest" ] && now="$(fss4_br_now_epoch)" &&
		"$jq" -e --arg op "$sess_op" --arg boot "$boot_id" --arg id "$rid" --argjson t "$now" --rawfile files "$w/files" '
			.operator==$op and .boot==$boot and .requestId==$id and .at<=$t and .at+180>$t and
			(.files|length>0 and length==(unique|length) and (.-($files|split("\n"))|length)==0)
		' "$plan" >/dev/null || ru_fail REPLAN
	before="$("$jq" -er .before "$plan")" && after="$("$jq" -er .after "$plan")" &&
		context="$("$jq" -er .context "$plan")" &&
		[ "$(ru_inventory "$stage")" = "$after" ] && [ "$(ru_inventory "$live")" = "$before" ] &&
		[ "$(ru_context)" = "$context" ] || ru_fail STALE_RULES
	ru_live && [ "$old_owner" = "$("$jq" -r .owner "$plan")" ] &&
		[ "$old_routes" = "$("$jq" -r .routes "$plan")" ] || ru_fail BASE_NOT_LOADED
	ru_capacity "$live" && ru_capacity "$txn" && ru_backup &&
		"$jq" -er '.files[], "rules.json.js"' "$plan" > "$w/install" || ru_fail DURABILITY_UNAVAILABLE
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] &&
		[ "$(ru_context)" = "$context" ] && ! fss4_br_legacy_busy || ru_fail BUSY
	trap '' HUP PIPE
	ru_receipt running "$active" || ru_fail DURABILITY_UNAVAILABLE
	if ru_install; then
		if [ "$enabled" = 1 ]; then state=applied; else state=saved; fi
	elif ru_restore; then
		state=restored
	fi
	# A failed compensation or torn receipt must leave the global blocker
	# and the verified original files in place. Never replay confirmation.
	if ru_receipt "$state" "$task"; then
		if [ "$state" != protected ]; then
			rm -f "$active" && fss4_br_sync_path "$txn" ||
				{ fss4_br_emit_fault "$method" UNKNOWN ruleUpdate query null "$rid" "" ""; exit 0; }
		fi
		ru_reply "$task"
	fi
	fss4_br_emit_fault "$method" UNKNOWN ruleUpdate query null "$rid" "" ""
	exit 0
}
fss4_rule_update() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; rid=""; digest=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || ru_fail TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || ru_fail TOOL_UNAVAILABLE
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	rid="$("$jq" -er '.data.requestId | select(type=="string" and test("^RU_[a-f0-9]{32}\\z"))' "$w/env.raw")" || ru_fail INVALID_REQUEST
	"$jq" -e --arg m "$method" '
		keys==["data","kind","method","v"] and .kind=="request" and .method==$m and .v==1 and
		(.data | if $m=="ruleUpdate.confirm" then keys==["digest","requestId"] and
			(.digest|type=="string" and test("^[a-f0-9]{64}\\z"))
		 else ($m|IN("ruleUpdate.query","ruleUpdate.preview")) and keys==["requestId"] end)
	' "$w/env.raw" >/dev/null || ru_fail INVALID_REQUEST
	hash="$(fss4_br_id_key "$rid")" || ru_fail TOOL_UNAVAILABLE
	task="$txn/recovery/ru-$hash.receipt"; active="$txn/rule-update.active"; backup="$txn/recovery/rules-v1"
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || ru_fail TOOL_UNAVAILABLE
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || ru_fail DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" && [ ! -L "$task" ] && [ ! -L "$active" ] &&
		fss4_br_check_dir_path "$txn/recovery" 0 || ru_fail DURABILITY_UNAVAILABLE
	slot="$root/tmp/fss4-rule-update-v1"; stage="$slot/stage"; plan="$slot/plan"
	if [ "$method" = ruleUpdate.query ]; then ru_query; fi
	if [ "$method" = ruleUpdate.confirm ]; then
		digest="$("$jq" -er .data.digest "$w/env.raw")" || ru_fail INVALID_REQUEST
	fi
	fss4_br_check_dir_path "$slot" 1 && [ ! -L "$slot/control" ] && [ ! -L "$plan" ] &&
		fss4_br_check_dir_path "$stage" 1 || ru_fail DURABILITY_UNAVAILABLE
	if [ -z "$root" ]; then
		[ "$(ls -nd "$slot" | awk '{print $3}')" = 0 ] || ru_fail DURABILITY_UNAVAILABLE
	fi
	exec 7>>"$slot/control" || ru_fail BUSY
	"$FSS4_BR_FLOCK" -n 7 || ru_fail BUSY
	if [ -f "$task" ]; then
		[ "$method" = ruleUpdate.confirm ] &&
			"$jq" -e --arg op "$sess_op" --arg hash "$digest" '.operator==$op and .digest==$hash' "$task" >/dev/null || ru_fail CONFLICT
		ru_reply "$task"
	fi
	FSS4_BR_TXN_ROOT="$txn"
	if [ "$method" = ruleUpdate.confirm ]; then
		exec 9>>"$lock" || ru_fail BUSY
		"$FSS4_BR_FLOCK" -n 9 || ru_fail BUSY
	else
		fss4_br_probe_lock_free "$lock" || ru_fail BUSY
	fi
	fss4_br_guard_blocks "$txn" && ru_fail PROTECTED
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] &&
		[ ! -e "$root/tmp/fancyss_rule_update.lock" ] && [ ! -L "$root/tmp/fancyss_rule_update.lock" ] || ru_fail BUSY
	if [ "$method" = ruleUpdate.confirm ]; then
		fss4_br_find_blocker "$txn" "" >/dev/null && ru_fail BUSY
	fi
	fss4_br_legacy_busy && ru_fail BUSY
	[ -f "$sess_file" ] && [ ! -L "$sess_file" ] && [ "$(fss4_br_boot_id)" = "$boot_id" ] || ru_fail UNAUTHORIZED
	service="$root/koolshare/ss/ssconfig.sh"; config="$root/koolshare/ss/xray.json"
	live="$(fss4_br_resolve_safe_path "$root/koolshare/ss/rules")" && [ -d "$live" ] &&
		! fss4_path_has_symlink "$live" && fss4_br_check_free_space "$txn" || ru_fail DURABILITY_UNAVAILABLE
	files="gfwlist.gz chnlist.gz chnroute.txt chnroute6.txt udplist.txt rotlist.txt white_list.txt black_list.txt block_list.txt apple_china.txt google_china.txt cdn_test.txt"
	printf '%s\n' $files > "$w/files" || ru_fail DURABILITY_UNAVAILABLE
	for name in $files rules.json.js; do [ ! -L "$stage/$name" ] || ru_fail DURABILITY_UNAVAILABLE; done
	old_owner=""; old_routes=""; action=ruleUpdate
	enabled="$(rt_value ss_basic_enable)" && schema="$(rt_value fss_data_schema)" || ru_fail STALE_RULES
	case "$enabled" in 1|0) ;; *) ru_fail STALE_RULES ;; esac
	started="$(fss4_br_now_epoch)" || ru_fail TOOL_UNAVAILABLE
	if [ "$method" = ruleUpdate.preview ]; then ru_preview; fi
	ru_confirm
)
