#!/bin/sh
# Loaded under the workspace writer lock. Never pass an address, user-agent
# or profile document in a process argument.
ux_profile_cron_read() {
	local jobs="" id="$profile_id"
	jobs="$(cru l 2>/dev/null)" || return 1
	printf '%s\n' "$jobs" | awk -v id="$id" '
		BEGIN { job=substr("ssnodeprof_" id,1,31) }
		/#ssnodeupdate#/ {exit 1}
		/ss_node_subscribe[.]sh|ss_fss4_sync[.]sh/ && !/#ssnodeprof_[A-Za-z0-9._-]+#/ {exit 1}
		index($0,"#" job "#") {
			if (++n != 1 || !sub("[ \t]*#" job "#[ \t]*$", "")) exit 1
			for (i=1; i<=5; i++) if ($i !~ /^[0-9*,\/]+$/ || length($i)>90) exit 1
			if ($6!="sleep" || $7!~/^[0-9]+;$/) exit 1
			if (NF==11 && $8=="FSS_SUBSCRIBE_LOCK_WAIT=1" && $9=="/koolshare/scripts/ss_node_subscribe.sh" && $10=="3" && ("_" $11)==("_" id)) {}
			else if (NF==12 && $8=="." && $9=="/koolshare/scripts/ss_fss4_sync.sh" && $10=="&&" && $11=="ux_sync_due" && ("_" $12)==("_" id)) {}
			else exit 1
			$1=$1
			print
		}
	' > "$1"
}

ux_profile_schedule() {
	local profile_id="$1" enabled=""
	if ! "$jq" -e '.schedule.enabled==true' "$w/profile-old" >/dev/null &&
		{ [ "$2" = remove ] || ! "$jq" -e '.schedule.enabled==true' "$w/profile-next" >/dev/null; }; then
		[ ! -s "$w/profile-cron" ]
		return $?
	fi
	[ "${#profile_id}" -le 20 ] &&
		"$jq" -e --arg id "$profile_id" 'all(.[];.id==$id or .id[:20]!=$id)' "$w/profile-index" >/dev/null || return 1
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_schedule.sh" || return 1
	cron_job="ssnodeprof_$profile_id"
	cp "$w/profile-cron" "$w/schedule.before" && : > "$w/schedule.after" || return 1
	[ "$2" != remove ] || return 0
	"$jq" -e '.schedule.enabled' "$w/profile-next" >/dev/null || return 0
	[ "$schema" = 2 ] && . "$FSS4_BR_SCRIPT_DIR/ss_fss4_sync.sh" || return 1
	ux_sync_job "$profile_id" "$w/profile-next" "$w/sync-job" || return 1
	# Keep the grant private to this request until the plan, DBus changes
	# and scheduled job have all passed verification under the writer lock.
	if [ "$method" = workspace.confirm ] && "$jq" -e '.enabled' "$w/profile-next" >/dev/null; then
		ux_grant="$(rt_hash "$after")" && [ -n "$ux_grant" ] || return 1
	fi
	enabled="$(rt_value ss_basic_enable)" || return 1
	case "$enabled" in
	1) if "$jq" -e '.enabled' "$w/profile-next" >/dev/null; then cp "$w/sync-job" "$w/schedule.after" || return 1; fi ;;
	0|"") ;;
	*) return 1 ;;
	esac
}

ux_profile_publish_grant() {
	local dest="$txn/recovery/profile-$profile_id-$ux_grant.ticket" current=""
	current="$(rt_value "ss_subprof_$profile_id")" && [ "$(rt_hash "$current")" = "$ux_grant" ] &&
		[ ! -L "$dest" ] &&
		"$jq" -cn --arg hash "$ux_grant" --arg id "$rid" '{hash:$hash,requestId:$id}' > "$w/ticket" &&
		fss4_br_atomic_copy_json "$dest" "$w/ticket" && cmp -s "$w/ticket" "$dest"
}

ux_profile_guard() {
	local lock="" profile_id="$1"
	# Probe the legacy writer without creating files during preview. On confirm,
	# keep a shared lock until workspace exits. This also permits legacy_busy()
	# to continue its shared, read-only probes during staging and compensation.
	if [ "$method" = workspace.confirm ]; then
		lock="$(fss4_br_resolve_safe_path "$root/var/lock/node_subscribe.lock")" || return 1
		[ -n "$lock" ] && [ ! -L "$lock" ] && ! fss4_path_has_symlink "$lock" || return 1
		[ ! -e "$lock" ] || [ -f "$lock" ] || return 1
		exec 7>>"$lock" || return 1
		"$FSS4_BR_FLOCK" -s -n 7 || return 1
	fi
	fss4_br_legacy_busy && return 1
	ux_profile_cron_read "$w/profile-cron"
}

ux_profile_build() {
	# Retain fields this UI does not edit. Never replace a profile with a
	# normalized document derived from its masked display representation.
	"$jq" -ceS --slurpfile prior "$w/profile-old" '
		def clean: type=="string" and (test("[[:cntrl:]]")|not);
		def safe: clean and (test("://|(?:token|password|authorization|cookie)=";"i")|not);
		def url: clean and utf8bytelength<=2048 and
			test("^https?://([A-Za-z0-9.-]+|\\[[a-fA-F0-9:]+\\])(:[1-9][0-9]{0,4})?([/?][^[:space:]#<>\"\\\\]*)?\\z") and
			(test("%(0[aAdD]|00)")|not) and
			((split("://")[1]|split("/")[0]|split("?")[0]) as $host |
				if ($host|test(":[0-9]+\\z")) then ($host|split(":")|last|tonumber)<=65535 else true end);
		def speed: clean and test("^([1-9][0-9]{0,5})?\\z");
		def ua: safe and test("^[A-Za-z0-9 ._/():+,-]{1,200}\\z") and test("[^[:space:]]");
		def validate:
			all(to_entries[]; .key as $k | .value |
				if $k=="enabled" then type=="boolean"
				elif $k=="schedule" then .=={enabled:false} or (type=="object" and .enabled==true and
					keys==["custom_hours","day","enabled","hour","interval_unit","interval_value","minute","type","week"])
				elif $k=="name" then safe and length<=80 and test("[^[:space:]]")
				elif $k=="url" then url
				elif $k=="subscribe_mode" then IN("1","2","3","5")
				elif $k=="download_policy" then IN("auto","direct","proxy")
				elif $k=="ua_mode" then IN("auto","fixed","custom","inherit")
				elif $k=="ua_preset" then IN("default","curl","v2rayn","v2rayng","shadowrocket")
				elif $k=="ua_custom" then ua
				elif $k|IN("include","exclude") then safe and length<=300
				elif $k|IN("hy2_up","hy2_dl") then speed
				elif $k=="hy2_tfo_switch" then IN("0","1","2")
				elif $k=="hy2_cg_opt" then IN("reno","bbr","brutal","force-brutal")
				else false end);
		def merge_patch($f):
			reduce ($f|to_entries[]) as $pair (.;
				$pair.key as $k | $pair.value as $v |
				if $k=="download_policy" then .download.policy=$v
				elif $k=="schedule" then .schedule=(.schedule+$v+{native:true})
				elif ($k|startswith("ua_")) then .ua[($k|ltrimstr("ua_"))]=$v
				elif ($k|startswith("hy2_")) then .hy2[($k|ltrimstr("hy2_"))]=$v
				elif ($k|IN("include","exclude")) then .filter[$k]=$v
				else .[$k]=$v end);
		.params as $p | $p.fields as $f | $prior[0] as $old |
		select(($f|length>0 and validate) and ($p.op!="add" or ($f|has("name") and has("url") and has("enabled")))) |
		(if $p.op=="edit" then $old else
			{version:1,id:$p.id,enabled:true,subscribe_mode:"2",download:{policy:"auto"},
				ua:{mode:"fixed",preset:"default",custom:""},filter:{include:"",exclude:"",keep_info_node:true},
				flags:{allow_insecure:false,node_log:true},hy2:{up:"",dl:"",tfo_switch:"2",cg_opt:"bbr"},
				schedule:{enabled:false,type:"1",week:"1",day:"7",hour:"3",minute:"5",
					interval_value:"1",interval_unit:"2",custom_hours:""}}
		end) | merge_patch($f) |
		select(.!=$old and .id==$p.id and (.enabled|type=="boolean") and (.schedule.enabled==false or .schedule.native==true) and
			(.url|url) and (.ua.mode!="custom" or (.ua.custom|ua)))
	' "$input" > "$w/profile-next" 2>/dev/null
}

# An absent profile is not retained by a later full sync. Deleting the
# final profile can additionally trigger the legacy "delete all subscribed"
# path. Reject ambiguous ownership instead of promising to retain nodes.
ux_profile_unbound() {
	local id="$1" last="$2" order=""
	[ "$schema" = 2 ] || return 1
	order="$(rt_value fss_node_order)" || return 1
	dbus list fss_node_ > "$w/profile-sources" 2>/dev/null || return 1
	"$jq" -Rne --arg id "$id" --arg order "$order" --arg last "$last" '
		($order|if .=="" then [] else split(",") end) as $ids |
		[inputs|select(test("^fss_node_[0-9]+=")) | index("=") as $sep |
			{id:.[9:$sep],doc:(.[($sep+1):]|@base64d|fromjson)}] as $rows |
		($ids|length==(unique|length) and all(.[];test("^[1-9][0-9]{0,8}\\z"))) and
		($ids|sort)==($rows|map(.id)|sort) and
		all($rows[]; .id as $key | .doc |
			type=="object" and (._schema|tostring)=="2" and (._id|tostring)==$key and
			._profile_id!=$id and ._source_scope!=$id and ._source_scope!=("profile_"+$id) and
			(if $last=="yes" or ((._source // "")=="subscribe" and (._profile_id // "")=="") then
				(._source|IN("manual","local")) and (._source_scope // "local")=="local" and
				(._profile_id // "")=="" and (._source_url_hash // "")==""
			else true end))
	' "$w/profile-sources" >/dev/null 2>&1
}

ux_profile_prepare() {
	local id="" op="" before="" state_before="" ids="" next_ids="" key="" state_key=""
	local old="" state="" after="" next_state="" legacy=""
	"$jq" -e '
		def digest: type=="string" and test("^(|[a-f0-9]{64})\\z");
		.params|type=="object" and (del(.sslinks)|keys==["before","fields","id","op","stateBefore"]) and
		((has("sslinks")|not) or .op=="add") and
		(.id|type=="string" and test("^[A-Za-z0-9_]{1,32}\\z") and .!="ids" and (endswith("_state")|not)) and
		(.before|digest) and (.stateBefore|digest) and (.fields|type=="object") and
		(if .op=="add" then (.id|test("^[0-9a-f]{12}\\z")) and .before=="" and .stateBefore==""
		elif .op=="edit" then .before!=""
		elif (.op|IN("remove","sync")) then .before!="" and .fields=={} else false end)
	' "$input" >/dev/null 2>&1 || return 1
	id="$("$jq" -er .params.id "$input")" && op="$("$jq" -er .params.op "$input")" &&
		before="$("$jq" -er .params.before "$input")" && state_before="$("$jq" -er .params.stateBefore "$input")" || return 1
	key="ss_subprof_$id"; state_key="${key}_state"
	ux_profile_guard "$id" || return 1
	ids="$(rt_value ss_subprof_ids)" && old="$(rt_value "$key")" && state="$(rt_value "$state_key")" || return 1
	case "$ids" in *[!A-Za-z0-9_.,-]*) return 1 ;; esac
	# All records must belong to the ordered ID list. Never treat an orphaned
	# or undecodable profile as proof that an address is free.
	dbus list ss_subprof_ > "$w/profiles" 2>/dev/null || return 1
	"$jq" -Rne --arg ids "$ids" '
		(if $ids=="" then [] else $ids|split(",") end) as $order |
		select(($order|length<=128 and length==(unique|length)) and
			all($order[];test("^[A-Za-z0-9_.-]{1,64}\\z") and .!="ids" and (endswith("_state")|not))) |
		[inputs|select(startswith("ss_subprof_"))|index("=") as $eq |
			{key:.[11:$eq],value:.[($eq+1):]} | select(.key!="ids" and (.key|endswith("_state")|not)) |
			.key as $id | (.value|@base64d|fromjson) as $doc |
			if ($doc|type=="object" and .id==$id and (.url|type=="string")) then {id:$id,url:$doc.url,account:($doc.sslinks.account // null)}
			else error("invalid profile") end] |
		select((map(.id)|sort)==($order|sort))
	' "$w/profiles" > "$w/profile-index" 2>/dev/null || return 1
	next_ids="$ids"
	if [ "$op" = add ]; then
		[ -z "$old" ] && [ -z "$state" ] || return 1
		if fss4_br_dbus_key_exists "$key" || fss4_br_dbus_key_exists "$state_key"; then return 1; fi
		"$jq" -e 'length<128' "$w/profile-index" >/dev/null || return 1
		if [ "$schema" = 2 ]; then
			dbus list fss_node_ > "$w/profile-sources" 2>/dev/null &&
				"$jq" -Rne --arg id "$id" 'all(inputs|select(test("^fss_node_[0-9]+="));
					.[(index("=")+1):]|@base64d|fromjson|type=="object" and ._profile_id!=$id and
					._source_scope!=$id and ._source_scope!=("profile_"+$id))' \
					"$w/profile-sources" >/dev/null 2>&1 || return 1
		fi
		next_ids="${ids:+$ids,}$id"
		printf '{}' > "$w/profile-old" || return 1
	else
		case ",$ids," in *",$id,"*) ;; *) return 1 ;; esac
		[ -n "$old" ] && [ "$(rt_hash "$old")" = "$before" ] || return 1
		printf '%s' "$old" | "$jq" -Rjer '@base64d' > "$w/profile-old" 2>/dev/null &&
			rt_valid_json "$w/profile-old" &&
			"$jq" -e --arg id "$id" 'type=="object" and .version==1 and .id==$id and (.schedule.enabled|type=="boolean")
				and (.url|type=="string" and length>0)' "$w/profile-old" >/dev/null 2>&1 || return 1
		if [ -n "$state" ]; then
			[ "$(rt_hash "$state")" = "$state_before" ] || return 1
			printf '%s' "$state" | "$jq" -Rjer '@base64d' > "$w/profile-state" 2>/dev/null &&
				rt_valid_json "$w/profile-state" &&
				"$jq" -e --arg id "$id" 'type=="object" and .id==$id' "$w/profile-state" >/dev/null 2>&1 || return 1
		else
			[ -z "$state_before" ] || return 1
			if fss4_br_dbus_key_exists "$state_key"; then return 1; fi
		fi
	fi
	if [ "$op" = sync ]; then
		. "$FSS4_BR_SCRIPT_DIR/ss_fss4_sync.sh" || return 1
		ux_profile_sync "$id"
		return $?
	fi
	if [ "$op" = remove ]; then
		next_ids="$(printf '%s' "$ids" | "$jq" -Rjer --arg id "$id" 'split(",")-[$id]|join(",")')" || return 1
		if [ -z "$next_ids" ]; then ux_profile_unbound "$id" yes || return 1
		else ux_profile_unbound "$id" no || return 1; fi
	else
		ux_profile_build || return 1
		if "$jq" -e '.params|has("sslinks")' "$input" >/dev/null; then
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_sslinks.sh" || return 1
			ux_sslinks_bind || return 1
		elif "$jq" -e 'has("sslinks")' "$w/profile-old" >/dev/null; then
			# Bound URL changes require a fresh login. Manual edits can
			# still rename/disable a profile and cannot change its owner.
			"$jq" -e '.params.fields|has("url")|not' "$input" >/dev/null || return 1
		fi
		"$jq" -e --slurpfile target "$w/profile-next" 'all(.[];.id==$target[0].id or .url!=$target[0].url)' \
			"$w/profile-index" >/dev/null 2>&1 || return 1
		after="$("$jq" -er 'tojson|@base64' "$w/profile-next" 2>/dev/null)" || return 1
		[ -n "$after" ] && [ "${#after}" -le 8192 ] || return 1
		next_state="$state"
		if [ "$op" = add ] || "$jq" -e --slurpfile prior "$w/profile-old" '.url!=$prior[0].url' "$w/profile-next" >/dev/null; then
			next_state="$("$jq" -nr --arg id "$id" '{version:1,id:$id,last_ok_ts:0,last_error_ts:0,
				last_error:"",last_url_hash:"",last_group:""}|tojson|@base64')" || return 1
		fi
	fi
	ux_profile_schedule "$id" "$op" || return 1
	if [ -z "$ids" ] || [ -z "$next_ids" ]; then
		# Crossing between zero and one profile changes legacy migration
		# semantics. Do not hide or reactivate an old list of subscriptions.
		legacy="$(rt_value ss_online_links)" && [ -z "$legacy" ] || return 1
		legacy="$(rt_value ss_basic_node_update)" && [ "$legacy" != 1 ] || return 1
	fi
	[ "$(rt_value "$key")" = "$old" ] && [ "$(rt_value "$state_key")" = "$state" ] &&
		[ "$(rt_value ss_subprof_ids)" = "$ids" ] || return 1
	if [ "$op" = remove ]; then
		ux_stage ss_subprof_ids "$next_ids" && ux_stage "$state_key" '' && ux_stage "$key" ''
	else
		ux_stage "$key" "$after" && ux_stage "$state_key" "$next_state" && ux_stage ss_subprof_ids "$next_ids"
	fi
}
