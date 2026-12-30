#!/bin/sh
# #297. Sourced by the workspace transaction. Only cru owns the cron spool.
# Keep the fixed command in sync with ssconfig.sh::set_ss_reboot_job.
ux_schedule_read() {
	local jobs=""
	jobs="$(cru l 2>/dev/null)" || return 1
	if [ "${cron_job:-}" = ssupdate ]; then
		printf '%s\n' "$jobs" | awk '
			/#ssupdate#/ {
				if (++n != 1 || !sub(/[ \t]*#ssupdate#[ \t]*$/, "")) exit 1
				if (NF!=7 || $1!="0" || $2!~/^([0-9]|1[0-9]|2[0-3])$/ || $3!="*" || $4!="*" || $5!="*" ||
					$6!="/bin/sh" || $7!="/koolshare/scripts/ss_rule_update.sh") exit 1
				$1=$1
				print
			}
		' > "$1"
		return $?
	fi
	if [ "${cron_job:-}" = ssnodeupdate ]; then
		printf '%s\n' "$jobs" | awk '
			/#ssnodeprof_/ {exit 1}
			/#ssnodeupdate#/ {
				if (++n != 1 || !sub(/[ \t]*#ssnodeupdate#[ \t]*$/, "")) exit 1
				if (NF!=8 || $1!="0" || $2!~/^([0-9]|1[0-9]|2[0-3])$/ || $3!="*" || $4!="*" || $5!~/^[0-7*]$/ ||
					$6!="/koolshare/scripts/ss_node_subscribe.sh" || $7!="fancyss" || $8!="3") exit 1
				$1=$1
				print
			}
		' > "$1"
		return $?
	fi
	# Back up only our named job, never other cron commands. Refuse duplicates
	# or a foreign command using our tag instead of replaying it on rollback.
	printf '%s\n' "$jobs" | awk '
		/#ss_reboot#/ {
			if (++n != 1 || !sub(/[ \t]*#ss_reboot#[ \t]*$/, "")) exit 1
			if (NF != 8 || $6 != "/bin/sh" || $7 != "/koolshare/ss/ssconfig.sh" || $8 != "restart") exit 1
			for (i=1; i<=5; i++) if ($i !~ /^[0-9*,\/]+$/ || length($i)>71) exit 1
			$1=$1
			print
		}
	' > "$1"
}

ux_schedule_plan() {
	local enabled=""
	enabled="$(rt_value ss_basic_enable)" || return 1
	case "$enabled" in 1|0|"") ;; *) return 1 ;; esac
	"$jq" -ce --arg enabled "$enabled" '
		def num($min;$max): type=="string" and test("\\A(0|[1-9][0-9]?)\\z") and (tonumber >= $min and tonumber <= $max);
		def hours: type=="string" and length<=71 and
			(split(",") | length>0 and all(.[];num(0;23)) and (map(tonumber) | .==unique));
		def exact($names): keys==(["ss_reboot_check"]+$names | sort);
		def clock: (.ss_basic_time_min|num(0;59)) and (.ss_basic_time_hour|num(0;23));
		.params | select(type=="object") | . as $p |
		["ss_basic_time_min","ss_basic_time_hour"] as $time |
		["ss_basic_inter_pre"] as $unit |
		(if .ss_reboot_check=="0" then
			select(exact([])) | ""
		elif .ss_reboot_check=="1" then
			select(exact($time) and clock) | "\(.ss_basic_time_min) \(.ss_basic_time_hour) * * *"
		elif .ss_reboot_check=="2" then
			select(exact($time+["ss_basic_week"]) and clock and (.ss_basic_week|num(0;7))) |
			"\(.ss_basic_time_min) \(.ss_basic_time_hour) * * \(.ss_basic_week)"
		elif .ss_reboot_check=="3" then
			select(exact($time+["ss_basic_day"]) and clock and (.ss_basic_day|num(1;31))) |
			"\(.ss_basic_time_min) \(.ss_basic_time_hour) \(.ss_basic_day) * *"
		elif .ss_reboot_check=="4" then
			if .ss_basic_inter_pre=="1" then
				select(exact($unit+["ss_basic_inter_min"]) and (.ss_basic_inter_min|num(1;59))) |
				"*/\(.ss_basic_inter_min) * * * *"
			elif .ss_basic_inter_pre=="2" then
				select(exact($unit+["ss_basic_inter_hour"]) and (.ss_basic_inter_hour|num(1;23))) |
				"0 */\(.ss_basic_inter_hour) * * *"
			elif .ss_basic_inter_pre=="3" then
				select(exact($unit+$time+["ss_basic_inter_day"]) and clock and (.ss_basic_inter_day|num(1;31))) |
				"\(.ss_basic_time_min) \(.ss_basic_time_hour) */\(.ss_basic_inter_day) * *"
			else empty end
		elif .ss_reboot_check=="5" then
			select(exact(["ss_basic_time_min","ss_basic_custom"]) and (.ss_basic_time_min|num(0;59)) and (.ss_basic_custom|hours)) |
			"\(.ss_basic_time_min) \(.ss_basic_custom) * * *"
		else empty end) as $expr |
		{fields:($p | if has("ss_basic_custom") then .ss_basic_custom |= @base64 else . end),
		 job:(if $enabled=="1" and $expr!="" then $expr+" /bin/sh /koolshare/ss/ssconfig.sh restart" else "" end)}
	' "$input" > "$w/schedule.json" || return 1
	ux_schedule_read "$w/schedule.before" &&
		"$jq" -r '.job | select(length>0)' "$w/schedule.json" > "$w/schedule.after"
}

ux_performance_plan() {
	local arch="" mode="" unified="" ks="$root/koolshare" mcore=0 tfo=0 shunt=0 hot=0
	arch="$(sed -n 's/^var PKG_ARCH="\([a-z0-9_]*\)".*/\1/p' "$ks/webs/Module_shadowsocks.asp")" || return 1
	mode="$(rt_value ss_basic_mode)" && unified="$(rt_value ss_basic_shunt_unified)" || return 1
	case "$arch" in
	hnd|hnd_v8)
		tfo=1
		if [ "$edition" = full ] && [ -x "$ks/bin/rss-redir" ]; then mcore=1; fi
		;;
	esac
	if [ -x "$ks/bin/xray" ] && [ -x "$ks/bin/xapi-tool" ]; then
		if [ -r "$ks/scripts/ss_shunt_hot_reload.sh" ] && [ "$mode:$unified" != 7:1 ]; then shunt=1; fi
		if [ -r "$ks/scripts/ss_xray_hot_switch.sh" ]; then hot=1; fi
	fi
	# A saved preference can always be switched off after a package change.
	"$jq" -ce --arg m "$mcore" --arg t "$tfo" --arg s "$shunt" --arg h "$hot" '
		{ss_basic_mcore:$m,ss_basic_tfo:$t,ss_basic_shunt_hot_reload:$s,ss_basic_xray_node_hot_switch:$h,
		 ss_basic_nonetcheck:"1",ss_basic_nochnipcheck:"1",ss_basic_nofrnipcheck:"1",ss_basic_noruncheck:"1"} as $caps |
		.params | select(type=="object" and length>0 and all(to_entries[];
			$caps[.key]!=null and (.value=="0" or (.value=="1" and $caps[.key]=="1")))) |
		{fields:.}
	' "$input" > "$w/schedule.json"
}

ux_schedule_prepare() {
	local key="" value=""
	case "$edition" in full|lite) ;; *) return 1 ;; esac
	case "$action" in
	schedule) ux_schedule_plan || return 1 ;;
	performance) ux_performance_plan || return 1 ;;
	*) return 1 ;;
	esac
	"$jq" -er '.fields | to_entries[] | .key+" "+.value' "$w/schedule.json" > "$w/schedule.fields" || return 1
	while IFS=' ' read -r key value; do
		ux_stage "$key" "$value" || return 1
	done < "$w/schedule.fields"
}

ux_rule_schedule() {
	local k="" value="" enabled="" hour=""
	[ ! -e "$root/tmp/fancyss_rule_update.lock" ] || return 1
	"$jq" -e '
		.params | .=={ss_basic_rule_update:"0"} or (
			keys==["ss_basic_chnlist_update","ss_basic_chnroute_update","ss_basic_gfwlist_update","ss_basic_rule_update","ss_basic_rule_update_time"] and
			.ss_basic_rule_update=="1" and (.ss_basic_rule_update_time|type=="string" and test("^([0-9]|1[0-9]|2[0-3])\\z")) and
			([.ss_basic_gfwlist_update,.ss_basic_chnlist_update,.ss_basic_chnroute_update] |
				all(.=="1" or .=="0") and any(.=="1")))
	' "$input" >/dev/null || return 1
	cron_job=ssupdate
	ux_schedule_read "$w/schedule.before" || return 1
	enabled="$(rt_value ss_basic_enable)" || return 1
	: > "$w/schedule.after" || return 1
	if [ "$enabled" = 1 ] && [ "$("$jq" -r .params.ss_basic_rule_update "$input")" = 1 ]; then
		hour="$("$jq" -er .params.ss_basic_rule_update_time "$input")" || return 1
		printf '0 %s * * * /bin/sh /koolshare/scripts/ss_rule_update.sh\n' "$hour" > "$w/schedule.after" || return 1
	fi
	"$jq" -r '.params|keys[]' "$input" > "$w/rule.keys" || return 1
	while IFS= read -r k; do
		value="$("$jq" -er --arg k "$k" '.params[$k]' "$input")" || return 1
		ux_stage "$k" "$value" || return 1
	done < "$w/rule.keys"
}

ux_sub_defaults() {
	local k="" value="" day="" hour=""
	"$jq" -e '
		.params | type=="object" and length>0 and all(to_entries[]; .key as $k | .value | type=="string" and
			(if $k=="ssr_subscribe_mode" then IN("1","2","3","5")
			 elif $k|IN("ss_basic_hy2_up_speed","ss_basic_hy2_dl_speed") then test("^([1-9][0-9]{0,5})?\\z")
			 elif $k|IN("ss_basic_hy2_tfo_switch","ss_basic_online_links_proxy") then IN("0","1","2")
			 elif $k=="ss_basic_hy2_cg_opt" then IN("reno","bbr","brutal","force-brutal")
			 elif $k=="ss_basic_online_ua" then IN("0","1","2","3","4")
			 elif $k|IN("ss_basic_include","ss_basic_exclude") then length<=300 and (test("[[:cntrl:]]|://")|not)
			 elif $k=="ss_basic_node_update_day" then test("^[0-7]\\z")
			 elif $k=="ss_basic_node_update_hr" then test("^([0-9]|1[0-9]|2[0-3])\\z")
			 elif $k|IN("ss_basic_sub_ai","ss_basic_sub_node_log","ss_basic_sub_keep_info_node","ss_adv_sub","ss_basic_node_update") then IN("0","1")
			 else false end))
	' "$input" >/dev/null || return 1
	if "$jq" -e '.params|keys|any(startswith("ss_basic_node_update"))' "$input" >/dev/null; then
		# Profiles own their individual schedules. Never create a second
		# all-sources job or clear a profile job via the defaults editor.
		[ -z "$(rt_value ss_subprof_ids)" ] || return 1
		cron_job=ssnodeupdate
		ux_schedule_read "$w/schedule.before" || return 1
		case "$("$jq" -r '.params.ss_basic_node_update' "$input")" in
		1)
			day="$("$jq" -er '.params.ss_basic_node_update_day' "$input")" || return 1
			hour="$("$jq" -er '.params.ss_basic_node_update_hr' "$input")" || return 1
			case "$day" in 0) day='*' ;; 7) day=0 ;; esac
			printf '0 %s * * %s /koolshare/scripts/ss_node_subscribe.sh fancyss 3\n' "$hour" "$day" > "$w/schedule.after" || return 1 ;;
		0) : > "$w/schedule.after" || return 1 ;;
		*) return 1 ;;
		esac
	fi
	"$jq" -r '.params|keys[]' "$input" > "$w/sub.keys" || return 1
	while IFS= read -r k; do
		value="$("$jq" -er --arg k "$k" '.params[$k]' "$input")" || return 1
		ux_stage "$k" "$value" || return 1
	done < "$w/sub.keys"
}

ux_schedule_apply() {
	local target="" expected="" current=""
	[ "$action" = performance ] && return 0
	case "$action:${cron_job:-ss_reboot}" in schedule:ss_reboot|subDefaults:ssnodeupdate|ruleSchedule:ssupdate) ;; *) return 1 ;; esac
	case "$1" in
	apply) target=after; expected=before ;;
	restore) target=before; expected=after ;;
	*) return 1 ;;
	esac
	target="$(cat "$w/schedule.$target")" && expected="$(cat "$w/schedule.$expected")" || return 1
	ux_schedule_read "$w/schedule.live" && current="$(cat "$w/schedule.live")" || return 1
	[ "$current" = "$target" ] && return 0
	if [ "$1" = restore ] && [ ! -f "$w/schedule.touched" ]; then return 1; fi
	# cru a may have removed the old job before failing to add the new one.
	# Do not clobber an unrelated edit, even when rolling back.
	if [ "$current" != "$expected" ]; then
		[ "$1" = restore ] && [ -z "$current" ] || return 1
	fi
	: > "$w/schedule.touched" || return 1
	if [ -n "$target" ]; then
		cru a "${cron_job:-ss_reboot}" "$target" >/dev/null 2>&1 || return 1
	else
		cru d "${cron_job:-ss_reboot}" >/dev/null 2>&1 || return 1
	fi
	ux_schedule_read "$w/schedule.live" && current="$(cat "$w/schedule.live")" && [ "$current" = "$target" ]
}
