#!/bin/sh
# #289. Narrow family-specific plans, staged by the workspace transaction.
# Disabling a feature only changes its switch. Never rewrite service rules,
# the other family, an unused target, or an unrelated ACL.
ux_family_request() {
	"$jq" -ce '
		def text: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def node: type=="object" and keys==["blob","id","identity","source","uid"] and
			(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and (.uid|text) and
			(.identity|text) and (.source|text) and
			(.blob|type=="string" and (.=="" or test("^[a-f0-9]{64}\\z")));
		.params | select(type=="object" and (.page|IN("dual","rtc")) and
			if .enabled=="0" then keys==["enabled","page"]
			elif .enabled!="1" then false
			elif .page=="dual" then keys==["enabled","outbound","page","priority","target"] and
				(.outbound|IN("follow","node","direct","reject")) and (.priority|IN("","override","fallback")) and
				(if .outbound=="node" then (.target|node) else .target=="" end)
			else keys==["action","enabled","ipv6","page","ports","target"] and
				(.ipv6|IN("0","1")) and (.action|IN("reject","proxy")) and (.ports|IN("all","common")) and
				(.target=="" or (.action=="proxy" and (.target|node)))
			end)
	' "$input" > "$w/family-request"
}

ux_family_node() (
	local input="$w/family-request"
	[ -z "$1" ] || { rt_node "$1" target && ux_rule_chain "$1" "$2" "" ""; }
)

ux_family_rules() {
	local fallback="" manifest="$root/koolshare/res/shunt_manifest.json.js"
	[ "$mode" = 7 ] || return 0
	[ "$(rt_value ss_basic_shunt_unified)" = 1 ] || return 1
	fallback="$(rt_value ss_basic_shunt_default_node)" || return 1
	[ -n "$fallback" ] || return 1
	if [ "$fallback" != DIRECT ]; then
		ux_rule_chain "$fallback" "$(rt_value ss_basic_shunt_default_node_identity)" \
			"$(rt_value ss_basic_shunt_default_dialer_node)" "$(rt_value ss_basic_shunt_default_dialer_node_identity)" || return 1
	fi
	sed -n 's/^var SHUNT_PRESET_MANIFEST *= *\(.*\);[[:space:]]*$/\1/p' "$manifest" > "$w/rule-manifest" &&
		"$jq" -e 'type=="array" and length>0' "$w/rule-manifest" >/dev/null &&
		ux_rule_read ss_basic_shunt_rules "$w/next-rules" && cp "$w/next-rules" "$w/orig-rules" &&
		ux_rule_read ss_basic_shunt_custom_presets "$w/next-custom" && ux_rule_table
}

ux_family_field() {
	"$jq" -er ".$1" "$w/family-request"
}

ux_family_prepare() {
	local page="" on="" id="" identity="" priority="" ports=""
	local six="" out="" node6="" ident6="" rtc="" rtc6="" behavior="" rtcnode="" rtcident=""
	case "$mode" in 1|2|3|5|7) ;; *) return 1 ;; esac
	ux_family_request || return 1
	page="$(ux_family_field page)" && on="$(ux_family_field enabled)" || return 1
	id="$("$jq" -er 'if (.target|type)=="object" then .target.id else "" end' "$w/family-request")" &&
		identity="$("$jq" -er 'if (.target|type)=="object" then .target.identity else "" end' "$w/family-request")" || return 1
	ux_family_node "$id" "$identity" || return 1
	six="$(rt_value ss_basic_proxy_ipv6)" && out="$(rt_value ss_basic_proxy_ipv6_outbound)" &&
		node6="$(rt_value ss_basic_proxy_ipv6_node)" && ident6="$(rt_value ss_basic_proxy_ipv6_node_identity)" &&
		rtc="$(rt_value ss_basic_block_webrtc)" && rtc6="$(rt_value ss_basic_block_webrtc_ipv6)" &&
		behavior="$(rt_value ss_basic_block_webrtc_action)" && rtcnode="$(rt_value ss_basic_block_webrtc_node)" &&
		rtcident="$(rt_value ss_basic_block_webrtc_node_identity)" || return 1
	if [ "$page" = dual ]; then
		six="$on"
		if [ "$on" = 1 ]; then
			out="$(ux_family_field outbound)" && priority="$(ux_family_field priority)" || return 1
			if [ "$mode" = 7 ] && [ "$out" != follow ]; then [ -n "$priority" ] || return 1
			else [ -z "$priority" ] || return 1; fi
			if [ "$out" = node ]; then node6="$id"; ident6="$identity"; fi
		fi
	else
		rtc="$on"
		if [ "$on" = 1 ]; then
			behavior="$(ux_family_field action)" && rtc6="$(ux_family_field ipv6)" &&
				ports="$(ux_family_field ports)" || return 1
			if [ "$behavior" = proxy ]; then rtcnode="$id"; rtcident="$identity"; fi
		fi
	fi
	# WebRTC forwarding is only provable on the unified routing compiler.
	if [ "$rtc:$behavior" = 1:proxy ]; then
		[ "$mode" = 7 ] && [ "$(rt_value ss_basic_shunt_unified)" = 1 ] || return 1
		[ "${rtc6:-1}" = 0 ] || [ "$six" = 1 ] || return 1
		if [ -n "$rtcnode$rtcident" ]; then
			[ -n "$rtcnode" ] && ux_rule_chain "$rtcnode" "$rtcident" "" "" || return 1
		fi
	fi
	if [ "$six:$out" = 1:node ]; then
		[ -n "$node6" ] && ux_rule_chain "$node6" "$ident6" "" "" || return 1
	fi
	ux_family_rules || return 1
	if [ "$page" = dual ]; then
		ux_stage ss_basic_proxy_ipv6 "$on" || return 1
		[ "$on" = 1 ] || return 0
		ux_stage ss_basic_proxy_ipv6_outbound "$out" || return 1
		[ -z "$priority" ] || ux_stage ss_basic_proxy_ipv6_priority "$priority" || return 1
		[ "$out" = node ] || return 0
		ux_stage ss_basic_proxy_ipv6_node "$id" && ux_stage ss_basic_proxy_ipv6_node_identity "$identity"
	else
		ux_stage ss_basic_block_webrtc "$on" || return 1
		[ "$on" = 1 ] || return 0
		ux_stage ss_basic_block_webrtc_action "$behavior" && ux_stage ss_basic_block_webrtc_ipv6 "$rtc6" &&
			ux_stage ss_basic_block_webrtc_ports "$ports" || return 1
		[ "$behavior" = proxy ] || return 0
		ux_stage ss_basic_block_webrtc_node "$id" && ux_stage ss_basic_block_webrtc_node_identity "$identity"
	fi
}

ux_family_capture() {
	local state="$root/var/run/fss_ipv6_runtime.state" family="" tool="" suffix="" table="" dest="" chain=""
	# Existing ACL ingress and ordered TCP/UDP/QUIC chains must survive.
	ux_acl_capture || return 1
	grep -E '^(RUNTIME_MODE|WAIT_STATE|WANT_MODE|CONFIG_VER|SHUNT_INGRESS)=' "$state" || return 1
	if [ -s "$root/tmp/fss_shunt_dns_ipv6.tsv" ]; then rt_sha < "$root/tmp/fss_shunt_dns_ipv6.tsv" || return 1; fi
	for family in 4 6; do
		case "$family" in
		4) tool=iptables; suffix="" ;;
		6) tool=ip6tables; suffix=6 ;;
		esac
		for table in nat mangle filter; do
			dest="$w/family-$family-$table"
			"$tool" -t "$table" -S > "$w/fw-source" || return 1
			chain="SHADOWSOCKS$suffix"
			awk -v c="$chain" '$1=="-A" && ($2==c "_WEBRTC" || $NF==c "_WEBRTC" ||
				($2=="PREROUTING" || $2=="FORWARD") && ($NF==c || $NF==c "_BLOCK") ||
				$2==c "_BLOCK_ACT" || $2==c "_BLOCK" || $2 ~ ("^" c "_(GFW|CHN|GAM|GLO|HOM|SHU)$"))' \
				"$w/fw-source" > "$dest" || return 1
			printf '%s %s\n' "$family" "$table" && cat "$dest" || return 1
		done
	done
}

ux_family_snapshot() {
	local state="$root/var/run/fss_ipv6_runtime.state"
	case "$1" in
	before)
		grep -qx 'WAIT_STATE=ready' "$state" &&
			grep '^GENERATION=.' "$state" > "$w/family-generation" &&
			ux_family_capture > "$w/family-before" ;;
	restore)
		ux_family_capture > "$w/family-restored" &&
			cmp -s "$w/family-before" "$w/family-restored" ;;
	*) return 1 ;;
	esac
}

ux_family_firewall() {
	local family="$1" on="$2" behavior="$3" ports="$4" tport="$5"
	local suffix="" chain="" file="" avoid="" hook="" jump="" bypass=""
	[ "$family" = 4 ] || suffix=6
	chain="SHADOWSOCKS${suffix}_WEBRTC"
	file="$w/family-$family-filter"; avoid="$w/family-$family-mangle"
	if [ "$on" != 1 ]; then
		! grep -q "$chain" "$file" "$avoid"
		return $?
	fi
	if [ "$behavior" = proxy ]; then
		file="$w/family-$family-mangle"; avoid="$w/family-$family-filter"
		hook=PREROUTING; jump=TPROXY
	else
		hook=FORWARD; jump=REJECT
	fi
	! grep -q "$chain" "$avoid" || return 1
	case "$family" in 4) bypass=53,67:68,123 ;; 6) bypass=53,123,546:547 ;; esac
	# Match the actual interface, chain, action, exception order and port.
	awk -v chain="$chain" -v hook="$hook" -v jump="$jump" -v p="$tport" -v ports="$ports" -v bypass="$bypass" '
		$2==hook && $NF==chain && / -i br\+ / && / -p udp / {hooks++}
		$2==chain {
			n++
			if ($0 !~ / -p udp / || done) bad=1
			if ($0 ~ / --match-set ignlist6? dst -j RETURN$/ && n==1) {ign=1;next}
			if (chain=="SHADOWSOCKS6_WEBRTC" && $0 ~ / -d (fc00::\/7|ff00::\/8) / && $NF=="RETURN") {v6++;next}
			if (ports=="all" && $NF=="RETURN" && index($0," " bypass " ")) {allow++;next}
			if(!index($0," -j " jump)) bad=1
			if(jump=="TPROXY" && !index($0 " "," --on-port " p " "))bad=1
			if(ports=="common" && !index($0," 3478:3481,5349,19302:19309 "))bad=1
			if(ports=="all" && ($0 ~ / --dports? / || allow!=1))bad=1
			done=1
		}
		END{exit (!bad && hooks==1 && done && ign && (chain!="SHADOWSOCKS6_WEBRTC" || v6==2))?0:1}
	' "$file"
}

# ssconfig creates several proxy chains even when only one is selected.
# Check the configured TCP mode plus every chain reached by an IPv6 ACL.
# A dormant GLO redirect must not mask an absent or stale SHU redirect.
ux_family_ports() {
	local table=""
	for table in nat mangle; do
		awk -v mode="$mode" -v table="$table" -v port="$1" '
			BEGIN {
				suffix[1]="GFW";suffix[2]="CHN";suffix[3]="GAM";suffix[5]="GLO";suffix[7]="SHU"
				if(table=="nat")need["SHADOWSOCKS6_" suffix[mode]]=1
				target=table=="nat"?"REDIRECT":"TPROXY"
				flag=table=="nat"?"--to-ports":"--on-port"
				proto=table=="nat"?"tcp":"udp"
			}
			FILENAME==ARGV[1] {
				if($1=="-A" && $2=="SHADOWSOCKS6" && $(NF-1) ~ /^-[jg]$/ && $NF!="RETURN")need[$NF]=1
				next
			}
			$1=="-A" && ($2 in need) && index($0 " "," -j " target " ") {
				if(!index($0 " "," " flag " " port " ") || !index($0," -p " proto " "))bad=1
				found[$2]=1
			}
			END {for(c in need)if(!found[c])bad=1; exit bad?1:0}
		' "$w/live-6-$table" "$w/family-6-$table" || return 1
	done
}

ux_family_dns() {
	local id="" action6="" domains="" rules="$root/tmp/fss_shunt_dns_ipv6.tsv"
	# Compare ordered force/reject/pass material with the Xray rule plan.
	# An inherited proxy skipped by global override must not win DNS either.
	"$jq" -r --arg six "$1" --arg out "$2" --arg priority "$3" '
		[.[]|select(.enabled|tostring|IN("0","false")|not)] as $rows |
		select($six=="1" and any($rows[];.ipv6_mode=="node" or .ipv6_mode=="reject")) |
		$rows[] | (if .ipv6_mode=="reject" then "reject" elif .ipv6_mode=="node" then "force"
		elif ($priority!="fallback" and $out!="follow" and (.target_node_id|IN("DIRECT","REJECT")|not))
		then empty else "pass" end) as $act | .id+" "+$act
	' "$w/next-rules" > "$w/family-dns-order" || return 1
	: > "$w/family-dns" || return 1
	while read -r id action6; do
		domains="$root/tmp/fancyss_shunt/rules/$id.domains"
		[ -s "$domains" ] || continue
		awk -v act="$action6" 'NF {print act "\t" $0}' "$domains" >> "$w/family-dns" || return 1
	done < "$w/family-dns-order"
	if grep -Eq "^(force|reject)$(printf '\t')" "$w/family-dns"; then
		cmp -s "$w/family-dns" "$rules" && [ -e "$root/var/run/fss_shunt_dns_filter.ready" ] &&
			pidof fss-dns-filter >/dev/null || return 1
	else
		[ ! -s "$rules" ] || return 1
	fi
}

ux_family_verify() {
	local state="$root/var/run/fss_ipv6_runtime.state" six="" out="" priority="" id="" port6=3333
	local rtc="" rtc6="" behavior="" ports="" rtcnode="" exit6="" dedicated=0 want=off
	six="$(rt_value ss_basic_proxy_ipv6)" && out="$(rt_value ss_basic_proxy_ipv6_outbound)" &&
		priority="$(rt_value ss_basic_proxy_ipv6_priority)" && id="$(rt_value ss_basic_proxy_ipv6_node)" &&
		rtc="$(rt_value ss_basic_block_webrtc)" && rtc6="$(rt_value ss_basic_block_webrtc_ipv6)" &&
		behavior="$(rt_value ss_basic_block_webrtc_action)" && ports="$(rt_value ss_basic_block_webrtc_ports)" &&
		rtcnode="$(rt_value ss_basic_block_webrtc_node)" || return 1
	six="${six:-0}"; out="${out:-follow}"; priority="${priority:-override}"
	rtc="${rtc:-0}"; behavior="${behavior:-reject}"; ports="${ports:-common}"
	if [ "$rtc" != 1 ]; then rtc6=0; else rtc6="${rtc6:-1}"; fi
	# A live IPv6 setting that silently fell back to off, or a pending WAN
	# retry, cannot be promoted to applied. Require a fresh runtime generation.
	ux_family_capture > "$w/family-now" || return 1
	grep '^GENERATION=.' "$state" > "$w/family-generation-new" &&
		! cmp -s "$w/family-generation" "$w/family-generation-new" || return 1
	if [ "$mode" = 7 ]; then
		ux_rule_verify && ux_family_dns "$six" "$out" "$priority" || return 1
	fi
	if [ "$six" = 1 ]; then
		case "$mode:$out" in
		7:node) want=tproxy_v6; exit6="proxy$id" ;;
		7:direct|7:reject) want=tproxy_v6; exit6="$out" ;;
		7:follow)
			want=tproxy
			if "$jq" -e 'any(.[];(.enabled|tostring|IN("0","false")|not) and (.ipv6_mode|IN("node","reject")))' \
				"$w/next-rules" >/dev/null; then want=tproxy_v6; fi ;;
		*:reject) want=reject_fw ;;
		*:direct) want=direct_bypass ;;
		*:node)
			if [ "$id" = "$(rt_value ssconf_basic_node)" ]; then want=tproxy
			else want=tproxy_v6; exit6=fss_ipv6_out; fi ;;
		*:follow) want=tproxy ;;
		*) return 1 ;;
		esac
	fi
	awk -v mode="$mode" -v six="$six" -v out="$out" -v id="$id" -v prio="$priority" -v want="$want" '
		/^RUNTIME_MODE=/{if($0=="RUNTIME_MODE=" want) r++}
		/^WAIT_STATE=ready$/{ready++}
		/^CONFIG_VER=/{sub(/^CONFIG_VER=/,"");split($0,x,"[|]")
			if(x[1]=="1" && x[2]==mode && x[4]==six && x[5]==out && (out!="node" || x[6]==id) && x[7]==prio)c++}
		END{exit (r==1 && ready==1 && c==1)?0:1}
	' "$state" || return 1
	if [ "$want" = tproxy_v6 ]; then port6=3334; dedicated=1; fi
	case "$want" in
	tproxy|tproxy_v6)
		ux_family_ports "$port6" || return 1
		! grep -q ' -j SHADOWSOCKS6_BLOCK$' "$w/family-6-filter" || return 1 ;;
	reject_fw)
		grep -Eq '^-A FORWARD .* -j SHADOWSOCKS6_BLOCK$' "$w/family-6-filter" &&
			grep -q '^-A SHADOWSOCKS6_BLOCK_ACT -p tcp -j REJECT' "$w/family-6-filter" &&
			grep -q '^-A SHADOWSOCKS6_BLOCK_ACT -p udp -j REJECT' "$w/family-6-filter" || return 1 ;;
	off|direct_bypass)
		! grep -Eq '^-A (PREROUTING|FORWARD) .* -j SHADOWSOCKS6(_BLOCK)?$' "$w/family-6-"* || return 1 ;;
	esac
	ux_family_firewall 4 "$rtc" "$behavior" "$ports" 3333 &&
		ux_family_firewall 6 "$rtc6" "$behavior" "$ports" "$port6" || return 1
	"$jq" -e --arg exit6 "$exit6" --arg dedicated "$dedicated" --arg rtc "$rtc" \
		--arg rtc6 "$rtc6" --arg behavior "$behavior" --arg ports "$ports" --arg node "$rtcnode" '
		.routing.rules as $rules | [.outbounds[].tag] as $out |
		def tagged($tag): [$rules[]|select(.ruleTag==$tag)];
		def guard($tag;$in;$target;$active):
			tagged($tag) as $group |
			if $active then ($group|length)==1 and ($out|index($target))!=null and
				($group[0] | .outboundTag==$target and .inboundTag==[$in] and .network=="udp" and
					(if $ports=="all" then .port==null else .port=="3478-3481,5349,19302-19309" end)) and
				(($rules|index($group[0])) < ([$rules|to_entries[]|select(.value.ruleTag // "" |
					test("^fss_.*_(domain|ip)(_v6)?$|^fss_(default|in_ipv6_exit)$"))|.key]|min))
			else ($group|length)==0 end;
		(tagged("fss_in_socks")[0].outboundTag // "reject") as $main |
		(if $node!="" then "proxy"+$node else $main end) as $rtc4 |
		(if $node!="" or $exit6=="" then $rtc4 elif ($exit6|startswith("proxy")) then $exit6 else "reject" end) as $v6 |
		([.inbounds[]|select(.tag=="tproxy-in-v6")|.port]==(if $dedicated=="1" then [3334] else [] end)) and
		(if $exit6=="" then (tagged("fss_in_ipv6_exit")|length)==0
			else (tagged("fss_in_ipv6_exit")|length)==1 and ($out|index($exit6))!=null and
				(tagged("fss_in_ipv6_exit")[0]|.inboundTag==["tproxy-in-v6"] and .outboundTag==$exit6) end) and
		guard("fss_webrtc";"tproxy-in";$rtc4;($rtc=="1" and $behavior=="proxy")) and
		guard("fss_webrtc_v6";"tproxy-in-v6";$v6;($rtc6=="1" and $behavior=="proxy" and $dedicated=="1"))
	' "$config" >/dev/null
}
