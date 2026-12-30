#!/bin/sh
# Sourced by ss_fss4_workspace.sh at preview and under the confirmation lock.
# Only the server can construct a rule table. No client-supplied documents.
ux_rule_read() {
	local value=""
	value="$(rt_value "$1")" || return 1
	if [ -n "$value" ]; then
		printf '%s' "$value" | "$jq" -Rjer '@base64d' > "$2" || return 1
	else
		printf '[]' > "$2" || return 1
	fi
	rt_valid_json "$2" &&
		"$jq" -e 'type=="array" and all(.[];type=="object" and (.id|type=="string" and test("^[A-Za-z0-9_.:-]{1,96}\\z"))) and
			(map(.id)|length==(unique|length))' "$2" >/dev/null
}

# Validate the inherited chain even when the action only turns on a saved row.
# Never call startup getters that could silently repair a dangling reference.
ux_rule_chain() {
	local id="$1" identity="$2" front="$3" front_identity="$4" exclude="${5:-}" depth=0 seen=, next="" data="" current="" kind="" obfs=""
	while [ -n "$id" ] && [ "$id" != NONE ]; do
		case "$id" in *[!0-9]*|0*) return 1 ;; esac
		[ "$id" != "$exclude" ] || return 1
		case "$seen" in *",$id,"*) return 1 ;; esac
		seen="$seen$id,"
		depth=$((depth + 1))
		[ "$depth" -le 8 ] && [ "${#id}" -le 9 ] && [ -n "$identity" ] || return 1
		if [ "$schema" = 2 ]; then
			case ",$(rt_value fss_node_order)," in *",$id,"*) ;; *) return 1 ;; esac
			data="$(rt_value "fss_node_$id")" || return 1
			printf '%s' "$data" | "$jq" -Rjer '@base64d' > "$w/rule-hop" || return 1
			rt_valid_json "$w/rule-hop" &&
				"$jq" -e --arg id "$id" --arg identity "$identity" '
					(._schema|tostring)=="2" and (._id|tostring)==$id and (._identity // .identity)==$identity and
					((.type|tostring|IN("3","4","5","8")) or ((.type|tostring)=="0" and (.ss_obfs // ""|tostring|IN("","0","http"))))
				' "$w/rule-hop" >/dev/null || return 1
		else
			current="$(rt_value "ssconf_basic__identity_$id")"
			[ -n "$current" ] || current="$(rt_value "ssconf_basic_identity_$id")"
			[ "$current" = "$identity" ] || return 1
			kind="$(rt_value "ssconf_basic_type_$id")"
			case "$kind" in
			3|4|5|8) ;;
			0) obfs="$(rt_value "ssconf_basic_ss_obfs_$id")"; case "$obfs" in ""|0|http) ;; *) return 1 ;; esac ;;
			*) return 1 ;;
			esac
		fi
		if [ "$depth" = 1 ] && [ -n "$front" ]; then
			id="$front"; identity="$front_identity"
		elif [ "$schema" = 2 ]; then
			"$jq" -e '(._clash_dialer_proxy_raw // "")=="" and (._dialer_proxy_unresolved // ""|tostring|IN("","0"))' "$w/rule-hop" >/dev/null || return 1
			id="$("$jq" -r '._dialer_proxy // ""' "$w/rule-hop")" || return 1
			identity="$("$jq" -r '._dialer_proxy_identity // ""' "$w/rule-hop")" || return 1
		else
			next="$(rt_value "ssconf_basic__dialer_proxy_$id")" || return 1
			identity="$(rt_value "ssconf_basic__dialer_proxy_identity_$id")" || return 1
			id="$next"
		fi
	done
	[ -z "$identity" ]
}

ux_rule_refs() (
	local branch="" role="" id="" key=""
	for branch in ipv4 ipv6; do
		"$jq" -ce ".params.$branch // {}" "$input" > "$w/branch" || return 1
		for role in target front; do
			id="$("$jq" -r ".$role | if type==\"object\" then .id else empty end" "$w/branch")" || return 1
			[ -n "$id" ] || continue
			( input="$w/branch"; rt_node "$id" "$role" ) || return 1
		done
	done
)

ux_rule_build() {
	"$jq" -ce --slurpfile old "$w/orig-rules" --slurpfile manifest "$w/rule-manifest" --slurpfile custom "$w/orig-custom" '
		def ident: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def node: type=="object" and keys==["blob","id","identity","source","uid"] and
			(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
			(.uid|ident) and (.source|ident) and (.identity|ident) and (.blob|type=="string" and (.=="" or test("^[0-9a-f]{64}\\z")));
		def front: .=="" or .=="NONE" or node;
		def pair: (.target|node) and (.front|front) and
			(if (.front|type)=="object" then .front.uid!=.target.uid and .front.id!=.target.id else true end);
		def v4: type=="object" and keys==["front","target"] and
			(if .target=="DIRECT" or .target=="REJECT" then .front=="" else pair end);
		def v6: type=="object" and keys==["front","mode","target"] and
			(if .mode=="node" then pair else (.mode|IN("inherit","reject")) and .target=="" and .front=="" end);
		def writeRef($key;$ref):
			if ($ref|type)=="object" then .[$key+"_id"]=$ref.id | .[$key+"_identity"]=$ref.identity | .[$key+"_uid"]=$ref.uid
			else .[$key+"_id"]=$ref | .[$key+"_identity"]="" | del(.[$key+"_uid"]) end;
		def modify($p):
			if $p.ipv4==null then . else
				writeRef("target_node";$p.ipv4.target) | writeRef("dialer_node";$p.ipv4.front) |
				del(.action,.front4Mode)
			end |
			if $p.ipv6==null then . else
				.ipv6_mode=$p.ipv6.mode |
				if .ipv6_mode=="node" then writeRef("ipv6_node";$p.ipv6.target) |
					writeRef("ipv6_dialer_node";$p.ipv6.front) | del(.front6Mode)
				else . end
			end;
		.params as $p | $old[0] | (map(.id)|index($p.id)) as $i |
		if $p.op=="new" then
			select($i==null and ($p|keys)==["id","ipv4","ipv6","op","preset"] and
				($p.id|type=="string" and test("^u[0-9a-f]{24}\\z")) and ($p.ipv4|v4) and ($p.ipv6|v6) and
				([$manifest[0][], $custom[0][]] | map(select(.id==$p.preset))|length==1)) |
			. + [({id:$p.id,enabled:"1",source:"builtin",preset:$p.preset,custom_b64:"",remark:""}|modify($p))]
		else
			select($i!=null) |
			if $p.op=="edit" then
				select(($p|keys)==["id","ipv4","ipv6","op"] and ($p.ipv4!=null or $p.ipv6!=null) and
					($p.ipv4==null or ($p.ipv4|v4)) and ($p.ipv6==null or ($p.ipv6|v6))) |
				.[$i] |= modify($p)
			else
				select(($p|keys)==["id","op"]) |
				if $p.op=="delete" then del(.[$i])
				elif $p.op=="enable" then .[$i].enabled="1"
				elif $p.op=="disable" then .[$i].enabled="0"
				elif ($p.op=="up" and $i>0) or ($p.op=="down" and ($i+1)<length) then
					(if $p.op=="up" then $i-1 else $i+1 end) as $j |
					.[$i] as $r | .[$i]=.[$j] | .[$j]=$r
				else empty end
			end
		end | select(.!=$old[0])
	' "$input" > "$w/next-rules" && ux_rule_refs
}

ux_preset_build() {
	"$jq" -ce --slurpfile old "$w/orig-custom" --slurpfile rules "$w/orig-rules" --slurpfile manifest "$w/rule-manifest" '
		def clean: type=="string" and (test("[[:cntrl:]|]")|not);
		def domain: type=="string" and length<=261 and
			test("^((domain|full):[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})+|keyword:[a-z0-9._-]+)\\z");
		def v6: split("::") as $parts | ($parts|length)<=2 and
			([$parts[]|select(length>0)|split(":")[]] |
				all(.[];test("^[a-f0-9]{1,4}\\z")) and (if ($parts|length)==1 then length==8 else length<8 end));
		def cidr: type=="string" and test("^[0-9a-f.:]+/(0|[1-9][0-9]{0,2})\\z") and
			(split("/") as $e | ($e[1]|tonumber) as $prefix |
				if ($e[0]|contains(":")) then $prefix<=128 and ($e[0]|v6)
				else $prefix<=32 and ($e[0]|split(".")|length==4 and all(.[]; test("^(0|[1-9][0-9]{0,2})\\z") and (tonumber<=255))) end);
		def uniqueArray: type=="array" and length==(unique|length);
		.params as $p | $old[0] | (map(.id)|index($p.id)) as $i |
		select(($manifest[0]|any(.[];.id==$p.id))|not) |
		if $p.op=="delete" then
			select(($p|keys)==["id","op"] and $i!=null and ($rules[0]|all(.[];.preset!=$p.id))) | del(.[$i])
		else
			select(($p|keys)==["description","domains","id","ips","label","op","policy"] and
				($p.policy|IN("proxy","direct","neutral")) and
				($p.label|clean and length>0 and length<=64 and test("[^[:space:]]")) and
				($p.description|clean and length<=256) and
				($p.domains|uniqueArray and all(.[];domain)) and ($p.ips|uniqueArray and all(.[];cidr)) and
				(($p.domains+$p.ips)|length>0) and all(.[];.id==$p.id or .label!=$p.label)) |
			{id:$p.id,label:$p.label,description:$p.description,policy:$p.policy,
				domain_b64:($p.domains|join("\n")|@base64),ip_b64:($p.ips|join("\n")|@base64)} as $record |
			if $p.op=="new" and $i==null and ($p.id|type=="string" and test("^custom_[0-9a-f]{24}\\z")) then .+[$record]
			elif $p.op=="edit" and $i!=null then .[$i] += $record
			else empty end
		end | select(length<=24 and .!=$old[0])
	' "$input" > "$w/next-custom"
}

ux_rule_table() {
	local id="" ident="" front="" fid="" sep=""
	sep="$(printf '\037')"
	"$jq" -e --arg fallback "$(rt_value ss_basic_shunt_default_node)" \
		--slurpfile manifest "$w/rule-manifest" --slurpfile custom "$w/next-custom" '
		def active: (.enabled|tostring|IN("0","false")|not);
		def node: type=="string" and test("^[1-9][0-9]{0,8}\\z");
		def ident: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def dialer($id;$identity):
			if ($id|IN("","NONE")) then $identity=="" else ($id|node) and ($identity|ident) end;
		def valid: ((.source // "builtin")=="builtin" and
			(.preset as $preset | [$manifest[0][], $custom[0][]] | map(select(.id==$preset)) | length==1)
			or (.source=="custom" and (.custom_b64|type=="string" and length>0))) and
			(((.target_node_id|tostring)|IN("DIRECT","REJECT")) or
				((.target_node_id|tostring|node) and (.target_node_identity|ident) and
				dialer((.dialer_node_id // ""|tostring);(.dialer_node_identity // "")))) and
			(((.ipv6_mode // "inherit")|IN("inherit","reject")) or
				(.ipv6_mode=="node" and (.ipv6_node_id|tostring|node) and (.ipv6_node_identity|ident) and
				dialer((.ipv6_dialer_node_id // ""|tostring);(.ipv6_dialer_node_identity // ""))));
		length<=16 and all(.[]; (active|not) or valid) and
			# DIRECT uses the first enabled IPv4 proxy as ss_base runtime
			# context. A deny, direct or IPv6-only rule cannot supply it.
			($fallback!="DIRECT" or any(.[];active and (.target_node_id|tostring|node))) and
			([.[]|select(active)|(.target_node_id, (select(.ipv6_mode=="node") | .ipv6_node_id))|tostring|select(node)]|unique|length<=8)
	' "$w/next-rules" >/dev/null || return 1
	"$jq" -r '.[] | select(.enabled|tostring|IN("0","false")|not) |
		(select(.target_node_id|tostring|IN("DIRECT","REJECT")|not) |
			[.target_node_id,.target_node_identity,.dialer_node_id,.dialer_node_identity]),
		(select(.ipv6_mode=="node") | [.ipv6_node_id,.ipv6_node_identity,.ipv6_dialer_node_id,.ipv6_dialer_node_identity])
		| map(. // ""|tostring) | join("\u001f")' "$w/next-rules" > "$w/refs" || return 1
	while IFS="$sep" read -r id ident front fid; do
		ux_rule_chain "$id" "$ident" "$front" "$fid" || return 1
	done < "$w/refs"
}

ux_rule_prepare() {
	local key="" file="" next="" stamp="" manifest="$root/koolshare/res/shunt_manifest.json.js"
	[ -f "$manifest" ] || return 1
	sed -n 's/^var SHUNT_PRESET_MANIFEST *= *\(.*\);[[:space:]]*$/\1/p' "$manifest" > "$w/rule-manifest" || return 1
	"$jq" -e 'type=="array" and length>0 and (map(.id)|length==(unique|length))' "$w/rule-manifest" >/dev/null || return 1
	ux_rule_read ss_basic_shunt_rules "$w/orig-rules" &&
		ux_rule_read ss_basic_shunt_custom_presets "$w/orig-custom" || return 1
	case "$action" in
	rule)
		key=ss_basic_shunt_rules; file="$w/next-rules"
		cp "$w/orig-custom" "$w/next-custom" && ux_rule_build || return 1 ;;
	preset)
		key=ss_basic_shunt_custom_presets; file="$w/next-custom"
		cp "$w/orig-rules" "$w/next-rules" && ux_preset_build || return 1
		# An unreferenced collection never changes the running router.
		if ! "$jq" -e --slurpfile req "$input" 'any(.[];.preset==$req[0].params.id and (.enabled|tostring|IN("0","false")|not))' "$w/next-rules" >/dev/null; then
			reload=no
		fi ;;
	*) return 1 ;;
	esac
	case "$mode" in
	7) [ "$reload" = no ] || [ "$(rt_value ss_basic_shunt_unified)" = 1 ] || return 1 ;;
	1|2|3|5) reload=no ;;
	*) return 1 ;;
	esac
	ux_rule_table || return 1
	next="$("$jq" -jer '@base64' "$file")" || return 1
	[ -n "$next" ] && [ "${#next}" -le 65515 ] || return 1
	stamp="$(rt_value ss_basic_shunt_rule_ts)" || return 1
	stamp="$(printf '%s\n' "${stamp:-0}" | "$jq" -Rer 'select(test("^[0-9]{1,15}\\z"))|tonumber+1')" || return 1
	ux_stage "$key" "$next" && ux_stage ss_basic_shunt_rule_ts "$stamp"
}

# The shared runner checks process ownership, live API order and DNS. Require
# exact per-family rule order, match types and outbound tags in that generation.
ux_rule_verify() {
	ux_rule_table || return 1
	"$jq" -e --slurpfile plan "$w/next-rules" --slurpfile old "$w/orig-rules" \
		--slurpfile catalog "$w/rule-manifest" --slurpfile custom "$w/next-custom" --slurpfile req "$input" \
		--arg on "$(rt_value ss_basic_proxy_ipv6)" --arg priority "$(rt_value ss_basic_proxy_ipv6_priority)" \
		--arg global "$(rt_value ss_basic_proxy_ipv6_outbound)" '
		def dest($target;$front):
			if $target=="DIRECT" then "direct" elif $target=="REJECT" then "reject"
			else "proxy"+($target|tostring)+(if $front=="" then "" elif $front=="NONE" then "_d0" else "_d"+($front|tostring) end) end;
		def tokens($p;$key): ($p[$key] // "" | @base64d | split("\n") | map(select(length>0)));
		[$plan[0][]|select(.enabled|tostring|IN("0","false")|not)] as $rows |
		($on=="1" and any($rows[];.ipv6_mode=="node" or .ipv6_mode=="reject")) as $separate |
		([$plan[0][], $old[0][]]|map(.id)|unique) as $ids |
		[ $rows[] as $r |
			(dest($r.target_node_id;($r.dialer_node_id // ""))) as $v4 |
			(if ($separate|not) then ""
			elif $r.ipv6_mode=="node" then dest($r.ipv6_node_id;($r.ipv6_dialer_node_id // ""))
			elif $r.ipv6_mode=="reject" then "reject"
			elif $priority=="override" and ($global|IN("node","direct","reject")) and ($v4|startswith("proxy")) then ""
			else $v4 end) as $v6 |
			([$catalog[0][], $custom[0][]]|map(select(.id==$r.preset))|.[0] // {site_count:1}) as $p |
			("domain","ip") as $field |
			(if $field=="domain" then "domain_b64" else "ip_b64" end) as $key |
			select(if ($p|has($key)) then ($p[$key]|length)>0 elif $field=="domain" then $p.site_count>0 else $p.ip_count>0 end) |
			(if $req[0].action=="preset" and $p.id==$req[0].params.id then tokens($p;$key) else null end) as $contents |
			("fss_"+$r.id+"_"+$field) as $tag |
			(if $v6!="" then {tag:($tag+"_v6"),out:$v6,field:$field,contents:$contents} else empty end),
			{tag:$tag,out:$v4,field:$field,contents:$contents}
		] as $expected |
		[.routing.rules[] | select(.ruleTag? | type=="string") |
			select((.ruleTag | sub("^fss_";"") | sub("_(domain|ip)(_v6)?$";"")) as $id |
				(.ruleTag|test("^fss_.*_(domain|ip)(_v6)?$")) and ($ids|index($id))!=null)] as $actual |
		[.outbounds[].tag] as $out |
		($actual|length)==($expected|length) and
		all(range(0; $expected|length); . as $i | $expected[$i] as $e | $actual[$i] as $a |
			$a.ruleTag==$e.tag and $a.outboundTag==$e.out and ($out|index($e.out))!=null and
			($a[$e.field]|type=="array" and length>0) and ($e.contents==null or $a[$e.field]==$e.contents) and
			(if ($e.tag|endswith("_v6")) then $a.inboundTag==["tproxy-in-v6"] else true end))
	' "$root/koolshare/ss/xray.json" >/dev/null
}
