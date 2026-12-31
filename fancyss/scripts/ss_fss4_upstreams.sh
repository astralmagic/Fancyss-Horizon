#!/bin/sh
# #291. The active engine can also request verified application.
# dns.plan has its own grant and version and remains read-only here.
# Keep this projection in Fss4DnsConfig.FIELD_KEYS order followed by the
# read-only routing context. Never import browser-supplied key names.
ux_upstreams_keys() {
	local group="" i="" net=""
	printf '%s' 'ss_basic_node_ipv4_only ss_basic_dns_plan ss_basic_block_resov ss_basic_dns_serverx ss_basic_dns_hijack ss_dnsmasq ss_basic_proxy_newb ss_basic_chng'
	for group in china trust; do
		for i in 1 2 3; do
			printf ' ss_basic_chng_%s_dns_%s_chk ss_basic_chng_%s_net_%s_typ' "$group" "$i" "$group" "$i"
			for net in udp tcp dot; do
				printf ' ss_basic_chng_%s_%s_%s_opt ss_basic_chng_%s_%s_%s_usr' "$group" "$net" "$i" "$group" "$net" "$i"
			done
		done
	done
	printf '%s\n' ' ss_basic_chng_ipv6_drop_direc ss_basic_chng_ipv6_drop_proxy ss_basic_smrt ss_basic_smrt_chn_dns ss_basic_smrt_gfw_dns ss_basic_mode ss_basic_shunt_unified ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound'
}

ux_upstreams_prepare() {
	local field="" value=""
	[ "$action" = upstreams ] || return 1
	ux_upstreams_keys > "$w/upstream.names" || return 1
	# The transaction has just checked ux_projection against the request.
	# Reuse those same values for effective-slot validation; no extra DBus
	# reads, public files, shell expansion of endpoint values or daemon calls.
	"$jq" -ce --rawfile names "$w/upstream.names" --rawfile saved "$w/projection" '
		def bit: .=="0" or .=="1";
		def port: type=="string" and test("\\A[1-9][0-9]{0,4}\\z") and tonumber<=65535;
		def ip4:
			type=="string" and (split(".") | length==4 and
				all(.[]; test("\\A(0|[1-9][0-9]{0,2})\\z") and tonumber<256) and
				(.[0]|tonumber) > 0 and (.[0]|tonumber)<224 and
				.[0]!="127" and .[0]!="10" and .[:2]!=["169","254"] and .[:2]!=["192","168"] and
				(.[0]!="172" or (.[1]|tonumber)<16 or (.[1]|tonumber)>31));
		def ip6:
			type=="string" and test("\\A[23][a-fA-F0-9]{3}:[a-fA-F0-9:]+\\z") and
			(split("::") | (map(if .=="" then [] else split(":") end)|add) as $parts |
				length<=2 and (if length==1 then ($parts|length)==8 else ($parts|length)<8 end) and
				all($parts[];test("\\A[0-9a-fA-F]{1,4}\\z")));
		def host:
			type=="string" and length<=253 and
			(split(".") | length>=2 and (.[-1]|test("[A-Za-z]")) and
				all(.[];test("\\A[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\z")));
		def endpoint:
			if startswith("[") then
				split("]") | length==2 and (.[0][1:]|ip6) and (.[1]=="" or (.[1]|startswith(":") and (.[1:]|port)))
			elif contains(":") and (split(":")|length)>2 then ip6
			else split(":") | length<=2 and (.[0]|ip4) and (length==1 or (.[1]|port)) end;
		def address($net):
			type=="string" and length<=320 and
			(if $net=="dot" then ltrimstr("tls://") | split("@") | length==2 and (.[0]|host) and (.[1]|endpoint)
			else endpoint end);
		def dnsmasq:
			type=="string" and length<=4096 and
			(if .=="" then true else
				. as $encoded | @base64d | (@base64)==$encoded and
				(split("\n") | length<=32 and all(.[];test("\\A(domain-needed|bogus-priv|no-negcache|strict-order|(cache-size|min-cache-ttl|max-cache-ttl)=(0|[1-9][0-9]{0,3}))\\z"))) end);
		def dnsLabel: type=="string" and length<=160 and test("\\A[A-Za-z0-9 ._:/@+()（）,，一-龥-]*\\z");
		def smartItem($group):
			type=="object" and (.id|dnsLabel) and (.provider|dnsLabel) and (.description|dnsLabel) and
			(.proto|IN("udp","tcp","dot")) and (.net|IN("ipv4","ipv6")) and
			(["description","id","isp","kind","net","proto","provider"] as $base |
				if .kind=="isp" then
					keys==($base+["slot"]|sort) and $group=="chn" and .isp==1 and .proto=="udp" and (.slot|IN("1","2"))
				elif .kind=="preset" and .isp==0 then
					(.port|type=="number" and (tostring|port)) and
					(if .proto=="dot" then keys==($base+["host","host_ip","port"]|sort) and (.host|host)
						else keys==($base+["addr","port"]|sort) end) and
					(if .net=="ipv6" then (.host_ip // .addr)|ip6 else (.host_ip // .addr)|ip4 end)
				else false end);
		def smartGroup($group):
			type=="string" and startswith("j1:") and length<=24576 and
			(.[3:] as $enc | $enc | @base64d | (@base64)==$enc and (fromjson |
				keys==["items","version"] and .version==1 and
				(.items|type=="array" and length>=1 and length<=16 and all(.[];smartItem($group)) and
					(length==(unique_by([.proto,.slot,.host,.host_ip,.addr,.port])|length)))));
		def strategy($mode):
			IN("1","2","3") and
			(($mode=="1" and .=="2" or (($mode=="2" or $mode=="3") and .=="1"))|not);
		def chinaSlot($v;$group;$i):
			"ss_basic_chng_\($group)_" as $prefix |
			($prefix+"dns_\($i)_chk") as $chk |
			($prefix+"net_\($i)_typ") as $typ |
			if $v[$chk]=="0" then {active:false,keys:[$chk]}
			elif $v[$chk]=="1" and ($v[$typ]|IN("udp","tcp","dot")) then
				$v[$typ] as $net |
				($prefix+"\($net)_\($i)_opt") as $opt |
				($prefix+"\($net)_\($i)_usr") as $usr |
				($v[$opt]=="99") as $custom |
				(if $custom then $v[$usr] else $v[$opt] end) as $addr |
				if ($addr|address($net)) and
					($group!="trust" or $net!="udp" or $v.ss_basic_mode!="7" or $v.ss_basic_shunt_unified!="1" or
						(($v.ss_basic_shunt_default_node|test("\\A[1-9][0-9]{0,8}\\z")) and $v.ss_basic_shunt_default_node_identity!=""))
				then {active:true,endpoint:[$net,$addr],keys:([$chk,$typ,$opt]+(if $custom then [$usr] else [] end))}
				else error("endpoint") end
			else error("slot") end;
		def china($v;$fields):
			[range(1;4)|chinaSlot($v;"china";.)] as $direct |
			[range(1;4)|chinaSlot($v;"trust";.)] as $proxy |
			any($direct[];.active) and any($proxy[];.active) and
			all([$direct,$proxy][]; map(select(.active)|.endpoint) | length==(unique|length)) and
			($v.ss_basic_chng|strategy($v.ss_basic_mode)) and
			(($fields|has("ss_basic_chng_ipv6_drop_direc")|not) or ($fields.ss_basic_chng_ipv6_drop_direc|bit)) and
			(($fields|has("ss_basic_chng_ipv6_drop_proxy")|not) or
				($v.ss_basic_proxy_ipv6!="1" and ($fields.ss_basic_chng_ipv6_drop_proxy|bit))) and
			((($fields|keys)-["ss_basic_chng","ss_basic_chng_ipv6_drop_direc","ss_basic_chng_ipv6_drop_proxy"]-
				([$direct[],$proxy[]]|map(.keys)|add))==[]);
		($names|rtrimstr("\n")|split(" ")) as $keys |
		($saved|split("\n")|.[:-1]) as $values |
		select(($keys|length)==($values|length)) |
		(reduce range(0;$keys|length) as $i ({}; .[$keys[$i]]=$values[$i])) as $old |
		.params | select(type=="object" and (keys==["fields","route"] or
			(keys==["apply","fields","route"] and .apply==true and
				((.route=="china" and $old.ss_basic_dns_plan=="1") or
				 (.route=="smart" and $old.ss_basic_dns_plan=="2")) and
				($old.ss_basic_mode!="7" or $old.ss_basic_shunt_unified!="1" or
				 (($old.ss_basic_shunt_default_node|test("^[1-9][0-9]{0,8}$")) and $old.ss_basic_shunt_default_node_identity!=""))))) |
		.fields as $f | select($f|type=="object" and length>0 and all(.[];type=="string" and (test("[[:cntrl:]]")|not))) |
		select((($f|keys)-$keys)==[]) |
		($old+$f) as $v |
		select(if .route=="dns" then
			$f|all(to_entries[]; if .key=="ss_dnsmasq" then
				($v.ss_basic_dns_serverx!="1" and ($old.ss_dnsmasq|dnsmasq) and (.value|dnsmasq))
				else (.key|IN("ss_basic_node_ipv4_only","ss_basic_block_resov","ss_basic_dns_serverx","ss_basic_dns_hijack","ss_basic_proxy_newb")) and (.value|bit) end)
		elif .route=="china" then china($v;$f)
		elif .route=="smart" then
			($v.ss_basic_smrt|strategy($v.ss_basic_mode)) and
			($f|all(to_entries[];if .key=="ss_basic_smrt" then true
				elif .key=="ss_basic_smrt_chn_dns" then (.value|smartGroup("chn"))
				elif .key=="ss_basic_smrt_gfw_dns" then (.value|smartGroup("gfw"))
				else false end))
		else false end) | $f
	' "$input" > "$w/upstream.fields" 2>/dev/null || return 1
	if "$jq" -e '.params.apply==true' "$input" >/dev/null; then
		[ "$(rt_value ss_basic_enable)" = 1 ] && [ "$(rt_value ss_basic_status)" = 1 ] || return 1
		reload=yes
	fi
	"$jq" -er 'to_entries[]|.key+" "+.value' "$w/upstream.fields" > "$w/upstream.values" || return 1
	while IFS=' ' read -r field value; do
		ux_stage "$field" "$value" || return 1
	done < "$w/upstream.values"
}
