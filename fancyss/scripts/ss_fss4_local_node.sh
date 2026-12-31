#!/bin/sh
# Sourced by workspace.preview/confirm under the writer lock. Only stage
# a complete new local record or a patch against an exact, unused old one.
# The private work directory is the only place decoded credentials may go.

# This filter always emits exactly one value. A JSON-only endpoint or a
# malformed embedded relay cannot be compared, but its node must still
# participate in all identity, UID, dialer and reference checks.
UX_LOCAL_CONNECTION_JQ='
	def connection:
		(.type|tostring) as $type |
		if ($type=="4" and (.xray_use_json|tostring)=="1") or
			($type=="3" and (.v2ray_use_json|tostring)=="1") then null
		elif $type=="7" then
			(try (.tuic_json|fromjson|.relay) catch null) |
			if type=="object" and (.server|type=="string" and length>0)
			then [(.server|ascii_downcase),.uuid,.password] else null end
		else
			(.naive_server // .hy2_server // .anytls_server // .server) as $host |
			if ($host|type=="string" and length>0) then
				[($host|ascii_downcase),(.naive_port // .hy2_port // .anytls_port // .port|tostring),
				(.naive_user // ""),(.xray_uuid // .v2ray_uuid // .trojan_uuid // .naive_pass // .hy2_pass // .anytls_pass // .password)]
			else null end
		end;
	def distinct_connection($c): (.type|tostring)!=$c.type or
		(connection as $key | $key==null or $key!=($c|connection));
	def settings:
		with_entries(select((.key|startswith("_")|not) and .value!=null and .value!="")) |
		del(.name,.mode,.group,.uid,.identity,.server_ip,.latency,.ping,.xray_prot,.xray_show,.xray_use_json,.v2ray_use_json) |
		if .type=="7" then .tuic_json|=(try fromjson catch null) else . end;
	def safe_peer($src;$c;$previous):
		if $src==null then distinct_connection($c) or
			($previous._identity!=null and
			(._source=="subscribe" or (._schema==null and (.group // "")!="")) and
			(distinct_connection($previous)|not) and settings!=($c|settings))
		else
			(._uid // .uid // "") as $uid |
			($uid!=("local:"+$c._identity)) and
			(if (._id|tostring)==$src.id then settings!=($c|settings)
			 else $uid!=$src.uid and (._identity // .identity)!=$src.identity and
				distinct_connection($c) end)
		end;
'

ux_local_unreferenced() {
	local id="$1" key="" value="" identity=""
	local doc="${2:-$w/local-node}"
	identity="$("$jq" -er ._identity "$doc")" && [ -n "$identity" ] || return 1
	for key in fss_node_current ssconf_basic_node ss_basic_shunt_default_node \
		ss_basic_shunt_default_dialer_node ss_basic_proxy_ipv6_node \
		fss_node_failover_backup ss_failover_s4_3 ss_basic_block_webrtc_node; do
		value="$(ux_local_binding "$key")" && [ "$value" != "$id" ] || return 1
	done
	for key in fss_node_current_identity fss_current_node_identity ss_basic_shunt_default_node_identity \
		ss_basic_shunt_default_dialer_node_identity ss_basic_proxy_ipv6_node_identity \
		fss_node_failover_identity fss_failover_node_identity ss_basic_block_webrtc_node_identity; do
		value="$(ux_local_binding "$key")" && [ "$value" != "$identity" ] || return 1
	done
	value="$(ux_local_binding ss_basic_shunt_rules)" || return 1
	if [ -n "$value" ]; then
		printf '%s' "$value" | "$jq" -Rjer '@base64d' > "$w/local-rules" 2>/dev/null &&
			rt_valid_json "$w/local-rules" &&
			"$jq" -e --arg id "$id" --slurpfile candidate "$doc" 'type=="array" and all(.[];type=="object" and
				all((.target_node_id,.dialer_node_id,.ipv6_node_id,.ipv6_dialer_node_id); tostring!=$id) and
				all((.target_node_identity,.dialer_node_identity,.ipv6_node_identity,.ipv6_dialer_node_identity);
					. != $candidate[0]._identity) and
				all((.target_node_uid,.dialer_node_uid,.ipv6_node_uid,.ipv6_dialer_node_uid);
					. != ($candidate[0] | ._uid // .uid // (if (._identity|contains(":")) then ._identity else "local:"+._identity end))))' \
				"$w/local-rules" >/dev/null 2>&1 || return 1
	fi
}

# Use the exact schema-2 algorithm used by subscription reconciliation. Keep
# the helper definitions local to this process and skip firmware base.sh.
# Validate the candidate with the same outbound builder used at startup.
# Feed fixed fields only. Nothing from the draft is evaluated as shell.
ux_local_l3() (
	local field=""
	"$jq" -er '
		select(.type=="10" and (.l3_finalmask_json // "")=="" and
			(if .l3_proto=="wireguard" then
				(.wg_fm_mode // "0"|IN("0","noise","salamander")) and
				(.wg_no_kernel_tun // "1"|IN("0","1")) and
				all(to_entries[]|select(.key|startswith("masque_"));.value=="")
			 elif .l3_proto=="masque" then
				all(to_entries[]|select(.key|startswith("wg_"));.value=="") and
				(.masque_mode|IN("standard","warp")) and (.masque_alpn|IN("h2","h3")) and
				(.masque_user // ""|contains(":")|not) and
				(if .masque_mode=="warp" then
					(.masque_user // "")=="" and (.masque_pass // "")=="" and (.masque_ip_stack // "")==""
				else (.masque_warp_privkey // "")=="" and (.masque_warp_pubkey // "")=="" and
					(.masque_local_addr // "")=="" end)
			 else false end)) |
		[.l3_proto,.server,.port,.l3_domain_strategy,.l3_remote_dns,
		 .wg_secret_key,.wg_public_key,.wg_preshared_key,.wg_local_addr,.wg_reserved,
		 .wg_mtu,.wg_keepalive,.wg_no_kernel_tun,.wg_fm_mode,.wg_fm_pass,
		 .masque_mode,.masque_alpn,.masque_sni,.masque_fingerprint,.masque_pcs,.masque_vcn,
		 .masque_host,.masque_path,(if (.masque_user // "")!="" then "account" else "" end),
		 .masque_pass,.masque_warp_privkey,.masque_warp_pubkey,.masque_local_addr,.masque_ip_stack] |
		map(. // "") | select(all(.[];type=="string" and (test("[[:cntrl:]]")|not))) | .[]
	' "$w/local-merged" > "$w/l3-fields" || return 1
	for field in L3_PROTO L3_SERVER L3_PORT L3_DOMAIN_STRATEGY L3_REMOTE_DNS \
		WG_SECRET_KEY WG_PUBLIC_KEY WG_PRESHARED_KEY WG_LOCAL_ADDR WG_RESERVED \
		WG_MTU WG_KEEPALIVE WG_NO_KERNEL_TUN WG_FM_MODE WG_FM_PASS \
		MASQUE_MODE MASQUE_ALPN MASQUE_SNI MASQUE_FINGERPRINT MASQUE_PCS MASQUE_VCN \
		MASQUE_HOST MASQUE_PATH MASQUE_USER MASQUE_PASS MASQUE_WARP_PRIVKEY MASQUE_WARP_PUBKEY \
		MASQUE_LOCAL_ADDR MASQUE_IP_STACK; do
		IFS= read -r "$field" || return 1
	done < "$w/l3-fields"
	L3_FINALMASK_JSON="" L3_HAS_DIALER=0 L3_FORCE_NO_KERNEL_TUN=0 L3_ORIG_SERVER="$L3_SERVER"
	fss_build_l3_outbound_json >/dev/null
)

ux_local_identity() (
	KSROOT="$w"
	. "$FSS4_BR_SCRIPT_DIR/ss_node_common.sh" || return 1
	local checked_type=""
	checked_type="$("$jq" -er '.type' "$w/local-merged")" || return 1
	if [ "$checked_type" = 10 ]; then
		ux_local_l3 2>/dev/null || return 1
	fi
	fss_enrich_node_identity_file "$w/local-merged" "$w/local-node" local local "" manual "" || return 1
	"$jq" -es 'length==1 and (.[0] | ._identity_ver=="1" and
		(._identity_primary|test("^[a-f0-9]{8}$")) and (._identity_secondary|test("^[a-f0-9]{8}$")) and
		._identity==(._identity_primary+"_"+._identity_secondary))' "$w/local-node" >/dev/null
)

# Cache revisions must be deterministic across preview and confirm, including
# on a removal (which has no client timestamp). Stage them for rollback.
ux_local_revisions() {
	local key="" old="" next=""
	for key in fss_node_catalog_ts fss_node_config_ts; do
		old="$(rt_value "$key")" || return 1
		next="$("$jq" -ner --arg old "${old:-0}" '$old|select(test("^[0-9]{1,15}\\z"))|tonumber+1|tostring')" || return 1
		ux_stage "$key" "$next" || return 1
	done
}

# The bridge holds the workspace writer lock. Interlock with the legacy
# subscription writer as well, from confirmation through receipt/rollback.
ux_copy_lock() {
	local lock="" names=""
	[ "$method" = workspace.confirm ] || return 0
	names="$(fss4_br_legacy_lock_list)" || return 1
	set -f; set -- $names; set +f
	[ "$#" = 3 ] || return 1
	lock="$(fss4_br_resolve_safe_path "$3")" || return 1
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" && [ ! -L "$lock" ] &&
		{ [ ! -e "$lock" ] || [ -f "$lock" ]; } || return 1
	exec 7>>"$lock" || return 1
	"$FSS4_BR_FLOCK" -s -n 7 && ! fss4_br_legacy_busy
}

# Only a new allocation can reach this path. The request binds an existing
# subscription record; all inherited data comes from the private live image.
# Normal additions use an empty base, never another request's work file.
ux_copy_seed() {
	local src="$1" raw="" expected=""
	if [ -z "$src" ]; then printf '{}' > "$w/local-old"; return $?; fi
	expected="$("$jq" -er .params.copyFrom.blob "$input")" || return 1
	if [ "$schema" = 1 ]; then
		awk -F= -v id="$src" '$1 ~ ("_" id "$")' "$w/legacy-projection" > "$w/copy-fields" &&
			[ -s "$w/copy-fields" ] && [ "$(rt_sha < "$w/copy-fields")" = "$expected" ] &&
			"$jq" -ce --arg src "$src" '.[$src]' "$w/legacy-nodes" > "$w/copy-source" || return 1
	else
		case ",$order," in *",$src,"*) ;; *) return 1 ;; esac
		dbus list fss_node_ > "$w/copy-index" 2>/dev/null &&
			"$jq" -Rne --arg order "$order" '
				[inputs|select(test("^fss_node_[0-9]+="))|.[9:index("=")]] |
				sort==($order|split(",")|sort)
			' "$w/copy-index" >/dev/null || return 1
		raw="$(rt_value "fss_node_$src")" && [ -n "$raw" ] && [ "$(rt_hash "$raw")" = "$expected" ] &&
			printf '%s' "$raw" | "$jq" -Rjer '@base64d' > "$w/copy-source" 2>/dev/null &&
			rt_valid_json "$w/copy-source" || return 1
	fi
	"$jq" -ce --arg schema "$schema" --slurpfile req "$input" '
		$req[0].params as $p | $p.copyFrom as $s |
		select((._id|tostring)==$s.id and (.type|tostring)==$p.fields.type and
			(._identity // .identity)==$s.identity and (.identity==null or .identity==$s.identity) and
			(all((._uid,.uid); .==null or .=="" or .==$s.uid)) and
			(if (._uid // .uid // "")!="" then (._uid // .uid)
			 elif ($s.identity|contains(":")) then $s.identity else $s.source+":"+$s.identity end)==$s.uid and
			(if $schema=="2" then
				(._schema|tostring)=="2" and ._b64_mode=="raw" and ._source=="subscribe" and
				._source_scope!="local" and
				(if (._profile_id // "")!="" then ._profile_id==$s.source and
					((._source_scope // "")=="" or ._source_scope==("profile_"+$s.source))
				 else ._source_scope==$s.source end)
			 else (.group|type=="string" and length>0) and ("group:"+.group)==$s.source and
				all((._uid,.uid,._profile_id,._source,._source_scope,._b64_mode); .==null or .=="") end) and
			all((._dialer_proxy,._dialer_proxy_identity,._dialer_proxy_name,._clash_dialer_proxy_raw,
				.xray_json,.v2ray_json,.xray_xhttp_extra,.l3_finalmask_json); .==null or .=="") and
			all((.xray_use_json,.v2ray_use_json,._dialer_proxy_unresolved); (. // ""|tostring|IN("","0"))) and
			(.xray_show|IN(null,"","0")) and (.xray_prot // ""|IN("","vless")) and .wg_fm_mode!="custom") |
		with_entries(select((.key|startswith("_")|not) and .value!=null)) |
		del(.identity,.uid,.group,.server_ip,.latency,.ping,.xray_prot,.xray_show,.xray_use_json,.v2ray_use_json,
			.xray_json,.v2ray_json,.xray_xhttp_extra,.l3_finalmask_json) |
		(.type|=tostring) | .mode=(.mode // "2"|tostring)
	' "$w/copy-source" > "$w/local-old" 2>/dev/null || return 1
	if "$jq" -e '.type=="7"' "$w/local-old" >/dev/null; then
		"$jq" -er '.tuic_json|select(type=="string")' "$w/local-old" > "$w/local-tuic" &&
			rt_valid_json "$w/local-tuic" || return 1
	fi
}

ux_local_build() {
	# Validate the merged document as well as the per-protocol patch.
	# Server-owned metadata, omitted passwords and unrelated fields survive
	# edits. A caller cannot provide the identity or a raw node.
	"$jq" -ceS --arg edition "$edition" --arg schema "$schema" --slurpfile old "$w/local-old" '
		# Empty legacy values are removed, so hash the document as read back.
		def stored: if $schema=="1" then with_entries(select(.value!="")) else . end;
		def clean: type=="string" and utf8bytelength<=1024 and (test("[[:cntrl:]]")|not);
		def nonempty: clean and test("[^[:space:]]");
		def host: nonempty and length<=253 and test("^[[:alnum:]_.:-]+\\z");
		def port: clean and test("^[1-9][0-9]{0,4}\\z") and tonumber<=65535;
		def flag: tostring|IN("","0","1");
		def uuid: nonempty and test("^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\\z");
		def allowed($more): ((keys - (["type","name","mode"]+$more))|length)==0;
		def patch:
			if .type=="4" then allowed(["server","port","xray_uuid","xray_encryption","xray_flow","xray_network",
				"xray_headtype_tcp","xray_headtype_kcp","xray_headtype_quic","xray_grpc_mode","xray_grpc_authority",
				"xray_xhttp_mode","xray_network_host","xray_network_path","xray_kcp_seed","xray_network_security",
				"xray_network_security_ai","xray_pcs","xray_vcn","xray_network_security_alpn_h3",
				"xray_network_security_alpn_h2","xray_network_security_alpn_http","xray_fingerprint",
				"xray_network_security_sni","xray_publickey","xray_shortid","xray_spiderx"])
			elif .type=="0" then allowed(["server","port","password","method","ss_obfs","ss_obfs_host"])
			elif .type=="1" then allowed(["server","port","password","method","rss_protocol","rss_protocol_param","rss_obfs","rss_obfs_param"])
			elif .type=="3" then allowed(["server","port","v2ray_uuid","v2ray_alterid","v2ray_security","v2ray_network",
				"v2ray_headtype_tcp","v2ray_headtype_kcp","v2ray_headtype_quic","v2ray_grpc_mode","v2ray_grpc_authority",
				"v2ray_network_host","v2ray_network_path","v2ray_kcp_seed","v2ray_network_security","v2ray_network_security_ai",
				"v2ray_network_security_alpn_h2","v2ray_network_security_alpn_http","v2ray_network_security_sni",
				"v2ray_mux_enable","v2ray_mux_concurrency"])
			elif .type=="5" then allowed(["server","port","trojan_uuid","trojan_ai","trojan_pcs","trojan_vcn","trojan_sni","trojan_tfo"])
			elif .type=="6" and $edition=="full" then allowed(["naive_prot","naive_server","naive_port","naive_user","naive_pass"])
			elif .type=="7" and $edition=="full" then allowed(["tuic_server","tuic_uuid","tuic_password","tuic_alpn",
				"tuic_congestion_control","tuic_udp_relay_mode","tuic_skip_cert_verify"])
			elif .type=="8" then allowed(["hy2_server","hy2_port","hy2_pass","hy2_up","hy2_dl","hy2_tfo","hy2_obfs",
				"hy2_obfs_pass","hy2_sni","hy2_ai","hy2_pcs","hy2_vcn","hy2_cg"])
			elif .type=="9" and $edition=="full" then allowed(["anytls_server","anytls_port","anytls_pass","anytls_sni","anytls_ai"])
			elif .type=="10" then allowed(["server","port","l3_proto","l3_domain_strategy","l3_remote_dns",
				"wg_secret_key","wg_public_key","wg_preshared_key","wg_local_addr","wg_reserved","wg_mtu",
				"wg_keepalive","wg_no_kernel_tun","wg_fm_mode","wg_fm_pass","masque_mode","masque_alpn",
				"masque_sni","masque_fingerprint","masque_pcs","masque_vcn","masque_host","masque_path",
				"masque_user","masque_pass","masque_ip_stack","masque_warp_privkey","masque_warp_pubkey","masque_local_addr"])
			else false end;
		def vmess:
			(.v2ray_uuid|uuid) and (.v2ray_alterid // "0"|test("^[0-9]{1,5}\\z") and tonumber<=65535) and
			(.v2ray_security|IN("auto","none","aes-128-cfb","aes-128-gcm","chacha20-poly1305","zero")) and
			(.v2ray_network|IN("tcp","kcp","ws","h2","quic","grpc","httpupgrade")) and
			(.v2ray_headtype_tcp // ""|IN("","none","http")) and
			all((.v2ray_headtype_kcp,.v2ray_headtype_quic); .==null or IN("","none","srtp","utp","wechat-video","dtls","wireguard")) and
			(.v2ray_grpc_mode // ""|IN("","gun","multi")) and (.v2ray_network_security|IN("none","tls")) and
			(.v2ray_mux_concurrency // ""|test("^(|-1|[1-9][0-9]{0,3})\\z"));
		def vless:
			(.xray_uuid|uuid) and
			(.xray_encryption // "none"|test("^[A-Za-z0-9_.=-]+\\z")) and
			(.xray_flow // ""|test("^(|xtls-rprx-(vision|origin|direct|splice)(-udp443)?)\\z")) and
			(.xray_network|IN("tcp","kcp","ws","h2","quic","grpc","httpupgrade","xhttp")) and
			(.xray_headtype_tcp // ""|IN("","none","http")) and
			all((.xray_headtype_kcp,.xray_headtype_quic); .==null or IN("","none","srtp","utp","wechat-video","dtls","wireguard")) and
			(.xray_grpc_mode // ""|IN("","gun","multi")) and
			(.xray_network!="xhttp" or (.xray_xhttp_mode // "auto"|IN("auto","packet-up","stream-up","stream-one"))) and
			(.xray_network_security|IN("none","tls","reality")) and
			(.xray_fingerprint // ""|IN("","chrome","firefox","safari","ios","android","edge","360","qq","random","randomized")) and
			(.xray_network_security!="reality" or
				((.xray_publickey|nonempty and test("^[a-zA-Z0-9_-]{43}=?\\z")) and
				(.xray_shortid // ""|test("^([a-fA-F0-9]{2}){0,8}\\z")))) and
			((.xray_network_security_alpn_h3|tostring)!="1" or
				((.xray_network_security_alpn_h2|tostring)!="1" and (.xray_network_security_alpn_http|tostring)!="1"));
		def ss:
			(.password|nonempty) and
			(.method|test("^(none|rc4(-md5(-6)?)?|(aes|camellia)-(128|192|256)-(gcm|cfb|ctr)|(bf|cast5|idea|rc2|seed)-cfb|salsa20|chacha20(-ietf)?|x?chacha20-ietf-poly1305|plain|2022-blake3-(aes-(128|256)-gcm|chacha20-poly1305))\\z")) and
			(if .type=="0" then (.ss_obfs // "0"|IN("0","http","tls"))
			else (.rss_protocol|test("^(origin|verify_(simple|sha1)|auth_(sha1(_v[24])?|aes128_(md5|sha1)|chain_[a-f]))\\z")) and
				(.rss_obfs|IN("plain","http_simple","http_post","tls1.2_ticket_auth")) end);
		def relay:
			type=="object" and ((keys-["server","uuid","password","alpn","congestion_control","udp_relay_mode","skip_cert_verify"])|length)==0 and
			(.server|nonempty and length<=260 and test("^(\\[[a-fA-F0-9:]+\\]|[a-zA-Z0-9_.-]+):[1-9][0-9]{0,4}\\z") and
				(split(":")|last|port)) and
			(.uuid|uuid) and (.password|nonempty) and
			((has("alpn")|not) or (.alpn|type=="array" and length>0 and length<=8 and all(.[];test("^[a-zA-Z0-9./_-]{1,32}\\z")))) and
			(.congestion_control // "bbr"|IN("bbr","cubic","new_reno")) and
			(.udp_relay_mode // "native"|IN("native","quic")) and
			((has("skip_cert_verify")|not) or (.skip_cert_verify|type=="boolean"));
		def build_tuic($doc):
			. as $f |
			(if $doc.tuic_json==null then {} else
				$doc.tuic_json|fromjson|select(keys==["relay"] and (.relay|relay))|.relay
			end) as $prior |
			(reduce ($f|to_entries[]|select(.key|startswith("tuic_"))) as $item ($prior;
				($item.key|ltrimstr("tuic_")) as $key |
				if $item.value=="" then del(.[$key])
				elif $key=="alpn" then .alpn=($item.value|split(","))
				elif $key=="skip_cert_verify" then .skip_cert_verify=($item.value=="1")
				else .[$key]=$item.value end)) |
			select(relay) | . as $r | ($f|with_entries(select(.key|startswith("tuic_")|not))) + {tuic_json:({relay:$r}|tojson)};
		def valid:
			(.name|nonempty and length<=128) and (.mode|tostring|IN("1","2","3","5")) and
			(if .type=="8" then (.hy2_server|host) and (.hy2_port|port) and (.hy2_pass|nonempty) and
				(.hy2_obfs // "0"|IN("0","1")) and (.hy2_obfs!="1" or (.hy2_obfs_pass|nonempty)) and
				(.hy2_cg // "brutal"|IN("reno","bbr","brutal","force-brutal")) and
				all((.hy2_up,.hy2_dl); .==null or test("^[0-9]{0,8}\\z"))
			elif .type=="9" then (.anytls_server|host) and (.anytls_port|port) and (.anytls_pass|nonempty)
			elif .type=="6" then (.naive_server|host) and (.naive_port|port) and (.naive_user|nonempty) and
				(.naive_pass|nonempty) and (.naive_prot|IN("https","quic"))
			elif .type=="7" then (.tuic_json|fromjson|.relay|relay)
			else (.server|host) and (.port|port) and
				(if .type=="4" then vless
				elif .type=="3" then vmess
				elif .type=="5" then (.trojan_uuid|nonempty)
				elif .type=="10" then (.l3_proto|IN("wireguard","masque")) and
					(.l3_proto!="wireguard" or ((.wg_secret_key|nonempty) and (.wg_public_key|nonempty) and (.wg_local_addr|nonempty)))
				else ss end) end);
		.params as $p | $p.fields as $raw | ($p.at|tonumber) as $at |
		select(($raw|patch) and all($raw[];clean) and
			all($raw|to_entries[]|select(.key|test("(_uuid|_pass|password|_publickey|_shortid|naive_user|masque_user|_key|_privkey|_pubkey|rss_protocol_param)$"));
				.value|test("^(\\*{3,}|•{3,})\\z|\\[redacted\\]";"i")|not) and
			all($raw|to_entries[]|select(.key|test("(_ai|_tfo|_mux_enable|_skip_cert_verify|_alpn_(h2|h3|http))$")); .value|flag)) |
		($raw | if .type=="7" then build_tuic($old[0]) else . end) as $fields |
		(if $p.before=="" then
			(if $p.copyFrom then
				$old[0] | select(.type==$fields.type and .name!=$fields.name and ($fields.name|nonempty) and
					((if .type=="7" then del(.tuic_json) else . end)|patch) and
					all(.[];clean) and
					(.type!="10" or (.l3_proto==($fields.l3_proto // .l3_proto) and
						.masque_mode==($fields.masque_mode // .masque_mode))) and
					((del(.name,.mode)|stored)!=((.+$fields)|del(.name,.mode)|stored)))
			 else {} end) + {_schema:2,_id:$p.id,_rev:1,_b64_mode:"raw",_source:"manual",
				_source_scope:"local",_airport_identity:"local",_source_url_hash:"",_created_at:$at}
		else $old[0] |
			select((._schema|tostring)=="2" and (._id|tostring)==$p.id and (._identity|nonempty)
				and ._b64_mode=="raw" and (._source // ""|IN("","local","manual"))
				and (._source_scope // "local")=="local" and (._airport_identity // "local")=="local"
				and (._profile_id // "")=="" and (._source_url_hash // "")==""
				and (._dialer_proxy // "")=="" and (._clash_dialer_proxy_raw // "")==""
				and (.xray_use_json|tostring)!="1" and (.xray_xhttp_extra // "")=="" and (.xray_prot // ""|IN("","vless"))
				and (.v2ray_use_json|tostring)!="1"
				and (.type!="10" or ((.l3_finalmask_json // "")=="" and .wg_fm_mode!="custom" and
					.l3_proto==($fields.l3_proto // .l3_proto) and .masque_mode==($fields.masque_mode // .masque_mode)))
				and (.type|tostring)==$fields.type and ((.|stored)!=((.+$fields)|stored))) |
			._rev=((._rev // 0|tonumber)+1)
		end) + $fields + {_updated_at:$at} | select(valid) |
		if .type=="10" and .l3_proto=="wireguard" and .wg_fm_mode!="salamander" then del(.wg_fm_pass) else . end |
		select($fields.xray_network_security_alpn_h3!="1" or (.xray_network=="xhttp" and .xray_network_security=="tls")) |
		if .type=="4" then .xray_prot="vless" | .xray_use_json="0"
		elif .type=="3" then .v2ray_use_json="0" else . end | stored
	' "$input" > "$w/local-merged" 2>/dev/null && ux_local_identity
}

# Schema 1 is stored as individual DBus fields. Only requested locators
# can be touched, both during preview and when restoring a journal.
ux_legacy_key() {
	local field="" loc="${1##*_}"
	case "$loc" in ""|0*|*[!0-9]*|??????????*) return 1 ;; esac
	case "$1" in ssconf_basic_*_"$loc") ;; *) return 1 ;; esac
	case "$schema:$action" in
	1:localNode|1:removeNode) [ "$loc" = "$node_id" ] || return 1 ;;
	1:batchNodes) grep -Fxq "$loc" "$w/batch-ids" || return 1 ;;
	*) return 1 ;;
	esac
	field="${1#ssconf_basic_}"
	case "${field%_*}" in
	name|type|mode|server|port|method|password|ss_obfs|ss_obfs_host|rss_protocol|rss_protocol_param|rss_obfs|rss_obfs_param|\
	identity|_identity|_identity_ver|_identity_primary|_identity_secondary|_source|_source_scope|_airport_identity|\
	server_ip|latency|ping|tuic_json|naive_prot|naive_server|naive_port|naive_user|naive_pass|\
	v2ray_uuid|v2ray_alterid|v2ray_security|v2ray_network|v2ray_use_json|v2ray_headtype_tcp|v2ray_headtype_kcp|v2ray_headtype_quic|\
	v2ray_grpc_mode|v2ray_grpc_authority|v2ray_network_host|v2ray_network_path|v2ray_kcp_seed|v2ray_network_security|\
	v2ray_network_security_ai|v2ray_network_security_alpn_h2|v2ray_network_security_alpn_http|v2ray_network_security_sni|\
	v2ray_mux_enable|v2ray_mux_concurrency|trojan_uuid|trojan_ai|trojan_pcs|trojan_vcn|trojan_sni|trojan_tfo|\
	xray_uuid|xray_prot|xray_show|xray_use_json|xray_encryption|xray_flow|xray_network|xray_headtype_tcp|xray_headtype_kcp|xray_headtype_quic|\
	xray_grpc_mode|xray_grpc_authority|xray_xhttp_mode|xray_network_host|xray_network_path|xray_kcp_seed|xray_network_security|\
	xray_network_security_ai|xray_pcs|xray_vcn|xray_network_security_alpn_h3|xray_network_security_alpn_h2|xray_network_security_alpn_http|\
	xray_fingerprint|xray_network_security_sni|xray_publickey|xray_shortid|xray_spiderx|\
	hy2_server|hy2_port|hy2_pass|hy2_up|hy2_dl|hy2_tfo|hy2_obfs|hy2_obfs_pass|hy2_sni|hy2_ai|hy2_pcs|hy2_vcn|hy2_cg|\
	anytls_server|anytls_port|anytls_pass|anytls_sni|anytls_ai|l3_proto|l3_domain_strategy|l3_remote_dns|\
	wg_secret_key|wg_public_key|wg_preshared_key|wg_local_addr|wg_reserved|wg_mtu|wg_keepalive|wg_no_kernel_tun|wg_fm_mode|wg_fm_pass|\
	masque_mode|masque_alpn|masque_sni|masque_fingerprint|masque_pcs|masque_vcn|masque_host|masque_path|masque_user|masque_pass|\
	masque_ip_stack|masque_warp_privkey|masque_warp_pubkey|masque_local_addr) return 0 ;;
	*) return 1 ;;
	esac
}

# Output matches u.state.legacyNodeProjection. Preserve '=' in values and
# never put a raw inventory or a decoded credential in process arguments.
ux_legacy_projection() {
	local image=/dev/null
	if [ "${1:-}" = recover ]; then image="$w/image"; fi
	dbus list ssconf_basic_ > "$w/legacy-dump" 2>/dev/null || return 1
	"$jq" -Rne --slurpfile image "$image" '
		def numbered: test("^ssconf_basic_[A-Za-z0-9_]+_[1-9][0-9]{0,8}\\z");
		reduce (inputs|select(length>0)) as $line ({};
			($line|index("=")) as $pos | ($line[:$pos]) as $key |
			if ($line|test("[[:cntrl:]]")) or $pos==null or ($key|test("^ssconf_basic_[A-Za-z0-9_]+\\z")|not)
				or has($key) then error("bad inventory")
			elif ($key|numbered) then .[$key]=$line[$pos+1:]
			elif ($key|test("_[0-9]+\\z")) then error("bad id") else . end) |
		reduce (($image[0]//[])[]|select(.key|numbered)) as $row (.;
			if $row.exists then .[$row.key]=$row.before else del(.[$row.key]) end)
	' "$w/legacy-dump" > "$w/legacy-kv" 2>/dev/null || return 1
	"$jq" -r 'to_entries|sort_by(.key)[]|select(.value!="")|.key+"="+.value' "$w/legacy-kv" 2>/dev/null
}

ux_legacy_inventory() {
	ux_legacy_projection > "$w/legacy-projection" || return 1
	# Legacy storage base64-encodes only a subset of the supported fields.
	# Convert once for the shared validator, then emit only legacy fields.
	"$jq" -ce '
		def decode: . as $v | @base64d | if (@base64)==$v then . else error("bad encoding") end;
		reduce (to_entries[]) as $kv ({};
			($kv.key|capture("^ssconf_basic_(?<field>.+)_(?<id>[0-9]+)\\z")) as $m |
			.[$m.id][$m.field]=$kv.value) |
		select(length<=512 and all(.[]; (.name//"")!="" and (.type//"")!="")) |
		with_entries(.key as $loc | .value |= (
			with_entries(if .key=="tuic_json" then .value|=(try decode catch null)
				elif (.key|IN("password","naive_pass","wg_secret_key","wg_preshared_key","wg_fm_pass","masque_pass","masque_warp_privkey")) then .value|=decode else . end) |
			._id=$loc))
	' "$w/legacy-kv" > "$w/legacy-nodes" 2>/dev/null || return 1
}

ux_legacy_prepare() {
	local id="$1" before="$2" copy_id="${3:-}" key="" line="" enabled="" active=""
	[ "$node_id" = "$id" ] || return 1
	[ "$action" = batchNodes ] || ux_legacy_inventory || return 1
	if [ -n "$before" ]; then
		awk -F= -v id="$id" '$1 ~ ("_" id "$")' "$w/legacy-projection" > "$w/legacy-target" || return 1
		[ -s "$w/legacy-target" ] && [ "$(rt_sha < "$w/legacy-target")" = "$before" ] || return 1
		# Only an identified, local, well-understood record can be patched or removed.
		"$jq" -r --arg id "$id" 'keys[]|select(endswith("_"+$id))' "$w/legacy-kv" > "$w/legacy-keys" || return 1
		while IFS= read -r key; do ux_legacy_key "$key" || return 1; done < "$w/legacy-keys"
		"$jq" -ce --arg id "$id" --arg edition "$edition" '
			.[$id] | select((._identity==null or .identity==null) and
				(._identity // .identity // "" | test("[^[:space:]]")) and
				(._source // ""|IN("","manual","local")) and (._source_scope // "local")=="local" and
				(._airport_identity // "local")=="local" and
				((.type|IN("0","1","3","4","5","8","10")) or ($edition=="full" and (.type|IN("6","7","9"))))) |
			._identity=(._identity // .identity) | del(.identity) | ._schema=2 | ._b64_mode="raw"
		' "$w/legacy-nodes" > "$w/local-old" 2>/dev/null &&
			ux_local_unreferenced "$id" "$w/local-old" || return 1
		if "$jq" -e '.type=="7"' "$w/local-old" >/dev/null; then
			"$jq" -er '.tuic_json|select(type=="string")' "$w/local-old" > "$w/local-tuic" 2>/dev/null &&
				rt_valid_json "$w/local-tuic" || return 1
		fi
	else
		{ [ "$action" = localNode ] || [ "$action" = batchNodes ]; } && [ "$id" -lt 999999999 ] &&
			"$jq" -e --arg id "$id" 'length<512 and ((keys|map(tonumber)|max//0)+1|tostring)==$id' \
				"$w/legacy-nodes" >/dev/null 2>&1 || return 1
		ux_copy_seed "$copy_id" || return 1
	fi
	if [ "$action" = removeNode ]; then
		enabled="$(rt_value ss_basic_enable)" && active="$(rt_value ssconf_basic_node)" || return 1
		"$jq" -e --arg enabled "$enabled" --arg active "$active" --slurpfile req "$input" --slurpfile old "$w/local-old" '
			$req[0].params as $p | length>1 and ($enabled=="0" or ($enabled=="1" and has($active))) and
			(all(.[$p.id][]; .!="")) and $old[0]._identity==$p.identity and
			($p.identity | if contains(":") then . else "local:"+ . end)==$p.uid
		' "$w/legacy-nodes" >/dev/null 2>&1 && cp "$w/local-old" "$w/local-node" || return 1
	else
		ux_local_build && ux_local_unreferenced "$id" || return 1
	fi
	"$jq" -e --slurpfile old "$w/local-old" --slurpfile candidate "$w/local-node" --slurpfile req "$input" --arg action "$action" "$UX_LOCAL_CONNECTION_JQ"'
		$candidate[0] as $c | ([$old[0]._identity,$c._identity]|map(select(.!=null))) as $ids |
		($ids|map(if contains(":") then . else "local:"+ . end)) as $uids |
		all(.[]|select(._id!=$c._id);
			all((._identity,.identity,._dialer_proxy_identity); . as $ident | ($ids|index($ident))==null) and
			all((._uid,.uid); . as $uid | ($uids|index($uid))==null) and
			all((._identity,.identity)|select(.!=null); (if contains(":") then . else "local:"+ . end) as $uid |
				($uids|index($uid))==null) and
			._dialer_proxy!=$c._id and (._clash_dialer_proxy_raw // "")=="" and
			(._dialer_proxy_unresolved // ""|IN("","0")) and
			($action=="removeNode" or safe_peer($req[0].params.copyFrom;$c;$old[0])))
	' "$w/legacy-nodes" >/dev/null 2>&1 || return 1
	if [ "$action" = removeNode ]; then
		# Hide the entry first. Rollback restores the name last.
		ux_stage "ssconf_basic_name_$id" '' || return 1
		while IFS= read -r key; do
			[ "$key" = "ssconf_basic_name_$id" ] || ux_stage "$key" '' || return 1
		done < "$w/legacy-keys"
	else
		"$jq" -r --arg id "$id" --slurpfile nodes "$w/legacy-nodes" '
			($nodes[0][$id] // {}) as $prior | ($prior | map_values("")) + . |
			if ($prior.identity!=null) then .identity=._identity | del(._identity) else . end |
			to_entries | sort_by(.key=="name")[] |
			select((.key|startswith("_")|not) or (.key|IN("_identity","_identity_primary","_identity_secondary","_identity_ver"))) |
			.key as $key | (if ($key|IN("server_ip","latency","ping")) then ""
				elif ($key|IN("password","naive_pass","tuic_json","wg_secret_key","wg_preshared_key","wg_fm_pass","masque_pass","masque_warp_privkey")) then .value|@base64 else .value end) as $v |
			select($v!="" or $prior[$key]!=null) |
			if ($v|type!="string" or test("[[:cntrl:]]") or utf8bytelength>8192) then error("invalid legacy value")
			else "ssconf_basic_"+$key+"_"+$id+"="+$v end
		' "$w/local-node" > "$w/legacy-stage" 2>/dev/null || return 1
		while IFS= read -r line; do
			key="${line%%=*}"
			ux_legacy_key "$key" && ux_stage "$key" "${line#*=}" || return 1
		done < "$w/legacy-stage"
	fi
	[ "$action" = batchNodes ] || ux_local_revisions
}

# A legacy node is many separate DBus writes. Limit the private journal
# to four additions and validate each against the preceding candidates.
ux_legacy_batch() {
	local source="$input" node_id=""
	local input="$w/legacy-item"
	"$jq" -e '.params|(.rows|length<=4 and all(.[];.before=="" and .identity=="" and .uid=="")) and
		(.at|test("^[1-9][0-9]{12}\\z"))' "$source" >/dev/null &&
		"$jq" -er '.params.rows[].id' "$source" > "$w/batch-ids" && ux_legacy_inventory || return 1
	while IFS= read -r node_id; do
		"$jq" -ce --arg id "$node_id" '.params as $p | $p.rows[] | select(.id==$id) |
			{params:{id,at:$p.at,before,fields}}' "$source" > "$input" &&
			ux_legacy_prepare "$node_id" "" || return 1
		"$jq" -ce --slurpfile next "$w/local-node" '.[$next[0]._id]=$next[0]' "$w/legacy-nodes" > "$w/legacy-next" &&
			mv -f "$w/legacy-next" "$w/legacy-nodes" || return 1
	done < "$w/batch-ids"
	ux_local_revisions || return 1
	"$jq" -er --slurpfile changes "$w/changes" '
		reduce ($changes[]|select(.key|startswith("ssconf_basic_"))) as $row (.;
			if $row.exists or has($row.key) or $row.after=="" then error("not a new field")
			else .[$row.key]=$row.after end) |
		to_entries|sort_by(.key)[]|select(.value!="")|.key+"="+.value
	' "$w/legacy-kv" > "$w/legacy-expected" 2>/dev/null
}

ux_legacy_batch_recover() {
	"$jq" -er '
		[.[]|select(.key|startswith("ssconf_basic_"))] |
		select(all(.[];.exists==false and .before=="" and .after!="")) |
		group_by(.key|split("_")|last) |
		select(length>=1 and length<=4 and all(.[];
			any(.[];.key|startswith("ssconf_basic_name_")) and any(.[];.key|startswith("ssconf_basic_type_")))) |
		.[][0].key|split("_")|last
	' "$w/image" > "$w/batch-ids"
}

ux_legacy_batch_readback() {
	ux_legacy_projection > "$w/legacy-after" &&
		cmp -s "$w/legacy-after" "$w/legacy-expected" && node_hash="$(rt_sha < "$w/legacy-after")" && [ -n "$node_hash" ]
}

ux_local_prepare() {
	local id="" before="" current="" order="" next="" item="" blob="" max=0 copy_id=""
	case "$schema" in 1|2) ;; *) return 1 ;; esac
	"$jq" -e '.params|type=="object" and
		(keys==["at","before","fields","id"] or
			(keys==["at","before","copyFrom","fields","id"] and .before=="" and .copyFrom.id!=.id and
				(.copyFrom|type=="object" and keys==["blob","id","identity","source","uid"] and
					(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
					(.blob|type=="string" and test("^[0-9a-f]{64}\\z")) and
					(.source|IN("manual","local")|not) and
					all((.uid,.identity,.source); type=="string" and length<=256 and test("[^[:space:]]") and
						(test("[[:cntrl:]/?#@&=]")|not))))) and
		(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
		(.at|type=="string" and test("^[1-9][0-9]{12}\\z")) and
		(.before|type=="string" and test("^(|[0-9a-f]{64})\\z")) and (.fields|type=="object")' \
		"$input" >/dev/null 2>&1 || return 1
	id="$("$jq" -er .params.id "$input")" || return 1
	before="$("$jq" -er .params.before "$input")" || return 1
	copy_id="$("$jq" -er '.params.copyFrom.id // ""' "$input")" || return 1
	[ -z "$copy_id" ] || ux_copy_lock || return 1
	if [ "$schema" = 1 ]; then ux_legacy_prepare "$id" "$before" "$copy_id"; return $?; fi
	order="$(rt_value fss_node_order)" && next="$(rt_value fss_node_next_id)" || return 1
	case "$order" in *[!0-9,]*) return 1 ;; esac
	[ -z "$order" ] || printf '%s\n' "$order" | "$jq" -Re 'split(",")|length<=512 and length==(unique|length) and
		all(.[];test("^[1-9][0-9]{0,8}\\z"))' >/dev/null || return 1
	current="$(rt_value "fss_node_$id")" || return 1
	if [ -n "$before" ]; then
		case ",$order," in *",$id,"*) ;; *) return 1 ;; esac
		[ -n "$current" ] && [ "$(rt_hash "$current")" = "$before" ] || return 1
		printf '%s' "$current" | "$jq" -Rjer '@base64d' > "$w/local-old" 2>/dev/null &&
			rt_valid_json "$w/local-old" && ux_local_unreferenced "$id" "$w/local-old" || return 1
		if "$jq" -e '(.type|tostring)=="7"' "$w/local-old" >/dev/null; then
			"$jq" -er '.tuic_json|select(type=="string")' "$w/local-old" > "$w/local-tuic" 2>/dev/null &&
				rt_valid_json "$w/local-tuic" || return 1
		fi
	else
		[ -z "$current" ] && [ "$id" -lt 999999999 ] || return 1
		if fss4_br_dbus_key_exists "fss_node_$id"; then return 1; fi
		for item in $(printf '%s' "$order" | tr ',' ' '); do
			[ "$item" -le "$max" ] || max="$item"
		done
		case "$next" in ""|0) next=$((max + 1)) ;; esac
		[ "$id" = "$next" ] && [ "$id" -gt "$max" ] || return 1
		ux_copy_seed "$copy_id" || return 1
	fi
	ux_local_build && ux_local_unreferenced "$id" || return 1
	# Refuse a collision, a duplicate connection, or a node already used by
	# another node as its dialer. Never include a raw blob in process argv.
	: > "$w/local-others" || return 1
	for item in $(printf '%s' "$order" | tr ',' ' '); do
		[ "$item" != "$id" ] || continue
		blob="$(rt_value "fss_node_$item")" && [ -n "$blob" ] || return 1
		[ "$item" != "$copy_id" ] || [ "$(rt_hash "$blob")" = "$("$jq" -er .params.copyFrom.blob "$input")" ] || return 1
		printf '%s %s\n' "$item" "$blob" >> "$w/local-others" || return 1
	done
	"$jq" -Rne --slurpfile candidate "$w/local-node" --slurpfile old "$w/local-old" --slurpfile req "$input" "$UX_LOCAL_CONNECTION_JQ"'
		$candidate[0] as $c | [inputs|split(" ")|.[0] as $id | .[1]|@base64d|fromjson|
			((._id|tostring)==$id and (._schema|tostring)=="2" and (._identity // .identity)!=$c._identity and
				($old[0]._identity==null or ((._identity // .identity)!=$old[0]._identity and ._dialer_proxy_identity!=$old[0]._identity)) and
				(._dialer_proxy|tostring)!=$c._id and ._dialer_proxy_identity!=$c._identity and
				safe_peer($req[0].params.copyFrom;$c;$old[0]))] |
		all and (length<512)
	' "$w/local-others" >/dev/null 2>&1 || return 1
	blob="$("$jq" -er 'tojson|@base64' "$w/local-node" 2>/dev/null)" || return 1
	[ "$(rt_value "fss_node_$id")" = "$current" ] || return 1
	[ -n "$blob" ] && [ "${#blob}" -le 8192 ] && ux_stage "fss_node_$id" "$blob" || return 1
	if [ -z "$before" ]; then
		ux_stage fss_node_order "${order:+$order,}$id" && ux_stage fss_node_next_id "$((id + 1))" || return 1
	fi
	ux_local_revisions
}

# Destructive action. Check the whole inventory, including entries missing
# from the order, and both sides of every reference before staging anything.
ux_local_remove_prepare() {
	local id="" before="" current="" order="" next="" enabled="" active=""
	case "$schema" in 1|2) ;; *) return 1 ;; esac
	"$jq" -e '.params|type=="object" and keys==["before","id","identity","uid"] and
		(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and
		(.before|type=="string" and test("^[0-9a-f]{64}\\z")) and
		all((.identity,.uid);type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not))' \
		"$input" >/dev/null 2>&1 || return 1
	id="$("$jq" -er .params.id "$input")" || return 1
	before="$("$jq" -er .params.before "$input")" || return 1
	if [ "$schema" = 1 ]; then ux_legacy_prepare "$id" "$before"; return $?; fi
	current="$(rt_value "fss_node_$id")" && [ -n "$current" ] && [ "$(rt_hash "$current")" = "$before" ] || return 1
	order="$(rt_value fss_node_order)" &&
		enabled="$(rt_value ss_basic_enable)" && active="$(rt_value fss_node_current)" || return 1
	case "$order" in ""|*[!0-9,]*) return 1 ;; esac
	case "$enabled" in
	0) ;;
	1)
		case "$active" in ""|0*|*[!0-9]*) return 1 ;; esac
		case ",$order," in *",$active,"*) ;; *) return 1 ;; esac ;;
	*) return 1 ;;
	esac
	printf '%s' "$current" | "$jq" -Rjer '@base64d' > "$w/local-node" 2>/dev/null &&
		rt_valid_json "$w/local-node" || return 1
	"$jq" -e --slurpfile request "$input" --arg edition "$edition" '
		$request[0].params as $p |
		(._id|tostring)==$p.id and (._schema|tostring)=="2" and ._b64_mode=="raw" and
		._identity==$p.identity and
		((._uid // .uid // (if (._identity|contains(":")) then ._identity else "local:"+._identity end))==$p.uid) and
		(._source|IN("manual","local")) and (._source_scope // "local")=="local" and
		(._airport_identity // "local")=="local" and (._profile_id // "")=="" and (._source_url_hash // "")=="" and
		(._dialer_proxy // "")=="" and (._dialer_proxy_identity // "")=="" and (._clash_dialer_proxy_raw // "")=="" and
		((.type|tostring|IN("0","1","3","4","5","8","10")) or ($edition=="full" and (.type|tostring|IN("6","7","9"))))
	' "$w/local-node" >/dev/null 2>&1 && ux_local_unreferenced "$id" || return 1
	dbus list fss_node_ > "$w/local-inventory" 2>/dev/null || return 1
	"$jq" -Rne --arg order "$order" --slurpfile request "$input" --slurpfile original "$w/local-node" '
		$request[0].params as $p | ($order|split(",")) as $ids |
		[inputs|select(test("^fss_node_[0-9]+=")) |
			(index("=")) as $sep | {id:.[9:$sep],doc:(.[($sep+1):]|@base64d|fromjson)}] as $rows |
		($ids|length>1 and length<=512 and length==(unique|length) and all(.[];test("^[1-9][0-9]{0,8}\\z"))) and
		($ids|index($p.id)!=null) and ($ids|sort)==($rows|map(.id)|sort) and
		all($rows[]; .id as $id | .doc |
			(._schema|tostring)=="2" and (._id|tostring)==$id and
			(if $id==$p.id then .==$original[0] else
				(._identity // .identity)!=$p.identity and (._uid // .uid // "")!=$p.uid and
				(._dialer_proxy|tostring)!=$p.id and ._dialer_proxy_identity!=$p.identity and
				(._clash_dialer_proxy_raw // "")=="" and (._dialer_proxy_unresolved // ""|tostring|IN("","0"))
			end))
	' "$w/local-inventory" >/dev/null 2>&1 || return 1
	next="$(printf '%s' "$order" | "$jq" -Rejr --arg id "$id" 'split(",")-[$id]|join(",")')" || return 1
	[ -n "$next" ] && [ "$next" != "$order" ] && [ "$(rt_value fss_node_order)" = "$order" ] &&
		[ "$(rt_value "fss_node_$id")" = "$current" ] || return 1
	# Ordered so a failed deletion restores the original blob before its slot.
	ux_stage fss_node_order "$next" && ux_stage "fss_node_$id" '' && ux_local_revisions
}

# Only a verified request or a journal already bound to this task may name
# writable records. The other four keys are fixed by the workspace.
ux_batch_key() {
	local id="${1#fss_node_}"
	[ "$schema:$action" = 2:batchNodes ] && [ "$1" = "fss_node_$id" ] || return 1
	case "$id" in ""|0*|*[!0-9]*|??????????*) return 1 ;; esac
	if [ "${method:-}" = workspace.recover ]; then
		"$jq" -e --arg key "$1" --arg id "$id" '
			[.[] | select(.key==$key)] | length==1 and
			(.[0].after|@base64d|fromjson|._schema==2 and (._id|tostring)==$id)
		' "$w/image" >/dev/null 2>&1
	else
		grep -Fxq "$id" "$w/batch-ids"
	fi
}

# Read each binding once per locked preflight. Confirm always performs a new
# preflight in a new private workspace. Never export the routing rules.
ux_local_binding() {
	if [ "${action:-}" = batchNodes ]; then
		[ -f "$w/binding-$1" ] || rt_value "$1" > "$w/binding-$1" || return 1
		cat "$w/binding-$1"
	else
		rt_value "$1"
	fi
}

# Build a complete new record (never merge old credentials into imported
# fields). A replacement retains only its position and creation/revision data.
ux_batch_candidate() {
	local id="$1" source="$input" before="" blob=""
	local input="$w/batch-item"
	"$jq" -ce --arg id "$id" '
		.params as $p | $p.rows[] | select(.id==$id) |
		{params:{id,at:$p.at,before:"",fields},replacement:{before,identity,uid}}
	' "$source" > "$input" 2>/dev/null || return 1
	before="$("$jq" -er .replacement.before "$input")" || return 1
	if [ -n "$before" ]; then
		blob="$(rt_value "fss_node_$id")" && [ -n "$blob" ] && [ "$(rt_hash "$blob")" = "$before" ] || return 1
		printf '%s' "$blob" | "$jq" -Rjer '@base64d' > "$w/batch-prior" 2>/dev/null &&
			rt_valid_json "$w/batch-prior" || return 1
		"$jq" -e --slurpfile row "$input" --slurpfile live "$w/batch-live" '
			$row[0].params as $p | $row[0].replacement as $r |
			.==$live[0][$p.id] and .type==$p.fields.type and .name==$p.fields.name and
			([$live[0][]|select(.name==$p.fields.name)]|length)==1 and
			._identity==$r.identity and (._identity|if contains(":") then . else "local:"+ . end)==$r.uid and
			all((._uid,.uid,.identity); .==null or .=="") and (._source|IN("local","manual")) and
			(._source_scope // "local")=="local" and (._airport_identity // "local")=="local" and
			(._profile_id // "")=="" and (._source_url_hash // "")=="" and (.group // "")=="" and
			(._dialer_proxy // "")=="" and (._dialer_proxy_identity // "")=="" and
			(.v2ray_use_json|tostring)!="1" and (.xray_use_json|tostring)!="1" and
			(.xray_prot // ""|IN("","vless")) and (.xray_xhttp_extra // "")=="" and
			(.type!="10" or ((.l3_finalmask_json // "")=="" and .wg_fm_mode!="custom" and
				.l3_proto==$p.fields.l3_proto and .masque_mode==$p.fields.masque_mode)) and
			(._rev // 1 | type=="number" and .>=0 and .<1000000000 and floor==.) and
			(._created_at // 0 | type=="number" and .>=0 and .<10000000000000)
		' "$w/batch-prior" >/dev/null 2>&1 && ux_local_unreferenced "$id" "$w/batch-prior" || return 1
	else
		blob="$(rt_value "fss_node_$id")" && [ -z "$blob" ] || return 1
		if fss4_br_dbus_key_exists "fss_node_$id"; then return 1; fi
		printf '{}' > "$w/batch-prior" || return 1
	fi
	ux_local_build && ux_local_unreferenced "$id" || return 1
	"$jq" -ce --slurpfile prior "$w/batch-prior" '
		$prior[0] as $old |
		if $old._id==null then . else
			._rev=(($old._rev // 1)+1) | ._created_at=($old._created_at // ._created_at)
		end | select((tojson|@base64|length)<=8192)
	' "$w/local-node" >> "$w/batch-docs" 2>/dev/null
}

ux_batch_prepare() {
	local order="" next="" id="" key="" line="" old="" now="" after=""
	[ "$schema:$action" = 2:batchNodes ] || return 1
	order="$(rt_value fss_node_order)" && next="$(rt_value fss_node_next_id)" || return 1
	dbus list fss_node_ > "$w/batch-inventory" 2>/dev/null || return 1
	# Treat an unlisted record as a conflict. Allocate additions contiguously
	# from the current next ID, never from holes left by deleted records.
	"$jq" -Rne --arg order "$order" --arg next "$next" --slurpfile req "$input" '
		def locator: type=="string" and test("^[1-9][0-9]{0,8}\\z");
		($order|split(",")) as $ids | $req[0].params.rows as $rows |
		[$rows[]|select(.before=="")|.id] as $new | ($ids|map(tonumber)|max // 0) as $max |
		(if ($next|IN("","0")) then $max+1 else ($next|select(locator)|tonumber) end) as $start |
		select(($ids|length)==($ids|unique|length) and all($ids[];locator) and ($ids+$new|length)<=512 and
			($rows|length)==($rows|unique_by(.id)|length) and
			(($new|length)==0 or ($start>$max and ($start+($new|length))<=999999999)) and
			all(range(0;($new|length)); . as $i | $new[$i]==($start+$i|tostring)) and
			all($rows[]; . as $r | (($ids|index($r.id))==null)==($r.before=="") and
				(.fields.name|type=="string" and length>0 and length<=128 and utf8bytelength<=512) and
				all((.uid,.identity);length<=256 and (test("[[:cntrl:]]")|not)))) |
		[inputs | select(test("^fss_node_[0-9]+=")) | index("=") as $i |
			{key:.[9:$i],value:(.[($i+1):]|@base64d|fromjson)}] |
		select((map(.key)|sort)==($ids|sort) and all(.[]; .key as $id | .value |
			(._id|tostring)==$id and (._schema|tostring)=="2" and (._identity|type=="string" and length>0) and
			._b64_mode=="raw" and (._clash_dialer_proxy_raw // "")=="" and
			(._dialer_proxy_unresolved // ""|tostring|IN("","0")))) | from_entries
	' "$w/batch-inventory" > "$w/batch-live" 2>/dev/null || return 1
	"$jq" -er '.params.rows[].id' "$input" > "$w/batch-ids" &&
		printf '{}' > "$w/local-old" && : > "$w/batch-docs" || return 1
	while IFS= read -r id; do
		ux_batch_candidate "$id" || return 1
	done < "$w/batch-ids"
	# Include both old and proposed identities in the collision and dialer
	# checks. A second item cannot enable a replacement by moving a reference.
	"$jq" -es --slurpfile live "$w/batch-live" --slurpfile req "$input" "$UX_LOCAL_CONNECTION_JQ"'
		def uid: if contains(":") then . else "local:"+ . end;
		. as $docs | ($docs|map(._id))==($req[0].params.rows|map(.id)) and
		all($docs[]; . as $c | ([$c._identity,$live[0][$c._id]._identity]|map(select(.!=null))) as $ids |
			($ids|map(uid)) as $uids | all(($live[0][],$docs[]);
				((._dialer_proxy|tostring)!=$c._id) and (._dialer_proxy_identity as $i | ($ids|index($i))==null) and
				((._id|tostring)==$c._id or (
					all((._identity,.identity); . as $i | ($ids|index($i))==null) and
					all((._uid,.uid,(._identity|uid)); . as $u | ($uids|index($u))==null) and
					(distinct_connection($c))))))
	' "$w/batch-docs" >/dev/null 2>&1 || return 1
	"$jq" -r '._id+"="+(tojson|@base64)' "$w/batch-docs" > "$w/batch-stage" || return 1
	while IFS= read -r line; do
		id="${line%%=*}"; key="fss_node_$id"
		old="$("$jq" -er --arg id "$id" '.params.rows[]|select(.id==$id)|.before' "$input")" &&
			now="$(rt_value "$key")" || return 1
		if [ -n "$old" ]; then
			[ "$(rt_hash "$now")" = "$old" ] || return 1
		else
			[ -z "$now" ] || return 1
			if fss4_br_dbus_key_exists "$key"; then return 1; fi
			after="${after:+$after,}$id"
		fi
		ux_batch_key "$key" && ux_stage "$key" "${line#*=}" || return 1
	done < "$w/batch-stage"
	if [ -n "$after" ]; then
		id="${after##*,}"
		ux_stage fss_node_order "${order:+$order,}$after" && ux_stage fss_node_next_id "$((id + 1))" || return 1
	fi
	ux_local_revisions
}
