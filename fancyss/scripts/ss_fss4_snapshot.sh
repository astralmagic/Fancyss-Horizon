#!/bin/sh

# Fancyss Horizon 4.0 read-only snapshot adapter (Issue #106 PR 1).
# Internal entry: . ss_fss4_snapshot.sh && printf '%s' "$req" | fss4_snapshot_read
# CLI entry:      printf '%s' "$req" | sh ss_fss4_snapshot.sh snapshot.read
# Storage access is restricted to "dbus list"; no node helper is sourced.

FSS4_DEFAULT_METADATA_FILE="/koolshare/configs/fancyss/metadata-v1.json"
FSS4_CURRENT_METADATA_FILE="/koolshare/configs/fancyss/metadata-v1/current.json"

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	FSS4_SNAP_SCRIPT_DIR=""
	case "$0" in
	*/*) FSS4_SNAP_SCRIPT_DIR="${0%/*}" ;;
	esac
	for fss4_snap_common in "${FSS4_COMMON_SH:-}" \
		"${FSS4_SNAP_SCRIPT_DIR:+${FSS4_SNAP_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"${FSS4_SNAPSHOT_SH:+${FSS4_SNAPSHOT_SH%/*}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_snap_common}" ] && [ -f "${fss4_snap_common}" ]; then
			. "${fss4_snap_common}"
			break
		fi
	done
	unset fss4_snap_common FSS4_SNAP_SCRIPT_DIR
fi

fss4_metadata_path() {
	if [ -n "${FSS4_METADATA_FILE:-}" ]; then
		printf '%s\n' "${FSS4_METADATA_FILE}"
	elif [ -f "${FSS4_CURRENT_METADATA_FILE}" ]; then
		printf '%s\n' "${FSS4_CURRENT_METADATA_FILE}"
	else
		printf '%s\n' "${FSS4_DEFAULT_METADATA_FILE}"
	fi
}

fss4_collect_kv() {
	local dir="$1" jq_bin="$2"
	local line key value prefix tail body exact f
	mkdir -p "${dir}" || return 1
	: > "${dir}/kv.nul" || return 1
	for prefix in fss_node_ ssconf_basic_ ss_basic_ ss_failover_ ss_acl_; do
		f="${dir}/list_${prefix}.txt"
		dbus list "${prefix}" > "${f}" 2>/dev/null || return 1
		while IFS= read -r line || [ -n "${line}" ]; do
			case "${line}" in
			*=*) ;;
			*) continue ;;
			esac
			key=${line%%=*}
			value=${line#*=}
			case "${key}" in
			*[!A-Za-z0-9_]*) continue ;;
			esac
			case "${prefix}" in
			fss_node_)
				case "${key}" in
				fss_node_order|fss_node_next_id|fss_node_current|fss_node_current_identity|fss_node_failover_backup|fss_node_failover_identity) ;;
				*)
					body=${key#fss_node_}
					case "${body}" in
					""|*[!0-9]*) continue ;;
					esac
					[ "${#body}" -le 9 ] || continue
					;;
				esac
				;;
			ssconf_basic_)
				if [ "${key}" != "ssconf_basic_node" ]; then
					tail=${key##*_}
					body=${key#ssconf_basic_}
					[ "${body}" != "${tail}" ] || continue
					case "${tail}" in
					""|*[!0-9]*) continue ;;
					esac
					[ "${#tail}" -le 9 ] || continue
					case "${body%_"${tail}"}" in
					"") continue ;;
					esac
				fi
				;;
			ss_basic_)
				case "${key}" in
				ss_basic_mode|ss_basic_anytls_udp|ss_basic_shunt_default_node|ss_basic_shunt_default_node_identity|ss_basic_shunt_default_dialer_node|ss_basic_shunt_default_dialer_node_identity|ss_basic_proxy_ipv6_node|ss_basic_proxy_ipv6_node_identity|ss_basic_shunt_rules|ss_basic_block_webrtc|ss_basic_block_webrtc_action|ss_basic_block_webrtc_node|ss_basic_block_webrtc_node_identity|ss_basic_block_webrtc_ipv6|ss_basic_node_ipv4_only|ss_basic_fw_batch_restore|ss_basic_fp_reuse_dnsmasq|ss_basic_fp_reuse_chnroute|ss_basic_fp_reuse_xray|ss_basic_fp_reuse_airport_dns) ;;
				*) continue ;;
				esac
				;;
			ss_failover_)
				[ "${key}" = "ss_failover_s4_3" ] || continue
				;;
			ss_acl_)
				if [ "${key}" != "ss_acl_match" ]; then
					case "${key}" in
					ss_acl_match_*) body=${key#ss_acl_match_} ;;
					*) continue ;;
					esac
					case "${body}" in
					""|*[!0-9]*) continue ;;
					esac
					[ "${#body}" -le 9 ] || continue
				fi
				;;
			esac
			printf '%s\0%s\0' "${key}" "${value}" >> "${dir}/kv.nul" || return 1
		done < "${f}"
	done
	for exact in fss_data_schema fss_current_node_identity fss_failover_node_identity fss4_saved_revision; do
		f="${dir}/list_exact_${exact}.txt"
		dbus list "${exact}" > "${f}" 2>/dev/null || return 1
		while IFS= read -r line || [ -n "${line}" ]; do
			[ "${line%%=*}" = "${exact}" ] || continue
			case "${line}" in
			*=*) ;;
			*) continue ;;
			esac
			printf '%s\0%s\0' "${exact}" "${line#*=}" >> "${dir}/kv.nul" || return 1
		done < "${f}"
	done
	"${jq_bin}" -Rs '
		split("\u0000") as $a
		| reduce range(0; ($a | length); 2) as $i ({};
			($a[$i] // "") as $k
			| if $k == "" or ($i + 1) >= ($a | length) then .
			  else . + {($k): ($a[$i + 1] // "")} end
		)
	' -S -c "${dir}/kv.nul" > "${dir}/allkv.json" 2>/dev/null || return 1
	cat "${dir}/allkv.json"
}

FSS4_JQ_B64_HELPERS='
def b64dec($v):
	if ($v | type) != "string" then null
	else
		($v | gsub("[[:space:]]"; "")) as $c
		| if (($c | length) == 0) or ($c | test("^[A-Za-z0-9+/]+={0,2}$") | not) or (($c | length) % 4) == 1 then
			null
		  else
			(try ($c + ("=" * ((4 - (($c | length) % 4)) % 4)) | @base64d) catch null)
		  end
	end;
def jdec($v):
	if $v == null then null
	else (try ($v | fromjson | select(type == "object")) catch null) end;
def parse_blob($present; $raw):
	if ($present | not) then {status:"missing", doc:null}
	elif $raw == "" then {status:"empty", doc:null}
	else
		(b64dec($raw)) as $t
		| if $t == null then {status:"bad_base64", doc:null}
		  else
			(jdec($t)) as $d
			| if $d == null then {status:"bad_json", doc:null}
			  else {status:"ok", doc:$d} end
		  end
	end;
'

FSS4_PHASE_A_JQ='
'"${FSS4_JQ_B64_HELPERS}"'
($kv[0]) as $kv
| ($kv.fss_data_schema // "") as $sraw
| (if $sraw == "2" then 2 elif $sraw == "1" or $sraw == "" then 1 else 0 end) as $schema
| if $schema == 2 then
	($kv | has("fss_node_order")) as $opresent
	| ($kv.fss_node_order // "") as $oval
	| (if ($opresent | not) or $oval == "" then [] else ($oval | split(",")) end) as $tokens
	| [ range(0; ($tokens | length)) as $i
	    | ($tokens[$i]) as $t
	    | if ($t | test("^[0-9]{1,9}$")) then
	        ($t | tonumber) as $loc
	        | if $loc > 0 then
	            ($loc | tostring) as $ls
	            | (parse_blob(($kv | has("fss_node_" + $ls)); ($kv["fss_node_" + $ls] // ""))
	               + {index:$i, token:$t, locator:$loc})
	          else
	            {index:$i, token:$t, locator:null, status:"bad_token", doc:null}
	          end
	      else
	        {index:$i, token:$t, locator:null, status:"bad_token", doc:null}
	      end
	  ] as $items
	| (reduce [$items[] | select(.locator != null) | .locator][] as $x ({}; .[($x | tostring)] = true)) as $om
	| ($kv | keys | map(select(test("^fss_node_[0-9]{1,9}$")) | sub("^fss_node_"; "") | tonumber | select(. > 0)) | unique) as $diskLocs
	| [ $diskLocs[] as $l
	    | ($l | tostring) as $ls
	    | if ($om | has($ls)) then empty
	      else (parse_blob(true; ($kv["fss_node_" + $ls] // "")) + {locator:$l})
	      end
	  ] as $orphans
	| {schema:$schema, orderPresent:$opresent, orderEmpty:($opresent and ($oval == "")), items:$items, orphans:$orphans}
elif $schema == 1 then
	($kv | to_entries
	  | map(select(.key | test("^ssconf_basic_.+_[0-9]{1,9}$"))
	      | (.key | sub("^ssconf_basic_"; "")) as $rest
	      | ($rest | capture("^(?<f>.+)_(?<id>[0-9]{1,9})$")) as $m
	      | ($m.id | tonumber) as $idn
	      | select($idn > 0)
	      | {sid:$m.id, id:$idn, field:$m.f, value:.value})
	  | group_by(.sid)
	  | map(. as $g
	      | {sid:($g[0].sid), locator:($g[0].id), doc:(reduce $g[] as $e ({}; .[$e.field] = $e.value))})
	  | sort_by(.locator, .sid)) as $g0
	| [ range(0; ($g0 | length)) as $i | ($g0[$i] + {index:$i, token:($g0[$i].sid), status:"ok"}) ] as $items
	| {schema:1, orderPresent:true, orderEmpty:false, items:$items, orphans:[]}
else
	{schema:0, orderPresent:false, orderEmpty:false, items:[], orphans:[]}
end
'

FSS4_CANON_JQ='
def set_of($arr): reduce $arr[] as $x ({}; .[$x] = true);
def sort_obj:
	if type == "object" then
		(to_entries | sort_by(.key) | map(.value = (.value | sort_obj)) | from_entries)
	elif type == "array" then map(sort_obj)
	else . end;
def default_fields:
	(.type // "" | tostring) as $t
	| .type = $t
	| .mode = (if ((.mode // "") == "") then "2" else .mode end)
	| if $t == "0" then
		.ss_obfs = (if ((.ss_obfs // "") == "") then "0" else .ss_obfs end)
	elif $t == "1" then
		.rss_protocol = (if ((.rss_protocol // "") == "") then "origin" else .rss_protocol end)
		| .rss_obfs = (if ((.rss_obfs // "") == "") then "plain" else .rss_obfs end)
	elif $t == "3" then
		.v2ray_alterid = (if ((.v2ray_alterid // "") == "") then "0" else .v2ray_alterid end)
		| .v2ray_security = (if ((.v2ray_security // "") == "") then "auto" else .v2ray_security end)
		| .v2ray_network = (if ((.v2ray_network // "") == "") then "tcp" else .v2ray_network end)
		| .v2ray_headtype_tcp = (if ((.v2ray_headtype_tcp // "") == "") then "none" else .v2ray_headtype_tcp end)
		| .v2ray_headtype_kcp = (if ((.v2ray_headtype_kcp // "") == "") then "none" else .v2ray_headtype_kcp end)
		| .v2ray_headtype_quic = (if ((.v2ray_headtype_quic // "") == "") then "none" else .v2ray_headtype_quic end)
		| .v2ray_grpc_mode = (if ((.v2ray_grpc_mode // "") == "") then "multi" else .v2ray_grpc_mode end)
		| .v2ray_network_security = (if ((.v2ray_network_security // "") == "") then "none" else .v2ray_network_security end)
	elif $t == "4" then
		.xray_alterid = (if ((.xray_alterid // "") == "") then "0" else .xray_alterid end)
		| .xray_encryption = (if ((.xray_encryption // "") == "") then "none" else .xray_encryption end)
		| .xray_network = (if ((.xray_network // "") == "") then "tcp" else .xray_network end)
		| .xray_headtype_tcp = (if ((.xray_headtype_tcp // "") == "") then "none" else .xray_headtype_tcp end)
		| .xray_headtype_kcp = (if ((.xray_headtype_kcp // "") == "") then "none" else .xray_headtype_kcp end)
		| .xray_headtype_quic = (if ((.xray_headtype_quic // "") == "") then "none" else .xray_headtype_quic end)
		| .xray_grpc_mode = (if ((.xray_grpc_mode // "") == "") then "gun" else .xray_grpc_mode end)
		| .xray_xhttp_mode = (if ((.xray_xhttp_mode // "") == "") then "auto" else .xray_xhttp_mode end)
		| .xray_network_security = (if ((.xray_network_security // "") == "") then "none" else .xray_network_security end)
	elif $t == "6" then
		.naive_prot = (if ((.naive_prot // "") == "") then "https" else .naive_prot end)
	elif $t == "8" then
		.hy2_obfs = (if ((.hy2_obfs // "") == "") then "0" else .hy2_obfs end)
	elif $t == "10" then
		.l3_proto = (if ((.l3_proto // "") == "") then "wireguard" else .l3_proto end)
		| .l3_domain_strategy = (if ((.l3_domain_strategy // "") == "") then "ForceIP" else .l3_domain_strategy end)
		| .wg_mtu = (if ((.wg_mtu // "") == "") then "1280" else .wg_mtu end)
		| .wg_keepalive = (if ((.wg_keepalive // "") == "") then "25" else .wg_keepalive end)
		| .wg_no_kernel_tun = (if ((.wg_no_kernel_tun // "") | tostring | ascii_downcase) == "0" or ((.wg_no_kernel_tun // "") | tostring | ascii_downcase) == "false" then "0" else "1" end)
		| .wg_fm_mode = (if ((.wg_fm_mode // "") == "") then "0" else .wg_fm_mode end)
		| .masque_mode = (if ((.masque_mode // "") == "") then "standard" else .masque_mode end)
		| .masque_alpn = (if ((.masque_alpn // "") == "") then "h3" else .masque_alpn end)
		| .masque_fingerprint = (if ((.masque_fingerprint // "") == "") then "chrome" else .masque_fingerprint end)
		| .masque_ip_stack = (if ((.masque_ip_stack // "") == "") then "dual" else .masque_ip_stack end)
	else .
	end
	| if $t == "4" and ((.xray_prot // "") == "") then .xray_prot = "vless" else . end;
def conn_norm($legacy; $b64set; $boolset; $keep):
	. as $orig
	| ($orig._b64_mode // "") as $mode
	| ($orig._source // "") as $src
	| with_entries(select(.key | startswith("_") | not))
	| with_entries(.value = (
		if .value == null then ""
		elif (.value | type) == "string" then .value
		elif (.value | type) == "number" or (.value | type) == "boolean" then (.value | tostring)
		else .value end))
	| reduce ($b64set | keys[]) as $f (.;
		if (.[$f] != null and .[$f] != "") then
			if ($legacy or ($mode != "raw" and $src == "subscribe")) then
				.[$f] as $bv | .[$f] = (try ($bv | @base64d) catch $bv)
			else .
			end
		else . end)
	| reduce ($boolset | keys[]) as $f (.;
		.[$f] = (if ((.[$f] // "") | tostring) == "1" then "1" else "0" end))
	| with_entries(select(.value != "" and .value != null))
	| default_fields
	| (.type | tostring) as $t
	| ($keep[$t] // {}) as $allowed
	| with_entries(select(.key == "type" or .key == "mode" or ($allowed[.key] == true)))
	| sort_obj
	| tojson;

set_of(["password", "naive_pass", "v2ray_json", "xray_json", "tuic_json", "l3_finalmask_json", "wg_secret_key", "wg_preshared_key", "wg_fm_pass", "masque_pass", "masque_warp_privkey"]) as $b64set
| set_of(["v2ray_use_json", "v2ray_mux_enable", "v2ray_network_security_ai", "v2ray_network_security_alpn_h2", "v2ray_network_security_alpn_http",
          "xray_use_json", "xray_network_security_ai", "xray_network_security_alpn_h2", "xray_network_security_alpn_h3", "xray_network_security_alpn_http",
          "xray_show", "trojan_ai", "trojan_tfo", "hy2_ai", "hy2_tfo", "anytls_ai"]) as $boolset
| ({
	"0": ["server", "port", "method", "password", "ss_obfs", "ss_obfs_host"],
	"1": ["server", "port", "method", "password", "rss_protocol", "rss_protocol_param", "rss_obfs", "rss_obfs_param"],
	"3": ["server", "port", "v2ray_uuid", "v2ray_alterid", "v2ray_security", "v2ray_network", "v2ray_headtype_tcp", "v2ray_headtype_kcp",
	      "v2ray_kcp_seed", "v2ray_headtype_quic", "v2ray_grpc_mode", "v2ray_grpc_authority", "v2ray_network_path", "v2ray_network_host",
	      "v2ray_network_security", "v2ray_network_security_ai", "v2ray_network_security_alpn_h2", "v2ray_network_security_alpn_http",
	      "v2ray_network_security_sni", "v2ray_mux_concurrency", "v2ray_json", "v2ray_use_json", "v2ray_mux_enable"],
	"4": ["server", "port", "xray_uuid", "xray_alterid", "xray_prot", "xray_encryption", "xray_flow", "xray_network", "xray_headtype_tcp",
	      "xray_headtype_kcp", "xray_kcp_seed", "xray_headtype_quic", "xray_grpc_mode", "xray_grpc_authority", "xray_xhttp_mode",
	      "xray_network_path", "xray_network_host", "xray_network_security", "xray_network_security_ai", "xray_network_security_alpn_h2",
	      "xray_network_security_alpn_h3", "xray_network_security_alpn_http", "xray_network_security_sni", "xray_pcs", "xray_vcn",
	      "xray_fingerprint", "xray_publickey", "xray_shortid", "xray_spiderx", "xray_show", "xray_json", "xray_use_json"],
	"5": ["server", "port", "trojan_ai", "trojan_uuid", "trojan_sni", "trojan_pcs", "trojan_vcn", "trojan_tfo", "trojan_plugin", "trojan_obfs",
	      "trojan_obfshost", "trojan_obfsuri"],
	"6": ["naive_prot", "naive_server", "naive_port", "naive_user", "naive_pass"],
	"7": ["tuic_json"],
	"8": ["hy2_server", "hy2_port", "hy2_hop_interval", "hy2_pass", "hy2_up", "hy2_dl", "hy2_obfs", "hy2_obfs_pass", "hy2_sni", "hy2_pcs",
	      "hy2_vcn", "hy2_ai", "hy2_tfo", "hy2_cg"],
	"9": ["anytls_server", "anytls_port", "anytls_pass", "anytls_sni", "anytls_ai"],
	"10": ["server", "port", "l3_proto", "l3_domain_strategy", "l3_remote_dns", "l3_finalmask_json",
	       "wg_secret_key", "wg_public_key", "wg_preshared_key", "wg_local_addr", "wg_reserved", "wg_mtu", "wg_keepalive",
	       "wg_no_kernel_tun", "wg_fm_mode", "wg_fm_pass",
	       "masque_mode", "masque_alpn", "masque_sni", "masque_fingerprint", "masque_pcs", "masque_vcn",
	       "masque_host", "masque_path", "masque_user", "masque_pass", "masque_warp_privkey", "masque_warp_pubkey",
	       "masque_local_addr", "masque_ip_stack"]
} | with_entries(.value = set_of(.value))) as $keep
| .schema as $schema
| [ .items[] | select(.status == "ok") | {l:.locator, d:(.doc | conn_norm($schema == 1; $b64set; $boolset; $keep))} ]
| unique_by(.l)[]
| "\(.l) \(.d | @base64)"
'

FSS4_META_JQ='
def norm_entry:
	if type == "string" then
		{uid:., source:null, identity:null, connectionDigest:null}
	elif type == "object" then
		{uid:(if (.uid | type) == "string" then .uid else "" end),
		 source:(.source | if . == null then null elif (type == "string") then (if . == "" then null else . end) else (if (type == "number" or type == "boolean") then tostring else null end) end),
		 identity:(.identity | if type == "string" then (if . == "" then null else . end) else null end),
		 connectionDigest:(.connectionDigest | if type == "string" then (if . == "" then null else . end) else null end)}
	else {uid:"", source:null, identity:null, connectionDigest:null}
	end;
def norm_role_bindings($rb):
	if ($rb | type) == "array" then
		(reduce $rb[] as $e ({};
			if (($e | type) == "object") and (($e.uid | type) == "string") and (($e.uid | length) > 0) and (($e.owner | type) == "string") and (($e.owner | length) > 0) and (($e.role | type) == "string") and (($e.role | length) > 0) then
				.[($e.owner + "|" + $e.role + "|" + (($e.family // "both") | tostring))] = $e.uid
			else . end))
	elif ($rb | type) == "object" then
		(reduce ($rb | to_entries)[] as $e ({};
			if ($e.value | type) == "string" and ($e.value | length) > 0 then .[$e.key] = $e.value
			elif (($e.value | type) == "object") and (($e.value.uid | type) == "string") and (($e.value.uid | length) > 0) then
				(if (($e.value.owner | type) == "string" and ($e.value.owner | length) > 0 and ($e.value.role | type) == "string" and ($e.value.role | length) > 0) then
					($e.value.owner + "|" + $e.value.role + "|" + (($e.value.family // "both") | tostring))
				 else $e.key end) as $rk
				| .[$rk] = $e.value.uid
			else . end))
	else {} end;
def norm_tombstones($raw):
	if ($raw | type) == "array" then
		[ $raw[] |
		  if (type == "string") and (length > 0) then {uid:., source:null, identity:null}
		  elif (type == "object") then
			{uid:(if (.uid | type) == "string" and (.uid | length) > 0 then .uid else null end),
			 source:(if (.source | type) == "string" and (.source | length) > 0 then .source else null end),
			 identity:(if (.identity | type) == "string" and (.identity | length) > 0 then .identity elif (._identity | type) == "string" and (._identity | length) > 0 then ._identity else null end)}
			| select(.uid != null or .identity != null)
		  else empty end ]
	elif ($raw | type) == "object" then
		[ $raw | to_entries[] |
		  if (.value | type) == "object" then
			{uid:(if (.value.uid | type) == "string" and (.value.uid | length) > 0 then .value.uid elif (.key | length) > 0 then .key else null end),
			 source:(if (.value.source | type) == "string" and (.value.source | length) > 0 then .value.source else null end),
			 identity:(if (.value.identity | type) == "string" and (.value.identity | length) > 0 then .value.identity elif (.value._identity | type) == "string" and (.value._identity | length) > 0 then .value._identity else null end)}
		  elif (.key | length) > 0 then
			{uid:.key, source:null, identity:null}
		  else empty end ]
	else [] end;
def norm_quarantine($raw):
	def q_loc($v):
		if ($v | type) == "number" and ($v | floor) == $v and $v >= 1 and $v <= 999999999 then $v
		elif ($v | type) == "string" and ($v | test("^[1-9][0-9]{0,8}$")) then ($v | tonumber)
		else null end;
	def q_type($v):
		if ($v | type) == "number" and ($v | floor) == $v and $v >= 0 and $v <= 999 then $v
		elif ($v | type) == "string" and ($v | test("^[0-9]{1,3}$")) then ($v | tonumber)
		else null end;
	if ($raw | type) == "array" then
		[ $raw[] | select(type == "object") | . as $o
		  | (q_loc($o.locator // $o._id // $o.id // $o.nodeId)) as $loc
		  | select($loc != null)
		  | {locator:$loc,
		     uid:(if ($o.uid | type) == "string" and ($o.uid | length) > 0 then $o.uid else null end),
		     source:(if ($o.source | type) == "string" and ($o.source | length) > 0 then $o.source elif ($o._profile_id | type) == "string" and ($o._profile_id | length) > 0 then $o._profile_id else null end),
		     identity:(if ($o.identity | type) == "string" and ($o.identity | length) > 0 then $o.identity elif ($o._identity | type) == "string" and ($o._identity | length) > 0 then $o._identity else null end),
		     type:q_type($o.type),
		     ssObfs:(if ($o.ssObfs | type) == "string" then $o.ssObfs elif ($o.ss_obfs | type) == "string" then $o.ss_obfs else "" end)} ]
	elif ($raw | type) == "object" then
		[ $raw | to_entries[] | select(.value | type == "object") | . as $e | ($e.value) as $o
		  | (q_loc($o.locator // $o._id // $o.id // $o.nodeId // (if ($e.key | test("^[1-9][0-9]{0,8}$")) then $e.key else null end))) as $loc
		  | select($loc != null)
		  | {locator:$loc,
		     uid:(if ($o.uid | type) == "string" and ($o.uid | length) > 0 then $o.uid elif (($e.key | length) > 0 and ($e.key | test("^[0-9]+$") | not)) then $e.key else null end),
		     source:(if ($o.source | type) == "string" and ($o.source | length) > 0 then $o.source elif ($o._profile_id | type) == "string" and ($o._profile_id | length) > 0 then $o._profile_id else null end),
		     identity:(if ($o.identity | type) == "string" and ($o.identity | length) > 0 then $o.identity elif ($o._identity | type) == "string" and ($o._identity | length) > 0 then $o._identity else null end),
		     type:q_type($o.type),
		     ssObfs:(if ($o.ssObfs | type) == "string" then $o.ssObfs elif ($o.ss_obfs | type) == "string" then $o.ss_obfs else "" end)} ]
	else [] end;
. as $txt
| (if $present == "1" then (try ($txt | fromjson) catch null) else null end) as $m
| if ($present == "0") then
	{present:false, valid:false, revisionPresent:false, revision:null, storageDigest:null, byLocator:{}, dupLocators:[], dupUids:[], allEntries:[], roleBindings:{}, tombstones:[], quarantineIndex:[]}
elif ($m == null or ($m | type) != "object") then
	{present:true, valid:false, revisionPresent:false, revision:null, storageDigest:null, byLocator:{}, dupLocators:[], dupUids:[], allEntries:[], roleBindings:{}, tombstones:[], quarantineIndex:[]}
else
	($m.uidMap // {}) as $um
	| if ($um | type) != "object" and ($um | type) != "array" then
		{present:true, valid:false, revisionPresent:false, revision:null, storageDigest:null, byLocator:{}, dupLocators:[], dupUids:[], allEntries:[], roleBindings:{}, tombstones:[], quarantineIndex:[]}
	else
		($m.revision) as $rv
		| (if ($rv | type) == "number" and ($rv | floor) == $rv and $rv >= 0 then $rv
		   elif ($rv | type) == "string" and ($rv | test("^[0-9]{1,15}$")) then ($rv | tonumber)
		   else null end) as $revNum
		| (if ($m.storageDigest | type) == "string" then ($m.storageDigest | sub("^sha256:"; "")) else null end) as $sd
		| (if ($um | type) == "object" then
			[$um | to_entries[] | select(.key | test("^[0-9]{1,9}$")) | {k:(.key | tonumber), e:(.value | norm_entry)}]
		  else
			[$um[]? | select(type == "object") | (.locator // .id // .nodeId) as $l
			 | select($l != null) | ($l | tostring) as $ls | select($ls | test("^[0-9]{1,9}$")) | {k:($ls | tonumber), e:(. | norm_entry)}]
		  end) as $rawEntries
		| (reduce $rawEntries[] as $e ({}; .[($e.k | tostring)] = (((.[($e.k | tostring)]) // 0) + 1))) as $locCounts
		| ($locCounts | to_entries | map(select(.value > 1) | (.key | tonumber))) as $dupLocs
		| [$rawEntries[] | .e + {locator:.k} | select(.uid != "")] as $validEntries
		| (reduce $validEntries[] as $e ({}; .[$e.uid] = ((.[$e.uid] // 0) + 1))) as $uidCounts
		| ($uidCounts | to_entries | map(select(.value > 1) | .key) | sort) as $dupUids
		| (reduce $validEntries[] as $e ({}; .[($e.locator | tostring)] = ($e | del(.locator)))) as $byLoc
		| {present:true, valid:true,
		   revisionPresent:($revNum != null), revision:$revNum, storageDigest:$sd,
		   byLocator:$byLoc, dupLocators:$dupLocs, dupUids:$dupUids, allEntries:$validEntries,
		   roleBindings:norm_role_bindings($m.roleBindings // null),
		   tombstones:norm_tombstones($m.tombstones // null),
		   quarantineIndex:norm_quarantine($m.quarantineIndex // null)}
	end
end
'

FSS4_PHASE_B_JQ='
'"${FSS4_JQ_B64_HELPERS}"'
def s($v):
	if $v == null then null elif ($v | type) == "string" then $v else ($v | tostring) end;
def nes($v):
	(s($v)) as $x | if $x != null and $x != "" then $x else null end;
def differs($a; $b):
	if $a == null then false else ($a != $b) end;
def both_known_differ($a; $b):
	if ($a == null or $b == null) then false else ($a != $b) end;
def id_scope_key($src; $idty):
	(($src // "") | tostring) + "\u0000" + ($idty | tostring);
def sens_key_text($s):
	((if $s == null then "" elif ($s | type) == "string" then $s else ($s | tostring) end) | ascii_downcase | [scan("[a-z0-9]+")]) as $parts
	| any($parts[]; . as $p | ((["password","passwd","pass","passphrase","secret","token","uuid","apikey","privatekey","privkey","psk","preshared","fmpass","finalmask"] | index($p)) != null or ($p | test("password$|passwd$|passphrase$|secret$|uuid$|token$|apikey$|privkey$|preshared$"))));
def has_ctrl($s):
	($s | type) == "string" and (any($s | explode[]; . < 32 or . == 127));
def sens_val_text($s):
	($s | type) == "string"
	and (($s | contains("://"))
	     or has_ctrl($s)
	     or ($s | ascii_downcase | test("(^|[^a-z0-9])(password|passwd|passphrase|secret|token|apikey|privatekey|privkey|preshared|fmpass)([^a-z0-9]|$)")));
def clean_prim($v; $max):
	if $v == null or ($v | type) == "boolean" or ($v | type) == "number" then $v
	elif ($v | type) == "string" then
		if sens_val_text($v) then null else ($v[0:$max]) end
	else null end;
def clean_issue_path($rawP; $sens):
	(if $sens then ($rawP | tostring | split(".") | map(. as $seg | if sens_key_text($seg) or ($seg | contains("://")) or has_ctrl($seg) then "redacted" else $seg end) | join(".")) else ($rawP | tostring) end) as $p0
	| ($p0 | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]) as $p1
	| if ($p1 | length) > 0 then $p1 else "snapshot" end;
def clean_source($v):
	if $v == null then null
	elif ($v | type) != "string" then null
	elif ($v | length) == 0 then null
	elif sens_val_text($v) then "redacted"
	else
		($v | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64]) as $c
		| if ($c | length) > 0 and $c != "." and $c != ".." then $c else "redacted" end
	end;
def clean_owner($v; $fallback):
	if ($v | type) != "string" or ($v | length) == 0 then $fallback
	elif ($v | contains("://")) or has_ctrl($v) then $fallback
	else
		($v | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64]) as $c
		| if ($c | length) > 0 and $c != "." and $c != ".." then $c else $fallback end
	end;
def mk_issue($code; $sev; $path; $exp; $obs; $retry):
	(sens_key_text($path) or ($code | tostring | test("PASSWORD|PASSWD|TOKEN|UUID|SECRET|CREDENTIAL"))) as $sens
	| {code:$code, severity:$sev, path:clean_issue_path($path; $sens), retry:$retry, writes:0, requestId:null,
	   expected:(if $sens then null else clean_prim($exp; 64) end),
	   observed:(if $sens then null else clean_prim($obs; 64) end)};
def source_of($doc):
	(nes($doc._profile_id)) as $pid
	| (nes($doc._source_scope)) as $scope
	| if $pid != null then $pid
	  elif $scope != null and $scope != "local" then $scope
	  elif ($doc._source == "manual" or $doc._source == "local") then "local"
	  elif ($doc._schema == 2) then "local"
	  else null end;
def type_of($doc):
	($doc.type) as $t
	| if $t == null then null
	  elif ($t | type) == "number" then (if ($t | floor) == $t then $t else null end)
	  elif (($t | type) == "string") and ($t | test("^[0-9]{1,3}$")) then ($t | tonumber)
	  else null end;
def mk_ref($owner; $role; $fam; $binding; $active; $uid; $loc; $front; $fuid):
	{owner:$owner, role:$role, family:$fam, active:$active, binding:$binding, uid:$uid, locator:$loc, front:$front, frontUid:$fuid};

($kv[0]) as $kv
| ($meta[0]) as $meta
| ($pa[0]) as $pa
| ($reqSchema) as $reqSchemaV
| ($allkvDigest) as $allkvDigestV
| ($reqSavedRev) as $reqSavedRevV
| (reduce $dlines[] as $x ({}; .[($x.key)] = $x.value)) as $dig
| if $pa.schema == 0 then
	{state:"invalid", nodes:[], refs:[], epoch:$epoch,
	 issues:[{code:"UNKNOWN_SCHEMA", path:"fss_data_schema", retry:"repair", writes:0, requestId:null, expected:2, observed:clean_prim(($kv.fss_data_schema // ""); 64)}]}
else
	def target_eval($allByLoc; $readyByLoc; $raw; $ident; $path):
		($raw | if . == null then "" else tostring end) as $t
		| ($t | ascii_upcase) as $tu
		| if ($t | test("^[0-9]{1,9}$")) then
			($t | tonumber) as $loc
			| if $loc <= 0 then
				{binding:"fixed", uid:null, locator:null, issues:[mk_issue("INVALID_REFERENCE_TARGET"; "needs_review"; $path; "positive locator"; $loc; "repair")]}
			else
				($loc | tostring) as $ls
				| ($allByLoc[$ls] // null) as $n
				| if $n == null then
					{binding:"fixed", uid:null, locator:$loc, issues:[mk_issue("REFERENCE_DANGLING"; "needs_review"; $path; "existing node"; "missing"; "repair")]}
				elif $n.state == "invalid" then
					{binding:"fixed", uid:null, locator:$loc, issues:[mk_issue("REFERENCE_DANGLING"; "needs_review"; $path; "valid node"; "invalid"; "repair")]}
				else
					(nes($ident)) as $ri
					| if ($ri == null) then
						{binding:"fixed", uid:($readyByLoc[$ls].uid // null), locator:$loc, issues:[]}
					elif ($n.identity != null and $ri == $n.identity) then
						{binding:"fixed", uid:($readyByLoc[$ls].uid // null), locator:$loc, issues:[]}
					else
						{binding:"fixed", uid:null, locator:$loc, issues:[mk_issue("IDENTITY_MISMATCH"; "needs_review"; $path; $ri; $n.identity; "repair")]}
					end
				end
			end
		elif $t == "" then {binding:"", uid:null, locator:null, issues:[]}
		elif $tu == "DIRECT" then {binding:"direct", uid:null, locator:null, issues:[]}
		elif $tu == "REJECT" then {binding:"reject", uid:null, locator:null, issues:[]}
		elif $tu == "FOLLOW" then {binding:"follow", uid:null, locator:null, issues:[]}
		elif $tu == "INHERIT" then {binding:"inherit", uid:null, locator:null, issues:[]}
		else
			{binding:"", uid:null, locator:null, issues:[mk_issue("INVALID_REFERENCE_TARGET"; "needs_review"; $path; "numeric locator, DIRECT, REJECT, or FOLLOW"; ($t[0:64]); "repair")]}
		end;

	def front_eval($allByLoc; $readyByLoc; $raw; $ident; $path):
		($raw | if . == null then "" else tostring end) as $t
		| ($t | ascii_upcase) as $tu
		| if $t == "" then {front:"inherit", frontUid:null, issues:[]}
		elif $tu == "NONE" then {front:"none", frontUid:null, issues:[]}
		elif ($t | test("^[0-9]{1,9}$")) then
			($t | tonumber) as $loc
			| if $loc <= 0 then
				{front:"fixed", frontUid:null, issues:[mk_issue("FRONT_DANGLING"; "needs_review"; $path; "positive locator"; $loc; "repair")]}
			else
				($loc | tostring) as $ls
				| ($allByLoc[$ls] // null) as $n
				| if $n == null or $n.state == "invalid" then
					{front:"fixed", frontUid:null, issues:[mk_issue("FRONT_DANGLING"; "needs_review"; $path; "existing node"; "missing_or_invalid"; "repair")]}
				else
					(nes($ident)) as $ri
					| if ($ri == null) then
						{front:"fixed", frontUid:($readyByLoc[$ls].uid // null), issues:[]}
					elif ($n.identity != null and $ri == $n.identity) then
						{front:"fixed", frontUid:($readyByLoc[$ls].uid // null), issues:[]}
					else
						{front:"fixed", frontUid:null, issues:[mk_issue("IDENTITY_MISMATCH"; "needs_review"; $path; $ri; $n.identity; "repair")]}
					end
				end
			end
		else
			{front:"inherit", frontUid:null, issues:[mk_issue("INVALID_FRONT_TARGET"; "needs_review"; $path; "empty, NONE, or numeric"; ($t[0:64]); "repair")]}
		end;

	(if ($meta.present | not) then
		{issues:[mk_issue("METADATA_MISSING"; "needs_review"; "metadata"; "metadata-v1"; "missing"; "repair")], usable:false}
	elif ($meta.valid | not) then
		{issues:[mk_issue("METADATA_INVALID"; "needs_review"; "metadata"; "valid metadata-v1 object"; "invalid"; "repair")], usable:false}
	else
		([ (if $meta.revisionPresent then
		      (if ($meta.revision != $reqSavedRevV) then mk_issue("METADATA_REVISION_MISMATCH"; "needs_review"; "metadata.revision"; $reqSavedRevV; $meta.revision; "repair") else empty end)
		    else mk_issue("METADATA_REVISION_MISSING"; "needs_review"; "metadata.revision"; $reqSavedRevV; null; "repair") end),
		   (if ($meta.storageDigest == null or $meta.storageDigest == "") then
		      mk_issue("METADATA_STORAGE_DIGEST_MISSING"; "needs_review"; "metadata.storageDigest"; $allkvDigestV; $meta.storageDigest; "repair")
		    elif ($meta.storageDigest != $allkvDigestV) then
		      mk_issue("METADATA_STORAGE_DIGEST_MISMATCH"; "needs_review"; "metadata.storageDigest"; $allkvDigestV; $meta.storageDigest; "repair")
		    else empty end)
		  ] | map(select(. != null))) as $mIssues
		| {issues:$mIssues, usable:($mIssues | length == 0)}
	end) as $metaBase

	| ([ $pa.items[] | select(.locator != null) | .locator ]) as $allItemLocs
	| (reduce $allItemLocs[] as $x ({}; .[($x | tostring)] = (((.[$x | tostring]) // 0) + 1))) as $locCounts
	| ([$locCounts | to_entries[] | select(.value > 1) | (.key | tonumber)] | sort) as $dupLocs
	| (if $pa.schema == 2 then
		([ $pa.items[] | select(.status == "bad_token") | mk_issue("INVALID_ORDER_ENTRY"; "invalid"; "fss_node_order.\(.index)"; "positive integer"; (.token[0:64]); "repair") ])
		+ (if (($pa.orderPresent | not) or $pa.orderEmpty) and (($pa.orphans | length) > 0) then
			[mk_issue((if $pa.orderPresent then "ORDER_EMPTY" else "ORDER_MISSING" end); "needs_review"; "fss_node_order"; "explicit order"; (if $pa.orderPresent then "" else "missing" end); "repair")]
		  else [] end)
	  else [] end) as $orderIssuesBase
	| (if $dupLocs | length == 0 then [] else
		[$dupLocs[] as $l
		 | mk_issue((if $pa.schema == 2 then "DUPLICATE_ORDER" else "DUPLICATE_LOCATOR" end); "invalid"; "nodes.\($l)"; 1; ($locCounts[($l | tostring)]); "repair")]
	  end) as $dupIssues
	| ([ $pa.items[] | select(.status == "ok") | (nes(.doc._identity)) as $i0 | select($i0 != null) | id_scope_key(source_of(.doc); $i0) ] | group_by(.) | map({k:.[0], n:length})) as $rawIdCounts
	| (reduce $rawIdCounts[] as $g ({}; .[$g.k] = $g.n)) as $idCountMap
	| ((($pa.items | length) + ($pa.orphans | length)) > 0) as $hasNodeRecords

	| ([ $pa.items[] as $it
	     | ($it.locator | tostring) as $ls
	     | if $it.status == "bad_token" then empty
	     elif $it.status != "ok" then
	       (if $it.status == "missing" then mk_issue("MISSING_NODE"; "invalid"; "nodes.\($it.locator)"; "node record"; "missing"; "repair")
	        elif $it.status == "empty" then mk_issue("EMPTY_NODE"; "invalid"; "nodes.\($it.locator)"; "non-empty node record"; ""; "repair")
	        elif $it.status == "bad_base64" then mk_issue("CORRUPT_BASE64"; "invalid"; "nodes.\($it.locator)"; "base64 encoded json"; "invalid_base64"; "repair")
	        else mk_issue("CORRUPT_JSON"; "invalid"; "nodes.\($it.locator)"; "json object"; "invalid_json"; "repair") end) as $iss
	       | {node:{uid:null, source:null, identity:null, locator:$it.locator, type:null, state:"invalid", connectionDigest:null}, rawSrc:null, matchIdent:null, readyOk:false, nIssues:[$iss]}
	     else
	       ($it.doc) as $doc
	       | ($it.locator) as $loc
	       | (nes($doc._identity)) as $idty
	       | (source_of($doc)) as $src
	       | (type_of($doc)) as $typ
	       | ($dig[$ls] // null) as $cd
	       | ([
	           (if ($doc | has("type") | not) then mk_issue("MISSING_NODE_FIELD"; "needs_review"; "nodes.\($loc).type"; "protocol type"; "missing"; "repair")
	            elif $typ == null and ($doc.type == "" or $doc.type == null) then mk_issue("EMPTY_NODE_FIELD"; "needs_review"; "nodes.\($loc).type"; "protocol type"; $doc.type; "repair")
	            elif $typ == null then mk_issue("INVALID_NODE_FIELD"; "needs_review"; "nodes.\($loc).type"; "integer protocol type"; (($doc.type | tostring)[0:32]); "repair")
	            else empty end),
	           (if ($doc | has("name") | not) then mk_issue("MISSING_NODE_FIELD"; "needs_review"; "nodes.\($loc).name"; "node name"; "missing"; "repair")
	            elif (nes($doc.name) == null) then mk_issue("EMPTY_NODE_FIELD"; "needs_review"; "nodes.\($loc).name"; "non-empty node name"; $doc.name; "repair")
	            else empty end)
	         ] | map(select(. != null))) as $coreFieldIssues
	       | ([
	           (if ($idty != null) then empty
	            elif ($doc | has("_identity") | not) then mk_issue("MISSING_IDENTITY"; "needs_review"; "nodes.\($loc).identity"; "native _identity"; "missing"; "repair")
	            else mk_issue("EMPTY_IDENTITY"; "needs_review"; "nodes.\($loc).identity"; "non-empty _identity"; $doc._identity; "repair") end)
	         ] | map(select(. != null))) as $identFieldIssues
	       | (if (($doc | has("_id")) and (nes($doc._id) != null)) then
	            (if (($doc._id | tostring) != ($loc | tostring)) then
	               {issues:[mk_issue("NODE_ID_MISMATCH"; "needs_review"; "nodes.\($loc)"; ($loc | tostring); ($doc._id | tostring); "repair")], hardPending:true}
	             else {issues:[], hardPending:false} end)
	          else {issues:[], hardPending:false} end) as $idCheck
	       | (if ($metaBase.usable | not) then
	           {uid:null, srcOut:$src, matchIdent:$idty, issues:[]}
	         elif ($meta.dupLocators | index($loc)) != null then
	           {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("UIDMAP_DUPLICATE_LOCATOR"; "needs_review"; "nodes.\($loc)"; "single uidMap locator entry"; "duplicate locator"; "repair")]}
	         else
	           (if ($meta.byLocator | has($ls)) then
	               [$meta.byLocator[$ls]]
	             elif ($idty == null) or (($idCountMap[id_scope_key($src; $idty)] // 1) != 1) then []
	             else
	               [$meta.allEntries[]? | select(.identity != null and .source != null and .identity == $idty and .source == $src)]
	             end) as $uCands
	           | if ($uCands | length) == 0 then
	               {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("UID_UNREGISTERED"; "needs_review"; "nodes.\($loc)"; "registered uid"; "unregistered"; "repair")]}
	             elif ($uCands | length) != 1 then
	               {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("AMBIGUOUS_IDENTITY"; "needs_review"; "nodes.\($loc)"; "unique registered candidate"; ($uCands | length); "repair")]}
	             else
	               ($uCands[0]) as $u
	               | (if ($meta.dupUids | index($u.uid)) != null then
	                    {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("UIDMAP_DUPLICATE_UID"; "needs_review"; "nodes.\($loc)"; "single uid per locator"; "uid shared in uidMap"; "repair")]}
	                  else
	                    (both_known_differ($u.source; $src)) as $srcBad
	                    | (if ($u.identity == null) then false elif ($idty != null) then ($u.identity != $idty) else true end) as $idBad
	                    | if $srcBad then
	                        {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("SOURCE_MISMATCH"; "needs_review"; "nodes.\($loc)"; $u.source; $src; "repair")]}
	                      elif $idBad then
	                        {uid:null, srcOut:$src, matchIdent:$idty, issues:[mk_issue("IDENTITY_MISMATCH"; "needs_review"; "nodes.\($loc)"; $u.identity; $idty; "repair")]}
	                      elif differs($u.connectionDigest; $cd) then
	                        {uid:$u.uid, srcOut:($src // $u.source // "local"), matchIdent:($idty // $u.identity), issues:[mk_issue("CONNECTION_CHANGED"; "needs_review"; "nodes.\($loc)"; $u.connectionDigest; $cd; "repair")]}
	                      else {uid:$u.uid, srcOut:($src // $u.source // "local"), matchIdent:($idty // $u.identity), issues:[]} end
	                  end)
	               end
	         end) as $reg
	       | (if ($meta.valid and (($meta.tombstones | length) > 0)) then
	            (($reg.uid != null) and any($meta.tombstones[]; .uid != null and .uid == $reg.uid)) as $tUidHit
	            | (if ($metaBase.usable and ($meta.byLocator | has($ls))) then $meta.byLocator[$ls] else null end) as $umLoc
	            | (($umLoc != null) and ($umLoc.uid != "") and ($tUidHit | not)
	               and (both_known_differ($umLoc.source; $src) | not)
	               and (($umLoc.identity == null) or ($idty != null and $umLoc.identity == $idty))
	               and (($umLoc.connectionDigest == null) or ($cd != null and $umLoc.connectionDigest == $cd))) as $activeReg
	            | (($idty != null) and ($activeReg | not)
	               and any($meta.tombstones[]; .identity != null and .identity == $idty and (.source == null or $src == null or .source == $src))) as $tIdentHit
	            | if ($tUidHit or $tIdentHit) then
	                [mk_issue("TOMBSTONE_REUSED"; "needs_review"; "nodes.\($loc)"; "confirmation for deleted node"; ($idty // $reg.uid); "repair")]
	              else [] end
	          else [] end) as $tombIssues
	       | ($coreFieldIssues + $identFieldIssues + $idCheck.issues + $reg.issues + $tombIssues) as $nIssues
	       | (($locCounts[$ls] // 0) > 1) as $dupHere
	       | (if $dupHere then "invalid" elif (($nIssues | length) > 0 or $idCheck.hardPending or ($metaBase.usable | not)) then "pending" else "ready" end) as $st
	       | (if ($idty == null or $st != "ready" or (($tombIssues | length) > 0)) then null else $reg.uid end) as $nodeUidOut
	       | {node:{uid:$nodeUidOut, source:clean_source($reg.srcOut // $src), identity:$idty, locator:$loc, type:$typ, state:$st, connectionDigest:$cd},
	          rawSrc:($reg.srcOut // $src), matchIdent:($reg.matchIdent // $idty), readyOk:($st == "ready" and $nodeUidOut != null), nIssues:$nIssues}
	     end
	  ]) as $nc0

	| ([ $nc0[] | select(.node.identity != null) | id_scope_key(.rawSrc; .node.identity) ] | group_by(.) | map({k:.[0], n:length})) as $finalIdRaw
	| (reduce $finalIdRaw[] as $g ({}; .[$g.k] = $g.n)) as $finalIdCountMap
	| ([ $nc0[] | .node.uid | select(. != null) ] | group_by(.) | map({k:.[0], n:length})) as $nodeUidRaw
	| (reduce $nodeUidRaw[] as $g ({}; .[$g.k] = $g.n)) as $nodeUidCountMap
	| [ range(0; ($nc0 | length)) as $i
	    | ($nc0[$i]) as $c
	    | ($c.node.identity) as $cid
	    | ($c.node.uid) as $cuid
	    | (if $cid != null then ($finalIdCountMap[id_scope_key($c.rawSrc; $cid)] // 1) else 1 end) as $cidCnt
	    | (($cid != null) and ($cidCnt > 1)) as $ambId
	    | (($cuid != null) and (($nodeUidCountMap[$cuid] // 1) > 1)) as $dupUidHere
	    | if $ambId or $dupUidHere then
	        $c.node as $n0
	        | {node:($n0 + {uid:null, state:(if $n0.state == "invalid" then "invalid" else "pending" end)}),
	           matchIdent:$c.matchIdent,
	           readyOk:false,
	           nIssues:($c.nIssues
	             + (if $ambId then [mk_issue("AMBIGUOUS_IDENTITY"; "needs_review"; "nodes.\($n0.locator)"; "unique identity"; $cidCnt; "repair")] else [] end)
	             + (if $dupUidHere then [mk_issue("UIDMAP_DUPLICATE_UID"; "needs_review"; "nodes.\($n0.locator)"; "unique uid"; "shared uid"; "repair")] else [] end))}
	      else $c end
	  ] as $nc
	| ($nc | map(.node)) as $nodes
	| (reduce $nc[] as $c ({}; .[($c.node.locator | tostring)] = ($c.node + {identity:$c.matchIdent}))) as $allByLoc
	| (reduce $nc[] as $c ({}; if ($c.readyOk and $c.node.uid != null) then .[($c.node.locator | tostring)] = $c.node else . end)) as $readyByLoc

	| ([ $pa.orphans[] | mk_issue("ORPHAN_NODE"; "needs_review"; "nodes.\(.locator)"; "in explicit order"; "orphan"; "repair") ]) as $orphanIssues
	| (if $pa.schema == 2 then
		[ (if (($kv.ssconf_basic_node // "") != "" and (($kv.fss_node_current // "") != ($kv.ssconf_basic_node // ""))) then
			mk_issue("CROSS_FORMAT_RESIDUAL"; "needs_review"; "ssconf_basic_node"; ($kv.fss_node_current // ""); $kv.ssconf_basic_node; "repair") else empty end),
		  (if (($kv.ss_failover_s4_3 // "") != "" and (($kv.fss_node_failover_backup // "") != ($kv.ss_failover_s4_3 // ""))) then
			mk_issue("CROSS_FORMAT_RESIDUAL"; "needs_review"; "ss_failover_s4_3"; ($kv.fss_node_failover_backup // ""); $kv.ss_failover_s4_3; "repair") else empty end)
		] | map(select(. != null))
	  else
		[ (if (($kv.fss_node_current // "") != "" and (($kv.ssconf_basic_node // "") != ($kv.fss_node_current // ""))) then
			mk_issue("CROSS_FORMAT_RESIDUAL"; "needs_review"; "fss_node_current"; ($kv.ssconf_basic_node // ""); $kv.fss_node_current; "repair") else empty end),
		  (if (($kv.fss_node_failover_backup // "") != "" and (($kv.ss_failover_s4_3 // "") != ($kv.fss_node_failover_backup // ""))) then
			mk_issue("CROSS_FORMAT_RESIDUAL"; "needs_review"; "fss_node_failover_backup"; ($kv.ss_failover_s4_3 // ""); $kv.fss_node_failover_backup; "repair") else empty end)
		] | map(select(. != null))
	  end) as $crossIssues

	| ($kv.fss_node_current_identity // "") as $cip
	| ($kv.fss_current_node_identity // "") as $cil
	| (if ($cip != "" and $cil != "" and $cip != $cil) then {value:$cip, conflict:true, path:"fss_node_current_identity"}
	   elif $cip != "" then {value:$cip, conflict:false, path:"fss_node_current_identity"}
	   else {value:$cil, conflict:false, path:"fss_node_current_identity"} end) as $sysIdent
	| ($kv.fss_node_failover_identity // "") as $fip
	| ($kv.fss_failover_node_identity // "") as $fil
	| (if ($fip != "" and $fil != "" and $fip != $fil) then {value:$fip, conflict:true, path:"fss_node_failover_identity"}
	   elif $fip != "" then {value:$fip, conflict:false, path:"fss_node_failover_identity"}
	   else {value:$fil, conflict:false, path:"fss_node_failover_identity"} end) as $bkIdent
	| ([ (if $sysIdent.conflict then mk_issue("IDENTITY_KEY_CONFLICT"; "needs_review"; $sysIdent.path; "single active identity value"; "conflicting mirrors"; "repair") else empty end),
	     (if $bkIdent.conflict then mk_issue("IDENTITY_KEY_CONFLICT"; "needs_review"; $bkIdent.path; "single active identity value"; "conflicting mirrors"; "repair") else empty end)
	   ] | map(select(. != null))) as $identKeyIssues

	| ($kv.ss_basic_mode // "") as $mode
	| ($mode == "7" or $mode == "") as $shuntActive

	| (if $pa.schema == 2 then ($kv.fss_node_current // "") else ($kv.ssconf_basic_node // "") end) as $sysRaw
	| (target_eval($allByLoc; $readyByLoc; $sysRaw; $sysIdent.value; "refs.sys.system")) as $sysT0
	| (if $sysIdent.conflict then ($sysT0 + {uid:null}) else $sysT0 end) as $sysT
	| (if $sysT.binding == "" then
		{ref:mk_ref("sys"; "system"; "both"; "legacy"; true; null; null; "inherit"; null),
		 issues:($sysT.issues + (if $hasNodeRecords then [mk_issue("LEGACY_SYSTEM_TARGET"; "needs_review"; "refs.sys.system"; "explicit system target"; "empty"; "preview")] else [] end))}
	  else
		{ref:mk_ref("sys"; "system"; "both"; $sysT.binding; true; $sysT.uid; $sysT.locator; "inherit"; null), issues:$sysT.issues}
	  end) as $sysEntry

	| (target_eval($allByLoc; $readyByLoc; ($kv.ss_basic_shunt_default_node // ""); ($kv.ss_basic_shunt_default_node_identity // ""); "refs.def.fallback")) as $defT
	| (front_eval($allByLoc; $readyByLoc; ($kv.ss_basic_shunt_default_dialer_node // ""); ($kv.ss_basic_shunt_default_dialer_node_identity // ""); "refs.def.front")) as $defF
	| (if $defT.binding == "" then
		{ref:mk_ref("def"; "fallback"; "both"; "legacy"; $shuntActive; null; null; $defF.front; $defF.frontUid),
		 issues:($defT.issues + $defF.issues + (if $hasNodeRecords then [mk_issue("LEGACY_FALLBACK_UNCONFIRMED"; "needs_review"; "refs.def.fallback"; "confirmed fixed/follow/direct/reject"; "empty legacy target"; "preview")] else [] end))}
	  else
		{ref:mk_ref("def"; "fallback"; "both"; $defT.binding; $shuntActive; $defT.uid; $defT.locator; $defF.front; $defF.frontUid),
		 issues:($defT.issues + $defF.issues)}
	  end) as $defEntry

	| (if $pa.schema == 2 then ($kv.fss_node_failover_backup // "") else ($kv.ss_failover_s4_3 // "") end) as $bkRaw
	| (target_eval($allByLoc; $readyByLoc; $bkRaw; $bkIdent.value; "refs.bk.backup")) as $bkT0
	| (if $bkIdent.conflict then ($bkT0 + {uid:null}) else $bkT0 end) as $bkT
	| (if $bkT.binding == "" then
		{ref:mk_ref("bk"; "backup"; "both"; "none"; true; null; null; "inherit"; null), issues:$bkT.issues}
	  else
		{ref:mk_ref("bk"; "backup"; "both"; $bkT.binding; true; $bkT.uid; $bkT.locator; "inherit"; null), issues:$bkT.issues}
	  end) as $bkEntry

	| (if ($kv.ss_basic_proxy_ipv6_node // "") != "" then
		(target_eval($allByLoc; $readyByLoc; $kv.ss_basic_proxy_ipv6_node; ($kv.ss_basic_proxy_ipv6_node_identity // ""); "refs.sys.ipv6")) as $g6
		| [{ref:mk_ref("sys"; "ipv6"; "6"; $g6.binding; $shuntActive; $g6.uid; $g6.locator; "inherit"; null), issues:$g6.issues}]
	  else [] end) as $global6Entries

	| ($kv.ss_basic_shunt_rules // "") as $rulesB64
	| (if $rulesB64 == "" then {rules:[], issues:[]}
	   else
	     (b64dec($rulesB64)) as $rtxt
	     | (if $rtxt == null then null else (try ($rtxt | fromjson) catch null) end) as $rjson
	     | if ($rjson == null or ($rjson | type) != "array") then
		{rules:[], issues:[mk_issue("CORRUPT_RULES"; "needs_review"; "ss_basic_shunt_rules"; "base64 encoded json array"; "invalid"; "repair")]}
	     else {rules:$rjson, issues:[]} end
	   end) as $parsedRules

	| (reduce range(0; ($parsedRules.rules | length)) as $ri ({entries:[], issues:[]};
		($parsedRules.rules[$ri]) as $r
		| if ($r | type) != "object" then
			.issues += [mk_issue("CORRUPT_RULE_ENTRY"; "needs_review"; "ss_basic_shunt_rules.\($ri)"; "json object"; "invalid"; "repair")]
		else
			(nes($r.id) // nes($r.owner) // "rule_\($ri)") as $rawOwner
			| (clean_owner($rawOwner; "rule_\($ri)")) as $owner
			| (clean_owner((nes($r.role) // "service"); "service")) as $role
			| ((($r.enabled // "1") | tostring) != "0") as $ractive
			| (target_eval($allByLoc; $readyByLoc; ($r.target_node_id // ""); ($r.target_node_identity // ""); "refs.\($rawOwner).service.4")) as $t4
			| (front_eval($allByLoc; $readyByLoc; ($r.dialer_node_id // ""); ($r.dialer_node_identity // ""); "refs.\($rawOwner).front.4")) as $f4
			| (if $t4.binding == "" then
				{ref:mk_ref($owner; $role; "4"; "legacy"; $ractive; null; null; $f4.front; $f4.frontUid),
				 issues:($t4.issues + $f4.issues + (if $hasNodeRecords then [mk_issue("LEGACY_RULE_TARGET"; "needs_review"; "refs.\($rawOwner).service.4"; "explicit target"; "empty"; "preview")] else [] end))}
			  else
				{ref:mk_ref($owner; $role; "4"; $t4.binding; $ractive; $t4.uid; $t4.locator; $f4.front; $f4.frontUid),
				 issues:($t4.issues + $f4.issues)}
			  end) as $e4
			| (if ($r.ipv6_mode == null) then "inherit" else ($r.ipv6_mode | tostring) end) as $v6m
			| (front_eval($allByLoc; $readyByLoc; ($r.ipv6_dialer_node_id // ""); ($r.ipv6_dialer_node_identity // ""); "refs.\($rawOwner).front.6")) as $f6
			| (if $v6m == "inherit" then
				{ref:mk_ref($owner; $role; "6"; "inherit"; $ractive; null; null; $f6.front; $f6.frontUid), issues:$f6.issues}
			  elif $v6m == "reject" then
				{ref:mk_ref($owner; $role; "6"; "reject"; $ractive; null; null; "inherit"; null), issues:[]}
			  elif $v6m == "direct" then
				{ref:mk_ref($owner; $role; "6"; "direct"; $ractive; null; null; "inherit"; null), issues:[]}
			  elif $v6m == "node" then
				(target_eval($allByLoc; $readyByLoc; ($r.ipv6_node_id // ""); ($r.ipv6_node_identity // ""); "refs.\($rawOwner).service.6")) as $t6
				| (if $t6.binding == "" then
					{ref:mk_ref($owner; $role; "6"; "fixed"; $ractive; null; null; $f6.front; $f6.frontUid),
					 issues:($t6.issues + $f6.issues + [mk_issue("MISSING_REFERENCE_TARGET"; "needs_review"; "refs.\($rawOwner).service.6"; "ipv6 node locator"; "empty"; "repair")])}
				  else
					{ref:mk_ref($owner; $role; "6"; $t6.binding; $ractive; $t6.uid; $t6.locator; $f6.front; $f6.frontUid),
					 issues:($t6.issues + $f6.issues)}
				  end)
			  else
				{ref:mk_ref($owner; $role; "6"; "inherit"; $ractive; null; null; $f6.front; $f6.frontUid),
				 issues:($f6.issues + [mk_issue("INVALID_IPV6_MODE"; "needs_review"; "refs.\($rawOwner).service.6"; "inherit, node, or reject"; ($v6m[0:32]); "repair")])}
			  end) as $e6
			| .entries += [$e4, $e6]
		end)) as $ruleAcc

	| (if ($kv.ss_basic_block_webrtc // "0") == "1" and ($kv.ss_basic_block_webrtc_action // "") == "proxy" then true else false end) as $wActive
	| (target_eval($allByLoc; $readyByLoc; ($kv.ss_basic_block_webrtc_node // ""); ($kv.ss_basic_block_webrtc_node_identity // ""); "refs.rtc.webrtc")) as $wT
	| (if $wT.binding == "" then
		{ref:mk_ref("rtc"; "webrtc"; "4"; "follow"; $wActive; null; null; "inherit"; null), issues:$wT.issues}
	  else
		{ref:mk_ref("rtc"; "webrtc"; "4"; $wT.binding; $wActive; $wT.uid; $wT.locator; "inherit"; null), issues:$wT.issues}
	  end) as $w4Entry
	| (if ($kv.ss_basic_block_webrtc_ipv6 // "0") == "1" then
		[if $wT.binding == "" then
			{ref:mk_ref("rtc"; "webrtc"; "6"; "follow"; $wActive; null; null; "inherit"; null), issues:[]}
		 else
			{ref:mk_ref("rtc"; "webrtc"; "6"; $wT.binding; $wActive; $wT.uid; $wT.locator; "inherit"; null), issues:[]}
		 end]
	  else [] end) as $w6Entries

	| ([$sysEntry, $defEntry, $bkEntry] + $global6Entries + $ruleAcc.entries + [$w4Entry] + $w6Entries) as $refEntries0
	| [ $refEntries0[] as $re
	    | ($re.ref) as $rf
	    | ($rf.owner + "|" + $rf.role + "|" + $rf.family) as $rk
	    | (if $metaBase.usable then ($meta.roleBindings[$rk] // null) else null end) as $rbUid
	    | if ($rbUid != null and $rbUid != "" and $rf.binding == "fixed" and ($rf.uid != $rbUid)) then
	        (if $rf.locator != null then ($allByLoc[($rf.locator | tostring)] // null) else null end) as $occN
	        | ($rf.uid // ($occN.uid // (if $rf.locator != null then ("loc:" + ($rf.locator | tostring)) else null end))) as $obsUid
	        | {ref:($rf + {uid:null}),
	           issues:($re.issues + [mk_issue("IDENTITY_MISMATCH"; "needs_review"; "refs.\($rf.owner).\($rf.role).\($rf.family)"; $rbUid; $obsUid; "repair")])}
	      else $re end ] as $refEntries
	| ($refEntries | map(.ref)) as $refs
	| ([$refEntries[].issues[]]) as $refIssues
	| ($parsedRules.issues + $refIssues) as $allRefIssues

	| ($orderIssuesBase + $dupIssues + [$nc[].nIssues[]] + $orphanIssues + $crossIssues + $identKeyIssues + $allRefIssues) as $nonMetaIssues
	| (if ($reqSchemaV != null and $reqSchemaV != $pa.schema) then
		$nonMetaIssues + [mk_issue("SCHEMA_REQUEST_MISMATCH"; "needs_review"; "schema"; $reqSchemaV; $pa.schema; "preview")]
	  else $nonMetaIssues end) as $nonMetaIssuesV
	| ($nonMetaIssuesV + $metaBase.issues) as $allIssues
	| ([$allIssues[] | select(.severity == "invalid")] | length) as $invalidCount
	| (($pa.items | length) == 0 and ($pa.orphans | length) == 0 and ($nonMetaIssuesV | length) == 0) as $pureEmpty
	| (if $pureEmpty then "empty"
	   elif $invalidCount > 0 then "invalid"
	   elif ($allIssues | length) > 0 then "needs_review"
	   elif ([$nodes[] | select(.state != "ready")] | length) > 0 then "needs_review"
	   else "ready" end) as $state
	| {state:$state,
	   nodes:(if $pureEmpty then [] else $nodes end),
	   refs:(if $pureEmpty then [] else $refs end),
	   epoch:$epoch,
	   issues:(if $pureEmpty then [] else [$allIssues[] | {code, path, retry, writes, requestId, expected, observed}] end)}
end
'

fss4_fault_envelope() {
	local jq_bin="$1" code="$2" path="$3" retry="$4" expected="$5" observed="$6"
	"${jq_bin}" -cn \
		--arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
		--arg expected "${expected}" --arg observed "${observed}" \
		'{v:1, method:"snapshot.read", kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null,
		  expected:(if $expected == "" then null else $expected end),
		  observed:(if $observed == "" then null else $observed end)}}'
}

fss4_validate_request() {
	local jq_bin="$1" raw_file="$2" out="$3" dup_json
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${raw_file}" 2>/dev/null) || return 1
	case "${dup_json}" in
	true|false) ;;
	*) return 1 ;;
	esac
	"${jq_bin}" -e -s --argjson dupKeys "${dup_json}" '
		def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
		def valid_ep_str: (type == "string") and (length >= 1) and (length <= 128) and (all(explode[]; . >= 32 and . != 127));
		def fault($p): {__fault:{code:"INVALID_REQUEST", path:$p, retry:"preview"}};
		if $dupKeys then fault("request")
		elif (length != 1 or (.[0] | type) != "object") then fault("request")
		else
			(.[0]) as $r
			| if (($r | keys | sort) != (["data", "kind", "method", "v"] | sort)) then fault("request")
			  elif ($r.v != 1 or $r.method != "snapshot.read" or $r.kind != "request") then fault("method")
			  elif (($r.data | type) != "object") then fault("data")
			  else
				($r.data) as $d
				| if (($d | keys | sort) != (["edition", "epoch", "schema", "snapshotId", "view"] | sort)) then fault("data")
				  elif ($d.schema | type) != "number" or ($d.schema != 1 and $d.schema != 2) then fault("data.schema")
				  elif ($d.edition != "full" and $d.edition != "lite") then fault("data.edition")
				  elif ($d.view != "saved" and $d.view != "loaded") then fault("data.view")
				  elif ($d.view == "loaded") then {__fault:{code:"UNSUPPORTED_VIEW", path:"data.view", retry:"preview"}}
				  elif (($d.snapshotId | type) != "string" or ($d.snapshotId | test("^[A-Za-z0-9._:-]{1,128}$") | not) or $d.snapshotId == "." or $d.snapshotId == "..") then fault("data.snapshotId")
				  elif (($d.epoch | type) != "object") then fault("data.epoch")
				  else
					($d.epoch) as $e
					| if (($e | keys | sort) != (["bootId", "capabilityDigest", "loadedRevision", "resourceDigest", "runEpoch", "savedRevision", "wanEpoch"] | sort)) then fault("data.epoch")
					  elif (($e.bootId | valid_ep_str) | not) or (($e.resourceDigest | valid_ep_str) | not) or (($e.capabilityDigest | valid_ep_str) | not) then fault("data.epoch")
					  elif (($e.wanEpoch | is_uint) | not) or (($e.runEpoch | is_uint) | not) or (($e.savedRevision | is_uint) | not) then fault("data.epoch")
					  elif (($e.loadedRevision != null) and (($e.loadedRevision | is_uint) | not)) then fault("data.epoch.loadedRevision")
					  else {data:{schema:$d.schema, edition:$d.edition, view:$d.view, snapshotId:$d.snapshotId,
						         epoch:{bootId:$e.bootId, wanEpoch:$e.wanEpoch, runEpoch:$e.runEpoch, savedRevision:$e.savedRevision,
						                loadedRevision:$e.loadedRevision, resourceDigest:$e.resourceDigest, capabilityDigest:$e.capabilityDigest}}}
					  end
				  end
			  end
			end
	' "${raw_file}" > "${out}" 2>/dev/null || return 1
	return 0
}

fss4_snapshot_read() (
	umask 077
	local jq_bin sha_bin req work fault_code fault_path meta_path meta_present meta_present2 meta_hash1 meta_hash2 digest1 digest2
	local epoch_json req_schema_json req_saved_rev allkv_digest c_loc c_b64 c_digest
	jq_bin="$(fss4_pick_jq)" || {
		printf '%s\n' '{"v":1,"method":"snapshot.read","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":"jq","observed":null}}'
		return 0
	}
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	fi
	sha_bin="$(fss4_pick_sha256)" || {
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	}
	req="$(cat)"
	work="$(fss4_mktemp_dir "fss4-snap" 2>/dev/null)" || {
		fss4_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview" "" ""
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	printf '%s' "${req}" > "${work}/req.raw"

	if ! fss4_validate_request "${jq_bin}" "${work}/req.raw" "${work}/req.json"; then
		fss4_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview" "" ""
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.json" >/dev/null 2>&1; then
		fault_code="$("${jq_bin}" -r '.__fault.code' "${work}/req.json")"
		fault_path="$("${jq_bin}" -r '.__fault.path' "${work}/req.json")"
		fss4_fault_envelope "${jq_bin}" "${fault_code}" "${fault_path}" "preview" "" ""
		return 0
	fi
	"${jq_bin}" -c '.data' "${work}/req.json" > "${work}/data_in.json" || {
		fss4_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview" "" ""
		return 0
	}

	fss4_collect_kv "${work}/p1" "${jq_bin}" > "${work}/p1_snapshot.json" || {
		fss4_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview" "" ""
		return 0
	}
	digest1="$(fss4_sha256_stdin "${sha_bin}" < "${work}/p1/allkv.json")" || {
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	}
	allkv_digest="${digest1}"
	meta_path="$(fss4_metadata_path)"
	meta_present="0"
	: > "${work}/p1_meta.raw"
	if [ -n "${meta_path}" ] && [ -f "${meta_path}" ] && [ -r "${meta_path}" ]; then
		if cat "${meta_path}" > "${work}/p1_meta.raw" 2>/dev/null; then
			meta_present="1"
		fi
	fi
	meta_hash1="$(fss4_sha256_stdin "${sha_bin}" < "${work}/p1_meta.raw")" || {
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	}
	"${jq_bin}" -Rs --arg present "${meta_present}" "${FSS4_META_JQ}" "${work}/p1_meta.raw" > "${work}/meta.json" 2>/dev/null || {
		printf '%s\n' '{"present":false,"valid":false,"revisionPresent":false,"revision":null,"storageDigest":null,"byLocator":{},"dupLocators":[],"dupUids":[],"allEntries":[],"roleBindings":{},"tombstones":[],"quarantineIndex":[]}' > "${work}/meta.json"
	}

	"${jq_bin}" -n --slurpfile kv "${work}/p1/allkv.json" "${FSS4_PHASE_A_JQ}" > "${work}/phaseA.json" 2>/dev/null || {
		fss4_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "snapshot" "preview" "" ""
		return 0
	}

	: > "${work}/digests.jsonl"
	: > "${work}/hash_ok"
	"${jq_bin}" -r "${FSS4_CANON_JQ}" "${work}/phaseA.json" 2>/dev/null | while IFS=' ' read -r c_loc c_b64 || [ -n "${c_loc}" ]; do
		[ -n "${c_loc}" ] || continue
		case "${c_loc}" in *[!0-9]*) continue ;; esac
		if c_digest="$(printf '%s' "${c_b64}" | fss4_sha256_stdin "${sha_bin}")"; then
			printf '{"key":"%s","value":"%s"}\n' "${c_loc}" "${c_digest}" >> "${work}/digests.jsonl"
		else
			rm -f "${work}/hash_ok"
		fi
	done
	if [ ! -f "${work}/hash_ok" ]; then
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	fi

	epoch_json="$("${jq_bin}" -c '.epoch' "${work}/data_in.json")"
	req_schema_json="$("${jq_bin}" -c '.schema' "${work}/data_in.json")"
	req_saved_rev="$("${jq_bin}" -c '.epoch.savedRevision' "${work}/data_in.json")"
	"${jq_bin}" -n -c \
		--slurpfile kv "${work}/p1/allkv.json" \
		--slurpfile meta "${work}/meta.json" \
		--slurpfile pa "${work}/phaseA.json" \
		--slurpfile dlines "${work}/digests.jsonl" \
		--argjson epoch "${epoch_json}" \
		--argjson reqSchema "${req_schema_json}" \
		--argjson reqSavedRev "${req_saved_rev}" \
		--arg allkvDigest "${allkv_digest}" \
		"${FSS4_PHASE_B_JQ}" > "${work}/data_out.json" 2>/dev/null || {
		fss4_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "snapshot" "preview" "" ""
		return 0
	}

	fss4_collect_kv "${work}/p2" "${jq_bin}" > "${work}/p2_snapshot.json" || {
		fss4_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview" "" ""
		return 0
	}
	digest2="$(fss4_sha256_stdin "${sha_bin}" < "${work}/p2/allkv.json")" || {
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	}
	meta_present2="0"
	: > "${work}/p2_meta.raw"
	if [ -n "${meta_path}" ] && [ -f "${meta_path}" ] && [ -r "${meta_path}" ]; then
		if cat "${meta_path}" > "${work}/p2_meta.raw" 2>/dev/null; then
			meta_present2="1"
		fi
	fi
	[ -f "${work}/p2_meta.raw" ] || : > "${work}/p2_meta.raw"
	meta_hash2="$(fss4_sha256_stdin "${sha_bin}" < "${work}/p2_meta.raw")" || {
		fss4_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "" ""
		return 0
	}

	version1="$("${jq_bin}" -r '.fss4_saved_revision // ""' "${work}/p1/allkv.json")"
	version2="$("${jq_bin}" -r '.fss4_saved_revision // ""' "${work}/p2/allkv.json")"
	if [ "${digest1}" != "${digest2}" ] || [ "${version1}" != "${version2}" ]; then
		fss4_fault_envelope "${jq_bin}" "CONFLICT" "epoch" "preview" "${digest1}" "${digest2}"
		return 0
	elif [ "${meta_hash1}" != "${meta_hash2}" ] || [ "${meta_present}" != "${meta_present2}" ]; then
		fss4_fault_envelope "${jq_bin}" "CONFLICT" "epoch" "preview" "${meta_hash1}" "${meta_hash2}"
		return 0
	fi

	"${jq_bin}" -c '{v:1, method:"snapshot.read", kind:"response", data:.}' "${work}/data_out.json"
	return 0
)

if [ "${0##*/}" = "ss_fss4_snapshot.sh" ]; then
	case "${1:-snapshot.read}" in
	snapshot.read)
		fss4_snapshot_read
		;;
	*)
		fss4_fault_envelope "$(fss4_pick_jq 2>/dev/null || printf jq)" "INVALID_REQUEST" "method" "preview" "" "" 2>/dev/null || true
		;;
	esac
fi
