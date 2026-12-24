#!/bin/sh

# Fancyss Horizon 4.0 read-only ACL normalizer (Issue #108 PR 1, consumers #100/#90).
# Strict entry: printf '%s' "$req" | sh ss_fss4_acl.sh acl.normalize
# Sourced pure model: . ss_fss4_acl.sh && fss4_acl_pure 'compute_acl_normalize' model.json
# Pure model never calls DBus, neighbor commands, firewall, service, cron or cache helpers.
# Model input = acl.normalize request data (all keys validated by strict entry):
#   rows (saved array order) XOR kv (+ optional rowOrder), schema 1/2, defaults, mainMode,
#   capabilities {udp,ext,mangle}, entry6, dnsHijack, read-only neighbors, probes, previewTargets, draft.
# Output data keeps acl4/acl6/hijack/ext/storedRows/issues/decisions and before/after/preview;
# evidence is only predicted or unknown. draft preview is hypothetical (applied=false, writes=0).

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	FSS4_ACL_SCRIPT_DIR=""
	case "$0" in
	*/*) FSS4_ACL_SCRIPT_DIR="${0%/*}" ;;
	esac
	FSS4_ACL_ARG1_DIR=""
	case "${1:-}" in
	*/*) FSS4_ACL_ARG1_DIR="${1%/*}" ;;
	esac
	for fss4_acl_common_cand in \
		"${FSS4_COMMON_SH:-}" \
		"${FSS4_ACL_SCRIPT_DIR:+${FSS4_ACL_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"${FSS4_ACL_ARG1_DIR:+${FSS4_ACL_ARG1_DIR}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" \
		"fancyss/scripts/ss_fss4_common.sh" \
		"/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_acl_common_cand}" ] && [ -f "${fss4_acl_common_cand}" ]; then
			. "${fss4_acl_common_cand}"
			break
		fi
	done
	unset FSS4_ACL_SCRIPT_DIR FSS4_ACL_ARG1_DIR fss4_acl_common_cand
fi

fss4_acl_pick_jq() {
	fss4_pick_jq
}

FSS4_ACL_DUPKEY_JQ="${FSS4_DUPKEY_JQ}"

FSS4_ACL_PURE_JQ='
def ACL_FIELDS: ["match","ip","mac","name","mode","port","udp","quic"];
def ROW_MODES: ["0","1","2","3","5","7"];
def MAIN_MODES: [0,1,2,3,5,6,7];

def clean_str($s; $max):
	($s | type) == "string" and ($s | length) <= $max and all($s | explode[]; . >= 32);
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_pos_int: (type == "number") and (floor == .) and (. >= 1) and (. <= 999999999);
def is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def is_lbl: (type == "string") and (test("^[A-Za-z0-9._:-]{1,64}$")) and (. != ".") and (. != "..");
def exact_keys($ks): (type == "object") and ((keys | sort) == ($ks | sort));

def valid_ipv4_host($s):
	if ($s | type) != "string" then false
	else ($s | split(".")) as $p
		| ($p | length) == 4 and all($p[]; test("^(0|[1-9][0-9]{0,2})$") and ((tonumber) <= 255))
	end;
def ipv4_parts($s):
	if ($s | type) != "string" then null
	else ($s | split("/")) as $sp
		| if ($sp | length) == 1 then
			if valid_ipv4_host($sp[0]) then {text:$sp[0], ip:$sp[0], cidr:false, prefix:32} else null end
		  elif ($sp | length) == 2 and ($sp[1] | test("^(0|[1-9][0-9]{0,2})$")) and (($sp[1] | tonumber) <= 32) then
			if valid_ipv4_host($sp[0]) then {text:$s, ip:$sp[0], cidr:true, prefix:($sp[1] | tonumber)} else null end
		  else null end
	end;
def valid_ipv6_group($g): ($g | test("^[0-9A-Fa-f]{1,4}$"));
def valid_ipv6($s):
	if ($s | type) != "string" or ($s | length) == 0 or ($s | test("^[0-9A-Fa-f:]+$") | not) or ($s | contains(":::")) then false
	else ($s | split("::")) as $d
		| if ($d | length) == 1 then
			($s | split(":")) as $g | ($g | length) == 8 and all($g[]; valid_ipv6_group(.))
		  elif ($d | length) == 2 then
			(if $d[0] == "" then [] else ($d[0] | split(":")) end) as $l
			| (if $d[1] == "" then [] else ($d[1] | split(":")) end) as $r
			| (($l | length) + ($r | length)) < 8 and all($l[]; valid_ipv6_group(.)) and all($r[]; valid_ipv6_group(.))
		  else false end
	end;
def valid_mac($s): ($s | type) == "string" and ($s | test("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$"));
def norm_mac($s): if valid_mac($s) then ($s | ascii_downcase) else "" end;
def valid_port_spec($s):
	if ($s | type) != "string" or $s == "" then false
	elif $s == "all" then true
	else ($s | split(",")) as $a | ($a | length) > 0 and all($a[]; test("^[1-9][0-9]{0,4}$") and ((tonumber) <= 65535))
	end;
def port_in_ports($p; $spec):
	if $spec == "all" then true
	elif (valid_port_spec($spec) | not) then false
	else (($spec | split(",") | map(tonumber) | index($p)) != null) end;
def ip_int($s):
	($s | split(".") | map(tonumber)) as $o
	| ($o[0] * 16777216) + ($o[1] * 65536) + ($o[2] * 256) + $o[3];
def ip_in_source($src; $rule):
	(ipv4_parts($src)) as $sp | (ipv4_parts($rule)) as $rp
	| if ($sp == null or $rp == null or $sp.cidr or ($sp.ip != $src)) then false
	  else (pow(2; (32 - $rp.prefix))) as $blk
		| ((ip_int($sp.ip) / $blk) | floor) == ((ip_int($rp.ip) / $blk) | floor)
	  end;
def hex_char($n): "0123456789abcdef" as $h | $h[$n:($n + 1)];
def hex2($n): (hex_char((($n / 16) | floor) % 16)) + (hex_char($n % 16));
def ip_mark($s):
	(ipv4_parts($s)) as $p
	| (if $p == null then "" else
		(if $p.prefix == 0 then 0 else ((pow(2; $p.prefix)) - 1) * pow(2; (32 - $p.prefix)) end) as $mi
		| (((ip_int($p.ip) / pow(2; (32 - $p.prefix))) | floor) * pow(2; (32 - $p.prefix))) as $ni
		| "0x" + hex2((($ni / 16777216) | floor) % 256) + hex2((($ni / 65536) | floor) % 256) + hex2((($ni / 256) | floor) % 256) + hex2($ni % 256)
		  + "/0x" + hex2((($mi / 16777216) | floor) % 256) + hex2((($mi / 65536) | floor) % 256) + hex2((($mi / 256) | floor) % 256) + hex2($mi % 256)
	end);
def chain4($m):
	if $m == 0 then "RETURN" elif $m == 1 then "SHADOWSOCKS_GFW" elif $m == 2 then "SHADOWSOCKS_CHN"
	elif $m == 3 then "SHADOWSOCKS_GAM" elif $m == 5 then "SHADOWSOCKS_GLO" elif $m == 6 then "SHADOWSOCKS_HOM"
	elif $m == 7 then "SHADOWSOCKS_SHU" else "RETURN" end;
def chain6($m): (chain4($m) | sub("^SHADOWSOCKS"; "SHADOWSOCKS6"));
def fallback_ports($m): if $m == 0 or $m == 3 then "all" elif $m == 1 then "80,443" else "22,80,443,8080,8443" end;

def pick_raw($r): reduce ACL_FIELDS[] as $k ({}; .[$k] = (if ($r | has($k)) then $r[$k] else null end));
def valid_row_field: . == null or clean_str(.; 512);

def validate_row_obj:
	if exact_keys(["index","id","match","ip","mac","name","mode","port","udp","quic"]) | not then "keys"
	elif (.index != null and (.index | is_pos_int | not)) then "index"
	elif (.id != null and (.id | is_lbl | not)) then "id"
	else
		[ ["match",.match], ["ip",.ip], ["mac",.mac], ["name",.name], ["mode",.mode], ["port",.port], ["udp",.udp], ["quic",.quic] ]
		| map(select((.[1] | valid_row_field) | not) | .[0]) | .[0] // null
	end;

def validate_defaults_obj:
	if exact_keys(["mode","format","udp","quic","ports","udpAll","blockQuic"]) | not then "keys"
	else
		[.mode,.format,.udp,.quic,.ports,.udpAll,.blockQuic]
		| map(select(clean_str(.; 64) | not)) | length | if . > 0 then "value" else null end
	end;

def kv_row_indexes($kv):
	[ ($kv // {}) | keys[] | select(test("^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_[1-9][0-9]{0,8}$")) | sub("^.*_"; "") | tonumber ] | unique | sort;

def check_request_data($dup):
	def fault($p): {__fault:{code:"INVALID_REQUEST", path:$p, retry:"preview"}};
	if $dup then fault("request")
	elif (type != "object") or (exact_keys(["snapshotId","epoch","schema","view","kv","rows","rowOrder","defaults","mainMode","capabilities","entry6","dnsHijack","neighbors","probes","previewTargets","draft"]) | not) then fault("data")
	else . as $d
	| if ($d.snapshotId | is_id | not) then fault("data.snapshotId")
	  elif ($d.epoch | exact_keys(["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"]) | not) then fault("data.epoch")
	  elif (($d.epoch.bootId | type) != "string" or ($d.epoch.resourceDigest | type) != "string" or ($d.epoch.capabilityDigest | type) != "string") then fault("data.epoch")
	  elif (($d.epoch.wanEpoch | is_uint | not) or ($d.epoch.runEpoch | is_uint | not) or ($d.epoch.savedRevision | is_uint | not)) then fault("data.epoch")
	  elif ($d.epoch.loadedRevision != null and ($d.epoch.loadedRevision | is_uint | not)) then fault("data.epoch.loadedRevision")
	  elif (($d.schema != 1 and $d.schema != 2) or ($d.schema | type) != "number") then fault("data.schema")
	  elif (["saved","loaded","draft"] | index($d.view)) == null then fault("data.view")
	  elif ($d.kv != null and ($d.kv | type) != "object") then fault("data.kv")
	  elif ($d.kv != null and ((($d.kv | length) > 1024) or any($d.kv | to_entries[]; (.key | test("^[A-Za-z0-9_]{1,128}$") | not)) or any($d.kv[]; clean_str(.; 8192) | not))) then fault("data.kv")
	  elif ($d.rows != null and (($d.rows | type) != "array" or ($d.rows | length) > 256)) then fault("data.rows")
	  elif ($d.kv != null and $d.rows != null) then fault("data.rows")
	  elif ($d.rows != null and $d.rowOrder != null) then fault("data.rowOrder")
	  elif ($d.rowOrder != null) then
		if (($d.rowOrder | type) != "array") or ($d.rowOrder | length) > 256 or any($d.rowOrder[]; is_pos_int | not) then fault("data.rowOrder")
		elif (($d.rowOrder | sort) != ($d.rowOrder | unique | sort)) or ($d.kv != null and (($d.rowOrder | sort) != kv_row_indexes($d.kv))) then fault("data.rowOrder")
		else null end
	  else null end
	  | if . != null then . else
		(if $d.rows != null then
			([ range(0; ($d.rows | length)) as $i | ($d.rows[$i] | validate_row_obj) as $w | select($w != null) | {i:$i,w:$w} ][0]) as $badR
			| if $badR != null then fault("data.rows.\($badR.i).\($badR.w)")
			  else
				[range(0; ($d.rows | length)) as $i | (if $d.rows[$i].index != null then $d.rows[$i].index else ($i + 1) end)] as $ixs
				| [range(0; ($d.rows | length)) as $i | (if $d.rows[$i].id != null then $d.rows[$i].id else ("acl_" + (($ixs[$i]) | tostring)) end)] as $ids
				| if ($ixs | unique | length) != ($ixs | length) or ($ids | unique | length) != ($ids | length) then fault("data.rows") else null end
			  end
		 else null end) as $rowCheck
		| if $rowCheck != null then $rowCheck
		  elif ($d.defaults != null and (($d.defaults | validate_defaults_obj) != null)) then fault("data.defaults")
		  elif ($d.mainMode != null and (($d.mainMode | type) != "number" or ($d.mainMode | floor) != $d.mainMode or (MAIN_MODES | index($d.mainMode)) == null)) then fault("data.mainMode")
		  elif ($d.capabilities | exact_keys(["udp","ext","mangle"]) | not) then fault("data.capabilities")
		  elif (($d.capabilities.udp | type) != "boolean" or ($d.capabilities.ext | type) != "boolean" or ($d.capabilities.mangle | type) != "boolean") then fault("data.capabilities")
		  elif (($d.entry6 | type) != "boolean") then fault("data.entry6")
		  elif ($d.dnsHijack != null and ($d.dnsHijack | type) != "boolean") then fault("data.dnsHijack")
		  elif (($d.neighbors | type) != "object" or ($d.neighbors | length) > 256) then fault("data.neighbors")
		  elif any($d.neighbors | to_entries[]; (valid_ipv4_host(.key) | not) or (valid_mac(.value) | not)) then fault("data.neighbors")
		  elif (($d.probes | type) != "array" or ($d.probes | length) > 64) then fault("data.probes")
		  else
			([ range(0; ($d.probes | length)) as $i | ($d.probes[$i]) as $p |
				if ($p | exact_keys(["id","entry","source4","source6","mac","transport","port","domain","address","dnsSource","serviceMatched"]) | not) then {i:$i,w:"keys"}
				elif ($p.id | is_lbl | not) then {i:$i,w:"id"}
				elif (["lan","router"] | index($p.entry)) == null then {i:$i,w:"entry"}
				elif (($p.source4 | type) != "string" or ($p.source4 != "" and (valid_ipv4_host($p.source4) | not))) then {i:$i,w:"source4"}
				elif (($p.source6 | type) != "string" or ($p.source6 != "" and (valid_ipv6($p.source6) | not))) then {i:$i,w:"source6"}
				elif (($p.mac | type) != "string" or ($p.mac != "" and (valid_mac($p.mac) | not))) then {i:$i,w:"mac"}
				elif (["tcp","udp"] | index($p.transport)) == null then {i:$i,w:"transport"}
				elif (($p.port | type) != "number" or ($p.port | floor) != $p.port or $p.port < 1 or $p.port > 65535) then {i:$i,w:"port"}
				elif ($p.domain != null and (clean_str($p.domain; 253) | not)) then {i:$i,w:"domain"}
				elif ($p.address != null and ((valid_ipv4_host($p.address) | not) and (valid_ipv6($p.address) | not))) then {i:$i,w:"address"}
				elif (clean_str($p.dnsSource; 64) | not) then {i:$i,w:"dnsSource"}
				elif ($p.serviceMatched != null and ($p.serviceMatched | type) != "boolean") then {i:$i,w:"serviceMatched"}
				else null end
			  ] | map(select(. != null)) | .[0]) as $badP
			| if $badP != null then fault("data.probes.\($badP.i).\($badP.w)")
			  elif ([$d.probes[].id] | unique | length) != ($d.probes | length) then fault("data.probes")
			  elif (($d.previewTargets | type) != "array" or ($d.previewTargets | length) != 2 or any($d.previewTargets[]; is_lbl | not) or $d.previewTargets[0] == $d.previewTargets[1]) then fault("data.previewTargets")
			  elif ($d.draft == null) then {data:$d}
			  else
				($d.draft) as $dr
				| if ($dr | exact_keys(["op","index","position","row","defaults","confirm"]) | not) then fault("data.draft")
				  elif (["upsert","delete","set_default"] | index($dr.op)) == null then fault("data.draft.op")
				  elif (($dr.index | type) != "number" or ($dr.index | floor) != $dr.index or $dr.index < 0 or $dr.index > 999999999) then fault("data.draft.index")
				  elif ($dr.position != null and (($dr.position | type) != "number" or ($dr.position | floor) != $dr.position or $dr.position < 0 or $dr.position > 256)) then fault("data.draft.position")
				  elif ($dr.confirm | type) != "boolean" then fault("data.draft.confirm")
				  elif ($dr.op == "upsert") then
					if $dr.index < 1 or $dr.row == null then fault("data.draft.row")
					elif (($dr.row | validate_row_obj) != null) then fault("data.draft.row")
					elif ($dr.row.index != null and $dr.row.index != $dr.index) then fault("data.draft.row.index")
					elif ($dr.defaults != null) then fault("data.draft.defaults")
					else {data:$d} end
				  elif ($dr.op == "delete") then
					if $dr.index < 1 or $dr.row != null or $dr.defaults != null or $dr.position != null then fault("data.draft") else {data:$d} end
				  else
					if $dr.index != 0 or $dr.row != null or $dr.defaults == null or $dr.position != null then fault("data.draft")
					elif (($dr.defaults | validate_defaults_obj) != null) then fault("data.draft.defaults")
					else {data:$d} end
				  end
			  end
		  end
		end
	end;

def detail_path($d):
	if $d == "invalid_match_mode" then "match"
	elif $d == "missing_mode" or $d == "invalid_mode" then "mode"
	elif $d == "missing_port" or $d == "invalid_port" then "port"
	elif $d == "missing_ip" or $d == "invalid_ip" or $d == "invalid_optional_ip" or $d == "cidr_not_allowed" then "ip"
	else "mac" end;
def detail_expected($detail):
	if $detail == "invalid_match_mode" then "empty(auto), mac, ip or ip_mac"
	elif $detail == "missing_mode" or $detail == "invalid_mode" then "one of 0,1,2,3,5,7"
	elif $detail == "missing_port" or $detail == "invalid_port" then "all or comma-separated ports 1..65535"
	elif $detail == "missing_ip" then "required IPv4 source"
	elif $detail == "cidr_not_allowed" then "single IPv4 host (no CIDR)"
	elif $detail == "invalid_optional_ip" then "valid IPv4 or IPv4 CIDR or empty"
	elif $detail == "invalid_ip" then "valid IPv4 source"
	elif $detail == "missing_mac" then "valid MAC"
	else "valid MAC format" end;
def safe_obs($v): if $v == null then null elif ($v | type) == "string" then $v[0:64] else ($v | tostring | .[0:64]) end;
def mk_issue($code; $path; $expected; $observed):
	{code:$code, path:$path, retry:"repair", writes:0, requestId:null, expected:$expected, observed:safe_obs($observed)};

# Returns an error object or null for match-mode/source conditions; mode and port are checked by row_norm.
def source_check($raw; $ctx):
	(if $raw.match == null then "" else $raw.match end) as $m
	| (ipv4_parts($raw.ip)) as $ipP
	| (norm_mac($raw.mac)) as $nm
	| if (["","mac","ip","ip_mac"] | index($m)) == null then {code:"ACL_INVALID", detail:"invalid_match_mode"}
	  elif $m == "mac" then
		if ($raw.mac != null and $raw.mac != "" and $nm == "") then {code:"ACL_INVALID", detail:"invalid_mac"}
		elif ($raw.ip != null and $raw.ip != "" and $ipP == null) then {code:"ACL_INVALID", detail:"invalid_optional_ip"}
		else
			(if $nm != "" then $nm
			 elif ($ipP != null and ($ipP.cidr | not)) then norm_mac(($ctx.neighbors[$ipP.ip]) // "")
			 else "" end) as $useMac
			| if $useMac == "" then {code:"ACL_INVALID", detail:"missing_mac"} else null end
		end
	  elif $m == "ip" then
		if $ipP == null then {code:"ACL_INVALID", detail:(if $raw.ip == null or $raw.ip == "" then "missing_ip" else "invalid_ip" end)} else null end
	  elif $m == "ip_mac" then
		if $raw.ip == null or $raw.ip == "" then {code:"ACL_INVALID", detail:"missing_ip"}
		elif ($raw.ip | contains("/")) then {code:"HOST_REQUIRED", detail:"cidr_not_allowed"}
		elif $ipP == null then {code:"ACL_INVALID", detail:"invalid_ip"}
		elif ($raw.mac == null or $raw.mac == "") then {code:"ACL_INVALID", detail:"missing_mac"}
		elif $nm == "" then {code:"ACL_INVALID", detail:"invalid_mac"}
		else null end
	  else
		if $ipP == null then {code:"ACL_INVALID", detail:(if $raw.ip == null or $raw.ip == "" then "missing_ip" else "invalid_ip" end)}
		elif $ipP.cidr then null
		elif ($raw.mac != null and $raw.mac != "" and $nm == "") then {code:"ACL_INVALID", detail:"invalid_mac"}
		else null end
	  end;

def policy_norm($x):
	($x.mode) as $m
	| ($x.udpRaw == "1") as $prefUdpB
	| ($x.quicRaw == "1") as $prefQuicB
	| ($x.portsRaw | if . == "" then fallback_ports($m) else . end) as $portsPref
	| (if $m == 0 then
		{udp:false, blockQuic:false, udpLocked:false, quicLocked:false, quicLinkedFix:false, portForced:true}
	  elif ($x.udpCapable | not) then
		{udp:false, blockQuic:true, udpLocked:true, quicLocked:true, quicLinkedFix:false, portForced:($m == 3)}
	  elif $m == 3 then
		{udp:true, blockQuic:$prefQuicB, udpLocked:true, quicLocked:false, quicLinkedFix:false, portForced:true}
	  else
		{udp:$prefUdpB, blockQuic:(if $prefUdpB then $prefQuicB else true end), udpLocked:false, quicLocked:false, quicLinkedFix:(($prefUdpB | not) and ($prefQuicB | not)), portForced:false}
	  end) as $u
	| (if $u.portForced then "all" else $portsPref end) as $portsEff
	| {mode:$m, modeSource:$x.modeSource, ports:$portsEff, portsPreference:$portsPref, portsSource:$x.portsSource,
	   udp:$u.udp, blockQuic:$u.blockQuic, preference:{udp:$prefUdpB, blockQuic:$prefQuicB, ports:$portsPref},
	   udpLocked:$u.udpLocked, quicLocked:$u.quicLocked, portForced:$u.portForced, quicLinkedFix:$u.quicLinkedFix,
	   action4:chain4($m), action6:chain6($m)};

def policy_effective($match; $ip; $mac; $macOrigin; $srcRule; $p):
	{match:$match, ip:$ip, mac:$mac, macOrigin:$macOrigin, sourceRule:$srcRule,
	 mode:$p.mode, modeSource:$p.modeSource, ports:$p.ports, portsSource:$p.portsSource, udp:$p.udp, blockQuic:$p.blockQuic,
	 preference:$p.preference, udpLocked:$p.udpLocked, quicLocked:$p.quicLocked, portForced:$p.portForced,
	 quicLinkedFix:$p.quicLinkedFix, action:$p.action4};

def row_norm($r; $ctx):
	$r.raw as $raw
	| (if $raw.match == null then "" else $raw.match end) as $m
	| (ipv4_parts($raw.ip)) as $ipP
	| (norm_mac($raw.mac)) as $nm
	| (if ($raw.mode == null or $raw.mode == "") then {code:"ACL_INVALID", detail:"missing_mode"}
	   elif ((ROW_MODES | index($raw.mode)) == null) then {code:"ACL_INVALID", detail:"invalid_mode"}
	   elif ($raw.port == null or $raw.port == "") then {code:"ACL_INVALID", detail:"missing_port"}
	   elif (valid_port_spec($raw.port) | not) then {code:"ACL_INVALID", detail:"invalid_port"}
	   else source_check($raw; $ctx) end) as $err
	| if $err != null then
		{index:$r.index, id:$r.id, raw:$raw, matchMode:$m, kind:null, ip:($raw.ip // ""), mac:"", macOrigin:"none",
		 extMark:"", extIp:null, rule4:null, rule6:null, valid:false, errorCode:$err.code, detail:$err.detail,
		 label4:(if $err.code == "HOST_REQUIRED" then "HOST_REQUIRED" else "invalid" end), label6:null, not6:null, policy:null}
	  else
		(if $m == "mac" then
			(if $nm != "" then {mac:$nm, origin:"stored"} else {mac:norm_mac(($ctx.neighbors[$ipP.ip]) // ""), origin:"neighbor"} end) as $cm
			| {kind:"mac", ip:($raw.ip // ""), mac:$cm.mac, macOrigin:$cm.origin, extMark:"", extIp:null,
			   rule4:("-m mac --mac-source " + $cm.mac), rule6:("-m mac --mac-source " + $cm.mac), label4:"mac", label6:"mac", not6:null}
		  elif $m == "ip" then
			{kind:(if $ipP.cidr then "cidr" else "ip" end), ip:$ipP.text, mac:"", macOrigin:(if $raw.mac != null and $raw.mac != "" then "cleared_explicit_ip" else "none" end),
			 extMark:ip_mark($ipP.text), extIp:$ipP.text, rule4:("-s " + $ipP.text), rule6:null, label4:(if $ipP.cidr then "cidr" else "ip" end), label6:null, not6:"IP_MODE_NO_IPV6"}
		  elif $m == "ip_mac" then
			{kind:"ip_mac", ip:$ipP.text, mac:$nm, macOrigin:"stored", extMark:"", extIp:null,
			 rule4:("-s " + $ipP.text + " -m mac --mac-source " + $nm), rule6:null, label4:"ip+mac", label6:null, not6:"IP_MAC_MODE_NO_IPV6"}
		  else
			(if $ipP.cidr then
				{kind:"cidr", mac:"", macOrigin:(if $raw.mac != null and $raw.mac != "" then "ignored_cidr" else "none" end)}
			 else
				(if $nm != "" then {mac:$nm, origin:"stored"}
				 else (norm_mac(($ctx.neighbors[$ipP.ip]) // "")) as $am
					| if $am != "" then {mac:$am, origin:"neighbor"} else {mac:"", origin:"none"} end end)
				| if .mac != "" then {kind:"mac", mac:.mac, macOrigin:.origin} else {kind:"ip", mac:"", macOrigin:.origin} end
			 end) as $a
			| (if $a.kind == "mac" then ("-m mac --mac-source " + $a.mac) else ("-s " + $ipP.text) end) as $r4
			| {kind:$a.kind, ip:$ipP.text, mac:$a.mac, macOrigin:$a.macOrigin, extMark:ip_mark($ipP.text), extIp:$ipP.text,
			   rule4:$r4, rule6:(if $a.kind == "mac" then $r4 else null end), label4:$a.kind, label6:(if $a.kind == "mac" then "mac" else null end),
			   not6:(if $a.kind == "mac" then null elif $ipP.cidr then "CIDR_NO_IPV6" else "MAC_UNAVAILABLE" end)}
		  end) as $s
		| ($raw.mode | tonumber) as $mode
		| (if ($raw.udp != null and $raw.udp != "") then $raw.udp elif $ctx.udpAll == "1" then "1" else "0" end) as $udpRaw
		| (if ($raw.quic != null and $raw.quic != "") then $raw.quic elif ($ctx.blockQuicGlobal != "") then $ctx.blockQuicGlobal else "1" end) as $quicRaw
		| policy_norm({mode:$mode, modeSource:"explicit_row", portsRaw:$raw.port, portsSource:"row.ss_acl_port", udpRaw:$udpRaw, quicRaw:$quicRaw,
					  udpCapable:$ctx.udpCapable}) as $p
		| {index:$r.index, id:$r.id, raw:$raw, matchMode:$m, kind:$s.kind, ip:$s.ip, mac:$s.mac, macOrigin:$s.macOrigin,
		   extMark:$s.extMark, extIp:$s.extIp, rule4:$s.rule4, rule6:$s.rule6, valid:true, errorCode:null, detail:null,
		   label4:$s.label4, label6:$s.label6, not6:$s.not6, policy:$p}
	  end;

def row_issue($n):
	($n.errorCode) as $c
	| mk_issue($c; ("rows." + ($n.index | tostring) + "." + detail_path($n.detail)); detail_expected($n.detail); ($n.raw[detail_path($n.detail)] // $n.raw.mac // $n.raw.ip));

def build_cfg($d):
	($d.kv // {}) as $kv
	| {
		mode:(if $d.defaults != null then $d.defaults.mode else ($kv.ss_acl_default_mode // "") end),
		format:(if $d.defaults != null then $d.defaults.format else ($kv.ss_acl_default_mode_format // "") end),
		udp:(if $d.defaults != null then $d.defaults.udp else ($kv.ss_acl_default_udp // "") end),
		quic:(if $d.defaults != null then $d.defaults.quic else ($kv.ss_acl_default_quic // "") end),
		ports:(if $d.defaults != null then $d.defaults.ports else ($kv.ss_acl_default_ports // "") end),
		udpAll:(if $d.defaults != null then $d.defaults.udpAll else ($kv.ss_basic_udpall // "") end),
		blockQuic:(if $d.defaults != null then $d.defaults.blockQuic else ($kv.ss_basic_block_quic // "") end)
	  } as $defs
	| ($kv.ss_basic_mode // "") as $km
	| (if $d.mainMode != null then $d.mainMode elif (($km | test("^[0-7]$")) and (MAIN_MODES | index($km | tonumber)) != null) then ($km | tonumber) else 2 end) as $mm
	| {defaults:$defs, mainMode:$mm};

def extract_rows($d):
	if $d.rows != null then
		[ range(0; ($d.rows | length)) as $p | ($d.rows[$p]) as $r
		  | (if $r.index != null then $r.index else ($p + 1) end) as $ix
		  | {index:$ix, id:(if $r.id != null then $r.id else ("acl_" + ($ix | tostring)) end), raw:pick_raw($r)} ]
	else
		($d.kv // {}) as $kv
		| (if $d.rowOrder != null then $d.rowOrder else kv_row_indexes($kv) end) as $order
		| [ $order[] as $ix | ($ix | tostring) as $is
			| {index:$ix, id:("acl_" + $is),
			   raw:(reduce ACL_FIELDS[] as $f ({}; .[$f] = (if ($kv | has("ss_acl_" + $f + "_" + $is)) then $kv["ss_acl_" + $f + "_" + $is] else null end)))} ]
	end;

def default_info($norms; $cfg; $ctx):
	([$norms[] | select(.valid)] | length) as $validCount
	| ($validCount > 0) as $hasExc
	| ($cfg.defaults.mode) as $rawMode
	| (if $rawMode == "0" then "0" else "follow" end) as $normMode
	| (($normMode == "follow") and ($cfg.defaults.format != "2")) as $legacy
	| (if ($hasExc | not) then {mode:$cfg.mainMode, source:"forced_main_zero_exceptions"}
	   elif $normMode == "follow" then {mode:$cfg.mainMode, source:"follow_main"}
	   else {mode:0, source:"default_bypass"} end) as $dm
	| (if $legacy then "0" elif ($cfg.defaults.udp != "") then $cfg.defaults.udp else "0" end) as $udpRaw
	| (if $legacy then "22,80,443,8080,8443" elif ($cfg.defaults.ports != "") then $cfg.defaults.ports else fallback_ports($dm.mode) end) as $portsRaw
	| (if ($cfg.defaults.quic != "") then $cfg.defaults.quic else "1" end) as $quicRaw
	| policy_norm({mode:$dm.mode, modeSource:$dm.source, portsRaw:$portsRaw,
		portsSource:(if $legacy then "legacy_follow" elif ($cfg.defaults.ports != "") then "explicit_default_ports" else "fallback_by_mode" end),
		udpRaw:$udpRaw, quicRaw:$quicRaw, udpCapable:$ctx.udpCapable}) as $p
	| {validCount:$validCount, hasExceptions:$hasExc, legacyFollow:$legacy, rawMode:$rawMode, normalizedMode:$normMode, policy:$p,
	   raw:{mode:$rawMode, format:$cfg.defaults.format, udp:$cfg.defaults.udp, quic:$cfg.defaults.quic, ports:$cfg.defaults.ports, udpAll:$cfg.defaults.udpAll}};

def acl_item($n; $pos; $fam; $entry6):
	(if $n.valid then policy_effective($n.kind; $n.ip; $n.mac; $n.macOrigin; $n.rule4; $n.policy) | .action = $n.policy.action4 else null end) as $eff4
	| (if $fam == "4" then
		(if $n.valid then
			{applicable:true, effective:$eff4,
			 reason:(if $n.policy.mode == 0 then "BYPASS_RETURN_COMPILED" else "ACL_COMPILED" end), notEnteredReason:null}
		 else {applicable:false, effective:null, reason:$n.errorCode, notEnteredReason:$n.errorCode} end)
	  elif ($entry6 | not) then
		{applicable:false, reason:"ENTRY6_DISABLED", notEnteredReason:"ENTRY6_DISABLED",
		 effective:(if $n.valid then ($eff4 | .sourceRule = null | .action = "none") else null end)}
	  elif ($n.valid | not) then
		{applicable:false, effective:null, reason:$n.errorCode, notEnteredReason:$n.errorCode}
	  elif ($n.rule6 == null) then
		{applicable:false, effective:($eff4 | .sourceRule = null | .action = "none"),
		 reason:$n.not6, notEnteredReason:$n.not6}
	  else
		{applicable:true, effective:($eff4 | .sourceRule = $n.rule6 | .action = $n.policy.action6),
		 reason:(if $n.policy.mode == 0 then "BYPASS_RETURN_COMPILED" else "ACL_COMPILED" end), notEnteredReason:null}
	  end) as $x
	| {id:$n.id, index:$n.index, position:$pos, kind:"row", family:$fam, label:(if $fam == "6" then $n.label6 else $n.label4 end),
	   valid:$n.valid, applicable:$x.applicable, raw:$n.raw, effective:$x.effective, source:("ss_acl_" + ($n.index | tostring)),
	   reason:$x.reason, notEnteredReason:$x.notEnteredReason, evidence:"predicted"};

def default_acl_item($di; $pos; $fam; $entry6):
	(if $fam == "6" and ($entry6 | not) then
		{applicable:false, action:"none", reason:"ENTRY6_DISABLED", notEnteredReason:"ENTRY6_DISABLED"}
	 else
		{applicable:true, action:(if $fam == "4" then $di.policy.action4 else $di.policy.action6 end),
		 reason:(if $di.policy.mode == 0 then "DEFAULT_MODE0_RETURN" else "DEFAULT_COMPILED" end), notEnteredReason:null}
	 end) as $x
	| { id:"default", index:null, position:$pos, kind:"default", family:$fam, label:"default", valid:true, applicable:$x.applicable,
	  raw:$di.raw,
	  effective:(policy_effective("default"; ""; ""; "default"; null; $di.policy) | .sourceRule = null | .action = $x.action),
	  source:"default:ss_acl_default_mode", reason:$x.reason,
	  notEnteredReason:$x.notEnteredReason, evidence:"predicted" };

def hijack_items($norms; $di; $posDefault; $ctx):
	([ range(0; ($norms | length)) as $p | ($norms[$p]) as $n |
		(if $ctx.dnsHijack == false then {a4:"none", a6:"none", ap4:false, ap6:false, r4:"DNS_HIJACK_DISABLED", r6:"DNS_HIJACK_DISABLED", nir:"DNS_HIJACK_DISABLED"}
		 elif ($n.valid | not) then {a4:"none", a6:"none", ap4:false, ap6:false, r4:$n.errorCode, r6:$n.errorCode, nir:$n.errorCode}
		 else
			(if $n.policy.mode == 0 then "return" else "dnat" end) as $act4
			| ($n.rule6 != null and $ctx.entry6) as $ap6
			| {a4:$act4, a6:(if $ap6 then (if $n.policy.mode == 0 then "return" else "dnat" end) else "none" end),
			   ap4:true, ap6:$ap6,
			   r4:(if $n.policy.mode == 0 then "MODE_0_DNS_DIRECT" else "ACL_DNS_DNAT" end),
			   r6:(if ($ctx.entry6 | not) then "ENTRY6_DISABLED" elif $n.rule6 == null then $n.not6 elif $n.policy.mode == 0 then "MODE_0_DNS_DIRECT" else "ACL_DNS_DNAT" end),
			   nir:null}
		 end) as $h
		| {id:$n.id, index:$n.index, position:$p, kind:"row", family:"both", label:(if $ctx.dnsHijack then "hijack" else null end),
		   valid:$n.valid, applicable:($h.ap4 or $h.ap6), raw:$n.raw,
		   effective:(if $n.valid then {enabled:$ctx.dnsHijack, action4:$h.a4, action6:$h.a6, applicable4:$h.ap4, applicable6:$h.ap6, reason4:$h.r4, reason6:$h.r6, mode:$n.policy.mode} else null end),
		   source:("ss_acl_" + ($n.index | tostring)), reason:(if $n.valid then "DNS_HIJACK_ORDERED" else $n.errorCode end), notEnteredReason:$h.nir, evidence:"predicted"}
	  ]) + [
		{ id:"default", index:null, position:$posDefault, kind:"default", family:"both", label:(if $ctx.dnsHijack then "hijack_default" else null end),
		  valid:true, applicable:$ctx.dnsHijack, raw:$di.raw,
		  effective:{enabled:$ctx.dnsHijack, action4:(if $ctx.dnsHijack then "dnat" else "none" end), action6:(if ($ctx.dnsHijack and $ctx.entry6) then "dnat" else "none" end),
					 applicable4:$ctx.dnsHijack, applicable6:($ctx.dnsHijack and $ctx.entry6),
					 reason4:(if $ctx.dnsHijack then "DEFAULT_DNS_DNAT" else "DNS_HIJACK_DISABLED" end),
					 reason6:(if ($ctx.dnsHijack | not) then "DNS_HIJACK_DISABLED" elif ($ctx.entry6 | not) then "ENTRY6_DISABLED" else "DEFAULT_DNS_DNAT" end), mode:$di.policy.mode},
		  source:"default:dns_hijack", reason:(if $ctx.dnsHijack then "DEFAULT_DNS_DNAT" else "DNS_HIJACK_DISABLED" end),
		  notEnteredReason:(if $ctx.dnsHijack then null else "DNS_HIJACK_DISABLED" end), evidence:"predicted" }
	  ];

def ext_items($norms; $di; $posDefault; $ctx):
	([ range(0; ($norms | length)) as $p | ($norms[$p]) as $n |
		(if ($n.valid | not) then {ap:false, nir:$n.errorCode, rsn:$n.errorCode, eff:null}
		 elif ($n.extMark == "") then {ap:false, nir:"EXT_NO_IP_MARK", rsn:"EXT_NO_IP_MARK", eff:{mark:"", mode:$n.policy.mode, ports:$n.policy.ports, action:"none"}}
		 elif ($ctx.extCap | not) then {ap:false, nir:"EXT_CAPABILITY_UNAVAILABLE", rsn:"EXT_CAPABILITY_UNAVAILABLE", eff:{mark:$n.extMark, mode:$n.policy.mode, ports:$n.policy.ports, action:"none"}}
		 else {ap:true, nir:null, rsn:(if $n.policy.mode == 0 then "EXT_MODE0_RETURN" else "EXT_MARK_COMPILED" end),
			   eff:{mark:$n.extMark, mode:$n.policy.mode, ports:$n.policy.ports, action:$n.policy.action4}}
		 end) as $e
		| {id:$n.id, index:$n.index, position:$p, kind:"row", family:"4", label:(if $e.ap then "ext" else null end),
		   valid:$n.valid, applicable:$e.ap, raw:$n.raw, effective:$e.eff, source:("ss_acl_" + ($n.index | tostring)),
		   reason:$e.rsn, notEnteredReason:$e.nir, evidence:"predicted"}
	  ]) + [
		{ id:"default", index:null, position:$posDefault, kind:"default", family:"4", label:(if $ctx.extCap then "ext_default" else null end),
		  valid:true, applicable:$ctx.extCap, raw:$di.raw,
		  effective:{mark:"", mode:$di.policy.mode, ports:$di.policy.ports, action:(if $ctx.extCap then $di.policy.action4 else "none" end)},
		  source:"default:ext_policy", reason:(if $ctx.extCap then "EXT_DEFAULT_COMPILED" else "EXT_CAPABILITY_UNAVAILABLE" end),
		  notEnteredReason:(if $ctx.extCap then null else "EXT_CAPABILITY_UNAVAILABLE" end), evidence:"predicted" }
	  ];

def device_match4($n; $p):
	if $n.kind == "mac" then (($p.mac | length) > 0 and norm_mac($p.mac) == $n.mac)
	elif $n.kind == "ip_mac" then (($p.source4 == $n.ip) and (($p.mac | length) > 0) and norm_mac($p.mac) == $n.mac)
	else ip_in_source($p.source4; $n.ip) end;
def device_match6($n; $p):
	$n.kind == "mac" and (($p.mac | length) > 0) and norm_mac($p.mac) == $n.mac;

def dns_eval($p; $fam; $norms; $di; $ctx):
	{source4:$p.source4, source6:$p.source6, mac:$p.mac, family:$fam, dnsSource:$p.dnsSource} as $draw
	| if $p.entry != "lan" then
		{raw:$draw, effective:{action:"none", mode:null, matchBy:"none", aclIndex:null}, source:"dns_hijack", notEnteredReason:"ROUTER_DNS_NOT_LAN",
		 hijack:false, action:"none", reason:"ROUTER_DNS_SOURCE", evidence:"predicted"}
	  elif ($ctx.dnsHijack | not) then
		{raw:$draw, effective:{action:"none", mode:null, matchBy:"none", aclIndex:null}, source:"dns_hijack", notEnteredReason:"DNS_HIJACK_DISABLED",
		 hijack:false, action:"none", reason:"DNS_HIJACK_DISABLED", evidence:"predicted"}
	  elif ($fam == "6" and ($ctx.entry6 | not)) then
		{raw:$draw, effective:{action:"none", mode:null, matchBy:"none", aclIndex:null}, source:"dns_hijack", notEnteredReason:"ENTRY6_DISABLED",
		 hijack:false, action:"none", reason:"ENTRY6_DISABLED", evidence:"predicted"}
	  elif (($fam == "4" and $p.source4 == "") or ($fam == "6" and $p.mac == "")) then
		{raw:$draw, effective:{action:"unknown", mode:null, matchBy:"unknown", aclIndex:null}, source:"dns_hijack", notEnteredReason:"DEVICE_SOURCE_UNKNOWN",
		 hijack:null, action:"unknown", reason:"DEVICE_SOURCE_UNKNOWN", evidence:"unknown"}
	  else
		(reduce $norms[] as $n ({done:false, n:null};
			if .done then . elif ($n.valid | not) then .
			elif (if $fam == "4" then device_match4($n; $p) else device_match6($n; $p) end) then .done = true | .n = $n else . end)) as $m
		| (if $m.n != null then
			(if $m.n.policy.mode == 0 then
				{action:"return", mode:$m.n.policy.mode, matchBy:(if $m.n.kind == "mac" then "mac" else "ip" end), aclIndex:$m.n.index, hijack:false,
				 reason:"MODE_0_DNS_DIRECT", nir:"MODE_0_BYPASS", by:"mac_or_ip"}
			 else
				{action:"dnat", mode:$m.n.policy.mode, matchBy:(if $m.n.kind == "mac" then "mac" else "ip" end), aclIndex:$m.n.index, hijack:true,
				 reason:"ACL_DNS_DNAT", nir:null, by:"mac_or_ip"}
			 end) | . + {source:("ss_acl_" + ($m.n.index | tostring))}
		   else
			{action:"dnat", mode:$di.policy.mode, matchBy:"default", aclIndex:null, hijack:true, reason:"DEFAULT_DNS_DNAT", nir:null, by:"default", source:"default:dns_hijack"}
		   end) as $r
		| {raw:$draw, effective:{action:$r.action, mode:$r.mode, matchBy:$r.matchBy, aclIndex:$r.aclIndex}, source:$r.source,
		   notEnteredReason:$r.nir, hijack:$r.hijack, action:$r.action, reason:$r.reason, evidence:"predicted"}
	  end;

def eval_selected($sel; $isDef; $p; $fam; $priorValid; $ctx):
	(if $sel != null then $sel.id else "default" end) as $aid
	| (if $sel != null then ("row:ss_acl_" + ($sel.index | tostring)) else "default" end) as $src
	| (if $sel != null then $sel.policy else $ctx.defaultPolicy end) as $pl
	| (if $pl.mode == 0 then
		{entered:false, outcome:"not_entered", reason:"MODE_0_BYPASS", nir:"MODE_0_BYPASS", result:"not_entered", action:"direct", chain:"RETURN"}
	  elif (port_in_ports($p.port; $pl.ports) | not) then
		{entered:false, outcome:"not_entered", reason:"PORT_EXCLUDED", nir:"PORT_EXCLUDED", result:"not_entered", action:"none", chain:null}
	  elif ($p.transport == "udp" and ($ctx.mangleCap | not)) then
		{entered:false, outcome:"not_entered", reason:"MANGLE_UNAVAILABLE", nir:"MANGLE_UNAVAILABLE", result:"not_entered", action:"none", chain:null}
	  elif ($p.transport == "udp" and ($pl.udp | not)) then
		{entered:false, outcome:"not_entered", reason:"UDP_DISABLED", nir:"UDP_DISABLED", result:"not_entered", action:"direct", chain:"RETURN"}
	  elif $p.serviceMatched == false then
		{entered:true, outcome:"fallback", reason:"NO_SERVICE_MATCH", nir:null, result:"fallback", action:"proxy_chain", chain:(if $fam == "4" then $pl.action4 else $pl.action6 end)}
	  else
		(if $p.entry == "router" then {reason:"FIRST_MATCH", result:"ext_policy"}
		 elif $isDef then {reason:"DEFAULT_MATCH", result:"default"}
		 elif $priorValid then {reason:"NEXT_ACL", result:"next_acl"}
		 else {reason:"FIRST_MATCH", result:"first_match"} end) as $h
		| {entered:true, outcome:"entered", reason:$h.reason, nir:null, result:$h.result, action:"proxy_chain", chain:(if $fam == "4" then $pl.action4 else $pl.action6 end)}
	  end) as $ev
	| {effective:{mode:$pl.mode, modeSource:$pl.modeSource, ports:$pl.ports, udp:$pl.udp, blockQuic:$pl.blockQuic,
				  quicBlocked:($p.transport == "udp" and $p.port == 443 and $pl.blockQuic and $pl.mode != 0),
				  matchKind:(if $sel != null then $sel.kind else "default" end), mac:(if $sel != null then $sel.mac else "" end),
				  chain:$ev.chain, action:$ev.action, via:(if $p.entry == "router" then "SHADOWSOCKS_EXT" elif $isDef then "default" else "lan_row" end)},
	   source:$src, aclId:$aid, rowIndex:(if $sel != null then $sel.index else null end),
	   entered:$ev.entered, outcome:$ev.outcome, reason:$ev.reason, nir:$ev.nir, result:$ev.result};

def lan_decision_base($p; $fam; $norms; $di; $ctx):
	if ($fam == "6" and ($ctx.entry6 | not)) then
		{terminal:true, skipped:[], entered:false, outcome:"not_entered", reason:"ENTRY6_DISABLED", nir:"ENTRY6_DISABLED", result:"not_entered",
		 source:"none", aclId:null, rowIndex:null, effective:{mode:null, modeSource:"none", ports:null, udp:null, blockQuic:null, quicBlocked:false, matchKind:null, mac:"", chain:null, action:"none", via:"none"}, evidence:"predicted"}
	elif (($fam == "4" and $p.source4 == "") or ($fam == "6" and $p.mac == "")) then
		{terminal:true, skipped:[], entered:false, outcome:"unknown", reason:"DEVICE_SOURCE_UNKNOWN", nir:"DEVICE_SOURCE_UNKNOWN", result:"unknown",
		 source:"none", aclId:null, rowIndex:null, effective:{mode:null, modeSource:"none", ports:null, udp:null, blockQuic:null, quicBlocked:false, matchKind:null, mac:"", chain:null, action:"none", via:"none"}, evidence:"unknown"}
	else
		(reduce $norms[] as $n ({done:false, skipped:[], priorValid:false, n:null};
			if .done then .
			elif ($n.valid | not) then .skipped += [{index:$n.index, id:$n.id, reason:$n.errorCode}]
			elif (if $fam == "4" then device_match4($n; $p) else device_match6($n; $p) end) then .done = true | .n = $n
			else .priorValid = true | .skipped += [{index:$n.index, id:$n.id, reason:(if $fam == "6" and $n.not6 != null then $n.not6 else "SOURCE_NOT_MATCHED" end)}] end)) as $m
		| (eval_selected($m.n; ($m.n == null); $p; $fam; $m.priorValid; $ctx)) as $ev
		| {terminal:false, skipped:$m.skipped} + ($ev | del(.entered)) + {entered:$ev.entered, evidence:"predicted"}
	end;

def ext_decision_base($p; $fam; $norms; $di; $ctx):
	if ($fam != "4" or $p.transport != "tcp") then
		{terminal:true, skipped:[], entered:false, outcome:"not_entered", reason:"EXT_IPV4_TCP_ONLY", nir:"EXT_IPV4_TCP_ONLY", result:"not_entered",
		 source:"ext_policy", aclId:null, rowIndex:null, effective:{mode:null, modeSource:"none", ports:null, udp:null, blockQuic:null, quicBlocked:false, matchKind:null, mac:"", chain:null, action:"none", via:"SHADOWSOCKS_EXT"}, evidence:"predicted"}
	elif ($ctx.extCap | not) then
		{terminal:true, skipped:[], entered:false, outcome:"not_entered", reason:"EXT_ENTRY_UNAVAILABLE", nir:"EXT_ENTRY_UNAVAILABLE", result:"ext_policy",
		 source:"ext_policy", aclId:null, rowIndex:null, effective:{mode:null, modeSource:"none", ports:null, udp:null, blockQuic:null, quicBlocked:false, matchKind:null, mac:"", chain:null, action:"none", via:"SHADOWSOCKS_EXT"}, evidence:"predicted"}
	elif ($p.source4 == "") then
		{terminal:true, skipped:[], entered:false, outcome:"unknown", reason:"EXT_SOURCE_UNKNOWN", nir:"EXT_SOURCE_UNKNOWN", result:"ext_policy",
		 source:"ext_policy", aclId:null, rowIndex:null, effective:{mode:null, modeSource:"none", ports:null, udp:null, blockQuic:null, quicBlocked:false, matchKind:null, mac:"", chain:null, action:"none", via:"SHADOWSOCKS_EXT"}, evidence:"unknown"}
	else
		(reduce $norms[] as $n ({done:false, skipped:[], n:null};
			if .done then .
			elif ($n.valid | not) then .skipped += [{index:$n.index, id:$n.id, reason:$n.errorCode}]
			elif ($n.extMark == "") then .skipped += [{index:$n.index, id:$n.id, reason:"EXT_NO_IP_MARK"}]
			elif ip_in_source($p.source4; $n.extIp) then .done = true | .n = $n
			else .skipped += [{index:$n.index, id:$n.id, reason:"SOURCE_NOT_MATCHED"}] end)) as $m
		| (eval_selected($m.n; ($m.n == null); $p; "4"; false; $ctx)) as $ev
		| {terminal:false, skipped:$m.skipped} + ($ev | del(.entered)) + {entered:$ev.entered, outcome:(if $ev.outcome == "not_entered" then "not_entered" else "ext_policy" end), result:"ext_policy", evidence:"predicted"}
	end;

def decision_for($p; $fam; $norms; $di; $ctx):
	(if $p.entry == "router" then ext_decision_base($p; $fam; $norms; $di; $ctx) else lan_decision_base($p; $fam; $norms; $di; $ctx) end) as $b
	| (dns_eval($p; $fam; $norms; $di; $ctx)) as $dns
	| {probeId:$p.id, family:$fam, entry:$p.entry, raw:$p, effective:$b.effective, source:$b.source, aclId:$b.aclId, rowIndex:$b.rowIndex,
	   entered:$b.entered, outcome:$b.outcome, reason:$b.reason, notEnteredReason:$b.nir, result:$b.result, reasonCategory:$b.result,
	   evidence:$b.evidence, skipped:$b.skipped, dns:$dns};

def public_core($w):
	{acl4:$w.acl4, acl6:$w.acl6, hijack:$w.hijack, ext:$w.ext, storedRows:($w.norms | length), issues:$w.issues, decisions:$w.decisions};

def build_world($data; $rows; $cfg):
	{neighbors:$data.neighbors, udpCapable:$data.capabilities.udp, udpAll:$cfg.defaults.udpAll, blockQuicGlobal:$cfg.defaults.blockQuic} as $rctx
	| [ $rows[] as $r | row_norm($r; $rctx) ] as $norms
	| $data.capabilities.udp as $udpCap
	| {mainMode:$cfg.mainMode, udpCapable:$udpCap, neighbors:$data.neighbors, udpAll:$cfg.defaults.udpAll, blockQuicGlobal:$cfg.defaults.blockQuic,
	   entry6:$data.entry6, dnsHijack:(if $data.dnsHijack != null then $data.dnsHijack else (($data.kv // {}).ss_basic_dns_hijack // "1") == "1" end),
	   extCap:$data.capabilities.ext, mangleCap:$data.capabilities.mangle} as $ctx0
	| (default_info($norms; $cfg; $ctx0)) as $di
	| ($ctx0 + {defaultPolicy:$di.policy}) as $ctx
	| ([ range(0; ($norms | length)) as $p | acl_item($norms[$p]; $p; "4"; $data.entry6) ] + [default_acl_item($di; ($norms | length); "4"; $data.entry6)]) as $acl4
	| ([ range(0; ($norms | length)) as $p | acl_item($norms[$p]; $p; "6"; $data.entry6) ] + [default_acl_item($di; ($norms | length); "6"; $data.entry6)]) as $acl6
	| ([ $norms[] | select(.valid | not) | row_issue(.) ]) as $issues
	| {norms:$norms, cfg:$cfg, defInfo:$di, ctx:$ctx,
	   acl4:$acl4, acl6:$acl6, hijack:hijack_items($norms; $di; ($norms | length); $ctx), ext:ext_items($norms; $di; ($norms | length); $ctx),
	   issues:$issues, decisions:[ $data.probes[] as $p | ["4","6"][] as $fam | decision_for($p; $fam; $norms; $di; $ctx) ]};

def row_sig_map($rows): reduce $rows[] as $r ({}; .[($r.index | tostring)] = {id:$r.id, raw:$r.raw});

def apply_draft($rows; $cfg; $d):
	$d.draft as $dr
	| if $dr == null then {rows:$rows, cfg:$cfg}
	  elif $dr.op == "set_default" then {rows:$rows, cfg:($cfg + {defaults:$dr.defaults})}
	  elif $dr.op == "delete" then {rows:[ $rows[] | select(.index != $dr.index) ], cfg:$cfg}
	  else
		(if $dr.row.id != null then $dr.row.id else null end) as $reqId
		| ([ range(0; ($rows | length)) as $i | select($rows[$i].index == $dr.index) | $i ][0]) as $pos
		| (if $pos != null then
			($rows[$pos]) as $old
			| {index:$dr.index, id:(if $reqId != null then $reqId else $old.id end), raw:pick_raw($dr.row)}
		   else {index:$dr.index, id:(if $reqId != null then $reqId else ("acl_" + ($dr.index | tostring)) end), raw:pick_raw($dr.row)} end) as $nr
		| (if $pos != null then ($rows[0:$pos] + [$nr] + $rows[($pos + 1):])
		   else (if $dr.position != null then ($rows[0:$dr.position] + [$nr] + $rows[$dr.position:]) else ($rows + [$nr]) end)
		   end) as $nrows
		| {rows:$nrows, cfg:$cfg}
	  end;

def row_order_error($d):
	($d.rowOrder) as $ro
	| if $ro == null then null
	  elif ($d.kv == null) then "data.rowOrder"
	  elif (($ro | type) != "array" or ($ro | length) > 256 or any($ro[]; (type != "number" or floor != . or . < 1 or . > 999999999))) then "data.rowOrder"
	  elif (($ro | length) != ($ro | unique | length)) then "data.rowOrder"
	  elif ($d.kv != null and (($ro | sort) != kv_row_indexes($d.kv))) then "data.rowOrder"
	  else null end;

def rows_unique_error($rows):
	([$rows[].index]) as $ix | ([$rows[].id]) as $ids
	| if (($ix | length) != ($ix | unique | length)) then "DUPLICATE_ACL_INDEX"
	  elif (($ids | length) != ($ids | unique | length)) then "DUPLICATE_ACL_ID"
	  else null end;

def acl_change($scope; $b; $a):
	if $b == null or $a == null then {scope:$scope, changed:true, expanded:false, unknown:true, fields:[]}
	else
		(($b.effective.ports != null and (valid_port_spec($b.effective.ports) | not)) or ($a.effective.ports != null and (valid_port_spec($a.effective.ports) | not))) as $badPorts
		| (($b.evidence == "unknown") or ($a.evidence == "unknown") or $badPorts) as $unk
		| (["mode","ports","udp","blockQuic","entered"] | map(select((if . == "mode" then ($b.effective.mode != $a.effective.mode)
			elif . == "ports" then ($b.effective.ports != $a.effective.ports)
			elif . == "udp" then ($b.effective.udp != $a.effective.udp)
			elif . == "blockQuic" then ($b.effective.blockQuic != $a.effective.blockQuic)
			else ($b.entered != $a.entered) end)))) as $fields
		| (if $unk then false
		   else ((($b.effective.mode == 0) != ($a.effective.mode == 0))
			 or ($b.effective.udp == false and $a.effective.udp == true)
			 or ($b.effective.blockQuic == true and $a.effective.blockQuic == false)
			 or ($b.entered == false and $a.entered == true)
			 or (if $b.effective.ports != $a.effective.ports then
				(if $a.effective.ports == "all" and $b.effective.ports != "all" then true
				 elif $b.effective.ports == "all" or $a.effective.ports == null or $b.effective.ports == null then false
				 elif (valid_port_spec($b.effective.ports) | not) or (valid_port_spec($a.effective.ports) | not) then false
				 else ($b.effective.ports | split(",") | map(tonumber)) as $ba | ($a.effective.ports | split(",") | map(tonumber)) as $aa
					| ([$aa[] | select(. as $x | ($ba | index($x)) == null)] | length) > 0 end)
			   else false end)) end) as $exp
		| {scope:$scope, changed:($unk or (($fields | length) > 0)), expanded:$exp, unknown:$unk, fields:$fields}
	end;

def dns_change($scope; $b; $a):
	if $b == null or $a == null then {scope:$scope, changed:true, expanded:false, unknown:true, fields:[], queryType:(if $scope == "dns6" then "AAAA" else "A" end)}
	else
		(($b.evidence == "unknown") or ($a.evidence == "unknown")) as $unk
		| (["action","hijack","matchBy"] | map(select(if . == "action" then ($b.action != $a.action)
			elif . == "hijack" then ($b.hijack != $a.hijack)
			else ($b.effective.matchBy != $a.effective.matchBy) end))) as $fields
		| (($b.hijack == false and $a.hijack == true) or ($b.effective.matchBy == "ip" and $a.effective.matchBy == "mac")) as $dexp
		| {scope:$scope, changed:($unk or (($fields | length) > 0)), expanded:(($unk | not) and $dexp), unknown:$unk, fields:$fields,
		   queryType:(if $scope == "dns6" then "AAAA" else "A" end)}
	end;

def find_dec($core; $pid; $fam): ([ $core.decisions[] | select(.probeId == $pid and .family == $fam) ][0] // null);
def model_fault($code; $path): {__fault:{code:$code, path:$path, retry:"preview"}};

def compute_acl_normalize:
	if (type != "object") then model_fault("INVALID_REQUEST"; "data")
	else . as $d
	| (row_order_error($d)) as $roe
	| if $roe != null then model_fault("INVALID_REQUEST"; $roe)
	else (extract_rows($d)) as $rows0
	| (rows_unique_error($rows0)) as $baseUniqueErr
	| if $baseUniqueErr != null then model_fault("INVALID_REQUEST"; "data.rows")
	else
		build_cfg($d) as $cfg0
	| (build_world($d; $rows0; $cfg0)) as $bw
	| (apply_draft($rows0; $cfg0; $d)) as $ap0
	| (rows_unique_error($ap0.rows)) as $integrityErr
	| (if $integrityErr != null then {rows:$rows0, cfg:$cfg0} else $ap0 end) as $ap
	| (build_world($d; $ap.rows; $ap.cfg)) as $cw
	| (row_sig_map($rows0)) as $m0
	| (row_sig_map($ap.rows)) as $m1
	| ((($m0 | keys) + ($m1 | keys)) | unique | map(tonumber) | sort
		| map(select(. as $i | ($m0[($i | tostring)] // null) != ($m1[($i | tostring)] // null)))) as $changedIdx
	| ([ $d.previewTargets[] as $pid
		| (find_dec(public_core($bw); $pid; "4")) as $b4
		| (find_dec(public_core($bw); $pid; "6")) as $b6
		| (find_dec(public_core($cw); $pid; "4")) as $a4
		| (find_dec(public_core($cw); $pid; "6")) as $a6
		| (($b4 != null) and ($b6 != null) and ($a4 != null) and ($a6 != null)) as $found
		| (if $found then
			[acl_change("acl4"; $b4; $a4), acl_change("acl6"; $b6; $a6), dns_change("dns4"; $b4.dns; $a4.dns), dns_change("dns6"; $b6.dns; $a6.dns)]
		   else [] end) as $chs
		| {target:$pid, found:$found,
		   before:(if $found then {family4:$b4, family6:$b6} else null end),
		   after:(if $found then {family4:$a4, family6:$a6} else null end),
		   changes:$chs}
	  ]) as $subjects
	| ([ $subjects[].changes[] ]) as $allChanges
	| ((any($subjects[]; (.found | not))) or (any($allChanges[]; .unknown))) as $unknown
	| (($unknown | not) and (any($allChanges[]; .expanded))) as $scopeExp
	| ($cfg0.defaults != $ap.cfg.defaults) as $defChanged
	| ((($changedIdx | length) > 0) or $defChanged) as $draftChanged
	| (any($allChanges[]; .changed)) as $scopeChanged
	| (($bw.defInfo.validCount == 0 and $cw.defInfo.validCount > 0) or ($bw.defInfo.validCount == 1 and $cw.defInfo.validCount == 0)) as $gate
	| (if ($d.draft | type) == "object" and $d.draft.op == "upsert" then
		([ $cw.norms[] | select(.index == $d.draft.index and (.valid | not)) | .errorCode ][0] // null)
	   else null end) as $candRowErr
	| ($integrityErr // $candRowErr) as $candErr
	| (if ($d.draft | type) == "object" and $candErr != null then
		{allowed:false, reason:$candErr, confirmRequired:false}
	  elif ($d.draft | type) == "object" and $gate and $draftChanged and $unknown then
		{allowed:false, reason:"IMPACT_UNKNOWN", confirmRequired:false}
	  elif ($d.draft | type) == "object" and $gate and $draftChanged and $scopeExp then
		(if $d.draft.confirm then {allowed:true, reason:"IMPACT_EXPANDED_CONFIRMED", confirmRequired:false}
		 else {allowed:false, reason:"IMPACT_EXPANDED", confirmRequired:true} end)
	  elif ($d.draft | type) == "object" and $draftChanged then
		{allowed:true, reason:"NO_IMPACT_EXPANSION", confirmRequired:false}
	  elif ($d.draft | type) == "object" then
		{allowed:true, reason:"UNCHANGED", confirmRequired:false}
	  else {allowed:true, reason:"NO_DRAFT", confirmRequired:false}
	  end) as $pa
	| ($pa.allowed | not) as $isCancel
	| (if (($changedIdx | length) == 0) then true
	   elif $d.draft != null and $d.draft.op != "set_default" then all($changedIdx[]; . == $d.draft.index)
	   else false end) as $otherRowsOk
	| {
		preview:{
			changed:$scopeChanged, draftChanged:$draftChanged, changedIndexes:$changedIdx, defaultChanged:$defChanged,
			otherRowsUnchanged:$otherRowsOk, scopeGateApplicable:$gate,
			candidateError:$candErr, scopeExpanded:$scopeExp, unknown:$unknown,
			allowed:$pa.allowed, reason:$pa.reason, cancelReason:(if $isCancel then $pa.reason else null end),
			confirmRequired:$pa.confirmRequired, subjects:$subjects, candidateRows:[ $ap.rows[] | (.raw + {index:.index, id:.id}) ], candidateDefaults:$ap.cfg.defaults,
			writes:0, hypotheticalOnly:true, applied:false
		}
	  } as $pvWrap
	| (public_core($bw)) as $before
	| (public_core($cw)) as $after
	| ($pvWrap.preview.allowed) as $allowed
	| ($pvWrap.preview.reason) as $reason
	| {acl4:$before.acl4, acl6:$before.acl6, hijack:$before.hijack, ext:$before.ext,
	   storedRows:$before.storedRows, issues:$before.issues, decisions:$before.decisions,
	   allowed:$allowed, changed:$scopeChanged, reason:$reason, before:$before, after:$after,
	   preview:$pvWrap.preview, defaultRow:$before.acl4[-1], snapshotId:$d.snapshotId, schema:$d.schema, view:$d.view, evidence:"predicted"}
	end
	end
	end;
'

fss4_acl_fault_envelope() {
	local jq_bin="$1" code="$2" path="$3" retry="$4"
	"${jq_bin}" -cn --arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
		'{v:1, method:"acl.normalize", kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null, expected:null, observed:null}}'
}

fss4_acl_validate_request() {
	local jq_bin="$1" raw_file="$2" out="$3" dup_json prog_file
	prog_file="${out}.jq"
	dup_json=$("${jq_bin}" --stream -n "${FSS4_ACL_DUPKEY_JQ}" "${raw_file}" 2>/dev/null) || return 1
	case "${dup_json}" in true|false) ;; *) return 1 ;; esac
	printf '%s\nif %s then {__fault:{code:"INVALID_REQUEST", path:"request", retry:"preview"}} elif (length != 1 or (.[0] | type) != "object") then {__fault:{code:"INVALID_REQUEST", path:"request", retry:"preview"}} else (.[0]) as $r | if ($r | exact_keys(["v","method","kind","data"]) | not) then {__fault:{code:"INVALID_REQUEST", path:"request", retry:"preview"}} elif (($r.v | type) != "number" or $r.v != 1) then {__fault:{code:"INVALID_REQUEST", path:"v", retry:"preview"}} elif $r.method != "acl.normalize" then {__fault:{code:"INVALID_REQUEST", path:"method", retry:"preview"}} elif $r.kind != "request" then {__fault:{code:"INVALID_REQUEST", path:"kind", retry:"preview"}} else ($r.data | check_request_data(false)) end end\n' \
		"${FSS4_ACL_PURE_JQ}" "${dup_json}" > "${prog_file}" 2>/dev/null || return 1
	"${jq_bin}" -s -f "${prog_file}" "${raw_file}" > "${out}" 2>/dev/null || return 1
	rm -f "${prog_file}" 2>/dev/null || true
	return 0
}

# Read-only DBus list collector. Used only by strict entry when request kv and rows are both null.
fss4_acl_collect_kv() {
	local dir="$1" jq_bin="$2" prefix f line key value rest field idx k
	local keys="ss_acl_default_mode ss_acl_default_mode_format ss_acl_default_udp ss_acl_default_quic ss_acl_default_ports ss_basic_mode ss_basic_udpall ss_basic_block_quic ss_basic_dns_hijack"
	mkdir -p "${dir}" || return 1
	: > "${dir}/kv.nul" || return 1
	for prefix in ss_acl_ ${keys}; do
		f="${dir}/list_${prefix}.txt"
		dbus list "${prefix}" > "${f}" 2>/dev/null || return 1
		while IFS= read -r line || [ -n "${line}" ]; do
			case "${line}" in *=*) ;; *) continue ;; esac
			key=${line%%=*}
			value=${line#*=}
			if [ "${key}" != "${prefix}" ] && [ "${prefix}" != "ss_acl_" ]; then
				continue
			fi
			case "${key}" in
			ss_acl_default_mode|ss_acl_default_mode_format|ss_acl_default_udp|ss_acl_default_quic|ss_acl_default_ports) ;;
			ss_acl_*)
				rest=${key#ss_acl_}
				field=${rest%%_*}
				idx=${rest##*_}
				case "${field}" in match|ip|mac|name|mode|port|udp|quic) ;; *) continue ;; esac
				case "${idx}" in ""|*[!0-9]*|0*) continue ;; esac
				[ "${#idx}" -le 9 ] || continue
				;;
			ss_basic_mode|ss_basic_udpall|ss_basic_block_quic|ss_basic_dns_hijack) ;;
			*) continue ;;
			esac
			printf '%s\0%s\0' "${key}" "${value}" >> "${dir}/kv.nul" || return 1
		done < "${f}"
	done
	"${jq_bin}" -Rs '
		split("\u0000") as $a
		| reduce range(0; ($a | length); 2) as $i ({};
			($a[$i] // "") as $k
			| if $k == "" or ($i + 1) >= ($a | length) then . else . + {($k): ($a[$i + 1] // "")} end
		)
	' -S -c "${dir}/kv.nul" 2>/dev/null
}

fss4_acl_pure() (
	local filter="$1" input="${2:-}" jq_bin prog
	jq_bin="$(fss4_acl_pick_jq)" || return 1
	prog="$(printf '%s\n%s\n' "${FSS4_ACL_PURE_JQ}" "${filter}")" || return 1
	if [ -n "${input}" ]; then
		"${jq_bin}" -c "${prog}" "${input}"
	else
		"${jq_bin}" -c "${prog}"
	fi
)

# Test-only model-input dump. Disabled unless FSS4_TEST_MODE=1; never clobbers and never follows symlinks/traversal.
fss4_acl_write_test_model() {
	fss4_write_test_model "$1" "$2"
}

fss4_acl_normalize() (
	umask 077
	local jq_bin work fault_path raw_sorted1 raw_sorted2
	jq_bin="$(fss4_acl_pick_jq)" || {
		printf '%s\n' '{"v":1,"method":"acl.normalize","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	}
	work="$(fss4_mktemp_dir "fss4-acl")" || {
		fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cat > "${work}/req.raw" 2>/dev/null || {
		fss4_acl_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	}
	if ! fss4_acl_validate_request "${jq_bin}" "${work}/req.raw" "${work}/req.valid.json"; then
		fss4_acl_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.valid.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path' "${work}/req.valid.json" 2>/dev/null || printf 'request')"
		case "${fault_path}" in *[!A-Za-z0-9_.:-]*) fault_path="data" ;; esac
		fss4_acl_fault_envelope "${jq_bin}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi

	"${jq_bin}" -c '.data' "${work}/req.valid.json" > "${work}/data_in.json" 2>/dev/null || {
		fss4_acl_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data" "preview"
		return 0
	}
	if "${jq_bin}" -e '(.kv == null and .rows == null)' "${work}/data_in.json" >/dev/null 2>&1; then
		mkdir -p "${work}/p1" "${work}/p2" 2>/dev/null || {
			fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
			return 0
		}
		fss4_acl_collect_kv "${work}/p1" "${jq_bin}" > "${work}/p1/kv.json" || {
			fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
			return 0
		}
		"${jq_bin}" -c -n --slurpfile d "${work}/data_in.json" --slurpfile kv "${work}/p1/kv.json" \
			'$d[0] + {kv:$kv[0], rows:null}' > "${work}/model_in.json" 2>/dev/null || {
			fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelInput" "preview"
			return 0
		}
	else
		cat "${work}/data_in.json" > "${work}/model_in.json" 2>/dev/null || {
			fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelInput" "preview"
			return 0
		}
	fi

	printf '%s\ncompute_acl_normalize\n' "${FSS4_ACL_PURE_JQ}" > "${work}/model.jq"
	"${jq_bin}" -c -f "${work}/model.jq" "${work}/model_in.json" > "${work}/model_out.json" 2>/dev/null || {
		fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelExec" "preview"
		return 0
	}
	if "${jq_bin}" -e 'has("__fault")' "${work}/model_out.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path // "data"' "${work}/model_out.json" 2>/dev/null || printf 'data')"
		fss4_acl_fault_envelope "${jq_bin}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi

	if [ -f "${work}/p1/kv.json" ]; then
		fss4_acl_collect_kv "${work}/p2" "${jq_bin}" > "${work}/p2/kv.json" || {
			fss4_acl_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
			return 0
		}
		raw_sorted1="$("${jq_bin}" -cS . "${work}/p1/kv.json" 2>/dev/null)"
		raw_sorted2="$("${jq_bin}" -cS . "${work}/p2/kv.json" 2>/dev/null)"
		if [ "${raw_sorted1}" != "${raw_sorted2}" ]; then
			fss4_acl_fault_envelope "${jq_bin}" "CONFLICT" "epoch" "preview"
			return 0
		fi
	fi

	if [ "${FSS4_TEST_MODE:-}" = "1" ]; then
		fss4_acl_write_test_model "${work}/model_in.json" "${FSS4_ACL_MODEL_OUT:-}"
	fi
	"${jq_bin}" -c '{v:1, method:"acl.normalize", kind:"response", data:.}' "${work}/model_out.json" 2>/dev/null
	return 0
)

if [ "${0##*/}" = "ss_fss4_acl.sh" ]; then
	if [ "$#" -gt 1 ]; then
		fss4_acl_fault_envelope "$(fss4_acl_pick_jq 2>/dev/null || printf jq)" "INVALID_REQUEST" "request" "preview" 2>/dev/null || true
		exit 0
	fi
	case "${1:-acl.normalize}" in
	acl.normalize) fss4_acl_normalize ;;
	*)
		fss4_acl_fault_envelope "$(fss4_acl_pick_jq 2>/dev/null || printf jq)" "INVALID_REQUEST" "method" "preview" 2>/dev/null || true
		;;
	esac
fi