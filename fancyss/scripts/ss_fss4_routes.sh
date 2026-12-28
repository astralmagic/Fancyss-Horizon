#!/bin/sh

# Fancyss Horizon 4.0 read-only route/DNS decision table compiler and tracer (#108 PR 2).
# Strict entry: printf '%s' "$req" | sh ss_fss4_routes.sh routes.compile|routes.trace
# Sourced pure model: . ss_fss4_routes.sh && fss4_routes_pure 'compute_routes_compile' model.json
# Snapshot handle lookup is read-only from FSS4_ROUTES_SNAPSHOT_FILE / FSS4_MOCK_STORE_FILE
# (keys .snapshots[id] or .routeSnapshots[id], or the root object itself when snapshotId matches).
# Compile returns stdout/memory only by default. It atomically writes candidate tables into
# FSS4_ROUTES_TABLE_DIR only when the caller explicitly sets that directory for later trace.
# Blocked compile (tableId null) never writes candidate tables and leaves existing tables intact.
# Never calls dbus, service, firewall, xray, DNS clients, probes, or process-global config vars.

FSS4_ROUTES_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_ROUTES_SCRIPT_DIR="${0%/*}" ;;
esac
FSS4_ROUTES_ARG1_DIR=""
case "${1:-}" in
*/*) FSS4_ROUTES_ARG1_DIR="${1%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_rt_common_cand in \
		"${FSS4_COMMON_SH:-}" \
		"${FSS4_ROUTES_SCRIPT_DIR:+${FSS4_ROUTES_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"${FSS4_ROUTES_ARG1_DIR:+${FSS4_ROUTES_ARG1_DIR}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" \
		"fancyss/scripts/ss_fss4_common.sh" \
		"/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_rt_common_cand}" ] && [ -f "${fss4_rt_common_cand}" ]; then
			. "${fss4_rt_common_cand}"
			break
		fi
	done
	unset fss4_rt_common_cand
fi

for fss4_rt_dep in \
	"${FSS4_SNAPSHOT_SH:-}:${FSS4_ROUTES_SCRIPT_DIR:+${FSS4_ROUTES_SCRIPT_DIR}/ss_fss4_snapshot.sh}:${FSS4_ROUTES_ARG1_DIR:+${FSS4_ROUTES_ARG1_DIR}/ss_fss4_snapshot.sh}:./ss_fss4_snapshot.sh:fancyss/scripts/ss_fss4_snapshot.sh:/koolshare/scripts/ss_fss4_snapshot.sh" \
	"${FSS4_ACL_SH:-}:${FSS4_ROUTES_SCRIPT_DIR:+${FSS4_ROUTES_SCRIPT_DIR}/ss_fss4_acl.sh}:${FSS4_ROUTES_ARG1_DIR:+${FSS4_ROUTES_ARG1_DIR}/ss_fss4_acl.sh}:./ss_fss4_acl.sh:fancyss/scripts/ss_fss4_acl.sh:/koolshare/scripts/ss_fss4_acl.sh" \
	"${FSS4_REFS_SH:-}:${FSS4_ROUTES_SCRIPT_DIR:+${FSS4_ROUTES_SCRIPT_DIR}/ss_fss4_refs.sh}:${FSS4_ROUTES_ARG1_DIR:+${FSS4_ROUTES_ARG1_DIR}/ss_fss4_refs.sh}:./ss_fss4_refs.sh:fancyss/scripts/ss_fss4_refs.sh:/koolshare/scripts/ss_fss4_refs.sh"; do
	IFS=:
	for fss4_rt_cand in $fss4_rt_dep; do
		if [ -n "${fss4_rt_cand}" ] && [ -f "${fss4_rt_cand}" ]; then
			. "${fss4_rt_cand}"
			break
		fi
	done
	IFS=' 	
'
done
unset FSS4_ROUTES_ARG1_DIR fss4_rt_dep fss4_rt_cand



FSS4_ROUTES_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def is_lbl: (type == "string") and (test("^[A-Za-z0-9._:-]{1,64}$")) and (. != ".") and (. != "..");
def exact_keys($ks): (type == "object") and ((keys | sort) == ($ks | sort));
def clean_str($s; $max): ($s | type) == "string" and ($s | length) <= $max and all($s | explode[]; . >= 32);
def valid_ipv4_host($s):
	if ($s | type) != "string" then false
	else ($s | split(".")) as $p
		| ($p | length) == 4 and all($p[]; test("^(0|[1-9][0-9]{0,2})$") and ((tonumber) <= 255))
	end;
def valid_ipv6($s):
	if ($s | type) != "string" or ($s | length) == 0 or ($s | test("^[0-9A-Fa-f:]+$") | not) or ($s | contains(":::")) then false
	else ($s | split("::")) as $d
		| if ($d | length) == 1 then ($s | split(":")) as $g | ($g | length) == 8 and all($g[]; test("^[0-9A-Fa-f]{1,4}$"))
		  elif ($d | length) == 2 then
			(if $d[0] == "" then [] else ($d[0] | split(":")) end) as $l
			| (if $d[1] == "" then [] else ($d[1] | split(":")) end) as $r
			| (($l | length) + ($r | length)) < 8 and all($l[]; test("^[0-9A-Fa-f]{1,4}$")) and all($r[]; test("^[0-9A-Fa-f]{1,4}$"))
		  else false end
	end;
def valid_epoch:
	exact_keys(["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"])
	and clean_str(.bootId; 128) and clean_str(.resourceDigest; 128) and clean_str(.capabilityDigest; 128)
	and (.wanEpoch | is_uint) and (.runEpoch | is_uint) and (.savedRevision | is_uint)
	and (.loadedRevision == null or (.loadedRevision | is_uint));
def fault($p): {__fault:{code:"INVALID_REQUEST", path:$p, retry:"preview"}};

if $dupKeys then fault("request")
elif (type != "array" or length != 1 or (.[0] | type) != "object") then fault("request")
else
	(.[0]) as $r
	| if ($r | exact_keys(["v","method","kind","data"]) | not) then fault("request")
	  elif (($r.v | type) != "number" or $r.v != 1) then fault("v")
	  elif ($r.method != $method) then fault("method")
	  elif ($r.kind != "request") then fault("kind")
	  elif ($method == "routes.compile") then
		if ($r.data | exact_keys(["snapshotId","epoch","view","resolver","nodeV4Only","entry6","policy6"]) | not) then fault("data")
		else ($r.data) as $d
			| if ($d.snapshotId | is_id | not) then fault("data.snapshotId")
			  elif ($d.epoch | valid_epoch | not) then fault("data.epoch")
			  elif (["saved","loaded","draft"] | index($d.view)) == null then fault("data.view")
			  elif (["china","smart"] | index($d.resolver)) == null then fault("data.resolver")
			  elif ($d.nodeV4Only | type) != "boolean" then fault("data.nodeV4Only")
			  elif ($d.entry6 | type) != "boolean" then fault("data.entry6")
			  elif (["override","fallback"] | index($d.policy6)) == null then fault("data.policy6")
			  else {data:$d} end
		end
	  else
		if ($r.data | exact_keys(["tableId","epoch","device"]) | not) then fault("data")
		else ($r.data) as $d | ($d.device) as $dev
			| if ($d.tableId | is_id | not) then fault("data.tableId")
			  elif ($d.epoch | valid_epoch | not) then fault("data.epoch")
			  elif ($dev | exact_keys(["entry","source4","mac","family","transport","port","domain","address","dnsSource"]) | not) then fault("data.device")
			  elif ($dev.entry | is_lbl | not) then fault("data.device.entry")
			  elif (($dev.source4 | type) != "string" or ($dev.source4 != "" and (valid_ipv4_host($dev.source4) | not))) then fault("data.device.source4")
			  elif (($dev.mac | type) != "string" or ($dev.mac != "" and ($dev.mac | test("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$") | not))) then fault("data.device.mac")
			  elif ($dev.family != "4" and $dev.family != "6") then fault("data.device.family")
			  elif ($dev.transport != "tcp" and $dev.transport != "udp") then fault("data.device.transport")
			  elif (($dev.port | type) != "number" or ($dev.port | floor) != $dev.port or $dev.port < 1 or $dev.port > 65535) then fault("data.device.port")
			  elif ($dev.domain != null and (clean_str($dev.domain; 253) | not or ($dev.domain | length) == 0)) then fault("data.device.domain")
			  elif ($dev.address != null and ((valid_ipv4_host($dev.address) | not) and (valid_ipv6($dev.address) | not))) then fault("data.device.address")
			  elif (($dev.domain == null or $dev.domain == "") and ($dev.address == null or $dev.address == "")) then fault("data.device.domain")
			  elif (clean_str($dev.dnsSource; 64) | not) then fault("data.device.dnsSource")
			  else {data:$d} end
		end
	  end
	end
'

FSS4_ROUTES_PURE_JQ='
def rt_uniq: reduce .[] as $x ([]; if index($x) == null then . + [$x] else . end);
def rt_is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def rt_safe_tok: tostring | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64];
def rt_hex8($n): [range(0;8) as $i | ((($n / pow(2; 4*(7-$i))) | floor) % 16) as $x | ("0123456789abcdef")[$x:($x+1)]] | join("");
def rt_lane($seed; $mul; $s): reduce ($s | explode)[] as $b ($seed; ((. * $mul) + $b) % 4294967296);
def rt_hash32($s):
	(rt_lane(2166136261; 65599; $s)) as $a
	| (rt_lane(2246822519; 65521; $s)) as $b
	| (rt_lane(3266489917; 65593; $s)) as $c
	| (rt_lane(668265263; 65537; $s)) as $d
	| rt_hex8($a) + rt_hex8($b) + rt_hex8($c) + rt_hex8($d);
def rt_canon:
	if type == "object" then . as $o | "{" + ([$o | keys[] | . as $k | (($k | tojson) + ":" + (($o | getpath([$k])) | rt_canon))] | join(",")) + "}"
	elif type == "array" then "[" + ([.[] | rt_canon] | join(",")) + "]"
	else tojson end;
def rt_digest($v): rt_hash32(($v | rt_canon));
def rt_issue($code; $path; $retry; $exp; $obs):
	{code:$code, path:($path | tostring | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]),
	 retry:(if $retry == "repair" then "repair" else "preview" end), writes:0, requestId:null,
	 expected:(if $exp == null or (($exp | type) == "number") or (($exp | type) == "boolean") then $exp else ($exp | tostring | gsub("[\r\n]"; " ") | .[0:64]) end),
	 observed:(if $obs == null or (($obs | type) == "number") or (($obs | type) == "boolean") then $obs else ($obs | tostring | gsub("[\r\n]"; " ") | .[0:64]) end)};
def rt_block_issue($code; $path): rt_issue($code; $path; "repair"; null; null);

def rt_norm_dom($s):
	if ($s | type) != "string" then ""
	else ($s | ascii_downcase | gsub("^[ \t]+|[ \t]+$"; "") | sub("\\.+$"; "") | sub("^\\*\\."; "") | sub("^domain:"; "") | sub("^full:"; "")) as $d
		| if ($d | length) >= 1 and ($d | length) <= 253 and ($d | test("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")) and ($d | contains("..") | not) then $d else "" end
	end;
def rt_dom_match($pat; $q):
	rt_norm_dom($pat) as $p | rt_norm_dom($q) as $qq
	| if $p == "" or $qq == "" then false else ($qq == $p or ($qq | endswith("." + $p))) end;

def rt_hexnum($g): reduce ($g | explode)[] as $c (0; (. * 16) + ((("0123456789abcdef") | index([$c] | implode)) // 0));
def rt_v6_groups($s):
	if ($s | type) != "string" or (valid_ipv6($s) | not) then null
	else ($s | ascii_downcase | split("::")) as $d
		| (if $d[0] == "" then [] else ($d[0] | split(":")) end) as $l
		| (if ($d | length) == 1 then [] elif $d[1] == "" then [] else ($d[1] | split(":")) end) as $r
		| if ($d | length) == 1 then [$l[] | rt_hexnum(.)]
		  else
			[$l[] | rt_hexnum(.)] as $lg
			| [$r[] | rt_hexnum(.)] as $rg
			| $lg + [range(0; 8 - (($lg | length) + ($rg | length))) | 0] + $rg
		  end
	end;
def rt_ip4_int($s): ($s | split(".") | map(tonumber)) as $o | ($o[0]*16777216 + $o[1]*65536 + $o[2]*256 + $o[3]);
def rt_ip_in_cidr($addr; $cidr):
	if ($cidr | type) != "string" or ($addr | type) != "string" then false
	else ($cidr | split("/")) as $sp
		| if (valid_ipv4_host($addr) and valid_ipv4_host($sp[0]) and (($sp | length) == 1 or (($sp | length) == 2 and ($sp[1] | test("^(0|[1-9][0-9]{0,2})$")) and (($sp[1] | tonumber) <= 32)))) then
			(if ($sp | length) == 2 then ($sp[1] | tonumber) else 32 end) as $pf
			| (pow(2; 32 - $pf)) as $blk
			| ((rt_ip4_int($addr) / $blk | floor) == (rt_ip4_int($sp[0]) / $blk | floor))
		  elif (valid_ipv6($addr) and valid_ipv6($sp[0]) and (($sp | length) == 1 or (($sp | length) == 2 and ($sp[1] | test("^(0|[1-9][0-9]{0,3})$")) and (($sp[1] | tonumber) <= 128)))) then
			(if ($sp | length) == 2 then ($sp[1] | tonumber) else 128 end) as $pf
			| (rt_v6_groups($addr)) as $ag | (rt_v6_groups($sp[0])) as $cg
			| if $ag == null or $cg == null then false
			  else ([range(0; 8) as $i | ($pf - 16*$i) as $rem | select($rem > 0) | {i:$i, r:(if $rem >= 16 then 16 else $rem end)}]) as $gs
			  | all($gs[]; (($ag[.i] / pow(2; 16 - .r)) | floor) == (($cg[.i] / pow(2; 16 - .r)) | floor))
			  end
		  else false end
	end;
def rt_addr_in_ips($addr; $ips):
	if ($addr | type) != "string" or $addr == "" then false
	else any(($ips // [])[]?; rt_ip_in_cidr($addr; .)) end;

def rt_port_in_spec($p; $spec):
	if $spec == null or $spec == "" or $spec == "all" then true
	elif ($spec | type) == "number" then ($spec == $p)
	elif ($spec | type) == "array" then any($spec[]?; rt_port_in_spec($p; .))
	elif ($spec | type) == "string" then
		any(($spec | split(","))[]?;
			gsub("^[ \t]+|[ \t]+$"; "") as $t
			| if ($t | test("^[0-9]{1,5}$")) then (($t | tonumber) == $p)
			  elif ($t | test("^[0-9]{1,5}-[0-9]{1,5}$")) then (($t | split("-") | map(tonumber))) as $ab | ($ab[0] <= $p and $p <= $ab[1])
			  else false end)
	else false end;

def node_lookup_decision($i):
	def num($d): if type == "number" then . elif type == "string" then (try tonumber catch $d) else $d end;
	($i // {}) as $x
	| (($x.nodeV4Only == true) or ($x.nodeV4Only == "1")) as $v4
	| (($x.nodeA // $x.landingA // 0) | num(0)) as $na
	| (($x.nodeAAAA // 0) | num(0)) as $na6
	| (($x.dialerA // $x.landingA // 1) | num(0)) as $da
	| ($x.wan6 | if . == false or . == "0" then false else true end) as $wan6
	| ([ ($x.business6 // [])[]? | if . == "reject" then "filter" else "keep" end ]) as $bizAAAA
	| if $v4 and $na == 0 and $na6 > 0 then
		{code:"NO_NODE_A", silentDirect:false, dropAllAAAA:false, unavailable:true, server:"unavailable",
		 routeToDirect:false, preferredFamily:"none", query:"A", reuseAAAA:false, path:"NO_NODE_A",
		 businessAAAA:$bizAAAA, businessIPv6Changed:false}
	  elif $v4 then
		(($na > 0) and (($x.dialerA == null) or ($da > 0))) as $pathOk
		| {code:(if $pathOk then null else "NO_NODE_A" end), silentDirect:false, dropAllAAAA:false,
		   unavailable:($pathOk | not), server:(if $na > 0 then "A" else "unavailable" end),
		   routeToDirect:false, preferredFamily:(if $na > 0 then "A" else "none" end),
		   query:"A", reuseAAAA:false,
		   path:(if $pathOk then "ok" else "NO_NODE_A" end),
		   dialer:{reuseAAAA:false, query:"A", cacheDropped:($x.dialerCache == "AAAA"), ok:(($x.dialerA == null) or ($da > 0))},
		   businessAAAA:$bizAAAA, businessIPv6Changed:false}
	  else
		(($na > 0) or (($na6 > 0) and $wan6)) as $pathOk
		| {code:(if $pathOk then null else "NO_NODE_A" end), silentDirect:false, dropAllAAAA:false,
		   unavailable:($pathOk | not), server:(if $na > 0 then "A" elif $na6 > 0 then "AAAA" else "unavailable" end),
		   routeToDirect:false, preferredFamily:(if $na > 0 then "A" elif $na6 > 0 then "AAAA" else "none" end),
		   query:(if $na > 0 then "A" else "AAAA" end), reuseAAAA:true,
		   path:(if $pathOk then "ok" else "NO_NODE_A" end),
		   businessAAAA:$bizAAAA, businessIPv6Changed:false}
	  end;

def wan6_scenario($i):
	($i // {}) as $x
	| (($x.snap // {}) + (if $x.rule6 != null then {rules:[{ipv6_mode:$x.rule6}]} else {} end)) as $s
	| {discard:(($x.callback // 4) != ($x.wanEpoch // 5)),
	   config6:(($x.rule6 // ($s.rules[0].ipv6_mode) // "node") | tostring),
	   runtime6:(if ($s.wan6.pending == true or $s.wan6Ready == false) or ($x.pending != false) then "pending" else "active" end),
	   change4:false};

def wan6_transition($snap; $reqEpoch; $cbEpoch):
	($snap // {}) as $s
	| ($s.wan6) as $w
	| (($w | type) == "object" and ($w.pending == true or $w.ready == false)) as $wobjPending
	| (($w == false) or ($s.wan6Ready == false) or ($s.ipv6Pending == true) or $wobjPending
		or (($w | type) == "object" and $w.wanEpoch != null and $w.wanEpoch != $reqEpoch.wanEpoch)) as $pending
	| ([ ($s.rules // [])[]? | select(((.enabled // 1) | tostring) != "0") | (.ipv6_mode // .v6Mode // "inherit") ] | .[0]) as $m0
	| ([ ($s.refs // [])[]? | select(.role != "system" and .role != "fallback" and .role != "backup" and .role != "webrtc" and .family == "6" and (.active != false)) | .binding ] | .[0]) as $rb
	| ($m0 // (if $rb == "fixed" then "node" else $rb end) // "inherit") as $c6
	| {discard:($cbEpoch != $reqEpoch.wanEpoch), config6:$c6, runtime6:(if $pending then "pending" else "active" end), change4:false};

def rt_first_key($o; $ks):
	reduce $ks[] as $k (null; if . != null then . else (if (($o | type) == "object") and ($o | has($k)) then $k else null end) end);
def rt_first_val($o; $ks): (rt_first_key($o; $ks)) as $k | if $k == null then null else $o[$k] end;
def rt_arr($v):
	if $v == null then null
	elif ($v | type) == "array" then $v
	elif ($v | type) == "string" and ($v | length) > 0 then [$v]
	else null end;

def rt_parse_rules_str($s):
	if ($s | type) != "string" or $s == "" then []
	else (try ($s | fromjson) catch (try ($s | @base64d | fromjson) catch null)) as $j
		| if ($j | type) == "array" then $j else [] end
	end;

def rt_as_view($x):
	if ($x | type) != "object" then null
	elif ($x | has("nodes") or has("refs") or has("rules") or has("kv")) then $x
	elif (($x.view // null) | type) == "object" then $x.view
	else null end;

def rt_overlay_refs($base; $patch):
	reduce $patch[] as $d ($base;
		($d.owner | tostring) as $o | ($d.role | tostring) as $r | ($d.family | tostring) as $f
		| ([range(0; (. | length)) as $i | select((.[$i].owner | tostring) == $o and (.[$i].role | tostring) == $r and (.[$i].family | tostring) == $f) | $i][0]) as $ix
		| if $ix == null then . + [$d] else .[$ix] = $d end);

def rt_apply_rule_ops($rules; $ops):
	reduce ($ops // [])[] as $op ($rules;
		($op.op // "") as $kind | (($op.id // $op.ruleId // $op.rowId // "") | tostring) as $oid
		| if $kind == "delete" then [.[] | select(((.id // .ruleId // .owner // "") | tostring) != $oid)]
		  elif $kind == "upsert" and (($op.rule // null) | type) == "object" then
			($op.rule + {id:(($op.rule.id // $oid) | tostring)}) as $nr
			| ([range(0; (. | length)) as $i | select((.[$i].id // .[$i].ruleId // .[$i].owner // "" | tostring) == $oid) | $i][0]) as $ix
			| if $ix != null then .[$ix] = $nr
			  elif ($op.position != null) then .[0:$op.position] + [$nr] + .[$op.position:]
			  else . + [$nr] end
		  elif $kind == "order" and (($op.order // null) | type) == "array" then
			[ $op.order[] as $x | .[] | select((.id // .ruleId // .owner // "" | tostring) == ($x | tostring)) ]
		  else . end);

def rt_bind_of($raw; $fam):
	if $raw == null then (if $fam == "6" then "inherit" else "legacy" end)
	else ($raw | tostring | ascii_upcase) as $u
		| if $u == "DIRECT" then "direct"
		  elif $u == "REJECT" or $u == "BLOCK" then "reject"
		  elif $u == "FOLLOW" then "follow"
		  elif $u == "INHERIT" then "inherit"
		  elif $u == "" then (if $fam == "6" then "inherit" else "legacy" end)
		  else "fixed" end
	end;

def rt_loc_of($v; $nodes):
	if $v == null then null
	elif ($v | type) == "number" then (if ($v | floor) == $v and $v >= 1 then $v else null end)
	elif ($v | tostring | test("^[1-9][0-9]{0,8}$")) then ($v | tonumber)
	else null end;

def rt_front_fields($raw; $nodes):
	($raw | if . == null then "" else tostring end) as $s
	| if $s == "" then {front:"inherit", frontUid:null}
	  elif (($s | ascii_upcase) == "NONE") then {front:"none", frontUid:null}
	  else (rt_loc_of($s; $nodes)) as $ln
		| (if $ln != null then ([$nodes[] | select(.locator == $ln)][0]) else ([$nodes[] | select(.uid == $s)][0] // null) end) as $fn
		| {front:"fixed", frontUid:(if $fn != null and $fn.uid != null then $fn.uid else (if ($s | test("^[0-9]+$")) then null else $s end) end)} end;

def rt_rule_v4_raw($r):
	rt_first_val($r; ["targetUid4","target_node_id","targetUid","target_node_identity","targetNodeId","node_id","target"]);
def rt_rule_v6_mode($r):
	($r.ipv6_mode // $r.ipv6Mode // (if ($r.v6 | type) == "string" then $r.v6 else null end) // "inherit") | tostring;
def rt_rule_v6_raw($r):
	rt_first_val($r; ["targetUid6","ipv6_node_id","ipv6_target_uid","ipv6_uid","target_node_id_6"]);

def rt_rule_ref($rule; $fam; $nodes):
	($rule.id // $rule.ruleId // $rule.owner // "rule") as $rid
	| ($rule.role // "service") as $role
	| ($rule.active != null and ($rule.active == false)) as $inact
	| (if $fam == "4" then (rt_bind_of(rt_rule_v4_raw($rule); "4")) else (rt_rule_v6_mode($rule) | ascii_downcase) as $m | if $m == "node" then "fixed" elif $m == "reject" or $m == "direct" or $m == "follow" then $m else "inherit" end end) as $b0
	| (if $fam == "6" then (rt_rule_v6_raw($rule) // (if rt_rule_v6_mode($rule) == "node" then rt_rule_v4_raw($rule) else null end)) else rt_rule_v4_raw($rule) end) as $traw
	| (if $b0 != "fixed" then {binding:$b0, uid:null, locator:null}
	   else (rt_loc_of($traw; $nodes)) as $tl
		| (if $tl != null then ([$nodes[] | select(.locator == $tl)][0]) else ([$nodes[] | select(.uid == ($traw | tostring))][0] // null) end) as $tn
		| if $tn != null then {binding:"fixed", uid:$tn.uid, locator:$tn.locator}
		  else {binding:"fixed", uid:(if ($traw != null and ($traw | tostring) != "" and (rt_loc_of($traw; $nodes) == null)) then ($traw | tostring) else null end), locator:$tl} end
	   end) as $tg
	| ((if $fam == "6" then ($rule.ipv6_dialer_node_id // $rule.frontUid6 // $rule.dialer_node_id) else ($rule.dialer_node_id // $rule.dialerUid // $rule.frontUid) end)) as $fraw
	| (rt_front_fields($fraw; $nodes)) as $f
	| {owner:$rid, role:$role, family:$fam, active:((if $inact then false else ($rule.enabled == null or (($rule.enabled | tostring) != "0")) end)), binding:$tg.binding, uid:$tg.uid, locator:$tg.locator, front:$f.front, frontUid:$f.frontUid};

def rt_kv_flags($kv; $nodes):
	(if ($kv.fss_data_schema // "") == "2" then ($kv.fss_node_current // "") else ($kv.ssconf_basic_node // "") end) as $sysRaw
	| {mode:($kv.ss_basic_mode // "7"), legacySysLoc:($sysRaw | if test("^[1-9][0-9]*$") then tonumber else null end), defFrontLoc:($kv.ss_basic_shunt_default_dialer_node // "" | if test("^[1-9][0-9]*$") then tonumber else null end), fallbackRaw:($kv.ss_basic_shunt_default_node // "")};

def rt_norm_view($snap; $req):
	($snap.views // {}) as $views
	| (if $req.view == "draft" then
			(rt_as_view($views.draft) // rt_as_view($snap.draftView) // rt_as_view($snap.saved) // $snap) as $base
			| (if ($snap.draft | type) == "object" then $snap.draft else {} end) as $dr
			| (if ($dr.kv | type) == "object" then $dr.kv else {} end) as $dkv
			| ($base + {kv: (($base.kv // $snap.kv // {}) + $dkv)})
			| if ($dr.rules | type) == "array" then .rules = $dr.rules else . end
			| .rules = (rt_apply_rule_ops((if (.rules | type) == "array" then .rules else [] end); ($dr.ops // $dr.ruleOps // [])))
			| .refs = rt_overlay_refs((if ($dr.replaceRefs == true) then [] else (.refs // $snap.refs // []) end); ($dr.refs // []))
			| .acl = ((if ((.acl // null) | type) == "array" then {rows:.acl} else (.acl // {}) end) as $oa | if ($dr.acl | type) == "object" then ($oa + $dr.acl) elif ($dr.acl | type) == "array" then {rows:$dr.acl} else $oa end)
			| .special = ((.special // {}) + ($dr.special // {}))
			| .global6 = (if $dr | has("global6") then $dr.global6 else (.global6 // null) end)
			| if ($dr | has("fallback")) then .fallback = $dr.fallback else . end
			| if ($dr | has("defaultFallback")) then .defaultFallback = $dr.defaultFallback else . end
			| if ($dr | has("directFallback")) then .directFallback = $dr.directFallback else . end
			| if ($dr | has("lists")) then .lists = $dr.lists else . end
			| if ($dr | has("params")) and (($dr.params | type) == "object") then .params = ((.params // {}) + $dr.params) else . end
			| if ($dr | has("nodeV4Only")) then .nodeV4Only = $dr.nodeV4Only elif ($dkv | has("ss_basic_node_ipv4_only")) then (del(.nodeV4Only) | if (.params | type) == "object" then .params |= del(.nodeV4Only) else . end) else . end
			| if ($dr | has("entry6")) then .entry6 = $dr.entry6 elif ($dkv | has("ss_basic_proxy_ipv6")) then (del(.entry6) | if (.params | type) == "object" then .params |= del(.entry6) else . end) else . end
			| if ($dr | has("policy6")) then .policy6 = $dr.policy6 elif ($dkv | has("ss_basic_proxy_ipv6_priority")) then (del(.policy6) | if (.params | type) == "object" then .params |= del(.policy6) else . end) else . end
			| if ($dr | has("resolver")) then .resolver = $dr.resolver else . end
	  elif $req.view == "loaded" then
			(rt_as_view($views.loaded) // rt_as_view($snap.loaded) // (if ($snap.view // "") == "loaded" then $snap else null end) // rt_as_view($snap.saved) // $snap)
	  else
			(rt_as_view($views.saved) // rt_as_view($snap.saved) // $snap)
	  end) as $rawV
	| ($rawV + (if ($rawV.kv | type) != "object" then {kv:($snap.kv // {})} else {} end)) as $v0
	| ($v0.kv // $snap.kv // {}) as $kvRaw
	| ($kvRaw | if type == "object" then with_entries(.value |= (if . == null then "" elif type == "string" then . else tostring end)) else {} end) as $kv
	| (if (($v0.nodes // $snap.nodes) | type) == "array" then ($v0.nodes // $snap.nodes) else [] end) as $nodes0
	| [ $nodes0[] | . as $n | $n + {locator: ($n.locator // $n._id // $n.id // null | if type == "string" and test("^[0-9]+$") then tonumber else . end)} ] as $nodes
	| (if ($v0.rules | type) == "array" then $v0.rules elif ($kv.ss_basic_shunt_rules // "") != "" then rt_parse_rules_str($kv.ss_basic_shunt_rules) else null end) as $rawRules0
	| ($rawRules0) as $rawRulesN
	| ($v0.refs // $snap.refs // []) as $refsIn0
	| (if $rawRulesN != null then $rawRulesN
	   else
		[ $refsIn0[]? | select((.role // "service") as $rl | ["system","fallback","backup","webrtc","ipv6"] | index($rl) | not) and (.owner != "rtc") ] as $brefs
		| (reduce $brefs[] as $r ([]; . + (if any(.[]; ((.id | tostring) == ($r.owner | tostring))) then [] else [{id:($r.owner | tostring), enabled:$r.active, target_node_id:($r.locator // null), ipv6_mode:"inherit"}] end)))
	   end) as $rulesRaw
	| [ range(0; ($rulesRaw | length)) as $i | ($rulesRaw[$i]) as $r
		| select(($r | type) == "object")
		| ($r + {id: (($r.id // $r.ruleId // $r.owner // ("rule_" + ($i | tostring))) | tostring), _pos: $i}) ] as $rules0
	| ($refsIn0 | if type == "array" then . else [] end) as $refs0
	| (reduce $rules0[] as $r ($refs0;
			. as $acc
			| ([ $acc[] | select((.owner | tostring) == $r.id and (.family == "4" or .family == "both") and ((.role // "service") as $rl | ["system","fallback","backup","webrtc","ipv6"] | index($rl) | not)) ] | length) as $c4
			| (if $c4 == 0 then (. + [rt_rule_ref($r; "4"; $nodes)]) else . end)
			| ([ .[] | select((.owner | tostring) == $r.id and (.family == "6" or .family == "both") and ((.role // "service") as $rl | ["system","fallback","backup","webrtc","ipv6"] | index($rl) | not)) ] | length) as $c6
			| (if $c6 == 0 then (. + [rt_rule_ref($r; "6"; $nodes)]) else . end))) as $refs1
	| (if any($refs1[]?; .role == "system") then $refs1
	   else
		(if ($kv.fss_node_current // $kv.ssconf_basic_node // "") != "" then
			($kv.fss_node_current // $kv.ssconf_basic_node) as $sr
			| (rt_loc_of($sr; $nodes)) as $sl
			| ([ $nodes[] | select(.locator == $sl) ][0] // null) as $sn
			| $refs1 + [{owner:"sys", role:"system", family:"both", active:true, binding:"fixed",
				uid:($sn.uid // null), locator:$sl, front:"inherit", frontUid:null}]
		 else $refs1 end)
	   end) as $refs2
	| (rt_front_fields(($kv.ss_basic_shunt_default_dialer_node // ""); $nodes)) as $dff
	| (if any($refs2[]?; .role == "fallback") then $refs2
	   elif ($kv.ss_basic_shunt_default_node // "") != "" then
		($kv.ss_basic_shunt_default_node) as $dr0 | (rt_loc_of($dr0; $nodes)) as $dl
		| ([ $nodes[] | select(.locator == $dl) ][0] // null) as $dn
		| $refs2 + [{owner:"def", role:"fallback", family:"both", active:true, binding:rt_bind_of($dr0; "4"), uid:($dn.uid // null), locator:$dl, front:$dff.front, frontUid:$dff.frontUid}]
	   elif ($v0.directFallback == true) then
		$refs2 + [{owner:"def", role:"fallback", family:"both", active:true, binding:"direct", uid:null, locator:null, front:"inherit", frontUid:null}]
	   else $refs2 + [{owner:"def", role:"fallback", family:"both", active:true, binding:"follow", uid:null, locator:null, front:$dff.front, frontUid:$dff.frontUid}] end) as $refs3
	| [ $refs3[] | . as $r
		| $r + {owner:($r.owner | tostring), role:($r.role // "service"), family:($r.family // "4"), active:(if ($r.active | type) == "boolean" then $r.active else (($r.active // 1) | tostring) != "0" end),
			binding:(if ($r.binding == "node" or $r.binding == "proxy") then "fixed" elif ($r.binding == "block") then "reject" else ($r.binding // "inherit") end),
			front:($r.front // "inherit")} ] as $refs
	| (reduce $nodes[] as $n ({}; if $n.locator != null then .[($n.locator | tostring)] = $n else . end)) as $byLoc
	| (reduce $nodes[] as $n ({}; if ($n.uid | type) == "string" and $n.uid != "" then .[$n.uid] = $n else . end)) as $byUid
	| (rt_kv_flags($kv; $nodes)) as $kf
	| {view: ($v0 + {schema: ($v0.schema // $snap.schema // (if $kv.fss_data_schema == "1" then 1 else 2 end)), nodes:$nodes, refs:$refs, rules:$rules0, rawRuleCount:($rulesRaw | length), extras:($v0.extras // $snap.extras // {}), fronts:($v0.fronts // $snap.fronts // {}), kvFlags:$kf, kv:$kv}),
	   byLoc:$byLoc, byUid:$byUid, edition:($v0.edition // $snap.edition // "full"), anytlsUdp:($v0.anytlsUdp // $snap.anytlsUdp // "0")};


def rt_acl_defaults($o):
	if ($o | type) != "object" then null
	else reduce ["mode","format","udp","quic","ports","udpAll","blockQuic"][] as $k ({}; .[$k] = (if $o[$k] == null then "" else ($o[$k] | tostring) end)) end;

def rt_acl_rows_norm($arr):
	[ ($arr // [])[] | select(type == "object") | . as $r
	  | {index:(if ($r.index | type) == "number" then $r.index else null end), id:(if ($r.id | type) == "string" then $r.id else null end)}
	  + (reduce ["match","ip","mac","name","mode","port","udp","quic"][] as $k ({}; .[$k] = (if $r[$k] == null then null else ($r[$k] | tostring) end))) ] ;

def rt_acl_input($snap; $v; $req; $probes):
	($v.acl // $snap.acl // (if ($v.aclRows | type) == "array" then {rows:$v.aclRows} else {} end)) as $as0
	| (if ($as0 | type) == "array" then {rows:$as0} else $as0 end) as $as
	| (($v.capabilities // $snap.capabilities // {}) | if type == "object" then . else {} end) as $caps
	| ($v.kv // {}) as $kv
	| (if ($as.kv | type) == "object" then $as.kv
	   elif ($as.rows | type) == "array" or ($v.aclRows | type) == "array" then null
	   elif any($kv | keys[]?; startswith("ss_acl_")) then
		($kv | with_entries(select(.key | startswith("ss_acl_"))))
	   else null end) as $akv
	| (if ($as.rows | type) == "array" then $as.rows elif ($v.aclRows | type) == "array" then $v.aclRows elif $akv == null then [] else null end) as $arows
	| {snapshotId:$req.snapshotId,
	   epoch:$req.epoch,
	   schema:(($v.schema // $snap.schema // 2) | if type == "string" then (try tonumber catch 2) else . end | if . == 1 then 1 else 2 end),
	   view:$req.view,
	   kv:(if $akv == null then null else ($akv | with_entries(select(.value != null) | .value |= (if type == "string" then . else tostring end))) end),
	   rows:(if $arows == null then null else rt_acl_rows_norm($arows) end),
	   rowOrder:($as.rowOrder // null),
	   defaults:rt_acl_defaults($as.defaults // $v.aclDefaults // null),
	   mainMode:(if ($as.mainMode | type) == "number" then $as.mainMode elif ($v.mainMode | type) == "number" then $v.mainMode elif (($kv.ss_basic_mode // "") | test("^[0123567]$")) then ($kv.ss_basic_mode | tonumber) else null end),
	   capabilities:{udp:($caps.udp != false), ext:($caps.ext != false), mangle:($caps.mangle != false)},
	   entry6:$req.entry6,
	   dnsHijack:(if ($as.dnsHijack | type) == "boolean" then $as.dnsHijack else null end),
	   neighbors:((($as.neighbors // $v.neighbors // $snap.neighbors // {}) | if type == "object" then . else {} end) as $nb | reduce ($nb | to_entries)[] as $e ({}; if valid_ipv4_host($e.key) and valid_mac($e.value) then .[$e.key] = ($e.value | ascii_downcase) else . end)),
	   probes:$probes,
	   previewTargets:["pa","pb"],
	   draft:(if $req.view == "draft" and ($as.draft | type) == "object" then $as.draft else null end)};

def rt_ref_find($refs; $owner; $fam):
	([ $refs[]? | select((.owner | tostring) == ($owner | tostring) and (.family | tostring) == $fam and ((.role // "service") as $rl | ["system","fallback","backup","ipv6","webrtc"] | index($rl) | not)) ][0])
	// ([ $refs[]? | select((.owner | tostring) == ($owner | tostring) and .family == "both" and ((.role // "service") as $rl | ["system","fallback","backup","ipv6","webrtc"] | index($rl) | not)) ][0])
	// null;

def rt_sys_ref($g):
	($g.sysRef // ([ $g.refs[]? | select(.role == "system") ][0] // null));

def rt_l3_chain_diag($g; $seq):
	if (($seq | length) == 0) then {blocked:false, blockCode:null, warnings:[]}
	else
		($g.byLoc[($seq[0] | tostring)] // null) as $ln
		| (l3_meta_for_node($ln; $g.extras)) as $l3m
		| if ($l3m.isL3 | not) then {blocked:false, blockCode:null, warnings:[]}
		  else
			(reduce ($seq[1:][]) as $l ({blocked:false, blockCode:null, warnings:[]};
				if .blocked then .
				else
					($g.byLoc[($l | tostring)] // null) as $fn
					| if $fn == null then .
					  elif (l3_meta_for_node($fn; $g.extras).isL3) then {blocked:true, blockCode:"L3_FRONT_DISALLOWED", warnings:.warnings}
					  else
						(node_cap($fn; $g.extras; $g.edition; $g.anytlsUdp)) as $fcap
						| if ($l3m.requiresUdpFront and ($fcap.udp != true)) then {blocked:true, blockCode:"FRONT_NO_UDP", warnings:.warnings}
						  elif ($l3m.requiresUdpFront and (norm_type($fn.type // null) == 0) and ($fcap.front == true)) then .warnings += ["FRONT_SS_NATIVE_UDP"]
						  else . end
					  end
				end)) as $base
			| if $base.blocked then $base
			  else
				($base.warnings
				 + (if (($seq | length) > 1 and $l3m.proto == "wireguard" and $l3m.mtu != null and $l3m.mtu > 1280) then ["WG_CHAIN_MTU"] else [] end)
				 + (if (($seq | length) > 1 and $l3m.hasFinalMask) then ["L3_CHAIN_FM_SKIPPED"] else [] end)
				 | rt_uniq) as $ws
				| {blocked:false, blockCode:null, warnings:$ws}
			  end
		  end
	end;

def rt_egress_profile($n; $extras; $chainPath):
	(l3_meta_for_node($n; $extras)) as $l3m
	| (($chainPath | type) == "array" and (($chainPath | length) > 1)) as $chained
	| if $l3m.isL3 then
		(if $l3m.proto == "masque" then (if $l3m.masqueAlpn == "h2" then "masque_h2" else "masque_h3" end) else "wireguard" end) as $carrier
		| (if $l3m.proto == "masque" then
			(if $l3m.masqueMode == "warp" then ("MASQUE WARP (" + (($l3m.masqueAlpn // "h3") | ascii_upcase) + ")")
			 else ("MASQUE RFC 9484 (" + (($l3m.masqueAlpn // "h3") | ascii_upcase) + ")") end)
		   else (if $l3m.hasFinalMask then "WireGuard L3 + FinalMask" else "WireGuard L3" end) end) as $label
		| {carrier:$carrier, protocolLabel:$label, transportLayer:"L3 IP", eliminatesRttScissors:true,
		   requiresUdpFront:$l3m.requiresUdpFront, v6Ready:$l3m.v6Ready, chained:$chained}
	  else
		{carrier:"l4_proxy", protocolLabel:"L4 TCP/UDP Proxy", transportLayer:"L4 TCP/UDP",
		 eliminatesRttScissors:false, requiresUdpFront:false, v6Ready:true, chained:$chained}
	  end;

def rt_chain_cap_ok($g; $cr; $needShunt):
	([ $cr.seq[]? | . as $l | ($g.byLoc[($l | tostring)] // null) | select(. != null) ] | length) as $foundCnt
	| ($cr.seq | length) as $seqCnt
	| ($foundCnt == $seqCnt) and
	  (all($cr.seq[1:][]?; . as $l | ($g.byLoc[($l | tostring)] // null) as $fn | ($fn == null) or ($fn.type == null) or (node_cap($fn; $g.extras; $g.edition; $g.anytlsUdp).front == true)))
	  and
	  (if ($cr.seq | length) == 0 then true
	   else ($g.byLoc[($cr.seq[0] | tostring)] // null) as $ln
		| ($ln == null) or ($ln.type == null) or ((if $needShunt then node_cap($ln; $g.extras; $g.edition; $g.anytlsUdp).shunt else node_cap($ln; $g.extras; $g.edition; $g.anytlsUdp).run end) == true)
	   end);

def rt_l3_v6_blocked($g; $loc):
	if $loc == null then false
	else
		($g.byLoc[($loc | tostring)] // null) as $n
		| ($n != null and (l3_meta_for_node($n; $g.extras) | (.isL3 and (.v6Ready | not))))
	end;

def rt_chain_info($g; $r; $needShunt; $fam):
	if $r == null then {path:[], seq:[], code:"REFERENCE_DANGLING", loc:null, landingUid:null, landingLocator:null, ok:false}
	else
		(if ($r.role // "") == "fallback" then $g else ($g | .kvFlags.defFrontLoc = null) end) as $gEff
		| (expand_ref_chain($gEff; $r)) as $cr
		| (if $cr.kind == "node" and $cr.code == null then (rt_chain_cap_ok($g; $cr; $needShunt) | not) else false end) as $capBad
		| ($cr.seq[0] // null) as $lloc
		| ($g.byLoc[($lloc // 0 | tostring)] // null) as $ln
		| (if $cr.kind == "node" and $cr.code == null and ($capBad | not) then rt_l3_chain_diag($g; ($cr.seq // [])) else {blocked:false, blockCode:null, warnings:[]} end) as $l3Diag
		| (($fam == "6") or ($fam == null and (($r.family == "6") or ($r.role == "ipv6")))) as $isFam6
		| (if $cr.kind == "node" and $cr.code == null and ($capBad | not) and ($l3Diag.blocked | not) and $isFam6 and ($ln != null) then
			rt_l3_v6_blocked($g; $lloc)
		   else false end) as $l3V6Block
		| (if $cr.code != null then $cr.code
		   elif $capBad then "CAPABILITY_LOSS"
		   elif $l3Diag.blocked then $l3Diag.blockCode
		   elif $l3V6Block then "L3_NO_V6_LOCAL_ADDR"
		   else null end) as $code
		| {path:($cr.path // []), seq:($cr.seq // []),
		   code:$code,
		   loc:$cr.loc, landingUid:(if $ln != null then $ln.uid elif $lloc != null then ("loc:" + ($lloc | tostring)) else null end),
		   landingLocator:$lloc, ok:($code == null and $cr.kind == "node")}
	end;

def rt_chain_info($g; $r; $needShunt):
	rt_chain_info($g; $r; $needShunt; null);


def rt_node_dns($g; $loc; $snap):
	($g.byLoc[($loc // 0 | tostring)] // null) as $n
	| ($n // {}) as $nn
	| (rt_first_val($nn; ["server","host","serverHost"]) // null) as $srv0
	| (($snap.servers // {})[($nn.uid // "") | tostring] // ($snap.servers // {})[($loc // 0 | tostring)] // null) as $srvMap
	| (($snap.nodeServers // {})[($nn.uid // "") | tostring] // ($snap.nodeServers // {})[($loc // 0 | tostring)] // null) as $srvMap2
	| ($srv0 // (if ($srvMap | type) == "string" then $srvMap else null end) // (if ($srvMap2 | type) == "string" then $srvMap2 else null end) // (if ($srvMap | type) == "object" then ($srvMap.server // $srvMap.host // null) else null end) // "") as $srvRaw
	| ($srvRaw | tostring) as $srv
	| (valid_ipv4_host($srv)) as $lit4
	| (valid_ipv6($srv)) as $lit6
	| (($snap.dnsRecords // {})[$srv] // null) as $dr
	| (($dr | type) == "object") as $drObj
	| (rt_arr(rt_first_val($nn; ["a","ipv4","serverA","serverIpv4"]))) as $aNode
	| (rt_arr(rt_first_val($nn; ["aaaa","ipv6","serverAAAA","serverIpv6"]))) as $aaaaNode
	| (if $drObj then rt_arr(rt_first_val($dr; ["a","ipv4","A"])) else null end) as $aDr
	| (if $drObj then rt_arr(rt_first_val($dr; ["aaaa","ipv6","AAAA"])) else null end) as $aaaaDr
	| (if ($srvMap | type) == "object" then rt_arr(rt_first_val($srvMap; ["a","ipv4","A"])) else null end) as $aMap
	| (if ($srvMap | type) == "object" then rt_arr(rt_first_val($srvMap; ["aaaa","ipv6","AAAA"])) else null end) as $aaaaMap
	| ($aNode // $aDr // $aMap // (if $lit4 then [$srv] else null end)) as $aIn
	| ($aaaaNode // $aaaaDr // $aaaaMap // (if $lit6 then [$srv] else null end)) as $aaaaIn
	| ($aNode != null or $aaaaNode != null or ($nn.nodeA | type) == "number" or ($nn.nodeAAAA | type) == "number" or $drObj or $aMap != null or $aaaaMap != null) as $hasExplicitRec
	| ($aIn != null or ($nn.nodeA != null) or $drObj) as $hasAInfo
	| ($aaaaIn != null or ($nn.nodeAAAA != null) or $drObj) as $hasAAAAInfo
	| ($srv == "" and $aIn == null and $aaaaIn == null and ($nn.nodeA == null) and ($nn.nodeAAAA == null)) as $noServer
	| (if ($nn.nodeA | type) == "number" then $nn.nodeA
	   elif $lit4 then (if $aNode != null then ($aNode | length) else 1 end)
	   elif $lit6 then (if $aNode != null then ($aNode | length) else 0 end)
	   elif $aIn != null then ($aIn | length)
	   elif $noServer or $drObj or $hasExplicitRec then 0
	   else 1 end) as $na
	| (if ($nn.nodeAAAA | type) == "number" then $nn.nodeAAAA
	   elif $lit6 then (if $aaaaNode != null then ($aaaaNode | length) else 1 end)
	   elif $lit4 then (if $aaaaNode != null then ($aaaaNode | length) else 0 end)
	   elif $aaaaIn != null then ($aaaaIn | length)
	   elif $noServer or $drObj or $hasExplicitRec then 0
	   else 1 end) as $na6
	| (($snap.cache // {}) | if type == "object" then (.AAAA // .aaaa // {}) else {} end) as $cacheAaaa
	| ($srv != "" and ($cacheAaaa | type) == "object" and (($cacheAaaa[$srv] // null) | if . == null or . == false or . == "" then false elif type == "array" then (length > 0) else true end)) as $hasCachedAAAA
	| {server:$srv, literal4:$lit4, literal6:$lit6, aCount:$na, aaaaCount:$na6, hasInfo:($hasAInfo or $hasAAAAInfo), noServer:$noServer, hasCachedAAAA:$hasCachedAAAA};

def rt_valid_cidr($c):
	if ($c | type) != "string" then false
	else ($c | split("/")) as $p
		| if ($p | length) == 1 then valid_ipv4_host($p[0]) or valid_ipv6($p[0])
		  elif ($p | length) == 2 and ($p[1] | test("^[0-9]{1,3}$")) then
			if valid_ipv4_host($p[0]) then ($p[1] | tonumber) <= 32
			elif valid_ipv6($p[0]) then ($p[1] | tonumber) <= 128
			else false end
		  else false end
	end;

def rt_b64text($s):
	if ($s | type) != "string" or ($s | length) == 0 then ""
	else (try ($s | gsub("\\s"; "") | @base64d) catch "") end;
def rt_b64json($s):
	(rt_b64text($s)) as $t
	| if $t == "" then null else (try ($t | fromjson) catch null) end;

def rt_blank_mat: {domains:[], fullDomains:[], keywords:[], ips:[], geoips:[], geosites:[]};
def rt_mat_merge($a; $b):
	{domains:($a.domains + ($b.domains // []) | rt_uniq),
	 fullDomains:($a.fullDomains + ($b.fullDomains // []) | rt_uniq),
	 keywords:($a.keywords + ($b.keywords // []) | rt_uniq),
	 ips:($a.ips + ($b.ips // []) | rt_uniq),
	 geoips:($a.geoips + ($b.geoips // []) | rt_uniq),
	 geosites:($a.geosites + ($b.geosites // []) | rt_uniq)};
def rt_add_mat($m; $k; $v): $m + {($k): (($m[$k] // []) + [$v] | rt_uniq)};
def rt_dom_lines($arr): [ ($arr // [])[] | tostring | if (contains(":") or contains(",")) then . else "domain:" + . end ] | join("\n");
def rt_mat_text($text):
	if ($text | type) != "string" then rt_blank_mat
	else
		reduce ($text | split("\n"))[] as $l0 (rt_blank_mat;
			($l0 | gsub("\\r"; "") | sub("#.*$"; "") | gsub("^[ \t]+|[ \t]+$"; "") | ascii_downcase) as $line
			| if $line == "" then .
			  elif ($line | startswith("domain-suffix,")) then ($line[14:] | gsub("^[*.]+"; "") | rt_norm_dom(.)) as $d | if $d != "" then rt_add_mat(.; "domains"; $d) else . end
			  elif ($line | startswith("domain-keyword,")) then ($line[15:] | gsub("^[ \t]+|[ \t]+$"; "")) as $k | if ($k | test("^[a-z0-9._-]+$")) then rt_add_mat(.; "keywords"; $k) else . end
			  elif ($line | startswith("domain,")) then ($line[7:] | gsub("^[*.]+"; "") | rt_norm_dom(.)) as $d | if $d != "" then rt_add_mat(.; "fullDomains"; $d) else . end
			  elif ($line | startswith("keyword:")) then ($line[8:] | gsub("^[ \t]+|[ \t]+$"; "")) as $k | if ($k | test("^[a-z0-9._-]+$")) then rt_add_mat(.; "keywords"; $k) else . end
			  elif ($line | startswith("full:")) then (rt_norm_dom($line[5:])) as $d | if $d != "" then rt_add_mat(.; "fullDomains"; $d) else . end
			  elif ($line | startswith("domain:")) then ($line[7:] | gsub("^[*.]+"; "") | rt_norm_dom(.)) as $d | if $d != "" then rt_add_mat(.; "domains"; $d) else . end
			  elif ($line | startswith("ip-cidr:")) then ($line[8:] | gsub("^[ \t]+|[ \t]+$"; "")) as $c | if rt_valid_cidr($c) then rt_add_mat(.; "ips"; $c) else . end
			  elif ($line | startswith("geoip:")) then ($line[6:] | gsub("^[ \t]+|[ \t]+$"; "")) as $g | if ($g | test("^[a-z0-9_-]+$")) then rt_add_mat(.; "geoips"; $g) else . end
			  elif rt_valid_cidr($line) then rt_add_mat(.; "ips"; $line)
			  elif ($line | contains(".")) then (rt_norm_dom($line)) as $d | if $d != "" then rt_add_mat(.; "domains"; $d) else . end
			  else . end)
	end;
def rt_lines_text($x): if ($x | type) == "array" then [ $x[] | tostring ] | join("\n") elif ($x | type) == "string" then $x else "" end;
def rt_expand_mat_assets($mat; $siteAssets; $ipAssets):
	(reduce $mat.geoips[] as $g ($mat; ($ipAssets[$g] // null) as $src | if $src == null then . else rt_mat_merge(.; rt_mat_text(rt_lines_text($src))) end)) as $m1
	| (reduce $m1.geosites[] as $g ($m1; ($siteAssets[$g] // null) as $src | if $src == null then . else rt_mat_merge(.; rt_mat_text(rt_lines_text($src))) end)) as $m2
	| $m2;

def rt_preset_mat($pid; $v; $snap):
	($v.kv // {}) as $kv
	| (rt_b64json($kv.ss_basic_shunt_custom_presets // "")) as $kvCust
	| (($v.customPresets // $snap.customPresets // $kvCust)) as $cpRaw
	| (($v.presets // $snap.presets)) as $bpRaw
	| (if ($cpRaw | type) == "array" then ([ $cpRaw[]? | select(type == "object" and ((.id // "") | tostring) == $pid) ][0] // null)
	   elif ($cpRaw | type) == "object" then ($cpRaw[$pid] // null) else null end) as $cent
	| (if ($bpRaw | type) == "array" then ([ $bpRaw[]? | select(type == "object" and ((.id // "") | tostring) == $pid) ][0] // null)
	   elif ($bpRaw | type) == "object" then ($bpRaw[$pid] // null) else null end) as $bent
	| (($v.siteAssets // $snap.siteAssets // $v.geositeAssets // $snap.geositeAssets // {})) as $siteA0
	| (if ($siteA0 | type) == "object" then $siteA0 else {} end) as $siteAssets
	| (($v.ipAssets // $snap.ipAssets // $v.geoipAssets // $snap.geoipAssets // {})) as $ipA0
	| (if ($ipA0 | type) == "object" then $ipA0 else {} end) as $ipAssets
	| (rt_blank_mat) as $m0
	| (if ($cent | type) == "object" then
		(rt_mat_text(rt_b64text($cent.domain_b64 // ""))) as $md
		| (rt_mat_text(rt_b64text($cent.ip_b64 // ""))) as $mi
		| (rt_mat_merge($md; $mi)) as $mc
		| (if ($cent.domains | type) == "array" then rt_mat_merge($mc; rt_mat_text(rt_dom_lines($cent.domains))) else $mc end)
		| (if ($cent.ips | type) == "array" then rt_mat_merge(.; rt_mat_text(rt_lines_text($cent.ips))) else . end)
	   else $m0 end) as $m1
	| (if ($bent | type) == "object" then
		(if ($bent.domain_b64 | type) == "string" or ($bent.domains | type) == "array" then
			rt_mat_text(rt_b64text($bent.domain_b64 // "") + "\n" + rt_dom_lines($bent.domains // []) + "\n" + rt_lines_text($bent.text // ""))
		 else rt_blank_mat end) as $bd
		| (if ($bent.ips | type) == "array" or ($bent.ip_b64 | type) == "string" then
			rt_mat_text(rt_b64text($bent.ip_b64 // "") + "\n" + rt_lines_text($bent.ips // []))
		  else rt_blank_mat end) as $bi
		| (reduce ($bent.site // [])[]? as $s ({m:rt_blank_mat};
			if ($s | type) != "string" then .
			elif (($s | contains(".")) or ($s | contains(":")) or ($s | contains(","))) then .m = rt_mat_merge(.m; rt_mat_text($s))
			elif ($siteAssets[$s] != null) then .m = rt_mat_merge(.m; rt_mat_text(rt_lines_text($siteAssets[$s])))
			else .m = rt_add_mat(.m; "geosites"; $s) end)) as $sr
		| (reduce ($bent.ip // [])[]? as $p ({m:rt_blank_mat};
			if ($p | type) != "string" then .
			elif ($p | contains(":")) or ($p | contains("/")) then .m = rt_mat_merge(.m; rt_mat_text($p))
			elif ($ipAssets[$p] != null) then .m = rt_mat_merge(.m; rt_mat_text(rt_lines_text($ipAssets[$p])))
			else .m = rt_add_mat(.m; "geoips"; $p) end)) as $pr
		| [rt_mat_merge($m1; $bd), $bi, $sr.m, $pr.m] | reduce .[] as $x (rt_blank_mat; rt_mat_merge(.; $x))
	   else $m1 end) as $pm
	| rt_expand_mat_assets($pm; $siteAssets; $ipAssets);

def rt_rule_match($r; $v; $snap):
	($r.id | tostring) as $rid
	| (($v.matchSets // $snap.matchSets // $v.ruleMaterials // $snap.ruleMaterials // {})[$rid] // {}) as $ms0
	| (if ($ms0 | type) == "object" then $ms0 else {} end) as $ms
	| (if ($r.match | type) == "object" then $r.match else {} end) as $rm
	| (rt_arr(rt_first_val($r; ["domains","domain"]) // $rm.domains // $ms.domains) // []) as $d0
	| (rt_arr(rt_first_val($r; ["keywords","keyword"]) // $rm.keywords // $ms.keywords) // []) as $k0
	| (rt_arr(rt_first_val($r; ["ips","ip","cidr"]) // $rm.ips // $ms.ips) // []) as $i0
	| [ $d0[] | rt_norm_dom(.) | select(. != "") ] | rt_uniq as $doms
	| [ $k0[] | tostring | gsub("^[ \t]+|[ \t]+$"; "") | ascii_downcase | select(test("^[a-z0-9._-]+$")) ] | rt_uniq as $kws
	| [ $i0[] | select(rt_valid_cidr(.)) ] | rt_uniq as $ips
	| (rt_first_val($r; ["ports","port"]) // $rm.ports // $ms.ports // "all") as $pr0
	| (if ($pr0 | type) == "number" then ($pr0 | tostring) elif ($pr0 | type) == "array" then ($pr0 | map(tostring)) else $pr0 end) as $ports
	| (rt_mat_merge({domains:$doms, fullDomains:[], keywords:$kws, ips:$ips, geoips:[], geosites:[]};
		rt_mat_text(
			rt_b64text($r.custom_b64 // "") + "\n"
			+ rt_b64text($r.domain_b64 // "") + "\n" + rt_b64text($r.ip_b64 // "") + "\n"
			+ ($ms.text // $ms.customText // "") + "\n"
			+ rt_b64text($ms.custom_b64 // "") + "\n" + rt_b64text($ms.domain_b64 // "") + "\n" + rt_b64text($ms.ip_b64 // "")
		))) as $mBase
	| (if ($r.preset | type) == "string" and ($r.preset | length) > 0 then rt_preset_mat($r.preset; $v; $snap) else rt_blank_mat end) as $pm
	| (rt_mat_merge($mBase; $pm)) as $mAll0
	| (($v.siteAssets // $snap.siteAssets // $v.geositeAssets // $snap.geositeAssets // {})) as $sa0
	| (($v.ipAssets // $snap.ipAssets // $v.geoipAssets // $snap.geoipAssets // {})) as $ia0
	| (rt_expand_mat_assets($mAll0; (if ($sa0 | type) == "object" then $sa0 else {} end); (if ($ia0 | type) == "object" then $ia0 else {} end))) as $m
	| {kind:(if ((($m.domains | length) + ($m.fullDomains | length)) > 0 and ($m.ips | length) > 0) then "mixed" elif (($m.domains | length) + ($m.fullDomains | length) + ($m.keywords | length)) > 0 then "domain" elif (($m.ips | length) + ($m.geoips | length)) > 0 then "ip" else "empty" end),
	   domains:$m.domains, fullDomains:$m.fullDomains, keywords:$m.keywords, ips:$m.ips, geoips:$m.geoips, geosites:$m.geosites, ports:$ports};
def rt_has_match($m):
	(($m.domains // []) | length) > 0 or (($m.fullDomains // []) | length) > 0 or (($m.keywords // []) | length) > 0
	or (($m.ips // []) | length) > 0 or (($m.geoips // []) | length) > 0 or (($m.geosites // []) | length) > 0;
def rt_has_match_fam($m; $fam):
	((($m.domains // []) | length) > 0 or (($m.fullDomains // []) | length) > 0 or (($m.keywords // []) | length) > 0
	 or (($m.geoips // []) | length) > 0 or (($m.geosites // []) | length) > 0
	 or any(($m.ips // [])[]?; (split("/")[0]) as $h | if $fam == "4" then valid_ipv4_host($h) else valid_ipv6($h) end));

def rt_fixed_ref_for($target; $frontRaw; $nodes):
	($target | if . == null then "" else tostring end) as $ts
	| (rt_loc_of($ts; $nodes)) as $tl
	| (if $tl != null then ([$nodes[] | select(.locator == $tl)][0]) else ([$nodes[] | select(.uid == $ts)][0] // null) end) as $tn
	| (rt_front_fields($frontRaw; $nodes)) as $ff
	| {owner:"tmp", role:"service", family:"4", active:true, binding:"fixed",
	   uid:(if $tn != null then $tn.uid else (if $ts != "" and $tl == null then $ts else null end) end),
	   locator:(if $tn != null then $tn.locator else $tl end),
	   front:$ff.front, frontUid:$ff.frontUid};

def rt_wan6_pending($v; $snap; $epoch):
	(($v.wan6 // $snap.wan6) // null) as $w
	| (($w | type) == "object" and ($w.pending == true or $w.ready == false)) as $wobj
	| (($w == false) or ($v.wan6Ready == false or $snap.wan6Ready == false) or ($v.ipv6Pending == true or $snap.ipv6Pending == true) or $wobj
		or (($w | type) == "object" and $w.wanEpoch != null and $w.wanEpoch != $epoch.wanEpoch));

def rt_global6_info($v; $snap; $kv; $g):
	($v.global6 // $snap.global6 // null) as $g6x
	| ([ $g.refs[]? | select(.role == "ipv6" and ((.owner // "sys") == "sys")) ][0] // ([ $g.refs[]? | select(.role == "ipv6") ][0] // null)) as $g6ref
	| (if ($g6x | type) == "string" then {mode:$g6x} elif ($g6x | type) == "object" then $g6x else null end) as $g6o
	| (if $g6o != null then ($g6o.mode // $g6o.outbound // $g6o.policy // $g6o.binding // "follow")
	   elif $g6ref != null then (if $g6ref.binding == "fixed" then "node" else ($g6ref.binding // "follow") end)
	   else ($kv.ss_basic_proxy_ipv6_outbound // "follow") end) as $m0
	| (if $m0 == "proxy" or $m0 == "fixed" then "node" elif (["node","follow","reject","direct"] | index($m0)) != null then $m0 else "follow" end) as $mode
	| ($g6o.id // "global6") as $gid
	| (if $mode != "node" then {mode:$mode, action:(if $mode == "node" then "proxy" else $mode end), path:[], code:null, landingUid:null, landingLocator:null, id:$gid, targetIdentity:null}
	   else
		(if $g6o != null and ($g6o.path | type) == "array" and ($g6o.path | length) > 0 and ($g6o.targetUid == null and $g6o.locator == null and $g6o.target == null) then
			($g6o.path[-1]) as $pUid
			| ($g.byUid[$pUid] // null) as $pNode
			| if ($pNode != null and rt_l3_v6_blocked($g; $pNode.locator)) then
				{path:$g6o.path, code:"L3_NO_V6_LOCAL_ADDR", ok:false, landingUid:null, landingLocator:null}
			  else
				{path:$g6o.path, code:null, ok:true, landingUid:$pUid, landingLocator:($pNode.locator // null)}
			  end
		 elif $g6o != null and ($g6o.targetUid // $g6o.uid // $g6o.locator // $g6o.target // $g6o.nodeId // null) != null then
			rt_chain_info($g; (rt_fixed_ref_for($g6o.targetUid // $g6o.uid // $g6o.locator // $g6o.target // $g6o.nodeId; ($g6o.front // null); $g.nodes) + {role:"ipv6", family:"6"}); true; "6")
		 elif $g6ref != null then rt_chain_info($g; $g6ref; true; "6")
		 else
			($kv.ss_basic_proxy_ipv6_node // "") as $gn
			| if $gn != "" then rt_chain_info($g; (rt_fixed_ref_for($gn; ($kv.ss_basic_proxy_ipv6_dialer // null); $g.nodes) + {role:"ipv6", family:"6"}); true; "6")
			  else {path:[], code:"REFERENCE_DANGLING", ok:false, landingUid:null, landingLocator:null} end
		 end) as $ci
		| ($g.byLoc[($ci.landingLocator // 0 | tostring)] // null) as $ln
		| {mode:"node", action:(if $ci.ok then "proxy" else "reject" end), path:$ci.path, code:$ci.code, blocked:(($ci.ok) | not),
		   landingUid:$ci.landingUid, landingLocator:$ci.landingLocator, id:$gid,
		   targetIdentity:(if $ln != null and $ln.identity != null then $ln.identity else $ci.landingUid end)}
	   end)
	| . + {needInbound:($mode != "follow" or ($g6o.needInbound // false))};

def rt_def_info($v; $g; $sysInfo; $fam):
	($v.fallback // $v.defaultFallback // null) as $fbx
	| ($g.defRef // null) as $dr
	| (if ($fbx | type) == "string" then {binding:$fbx} elif ($fbx | type) == "object" then $fbx else null end) as $fo
	| ($fo.binding // $fo.action // ($dr.binding // "follow")) as $b
	| if $b == "direct" then {action:"direct", path:[], blocked:false, code:null, source:"fallback", landingUid:null, landingLocator:null}
	  elif $b == "reject" then {action:"reject", path:[], blocked:false, code:null, source:"fallback", landingUid:null, landingLocator:null}
	  elif $b == "fixed" or ($fo.targetUid // $fo.target // null) != null then
		(if ($fo.targetUid // $fo.target // null) != null and ($fo.binding // "fixed") == "fixed" then
			rt_chain_info($g; (rt_fixed_ref_for($fo.targetUid // $fo.target; ($fo.front // ($v.kv.ss_basic_shunt_default_dialer_node // null)); $g.nodes) + {role:"fallback"}); true; $fam)
		 else rt_chain_info($g; $dr; true; $fam) end) as $ci
		| {action:(if $ci.ok then "proxy" else "reject" end), path:$ci.path, blocked:(($ci.ok) | not), code:$ci.code, source:"fallback",
		   landingUid:(if $ci.ok then $ci.landingUid else null end), landingLocator:(if $ci.ok then $ci.landingLocator else null end)}
	  elif $dr != null and ($dr.front == "fixed" or $dr.front == "none" or (($v.kvFlags.defFrontLoc // null) != null and $dr.front == "inherit")) then
		(rt_chain_info($g; $dr; true; $fam)) as $ci
		| {action:(if $ci.ok then "proxy" else "reject" end), path:$ci.path, blocked:(($ci.ok) | not), code:$ci.code, source:"fallback_follow",
		   landingUid:(if $ci.ok then $ci.landingUid else null end), landingLocator:(if $ci.ok then $ci.landingLocator else null end)}
	  else
		(($fam == "6") and (($sysInfo.path | length) > 0) and ($sysInfo.code == null) and rt_l3_v6_blocked($g; $sysInfo.landingLocator)) as $sysV6Blk
		| if $sysV6Blk then
			{action:"reject", path:$sysInfo.path, blocked:true, code:"L3_NO_V6_LOCAL_ADDR", source:"fallback_follow", landingUid:null, landingLocator:null}
		  elif ($sysInfo.path | length) > 0 and ($sysInfo.code == null) then
			{action:"proxy", path:$sysInfo.path, blocked:false, code:null, source:"fallback_follow", landingUid:$sysInfo.landingUid, landingLocator:$sysInfo.landingLocator}
		  else {action:"reject", path:[], blocked:true, code:($sysInfo.code // "REFERENCE_DANGLING"), source:"fallback_follow", landingUid:null, landingLocator:null} end
	  end;

def rt_def_info($v; $g; $sysInfo):
	rt_def_info($v; $g; $sysInfo; "4");

def rt_biz_row($o):
	{position:0, sourcePosition:$o.sourcePosition, id:$o.id, origId:$o.origId, kind:($o.kind // "business"), special:null, family:$o.family,
	 match:$o.match, matchDigest:rt_digest($o.match),
	 entry:{inboundTags:($o.inboundTags // null), protocols:["tcp","udp"], ports:($o.match.ports // "all")},
	 action:$o.action, path:($o.path // []), landingUid:($o.landingUid // null), landingLocator:($o.landingLocator // null),
	 inheritSource:($o.inheritSource // null), source:$o.source, binding:$o.binding, refFamily:$o.family,
	 configInstalled:($o.configInstalled == true), installed:($o.installed == true), blocked:($o.blocked == true),
	 stopReason:($o.stopReason // null), filterAaaa:($o.filterAaaa == true), configTargetIdentity:($o.configTargetIdentity // null)};

def rt_sp_row($o):
	{position:0, sourcePosition:null, id:$o.id, origId:($o.origId // $o.id), kind:"special", special:$o.special, family:$o.family,
	 match:({kind:"special", service:$o.special, domains:[], ips:[], ports:($o.ports // "all"), probeOnly:($o.probeOnly == true)}),
	 matchDigest:rt_digest({s:$o.special, f:$o.family}),
	 entry:{inboundTags:($o.inboundTags // null), protocols:($o.protocols // ["tcp","udp"]), ports:($o.ports // "all")},
	 action:$o.action, path:($o.path // []), landingUid:($o.landingUid // null), landingLocator:($o.landingLocator // null),
	 inheritSource:null, source:"special", binding:($o.binding // "special"), refFamily:$o.family,
	 configInstalled:($o.installed == true), installed:($o.installed == true), blocked:($o.blocked == true),
	 stopReason:($o.stopReason // null), filterAaaa:false, configTargetIdentity:null};

def rt_protocols($v; $def):
	($v // $def) as $p
	| if ($p | type) == "array" then [ $p[] | tostring | ascii_downcase | select(. == "tcp" or . == "udp") ] | rt_uniq
	  elif ($p | type) == "string" then ($p | ascii_downcase | split(",") | map(gsub("^[ \t]+|[ \t]+$"; "")) | map(select(. == "tcp" or . == "udp"))) | rt_uniq
	  else $def end;

def rt_loaded_ok($snap; $req):
	if $req.view != "loaded" or $req.epoch.loadedRevision == null then false
	else ($snap.loadedEvidence // ($snap.loaded // {} | if type == "object" then .evidence else null end) // null) as $le
		| if ($le | type) != "object" or $le.verified != true then false
		  else ($le.components // ($snap.loaded // {} | if type == "object" then .components else null end) // null) as $comps
			| ($le.loadedRevision != null and $le.loadedRevision == $req.epoch.loadedRevision
			   and $le.runEpoch == $req.epoch.runEpoch and $le.bootId == $req.epoch.bootId and $le.wanEpoch == $req.epoch.wanEpoch
			   and (($le.readback == true or $le.componentsReadback == true)
					or ($comps != null and ($comps | type) == "object" and ($comps | length) > 0 and all($comps[]; . == "verified" or . == "unchanged" or ((type == "object") and .verified == true))))) end
	end;

def rt_biz_row_full($o):
	rt_biz_row($o) + {quotaEligible:($o.quotaEligible == true), v6Mode:($o.v6Mode // null), configTargetUid:($o.configTargetUid // null)};

def rt_build_v4_row($g; $v; $snap; $r; $i; $ref4; $sysInfo):
	($r.id | tostring) as $rid
	| ($ref4.binding // "inherit") as $b
	| (($r.enabled == null or (($r.enabled | tostring) != "0")) and ($ref4.active != false)) as $en
	| (rt_rule_match($r; $v; $snap)) as $m
	| (rt_has_match($m)) as $hasMatch
	| (if $b == "fixed" then rt_chain_info($g; $ref4; true; "4")
	   else {path:[], seq:[], code:null, ok:false, landingUid:null, landingLocator:null} end) as $ci
	| (if $b == "fixed" then
		(if $ci.ok then {action:"proxy", path:$ci.path, landingUid:$ci.landingUid, landingLocator:$ci.landingLocator, blocked:false, err:null}
		 else {action:"reject", path:$ci.path, landingUid:null, landingLocator:null, blocked:true, err:($ci.code // "REFERENCE_DANGLING")} end)
	   elif $b == "direct" then {action:"direct", path:[], landingUid:null, landingLocator:null, blocked:false, err:null}
	   elif $b == "reject" then {action:"reject", path:[], landingUid:null, landingLocator:null, blocked:false, err:null}
	   else
		(if ($sysInfo.path | length) > 0 and $sysInfo.code == null then
			{action:"proxy", path:$sysInfo.path, landingUid:$sysInfo.landingUid, landingLocator:$sysInfo.landingLocator, blocked:false, err:null}
		 else {action:"reject", path:[], landingUid:null, landingLocator:null, blocked:true, err:($sysInfo.code // "REFERENCE_DANGLING")} end)
	   end) as $t
	| ($t.blocked == true) as $blk
	| ($g.byLoc[($t.landingLocator // 0 | tostring)] // null) as $ln
	| rt_biz_row_full({
		sourcePosition:$i, id:$rid, origId:$rid, family:"4", match:$m,
		action:$t.action, path:$t.path, landingUid:$t.landingUid, landingLocator:$t.landingLocator,
		inheritSource:(if $b == "follow" or $b == "inherit" or $b == "legacy" then "system" else null end),
		source:(if $b == "fixed" or $b == "direct" or $b == "reject" then "explicit4" else "follow4" end),
		binding:$b, configInstalled:($en and $hasMatch), installed:($en and $hasMatch), blocked:$blk,
		stopReason:(if ($en | not) then "DISABLED" elif ($hasMatch | not) then "EMPTY_MATCH_SET" elif $blk then $t.err else null end),
		filterAaaa:false,
		configTargetIdentity:(if $b == "fixed" then (if $ln != null and $ln.identity != null then $ln.identity else ($ref4.uid // $t.landingUid // ($ref4.locator // 0 | tostring)) end) else null end),
		configTargetUid:(if $b == "fixed" then ($t.landingUid // $ref4.uid // null) else null end),
		quotaEligible:($en and $b == "fixed"), v6Mode:null
	  });

def rt_build_v6_row($g; $v; $snap; $r; $i; $ref6; $b4; $g6; $sysInfo; $entry6Eff; $wanP; $policy6):
	($r.id | tostring) as $rid
	| ($ref6.binding // "inherit") as $b
	| (($r.enabled == null or (($r.enabled | tostring) != "0")) and ($ref6.active != false)) as $en
	| (rt_rule_match($r; $v; $snap)) as $m
	| (rt_has_match($m)) as $hasMatch
	| ($b == "inherit" or $b == "legacy") as $isInh
	| (if ($g6.mode != "follow") and $policy6 == "override" then true else false end) as $skipByOverride
	| (if $b == "fixed" then rt_chain_info($g; $ref6; true; "6")
	   else {path:[], seq:[], code:null, ok:false, landingUid:null, landingLocator:null} end) as $ci
	| (if $b == "fixed" then
		(if $ci.ok then {action:"proxy", path:$ci.path, landingUid:$ci.landingUid, landingLocator:$ci.landingLocator, blocked:false, err:null, skipped:false, src:"explicit6", inh:null, fAaaa:false}
		 else {action:"reject", path:$ci.path, landingUid:null, landingLocator:null, blocked:true, err:($ci.code // "REFERENCE_DANGLING"), skipped:false, src:"explicit6", inh:null, fAaaa:false} end)
	   elif $b == "reject" then {action:"reject", path:[], landingUid:null, landingLocator:null, blocked:false, err:null, skipped:false, src:"explicit6", inh:null, fAaaa:true}
	   elif $b == "direct" then {action:"direct", path:[], landingUid:null, landingLocator:null, blocked:false, err:null, skipped:false, src:"explicit6", inh:null, fAaaa:false}
	   elif $b == "follow" then
		(($sysInfo.path | length) > 0 and $sysInfo.code == null and rt_l3_v6_blocked($g; $sysInfo.landingLocator)) as $sysL3Blk
		| if ($sysInfo.path | length) > 0 and $sysInfo.code == null and ($sysL3Blk | not) then
			{action:"proxy", path:$sysInfo.path, landingUid:$sysInfo.landingUid, landingLocator:$sysInfo.landingLocator, blocked:false, err:null, skipped:false, src:"follow6", inh:"system", fAaaa:false}
		  else {action:"reject", path:(if $sysL3Blk then $sysInfo.path else [] end), landingUid:null, landingLocator:null, blocked:true, err:(if $sysL3Blk then "L3_NO_V6_LOCAL_ADDR" else ($sysInfo.code // "REFERENCE_DANGLING") end), skipped:false, src:"follow6", inh:"system", fAaaa:false} end
	   else
		(if ($b4.action == "direct" or $b4.action == "reject") and ($b4.blocked | not) then
			{action:$b4.action, path:[], landingUid:null, landingLocator:null, blocked:false, err:null, skipped:false, src:"inherit4", inh:("v4:" + $rid), fAaaa:false}
		 elif $b4.blocked then
			{action:"reject", path:($b4.path // []), landingUid:null, landingLocator:null, blocked:true, err:($b4.stopReason // "REFERENCE_DANGLING"), skipped:false, src:"inherit4", inh:("v4:" + $rid), fAaaa:false}
		 elif $skipByOverride then
			{action:"proxy", path:($b4.path // []), landingUid:$b4.landingUid, landingLocator:$b4.landingLocator, blocked:false, err:null, skipped:true, src:"inherit4", inh:("v4:" + $rid), fAaaa:false}
		 else
			if rt_l3_v6_blocked($g; $b4.landingLocator) then
				{action:"reject", path:($b4.path // []), landingUid:null, landingLocator:null, blocked:true, err:"L3_NO_V6_LOCAL_ADDR", skipped:false, src:"inherit4", inh:("v4:" + $rid), fAaaa:false}
			else
				{action:"proxy", path:($b4.path // []), landingUid:$b4.landingUid, landingLocator:$b4.landingLocator, blocked:false, err:null, skipped:false, src:"inherit4", inh:("v4:" + $rid), fAaaa:false}
			end
		 end)
	   end) as $t
	| ($en and $hasMatch and ($t.skipped | not)) as $cfgInst
	| ($entry6Eff and ($wanP | not) and $cfgInst) as $inst
	| rt_biz_row_full({
		sourcePosition:$i, id:$rid, origId:$rid, family:"6", match:$m,
		action:$t.action, path:$t.path, landingUid:$t.landingUid, landingLocator:$t.landingLocator,
		inheritSource:$t.inh, source:$t.src, binding:$b,
		configInstalled:$cfgInst, installed:$inst, blocked:($t.blocked == true),
		stopReason:(if ($entry6Eff | not) then "ENTRY6_DISABLED" elif $wanP then "WAN6_PENDING" elif ($en | not) then "DISABLED" elif ($hasMatch | not) then "EMPTY_MATCH_SET" elif $t.skipped then "IPV6_OVERRIDE_SKIP" elif $t.blocked then $t.err else null end),
		filterAaaa:($t.fAaaa == true and $en),
		configTargetIdentity:(if $b == "fixed" then (if ($g.byLoc[($t.landingLocator // 0 | tostring)] // null) != null and $g.byLoc[($t.landingLocator // 0 | tostring)].identity != null then $g.byLoc[($t.landingLocator // 0 | tostring)].identity else ($ref6.uid // $t.landingUid // ($ref6.locator // 0 | tostring)) end) else null end),
		configTargetUid:(if $b == "fixed" then ($t.landingUid // $ref6.uid // null) else null end),
		quotaEligible:($en and $b == "fixed"), v6Mode:$b
	  });

def rt_target_or_sys($g; $spObj; $defaultInfo; $fam):
	(if ($spObj.targetUid // $spObj.target // null) != null then
		(rt_chain_info($g; rt_fixed_ref_for($spObj.targetUid // $spObj.target; ($spObj.front // null); $g.nodes); true; $fam)) as $ci
		| {action:(if $spObj.action != null then $spObj.action elif $ci.ok then "proxy" else "reject" end), path:(if $ci.ok then $ci.path else [] end),
		   landingUid:$ci.landingUid, landingLocator:$ci.landingLocator, ok:$ci.ok, code:$ci.code, explicitFixed:true}
	 else
		($spObj.action // $defaultInfo.action // "proxy") as $a
		| if ($defaultInfo.blocked == true) and ($spObj.action == null or $a == "proxy" or $a == "node" or $a == "fixed") then
			{action:"proxy", path:[], landingUid:null, landingLocator:null, ok:false, code:($defaultInfo.code // "REFERENCE_DANGLING"), explicitFixed:false}
		  elif ($fam == "6") and ($a == "proxy" or $a == "node" or $a == "fixed") and rt_l3_v6_blocked($g; $defaultInfo.landingLocator) then
			{action:"proxy", path:[], landingUid:null, landingLocator:null, ok:false, code:"L3_NO_V6_LOCAL_ADDR", explicitFixed:false}
		  else
			{action:$a, path:(if $a == "proxy" then ($defaultInfo.path // []) else [] end),
			 landingUid:(if $a == "proxy" then $defaultInfo.landingUid else null end),
			 landingLocator:(if $a == "proxy" then $defaultInfo.landingLocator else null end),
			 ok:true, code:null, explicitFixed:false}
		  end
	 end);

def rt_simple_special($fam0; $kind; $spRaw; $C; $defInfo):
($fam0 | tostring) as $fam |
	if $spRaw == null then {rows:[], blockers:[], issues:[]}
	else
		(if ($spRaw | type) == "boolean" then {enabled:$spRaw} else ($spRaw | if type == "object" then . else {} end) end) as $sp
		| ($sp.enabled != false and $sp.switch != false) as $sw
		| if ($sw | not) then {rows:[], blockers:[], issues:[]}
		  else
			(if $kind == "socks" then "socks" elif $kind == "api" then "api" elif $kind == "dnsRelay" then "dnsRelay" elif $kind == "statusProbe6" then "statusProbe6" else "statusProbe" end) as $skind
			| ($sp.id // (if $kind == "dnsRelay" then "dnsRelay" elif $kind == "socks" then "socks" elif $kind == "api" then "api" elif $kind == "statusProbe6" then "statusProbe6" else "statusProbe" end)) as $sid
			| (if (($sp.inboundTags // $sp.inbounds) | type) == "array" then ($sp.inboundTags // $sp.inbounds)
			   elif ($kind == "dnsRelay") and (($sp.listenPorts | type) == "array") then [ $sp.listenPorts[] | "dns_udp_" + tostring ]
			   elif $kind == "socks" then ["socks-in"]
			   elif $kind == "api" then ["api-in"]
			   elif $kind == "dnsRelay" then ["dns_udp_53"]
			   elif $kind == "statusProbe6" then ["tproxy-in-v6"]
			   else ["tproxy-in"] end) as $itags
			| (if $kind == "dnsRelay" then ["udp"]
			   else rt_protocols($sp.protocols // $sp.network // $sp.proto; (if $kind == "socks" then ["tcp","udp"] else ["tcp"] end)) end) as $protos
			| (if ($sp.ports // $sp.port // null) == null then "all" elif (($sp.ports // $sp.port) | type) == "number" then (($sp.ports // $sp.port) | tostring) else ($sp.ports // $sp.port) end) as $ports
			| (if ($sp.probeOnly != null) then $sp.probeOnly else ($kind == "statusProbe" or $kind == "statusProbe6") end) as $pOnly
			| (rt_target_or_sys($C.g; $sp; $defInfo; $fam)) as $t
			| ($t.action == "node" or $t.action == "fixed") as $isNodeA
			| (if $isNodeA then "proxy" else $t.action end) as $act0
			| ($act0 == "proxy" and ($t.ok | not)) as $blk
			| ($fam == "6" and (($C.entry6Eff | not) or $C.wanP)) as $famBlocked
			| (rt_sp_row({
				id:$sid, special:$skind, family:$fam,
				inboundTags:$itags, protocols:$protos, ports:$ports, probeOnly:$pOnly,
				action:(if $blk then "reject" else $act0 end), path:(if $act0 == "proxy" and ($blk | not) then ($t.path // []) else [] end),
				landingUid:(if $act0 == "proxy" and ($blk | not) then $t.landingUid else null end),
				landingLocator:(if $act0 == "proxy" and ($blk | not) then $t.landingLocator else null end),
				installed:($famBlocked | not), blocked:$blk,
				stopReason:(if $famBlocked then (if ($C.entry6Eff | not) then "ENTRY6_DISABLED" else "WAN6_PENDING" end) elif $blk then ($t.code // "REFERENCE_DANGLING") else null end),
				binding:($sp.binding // "special")
			  })) as $row
			| ($row | .match.probeOnly = ($pOnly == true)) as $row2
			| {rows:[$row2], blockers:[], issues:(if ($blk and ($famBlocked | not) and $t.code == "L3_NO_V6_LOCAL_ADDR") then [rt_block_issue("L3_NO_V6_LOCAL_ADDR"; ("special." + ($sid | rt_safe_tok)))] else [] end)}
		  end
	end;

def rt_webrtc_special($fam0; $C):
($fam0 | tostring) as $fam |
	(if $fam == "4" then "webrtc" else "webrtc6" end) as $wk
	| (if ($C.spc | has($wk)) then $C.spc[$wk] else null end) as $spW0
	| (if ($spW0 | type) == "boolean" then {enabled:$spW0} elif ($spW0 | type) == "object" then $spW0 else null end) as $spW
	| ([ $C.g.refs[]? | select(.role == "webrtc" and (.family == $fam or .family == "both")) ][0]) as $wref
	| (($C.kv.ss_basic_block_webrtc_action // "") | if . == "" then ($C.v.webrtcAction // "proxy") else . end | if . == "" then "proxy" else . end) as $wActKv
	| (if (($spW.action // "") | tostring) != "" then ($spW.action | tostring) else $wActKv end) as $wAct
	| (if ($wref != null and $wref.active != true) then false
	   elif ($wAct != "proxy") then false
	   elif $spW != null then ($spW.enabled != false and $spW.switch != false)
	   elif $fam == "4" then (($C.kv.ss_basic_block_webrtc == "1") or ($C.v.blockWebrtc == true) or ($C.v.webrtcEnabled == true))
	   else ((($C.kv.ss_basic_block_webrtc == "1") or ($C.v.blockWebrtc == true) or ($C.v.webrtcEnabled == true)) and (($C.kv.ss_basic_block_webrtc_ipv6 // "") != "0") and ($C.v.blockWebrtcIpv6 != false) and $C.g6.mode == "follow") end) as $sw
	| if ($sw | not) then {rows:[], blockers:[], issues:[]}
	  else
		($spW.ports // (if ($C.kv.ss_basic_block_webrtc_ports // "") == "all" then "all" else "3478-3481,5349,19302-19309" end)) as $ports
		| ($spW.inboundTags // (if $fam == "4" then ["tproxy-in"] else ["tproxy-in-v6"] end)) as $itags
		| (if $fam == "4" then "refs.rtc.webrtc.4" else "refs.rtc.webrtc.6" end) as $wpath
		| (if ($spW.targetUid // $spW.target // null) != null and ($spW.targetUid // $spW.target) != "follow" then
			(rt_chain_info($C.g; rt_fixed_ref_for($spW.targetUid // $spW.target; ($spW.front // null); $C.g.nodes); true; $fam)) + {isFixed:true, kind:"target"}
		 elif $wref != null and ($wref.binding == "fixed") then
			(rt_chain_info($C.g; $wref; true; $fam)) + {isFixed:true, kind:"target"}
		 elif $wref != null and ($wref.binding == "direct" or $wref.binding == "reject") then
			{action:$wref.binding, path:[], ok:true, isFixed:false, landingUid:null, landingLocator:null, code:null, kind:"action"}
		 elif ($wref == null and (($C.kv.ss_basic_block_webrtc_node // "") | test("^[1-9][0-9]{0,8}$"))) then
			(rt_chain_info($C.g; rt_fixed_ref_for($C.kv.ss_basic_block_webrtc_node; null; $C.g.nodes); true; $fam)) + {isFixed:true, kind:"target"}
		 else
			(($fam == "6") and ((($C.sysInfo.path // []) | length) > 0) and ($C.sysInfo.code == null) and rt_l3_v6_blocked($C.g; $C.sysInfo.landingLocator)) as $wSysL3Blk
			| if $wSysL3Blk then
				{action:"reject", path:($C.sysInfo.path // []), ok:false, isFixed:false, landingUid:null, landingLocator:null, code:"L3_NO_V6_LOCAL_ADDR", kind:"sys_l3_v6_block"}
			  else
				{action:"proxy", path:($C.sysInfo.path // []), ok:((($C.sysInfo.path // []) | length) > 0), isFixed:false,
				 landingUid:$C.sysInfo.landingUid, landingLocator:$C.sysInfo.landingLocator, code:$C.sysInfo.code, kind:"sys"}
			  end
		 end) as $t
		| if ($t.isFixed and ($t.ok | not)) then
			{rows:[], blockers:[rt_issue("WEBRTC_TARGET_INVALID"; $wpath; "repair"; "#89"; ($t.code // "REFERENCE_DANGLING"))],
			 issues:[rt_block_issue(($t.code // "REFERENCE_DANGLING"); $wpath)]}
		  else
			($t.kind == "sys_l3_v6_block") as $wL3Blk
			| ($t.kind == "action" and $t.action == "reject") as $isRej
			| (if $wL3Blk or $isRej then "reject" elif ($t.kind == "action" and $t.action == "direct") then "direct" else "proxy" end) as $act
			| ($fam == "6" and (($C.entry6Eff | not) or $C.wanP)) as $famBlk
			| (rt_sp_row({
				id:($spW.id // (if $fam == "4" then "rtc" else "rtc6" end)), special:(if $fam == "4" then "webrtc" else "webrtc6" end), family:$fam,
				inboundTags:$itags, protocols:["udp"], ports:$ports, probeOnly:false,
				action:$act, path:(if $act == "proxy" or $wL3Blk then ($t.path // []) else [] end),
				landingUid:(if $act == "proxy" then $t.landingUid else null end), landingLocator:(if $act == "proxy" then $t.landingLocator else null end),
				installed:($famBlk | not), blocked:$wL3Blk,
				stopReason:(if $famBlk then (if ($C.entry6Eff | not) then "ENTRY6_DISABLED" else "WAN6_PENDING" end) elif $wL3Blk then "L3_NO_V6_LOCAL_ADDR" else null end),
				binding:(if $t.isFixed then "fixed" elif $wL3Blk then "sys" else ($t.kind // "follow") end)
			  })) as $row
			| {rows:[$row], blockers:[], issues:(if ($wL3Blk and ($famBlk | not)) then [rt_block_issue("L3_NO_V6_LOCAL_ADDR"; $wpath)] else [] end)}
		  end
	  end;

def rt_g6_row($g6; $inst; $stopR):
	{position:0, sourcePosition:null, id:($g6.id // "global6"), origId:($g6.id // "global6"), kind:"global6", special:null, family:"6",
	 match:{kind:"any", domains:[], ips:[], ports:"all"}, matchDigest:rt_digest({kind:"global6"}),
	 entry:{inboundTags:["tproxy-in-v6"], protocols:["tcp","udp"], ports:"all"},
	 action:$g6.action, path:(if $g6.action == "proxy" then ($g6.path // []) else [] end),
	 landingUid:(if $g6.action == "proxy" then $g6.landingUid else null end), landingLocator:(if $g6.action == "proxy" then $g6.landingLocator else null end),
	 inheritSource:null, source:"global6", binding:$g6.mode, refFamily:"6",
	 configInstalled:true, installed:$inst, blocked:($g6.blocked == true),
	 stopReason:$stopR, filterAaaa:false, configTargetIdentity:null, quotaEligible:false, v6Mode:null};

def rt_def_row($defInfo; $fam; $inst; $stopR):
	{position:0, sourcePosition:null, id:"def", origId:"default", kind:"default", special:null, family:$fam,
	 match:{kind:"any", domains:[], ips:[], ports:"all"}, matchDigest:rt_digest({kind:"default"}),
	 entry:{inboundTags:null, protocols:["tcp","udp"], ports:"all"},
	 action:$defInfo.action, path:(if $defInfo.action == "proxy" then ($defInfo.path // []) else [] end),
	 landingUid:(if $defInfo.action == "proxy" then $defInfo.landingUid else null end), landingLocator:(if $defInfo.action == "proxy" then $defInfo.landingLocator else null end),
	 inheritSource:null, source:$defInfo.source, binding:($defInfo.action), refFamily:$fam,
	 configInstalled:true, installed:$inst, blocked:($defInfo.blocked == true),
	 stopReason:$stopR, filterAaaa:false, configTargetIdentity:null, quotaEligible:false, v6Mode:null};

def rt_specials_bundle($fam0; $C):
($fam0 | tostring) as $fam |
	(if ($C.spc | has("socks")) then $C.spc.socks else null end) as $socksRaw
	| (if ($C.spc | has("api")) then $C.spc.api else null end) as $apiRaw
	| (if ($C.spc | has("dnsRelay")) then $C.spc.dnsRelay elif ($C.spc | has("dns_relay")) then $C.spc.dns_relay else null end) as $dnsRaw
	| rt_simple_special($fam; "socks"; $socksRaw; $C; $C.sysInfo) as $s1
	| rt_simple_special($fam; "api"; $apiRaw; $C; {action:"direct", path:[], landingUid:null, landingLocator:null}) as $s2
	| rt_simple_special($fam; "dnsRelay"; $dnsRaw; $C; $C.sysInfo) as $s3
	| (if $fam == "4" then
			(if ($C.spc | has("statusProbe")) then $C.spc.statusProbe elif ($C.spc | has("status_probe")) then $C.spc.status_probe else null end) as $p4raw
			| (rt_simple_special(4; "statusProbe"; $p4raw; $C; $C.sysInfo)) as $p1
			| (rt_webrtc_special(4; $C)) as $w1
			| {pre:($s1.rows + $s2.rows + $s3.rows + $p1.rows + $w1.rows),
			   post:[], blockers:($s1.blockers + $s2.blockers + $s3.blockers + $p1.blockers + $w1.blockers),
			   issues:($s1.issues + $s2.issues + $s3.issues + $p1.issues + $w1.issues)}
		  else
			(if ($C.spc | has("statusProbe6")) then $C.spc.statusProbe6 elif ($C.spc | has("status_probe6")) then $C.spc.status_probe6 elif ($C.kv.ss_basic_proxy_ipv6 == "1" and $C.g6.mode == "node") then {enabled:true} else null end) as $p6raw
			| (rt_simple_special(6; "statusProbe6"; $p6raw; $C; {action:"proxy", path:($C.g6.path // []), landingUid:$C.g6.landingUid, landingLocator:$C.g6.landingLocator, blocked:($C.g6.blocked == true), code:($C.g6.code // null)})) as $p6
			| (rt_webrtc_special(6; $C)) as $w6
			| {pre:($s1.rows + $s2.rows + $s3.rows), post:($p6.rows + $w6.rows),
			   blockers:($s1.blockers + $s2.blockers + $s3.blockers + $p6.blockers + $w6.blockers),
			   issues:($s1.issues + $s2.issues + $s3.issues + $p6.issues + $w6.issues)}
		  end);

def rt_norm_lists($v):
	(($v.lists // []) | if type == "array" then . else [] end) as $larr
	| [ $larr[] | select(type == "object") | . as $l
		| (($l.list // $l.kind // $l.type // $l.side // "") | tostring | ascii_downcase) as $side
		| (if $side == "direct" or $side == "bypass" or $side == "white" or $side == "whitelist" then "direct"
		   elif $side == "proxy" or $side == "gfw" or $side == "black" or $side == "blacklist" then "proxy"
		   else "other" end) as $sd
		| select($sd != "other")
		| [ (($l.domains // $l.domain // []) | if type == "array" then . else [.] end)[] | rt_norm_dom(.) | select(. != "") ] | rt_uniq as $ds
		| [ (($l.ips // $l.ip // $l.cidrs // $l.cidr // []) | if type == "array" then . else [.] end)[] | select(rt_valid_cidr(.)) ] | rt_uniq as $is
		| {side:$sd, line:($l.line // $l.row // $l.index // 0), id:($l.id // null), domains:$ds, ips:$is} ];

def rt_list_conflicts($occ):
	([ $occ[] | . as $a | select($a.side == "direct") | $a.domains[] as $d
	     | ([ $occ[] | select(.side == "proxy" and (.domains | index($d)) != null) ] | .[0]) as $b
	     | select($b != null) | {domain:$d, directLine:$a.line, proxyLine:$b.line} ]);

def rt_list_coverage_hints($occ):
	([ $occ[] as $a | $a.domains[] as $ad | $occ[] as $b | $b.domains[] as $bd
	   | select($ad != $bd and ($bd | endswith("." + $ad)))
	   | {parent:$ad, child:$bd, parentSide:$a.side, parentLine:$a.line, childSide:$b.side, childLine:$b.line} ])
	| reduce .[] as $h ([]; if any(.[]; .parent == $h.parent and .child == $h.child and .parentSide == $h.parentSide and .childSide == $h.childSide) then . else . + [$h] end);

def rt_source_policies($v; $snap; $nodeV4Only):
	(($v.dnsSources // $snap.dnsSources // []) | if type == "array" then . else [] end) as $srcs
	| [ $srcs[] | select(type == "object") | . as $s | (rt_norm_dom($s.domain // $s.host // "")) as $d | select($d != "")
		| (($s.policy // {}) | if type == "object" then . else {} end) as $pol
		| (($s.kind // $s.role // "business") | tostring) as $k
		| {domain:$d, kind:$k, source:(($s.source // $s.origin // "explicit") | tostring | .[0:64]), sourceId:(($s.sourceId // $s.uid // $s.id // "") | tostring | .[0:64]),
		   group:(($pol.group // $s.group // (if $k == "node" or $k == "front" then "node" else "business" end)) | tostring | gsub("[^A-Za-z0-9._-]"; "_") | .[0:32]),
		   upstream:(($pol.upstream // $s.upstream // "default") | if type == "string" then .[0:64] else "default" end),
		   aaaa:(($pol.aaaa // $s.aaaa) // (if ($k == "node" or $k == "front") and $nodeV4Only then "filter" else "keep" end))} ] as $occ
	| [ ($occ | map(.domain) | rt_uniq)[] as $d
		| ([ $occ[] | select(.domain == $d) ]) as $rows
		| ([ $rows[] | {group, upstream, aaaa} ] | rt_uniq) as $pols
		| ($v.choiceOrder // $snap.choiceOrder // null) as $co
		| (if ($pols | length) <= 1 then {p:($pols[0] // {group:"business",upstream:"default",aaaa:"keep"}), by:"single"}
		   elif ($co | type) == "array" then
			(reduce $co[] as $c ({hit:null};
				if .hit != null then .
				else
					([ $pols[] | select(if ($c | type) == "object" then (. == $c or .group == ($c.group // "")) else (.group == ($c | tostring) or .upstream == ($c | tostring)) end) ][0]) as $h
					| if $h != null then .hit = $h else . end
				end)) as $cr
			| if $cr.hit != null then {p:$cr.hit, by:"choice_order"} else {p:$pols[0], by:"input_order"} end
		   else {p:$pols[0], by:"input_order"} end) as $choice
		| {domain:$d, sources:([ $rows[] | {source, sourceId, kind} ] | unique | sort_by(.source, .kind, .sourceId)), sourceNames:([ $rows[].source ] | unique | sort),
		   policyConflict:(($pols | length) > 1), policy:$choice.p, chosenBy:$choice.by,
		   aaaa:(if any($rows[]; .kind == "node" or .kind == "front") and $nodeV4Only then "filter" else ($choice.p.aaaa // "keep") end)} ];

def rt_acl_ids($items):
	([ $items[] | select(.kind == "row" and .valid == true and .applicable == true) | .id ]) as $rids
	| ([ $items[] | select(.kind == "default" and .valid == true and .applicable == true) ]) as $defs
	| if ($defs | length) > 0 then
		$rids + [if ($rids | index("rest")) == null then "rest" else "default" end]
	  else $rids end;

def rt_fault($code; $path; $retry; $exp; $obs): {fault:{code:$code, path:$path, retry:$retry, expected:$exp, observed:$obs}};
def rt_param_conflict($req; $snap; $v):
	($v.kv // {}) as $kv
	| (if ($v.params | type) == "object" then $v.params elif ($snap.params | type) == "object" then $snap.params else {} end) as $p
	| {view:(if ($p.view != null) then $p.view elif ($v.view != null) then $v.view elif ($snap.view != null and $req.view != "draft") then $snap.view else null end),
	   resolver:(if ($p.resolver != null) then $p.resolver elif ($v.resolver != null) then $v.resolver else null end),
	   nodeV4Only:(if ($p.nodeV4Only != null) then $p.nodeV4Only elif ($v.nodeV4Only != null) then $v.nodeV4Only
	               elif ($kv | type) == "object" and ($kv | has("ss_basic_node_ipv4_only")) then (($kv.ss_basic_node_ipv4_only | tostring) == "1") else null end),
	   entry6:(if ($p.entry6 != null) then $p.entry6 elif ($v.entry6 != null) then $v.entry6
	           elif ($kv | type) == "object" and ($kv | has("ss_basic_proxy_ipv6")) then (($kv.ss_basic_proxy_ipv6 | tostring) == "1") else null end),
	   policy6:(if ($p.policy6 // $v.policy6) != null then ($p.policy6 // $v.policy6)
	            elif (($kv.ss_basic_proxy_ipv6_priority // "") == "override" or ($kv.ss_basic_proxy_ipv6_priority // "") == "fallback") then $kv.ss_basic_proxy_ipv6_priority else null end)} as $bounds
	| (if ($snap.snapshotId != null and ($snap.snapshotId | type) == "string" and $snap.snapshotId != $req.snapshotId) then "snapshotId"
	   elif ($snap.epoch != null and ($snap.epoch | type) == "object" and (($snap.epoch | rt_canon) != ($req.epoch | rt_canon))) then "epoch"
	   else null end) as $topBad
	| if $topBad != null then rt_fault("CONFLICT"; $topBad; "preview"; null; null)
	  else
		([ "view","resolver","nodeV4Only","entry6","policy6" ] as $ks
		 | reduce $ks[] as $k ({bad:null}; if .bad != null then . else (if ($bounds[$k] != null and $bounds[$k] != $req[$k]) then .bad = $k else . end) end) | .bad) as $k
		| if $k != null then rt_fault("CONFLICT"; $k; "preview"; $bounds[$k]; $req[$k]) else null end
	  end;

def compute_routes_compile:
	. as $mi | ($mi.req) as $req | ($mi.snap) as $snap | ($mi.ctx // {}) as $ctx
	| (rt_norm_view($snap; $req)) as $nv
	| ($nv.view) as $v
	| (rt_param_conflict($req; $snap; $v)) as $pcf
	| if $pcf != null then $pcf
	  else
		(make_graph($v; {}; $nv.anytlsUdp; $nv.edition; false)) as $g
		| ($v.capabilities // $snap.capabilities // {} | if type == "object" then . else {} end) as $caps
		| ($req.entry6 and ($caps.entry6 != false) and ($caps.tproxy6 != false)) as $entry6Eff
		| (rt_wan6_pending($v; $snap; $req.epoch)) as $wanP
		| (if ($entry6Eff | not) then "disabled" elif $wanP then "pending" else "active" end) as $runtime6
		| (rt_chain_info($g; rt_sys_ref($g); false; "4")) as $sysCi
		| {path:($sysCi.path // []), landingUid:$sysCi.landingUid, landingLocator:$sysCi.landingLocator, code:$sysCi.code, action:"proxy"} as $sysInfo
		| (rt_global6_info($v; $snap; $v.kv; $g)) as $g6
		| (rt_def_info($v; $g; $sysInfo; "4")) as $defInfo
		| (rt_def_info($v; $g; $sysInfo; "6")) as $defInfo6
		| (rt_acl_input($snap; $v; $req; [])) as $aclIn
		| ($aclIn | compute_acl_normalize) as $aclRaw
		| if ($aclRaw | has("__fault")) then rt_fault("INVALID_REQUEST"; "acl"; "preview"; null; null)
		  else
			($req.view == "draft" and ($aclIn.draft != null)) as $aclUseAfter
			| (if $aclUseAfter then $aclRaw.after else {acl4:$aclRaw.acl4, acl6:$aclRaw.acl6, issues:$aclRaw.issues} end) as $aclC
			| (rt_acl_ids($aclC.acl4)) as $acl4Ids
			| (rt_acl_ids($aclC.acl6)) as $acl6Ids
			| ([ range(0; ($v.rules | length)) as $i | ($v.rules[$i]) as $r
				 | (rt_ref_find($v.refs; $r.id; "4")) as $rf4
				 | rt_build_v4_row($g; $v; $snap; $r; $i; $rf4; $sysInfo) ]) as $b4pre
			| ([ range(0; ($v.rules | length)) as $i | ($v.rules[$i]) as $r
				 | (rt_ref_find($v.refs; $r.id; "6")) as $rf6
				 | rt_build_v6_row($g; $v; $snap; $r; $i; $rf6; $b4pre[$i]; $g6; $sysInfo; $entry6Eff; $wanP; $req.policy6) ]) as $b6
			| ($v.special // {} | if type == "object" then . else {} end) as $spc
			| {v:$v, snap:$snap, kv:$v.kv, g:$g, sysInfo:$sysInfo, g6:$g6, entry6Eff:$entry6Eff, wanP:$wanP, spc:$spc} as $C
			| (rt_specials_bundle(4; $C)) as $sb4
			| (rt_specials_bundle(6; $C)) as $sb6
			| ($sb4.pre + $b4pre + $sb4.post + [rt_def_row($defInfo; "4"; true; null)]) as $seq4raw
			| ($sb6.pre + $b6 + $sb6.post
			   + (if $g6.mode != "follow" then [rt_g6_row($g6; ($entry6Eff and ($wanP | not)); (if ($entry6Eff | not) then "ENTRY6_DISABLED" elif $wanP then "WAN6_PENDING" elif ($g6.blocked == true) then ($g6.code // "REFERENCE_DANGLING") else null end))] else [] end)
			   + [rt_def_row($defInfo6; "6"; ($entry6Eff and ($wanP | not)); (if ($entry6Eff | not) then "ENTRY6_DISABLED" elif $wanP then "WAN6_PENDING" elif ($defInfo6.blocked == true and $defInfo6.code == "L3_NO_V6_LOCAL_ADDR") then "L3_NO_V6_LOCAL_ADDR" else null end))]) as $seq6raw
			| [range(0; ($seq4raw | length)) as $i | $seq4raw[$i] + {position:$i}] as $rows4
			| [range(0; ($seq6raw | length)) as $i | $seq6raw[$i] + {position:$i}] as $rows6
			| ($rows4 + $rows6) as $allRows
			| ($v.rawRuleCount // ($v.rules | length)) as $storedRows
			| ([ $allRows[] | select(.kind == "business" and .quotaEligible and .configTargetUid != null) | .configTargetUid ] | rt_uniq | length) as $configuredTargets
			| ([ ($rows4 + $rows6)[] | select(.installed and (.blocked | not) and .action == "proxy" and .landingUid != null) | .landingUid ] | rt_uniq | length) as $runtimeTargets
			| ($defInfo.action == "direct" and ($defInfo.blocked | not)) as $directFb
			| (([ $b4pre[] | select(.installed and (.blocked | not) and rt_has_match_fam(.match; "4")) ] | length)
			   + ([ $b6[] | select(.installed and (.blocked | not) and rt_has_match_fam(.match; "6")) ] | length)) as $validDirectRules
			| ( (
				[ $rows4[] | select((.kind == "business" or .kind == "special") and .installed and .action == "proxy" and (.blocked | not)) | .path[] ]
				+ [ $rows6[] | select((.kind == "business" or .kind == "special" or .kind == "global6") and .installed and .action == "proxy" and (.blocked | not)) | .path[] ]
				+ (if $sysInfo.code == null then ($sysInfo.path // []) else [] end)
				+ (if $defInfo.action == "proxy" and ($defInfo.blocked | not) then ($defInfo.path // []) else [] end)
			  ) | rt_uniq) as $activeUids
			| ([ $activeUids[] as $u | ($g.byUid[$u] // null) as $n | select($n != null) | (rt_node_dns($g; $n.locator; $snap)) + {uid:$u, locator:$n.locator} ]) as $nodeDns
			| ([ $nodeDns[] | select((.literal4 | not) and (.literal6 | not) and ((.noServer | not) or $req.nodeV4Only)) | node_lookup_decision({nodeV4Only:$req.nodeV4Only, nodeA:.aCount, nodeAAAA:.aaaaCount, wan6:($wanP | not), dialerA:1, business6:[]}) | select(.code == "NO_NODE_A") ]) as $noANodes
			| (if $req.nodeV4Only and (($noANodes | length) > 0) then [rt_block_issue("NO_NODE_A"; "nodeV4Only")]
			   elif (($noANodes | length) > 0) then [rt_block_issue("NO_NODE_A"; "nodeLookup")] else [] end) as $noAIss
			| ([ $nodeDns[] | select(.literal6) | select($wanP and ($snap.reachability.v6 == false or $snap.wan6 == false)) ] | length) as $lit6Bad
			| (rt_norm_lists($v)) as $normLists
			| (rt_list_conflicts($normLists)) as $lc
			| (rt_list_coverage_hints($normLists)) as $lcov
			| (rt_source_policies($v; $snap; $req.nodeV4Only)) as $srcPol
			| ([ $b4pre[] | select(.kind == "business" and .blocked and .stopReason != null) | rt_block_issue((.stopReason | if type == "string" and test("^[A-Z0-9_]{1,64}$") then . else "TARGET_INVALID" end); ("rules." + (.id | rt_safe_tok))) ]
				+ [ $b6[] | select(.kind == "business" and .blocked and .stopReason != null and ($entry6Eff and ($wanP | not))) | rt_block_issue((.stopReason | if type == "string" and test("^[A-Z0-9_]{1,64}$") then . else "TARGET_INVALID" end); ("rules." + (.id | rt_safe_tok))) ]
				+ (if ($entry6Eff and ($wanP | not) and $g6.mode == "node" and $g6.blocked == true and $g6.code == "L3_NO_V6_LOCAL_ADDR") then [rt_block_issue("L3_NO_V6_LOCAL_ADDR"; "global6")] else [] end)
				+ (if ($entry6Eff and ($wanP | not) and $g6.mode == "follow" and $defInfo6.blocked == true and $defInfo6.code == "L3_NO_V6_LOCAL_ADDR") then [rt_block_issue("L3_NO_V6_LOCAL_ADDR"; "fallback.6")] else [] end)
				+ (if ($aclC.issues | type) == "array" then $aclC.issues else [] end)) as $nonBlockIssues
			| (if ($caps.dnsQuery == false) or ($caps.dns == false) then false else true end) as $dnsQueryOk
			| ($dnsQueryOk and ($caps.aaaaFilter != false) and ($caps.dnsAaaaFilter != false)) as $dnsAaaaCap
			| ([ $srcPol[] | select(.policyConflict) | rt_issue("DNS_POLICY_CONFLICT"; ("dnsSources." + (.domain | rt_safe_tok)); "preview"; null; .policy.group) ]) as $srcIss
			| (if ($dnsAaaaCap | not) then [rt_issue("DNS_CAPABILITY_LIMITED"; "resolver"; "preview"; "AAAA filter capability"; $req.resolver)] else [] end) as $dnsCapIss
			| ([ $lc[] as $c | {code:"LIST_CONFLICT", path:("lists." + ($c.domain | rt_safe_tok)), retry:"preview", writes:0, requestId:null, expected:("direct row " + ($c.directLine|tostring)), observed:("proxy row " + ($c.proxyLine|tostring))} ]) as $listIss
			| ([ $lcov[] as $h | rt_issue("LIST_COVERAGE_HINT"; ("lists." + ($h.child | rt_safe_tok)); "preview"; ($h.parentSide + " row " + ($h.parentLine|tostring) + " " + $h.parent); ($h.childSide + " row " + ($h.childLine|tostring))) ]) as $listCovIss
			| (([ $rows4[] | select(.installed) | .id ] | sort | group_by(.) | map(select(length > 1) | .[0]))
				+ ([ $rows6[] | select(.installed) | .id ] | sort | group_by(.) | map(select(length > 1) | .[0])) | rt_uniq) as $dupIds
			| ([ $dupIds[] | rt_issue("DUPLICATE_RULE_ID"; ("rules." + (. | rt_safe_tok)); "repair"; "unique row id"; .) ]) as $dupIss
			| (($sb4.blockers + $sb6.blockers + $noAIss + $dupIss)
			   + (if $storedRows > 16 then [rt_issue("ROW_LIMIT"; "rules"; "repair"; 16; $storedRows)] else [] end)
			   + (if $configuredTargets > 8 then [rt_issue("TARGET_LIMIT"; "configuredTargets"; "repair"; 8; $configuredTargets)] else [] end)
			   + (if ($directFb and $validDirectRules == 0) then [rt_issue("EMPTY_DIRECT_FALLBACK"; "fallback"; "repair"; "add_valid_or_change_default"; 0)] else [] end)) as $blockersRaw
			| ($blockersRaw + $nonBlockIssues + $sb4.issues + $sb6.issues + $srcIss + $dnsCapIss + $listIss + $listCovIss + (if $lit6Bad > 0 then [rt_issue("NODE_UNREACHABLE"; "nodeV4Only"; "repair"; null; "literal6 entry unreachable")] else [] end)) as $issuesAll0
			| (reduce $issuesAll0[] as $i ([]; if any(.[]; .code == $i.code and .path == $i.path) then . else . + [$i] end)) as $issuesAll
			| ($blockersRaw | length == 0) as $okCompile
			| ($rows4 | map(select(.installed) | .id)) as $order4Full
			| ($rows6 | map(select(.installed) | .id)) as $order6Full
			| ([ $rows4[] | select(.configInstalled and ((.kind == "business") or (.kind == "list")) and (.blocked | not) and (((.match.domains // []) | length) > 0 or ((.match.fullDomains // []) | length) > 0 or ((.match.keywords // []) | length) > 0)) | .id ]) as $dns4Full
			| ([ $rows6[] | select(.configInstalled and ((.kind == "business") or (.kind == "list")) and (.blocked | not) and (((.match.domains // []) | length) > 0 or ((.match.fullDomains // []) | length) > 0 or ((.match.keywords // []) | length) > 0)) | .id ]) as $dns6Full
			| (reduce $nodeDns[] as $nd ({}; .[$nd.uid] = (if ($nd.noServer == true) then "unavailable" elif $req.nodeV4Only then (if ($nd.aCount > 0 or $nd.literal4) then "A" elif $nd.literal6 then (if $wanP then "unavailable" else "AAAA" end) else "unavailable" end) else (if ($nd.aCount > 0 and $nd.aaaaCount > 0) then "dual" elif $nd.aCount > 0 then "A" elif $nd.aaaaCount > 0 then "AAAA" else "unavailable" end) end))) as $nluRaw
			| (if (($req.entry6 | not) or ($entry6Eff | not)) then ($nluRaw | with_entries(if .value == "AAAA" then .value = "none" else . end)) else $nluRaw end) as $nluMap
			| {version:{view:$req.view, savedRevision:$req.epoch.savedRevision, loadedRevision:(if $req.view == "loaded" then $req.epoch.loadedRevision else null end)},
			   rulesDigest:rt_digest({rules:[ $v.rules[] | . as $rr | {id:$rr.id, enabled:$rr.enabled, ipv6:rt_rule_v6_mode($rr), target:(rt_rule_v4_raw($rr)), target6:(rt_rule_v6_raw($rr)), preset:($rr.preset // null), customHash:rt_hash32($rr.custom_b64 // "")} ], refs:$v.refs}),
			   resourcesDigest:rt_digest({matchSets:($v.matchSets // $snap.matchSets // $v.ruleMaterials // $snap.ruleMaterials // null), presets:($v.presets // $snap.presets // null), customPresets:($v.customPresets // $snap.customPresets // null), siteAssets:($v.siteAssets // $snap.siteAssets // null), ipAssets:($v.ipAssets // $snap.ipAssets // null)}),
			   global6:$g6, global6Spec:($v.global6 // $snap.global6 // null), specialSpec:($v.special // null), fallbackSpec:($v.fallback // $snap.fallback // null), fallback:$defInfo, rows:$allRows,
			   lists:$normLists,
			   acl:{input:$aclIn, acl4:$aclC.acl4, acl6:$aclC.acl6},
			   nodeLookupMap:$nluMap, dnsSourcePolicies:$srcPol,
			   entryCaps:($caps + {entry6:$req.entry6, entry6Eff:$entry6Eff, entry6Runtime:$entry6Eff}),
			   epoch:$req.epoch, resolver:$req.resolver, policy6:$req.policy6, nodeV4Only:$req.nodeV4Only} as $binding
			| ("T" + rt_hash32($binding | rt_canon)) as $computedTid
			| (if $okCompile then $computedTid else null end) as $tid
			| {schema:1, kind:"fss4-route-table", tableId:$tid, snapshotId:$req.snapshotId, view:$req.view, schemaVer:$v.schema, resolver:$req.resolver,
			   nodeV4Only:$req.nodeV4Only, entry6:$req.entry6, entry6Runtime:$entry6Eff, policy6:$req.policy6, epoch:$req.epoch,
			   evidence:(if rt_loaded_ok($snap; $req) then "loaded" else "predicted" end),
			   loadedEvidence:(if rt_loaded_ok($snap; $req) then ($snap.loadedEvidence // $snap.loaded.evidence) else null end),
			   rows:$allRows, lists:$normLists, shuntIngressMode:($v.kv.ss_basic_shunt_ingress_mode // ""),
			   sysInfo:{path:($sysInfo.path // []), landingUid:$sysInfo.landingUid, landingLocator:$sysInfo.landingLocator, code:$sysInfo.code, v6L3Blocked:(($sysInfo.path | length) > 0 and $sysInfo.code == null and rt_l3_v6_blocked($g; $sysInfo.landingLocator))},
			   configuredOrder6:([ $seq6raw[] | select(.configInstalled) | .id ]),
			   runtime6:$runtime6, aclInput:$aclIn, aclUseAfter:$aclUseAfter,
			   global6:{mode:$g6.mode, id:$g6.id, action:$g6.action}, defAction:$defInfo.action,
			   dnsCaps:{queryOk:$dnsQueryOk, aaaaFilterOk:$dnsAaaaCap}, dnsSourcePolicies:$srcPol,
			   nodeLookupMap:$nluMap,
			   rowDigest:rt_digest($allRows),
			   bindingDigest:rt_digest($binding), issues:$issuesAll} as $tbl
			| {tableId:$tid, order4:(if $okCompile then $order4Full else [] end), order6:(if $okCompile then $order6Full else [] end),
			   dns4:(if $okCompile then $dns4Full else [] end), dns6:(if $okCompile then $dns6Full else [] end),
			   acl4:$acl4Ids, acl6:$acl6Ids, storedRows:$storedRows, configuredTargets:$configuredTargets, runtimeTargets:$runtimeTargets,
			   issues:$issuesAll} as $out
			| {out:$out, table:(if $okCompile then $tbl else null end), candidate:($tbl + {published:$okCompile}),
			   meta:{result:(if ($blockersRaw | length) == 0 then "ok" else $blockersRaw[0].code end), canApply:$okCompile,
			         keepOld:($okCompile | not), repair:(if any($blockersRaw[]; .code == "EMPTY_DIRECT_FALLBACK") then "add_valid_or_change_default" else null end),
			         hypotheticalOnly:true, applied:false, writes:0, published:$okCompile, runtime6:$runtime6, config6:(if (($v.rules | length) > 0) then ($b6[0].v6Mode // "inherit") else "inherit" end),
			         configOrder6:$tbl.configuredOrder6, change4:false, listConflicts:$lc, listCoverageHints:$lcov, sourcePolicies:$srcPol,
			         nodeLookups:([ $nodeDns[] | {uid, literal4, literal6, query:(if $req.nodeV4Only then "A" elif .aCount > 0 then "A" else "AAAA" end), reuseAAAA:(($req.nodeV4Only | not) and (.literal6 | not)), cacheDropped:($req.nodeV4Only and .hasCachedAAAA), aCount, aaaaCount} ])}} 
			end
	  end;

def rt_ingress_tag($dev):
	if ($dev.entry == "lan" or $dev.entry == "tproxy-in" or $dev.entry == "tproxy-in-v6") then (if $dev.family == "6" then "tproxy-in-v6" else "tproxy-in" end)
	else $dev.entry end;

def rt_ingress_ok($row; $dev):
	($row.entry.inboundTags // null) as $tags
	| if ($row.match.probeOnly // false) then
		(if $row.family == "6" then ($dev.entry == "status_probe6" or $dev.entry == "statusProbe6" or $dev.entry == "status_probe" or $dev.entry == "statusProbe")
		 else ($dev.entry == "status_probe" or $dev.entry == "statusProbe") end)
	  elif $tags == null or ($tags | length) == 0 then true
	  else
		(rt_ingress_tag($dev)) as $it
		| (($tags | index($it)) != null) or (($tags | index($dev.entry)) != null)
		  or ($row.special == "socks" and $dev.entry == "socks") or ($row.special == "api" and $dev.entry == "api")
		  or ($row.special == "dnsRelay" and ($dev.entry == "dns_relay" or $dev.entry == "dnsRelay"))
		  or (($row.special == "webrtc" or $row.special == "webrtc6") and $dev.entry == "webrtc")
	end;

def rt_row_matches($row; $dev; $dom):
	if ($row.installed | not) then false
	elif $row.kind == "default" then true
	elif (rt_ingress_ok($row; $dev) | not) then false
	elif (($row.entry.protocols // ["tcp","udp"]) | type) == "array" and (($row.entry.protocols // ["tcp","udp"]) | length) > 0 and (($row.entry.protocols | index($dev.transport)) == null) then false
	elif (rt_port_in_spec($dev.port; $row.entry.ports) | not) then false
	elif (rt_port_in_spec($dev.port; $row.match.ports) | not) then false
	elif $row.kind == "special" or $row.kind == "global6" then true
	else
		(($dom != "" and (any(($row.match.domains // [])[]?; rt_dom_match(.; $dom))
			or any(($row.match.fullDomains // [])[]?; . == $dom)
			or any(($row.match.keywords // [])[]?; ($dom | contains(.)))))
		or rt_addr_in_ips($dev.address; ($row.match.ips // [])))
	end;

def rt_first_match($rows; $dev; $dom):
	reduce $rows[] as $r ({done:false, row:null}; if .done then . elif rt_row_matches($r; $dev; $dom) then .done = true | .row = $r else . end) | .row;

def rt_dom_row_match($row; $dom):
	if $dom == "" then false
	else (any(($row.match.domains // [])[]?; rt_dom_match(.; $dom))
		or any(($row.match.fullDomains // [])[]?; . == $dom)
		or any(($row.match.keywords // [])[]?; ($dom | contains(.)))) end;

def rt_first_dom_row($rows; $dom):
	reduce $rows[] as $r ({done:false, row:null}; if .done then . elif rt_dom_row_match($r; $dom) then .done = true | .row = $r else . end) | .row;

def rt_is_dedicated_entry($dev; $rows):
	($dev.entry) as $e
	| if (["lan","router","ext","tproxy-in","tproxy-in-v6"] | index($e)) != null then false
	  elif (["socks-in","socks","api-in","api","dns_relay","dnsRelay","status_probe","statusProbe","status_probe6","statusProbe6"] | index($e)) != null then true
	  elif ($e | startswith("dns_udp_")) then true
	  else any(($rows // [])[]?; .kind == "special" and ((["socks","api","dnsRelay","statusProbe","statusProbe6"] | index(.special)) != null) and (((.entry.inboundTags // []) | index($e)) != null)) end;

def rt_list_match($lists; $side; $dom; $addr):
	([ ($lists // [])[]? | select(.side == $side)
		| select(($dom != "" and any((.domains // [])[]?; rt_dom_match(.; $dom))) or rt_addr_in_ips($addr; (.ips // []))) ][0] // null);

def rt_path_nlu($t; $path; $luid):
	(if (($path // []) | length) > 0 then $path elif $luid != null then [$luid] else [] end) as $hops
	| if ($hops | length) == 0 then "unavailable"
	  else
		([ $hops[] | (($t.nodeLookupMap // {})[.] // "unavailable") | if ($t.entry6Runtime == false and . == "AAAA") then "none" else . end ]) as $vals
		| if any($vals[]; . == "unavailable") then "unavailable"
		  elif any($vals[]; . == "none") then "none"
		  elif all($vals[]; . == "dual") then "dual"
		  elif all($vals[]; . == "A" or . == "dual") then "A"
		  elif all($vals[]; . == "AAAA" or . == "dual") then "AAAA"
		  else (if $t.nodeV4Only == true then "A" else "dual" end) end
	  end;

def rt_base_evidence($table; $req; $aclEv):
	if $aclEv == "unknown" then "unknown"
	elif ($table.evidence == "loaded" and ($table.loadedEvidence // null) != null and ($table.loadedEvidence | type) == "object") then
		($table.loadedEvidence) as $le
		| if ($le.loadedRevision == $req.epoch.loadedRevision and $le.runEpoch == $req.epoch.runEpoch and $le.bootId == $req.epoch.bootId and $le.wanEpoch == $req.epoch.wanEpoch) then "loaded" else "predicted" end
	else "predicted" end;

def rt_probe_matches($rec; $req; $tr):
	($req.device) as $d
	| if ($rec | type) != "object" then false
	  else
		($rec.initiator // $rec.origin // "") as $init
		| ($rec.observed // null) as $obs
		| ($rec.runEpoch // ($rec.epoch.runEpoch // null)) as $rRun
		| (if ($rec | has("loadedRevision")) then $rec.loadedRevision else ($rec.epoch.loadedRevision // null) end) as $lRev
		| (($rec | has("source4")) and ($rec.source4 | type) == "string" and ($rec.source4 == $d.source4))
		  and (($rec | has("mac")) and ($rec.mac | type) == "string" and (($rec.mac | ascii_downcase) == ($d.mac | ascii_downcase)))
		  and $rec.realRequest == true
		  and ($init | type) == "string" and ($init | length) > 0 and ($init != "router" and $init != "system_probe" and $init != "router_probe")
		  and (($rec.scope // "") != "router") and (($rec.initiatorType // "") != "router")
		  and ($rec.family == $d.family) and (($rec.entry // null) == $d.entry)
		  and ($rec.transport == $d.transport) and ($rec.port == $d.port)
		  and (if $d.domain != null then (($rec.domain | type) == "string" and (rt_norm_dom($rec.domain) == rt_norm_dom($d.domain))) else ($rec.domain // null) == null end)
		  and (($rec.address // null) == ($d.address // null))
		  and ($rRun != null and $rRun == $req.epoch.runEpoch)
		  and ($req.epoch.loadedRevision != null and $lRev != null and $lRev == $req.epoch.loadedRevision)
		  and (if $rec.bootId != null then $rec.bootId == $req.epoch.bootId else true end)
		  and (if $rec.wanEpoch != null then $rec.wanEpoch == $req.epoch.wanEpoch else true end)
		  and (if ($rec.epoch | type) == "object" then
			(($rec.epoch.bootId == null or $rec.epoch.bootId == $req.epoch.bootId) and ($rec.epoch.wanEpoch == null or $rec.epoch.wanEpoch == $req.epoch.wanEpoch) and ($rec.epoch.runEpoch == null or $rec.epoch.runEpoch == $req.epoch.runEpoch))
			else true end)
		  and (($obs | type) == "object" and (($obs.action != null) or ($obs.ruleId != null) or ($obs.path != null)))
		  and ($obs.action == null or $obs.action == $tr.action)
		  and ($obs.ruleId == null or $obs.ruleId == $tr.ruleId)
		  and ($obs.path == null or $obs.path == $tr.path)
	  end;

def rt_acl_dec_for($table; $req; $aclProbe):
	(($table.aclInput) + {probes:[$aclProbe], epoch:$req.epoch}) as $ain
	| ($ain | compute_acl_normalize) as $aout
	| if ($aout | has("__fault")) then null
	  else
		(if ($table.aclUseAfter == true) then ($aout.after.decisions // []) else ($aout.decisions // []) end) as $decs
		| ([ $decs[] | select(.probeId == "__tr" and .family == $req.device.family) ][0] // null)
	  end;

def compute_routes_trace:
	. as $ti | ($ti.req) as $req | ($ti.table) as $t | ($ti.ctx // {}) as $ctx
	| if ($t == null or ($t | type) != "object" or ($t.tableId // null) != $req.tableId or ($t.rows | type) != "array" or ($t.epoch | type) != "object") then
		rt_fault("STALE_TABLE"; "tableId"; "preview"; null; null)
	  else
		($t.epoch) as $te
		| ($req.epoch) as $re
		| (if ($t.rowDigest != null and rt_digest($t.rows) != $t.rowDigest) then true
		   elif ($te.bootId != $re.bootId or $te.wanEpoch != $re.wanEpoch or $te.runEpoch != $re.runEpoch or $te.savedRevision != $re.savedRevision or $te.resourceDigest != $re.resourceDigest or $te.capabilityDigest != $re.capabilityDigest) then true
		   elif $t.view == "loaded" and $te.loadedRevision != $re.loadedRevision then true
		   else false end) as $stale
		| if $stale then rt_fault("STALE_TABLE"; "tableId"; "preview"; null; null)
		  else
			($req.device) as $dev
			| rt_norm_dom($dev.domain) as $dom
			| if ($dev.family != "4" and $dev.family != "6") or (($dev.domain == null or $dev.domain == "") and ($dev.address == null or $dev.address == "")) or ($dev.domain != null and $dom == "") then
				rt_fault("INVALID_REQUEST"; "data.device.domain"; "preview"; null; null)
			  else
				($t.rows | map(select(.family == $dev.family)) | sort_by(.position)) as $famRows
				| (rt_is_dedicated_entry($dev; $t.rows)) as $isDedicated
				| ([ $famRows[] | select(.installed and (.kind == "business") and (.blocked | not)) | . ] | map(select(rt_row_matches(.; $dev; $dom))) | length > 0) as $svcOk
				| {id:"__tr", entry:(if ($dev.entry == "router" or $dev.entry == "ext") then "router" else "lan" end),
				   source4:$dev.source4, source6:"", mac:$dev.mac, transport:$dev.transport, port:$dev.port,
				   domain:(if $dom == "" then null else $dom end), address:$dev.address, dnsSource:$dev.dnsSource, serviceMatched:null} as $aclProbe
				| (if $isDedicated then null else rt_acl_dec_for($t; $req; $aclProbe) end) as $ad
				| ($t.dnsCaps // {queryOk:true, aaaaFilterOk:true}) as $dcaps
				| ([ $t.rows[] | select(.family == "6" and .configInstalled and ((.kind == "business") or (.kind == "list")) and (.blocked | not) and (((.match.domains // []) | length) > 0 or ((.match.fullDomains // []) | length) > 0 or ((.match.keywords // []) | length) > 0))] | sort_by(.position)) as $dns6Rows
				| (if $dom == "" then null else rt_first_dom_row($dns6Rows; $dom) end) as $dr6
				| (if $dom == "" then null else ([ ($t.dnsSourcePolicies // [])[]? | select(.domain == $dom) ][0] // null) end) as $spol
				| (($dr6 != null and ($dr6.filterAaaa == true)) or ($spol != null and $spol.aaaa == "filter")) as $wantFilterA
				| (if $dom == "" then "not_applicable" elif ($dcaps.queryOk == false) then "unknown" else "keep" end) as $dnsA
				| (if $dom == "" then "not_applicable" elif ($dcaps.queryOk == false) then "unknown" elif $wantFilterA and ($dcaps.aaaaFilterOk != false) then "filter" elif $wantFilterA then "unknown" else "keep" end) as $dnsAAAA
				| ($ad // {entered:false, aclId:null, rowIndex:null, effective:{mode:null, action:"none"}, source:"acl", reason:"ACL_UNAVAILABLE", outcome:"unknown", result:"unknown", notEnteredReason:"ACL_UNAVAILABLE", hijack:false, evidence:"unknown", dns:{hijack:false}, skipped:[]}) as $aclD
				| (rt_base_evidence($t; $req; (if $isDedicated then "predicted" else ($aclD.evidence // "predicted") end))) as $ev
				| ($dev.entry == "router" or $dev.entry == "ext") as $isRouter
				| ($spol // {aaaa:(if ($dr6 != null and $dr6.filterAaaa == true) then "filter" else "keep" end), group:null} | if type == "object" then . else null end) as $dnsPolDetail
				| (if ($dev.family == "6" and ($t.entry6Runtime == false or $t.entry6 == false)) then
						{entered:false, family:$dev.family, aclId:null, ruleId:null, action:"none", mode:null, source:"entry6", path:[],
						 nodeLookup:"none", dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:false, ext:false, evidence:$ev, reason:"ENTRY6_DISABLED"}
						+ {__detail:{result:"not_entered", outcome:"not_entered", fallthrough:false, domainInferred:false, landingLocator:null, usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}, notEnteredReason:"ENTRY6_DISABLED"}}
				   elif ($dev.family == "6" and $t.runtime6 == "pending") then
						{entered:false, family:$dev.family, aclId:(if $isDedicated then null else ($aclD.aclId // null) end), ruleId:null, action:"none", mode:(if $isDedicated then null else ($aclD.effective.mode // null) end), source:"wan6", path:[],
						 nodeLookup:"none", dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if $isDedicated then false elif ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end), ext:false, evidence:$ev, reason:"WAN6_PENDING"}
						+ {__detail:{result:"pending", outcome:"pending", fallthrough:false, domainInferred:false, runtime6:"pending", landingLocator:null, usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}, notEnteredReason:"WAN6_PENDING"}}
				   elif (($isDedicated | not) and ($aclD.entered != true)) then
						{entered:false, family:$dev.family, aclId:($aclD.aclId // null), ruleId:null,
						 action:(if ($aclD.effective.action // "") == "direct" or $aclD.reason == "MODE_0_BYPASS" then "direct" else "none" end),
						 mode:($aclD.effective.mode // null), source:($aclD.source // "acl"), path:[], nodeLookup:"none",
						 dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end),
						 ext:false, evidence:$ev, reason:($aclD.reason // "NOT_ENTERED")}
						+ {__detail:{result:($aclD.outcome // "not_entered"), outcome:($aclD.outcome // "not_entered"), fallthrough:false, domainInferred:false, landingLocator:null, usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}, notEnteredReason:($aclD.notEnteredReason // $aclD.reason)}}
				   elif (($isDedicated | not) and ($aclD.effective.mode != null) and ($aclD.effective.mode != 7)) then
						($aclD.effective.mode) as $em
						| (rt_list_match($t.lists; "direct"; $dom; $dev.address)) as $hitDir
						| (rt_list_match($t.lists; "proxy"; $dom; $dev.address)) as $hitPrx
						| (if $em == 1 then
							(if $hitDir != null then {act:"direct", src:"list_direct", rsn:"LIST_DIRECT"}
							 elif $hitPrx != null then {act:"proxy", src:"list_proxy", rsn:"LIST_PROXY"}
							 else {act:"direct", src:"mode_1", rsn:"NON_SHUNT_MODE"} end)
						   elif $em == 5 then
							(if $hitDir != null then {act:"direct", src:"list_direct", rsn:"LIST_DIRECT"}
							 else {act:"proxy", src:"mode_5", rsn:"NON_SHUNT_MODE"} end)
						   elif $em == 6 then
							(if $hitPrx != null then {act:"proxy", src:"list_proxy", rsn:"LIST_PROXY"}
							 elif $hitDir != null then {act:"direct", src:"list_direct", rsn:"LIST_DIRECT"}
							 else {act:"direct", src:"mode_6", rsn:"NON_SHUNT_MODE"} end)
						   else
							(if $hitPrx != null then {act:"proxy", src:"list_proxy", rsn:"LIST_PROXY"}
							 elif $hitDir != null then {act:"direct", src:"list_direct", rsn:"LIST_DIRECT"}
							 else {act:"proxy", src:("mode_" + ($em | tostring)), rsn:"NON_SHUNT_MODE"} end)
						   end) as $nm
						| ($t.sysInfo // {path:[], landingUid:null, landingLocator:null, code:"REFERENCE_DANGLING"}) as $si
						| ($dev.family == "6" and $nm.act == "proxy" and ($si.v6L3Blocked == true)) as $sL3V6Blk
						| ($nm.act == "proxy" and (($si.code != null) or (($si.path | length) == 0) or $sL3V6Blk)) as $sblk
						| (if $sblk then "blocked" else $nm.act end) as $tact
						| (if $tact == "proxy" then ($si.path // []) else [] end) as $tpath
						| (if $sblk then "unavailable" elif $tact != "proxy" then "none" else rt_path_nlu($t; $tpath; $si.landingUid) end) as $nlu
						| {entered:true, family:$dev.family, aclId:($aclD.aclId // null), ruleId:null, action:$tact,
						   mode:$em, source:$nm.src, path:$tpath, nodeLookup:$nlu,
						   dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end),
						   ext:($isRouter and ($aclD.entered == true)), evidence:$ev, reason:(if $sL3V6Blk then "L3_NO_V6_LOCAL_ADDR" elif $sblk then ($si.code // "REFERENCE_DANGLING") else $nm.rsn end)}
						+ {__detail:{result:(if $isRouter then "ext_policy" elif $sblk then "blocked" else "matched" end),
							outcome:(if $sblk then "blocked" else "matched" end),
							fallthrough:false, domainInferred:false, landingLocator:(if $tact == "proxy" then $si.landingLocator else null end),
							landingUid:(if $tact == "proxy" then $si.landingUid else null end), origId:null, kind:"mode",
							usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}, dnsPolicy:$dnsPolDetail,
							skipReasons:($aclD.skipped // []), aclReason:($aclD.reason // null), probeUsed:false}}
				   else
					(if ($isDedicated | not) then
						(rt_list_match($t.lists; "direct"; $dom; $dev.address)) as $hd
						| (rt_list_match($t.lists; "proxy"; $dom; $dev.address)) as $hp
						| if ($t.shuntIngressMode == "5" and $hd != null) or ($t.shuntIngressMode != "5" and $hp == null and $hd != null) then $hd else null end
					 else null end) as $shuntDirectList
					| if $shuntDirectList != null then
						{entered:true, family:$dev.family, aclId:($aclD.aclId // null), ruleId:null, action:"direct",
						 mode:($aclD.effective.mode // null), source:"list_direct", path:[], nodeLookup:"none",
						 dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end),
						 ext:($isRouter and ($aclD.entered == true)), evidence:$ev, reason:"LIST_DIRECT"}
						+ {__detail:{result:(if $isRouter then "ext_policy" else "matched" end), outcome:"matched",
							fallthrough:false, domainInferred:false, landingLocator:null, landingUid:null, origId:($shuntDirectList.id // null), kind:"list",
							usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}, dnsPolicy:$dnsPolDetail,
							skipReasons:($aclD.skipped // []), aclReason:($aclD.reason // null), probeUsed:false}}
					  else
						(rt_first_match($famRows; $dev; $dom)) as $row
						| if $row == null then
							{entered:false, family:$dev.family, aclId:(if $isDedicated then null else ($aclD.aclId // null) end), ruleId:null, action:"none", mode:(if $isDedicated then null else ($aclD.effective.mode // null) end), source:"none", path:[],
							 nodeLookup:"none", dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if $isDedicated then false elif ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end), ext:(($isDedicated | not) and $isRouter), evidence:$ev, reason:"NO_ROUTE"}
							+ {__detail:{result:"not_entered", outcome:"not_entered", fallthrough:false, domainInferred:false, landingLocator:null, usedGlobal:false, dns:{A:$dnsA, AAAA:$dnsAAAA}}}
						  else
							($row.blocked == true) as $rblk
							| (if $rblk then "blocked" else $row.action end) as $tact
							| ($row.landingUid // (if ($row.path | length) > 0 then $row.path[-1] else null end)) as $luid
							| (if $rblk then "unavailable" elif $tact != "proxy" then "none" else rt_path_nlu($t; ($row.path // []); $luid) end) as $nlu
							| (if ($row.kind == "default" and (($rblk and $row.stopReason == "L3_NO_V6_LOCAL_ADDR") | not)) then "NO_SERVICE_MATCH" elif $rblk then ($row.stopReason // "TARGET_INVALID") elif (($isDedicated | not) and (($aclD.result // "") == "next_acl")) then "NEXT_ACL" else "FIRST_MATCH" end) as $treason
							| {entered:true, family:$dev.family, aclId:(if $isDedicated then null else ($aclD.aclId // null) end), ruleId:($row.id // null), action:$tact,
							   mode:(if $isDedicated then null else ($aclD.effective.mode // null) end), source:($row.source // "rule"), path:($row.path // []), nodeLookup:$nlu,
							   dnsA:$dnsA, dnsAAAA:$dnsAAAA, hijack:(if $isDedicated then false elif ($aclD.dns.hijack | type) == "boolean" then $aclD.dns.hijack else false end),
							   ext:(($isDedicated | not) and $isRouter and ($aclD.entered == true)), evidence:$ev, reason:$treason}
							+ {__detail:{result:(if (($isDedicated | not) and $isRouter) then "ext_policy" elif $rblk then "blocked" elif $row.kind == "default" then "fallback" elif (($isDedicated | not) and (($aclD.result // "") == "next_acl")) then "next_acl" else "matched" end),
								outcome:(if $rblk then "blocked" elif $row.kind == "default" then "fallback" else "matched" end),
								fallthrough:false, domainInferred:false, landingLocator:($row.landingLocator // null), landingUid:$luid, origId:($row.origId // $row.id), kind:$row.kind,
								usedGlobal:($row.kind == "global6"), dns:{A:$dnsA, AAAA:$dnsAAAA}, dnsPolicy:$dnsPolDetail,
								skipReasons:(if $isDedicated then [] else ($aclD.skipped // []) end), aclReason:(if $isDedicated then null else ($aclD.reason // null) end), probeUsed:false}}
						  end
					  end
				   end) as $wrapped
				| ([ ($ctx.probes // [])[]? | select(rt_probe_matches(.; $req; $wrapped)) ][0] // null) as $pm
				| ($wrapped | if ($pm != null and (.evidence != "unknown")) then (.evidence = "probe" | .__detail.probeUsed = true) else . end) as $wFinal
				| {trace:($wFinal | del(.__detail)), detail:$wFinal.__detail}
			  end
		  end
	  end;
'
fss4_routes_pick_jq() {
	fss4_pick_jq
}

fss4_routes_fault_envelope() {
	local jq_bin="$1" method="$2" code="$3" path="$4" retry="$5"
	"${jq_bin}" -cn --arg m "${method}" --arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
		'{v:1, method:$m, kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null, expected:null, observed:null}}'
}

fss4_routes_validate_request() {
	local jq_bin="$1" method="$2" raw_file="$3" out="$4" dup_json prog_file
	prog_file="${out}.jq"
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${raw_file}" 2>/dev/null) || return 1
	case "${dup_json}" in true|false) ;; *) return 1 ;; esac
	printf '%s\n%s\n' "${FSS4_ACL_PURE_JQ}" "${FSS4_ROUTES_VALIDATE_JQ}" > "${prog_file}" 2>/dev/null || return 1
	"${jq_bin}" -s --argjson dupKeys "${dup_json}" --arg method "${method}" -f "${prog_file}" "${raw_file}" > "${out}" 2>/dev/null
	local rc=$?
	rm -f "${prog_file}" 2>/dev/null || true
	return ${rc}
}

fss4_routes_read_json_file() {
	local jq_bin="$1" src="$2" dst="$3" dup_json
	[ -f "${src}" ] && [ ! -L "${src}" ] || return 1
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${src}" 2>/dev/null) || return 1
	[ "${dup_json}" = "false" ] || return 1
	"${jq_bin}" -e -s 'if length == 1 and (.[0] | type) == "object" then .[0] else empty end' "${src}" > "${dst}" 2>/dev/null
}

fss4_routes_pick_snapshot() {
	local jq_bin="$1" container="$2" sid="$3" dst="$4"
	"${jq_bin}" -e -c --arg id "${sid}" '
		if (.snapshots | type) == "object" and (.snapshots | has($id)) then .snapshots[$id]
		elif (.routeSnapshots | type) == "object" and (.routeSnapshots | has($id)) then .routeSnapshots[$id]
		elif (.snapshots | type) == "array" then ([.snapshots[]? | select(type == "object" and ((.snapshotId // .id) == $id))][0] // null)
		elif (.snapshotId // null) == $id then .
		elif (.[$id] | type) == "object" then .[$id]
		else null end
		| if (type == "object") then . else empty end
	' "${container}" > "${dst}" 2>/dev/null
}

fss4_routes_load_snapshot() {
	local jq_bin="$1" sid="$2" dst="$3"
	local tmpc="${dst}.container"
	if [ -n "${FSS4_ROUTES_SNAPSHOT_FILE:-}" ]; then
		fss4_routes_read_json_file "${jq_bin}" "${FSS4_ROUTES_SNAPSHOT_FILE}" "${tmpc}" || return 1
		fss4_routes_pick_snapshot "${jq_bin}" "${tmpc}" "${sid}" "${dst}" || return 1
		return 0
	fi
	if [ -n "${FSS4_MOCK_STORE_FILE:-}" ] && [ -f "${FSS4_MOCK_STORE_FILE}" ]; then
		fss4_routes_read_json_file "${jq_bin}" "${FSS4_MOCK_STORE_FILE}" "${tmpc}" || return 1
		fss4_routes_pick_snapshot "${jq_bin}" "${tmpc}" "${sid}" "${dst}" || return 1
		return 0
	fi
	return 1
}

fss4_routes_write_test_model() {
	fss4_write_test_model "$1" "$2"
}

fss4_routes_pure() (
	local filter="$1" input="${2:-}" jq_bin pf
	jq_bin="$(fss4_routes_pick_jq)" || return 1
	pf="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-rtp")" || return 1
	chmod 600 "${pf}" 2>/dev/null || true
	trap 'rm -f "${pf}"' EXIT
	printf '%s\n%s\n%s\n%s\n' "${FSS4_ACL_PURE_JQ}" "${FSS4_REFS_PURE_JQ}" "${FSS4_ROUTES_PURE_JQ}" "${filter}" > "${pf}" 2>/dev/null || return 1
	if [ -n "${input}" ]; then
		"${jq_bin}" -c -f "${pf}" "${input}"
	else
		"${jq_bin}" -c -f "${pf}"
	fi
)

fss4_routes_table_dir() {
	[ -n "${FSS4_ROUTES_TABLE_DIR:-}" ] || return 1
	printf '%s\n' "${FSS4_ROUTES_TABLE_DIR}"
}

fss4_routes_publish_table() {
	local jq_bin="$1" model_out="$2" tdir tid tmpdst
	[ -n "${FSS4_ROUTES_TABLE_DIR:-}" ] || return 1
	tid="$("${jq_bin}" -r '.out.tableId // empty' "${model_out}" 2>/dev/null)" || return 1
	"${jq_bin}" -e '.out.tableId | test("^T[0-9a-f]{32}$")' "${model_out}" >/dev/null 2>&1 || return 1
	tdir="$(fss4_routes_table_dir)"
	case "${tdir}" in ""|"/") return 1 ;; esac
	[ ! -L "${tdir}" ] || return 1
	mkdir -p "${tdir}" 2>/dev/null || return 1
	chmod 700 "${tdir}" 2>/dev/null || true
	tmpdst="${tdir}/.pub.$$"
	"${jq_bin}" -c '{v:1, kind:"fss4-route-table", table:.table}' "${model_out}" > "${tmpdst}" 2>/dev/null || return 1
	chmod 600 "${tmpdst}" 2>/dev/null || true
	mv -f "${tmpdst}" "${tdir}/${tid}.json" 2>/dev/null || { rm -f "${tmpdst}" 2>/dev/null || true; return 1; }
	return 0
}

fss4_routes_load_table_for_trace() {
	local jq_bin="$1" tid="$2" dst="$3" tdir cand
	if [ -n "${FSS4_ROUTES_TABLE_FILE:-}" ] && [ -f "${FSS4_ROUTES_TABLE_FILE}" ]; then
		if fss4_routes_read_json_file "${jq_bin}" "${FSS4_ROUTES_TABLE_FILE}" "${dst}.src" 2>/dev/null; then
			if "${jq_bin}" -e -c --arg id "${tid}" '
				if (.table | type) == "object" and .table.tableId == $id then .table
				elif .tableId == $id then .
				elif (.tables | type) == "object" and (.tables | has($id)) then .tables[$id]
				elif (.tables | type) == "array" then ([.tables[]? | select(type == "object" and .tableId == $id)][0] // empty)
				else empty end
			' "${dst}.src" > "${dst}" 2>/dev/null; then
				return 0
			fi
		fi
	fi
	tdir="${FSS4_ROUTES_TABLE_DIR:-}"
	if [ -n "${tdir}" ] && "${jq_bin}" -e -n --arg id "${tid}" '$id | test("^T[0-9a-f]{32}$")' >/dev/null 2>&1; then
		cand="${tdir}/${tid}.json"
		if [ -f "${cand}" ] && [ ! -L "${cand}" ] && fss4_routes_read_json_file "${jq_bin}" "${cand}" "${dst}.wrap" 2>/dev/null; then
			if "${jq_bin}" -e -c --arg id "${tid}" '.table | select(type == "object" and .tableId == $id)' "${dst}.wrap" > "${dst}" 2>/dev/null; then
				return 0
			fi
		fi
	fi
	if [ -n "${FSS4_ROUTES_SNAPSHOT_FILE:-}" ] && [ -f "${FSS4_ROUTES_SNAPSHOT_FILE}" ]; then
		if fss4_routes_read_json_file "${jq_bin}" "${FSS4_ROUTES_SNAPSHOT_FILE}" "${dst}.sfile" 2>/dev/null; then
			if "${jq_bin}" -e -c --arg id "${tid}" '
				(if (.tables | type) == "object" then .tables[$id] else null end)
				// (if (.tables | type) == "array" then ([.tables[]? | select(type == "object" and .tableId == $id)][0] // null) else null end)
				// (if (.table | type) == "object" and .table.tableId == $id then .table elif .tableId == $id then . else null end)
				| if (type == "object" and .rows != null) then . else empty end
			' "${dst}.sfile" > "${dst}" 2>/dev/null; then
				return 0
			fi
		fi
	fi
	return 1
}

fss4_routes_emit_model_result() {
	local jq_bin="$1" method="$2" model_out="$3" mode="$4" work="$5"
	if "${jq_bin}" -e 'has("fault")' "${model_out}" >/dev/null 2>&1; then
		"${jq_bin}" -c --arg m "${method}" '
			.fault as $f
			| ($f.code | tostring) as $c0 | (if ($c0 | test("^[A-Z0-9_]{1,64}$")) then $c0 else "INVALID_REQUEST" end) as $c
			| ($f.path | tostring | gsub("[^A-Za-z0-9_.:-]"; "_")) as $p0
			| (if ($p0 | length) > 0 and ($p0 | length) <= 128 then $p0 else "data" end) as $p
			| {v:1, method:$m, kind:"error", data:{code:$c, path:$p,
			   retry:(if $f.retry == "repair" then "repair" else "preview" end), writes:0, requestId:null,
			   expected:(if ($f.expected == null or ($f.expected | type) == "number" or ($f.expected | type) == "boolean" or ($f.expected | type) == "string") then ($f.expected | if type == "string" then .[0:64] else . end) else null end),
			   observed:(if ($f.observed == null or ($f.observed | type) == "number" or ($f.observed | type) == "boolean" or ($f.observed | type) == "string") then ($f.observed | if type == "string" then .[0:64] else . end) else null end)}}
		' "${model_out}" 2>/dev/null
		return 0
	fi
	if [ "${mode}" = "compile" ]; then
		if "${jq_bin}" -e '.out.tableId != null' "${model_out}" >/dev/null 2>&1 && [ -n "${FSS4_ROUTES_TABLE_DIR:-}" ]; then
			if ! fss4_routes_publish_table "${jq_bin}" "${model_out}"; then
				fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_WRITE_ERROR" "tableStore" "preview"
				return 0
			fi
		fi
		if [ "${FSS4_TEST_MODE:-}" = "1" ] && [ -n "${FSS4_ROUTES_DETAIL_OUT:-}" ]; then
			fss4_routes_write_test_model "${model_out}" "${FSS4_ROUTES_DETAIL_OUT}"
		fi
		"${jq_bin}" -c '{v:1, method:"routes.compile", kind:"response", data:.out}' "${model_out}" 2>/dev/null
	else
		if [ "${FSS4_TEST_MODE:-}" = "1" ] && [ -n "${FSS4_ROUTES_DETAIL_OUT:-}" ]; then
			fss4_routes_write_test_model "${model_out}" "${FSS4_ROUTES_DETAIL_OUT}"
		fi
		"${jq_bin}" -c '{v:1, method:"routes.trace", kind:"response", data:.trace}' "${model_out}" 2>/dev/null
	fi
}

fss4_routes_compile() (
	umask 077
	local method="routes.compile" jq_bin work fault_path sid
	jq_bin="$(fss4_routes_pick_jq)" || {
		printf '%s\n' '{"v":1,"method":"routes.compile","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	}
	work="$(fss4_mktemp_dir "fss4-rtc")" || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cat > "${work}/req.raw" 2>/dev/null || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	}
	if ! fss4_routes_validate_request "${jq_bin}" "${method}" "${work}/req.raw" "${work}/req.valid.json"; then
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.valid.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path // "data"' "${work}/req.valid.json" 2>/dev/null)"
		case "${fault_path}" in *[!A-Za-z0-9_.:-]*|"") fault_path="data" ;; esac
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi
	"${jq_bin}" -c '.data' "${work}/req.valid.json" > "${work}/data.json" 2>/dev/null || return 0
	sid="$("${jq_bin}" -r '.snapshotId' "${work}/data.json")"
	if ! fss4_routes_load_snapshot "${jq_bin}" "${sid}" "${work}/snap.json"; then
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "SNAPSHOT_NOT_FOUND" "snapshotId" "preview"
		return 0
	fi
	printf '{}\n' > "${work}/ctx.json"
	"${jq_bin}" -c -n --slurpfile req "${work}/data.json" --slurpfile snap "${work}/snap.json" --slurpfile ctx "${work}/ctx.json" \
		'{req:$req[0], snap:$snap[0], ctx:$ctx[0]}' > "${work}/model_in.json" 2>/dev/null || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelInput" "preview"
		return 0
	}
	printf '%s\n%s\n%s\ncompute_routes_compile\n' "${FSS4_ACL_PURE_JQ}" "${FSS4_REFS_PURE_JQ}" "${FSS4_ROUTES_PURE_JQ}" > "${work}/model.jq"
	"${jq_bin}" -c -f "${work}/model.jq" "${work}/model_in.json" > "${work}/model_out.json" 2>/dev/null || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelExec" "preview"
		return 0
	}
	fss4_routes_emit_model_result "${jq_bin}" "${method}" "${work}/model_out.json" "compile" "${work}"
	return 0
)

fss4_routes_trace() (
	umask 077
	local method="routes.trace" jq_bin work fault_path tid
	jq_bin="$(fss4_routes_pick_jq)" || {
		printf '%s\n' '{"v":1,"method":"routes.trace","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	}
	work="$(fss4_mktemp_dir "fss4-rtt")" || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cat > "${work}/req.raw" 2>/dev/null || return 0
	if ! fss4_routes_validate_request "${jq_bin}" "${method}" "${work}/req.raw" "${work}/req.valid.json"; then
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.valid.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path // "data"' "${work}/req.valid.json" 2>/dev/null)"
		case "${fault_path}" in *[!A-Za-z0-9_.:-]*|"") fault_path="data" ;; esac
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi
	"${jq_bin}" -c '.data' "${work}/req.valid.json" > "${work}/data.json" 2>/dev/null || return 0
	tid="$("${jq_bin}" -r '.tableId' "${work}/data.json")"
	if ! fss4_routes_load_table_for_trace "${jq_bin}" "${tid}" "${work}/table.json"; then
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STALE_TABLE" "tableId" "preview"
		return 0
	fi
	printf '{}\n' > "${work}/ctx.json"
	if [ -n "${FSS4_ROUTES_EVIDENCE_FILE:-}" ]; then
		if ! fss4_routes_read_json_file "${jq_bin}" "${FSS4_ROUTES_EVIDENCE_FILE}" "${work}/ctx.json"; then
			fss4_routes_fault_envelope "${jq_bin}" "${method}" "CONFLICT" "evidence" "preview"
			return 0
		fi
	fi
	"${jq_bin}" -c -n --slurpfile req "${work}/data.json" --slurpfile table "${work}/table.json" --slurpfile ctx "${work}/ctx.json" \
		'{req:$req[0], table:$table[0], ctx:$ctx[0]}' > "${work}/model_in.json" 2>/dev/null || return 0
	printf '%s\n%s\n%s\ncompute_routes_trace\n' "${FSS4_ACL_PURE_JQ}" "${FSS4_REFS_PURE_JQ}" "${FSS4_ROUTES_PURE_JQ}" > "${work}/model.jq"
	"${jq_bin}" -c -f "${work}/model.jq" "${work}/model_in.json" > "${work}/model_out.json" 2>/dev/null || {
		fss4_routes_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelExec" "preview"
		return 0
	}
	fss4_routes_emit_model_result "${jq_bin}" "${method}" "${work}/model_out.json" "trace" "${work}"
	return 0
)

if [ "${0##*/}" = "ss_fss4_routes.sh" ]; then
	if [ "$#" -gt 1 ]; then
		fss4_routes_fault_envelope "$(fss4_routes_pick_jq 2>/dev/null || printf jq)" "routes.compile" "INVALID_REQUEST" "request" "preview"
		exit 0
	fi
	case "${1:-routes.compile}" in
	routes.compile) fss4_routes_compile ;;
	routes.trace) fss4_routes_trace ;;
	*)
		fss4_routes_fault_envelope "$(fss4_routes_pick_jq 2>/dev/null || printf jq)" "${1:-routes.compile}" "INVALID_REQUEST" "method" "preview" 2>/dev/null || true
		;;
	esac
fi
