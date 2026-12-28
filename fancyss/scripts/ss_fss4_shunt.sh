#!/bin/sh

# Fancyss Horizon 4.0 #124 shunt apply mock adapter (on #107 PR 3 exec router).
# Scope: shunt.apply -> fss4_shunt_exec / fss4_shunt_preview / fss4_shunt_precheck.
# Operates ONLY on mock store (via router fss4_exec_store_write_doc) and mock scope state
# (FSS4_MOCK_SCOPE_STATE_FILE, atomically replaced 0600 with optimistic hash readback).
# Never invokes DBus, xray, iptables, ip6tables, nft, service, nslookup or any real network action.
# Plans, receipts, stages, faults and jq argv never carry node passwords, UUIDs or server URLs.

FSS4_SHUNT_SCOPE="shunt.apply"
FSS4_SHUNT_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_SHUNT_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_SHUNT_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview || [ -z "${FSS4_EPOCH_VALID_JQ:-}" ]; then
	for fss4_sh_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_SHUNT_SCRIPT_DIR}/ss_fss4_change.sh" \
		"${FSS4_EXEC_SCRIPT_DIR:-}/ss_fss4_change.sh" "./ss_fss4_change.sh" \
		"fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_sh_cand}" ] && [ -f "${fss4_sh_cand}" ] && [ "${fss4_sh_cand##*/}" != "ss_fss4_shunt.sh" ]; then
			. "${fss4_sh_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_txn_load_evidence || ! fss4_has_fn fss4_exec_store_write_doc; then
	for fss4_sh_txn_cand in "${FSS4_TXN_SH:-}" "${FSS4_SHUNT_SCRIPT_DIR}/ss_fss4_txn.sh" \
		"${FSS4_EXEC_SCRIPT_DIR:-}/ss_fss4_txn.sh" "./ss_fss4_txn.sh" \
		"fancyss/scripts/ss_fss4_txn.sh" "/koolshare/scripts/ss_fss4_txn.sh"; do
		if [ -n "${fss4_sh_txn_cand}" ] && [ -f "${fss4_sh_txn_cand}" ] && [ "${fss4_sh_txn_cand##*/}" != "ss_fss4_shunt.sh" ]; then
			. "${fss4_sh_txn_cand}"
			if fss4_has_fn fss4_exec_store_write_doc; then break; fi
		fi
	done
fi

FSS4_SHUNT_JQ_LIB='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def uid_of:
	if (((._identity // "") | tostring) != "") then (._identity | tostring)
	elif (((.uid // "") | tostring) != "") then (.uid | tostring)
	else ("L" + (._id | tostring)) end;
def conn_spec:
	del(._id, .id, .name, .alias, .remarks, .remark, ._identity, .uid, ._source, ._profile_id, .locator, .order, .index);
def parse_obj($s):
	try ($s | fromjson) catch (try ($s | @base64d | fromjson) catch null);
def parse_rules($s):
	if ($s | type) == "array" then $s
	elif ($s | type) == "string" and ($s | length) > 0 then (parse_obj($s) // [])
	else [] end;
def kv_nodes($kv):
	([ $kv | to_entries[] | select(.key | test("^fss_node_[0-9]+$")) |
		(.key | sub("^fss_node_"; "")) as $id |
		(parse_obj($kv[.key]) | select(type == "object") | . as $n | ($n + {_id: (($n._id // $id) | tostring)})) ]) as $v2
	| ([ $kv | to_entries[] | select(.key | test("^ssconf_basic_.+_[0-9]+$")) |
		(.key | sub("^ssconf_basic_"; "") | capture("^(?<f>.+)_(?<id>[0-9]+)$")) as $c |
		{id: $c.id, f: $c.f, v: $kv[.key]} ]
		| group_by(.id)
		| map(. as $g | (reduce $g[] as $x ({_id: $g[0].id}; .[$x.f] = ($x.v | tostring))))) as $v1
	| $v1 + $v2;
def norm_extra_nodes($e):
	if ($e | type) == "array" then
		[$e[] | select(type == "object") | . as $n | ($n + {_id: (($n._id // $n.locator // $n.id // "") | tostring)}) | select(._id != "")]
	elif ($e | type) == "object" then
		[$e | to_entries[] | select(.value | type == "object") | .key as $k | .value as $v |
			($v + (if ($v | has("_id")) then {} else {_id: (if ($k | test("^[0-9]+$")) then $k else (($v.locator // $k) | tostring) end)} end)) |
			. as $m | ($m + {_id: ($m._id | tostring)})]
	else [] end;
def build_by_loc($kv; $extra):
	reduce (kv_nodes($kv) + norm_extra_nodes($extra))[] as $n ({};
		($n._id | tostring) as $k | .[$k] = ($n + {_id: $k, uid: ($n | uid_of)}));
def build_uid_idx($byLoc):
	($byLoc | to_entries | map(.value) | sort_by(((try (._id | tonumber) catch 999999999))) | group_by(.uid)) as $gs
	| { byUid: (reduce $gs[] as $g ({}; .[$g[0].uid] = $g[0])),
	    conflicts: [ $gs[] | select((map(conn_spec | tojson) | unique | length) > 1) | .[0].uid ] };
def resolve_uid($r; $byUid; $byLoc):
	if $r == null then null
	else ($r | tostring) as $s |
		if $s == "" then null
		elif ($byUid | has($s)) then $s
		elif ($byLoc | has($s)) then $byLoc[$s].uid
		else null end
	end;
def sys_loc_of($kv):
	if ($kv.fss_data_schema // "") == "2" then
		(if (($kv.fss_node_current // "") != "") then $kv.fss_node_current else ($kv.ss_basic_shunt_default_node // "") end)
	else
		(if (($kv.ssconf_basic_node // "") != "") then $kv.ssconf_basic_node else ($kv.ss_basic_shunt_default_node // "") end)
	end;
def sys_uid_of($kv; $byUid; $byLoc):
	resolve_uid(sys_loc_of($kv); $byUid; $byLoc);
def dialer_next($n; $byUid; $byLoc):
	(($n._dialer_proxy // $n.dialer // "") | tostring) as $d |
	if $d == "" or $d == "inherit" or $d == "NONE" or $d == "none" or $d == "0" then {stop: true, uid: null}
	elif $d == "direct" then {stop: true, uid: null}
	else
		resolve_uid($d; $byUid; $byLoc) as $u |
		if $u == null then {stop: true, err: "DANGLING_FRONT_REF"} else {stop: false, uid: $u} end
	end;
def walk_fronts($startUid; $byUid; $byLoc; $acc):
	if $startUid == null then {list: [], err: null}
	elif ($byUid | has($startUid) | not) then {list: [], err: "DANGLING_FRONT_REF"}
	elif (($acc | index($startUid)) != null) then {list: [], err: "CHAIN_CYCLE"}
	elif (($acc | length) >= 8) then {list: [], err: "CHAIN_DEPTH"}
	else
		dialer_next($byUid[$startUid]; $byUid; $byLoc) as $nx |
		if ($nx.err // null) != null then {list: [], err: $nx.err}
		elif ($nx.stop == true) then {list: [$startUid], err: null}
		else
			walk_fronts($nx.uid; $byUid; $byLoc; ($acc + [$startUid])) as $rest |
			{list: ([$startUid] + $rest.list), err: $rest.err}
		end
	end;
def first_present($obj; $keys):
	reduce $keys[] as $k (null; if . != null then . else (if ($obj | has($k)) then ($obj[$k] // "") else null end) end);
def helper_node:
	((.helper // false) == true) or ((.needs_helper // false) == true) or ((.external_helper // false) == true) or
	(((.has_start // "") | tostring) == "1") or ((.runtimeHelper // false) == true);
def server_exc_entries($n; $ss; $v4only):
	(($n.server // $n.address // $n.host // "") | tostring) as $srv
	| ($n.ipv4 // $n.serverIpv4 // $n.serverA // null) as $aIn
	| ($n.ipv6 // $n.serverIpv6 // $n.serverAAAA // null) as $aaaaIn
	| (if ($aIn | type) == "array" then [$aIn[] | tostring | select(length > 0)]
	   elif ($aIn | type) == "string" and ($aIn | length) > 0 then [$aIn]
	   elif ($srv | test("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) then [$srv]
	   else ((($ss.dnsRecords[$srv].a // $ss.dnsRecords[$srv].ipv4 // []) | if type == "array" then . else [.] end) | map(tostring | select(length > 0))) end) as $as
	| (if ($aaaaIn | type) == "array" then [$aaaaIn[] | tostring | select(length > 0)]
	   elif ($aaaaIn | type) == "string" and ($aaaaIn | length) > 0 then [$aaaaIn]
	   elif ($srv != "" and ($srv | contains(":")) and (($srv | test("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) | not)) then [$srv]
	   else ((($ss.dnsRecords[$srv].aaaa // $ss.dnsRecords[$srv].ipv6 // []) | if type == "array" then . else [.] end) | map(tostring | select(length > 0))) end) as $aaaas
	| (if $v4only then $as else ($as + $aaaas) end | unique) as $use
	| { entries: [ $use[] | (if (test("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) then ("4|" + .) else ("6|" + .) end) | . as $s | {key: $s, fam: $s[:1]} ],
	    noA: ($v4only and ($srv != "") and (($srv | test("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) | not) and (($as | length) == 0)) };
def prefix_spec_key($pathUids; $k; $byUid; $binding; $frontMode):
	($pathUids[:$k]) as $pu
	| ([ $pu[] as $u | ($byUid[$u] | conn_spec) ]) as $cs
	| if $k < ($pathUids | length) then ({uids: $pu, cs: $cs} | tojson)
	  else ({uids: $pu, cs: $cs, binding: $binding, frontMode: $frontMode} | tojson) end;
def pairwise_disjoint($rs):
	if (($rs | length) <= 1) then true
	else
		($rs[0].tokens) as $t0 |
		(all($rs[1:][]; ((.tokens - $t0) | length) == (.tokens | length))) and pairwise_disjoint($rs[1:])
	end;
'

FSS4_SHUNT_JQ_M1='
def norm_row($r; $idx; $fam; $kv; $sysUid; $byUidAll; $byLocAll; $byUidSpec):
	(($r.ruleId // $r.id // $r.rowId // ("row" + ($idx | tostring))) | tostring) as $rid
	| (($r.action // $r.mode // (if $fam == "6" then ($r.ipv6_action // $r.ipv6_mode) else null end) // "proxy") | tostring) as $a0
	| first_present($r; (if $fam == "6" then ["targetUid6","ipv6_uid","ipv6_target_uid","ipv6_node_identity","target_node_identity","targetUid","target_node_id","ipv6_node_id","node_id","nodeId","landingUid","target","uid"]
		else ["targetUid4","targetUid","target_node_identity","target_node_id","node_id","nodeId","landingUid","target","uid"] end)) as $tRaw
	| first_present($r; (if $fam == "6" then ["ipv6_dialer_node_identity","ipv6_front_uid","ipv6_dialer_node_id","dialer_node_identity","front_uid","front","dialer","dialer_node_id","front_node_id"]
		else ["dialer_node_identity","front_uid","front","dialer","dialer_node_id","front_node_id"] end)) as $fRaw
	| (if ($a0 == "block") then "reject" elif ($a0 == "node") then "proxy" elif ($a0 == "direct") then "direct" elif ($a0 == "reject") then "reject" else "proxy" end) as $act1
	| (if ($tRaw | tostring) == "direct" then "direct" elif (($tRaw | tostring) == "reject" or ($tRaw | tostring) == "block") then "reject" else $act1 end) as $action
	| if $action == "direct" or $action == "reject" then
		{ok: true, route: {ruleId: $rid, family: $fam, matchKey: (if ($r.matchKey | type) == "string" then $r.matchKey else ({ruleId: $rid} | tojson) end), tokens: [], action: $action, binding: $action, landingUid: "", pathUids: [], frontMode: "none", specKey: $action, source: ($r.source // $r.inheritSource // "rule"), explicitTag: ""}}
	  else
		(if ($tRaw == null or ($tRaw | tostring) == "" or ($tRaw | tostring) == "follow" or ($r.binding // "") == "follow" or ($r.follow // false) == true) then
			{raw: $sysUid, bind: (if (($tRaw | tostring) == "follow" or ($r.binding // "") == "follow" or ($r.follow // false) == true) then "follow" elif ($tRaw == null or ($tRaw | tostring) == "") then "inherit" else "fixed" end)}
		 else {raw: ($tRaw | tostring), bind: "fixed"} end) as $tg
		| (if (((($r.pathUids // $r.path) | type) == "array") and ((($r.pathUids // $r.path) | length) > 0) and ($tRaw == null)) then (($r.pathUids // $r.path)[-1] | tostring)
		   else resolve_uid($tg.raw; $byUidAll; $byLocAll) end) as $landingUid
		| (if $landingUid == null then "DANGLING_NODE_REF" else null end) as $terr
		| (if ((($r.frontMode | type) == "string") and (($r.frontMode | IN("inherit", "none", "fixed", "follow")))) then $r.frontMode
		   elif ($fRaw == null or ($fRaw | tostring) == "" or ($fRaw | tostring) == "inherit") then "inherit"
		   elif (($fRaw | tostring) == "NONE" or ($fRaw | tostring) == "none") then "none"
		   elif (($fRaw | tostring) == "follow") then "follow" else "fixed" end) as $fMode
		| (if $landingUid == null then {stop: true, err: $terr}
		   elif $fMode == "inherit" then dialer_next($byUidAll[$landingUid]; $byUidAll; $byLocAll)
		   elif $fMode == "none" then {stop: true, uid: null}
		   elif $fMode == "follow" then
			(resolve_uid(($kv.ss_basic_shunt_default_dialer_node // ""); $byUidAll; $byLocAll)) as $fu |
			if ($fu == null) then {stop: true, uid: null} else {stop: false, uid: $fu} end
		   else
			(resolve_uid($fRaw; $byUidAll; $byLocAll)) as $fu |
			if ($fu == null) then {stop: true, err: "DANGLING_FRONT_REF"} else {stop: false, uid: $fu} end
		   end) as $fStart
		| (if (((($r.pathUids // $r.path) | type) == "array") and (((($r.pathUids // $r.path) | length)) > 0)) then {list: [], err: null}
		   elif ($fStart.err // null) != null then {list: [], err: $fStart.err}
		   elif ($fStart.stop == true or ($fStart.uid == null)) then {list: [], err: null}
		   else walk_fronts($fStart.uid; $byUidAll; $byLocAll; [$landingUid]) end) as $fw
		| (if (($r.pathUids // $r.path) | type) == "array" and (((($r.pathUids // $r.path) | length)) > 0) then (($r.pathUids // $r.path) | map(tostring))
		   else (($fw.list | reverse) + (if $landingUid == null then [] else [$landingUid] end)) end) as $path
		| (if ($r.matchKey | type) == "string" and ($r.matchKey | length) > 0 then $r.matchKey
		   else ({d: ($r.domains // $r.domain // null), ip: ($r.ips // $r.ip // $r.cidr // null), port: ($r.ports // $r.port // null), set: ($r.matchSet // null)} |
			if (.d == null and .ip == null and .port == null and .set == null) then {ruleId: $rid} else . end | tojson) end) as $mk
		| (if ($r.matchKey | type) == "string" then [$mk]
		   else ([($r.domains // $r.domain // empty), ($r.ips // $r.ip // empty)] | map(select(. != null)) | map(if type == "array" then .[] else . end | tostring | select(length > 0)) | unique) end) as $tok0
		| (if ($tok0 | length) == 0 then [$mk] else $tok0 end) as $toks
		| ($terr // $fw.err) as $err
		| if $err != null then {ok: false, code: $err, path: ("table." + $fam + "." + ($idx | tostring))}
		  else
			(if ($r.tag | type) == "string" and ($r.pathUids == null) and ($r.path == null) and ($r.specKey == null) and ($tRaw == null) and ($r.uid == null) then ($r.tag | tostring) else "" end) as $expTag
			| (if (($r.specKey | type) == "string" and (($r.specKey | length) > 0)) then $r.specKey
			   elif $expTag != "" then ($r.pathSpecKey // "") else prefix_spec_key($path; ($path | length); $byUidSpec; $tg.bind; $fMode) end) as $rSpec
			| {ok: true, route: {
				ruleId: $rid, family: $fam, matchKey: $mk, tokens: $toks, action: $action, binding: $tg.bind,
				landingUid: $landingUid, pathUids: $path, frontMode: $fMode, specKey: $rSpec,
				source: ($r.source // $r.inheritSource // (if $tg.bind == "follow" then "follow" else "rule" end)),
				explicitTag: $expTag
			  }}
		  end
	  end;

def fam_rows($t; $fam; $byUidAll; $byLocAll; $kv; $sysLoc):
	(if $fam == "4" then ($t.order4 // null) else ($t.order6 // null) end) as $ord
	| (if $fam == "4" then ($t.rows4 // $t.ipv4 // null) else ($t.rows6 // $t.ipv6 // null) end) as $direct
	| (reduce [($t.rows // empty), ($t.rowMap // empty), ($t.ruleMap // empty)][] as $src ({};
		if ($src | type) == "array" then
			reduce $src[] as $x (.; if ($x | type) == "object" then (($x.ruleId // $x.id // $x.rowId // "") | tostring) as $k | if $k != "" then .[$k] = $x else . end else . end)
		elif ($src | type) == "object" then . + $src
		else . end)) as $rm
	| if ($ord | type) == "array" then
		[ $ord | to_entries[] | .key as $idx | .value as $item | ($item | tostring) as $k |
			if ($item | type) == "object" then $item
			elif ($rm | has($k)) then $rm[$k]
			elif $k == "def" or $k == "default" then {ruleId: $k, target: (($kv.ss_basic_shunt_default_node // $sysLoc) | tostring), action: "proxy", matchKey: "shunt:default"}
			elif $k == "rtc" then {ruleId: "rtc", target: ($kv.ss_basic_block_webrtc_node // ""), action: ($kv.ss_basic_block_webrtc_action // "reject"), matchKey: "shunt:webrtc"}
			elif ($byUidAll | has($k)) or ($byLocAll | has($k)) then {ruleId: ("item_" + ($idx | tostring)), target: $k, action: "proxy", matchKey: ("item:" + $k)}
			else {ruleId: $k, __err: "INVALID_TABLE_ROW"} end ]
	elif ($direct | type) == "array" then $direct
	elif ($t.routes | type) == "array" then [$t.routes[] | select((.family | tostring) == $fam)]
	else [] end;

def fallback_table($kv; $ss):
	parse_rules($kv.ss_basic_shunt_rules // "") as $rawRules
	| ([ $rawRules | to_entries[] | select((.value | type) == "object") | select(.value.enabled != false and (((.value.enabled // 1) | tostring) != "0")) |
		.value as $v | ($v + {ruleId: ((($v.ruleId // $v.id // ("rule_" + (.key | tostring))) | tostring))}) ]) as $rules
	| sys_loc_of($kv) as $sysL
	| (if ($kv.ss_basic_shunt_default_node // "") != "" and ($kv.ss_basic_shunt_default_node // "") != "NONE" then $kv.ss_basic_shunt_default_node else $sysL end) as $defT
	| ([ $rules[] | select((.ipv6_mode // "inherit") == "inherit" or (.ipv6_node_id // "") != "" or (.ipv6_target_uid // "") != "") |
	     . + {action: (if (.ipv6_mode // "inherit") == "reject" then "reject" elif (.ipv6_mode // "") == "direct" then "direct" else "proxy" end)} ] +
	     [{ruleId: "def6", action: "proxy", target: (if ($kv.ss_basic_proxy_ipv6_node // "") != "" and ($kv.ss_basic_proxy_ipv6_node // "") != "NONE" then $kv.ss_basic_proxy_ipv6_node else $defT end), matchKey: "shunt:default6"}]) as $r6
	| { order4: ([ (if ($kv.ss_basic_block_webrtc // "0") == "1" then "rtc" else empty end), "def" ] + [$rules[].ruleId]),
	    rowMap: ((reduce $rules[] as $r ({}; .[$r.ruleId] = $r)) +
	             {def: {ruleId: "def", action: "proxy", target: $defT, matchKey: "shunt:default"}} +
	             {rtc: {ruleId: "rtc", action: ($kv.ss_basic_block_webrtc_action // "reject"), target: ($kv.ss_basic_block_webrtc_node // ""), matchKey: "shunt:webrtc"}}),
	    rows6: $r6 };

def build_norm_set($rows; $fam; $kv; $sysUid; $byUidAll; $byLocAll; $byUidSpec):
	reduce range(0; ($rows | length)) as $i ({routes: [], err: null};
		if .err != null then .
		else
			if (($rows[$i].__err // null) != null) then .err = {code: $rows[$i].__err, path: ("table." + $fam)}
			else
				norm_row($rows[$i]; $i; $fam; $kv; $sysUid; $byUidAll; $byLocAll; $byUidSpec) as $nr |
				if ($nr.ok != true) then .err = {code: $nr.code, path: $nr.path} else .routes += [$nr.route] end
			end
		end)
	| if .err != null then {err: .err} else
		(.routes | map(select(.explicitTag != ""))) as $fixedRoutes
		| (.routes | map(select(.explicitTag == ""))) as $tagRoutes
		| ((if pairwise_disjoint($tagRoutes) then ($tagRoutes | sort_by([.matchKey, .action, (.landingUid // "")])) else $tagRoutes end) + $fixedRoutes) as $ordered
		| {routes: [ $ordered | to_entries[] | .value + {slot: .key} ]}
	  end;

def build_outs($routes; $allByUid; $ss; $v4only):
	reduce $routes[] as $r ({};
		if ($r.action != "proxy") then .
		else
			reduce range(1; (($r.pathUids | length) + 1)) as $k (.;
				($r.pathUids[:$k]) as $pu
				| ($pu[$k - 1]) as $hu
				| ($allByUid[$hu]) as $hn
				| (prefix_spec_key($r.pathUids; $k; $allByUid; $r.binding; $r.frontMode)) as $sk
				| .[$sk] = {
					specKey: $sk,
					connStr: (($hn | conn_spec) | tojson),
					dialerSpecKey: (if $k > 1 then prefix_spec_key($r.pathUids; ($k - 1); $allByUid; $r.binding; $r.frontMode) else "" end),
					uid: $hu, pathUids: $pu,
					helper: ($hn | helper_node), helperUid: (if ($hn | helper_node) then $hu else "" end),
					serverPort: (($hn.port // $hn.server_port // "") | tostring),
					excKeys: ([ $pu[] as $puid | ($allByUid[$puid]) | (server_exc_entries(.; $ss; $v4only).entries)[] | .key ] | unique)
				  }
			)
		end);

($st[0] // {}) as $store
| ($ss[0] // {}) as $scope
| ($chg[0] // []) as $changes
| ($store.kv // {}) as $kv0
| (([ $changes[]? | select(.field == "shunt.runner" and .after == "failover") ] | length) > 0) as $hasFailoverRunner
| (reduce $changes[] as $c ($kv0;
	($c.field | tostring) as $cf
	| if ($cf == "node.ipv4Only" or $cf == "ss_basic_node_ipv4_only") then .ss_basic_node_ipv4_only = ($c.after | tostring)
	elif $cf == "shunt.kvPatch" then (. + (try ($c.after | fromjson) catch {}))
	elif ($hasFailoverRunner and ($cf | IN("fss_node_current","fss_node_failover_backup","fss_node_current_identity","fss_node_failover_identity","ssconf_basic_node","ss_failover_s4_3","fss_failover_node_identity"))) then .[$cf] = ($c.after | tostring)
	elif (((($cf | test("^(ss_basic_shunt_|ss_basic_proxy_ipv6|ss_acl_|fss_node_|ssconf_basic_|ss_basic_fw_batch_restore$|ss_basic_fp_reuse_)")) and (($cf | test("identity")) | not)) and ($cf != "ss_basic_dns_plan") and ($cf != "shunt.candidateKvHash") and ($cf != "shunt.scopeDigest") and ($cf != "shunt.diff"))) then .[$cf] = ($c.after | tostring)
	else . end)) as $kvP
| (if ($scope.candidateKv | type) == "object" then ($kvP + $scope.candidateKv) else $kvP end) as $candKv
| (if ($scope.loadedKv | type) == "object" and (($scope.loadedKv | keys | length) > 0) then $scope.loadedKv
   elif (($store.loadedKv // {}) | keys | map(select(. != "ss_basic_dns_plan")) | length) > 0 then $store.loadedKv
   else $kv0 end) as $loadKv
| build_by_loc($candKv; (norm_extra_nodes($scope.candidateNodes // []) + norm_extra_nodes($scope.nodes // []))) as $cByLoc0
| build_uid_idx($cByLoc0) as $cIdx
| build_by_loc($loadKv; (norm_extra_nodes($scope.loadedNodes // []) + norm_extra_nodes($scope.nodes // []))) as $lByLoc0
| build_uid_idx($lByLoc0) as $lIdx
| build_by_loc(($loadKv + $candKv); (norm_extra_nodes($scope.nodes // []) + norm_extra_nodes($scope.candidateNodes // []) + norm_extra_nodes($scope.loadedNodes // []))) as $allByLoc
| build_uid_idx($allByLoc) as $allIdx
| (reduce ($cIdx.byUid | to_entries[]) as $e ($allIdx.byUid; .[$e.key] = $e.value)) as $mergedByUid
| (($allIdx.conflicts + $cIdx.conflicts + $lIdx.conflicts) | unique) as $allConflicts
| if ($allConflicts | length) > 0 then {ok: false, code: "IDENTITY_CONFLICT", path: "nodes"} else
	(if ($candKv.ss_basic_node_ipv4_only // "") == "1" then true else false end) as $v4only
	| ($scope.capabilities // {}) as $capIn
	| ({ hotReload: (if ($capIn | has("hotReload")) then ($capIn.hotReload != false) else true end),
	    apiAdd: (if ($capIn | has("apiAdd")) then ($capIn.apiAdd != false) else true end),
	    apiRemove: (if ($capIn | has("apiRemove")) then ($capIn.apiRemove != false) else true end),
	    liveListQueryable: (if ($capIn | has("liveListQueryable")) then ($capIn.liveListQueryable != false)
				elif ($capIn | has("queryTags")) then ($capIn.queryTags != false)
				elif ($capIn | has("queryCapable")) then ($capIn.queryCapable != false)
				else true end),
	    entry6Cap: (if ($capIn | has("entry6")) then ($capIn.entry6 != false) else true end),
	    tproxy6: (if ($capIn | has("tproxy6")) then ($capIn.tproxy6 != false) else true end),
	    udp: (if ($capIn | has("udp")) then ($capIn.udp != false) else true end),
	    batchRestore: (if ($capIn | has("batchRestore")) then ($capIn.batchRestore != false) else true end),
	    helperHotStart: (if ($capIn | has("helperHotStart")) then ($capIn.helperHotStart != false) else true end),
	    coldRebuild: (if ($capIn | has("coldRebuild")) then ($capIn.coldRebuild != false) else true end)
	  }) as $caps
	| ($scope.candidateTable // $scope.decisionTable // $scope.table // null) as $tIn0
	| (first($changes[]? | select(.field == "shunt.table") | .after) // "") as $tChgStr
	| (if ($tChgStr | length) > 0 then (parse_obj($tChgStr) // $tIn0) else $tIn0 end) as $tIn
	| (if $tIn != null then $tIn else fallback_table($candKv; $scope) end) as $ct
	| ($scope.loadedTable // ($scope.runtime.loadedTable) // null) as $lt
	| (resolve_uid(($ct.systemUid // null); $mergedByUid; $allByLoc) // sys_uid_of($candKv; $mergedByUid; $allByLoc)) as $cSysUid
	| (resolve_uid((($lt // {}).systemUid // null); $mergedByUid; $allByLoc) // sys_uid_of($loadKv; $mergedByUid; $allByLoc)) as $lSysUid
	| ($candKv.ss_basic_proxy_ipv6 // "") as $v6pref
	| (if ($ct.entry6 == false) then false
	   elif ($v6pref == "0" and ($ct | has("order6") | not) and ($ct | has("rows6") | not) and ($ct | has("ipv6") | not)) then false
	   elif ($caps.entry6Cap != true and ($ct | has("order6") | not) and ($ct | has("rows6") | not)) then false
	   else true end) as $entry6Enabled
	| fam_rows($ct; "4"; $mergedByUid; $allByLoc; $candKv; sys_loc_of($candKv)) as $cRows4
	| (if $entry6Enabled then [ fam_rows($ct; "6"; $mergedByUid; $allByLoc; $candKv; sys_loc_of($candKv))[] | select(.enabled != false and (((.enabled // 1) | tostring) != "0")) ] else [] end) as $cRows6
	| (reduce ($cIdx.byUid | to_entries[]) as $e ($mergedByUid; .[$e.key] = $e.value)) as $cSpecByUid
	| (reduce ($lIdx.byUid | to_entries[]) as $e ($mergedByUid; .[$e.key] = $e.value)) as $lSpecByUid
	| (build_norm_set($cRows4; "4"; $candKv; $cSysUid; $mergedByUid; $allByLoc; $cSpecByUid)) as $cN4
	| (build_norm_set($cRows6; "6"; $candKv; $cSysUid; $mergedByUid; $allByLoc; $cSpecByUid)) as $cN6
	| (if ($cN4.err // null) != null then $cN4.err elif ($cN6.err // null) != null then $cN6.err else null end) as $normErr
	| if $normErr != null then {ok: false, code: $normErr.code, path: $normErr.path} else
		($scope.runtime // {}) as $rt
		| (if ($rt.routes4 | type) == "array" then $rt.routes4 elif ($rt.routes | type) == "array" then [$rt.routes[] | select((.family | tostring) == "4")] else [] end) as $rtR4
		| (if ($rt.routes6 | type) == "array" then $rt.routes6 elif ($rt.routes | type) == "array" then [$rt.routes[] | select((.family | tostring) == "6")] else [] end) as $rtR6
		| (if $lt != null then fam_rows($lt; "4"; $mergedByUid; $allByLoc; $loadKv; sys_loc_of($loadKv)) else $rtR4 end) as $lRows4
		| (if $lt != null then fam_rows($lt; "6"; $mergedByUid; $allByLoc; $loadKv; sys_loc_of($loadKv)) else $rtR6 end) as $lRows6
		| (build_norm_set($lRows4; "4"; $loadKv; $lSysUid; $mergedByUid; $allByLoc; $lSpecByUid)) as $lN4
		| (build_norm_set($lRows6; "6"; $loadKv; $lSysUid; $mergedByUid; $allByLoc; $lSpecByUid)) as $lN6
		| (if ($rt.routes4 != null or $rt.routes6 != null or ($rt.routes | type) == "array") then
			(build_norm_set($rtR4; "4"; $loadKv; $lSysUid; $mergedByUid; $allByLoc; $lSpecByUid)) as $r4s |
			(build_norm_set($rtR6; "6"; $loadKv; $lSysUid; $mergedByUid; $allByLoc; $lSpecByUid)) as $r6s |
			{routes: ($r4s.routes // []), r6: ($r6s.routes // []), err: ($r4s.err // $r6s.err)}
		   else {routes: $lN4.routes, r6: $lN6.routes, err: null} end) as $rtN
		| (if ($lN4.err // null) != null then $lN4.err elif ($lN6.err // null) != null then $lN6.err elif ($rtN.err // null) != null then $rtN.err else null end) as $lnErr
		| if $lnErr != null then {ok: false, code: $lnErr.code, path: $lnErr.path} else
			($cN4.routes + $cN6.routes) as $allCRoutes
			| ([ $allCRoutes[] | .pathUids[] ] | unique) as $cPathUids
			| ([ $cPathUids[] | . as $u | ($mergedByUid[$u]) | select(. != null) | server_exc_entries(.; $scope; $v4only) | select(.noA) ] | length) as $noACnt
			| if $noACnt > 0 then {ok: false, code: "NO_NODE_A", path: "nodeV4Only"} else
				(build_outs($allCRoutes; $cSpecByUid; $scope; $v4only)) as $cOutSpecs
				| (build_outs($lN4.routes + $lN6.routes; $lSpecByUid; $scope; $v4only)) as $lOutSpecs
				| (if ($ct.listeners | type) == "object" then $ct.listeners else {} end) as $tListen
				| ($scope.inbound // {}) as $inb
				| ({ port: ((($tListen.port // $inb.port // $candKv.ss_basic_port // 1080) | tostring) | tonumber? // 1080),
				    tcp: (if ($tListen | has("tcp")) then ($tListen.tcp != false) elif ($inb | has("tcp")) then ($inb.tcp != false) else true end),
				    udp: ((if ($tListen | has("udp")) then ($tListen.udp != false) elif ($inb | has("udp")) then ($inb.udp != false) else ($candKv.ss_basic_udp != "0") end) and ($caps.udp != false)),
				    ipv6: $entry6Enabled }) as $cListeners
				| (if ($lt.listeners | type) == "object" then ($lt.listeners + {ipv6: (if ($lt.listeners | has("ipv6")) then ($lt.listeners.ipv6 != false) else true end)}) else
				   ({ port: ((($rt.listeners.port // 1080) | tostring) | tonumber? // 1080),
				     tcp: (if (($rt.listeners | type) == "object" and ($rt.listeners | has("tcp"))) then ($rt.listeners.tcp != false) else true end),
				     udp: (if (($rt.listeners | type) == "object" and ($rt.listeners | has("udp"))) then ($rt.listeners.udp != false) else true end),
				     ipv6: (if (($rt.listeners | type) == "object" and ($rt.listeners | has("ipv6"))) then ($rt.listeners.ipv6 != false)
				            elif ($rt | has("entry6Active")) then ($rt.entry6Active != false)
				            else $entry6Enabled end) }) end) as $lListeners
				| (if $lt != null then $lListeners else $lListeners end) as $lListenersEff
				| ([ $cN4.routes[] | {m: .matchKey, a: .action, p: .pathUids, f: .frontMode, b: .binding, s: .source} ]) as $lr4
				| ([ $cN6.routes[] | {m: .matchKey, a: .action, p: .pathUids, f: .frontMode, b: .binding, s: .source} ]) as $lr6
				| ([ $lN4.routes[] | {m: .matchKey, a: .action, p: .pathUids, f: .frontMode, b: .binding, s: .source} ]) as $llr4
				| ([ $lN6.routes[] | {m: .matchKey, a: .action, p: .pathUids, f: .frontMode, b: .binding, s: .source} ]) as $llr6
				| ([ $candKv | to_entries[] | select(.key | test("^ss_acl_")) ] | sort_by(.key)) as $aclC
				| ([ $loadKv | to_entries[] | select(.key | test("^ss_acl_")) ] | sort_by(.key)) as $aclL
				| ({ nat4: ({fam:4, kind:"nat", rows:$lr4, nat:($ct.nat4 // $ct.nat // null), p:[$cListeners.port,$cListeners.tcp,$cListeners.udp]} | tojson),
				      mangle4: ({fam:4, kind:"mangle", rows:$lr4, p:[$cListeners.port,$cListeners.tcp,$cListeners.udp]} | tojson),
				      acl4: ({fam:4, kind:"acl", acl:$aclC, aclTab:($ct.acl4 // $ct.acl // null)} | tojson),
				      nat6: ({fam:6, kind:"nat", on:($entry6Enabled), rows:$lr6, nat:($ct.nat6 // null), p:[$cListeners.ipv6]} | tojson),
				      mangle6: ({fam:6, kind:"mangle", on:($entry6Enabled), rows:$lr6, p:[$cListeners.ipv6]} | tojson),
				      acl6: ({fam:6, kind:"acl", on:($entry6Enabled), acl:$aclC, aclTab:($ct.acl6 // null)} | tojson) }) as $tSpecsC
				| ({ nat4: ({fam:4, kind:"nat", rows:$llr4, nat:($lt.nat4 // $lt.nat // null), p:[$lListenersEff.port,$lListenersEff.tcp,$lListenersEff.udp]} | tojson),
				      mangle4: ({fam:4, kind:"mangle", rows:$llr4, p:[$lListenersEff.port,$lListenersEff.tcp,$lListenersEff.udp]} | tojson),
				      acl4: ({fam:4, kind:"acl", acl:$aclL, aclTab:($lt.acl4 // $lt.acl // null)} | tojson),
				      nat6: ({fam:6, kind:"nat", on:($lListenersEff.ipv6), rows:$llr6, nat:($lt.nat6 // null), p:[$lListenersEff.ipv6]} | tojson),
				      mangle6: ({fam:6, kind:"mangle", on:($lListenersEff.ipv6), rows:$llr6, p:[$lListenersEff.ipv6]} | tojson),
				      acl6: ({fam:6, kind:"acl", on:($lListenersEff.ipv6), acl:$aclL, aclTab:($lt.acl6 // null)} | tojson) }) as $tSpecsL
				| ({ xray: ({r4: $lr4, r6: $lr6, specs: ([$cOutSpecs | keys[]] | sort), lis: $cListeners, boot: $store.epoch.bootId, wan: $store.epoch.wanEpoch, res: $store.epoch.resourceDigest, cap: $store.epoch.capabilityDigest} | tojson),
				      dnsmasq: ({r4: $lr4, dns: ($candKv.ss_basic_dns_plan // "1")} | tojson),
				      chnroute: ({geo: ($scope.geoipSig // "geo1"), rules: $lr4} | tojson),
				      airportDns: ({dns: ($candKv.ss_basic_dns_plan // "1"), r4: $lr4} | tojson) }) as $fpSpecs
				| (($rt.extraRefs // $scope.extraRefs // {}) | if type == "array" then (reduce .[] as $t ({}; .[$t] = ((.[$t] // 0) + 1))) elif type == "object" then with_entries(.value |= (tonumber? // 0)) else {} end) as $extraRefs
				| ($scope.runner // $scope.applyMode // "") as $ssRunner0
				| ((first($changes[]? | select(.field == "shunt.runner" or .field == "shunt.applyMode") | .after) // $ssRunner0) | tostring) as $runnerRaw
				| (if ($runnerRaw | IN("cold", "hot", "failover")) then $runnerRaw else "hot" end) as $runner
				| {
					ok: true, runner: $runner, candidateKv: $candKv, loadedKv: $loadKv,
					storeMeta: {
						savedRevision: ($store.savedRevision // 0), loadedRevision: ($store.loadedRevision // null),
						runEpoch: ($store.epoch.runEpoch // 0), bootId: ($store.epoch.bootId // "B0"), wanEpoch: ($store.epoch.wanEpoch // 0),
						snapshotId: ($store.snapshotId // "R0"), epoch: ($store.epoch // {}), schema: ($store.schema // 1)
					},
					caps: $caps, entry6Enabled: $entry6Enabled, nodeV4Only: $v4only,
					opts: {
						batch: (if $candKv.ss_basic_fw_batch_restore == "1" then "1" else "0" end),
						fpDnsmasq: (if $candKv.ss_basic_fp_reuse_dnsmasq == "1" then "1" else "0" end),
						fpChnroute: (if $candKv.ss_basic_fp_reuse_chnroute == "1" then "1" else "0" end),
						fpXray: (if $candKv.ss_basic_fp_reuse_xray == "1" then "1" else "0" end),
						fpAirport: (if $candKv.ss_basic_fp_reuse_airport_dns == "1" then "1" else "0" end)
					},
					candOutSpecs: $cOutSpecs, loadedOutSpecs: $lOutSpecs,
					candRoutes4Raw: $cN4.routes, candRoutes6Raw: $cN6.routes,
					loadedRoutes4Raw: $lN4.routes, loadedRoutes6Raw: $lN6.routes,
					rtRoutes4Raw: $rtN.routes, rtRoutes6Raw: $rtN.r6,
					candListeners: $cListeners, loadedListeners: $lListenersEff,
					ruleListenerChange: (($ct.listenerChanged // false) == true or ($ct.rulesListenerChange // false) == true),
					listenerCapMissing: (((($rt.listeners // {}) | keys | length) > 0) and (($cListeners.tcp != ($lListenersEff.tcp)) and ($capIn.hotListenerChange == false))),
					nodeV4OnlyChanged: (($candKv.ss_basic_node_ipv4_only // "0") != ($loadKv.ss_basic_node_ipv4_only // "0")),
					tableSpecStrs: $tSpecsC, loadedTableSpecStrs: $tSpecsL,
					fpSpecStrs: $fpSpecs, extraRefs: $extraRefs,
					rtRaw: $rt, scopeForCtx: ($scope | del(.lastReport)),
					counts: {
						storedRows: (if ($ct.storedRows | type) == "number" then $ct.storedRows elif ($tIn == null) then (parse_rules($candKv.ss_basic_shunt_rules // "") | length) else (($cRows4 | length) + ($cRows6 | length)) end),
						configuredTargets: (([ $cN4.routes[], $cN6.routes[] | select(.action == "proxy") | .landingUid ] | unique) | length),
						runtimeTargets: (([ $cN4.routes[], $cN6.routes[] | select(.action == "proxy") | .landingUid ] | unique) | length)
					},
					candTableMeta: (($ct | del(.rows, .rowMap, .ruleMap, .order4, .order6, .rows4, .rows6, .ipv4, .ipv6)) + {
							tableId: ($ct.tableId // "T_CAND"), entry6: $entry6Enabled,
							order4: [ $cN4.routes[].ruleId ], order6: [ $cN6.routes[].ruleId ],
							rows: ($cN4.routes + $cN6.routes), listeners: $cListeners
						})
				  }
				| (([.candOutSpecs | to_entries[] | .key] + [.candOutSpecs | to_entries[] | .value.dialerSpecKey] +
				   [.loadedOutSpecs | to_entries[] | .key] + [.loadedOutSpecs | to_entries[] | .value.dialerSpecKey] +
				   [.candRoutes4Raw[], .candRoutes6Raw[], .loadedRoutes4Raw[], .loadedRoutes6Raw[], .rtRoutes4Raw[], .rtRoutes6Raw[] | .specKey] +
				   [.candOutSpecs | to_entries[] | .value.connStr] + [.loadedOutSpecs | to_entries[] | .value.connStr] +
				   ([.candOutSpecs[], .loadedOutSpecs[] | .excKeys[]?]) +
				   [.tableSpecStrs[], .loadedTableSpecStrs[], .fpSpecStrs[]]) | map(select(. != null and . != "")) | unique) as $hs
				| .hashStrings = $hs
			  end
			end
		end
	end
'

FSS4_SHUNT_JQ_M2='
($m1[0]) as $m | ($hm[0] // {}) as $H |
def h_of($s): ($H[($s | tojson)] // "");
def tag_of($sk): ("proxy_" + (h_of($sk)[:32]));
def exc_id($ek): ("e" + $ek[:1] + "_" + (h_of($ek)[:24]));
def exc_fam($id): (if ($id | tostring | startswith("e6_")) then "6" else "4" end);
def route_final($r):
	($r.specKey // "") as $sk
	| (if (($r.explicitTag // "") != "") then $r.explicitTag
	   elif $r.action == "direct" then "direct" elif $r.action == "reject" then "reject"
	   else tag_of($sk) end) as $tg
	| {ruleId: ($r.ruleId // ""), family: ($r.family // "4"), matchKey: ($r.matchKey // ""), action: ($r.action // "proxy"),
	   tag: $tg, uid: ($r.landingUid // ""), pathUids: ($r.pathUids // []), frontMode: ($r.frontMode // "none"),
	   binding: ($r.binding // ""), source: ($r.source // "rule"), slot: ($r.slot // 0), specKey: $sk};
def route_sig($rs): [$rs[] | [.matchKey, .action, .tag]];
def to_out_map($specMap):
	(reduce ($specMap | to_entries[]) as $e ({};
		$e.value as $o | ($e.key | tag_of(.)) as $tg |
		.[$tg] = {
			tag: $tg, uid: $o.uid, pathUids: $o.pathUids, dialerSpecKey: ($o.dialerSpecKey // ""),
			specDigest: h_of($o.specKey), connDigest: h_of($o.connStr),
			helper: ($o.helper // false), helperUid: ($o.helperUid // ""), serverPort: ($o.serverPort // ""),
			exceptions: ([$o.excKeys[]? | exc_id(.)] | unique), builtin: false
		})) as $m0
	| (reduce ($m0 | to_entries[]) as $e ($m0;
		$e.value as $v | ($e.key) as $tg | ($v.dialerSpecKey // "") as $dsk |
		.[$tg] = ($v + {dialerTag: (if $dsk == "" then "" else tag_of($dsk) end), dialerSpecKey: $dsk})))
	+ {
		direct: {tag: "direct", uid: "", pathUids: [], dialerSpecKey: "", dialerTag: "", specDigest: "builtin:direct", connDigest: "", helper: false, helperUid: "", serverPort: "", exceptions: [], builtin: true},
		reject: {tag: "reject", uid: "", pathUids: [], dialerSpecKey: "", dialerTag: "", specDigest: "builtin:reject", connDigest: "", helper: false, helperUid: "", serverPort: "", exceptions: [], builtin: true}
	};
def expand_refs($outMap; $set):
	([ $outMap | to_entries[] | select(.key as $k | ($set | index($k)) != null) | (.value.dialerTag // "") | select(. != "") ] | unique) as $dials
	| (($set + $dials) | unique) as $next
	| if (($next | length) == ($set | length)) then $set else expand_refs($outMap; $next) end;
def norm_helpers($raw; $liveOut; $liveTagsArr):
	if ($raw | type) == "object" then
		(reduce ($raw | to_entries[]) as $e ({};
			$e.key as $k | $e.value as $v |
			if ($v | type) == "object" then
				(($v.uid // $k) | tostring) as $u | .[$u] = ($v + {uid: $u, running: ($v.running != false), refs: ($v.refs // 0)})
			else .[$k] = {uid: $k, running: ($v != false and $v != 0 and $v != "0"), refs: 0} end))
	elif ($raw | type) == "array" then
		(reduce $raw[] as $x ({};
			if ($x | type) == "string" then .[$x] = {uid: $x, running: true, refs: 0}
			elif ($x | type) == "object" and (($x.uid // $x.id // "") | tostring) != "" then
				(($x.uid // $x.id) | tostring) as $u | .[$u] = ($x + {uid: $u, running: ($x.running != false), refs: ($x.refs // 0)})
			else . end))
	else
		(reduce ($liveOut | to_entries[]) as $e ({}; $e.value as $o |
			if (($liveTagsArr | index($e.key)) != null and ($o.helperUid // "") != "") then
				($o.helperUid) as $u | .[$u] = {uid: $u, running: true, refs: ((.[$u].refs // 0) + 1)}
			else . end))
	end;
def norm_exceptions($raw; $liveOut; $liveTagsArr):
	if ($raw | type) == "object" then
		(reduce ($raw | to_entries[]) as $e ({};
			$e.key as $id |
			if ($e.value | type) == "object" then .[$id] = ($e.value + {id: $id, family: ($e.value.family // exc_fam($id))})
			else .[$id] = {id: $id, family: exc_fam($id)} end))
	elif ($raw | type) == "array" then
		(reduce $raw[] as $x ({};
			($x | if type == "object" then (.id // .key) else . end | tostring) as $id |
			if $id != "null" and $id != "" then .[$id] = {id: $id, family: exc_fam($id)} else . end))
	else
		(reduce ($liveOut | to_entries[]) as $e ({}; $e.value as $o |
			if ($liveTagsArr | index($e.key)) != null then
				reduce ($o.exceptions // [])[] as $id (.; .[$id] = {id: $id, family: exc_fam($id)})
			else . end))
	end;
def cur_helper_refs($liveOut; $liveTagsArr):
	reduce ($liveOut | to_entries[]) as $e ({};
		$e.value as $o | if (($liveTagsArr | index($e.key)) != null and ($o.helperUid // "") != "") then
			($o.helperUid) as $u | .[$u] = ((.[$u] // 0) + 1) else . end);
def table_diff_slots($c; $l; $fam):
	(if (($c | length) > ($l | length)) then ($c | length) else ($l | length) end) as $n
	| (reduce range(0; $n) as $i ([]; . as $acc | ($i) as $idx |
		if $idx < ($c | length) and ($idx >= ($l | length) or (($c[$idx] | [.matchKey, .action, .tag]) != ($l[$idx] | [.matchKey, .action, .tag]))) then
			$acc + [{kind: "route", id: ($fam + "_r_" + ($idx | tostring)), family: $fam, tag: $c[$idx].tag, ruleId: $c[$idx].ruleId, action: $c[$idx].action, reason: "ROUTE_CHANGED"}]
		else $acc end)) as $ad
	| (reduce range(0; $n) as $i ([]; . as $acc | ($i) as $idx |
		if $idx < ($l | length) and ($idx >= ($c | length) or (($c[$idx] | [.matchKey, .action, .tag]) != ($l[$idx] | [.matchKey, .action, .tag]))) then
			$acc + [{kind: "route", id: ($fam + "_old_" + ($idx | tostring)), family: $fam, tag: $l[$idx].tag, ruleId: $l[$idx].ruleId, action: $l[$idx].action, reason: "ROUTE_REMOVED"}]
		else $acc end)) as $rm
	| {add: $ad, remove: $rm};
def fp_eval($flag; $fpRaw; $sig; $port; $wan; $pid; $livePort):
	($fpRaw | if type == "object" then . else {sig: .} end) as $f |
	if $flag != "1" then {flag: "0", hit: false, reason: "disabled"}
	elif ($f.sig // "") != $sig then {flag: "1", hit: false, reason: "input_changed"}
	elif ($f.alive == false) or (($f | has("port")) and (($f.port | tostring) != ($port | tostring))) or
	     (($f | has("wanEpoch")) and ($f.wanEpoch != $wan)) or (($f | has("pid")) and ($pid != null) and ($f.pid != $pid)) or
	     ($livePort != null and ($livePort | tostring) != ($port | tostring)) then
		{flag: "1", hit: false, reason: "runtime_drift"}
	else {flag: "1", hit: true, reason: "match"} end;

(to_out_map($m.candOutSpecs)) as $cOutAll
| (to_out_map($m.loadedOutSpecs)) as $lOutAll
| ([ $m.candRoutes4Raw[] | route_final(.) ]) as $cR4
| ([ $m.candRoutes6Raw[] | route_final(.) ]) as $cR6
| ([ $m.rtRoutes4Raw[] | route_final(.) ]) as $liveR4
| ([ $m.rtRoutes6Raw[] | route_final(.) ]) as $liveR6
| (route_sig($cR4)) as $cSig4 | (route_sig($cR6)) as $cSig6
| (route_sig($liveR4)) as $liveSig4 | (route_sig($liveR6)) as $liveSig6
| ($m.rtRaw) as $rt
| (if ($rt.outbounds | type) == "array" then
	[ $rt.outbounds[] | select(type == "object" and ((.tag // "") | tostring) != "") | (.tag | tostring) as $k | {key: $k, value: .} ] | from_entries
   elif ($rt.outbounds | type) == "object" then $rt.outbounds else {} end) as $rtOutIn
| ($rt.liveTags // $rt.labels // null) as $ltArr0
| (($ltArr0 | type) == "array") as $liveTagsProvided
| ([ $m.loadedRoutes4Raw[] | route_final(.) ]) as $lR4Full
| ([ $m.loadedRoutes6Raw[] | route_final(.) ]) as $lR6Full
| (([ $lOutAll | keys[] | select(. != "direct" and . != "reject") ] + [$lR4Full[].tag, $lR6Full[].tag]) | unique) as $loadedActiveTags
| (if ($rt.outbounds | type) == "object" or ($rt.outbounds | type) == "array" or $liveTagsProvided then (($rtOutIn | keys) + ($ltArr0 // [])) else $loadedActiveTags end | map(tostring) | unique) as $baseLiveTags
| (reduce $baseLiveTags[] as $tag ({};
	($cOutAll[$tag] // $lOutAll[$tag] // {tag: $tag, uid: "", pathUids: [], dialerTag: "", specDigest: ("live:" + $tag), connDigest: "", helper: false, helperUid: "", serverPort: "", exceptions: [], builtin: ($tag == "direct" or $tag == "reject")}) as $def
	| ($rtOutIn[$tag] // {}) as $in
	| .[$tag] = ($def + $in + {
		tag: $tag,
		specDigest: (($in.specDigest // $in.spec // "") as $sd | if $sd == "" then $def.specDigest else $sd end),
		dialerTag: (if ($in | has("dialerTag")) then ($in.dialerTag // "") else ($def.dialerTag // "") end),
		exceptions: (($in.exceptions // $def.exceptions // []) | map(if type == "object" then (.id // .key) else tostring end) | map(select(. != null)) | unique),
		builtin: (($in.builtin // $def.builtin // false) == true)
	  })
  )) as $liveOut0
| ($liveOut0 + {direct: ($liveOut0.direct // $cOutAll.direct), reject: ($liveOut0.reject // $cOutAll.reject)}) as $liveOut
| (if $liveTagsProvided then ($ltArr0 | map(tostring) | unique)
   elif ($rt.outbounds | type) == "object" or ($rt.outbounds | type) == "array" then ([ $liveOut | keys[] | select(($liveOut[.].builtin | not)) ] + ([$liveR4[].tag, $liveR6[].tag] | map(select(. == "direct" or . == "reject"))) | unique)
   else $loadedActiveTags end) as $liveTagsArr
| ($m.caps) as $caps
| (norm_helpers(($rt.helpers // null); $liveOut; $liveTagsArr)) as $liveHelpers0
| (cur_helper_refs($liveOut; $liveTagsArr)) as $liveHRefs
| (reduce ($liveHelpers0 | to_entries[]) as $e ({}; .[$e.key] = ($e.value + {refs: ($liveHRefs[$e.key] // 0)}))) as $liveHelpers
| (norm_exceptions(($rt.exceptions // null); $liveOut; $liveTagsArr)) as $liveExceptions
| ([ "nat4", "mangle4", "acl4", "nat6", "mangle6", "acl6" ]) as $tNames
| (reduce $tNames[] as $tn ({}; .[$tn] = {digest: h_of($m.tableSpecStrs[$tn]), committed: true})) as $candTables
| (reduce $tNames[] as $tn ({}; .[$tn] = {digest: h_of($m.loadedTableSpecStrs[$tn]), committed: true})) as $loadTables0
| ($rt.tables // {}) as $rtTablesIn
| (reduce $tNames[] as $tn ($loadTables0;
		if ($rtTablesIn | has($tn)) then
			($rtTablesIn[$tn]) as $tv |
			if ($tv | type) == "string" then .[$tn] = {digest: $tv, committed: true}
			elif ($tv | type) == "object" then .[$tn] = ($loadTables0[$tn] + $tv + {digest: ($tv.digest // $loadTables0[$tn].digest), committed: ($tv.committed != false)})
			else . end
		else . end)) as $liveTables
| (if ($rt.listeners | type) == "object" then
	($m.loadedListeners + $rt.listeners + {
		port: (($rt.listeners.port // $m.loadedListeners.port) | tostring | tonumber? // 1080),
		tcp: (if ($rt.listeners | has("tcp")) then ($rt.listeners.tcp != false) else ($m.loadedListeners.tcp != false) end),
		udp: (if ($rt.listeners | has("udp")) then ($rt.listeners.udp != false) else ($m.loadedListeners.udp != false) end),
		ipv6: (if ($rt.listeners | has("ipv6")) then ($rt.listeners.ipv6 != false) else ($m.loadedListeners.ipv6 != false) end)
	})
   else $m.loadedListeners end) as $liveListeners
| ($m.candListeners) as $cListeners
| (({alive: true, port: $liveListeners.port, tcp: $liveListeners.tcp, udp: $liveListeners.udp, pid: 1000, helperAlive: true} + ($rt.process // {})) |
	.port = ((.port // 1080) | tostring | tonumber? // 1080)) as $liveProcess
| (({active: false, ipv4: false, ipv6: false, name: "FSS_FC_GUARD"} + ($rt.guard // {})) |
	{active: (.active == true), ipv4: (.ipv4 == true), ipv6: (.ipv6 == true), name: (.name // "FSS_FC_GUARD")}) as $liveGuard
| ($m.extraRefs) as $extraRefs
| ([ $cOutAll | keys[] | select(. != "direct" and . != "reject") ] + [$cR4[].tag, $cR6[].tag]) | unique as $candActiveTags
| ([ $extraRefs | to_entries[] | select(.value > 0) | .key ] | map(. as $k | select($liveOut | has($k)))) as $extraSeeds
| expand_refs($liveOut; $extraSeeds) as $extraKeep
| (($candActiveTags + $extraKeep) | unique) as $finalActiveTags
| (reduce $finalActiveTags[] as $t ({}; .[$t] = ($cOutAll[$t] // $liveOut[$t]))) as $finalOut
| (reduce $finalActiveTags[] as $t ({};
	([ $cR4[], $cR6[] | select(.tag == $t) ] | length) as $rc
	| ([ $finalOut | to_entries[] | select(.key != $t and .value.dialerTag == $t) ] | length) as $cc
	| .[$t] = ($rc + $cc + ($extraRefs[$t] // 0)))) as $finalRefs
| (reduce ($liveOut | keys[]) as $t ({};
	([ $liveR4[], $liveR6[] | select(.tag == $t) ] | length) as $rc
	| ([ $liveOut | to_entries[] | select(.key != $t and .value.dialerTag == $t) ] | length) as $cc
	| .[$t] = ($rc + $cc + ($extraRefs[$t] // 0)))) as $curRefs
| (reduce ($finalOut | to_entries[]) as $e ({};
	$e.value as $o |
	reduce ($o.exceptions // [])[] as $id (.;
		.[$id] = {id: $id, family: ($liveExceptions[$id].family // exc_fam($id)), refs: ((.[$id].refs // 0) + 1)}))) as $finalExceptions
| (reduce ($finalOut | to_entries[]) as $e ({}; $e.value as $o | if ($o.helperUid // "") != "" then
	($o.helperUid) as $u | .[$u] = (($liveHelpers[$u] // {}) + {uid: $u, running: true, refs: ((.[$u].refs // 0) + 1)})
	else . end)) as $finalHelpers
# Four lists.
| ([ $candActiveTags[] | . as $t | ($cOutAll[$t]) as $co |
		($caps.liveListQueryable and (($liveTagsArr | index($t)) != null) and ($liveOut | has($t)) and
		 (($liveOut[$t].specDigest == $co.specDigest)) and (($liveOut[$t].dialerTag // "") == ($co.dialerTag // ""))) as $canR
		| if $canR then
			{kind: "outbound", tag: $t, id: $t, uid: $co.uid, refs: ($finalRefs[$t] // 0), shared: (($finalRefs[$t] // 0) > 1), reason: (if ($finalRefs[$t] // 0) > 1 then "shared_in_use" else "in_use" end), _reuse: true}
		  else
			{kind: "outbound", tag: $t, id: $t, uid: $co.uid, refs: ($finalRefs[$t] // 0), reason: (if ($caps.liveListQueryable | not) then "LIVE_LIST_UNVERIFIABLE" elif (($liveTagsArr | index($t)) == null) then "LIVE_TAG_MISSING" elif (($liveOut | has($t)) | not) then "OUTBOUND_MISSING" else "OUTBOUND_SPEC_DRIFT" end), _reuse: false}
		  end ]) as $outList
| (reduce ($finalHelpers | keys[]) as $u ([]; $u as $uid | ($finalHelpers[$uid]) as $fh |
		if ($liveHelpers[$uid].running // false) == true then
			. + [{kind: "helper", id: $uid, uid: $uid, refs: $fh.refs, reason: "in_use", _reuse: true}]
		else
			. + [{kind: "helper", id: $uid, uid: $uid, refs: $fh.refs, reason: (if ($liveHelpers | has($uid)) then "HELPER_NOT_RUNNING" else "NEW_HELPER" end), _reuse: false}] end)) as $helpList
| (reduce ($finalExceptions | keys[]) as $id ([]; ($finalExceptions[$id]) as $fe |
		if ($liveExceptions | has($id)) then
			. + [{kind: "exception", id: $id, family: $fe.family, refs: $fe.refs, reason: "in_use", _reuse: true}]
		else
			. + [{kind: "exception", id: $id, family: $fe.family, refs: $fe.refs, reason: "EXCEPTION_MISSING", _reuse: false}] end)) as $excList
| ($outList + $helpList + $excList) as $resLists
| ([ $liveOut | to_entries[] | .key as $k | select((.value.builtin // false) == false and (($finalActiveTags | index($k)) == null)) |
	{kind: "outbound", tag: .key, id: .key, currentRefs: ($curRefs[.key] // 0), remainingRefs: 0, reason: "UNREFERENCED"} ]) as $rmOut
| ([ $liveHelpers | keys[] | . as $k | select(($finalHelpers | has($k)) | not) |
	{kind: "helper", id: ., uid: ., currentRefs: ($liveHelpers[.].refs // 0), remainingRefs: 0, reason: "UNREFERENCED_HELPER"} ]) as $rmHelp
| ([ $liveExceptions | keys[] | . as $k | select(($finalExceptions | has($k)) | not) |
	{kind: "exception", id: ., family: ($liveExceptions[.].family // exc_fam(.)), currentRefs: 0, remainingRefs: 0, reason: "UNREFERENCED_EXCEPTION"} ]) as $rmExc
| (table_diff_slots($cR4; $liveR4; "4")) as $td4
| (table_diff_slots($cR6; $liveR6; "6")) as $td6
| ([ $resLists[] | select(._reuse == false) | del(._reuse) ] + $td4.add + $td6.add) | sort_by([.kind, (.tag // .id), (.family // "")]) as $add
| ([ $resLists[] | select(._reuse == true) | del(._reuse) ]) | sort_by([.kind, (.tag // .id), (.family // "")]) as $reuse
| ($rmOut + $rmHelp + $rmExc + $td4.remove + $td6.remove) | sort_by([.kind, (.tag // .id), (.family // "")]) as $remove
| ([ $extraKeep[] | . as $k | select(($candActiveTags | index($k)) == null) |
	{tag: $k, id: $k, refs: ($finalRefs[$k] // 0), reason: "EXTERNAL_REF"} ]) as $retainedExtra
# Restart / degradation reasons.
| ($cR4 + $cR6) as $allCRoutes
| (([$cR4[].tag] | map(select(. != "direct" and . != "reject")) | length) > 0) as $hasR4Target
| (route_sig($cR4) != $liveSig4 or route_sig($cR6) != $liveSig6 or ($add | length) > 0 or ($remove | length) > 0 or
   ([$tNames[] | select($liveTables[.].digest != $candTables[.].digest or ($liveTables[.].committed == false))] | length) > 0 or ($liveListeners != $cListeners)) as $hasDiff
| ([$tNames[] | select($liveTables[.].digest != $candTables[.].digest or ($liveTables[.].committed == false))] | sort_by(. as $x | $tNames | index($x))) as $changedTables
| ({}
	+ (if ($caps.liveListQueryable | not) then {LIVE_LIST_UNVERIFIABLE: {reason: "LIVE_LIST_UNVERIFIABLE", component: "routing"}} else {} end)
	+ (if ($hasDiff and ($caps.hotReload | not)) then {HOT_RELOAD_UNSUPPORTED: {reason: "HOT_RELOAD_UNSUPPORTED", component: "xray"}} else {} end)
	+ (if (([$add[] | select(.kind == "outbound")] | length) > 0 and ($caps.apiAdd | not)) then {API_ADD_UNSUPPORTED: {reason: "API_ADD_UNSUPPORTED", component: "xray"}} else {} end)
	+ (if (($m.ruleListenerChange == true) or ($liveListeners != $cListeners)) then {LISTENER_CHANGED: {reason: "LISTENER_CHANGED", component: "inbound"}} else {} end)
	+ (if ($m.listenerCapMissing == true) then {LISTENER_CAP_MISSING: {reason: "LISTENER_CAP_MISSING", component: "inbound"}} else {} end)
	+ (if ($m.nodeV4OnlyChanged == true) then {NODE_IPV4_ONLY_CHANGE: {reason: "NODE_IPV4_ONLY_CHANGE", component: "node_resolution"}} else {} end)
	+ (if (([$cR6[] | select(.action == "proxy")] | length) > 0 and (($caps.entry6Cap | not) or ($caps.tproxy6 | not))) then {IPV6_CAPABILITY_MISSING: {reason: "IPV6_CAPABILITY_MISSING", component: "firewall6"}} else {} end)
	+ (if ($liveProcess.alive == false) then {PROCESS_NOT_RUNNING: {reason: "PROCESS_NOT_RUNNING", component: "xray"}} else {} end)
	+ (if ($liveProcess.port != $cListeners.port) then {PROCESS_PORT_DRIFT: {reason: "PROCESS_PORT_DRIFT", component: "xray"}} else {} end)
	+ (if (($rt.wanEpoch // null) != null and $rt.wanEpoch != $m.storeMeta.wanEpoch) then {WAN_EPOCH_CHANGED: {reason: "WAN_EPOCH_CHANGED", component: "epoch"}} else {} end)
	+ (if (($rt.bootId // null) != null and $rt.bootId != $m.storeMeta.bootId) then {BOOT_EPOCH_CHANGED: {reason: "BOOT_EPOCH_CHANGED", component: "epoch"}} else {} end)
	+ (if (([$add[] | select(.kind == "helper")] | length) > 0 and ($caps.helperHotStart | not)) then {HELPER_HOT_UNSUPPORTED: {reason: "HELPER_HOT_UNSUPPORTED", component: "helper"}} else {} end)
	+ (if ($m.runner == "cold") then {COLD_START_REQUESTED: {reason: "COLD_START_REQUESTED", component: "xray"}} else {} end)
	+ (if ($m.runner == "failover") then {FAILOVER_GUARDED_SWITCH: {reason: "FAILOVER_GUARDED_SWITCH", component: "xray"}} else {} end)
) | . as $rmMap
| ([ $rmMap | to_entries[] | .value ] | sort_by(.reason)) as $restart
| ($m.nodeV4OnlyChanged == true or $m.runner == "cold") as $fullFlag
| (($fullFlag) or (($restart | length) > 0)) as $protFlag
| (if $fullFlag then "full_restart"
   elif $protFlag then "protected_rebuild"
   elif (($hasDiff | not) and $m.runner != "cold") then "noop"
   elif (([$changedTables[] | select(. as $t | ($t != "acl4" and $t != "acl6"))] | length) == 0) and $cSig4 == $liveSig4 and $cSig6 == $liveSig6 and ([$add[] | select(.kind != "route")] | length) == 0 then "acl_reload"
   elif (([$changedTables[] | select(. as $t | ($t != "nat4" and $t != "nat6"))] | length) == 0) and $cSig4 == $liveSig4 and $cSig6 == $liveSig6 then "nat_reload"
   else "hot" end) as $mode
| (if ($mode == "full_restart" or $mode == "protected_rebuild") then $tNames
   elif $mode == "noop" then []
   elif $mode == "acl_reload" or $mode == "nat_reload" then $changedTables
   elif ($cSig4 != $liveSig4 or $cSig6 != $liveSig6) then
     ([ $changedTables[] ] + ["nat4", "mangle4"] + (if $m.entry6Enabled then ["nat6", "mangle6"] else [] end) | unique) as $u |
     [$tNames[] | select(. as $t | ($u | index($t)) != null)]
   else $changedTables end) as $tablesToCommit
| ($mode == "full_restart" or $mode == "protected_rebuild" or $m.runner == "failover") as $useGuard
| ([ $finalOut | to_entries[] | .key as $k | select(($k != "direct" and $k != "reject") or (([$allCRoutes[].tag] + $liveTagsArr) | index($k)) != null) | $k ] | sort) as $finalLiveTags
| { xray: {sig: h_of($m.fpSpecStrs.xray), port: $cListeners.port, alive: true, wanEpoch: $m.storeMeta.wanEpoch, pid: ($liveProcess.pid // 1000)},
    dnsmasq: {sig: h_of($m.fpSpecStrs.dnsmasq)}, chnroute: {sig: h_of($m.fpSpecStrs.chnroute)}, airportDns: {sig: h_of($m.fpSpecStrs.airportDns)} } as $newFps
| ({
	xray: fp_eval($m.opts.fpXray; ($rt.fingerprints.xray // null); $newFps.xray.sig; $cListeners.port; $m.storeMeta.wanEpoch; $liveProcess.pid; $liveProcess.port),
	dnsmasq: fp_eval($m.opts.fpDnsmasq; ($rt.fingerprints.dnsmasq // null); $newFps.dnsmasq.sig; $cListeners.port; $m.storeMeta.wanEpoch; null; null),
	chnroute: fp_eval($m.opts.fpChnroute; ($rt.fingerprints.chnroute // null); $newFps.chnroute.sig; $cListeners.port; $m.storeMeta.wanEpoch; null; null),
	airportDns: fp_eval($m.opts.fpAirport; ($rt.fingerprints.airportDns // null); $newFps.airportDns.sig; $cListeners.port; $m.storeMeta.wanEpoch; null; null)
  }) as $fpReport
| {
	ok: true,
	runner: $m.runner, mode: $mode, protectedRebuild: $protFlag, useGuard: $useGuard, hasDiff: $hasDiff,
	candidateKv: $m.candidateKv, loadedKv: $m.loadedKv, storeMeta: $m.storeMeta,
	caps: $caps, opts: $m.opts, entry6Enabled: $m.entry6Enabled, nodeV4Only: $m.nodeV4Only,
	add: $add, reuse: $reuse, remove: $remove, restart: $restart,
	restartReasons: [$restart[].reason], retained: ($retainedExtra | sort_by(.tag)),
	untouched: ([ (if $cSig6 == $liveSig6 then "ipv6" else empty end), (if (([$cR4[].tag, $cR6[].tag] | index("direct")) | not) or $cSig4 == $liveSig4 then "direct" else empty end),
			(if (([$cR4[].tag, $cR6[].tag] | index("reject")) | not) or $cSig4 == $liveSig4 then "reject" else empty end),
			"dns", "binaryVersion", "otherDrafts" ]),
	counts: $m.counts, tablesToCommit: $tablesToCommit, changedTables: $changedTables,
	tableNames: $tNames, firewallMode: (if ($m.opts.batch == "1" and ($caps.batchRestore != false)) then "batch" else "legacy" end),
	batchFallback: (if ($m.opts.batch == "1" and ($caps.batchRestore == false)) then "batch_capability_missing" else "" end),
	desired: {
		outbounds: $finalOut, activeTags: $finalActiveTags, candOutTags: $candActiveTags, liveTags: $finalLiveTags,
		routes4: $cR4, routes6: $cR6, routes: $allCRoutes, routeSig4: $cSig4, routeSig6: $cSig6,
		exceptions: $finalExceptions, helpers: $finalHelpers, tables: $candTables, listeners: $cListeners,
		guard: {active: false, ipv4: false, ipv6: false, name: "FSS_FC_GUARD"}, fingerprints: $newFps
	},
	live: {
		loadedRevision: ($rt.loadedRevision // $m.storeMeta.loadedRevision), runEpoch: ($rt.runEpoch // $m.storeMeta.runEpoch),
		wanEpoch: ($rt.wanEpoch // $m.storeMeta.wanEpoch), outbounds: $liveOut, liveTags: $liveTagsArr, labels: $liveTagsArr,
		routes4: $liveR4, routes6: $liveR6, routes: ($liveR4 + $liveR6), routeSig4: $liveSig4, routeSig6: $liveSig6,
		helpers: $liveHelpers, exceptions: $liveExceptions, tables: $liveTables, listeners: $liveListeners,
		process: $liveProcess, guard: $liveGuard, extraRefs: $extraRefs, fingerprints: ($rt.fingerprints // {}),
		retiredOutbounds: ($rt.retiredOutbounds // []), retiredHelpers: ($rt.retiredHelpers // []),
		cleanedDisk: ($rt.cleanedDisk // [])
	},
	fpReport: $fpReport,
	interrupt: {unit: "ms", simulated: true, estimateMs: (if $mode == "full_restart" then 1200 elif $mode == "protected_rebuild" then 300 elif $mode == "acl_reload" then 80 elif $mode == "nat_reload" then 120 elif $mode == "hot" then 20 else 0 end)},
	candTableMeta: $m.candTableMeta,
	frontUids: ([ $allCRoutes[] | (.pathUids // [])[:-1][] ] | unique)
}
'

fss4_shunt_is_uint() {
	case "${1:-}" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_shunt_is_id() {
	case "${1:-}" in
	""|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	[ "${#1}" -le 128 ] && [ "$1" != "." ] && [ "$1" != ".." ]
}

fss4_shunt_jq_bin() {
	if [ -n "${FSS4_SHUNT_JQ:-}" ] && [ -x "${FSS4_SHUNT_JQ}" ]; then
		printf '%s\n' "${FSS4_SHUNT_JQ}"
	else
		fss4_pick_jq
	fi
}

fss4_shunt_sha_bin() {
	if [ -n "${FSS4_SHUNT_SHA:-}" ] && [ -x "${FSS4_SHUNT_SHA}" ]; then
		printf '%s\n' "${FSS4_SHUNT_SHA}"
	else
		fss4_pick_sha256
	fi
}

fss4_shunt_fault_file() {
	local out="$1" code="$2" path="$3" retry="${4:-repair}" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	"${jq_bin}" -cn --arg c "${code}" --arg p "${path}" --arg r "${retry}" \
		'{code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:null, observed:null}' > "${out}" 2>/dev/null
}

fss4_shunt_emit_fault() {
	local method="$1" code="$2" path="$3" retry="${4:-repair}" jq_bin tmp
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	tmp="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-shf")" || return 1
	chmod 600 "${tmp}" 2>/dev/null || true
	fss4_shunt_fault_file "${tmp}" "${code}" "${path}" "${retry}" || { rm -f "${tmp}"; return 1; }
	fss4_exec_emit_fault_file "${method}" "${tmp}" || fss4_txn_emit_fault_file "${method}" "${tmp}" "${jq_bin}"
	rm -f "${tmp}" 2>/dev/null || true
	return 0
}

fss4_shunt_hash_stdin() {
	local sha_bin="${1:-}" out
	[ -n "${sha_bin}" ] || sha_bin="$(fss4_shunt_sha_bin)" || return 1
	out="$(sha256sum_stdin_helper "${sha_bin}" 2>/dev/null)" || return 1
	printf '%s\n' "${out}"
}

sha256sum_stdin_helper() {
	fss4_sha256_stdin "$1"
}

fss4_shunt_hash_file_canon() {
	local f="$1" jq_bin sha_bin norm
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	sha_bin="$(fss4_shunt_sha_bin)" || return 1
	[ -f "${f}" ] && [ ! -L "${f}" ] || return 1
	norm="$("${jq_bin}" -cS '.' "${f}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" | fss4_sha256_stdin "${sha_bin}"
}

fss4_shunt_hash_strings() {
	local list_file="$1" map_file="$2" work="$3" jq_bin sha_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	sha_bin="$(fss4_shunt_sha_bin)" || return 1
	mkdir -p "${work}" 2>/dev/null || return 1
	local nd="${work}/hs.ndjson" tsv="${work}/hs.tsv" js h
	: > "${tsv}" 2>/dev/null || return 1
	"${jq_bin}" -c '.[]' "${list_file}" > "${nd}" 2>/dev/null || return 1
	while IFS= read -r js; do
		[ -n "${js}" ] || continue
		h="$(printf '%s' "${js}" | fss4_sha256_stdin "${sha_bin}")" || return 1
		printf '%s\t%s\n' "${js}" "${h}" >> "${tsv}" || return 1
	done < "${nd}"
	"${jq_bin}" -Rn 'reduce inputs as $l ({}; ($l | split("\t")) as $p | select(($p | length) >= 2) | .[$p[0]] = $p[1])' "${tsv}" > "${map_file}" 2>/dev/null
}

fss4_shunt_check_space() {
	local need="$1" avail="" txn="${FSS4_TXN_DIR:-${TMPDIR:-/tmp}}" sp_dir=""
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_FAULT:-}" = "low_space" ]; then return 1; fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && fss4_shunt_is_uint "${FSS4_FREE_BYTES:-}"; then avail="${FSS4_FREE_BYTES}"
	elif [ "${FSS4_TEST_MODE:-0}" = "1" ] && fss4_shunt_is_uint "${FSS4_MOCK_FREE_BYTES:-}"; then avail="${FSS4_MOCK_FREE_BYTES}"
	else
		sp_dir="${txn}"
		if [ -z "${sp_dir}" ] || [ ! -d "${sp_dir}" ]; then
			sp_dir="${sp_dir%/*}"
			[ -n "${sp_dir}" ] && [ -d "${sp_dir}" ] || sp_dir="${TMPDIR:-/tmp}"
		fi
		avail="$(df -Pk "${sp_dir}" 2>/dev/null | awk 'NR == 2 { a = $4 } END { if (a ~ /^[0-9]+$/) print a * 1024; else exit 1 }' 2>/dev/null)" || avail=""
	fi
	fss4_shunt_is_uint "${avail}" && [ "${avail}" -ge "${need}" ]
}

# Read raw scopeState object from FSS4_MOCK_SCOPE_STATE_FILE (or {} when unset/missing).
# Output to $1. Refuses symlink / non-object / duplicate keys when file exists.
fss4_shunt_read_scope_state() {
	local out="$1" f="${FSS4_MOCK_SCOPE_STATE_FILE:-}" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	if [ -z "${f}" ] || [ ! -e "${f}" ]; then
		printf '{}\n' > "${out}" && chmod 600 "${out}" 2>/dev/null
		return $?
	fi
	[ -f "${f}" ] && [ ! -L "${f}" ] || return 1
	[ "$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${f}" 2>/dev/null)" = "false" ] || return 1
	"${jq_bin}" -e -c 'if type == "object" and (.scopeState | type) == "object" and ((keys | index("scopeState")) != null) then .scopeState elif type == "object" then . else empty end' "${f}" > "${out}" 2>/dev/null || return 1
	[ -s "${out}" ] && chmod 600 "${out}" 2>/dev/null
}

fss4_shunt_verify_metadata_uids() {
	local cand_kv_file="$1" jq_bin mf="${FSS4_METADATA_FILE:-}" tmp="$2"
	[ -n "${mf}" ] || return 0
	[ -f "${mf}" ] && [ ! -L "${mf}" ] || return 1
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	"${jq_bin}" -n --slurpfile um "${mf}" --slurpfile kv "${cand_kv_file}" '
		if ($um[0] | type) != "object" then false
		else
			(($um[0].uidMap // {}) | if type == "array" then . else (. | to_entries | map(.value + {locator: .key})) end) as $u
			| ($kv[0] // {}) as $k
			| [ $u[]? | select(type == "object") | . as $ue | ($ue.locator // $ue.id // "" | tostring) as $loc |
				($ue.identity // $ue.uid // "" | tostring) as $want |
				($k["fss_node_" + $loc] // null) as $raw | select($raw != null and $want != "") |
				(try ($raw | fromjson) catch {}) as $nd | (($nd._identity // "") | tostring) as $ident |
				select($ident != "" and $want != $ident) ] | length == 0
		end
	' > "${tmp}" 2>/dev/null && [ "$(cat "${tmp}" 2>/dev/null)" = "true" ]
}

# Build full model from full store JSON file, raw scopeState JSON file, input changes array JSON file.
# Args: store_file raw_scope_file changes_file work_dir out_model_file
fss4_shunt_build_model() {
	local store_file="$1" ss_file="$2" chg_file="$3" work="$4" out="$5" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	mkdir -p "${work}" 2>/dev/null || return 1
	chmod 700 "${work}" 2>/dev/null || true
	"${jq_bin}" -n --slurpfile st "${store_file}" --slurpfile ss "${ss_file}" --slurpfile chg "${chg_file}" \
		"${FSS4_SHUNT_JQ_LIB}${FSS4_SHUNT_JQ_M1}" > "${work}/m1.json" 2>/dev/null || return 1
	if [ "$("${jq_bin}" -r '.ok' "${work}/m1.json" 2>/dev/null)" != "true" ]; then
		"${jq_bin}" -c '.' "${work}/m1.json" > "${out}" 2>/dev/null
		return $?
	fi
	"${jq_bin}" -c '.hashStrings' "${work}/m1.json" > "${work}/hs.json" 2>/dev/null || return 1
	fss4_shunt_hash_strings "${work}/hs.json" "${work}/hm.json" "${work}/hashwork" || return 1
	"${jq_bin}" -n --slurpfile m1 "${work}/m1.json" --slurpfile hm "${work}/hm.json" \
		"$FSS4_SHUNT_JQ_M2" > "${work}/m2.raw.json" 2>/dev/null || return 1
	"${jq_bin}" -e '.ok == true' "${work}/m2.raw.json" >/dev/null 2>&1 || {
		"${jq_bin}" -c '.' "${work}/m2.raw.json" > "${out}" 2>/dev/null
		return 0
	}
	local scope_digest cand_kv_hash cand_kv_file="${work}/cand.kv.json" diff_file="${work}/diff.obj.json"
	scope_digest="$(fss4_shunt_hash_file_canon "${work}/m2.raw.json")" || return 1
	"${jq_bin}" -cS '.candidateKv' "${work}/m2.raw.json" > "${cand_kv_file}" 2>/dev/null || return 1
	cand_kv_hash="$(fss4_shunt_hash_file_canon "${cand_kv_file}")" || return 1
	"${jq_bin}" -cS '{runner, mode, protectedRebuild, restartReasons, restart, add, reuse, remove, retained, untouched, counts, tablesToCommit, firewallMode, fpReuseReport: .fpReport}' \
		"${work}/m2.raw.json" > "${diff_file}" 2>/dev/null || return 1
	"${jq_bin}" -c --slurpfile d "${diff_file}" --arg sd "${scope_digest}" --arg ckh "${cand_kv_hash}" \
		'. + {scopeDigest: $sd, candidateKvHash: $ckh, diffObj: $d[0], diffCompact: ($d[0] | tojson)}' "${work}/m2.raw.json" > "${work}/m2.final.json" 2>/dev/null || return 1
	chmod 600 "${work}/m2.final.json" 2>/dev/null || true
	cp "${work}/m2.final.json" "${out}" 2>/dev/null || return 1
	return 0
}

# Extract non-internal control input changes from a Plan's changes array -> stdout compact JSON array.
fss4_shunt_plan_input_changes() {
	local plan_file="$1" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	"${jq_bin}" -c '.changes // [] | map(select(.field as $f | ($f == "shunt.candidateKvHash" or $f == "shunt.scopeDigest" or $f == "shunt.diff") | not))' "${plan_file}" 2>/dev/null
}

fss4_shunt_grant_hash_ok() {
	local scope="$1" grant_hash="$2" gf="${FSS4_GRANT_FILE:-}" gf_mode jq_bin gval sha_bin ghash
	case "${grant_hash}" in ""|*[!0-9a-f]*) return 1 ;; esac
	[ "${#grant_hash}" -eq 64 ] || return 1
	[ -n "${gf}" ] || return 0
	[ -f "${gf}" ] && [ ! -L "${gf}" ] || return 1
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	gf_mode="$(fss4_txn_stat_mode "${gf}" 2>/dev/null)" || return 1
	case "${gf_mode}" in 600|400|200|100) ;; *) return 1 ;; esac
	gval="$("${jq_bin}" -r --arg s "${scope}" 'select(type == "object") | if ((.scope | type) == "string" and .scope == $s) or ((.scopes | type) == "array" and (.scopes | index($s) != null)) then (.grantId // "") else "" end' "${gf}" 2>/dev/null)" || return 1
	[ -n "${gval}" ] || return 1
	sha_bin="$(fss4_shunt_sha_bin)" || return 1
	ghash="$(printf '%s' "${gval}" | fss4_sha256_stdin "${sha_bin}")" || return 1
	[ "${ghash}" = "${grant_hash}" ]
}

FSS4_SHUNT_JQ_PREVIEW_VALID='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def failover_field:
	IN("fss_node_current","fss_node_failover_backup","fss_node_current_identity","fss_node_failover_identity","ssconf_basic_node","ss_failover_s4_3","fss_failover_node_identity");
def safe_field($isFailover):
	. as $f |
	($f == "node.ipv4Only") or ($f == "shunt.runner") or ($f == "shunt.applyMode") or ($f == "shunt.table") or
	($f | IN("ss_basic_shunt_rules","ss_basic_shunt_default_node","ss_basic_shunt_default_dialer_node","ss_basic_proxy_ipv6_node","ss_basic_proxy_ipv6","ss_basic_node_ipv4_only","ss_basic_fw_batch_restore","ss_basic_fp_reuse_dnsmasq","ss_basic_fp_reuse_chnroute","ss_basic_fp_reuse_xray","ss_basic_fp_reuse_airport_dns","ss_acl_default_ports","ss_acl_default_mode")) or
	($f | test("^ss_acl_(match|port|mode)_[0-9]{1,3}$")) or
	($isFailover and ($f | failover_field));
def safe_table_row:
	if type != "object" then null else with_entries(select(.key | IN("id","ruleId","rowId","family","action","mode","targetUid","targetUid4","targetUid6","target_node_id","target_node_identity","ipv6_node_id","ipv6_node_identity","ipv6_dialer_node_id","ipv6_dialer_node_identity","dialer_node_id","dialer_node_identity","front","dialer","front_uid","dialer_node_identity","binding","follow","enabled","matchKey","domains","domain","ips","ip","cidr","port","ports","source","ipv6_mode"))) end;
def safe_table($v):
	($v | fromjson? // null) as $t |
	if ($t | type) != "object" then null else
		($t | with_entries(select(.key | IN("tableId","entry6","order4","order6","rows","rows4","rows6","ipv4","ipv6","routes","rowMap","ruleMap","storedRows","listenerChanged","rulesListenerChange","systemUid","nat","nat4","nat6","acl","acl4","acl6","listeners")))) as $t0
		| $t0 + (if ($t0.rows | type) == "array" then {rows: [$t0.rows[] | safe_table_row | select(. != null)]} else {} end)
		  + (if ($t0.rows4 | type) == "array" then {rows4: [$t0.rows4[] | safe_table_row | select(. != null)]} else {} end)
		  + (if ($t0.rows6 | type) == "array" then {rows6: [$t0.rows6[] | safe_table_row | select(. != null)]} else {} end)
		  + (if ($t0.rows | type) == "object" then {rows: ($t0.rows | to_entries | map({key: .key, value: (.value | safe_table_row)}) | from_entries)} else {} end)
	end;
def f($c; $p; $r): {code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:null, observed:null};
if $dup then f("INVALID_REQUEST"; "request"; "preview")
elif (length != 1 or (.[0] | type) != "object") then f("INVALID_REQUEST"; "request"; "preview")
else .[0] as $r
| if (($r | keys | sort) != ["data","kind","method","v"]) or $r.v != 1 or $r.method != "change.preview" or $r.kind != "request" then f("INVALID_REQUEST"; "request"; "preview")
  elif ($r.data | type) != "object" or (($r.data | keys | sort) != ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"]) then f("INVALID_REQUEST"; "data"; "preview")
  else $r.data as $d
  | if (($d.scope | type) != "array") or ($d.scope | length) == 0 or $d.scope[0] != "shunt.apply" then f("SCOPE_DENIED"; "scope.0"; "preview")
    elif ($d.scope | length) != 1 then f("SCOPE_DENIED"; "scope.1"; "preview")
    elif $d.op != "apply" then f("INVALID_REQUEST"; "op"; "preview")
    elif ($d.baseRevision | is_uint | not) or ($d.epoch | valid_epoch | not) then f("INVALID_REQUEST"; "baseRevision"; "preview")
    elif ($d.inputHandle != null) then f("INVALID_REQUEST"; "inputHandle"; "preview")
    elif (($d.grantId != null) and (($d.grantId | is_id) | not)) then f("INVALID_REQUEST"; "grantId"; "preview")
    elif ($d.changes | type) != "array" then f("INVALID_REQUEST"; "changes"; "preview")
    elif ([ $d.changes[]? | type == "object" and ((keys | sort) == ["after","before","field"]) and (.field | type == "string") and (.before | type == "string") and (.after | type == "string") ] | all) | not then f("INVALID_REQUEST"; "changes"; "preview")
    else
      (([ $d.changes[]? | select(.field == "shunt.runner" and .after == "failover") ] | length) > 0) as $isFailover
      | if ($isFailover and ($d.grantId == null)) then f("GRANT_REQUIRED"; "grantId"; "preview")
        elif (any($d.changes[]; .field == "fss_failover_node_identity") and (any($d.changes[]; .field == "ss_failover_s4_3") | not))
          then f("SCOPE_DENIED"; "changes.fss_failover_node_identity"; "preview")
        else
          (reduce range(0; ($d.changes | length)) as $i ({seen: {}, bad: null, dup: null, runnerBad: false, valBad: false, tableBad: false, sanitized: []};
            ($d.changes[$i]) as $c | ($c.field) as $f |
            if ($f == "shunt.candidateKvHash" or $f == "shunt.scopeDigest" or $f == "shunt.diff" or ($f | safe_field($isFailover) | not)) then .bad = ($f)
            elif (.seen | has($f)) then .dup = $i
            else
              .seen[$f] = true
              | if ($f == "shunt.runner" or $f == "shunt.applyMode") and (($c.after | IN("cold", "hot", "failover")) | not) then .runnerBad = true
                elif ($f == "node.ipv4Only" or $f == "ss_basic_node_ipv4_only" or $f == "ss_basic_fw_batch_restore" or ($f | test("^ss_basic_fp_reuse_"))) and (($c.after == "0" or $c.after == "1") | not) then .valBad = true
                elif ($f | failover_field) and (($c.after | length) > 128 or ($c.after | test("[[:cntrl:]]"))) then .valBad = true
                elif $f == "shunt.table" then
                  (safe_table($c.after)) as $st |
                  if $st == null then .tableBad = true else .sanitized += [{field: "shunt.table", before: "", after: ($st | tojson)}] end
                else
                  .sanitized += [{field: $f, before: "", after: $c.after}]
                end
            end)) as $ck
          | if $ck.bad != null then f("SCOPE_DENIED"; "changes.field"; "preview")
            elif $ck.dup != null then f("INVALID_REQUEST"; ("changes." + ($ck.dup | tostring) + ".field"); "preview")
            elif $ck.runnerBad then f("INVALID_INPUT"; "changes.runner"; "preview")
            elif $ck.valBad then f("INVALID_INPUT"; "changes.value"; "preview")
            elif $ck.tableBad then f("INVALID_INPUT"; "changes.table"; "preview")
            else {__ok: {baseRevision: $d.baseRevision, epoch: $d.epoch, op: "apply", inputHandle: null, grantId: $d.grantId, sanitized: $ck.sanitized}}
            end
        end
    end
  end
end
'

fss4_shunt_preview() (
	umask 077
	local req_file="$1" method="change.preview" jq_bin sha_bin work
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	sha_bin="$(fss4_shunt_sha_bin)" || return 1
	export FSS4_SHUNT_JQ="${jq_bin}" FSS4_SHUNT_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	work="$(fss4_mktemp_dir "fss4-shp")" || { fss4_shunt_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "preview"; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${req_file}" "${work}/req.raw" 2>/dev/null || { fss4_shunt_emit_fault "${method}" "INVALID_REQUEST" "request" "preview"; return 0; }
	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	"${jq_bin}" -s --argjson dup "$([ "${dup}" = "false" ] && printf false || printf true)" \
		"${FSS4_EPOCH_VALID_JQ}${FSS4_SHUNT_JQ_PREVIEW_VALID}" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null || {
		fss4_shunt_emit_fault "${method}" "INVALID_REQUEST" "request" "preview"; return 0; }
	if ! "${jq_bin}" -e 'has("__ok")' "${work}/valid.json" >/dev/null 2>&1; then
		fss4_shunt_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/valid.json")" "$("${jq_bin}" -r '.path' "${work}/valid.json")" "$("${jq_bin}" -r '.retry' "${work}/valid.json")"
		return 0
	fi
	"${jq_bin}" -c '.__ok' "${work}/valid.json" > "${work}/ok.json" 2>/dev/null || return 0

	if [ -n "${FSS4_TXN_DIR:-}" ] && [ -e "${FSS4_TXN_DIR}" ]; then
		if ! fss4_txn_check_dir_path "${FSS4_TXN_DIR}" "0"; then
			fss4_shunt_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair"; return 0
		fi
		FSS4_TXN_ROOT="${FSS4_TXN_DIR}"; export FSS4_TXN_ROOT
	fi
	local evf="${work}/ev/evidence.json"
	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_shunt_emit_fault "${method}" "STORAGE_READ_ERROR" "mockStore" "preview"; return 0
	fi
	local store_hash live_saved base_req
	store_hash="${FSS4_STORE_HASH}"
	live_saved="$("${jq_bin}" -r '.savedRevision' "${evf}")"
	base_req="$("${jq_bin}" -r '.baseRevision' "${work}/ok.json")"
	if [ "${live_saved}" != "${base_req}" ]; then
		fss4_shunt_emit_fault "${method}" "CONFLICT" "baseRevision" "preview"; return 0
	fi
	local epoch_bad
	epoch_bad="$("${jq_bin}" -rn --slurpfile r "${work}/ok.json" --slurpfile e "${evf}" \
		'["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"] | map(select(. as $k | $r[0].epoch[$k] != $e[0].epoch[$k])) | .[0] // ""' 2>/dev/null)"
	if [ -n "${epoch_bad}" ]; then
		fss4_shunt_emit_fault "${method}" "CONFLICT" "epoch.${epoch_bad}" "preview"; return 0
	fi

	# Recompute server-side before for safe changes and check grant/space.
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/store.full.json" 2>/dev/null || return 0
	"${jq_bin}" -c '.kv // {}' "${work}/store.full.json" > "${work}/kv0.json" 2>/dev/null || return 1
	fss4_shunt_read_scope_state "${work}/ss.raw.json" || { fss4_shunt_emit_fault "${method}" "CONFLICT" "scopeState" "preview"; return 0; }
	"${jq_bin}" --slurpfile kv "${work}/kv0.json" --slurpfile ss "${work}/ss.raw.json" \
		'.sanitized | map(. as $c | . + {before: (if $c.field == "node.ipv4Only" then ($kv[0].ss_basic_node_ipv4_only // "0") elif $c.field == "shunt.runner" or $c.field == "shunt.applyMode" then ($ss[0].runner // "") elif $c.field == "shunt.table" then $c.before else ($kv[0][$c.field] // "") end)})' \
		"${work}/ok.json" > "${work}/schanges.json" 2>/dev/null || { fss4_shunt_emit_fault "${method}" "INVALID_REQUEST" "changes" "preview"; return 0; }

	local grant_id grant_hash="" gf="${FSS4_GRANT_FILE:-}"
	grant_id="$("${jq_bin}" -r '.grantId // ""' "${work}/ok.json")"
	if [ -n "${gf}" ] && [ -z "${grant_id}" ]; then
		fss4_shunt_emit_fault "${method}" "GRANT_REQUIRED" "grantId" "repair"; return 0
	fi
	if [ -n "${grant_id}" ]; then
		grant_hash="$(printf '%s' "${grant_id}" | fss4_sha256_stdin "${sha_bin}")" || return 0
		if [ -n "${gf}" ] && ! fss4_shunt_grant_hash_ok "shunt.apply" "${grant_hash}"; then
			fss4_shunt_emit_fault "${method}" "FORBIDDEN" "grantId" "repair"; return 0
		fi
	fi

	local store_sz input_sz budget
	store_sz="$(fss4_stat_size "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)" || store_sz=0
	input_sz="$(fss4_stat_size "${work}/schanges.json" 2>/dev/null)" || input_sz=0
	budget=$((input_sz * 3 + store_sz * 3 + 131072))
	if ! fss4_shunt_check_space "${budget}"; then
		fss4_shunt_emit_fault "${method}" "NO_SPACE" "space" "repair"; return 0
	fi

	local model_f="${work}/model.json" mwork="${work}/mwork"
	fss4_shunt_build_model "${work}/store.full.json" "${work}/ss.raw.json" "${work}/schanges.json" "${mwork}" "${model_f}" || {
		fss4_shunt_emit_fault "${method}" "STORAGE_READ_ERROR" "model" "repair"; return 0; }
	if ! "${jq_bin}" -e '.ok == true' "${model_f}" >/dev/null 2>&1; then
		local mcode mpath
		mcode="$("${jq_bin}" -r '.code // "INVALID_INPUT"' "${model_f}")"
		mpath="$("${jq_bin}" -r '.path // "changes"' "${model_f}")"
		fss4_shunt_emit_fault "${method}" "${mcode}" "${mpath}" "repair"; return 0
	fi

	# Row / target quota (#108) and optional #106 uidMap consistency.
	"${jq_bin}" -c '.kv' "${work}/store.full.json" > "${work}/kv_for_uid.json"
	if ! fss4_shunt_verify_metadata_uids "${work}/kv_for_uid.json" "${work}/meta_uid_ok.txt"; then
		fss4_shunt_emit_fault "${method}" "IDENTITY_CONFLICT" "uidMap" "repair"; return 0
	fi
	local stored_rows targets
	stored_rows="$("${jq_bin}" -r '.counts.storedRows' "${model_f}")"
	targets="$("${jq_bin}" -r '.counts.configuredTargets' "${model_f}")"
	if fss4_shunt_is_uint "${stored_rows}" && [ "${stored_rows}" -gt 16 ]; then
		fss4_shunt_emit_fault "${method}" "ROW_LIMIT" "changes"; return 0
	fi
	if fss4_shunt_is_uint "${targets}" && [ "${targets}" -gt 8 ]; then
		fss4_shunt_emit_fault "${method}" "TARGET_LIMIT" "changes"; return 0
	fi

	local kv0_hash model_cand_kv_hash model_sd diff_before_hash
	kv0_hash="$(fss4_shunt_hash_file_canon "${work}/kv0.json")" || return 0
	model_cand_kv_hash="$("${jq_bin}" -r '.candidateKvHash' "${model_f}")"
	model_sd="$("${jq_bin}" -r '.scopeDigest' "${model_f}")"
	"${jq_bin}" -cS '.live' "${model_f}" > "${work}/live.canon.json"
	diff_before_hash="$(fss4_sha256_stdin "${sha_bin}" < "${work}/live.canon.json")"

	"${jq_bin}" -cn --slurpfile sc "${work}/schanges.json" --arg kh0 "${kv0_hash}" --arg kh1 "${model_cand_kv_hash}" \
		--arg sd "${model_sd}" --arg lb "${diff_before_hash}" --slurpfile m "${model_f}" '
		($sc[0] + [
			{field:"shunt.candidateKvHash", before:$kh0, after:$kh1},
			{field:"shunt.scopeDigest", before:"", after:$sd},
			{field:"shunt.diff", before:$lb, after:($m[0].diffCompact)}
		])' > "${work}/plan_changes.json" 2>/dev/null || return 0

	local effects_f="${work}/effects.json"
	"${jq_bin}" -cn --slurpfile m "${model_f}" '
		($m[0]) as $x |
		(if $x.protectedRebuild or $x.runner == "cold" or $x.runner == "failover" then
			["verify_recovery","verify_scope_state","prepare_outbounds","verify_hops_ports","prepare_exceptions","save_candidate","guard_fail_closed","commit_tables","switch_routes","verify_live_routes","retire_unreferenced","release_guard","load_candidate","verify_loaded"]
		 else
			["verify_recovery","verify_scope_state","prepare_outbounds","verify_hops_ports","prepare_exceptions","save_candidate","commit_tables","switch_routes","verify_live_routes","retire_unreferenced","load_candidate","verify_loaded"]
		 end)
		+ (if ($x.mode == "full_restart") or (($x.restartReasons // []) | index("NODE_IPV4_ONLY_CHANGE") != null) then ["full_restart"] else [] end)
		+ ([ $x.restartReasons[] | ($x.mode | sub("noop$"; "apply")) + ":" + . ])' > "${effects_f}" 2>/dev/null || return 0

	"${jq_bin}" -cn --slurpfile ok "${work}/ok.json" --slurpfile pc "${work}/plan_changes.json" \
		--slurpfile ef "${effects_f}" --slurpfile m "${model_f}" --arg sid "$("${jq_bin}" -r '.snapshotId' "${evf}")" --arg gh "${grant_hash}" '
		($ok[0]) as $o | ($m[0]) as $x |
		{ core: {
			baseRevision: $o.baseRevision, epoch: $o.epoch, op: "apply", scope: ["shunt.apply"],
			changes: $pc[0], effects: $ef[0], untouched: $x.untouched, snapshotId: $sid
		  },
		  canonical: {
			baseRevision: $o.baseRevision, epoch: $o.epoch, op: "apply", scope: ["shunt.apply"],
			changes: $pc[0], effects: $ef[0], untouched: $x.untouched, snapshotId: $sid,
			scopeDigest: $x.scopeDigest, grantHash: (if $gh == "" then null else $gh end)
		  } }' > "${work}/core_wrap.json" 2>/dev/null || return 0
	"${jq_bin}" -cS '.canonical' "${work}/core_wrap.json" > "${work}/canonical.json"
	local input_digest plan_id expires_at="" now_ep=""
	input_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/canonical.json")" || return 0
	plan_id="P${input_digest}"
	if fss4_has_fn fss4_exec_now_epoch; then
		now_ep="$(fss4_exec_now_epoch)"
	elif [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ]; then
		if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
			now_ep="${FSS4_PREVIEW_NOW_EPOCH:-}"
		else
			now_ep="$(date +%s 2>/dev/null || true)"
		fi
	fi
	if fss4_shunt_is_uint "${now_ep}"; then
		expires_at="$(fss4_epoch_plus_300_iso "${now_ep}" 2>/dev/null)" || expires_at=""
	fi
	"${jq_bin}" -cn --slurpfile cw "${work}/core_wrap.json" --arg idg "${input_digest}" --arg pid "${plan_id}" --arg ex "${expires_at}" '
		{v:1, method:"change.preview", kind:"response",
		 data: ($cw[0].core + {planId:$pid, inputDigest:$idg, expiresAt:(if $ex == "" then null else $ex end), ttlSec:300})}' > "${work}/plan.out" 2>/dev/null
	cat "${work}/plan.out"

	if [ -n "${FSS4_PREVIEW_META_OUT:-}" ]; then
		"${jq_bin}" -cn --arg bb "${budget}" --arg gh "${grant_hash}" \
			'{budgetBytes:($bb | tonumber), grantHash:(if $gh == "" then null else $gh end)}' > "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
	fi
	return 0
)

fss4_shunt_precheck() {
	local plan_file="$1" plan_rec_file="$2" rec_file="$3" work="$4" fault_out="$5" jq_bin sha_bin
	umask 077
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	sha_bin="$(fss4_shunt_sha_bin)" || return 1
	export FSS4_SHUNT_JQ="${jq_bin}" FSS4_SHUNT_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	FSS4_TXN_ROOT="${FSS4_TXN_DIR:-${FSS4_TXN_ROOT:-}}"; export FSS4_TXN_ROOT
	mkdir -p "${work}" 2>/dev/null && chmod 700 "${work}" 2>/dev/null || return 1

	local scope_ok
	scope_ok="$("${jq_bin}" -r 'if .scope == ["shunt.apply"] and .op == "apply" then "1" else "0" end' "${plan_file}" 2>/dev/null)"
	if [ "${scope_ok}" != "1" ]; then
		fss4_shunt_fault_file "${fault_out}" "SCOPE_DENIED" "scope.0" "preview" && return 1
		return 1
	fi

	local pd_name pd_digest pre_full
	pd_name="$("${jq_bin}" -r '.preimageDataFile // ""' "${rec_file}" 2>/dev/null)"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${rec_file}" 2>/dev/null)"
	case "${pd_name}" in preimage-*.json) ;; *) fss4_shunt_fault_file "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	case "${pd_name}" in */*|*..*) fss4_shunt_fault_file "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	pre_full="${FSS4_TXN_DIR}/recovery/${pd_name}"
	if [ "$("${jq_bin}" -r '.verified // false' "${rec_file}" 2>/dev/null)" != "true" ] || [ ! -f "${pre_full}" ] || [ -L "${pre_full}" ] || \
	   [ -z "${pd_digest}" ] || [ "$(fss4_sha256_stdin "${sha_bin}" < "${pre_full}" 2>/dev/null)" != "${pd_digest}" ]; then
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "recovery" "preview"; return 1
	fi

	local gf="${FSS4_GRANT_FILE:-}" gh is_failover_plan=0
	gh="$("${jq_bin}" -r '.grantHash // ""' "${plan_rec_file}" 2>/dev/null)"
	if "${jq_bin}" -e '([ .changes[]? | select(.field == "shunt.runner" and .after == "failover") ] | length) > 0' "${plan_file}" >/dev/null 2>&1; then
		is_failover_plan=1
	fi
	if [ "${is_failover_plan}" = "1" ] && [ -z "${gh}" ]; then
		fss4_shunt_fault_file "${fault_out}" "GRANT_REQUIRED" "grantId" "preview"; return 1
	fi
	if [ -n "${gf}" ]; then
		if ! fss4_shunt_grant_hash_ok "shunt.apply" "${gh}"; then
			fss4_shunt_fault_file "${fault_out}" "FORBIDDEN" "grantId" "repair"; return 1
		fi
	fi

	local budget
	budget="$("${jq_bin}" -r '.budgetBytes // 0' "${rec_file}" 2>/dev/null)"
	if ! fss4_shunt_is_uint "${budget}" || [ "${budget}" = "0" ] || ! fss4_shunt_check_space "${budget}"; then
		fss4_shunt_fault_file "${fault_out}" "NO_SPACE" "space" "repair"; return 1
	fi

	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_shunt_fault_file "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"; return 1
	fi
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/store.full.json" 2>/dev/null || {
		fss4_shunt_fault_file "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"; return 1; }
	fss4_shunt_read_scope_state "${work}/ss.raw.json" || {
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "scopeState" "preview"; return 1; }
	fss4_shunt_plan_input_changes "${plan_file}" > "${work}/schanges.json" 2>/dev/null || {
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "plan" "preview"; return 1; }

	local model_f="${work}/model.json"
	if ! fss4_shunt_build_model "${work}/store.full.json" "${work}/ss.raw.json" "${work}/schanges.json" "${work}/mw" "${model_f}"; then
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "scopeState" "preview"; return 1
	fi
	if ! "${jq_bin}" -e '.ok == true' "${model_f}" >/dev/null 2>&1; then
		fss4_shunt_fault_file "${fault_out}" "$("${jq_bin}" -r '.code // "INVALID_INPUT"' "${model_f}")" "$("${jq_bin}" -r '.path // "plan"' "${model_f}")" "repair"; return 1
	fi

	# REPLAN if recomputed effects expand beyond the previewed plan's effects.
	"${jq_bin}" -cn --slurpfile m "${model_f}" '
		($m[0]) as $x |
		(if $x.protectedRebuild or $x.runner == "cold" or $x.runner == "failover" then
			["verify_recovery","verify_scope_state","prepare_outbounds","verify_hops_ports","prepare_exceptions","save_candidate","guard_fail_closed","commit_tables","switch_routes","verify_live_routes","retire_unreferenced","release_guard","load_candidate","verify_loaded"]
		 else
			["verify_recovery","verify_scope_state","prepare_outbounds","verify_hops_ports","prepare_exceptions","save_candidate","commit_tables","switch_routes","verify_live_routes","retire_unreferenced","load_candidate","verify_loaded"]
		 end)
		+ (if ($x.mode == "full_restart") or (($x.restartReasons // []) | index("NODE_IPV4_ONLY_CHANGE") != null) then ["full_restart"] else [] end)
		+ ([ $x.restartReasons[] | ($x.mode | sub("noop$"; "apply")) + ":" + . ])' > "${work}/req_effects.json" 2>/dev/null || true
	if [ -s "${work}/req_effects.json" ] && ! "${jq_bin}" -n -e --slurpfile p "${plan_file}" --slurpfile ef "${work}/req_effects.json" \
		'(($ef[0] - ($p[0].effects // [])) | length) == 0' >/dev/null 2>&1; then
		fss4_shunt_fault_file "${fault_out}" "REPLAN" "effects" "preview"; return 1
	fi

	local want_kh got_kh want_sd got_sd want_diff got_diff
	want_kh="$("${jq_bin}" -r '[.changes[] | select(.field == "shunt.candidateKvHash") | .after][0] // ""' "${plan_file}")"
	want_sd="$("${jq_bin}" -r '[.changes[] | select(.field == "shunt.scopeDigest") | .after][0] // ""' "${plan_file}")"
	want_diff="$("${jq_bin}" -r '[.changes[] | select(.field == "shunt.diff") | .after][0] // ""' "${plan_file}")"
	got_kh="$("${jq_bin}" -r '.candidateKvHash // ""' "${model_f}")"
	got_sd="$("${jq_bin}" -r '.scopeDigest // ""' "${model_f}")"
	got_diff="$("${jq_bin}" -r '.diffCompact // ""' "${model_f}")"

	if [ "${want_kh}" != "${got_kh}" ] || [ "${want_diff}" != "${got_diff}" ]; then
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "shunt.candidate" "preview"; return 1
	fi
	if [ "${want_sd}" != "${got_sd}" ]; then
		fss4_shunt_fault_file "${fault_out}" "CONFLICT" "scopeState" "preview"; return 1
	fi
	return 0
}

# Resolve absolute non-symlink path of this module for registration.
fss4_shunt_abs_script() {
	local arg="${1:-}" cand d b
	for cand in "${arg}" "${FSS4_SHUNT_SH:-}" "${FSS4_SHUNT_SCRIPT_DIR}/ss_fss4_shunt.sh" "${FSS4_EXEC_SCRIPT_DIR:-}/ss_fss4_shunt.sh" \
		"./ss_fss4_shunt.sh" "fancyss/scripts/ss_fss4_shunt.sh" "/koolshare/scripts/ss_fss4_shunt.sh"
	do
		if [ -n "${cand}" ] && [ -f "${cand}" ] && [ ! -L "${cand}" ]; then
			case "${cand}" in
			/*) printf '%s\n' "${cand}"; return 0 ;;
			*) d="${cand%/*}"; b="${cand##*/}"; [ "${d}" != "${cand}" ] || d="."
			   d="$(cd "${d}" 2>/dev/null && pwd)" || return 1
			   printf '%s/%s\n' "${d}" "${b}"; return 0 ;;
			esac
		fi
	done
	return 1
}

# Register shunt.apply with the shared #107 PR3 router. Usage: fss4_shunt_register [abs_module_script]
fss4_shunt_register() {
	local sp jq_bin c
	sp="$(fss4_shunt_abs_script "${1:-}")" || return 1
	if ! fss4_has_fn fss4_exec_register; then
		for c in "${FSS4_EXEC_SH:-}" "${sp%/*}/ss_fss4_exec.sh" "fancyss/scripts/ss_fss4_exec.sh" "/koolshare/scripts/ss_fss4_exec.sh"; do
			if [ -n "${c}" ] && [ -f "${c}" ]; then . "${c}"; break; fi
		done
	fi
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	export FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}" FSS4_TXN_SHA="${FSS4_TXN_SHA:-$(fss4_shunt_sha_bin)}"
	fss4_exec_register "shunt.apply" "${sp}" "fss4_shunt_exec" "fss4_shunt_preview" "fss4_shunt_precheck"
}

# Public redacted diff object from a full model file -> stdout.
fss4_shunt_public_diff() {
	local model_file="$1" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	"${jq_bin}" -c '
		if .ok != true then {ok:false, code:(.code // "INVALID_INPUT"), path:(.path // "plan"), businessWrites:0}
		else {
			ok:true, scope:"shunt.apply", runner, mode, protectedRebuild, hasDiff,
			add, reuse, remove, restart, restartReasons, retained, untouched, counts,
			tablesToCommit, changedTables, firewallMode, batchFallback, frontUids,
			options: {batch: .opts.batch, fpReuse: {dnsmasq: .opts.fpDnsmasq, chnroute: .opts.fpChnroute, xray: .opts.fpXray, airportDns: .opts.fpAirport}},
			fpReuseReport: .fpReport, scopeDigest, candidateKvHash, businessWrites:0
		} end' "${model_file}" 2>/dev/null
}

# Read-only pure diff: fss4_shunt_diff <full_store_file> <raw_scope_state_file> [request_or_changes_json_file]
fss4_shunt_diff() (
	local store_file="$1" ss_file="$2" third="${3:-}" jq_bin tmp chg_f req_changes
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	tmp="$(fss4_mktemp_dir "fss4-shd")" || return 1
	chmod 700 "${tmp}" 2>/dev/null || true
	trap 'rm -rf "${tmp}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${ss_file}" "${tmp}/ss.json" 2>/dev/null || return 1
	if "${jq_bin}" -e 'type == "object" and (.scopeState | type) == "object"' "${tmp}/ss.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.scopeState' "${tmp}/ss.json" > "${tmp}/ss2.json" && mv -f "${tmp}/ss2.json" "${tmp}/ss.json"
	fi
	chg_f="${tmp}/chg.json"
	if [ -z "${third}" ]; then
		printf '[]\n' > "${chg_f}"
	else
		"${jq_bin}" -e 'if type == "array" then . elif type == "object" and (.data.changes | type) == "array" then .data.changes else empty end' "${third}" > "${chg_f}" 2>/dev/null || return 1
	fi
	fss4_shunt_build_model "${store_file}" "${tmp}/ss.json" "${chg_f}" "${tmp}/mw" "${tmp}/model.json" || return 1
	fss4_shunt_public_diff "${tmp}/model.json"
)

# Canonical runner-independent runtime projection from a scopeState file -> stdout sorted JSON.
fss4_shunt_normalized_runtime() {
	local f="$1" jq_bin
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	"${jq_bin}" -cS '
		(if type == "object" and (.scopeState | type) == "object" then .scopeState else . end) as $s
		| ($s.runtime // $s) as $r
		| ($r.outbounds // {}) as $oi
		| (if ($oi | type) == "array" then (reduce $oi[] as $o ({}; .[($o.tag | tostring)] = $o)) else $oi end) as $om
		| { loadedRevision: ($r.loadedRevision // null), runEpoch: ($r.runEpoch // null),
		    bootId: ($r.bootId // null), wanEpoch: ($r.wanEpoch // null),
		    routes4: ([ $r.routes4[]? | {matchKey: (.matchKey // ""), action: (.action // ""), tag: (.tag // ""), uid: (.uid // ""), pathUids: (.pathUids // [])} ]),
		    routes6: ([ $r.routes6[]? | {matchKey: (.matchKey // ""), action: (.action // ""), tag: (.tag // ""), uid: (.uid // ""), pathUids: (.pathUids // [])} ]),
		    outbounds: ([ $om | to_entries[] | select((.value.builtin // false) == false) |
			{key: .key, value: {uid: (.value.uid // ""), pathUids: (.value.pathUids // []), dialerTag: (.value.dialerTag // ""), specDigest: (.value.specDigest // "")}} ] | sort_by(.key) | from_entries),
		    exceptions: ((if (($r.exceptions // {}) | type) == "array" then (($r.exceptions // []) | map(if type == "object" then .id else tostring end)) else (($r.exceptions // {}) | keys) end) | sort | unique),
		    tables: ([ ($r.tables // {}) | to_entries[] | {key: .key, value: (if (.value | type) == "object" then (.value.digest // "") else .value end)} ] | sort_by(.key) | from_entries),
		    listeners: ($r.listeners // {}),
		    activeHelpers: ([ ($r.helpers // {}) | to_entries[] | select((.value | type) == "object" and (.value.running != false)) | .key ] | sort)
		  }' "${f}" 2>/dev/null
}

# ======================= Execution helpers (shunt.apply mock runtime) =======================

FSS4_SHUNT_JQ_UNDO='
($a[0]) as $ac | ($ac.op // "") as $op | ($undoFirst == "1") as $skipFirst
| if $op == "outbound_set" then
	($ac.tag | tostring) as $t
	| .outbounds = ((.outbounds // {}) | if $ac.prev == null then del(.[$t]) else . + {($t): $ac.prev} end)
	| .liveTags = ((.liveTags // []) | if ($ac.prevLive == true) then ((. + [$t]) | unique | sort) else map(select(. != $t)) end)
	| .labels = .liveTags
	elif $op == "exception_set" then
		($ac.id | tostring) as $id
		| .exceptions = ((.exceptions // {}) | if $ac.prev == null then del(.[$id]) else . + {($id): $ac.prev} end)
	elif $op == "helper_set" then
		($ac.uid | tostring) as $u
		| .helpers = ((.helpers // {}) | if $ac.prev == null then del(.[$u]) else . + {($u): $ac.prev} end)
	elif $op == "table_set" then
		if ($skipFirst and ($ac.firstCommit == true)) then .
		else .tables = ((.tables // {}) | .[($ac.table | tostring)] = $ac.prev) end
	elif $op == "field_set" then
		($ac.field | tostring) as $f |
		if ($f | IN("routes4","routes6","routes","listeners","process","guard")) then .[$f] = $ac.prev else . end
	else .
end
'

sh_step() {
	local st="$1" oc="$2" sf="${SH_OUT}/stages.json" nf="${SH_WORK}/stages.next.json"
	[ -f "${sf}" ] || printf '[]\n' > "${sf}"
	"${SH_JQ}" -cn --arg s "${st}" --arg o "${oc}" --slurpfile old "${sf}" \
		'($old[0] // []) as $a | if ($a | length) < 190 then $a + [{stage:$s, outcome:$o}] else $a end' > "${nf}" 2>/dev/null && \
	mv -f "${nf}" "${sf}" 2>/dev/null
}

sh_receipt() {
	local out="$1" state="$2" saved="$3" loaded="$4" run="$5" comp_file="$6" guard="$7" rb="$8" next="$9" fcode="${10}" fpath="${11}"
	case "${saved}" in ""|*[!0-9]*) saved=0 ;; esac
	case "${run}" in ""|*[!0-9]*) run=0 ;; esac
	case "${loaded}" in null) ;; *[!0-9]*) loaded="null" ;; esac
	case "${SH_WAN}" in ""|*[!0-9]*) SH_WAN=0 ;; esac
	"${SH_JQ}" -cn --arg rid "${SH_RID}" --arg st "${state}" --argjson sv "${saved}" --argjson ld "${loaded}" \
		--argjson rn "${run}" --slurpfile c "${comp_file}" --arg g "${guard}" --arg rb "${rb}" --arg nx "${next}" \
		--arg fc "${fcode}" --arg fp "${fpath}" --arg b "${SH_BOOT}" --argjson w "${SH_WAN}" '
		{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		 components:($c[0] // {config:"unknown"}), guardState:$g, rollback:$rb, nextAction:$nx,
		 failure:(if $fc == "" then null else {code:$fc, path:$fp} end)}' > "${out}" 2>/dev/null || return 1
	"${SH_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

sh_comp_file() {
	local f="${SH_WORK}/comp.$(printf '%s' "$1" | fss4_sha256_stdin "${SH_SHA}").json"
	printf '%s\n' "$1" > "${f}" 2>/dev/null || return 1
	printf '%s\n' "${f}"
}

sh_hash_str() {
	printf '%s' "$1" | fss4_sha256_stdin "${SH_SHA}"
}

# Atomic mock scopeState write with optimistic CAS on canonical scopeState sha256. Never follows symlinks.
sh_ss_write_doc() {
	local new_file="$1" dir cur_hash cur2 exp_hash tmp rb_hash
	[ -n "${SH_SS_TARGET}" ] || { SH_CAS_CONFLICT=1; return 1; }
	case "${SH_SS_TARGET}" in /*) ;; *) SH_CAS_CONFLICT=1; return 1 ;; esac
	[ -f "${new_file}" ] && [ ! -L "${new_file}" ] || return 1
	dir="${SH_SS_TARGET%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	[ -f "${SH_SS_TARGET}" ] && [ ! -L "${SH_SS_TARGET}" ] || { SH_CAS_CONFLICT=1; return 1; }
	cur_hash="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}")" || { SH_CAS_CONFLICT=1; return 1; }
	[ "${cur_hash}" = "${SH_SS_HASH}" ] || { SH_CAS_CONFLICT=1; return 1; }
	# Never write router's {store, scopeState} wrapper into the scopeState file.
	"${SH_JQ}" -e 'type == "object" and ((has("store") and has("scopeState")) | not)' "${new_file}" >/dev/null 2>&1 || return 1
	exp_hash="$(fss4_shunt_hash_file_canon "${new_file}")" || return 1
	tmp="$(fss4_mktemp_file "${dir}" ".fss4-ss")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null || ! "${SH_JQ}" -c '.' "${new_file}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${tmp}" >/dev/null 2>&1; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	# Second CAS check immediately before rename so a concurrent background writer is never overwritten by an old snapshot.
	cur2="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null || printf '')"
	if [ "${cur2}" != "${SH_SS_HASH}" ] || [ -d "${SH_SS_TARGET}" ] || [ -L "${SH_SS_TARGET}" ]; then
		SH_CAS_CONFLICT=1
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! mv -f "${tmp}" "${SH_SS_TARGET}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	sync "${dir}" >/dev/null 2>&1 || true
	if [ ! -f "${SH_SS_TARGET}" ] || [ -L "${SH_SS_TARGET}" ]; then
		SH_CAS_CONFLICT=1
		return 1
	fi
	rb_hash="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null)" || { SH_CAS_CONFLICT=1; return 1; }
	if [ "${rb_hash}" != "${exp_hash}" ]; then
		SH_CAS_CONFLICT=1
		return 1
	fi
	SH_SS_HASH="${exp_hash}"
	return 0
}

# Persist runtime (and optional lastReport / loadedTable) onto the FRESH scopeState object read under CAS.
sh_ss_persist_rt() {
	local rt_file="$1" rep_file="${2:-}" upd_lt="${3:-0}" cur_f="${SH_WORK}/ss.cur.json" tmp="${SH_WORK}/ss.next.json" cur_h
	[ -f "${SH_SS_TARGET}" ] && [ ! -L "${SH_SS_TARGET}" ] || { SH_CAS_CONFLICT=1; return 1; }
	cat "${SH_SS_TARGET}" > "${cur_f}" 2>/dev/null || { SH_CAS_CONFLICT=1; return 1; }
	"${SH_JQ}" -e 'type == "object"' "${cur_f}" >/dev/null 2>&1 || { SH_CAS_CONFLICT=1; return 1; }
	cur_h="$(fss4_shunt_hash_file_canon "${cur_f}")" || { SH_CAS_CONFLICT=1; return 1; }
	if [ "${cur_h}" != "${SH_SS_HASH}" ]; then
		SH_CAS_CONFLICT=1
		return 1
	fi
	if [ -n "${rep_file}" ] && [ -f "${rep_file}" ]; then
		"${SH_JQ}" -n -c --slurpfile s "${cur_f}" --slurpfile r "${rt_file}" --slurpfile p "${rep_file}" --arg lt "${upd_lt}" \
			'($s[0] + {runtime: $r[0], lastReport: $p[0]}) | if $lt == "1" then .loadedTable = $r[0].loadedTableToSave else . end' \
			> "${tmp}" 2>/dev/null || return 1
	else
		"${SH_JQ}" -n -c --slurpfile s "${cur_f}" --slurpfile r "${rt_file}" \
			'($s[0] + {runtime: $r[0]})' \
			> "${tmp}" 2>/dev/null || return 1
	fi
	sh_ss_write_doc "${tmp}"
}

# Checkpoint wrapper supporting expectedScopeStateHash (5th positional arg + env) while safe on older helpers.
sh_exec_checkpoint() {
	local st="$1" rec="$2" ver="$3" esh="${4:-}" ssh="${5:-}"
	FSS4_EXPECT_SCOPE_STATE_HASH="${ssh}"
	export FSS4_EXPECT_SCOPE_STATE_HASH
	fss4_exec_checkpoint "${st}" "${rec}" "${ver}" "${esh}" "${ssh}"
}

sh_current_store_hash_now() {
	if fss4_has_fn fss4_exec_current_store_hash; then
		fss4_exec_current_store_hash 2>/dev/null && return 0
	fi
	return 1
}

# Write <out_dir>/evidence.json from actual on-disk scopeState and store digests (hashes only, 0600).
sh_write_evidence() {
	local is_loaded="${1:-0}" ev_tmp="${SH_OUT}/evidence.next.json" ss_h="" rt_h="" store_h="" saved_h="${SH_EV_SAVED_SS_HASH:-}" loaded_h="${SH_EV_LOADED_SS_HASH:-}"
	[ -f "${SH_SS_TARGET}" ] && [ ! -L "${SH_SS_TARGET}" ] || return 1
	ss_h="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null)" || return 1
	rt_h="$("${SH_JQ}" -cS '.runtime // {}' "${SH_SS_TARGET}" 2>/dev/null)" || return 1
	rt_h="$(printf '%s' "${rt_h}" | fss4_sha256_stdin "${SH_SHA}")" || return 1
	[ "${#rt_h}" -eq 64 ] || return 1
	store_h="$(sh_current_store_hash_now)" || return 1
	if [ "${is_loaded}" = "1" ]; then
		[ "${ss_h}" = "${SH_SS_HASH}" ] || return 1
		[ -z "${loaded_h}" ] && loaded_h="${ss_h}"
	fi
	"${SH_JQ}" -cn --arg ssh "${ss_h}" --arg rth "${rt_h}" --arg sth "${store_h}" \
		--arg shh "${saved_h}" --arg lhh "${loaded_h}" --arg il "${is_loaded}" '
		{
			schema: 1, scope: "shunt.apply",
			scopeStateDigest: $ssh,
			scopeStateRuntimeDigest: $rth,
			expectedScopeStateHash: $ssh,
			storeDigest: $sth,
			savedScopeStateDigest: (if $shh == "" then null else $shh end),
			loadedScopeStateDigest: (if $lhh == "" then null else $lhh end),
			saved: (if $shh == "" then null else {scopeStateDigest: $shh} end),
			loaded: (if ($il == "1" and $lhh != "") then {scopeStateDigest: $lhh} else null end)
		}' > "${ev_tmp}" 2>/dev/null || return 1
	chmod 600 "${ev_tmp}" 2>/dev/null || return 1
	mv -f "${ev_tmp}" "${SH_OUT}/evidence.json" 2>/dev/null || return 1
	chmod 600 "${SH_OUT}/evidence.json" 2>/dev/null || true
	return 0
}

# Verify terminal loaded evidence can be independently recomputed from current disk scopeState and store.
sh_verify_loaded_evidence() {
	local ef="${SH_OUT}/evidence.json" ev_ss ev_rt ev_st disk_ss disk_rt disk_st
	[ -f "${ef}" ] && [ ! -L "${ef}" ] || return 1
	ev_ss="$("${SH_JQ}" -r '.scopeStateDigest // ""' "${ef}" 2>/dev/null)"
	ev_rt="$("${SH_JQ}" -r '.scopeStateRuntimeDigest // ""' "${ef}" 2>/dev/null)"
	ev_st="$("${SH_JQ}" -r '.storeDigest // ""' "${ef}" 2>/dev/null)"
	[ "${ev_ss}" = "${SH_SS_HASH}" ] || return 1
	[ "${ev_ss}" = "${SH_EV_LOADED_SS_HASH}" ] || return 1
	disk_ss="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null)" || return 1
	disk_rt="$("${SH_JQ}" -cS '.runtime // {}' "${SH_SS_TARGET}" 2>/dev/null)" || return 1
	disk_rt="$(printf '%s' "${disk_rt}" | fss4_sha256_stdin "${SH_SHA}")" || return 1
	disk_st="$(sh_current_store_hash_now)" || return 1
	[ "${disk_ss}" = "${ev_ss}" ] && [ "${disk_rt}" = "${ev_rt}" ] && [ "${disk_st}" = "${ev_st}" ]
}

# EXIT trap on exec subshell: guarantee non-loaded terminal receipts also carry fresh disk evidence.
sh_exec_exit_evidence() {
	local st
	[ -n "${SH_OUT:-}" ] && [ -f "${SH_OUT}/receipt.json" ] || return 0
	st="$("${SH_JQ}" -r '.state // ""' "${SH_OUT}/receipt.json" 2>/dev/null)" || return 0
	if [ "${st}" != "loaded" ]; then
		sh_write_evidence 0 || true
	fi
	return 0
}

sh_store_write() {
	local nf="$1"
	[ -f "${nf}" ] && [ ! -L "${nf}" ] || return 1
	fss4_exec_store_write_doc "${SH_STORE_HASH}" "${nf}" || return 1
	SH_STORE_HASH="${FSS4_EXPECT_STORE_HASH}"
	SH_STORE_DIRTY=1
	return 0
}

sh_j_push() {
	local af="$1" jn="${SH_WORK}/journal.next.json"
	"${SH_JQ}" -n -c --slurpfile j "${SH_JOURNAL}" --slurpfile a "${af}" '($j[0] // []) + [$a[0]]' > "${jn}" 2>/dev/null || return 1
	mv -f "${jn}" "${SH_JOURNAL}" 2>/dev/null
}

# Generic journal+mutation helpers for rt_cur.json ($SH_RT_FILE).
# sh_rt_mutate <op> <key> <prev_json_file> <new_json_file_or_value_file> [extra field name for field_set/table]
sh_j_action_file() {
	local kind="$1" key="$2" prev_f="$3" new_f="$4" flag="${5:-0}" out_f="${6:-${SH_WORK}/act.json}"
	case "${kind}" in
	outbound_set)
		"${SH_JQ}" -n -c --arg t "${key}" --slurpfile p "${prev_f}" --arg pl "${flag}" '{op:"outbound_set", tag:$t, prev:$p[0], prevLive:($pl == "true")}' > "${out_f}" 2>/dev/null ;;
	exception_set)
		"${SH_JQ}" -n -c --arg t "${key}" --slurpfile p "${prev_f}" '{op:"exception_set", id:$t, prev:$p[0]}' > "${out_f}" 2>/dev/null ;;
	helper_set)
		"${SH_JQ}" -n -c --arg t "${key}" --slurpfile p "${prev_f}" '{op:"helper_set", uid:$t, prev:$p[0]}' > "${out_f}" 2>/dev/null ;;
	table_set)
		"${SH_JQ}" -n -c --arg t "${key}" --slurpfile p "${prev_f}" --arg fc "${flag}" '{op:"table_set", table:$t, prev:$p[0], firstCommit:($fc == "1")}' > "${out_f}" 2>/dev/null ;;
	field_set)
		"${SH_JQ}" -n -c --arg f "${key}" --slurpfile p "${prev_f}" '{op:"field_set", field:$f, prev:$p[0]}' > "${out_f}" 2>/dev/null ;;
	*) return 1 ;;
	esac
}

sh_set_txn_guard() {
	local reason="$1" flagf="${SH_WORK}/guard.flag" raw_g=""
	if [ "${SH_GUARD_WRITE_FAIL:-0}" = "1" ]; then
		# Test-only guard durability failure fixture (from fault_file under FSS4_TEST_MODE):
		# guard cannot be proven active; protected terminal task journal still blocks new writes.
		rm -f "${FSS4_TXN_ROOT}/guard.json" 2>/dev/null || true
		printf 'unknown\n' > "${flagf}" 2>/dev/null || true
		SH_GSTATE="unknown"
		return 0
	fi
	fss4_txn_set_guard_and_verify "active" "${SH_RID}" "${reason}" "${flagf}" >/dev/null 2>&1 || true
	raw_g="$(cat "${flagf}" 2>/dev/null || printf 'unknown')"
	case "${raw_g}" in active) SH_GSTATE="active" ;; *) SH_GSTATE="unknown" ;; esac
	return 0
}

# Build redacted lastReport file at $1. Args: receipt_state protection_state rollback_state loaded_json run_epoch saved_rev
sh_build_report() {
	local out="$1" rstate="$2" pstate="$3" rbstate="$4" lrev="$5" run="$6" sv="$7"
	local unre_f="${SH_WORK}/unreclaimed.json" rtj="${SH_WORK}/rt_for_rep.json"
	[ -f "${SH_RT_FILE}" ] && cp "${SH_RT_FILE}" "${rtj}" || cp "${SH_ORIG_RT}" "${rtj}"
	"${SH_JQ}" -n -c --slurpfile m "${SH_MODEL}" --slurpfile r "${rtj}" '
		($m[0]) as $x | ($r[0] // {}) as $rt |
		([ $rt.outbounds // {} | to_entries[] | .key as $k | select((.value.builtin // false) == false and (($x.desired.candOutTags | index($k)) == null)) | $k ] | sort) as $leftTags
		| ($x.desired.candOutTags // []) as $ctags
		| { unreclaimed: [ $leftTags[] | . as $t | {tag: $t, id: $t, reason: "STILL_PRESENT_OR_UNRECLAIMED"} ],
		    extraRefsRetained: (($x.live.extraRefs // {}) | keys | sort) }
	' > "${unre_f}" 2>/dev/null || printf '{"unreclaimed":[],"extraRefsRetained":[]}\n' > "${unre_f}"
	"${SH_JQ}" -n -c --slurpfile m "${SH_MODEL}" --slurpfile r "${rtj}" --slurpfile u "${unre_f}" \
		--arg rid "${SH_RID}" --arg pid "${SH_PLAN_ID}" --arg st "${rstate}" --arg ps "${pstate}" --arg rb "${rbstate}" \
		--argjson lv "${lrev}" --argjson rn "${run}" --argjson sv "${sv}" --arg mode "${SH_MODE}" --arg modeEff "${SH_MODE}" \
		--arg guardState "${SH_GSTATE:-unchanged}" --arg fm "${SH_FIREWALL_MODE:-legacy}" --argjson fq "${SH_NO_QUERY:-0}" \
		--argjson restartAdd "${SH_EXTRA_REASONS_JSON:-[]}" '
		($m[0]) as $x | ($r[0]) as $rt |
		([ ($x.desired.routes4 // [])[] | .tag ] + [ ($x.desired.routes6 // [])[] | .tag ]) as $allTags
		| {
			schema: 1, scope: "shunt.apply", requestId: $rid, planId: $pid,
			state: $st, protectionState: $ps, rollbackState: $rb, guardState: $guardState,
			savedRevision: $sv, loadedRevision: $lv, runEpoch: $rn,
			mode: $mode, effectiveMode: $modeEff, runner: $x.runner, firewallMode: $fm,
			batchFallback: ($x.batchFallback // ""),
			tables: ($x.tablesToCommit // []), frontUids: ($x.frontUids // []),
			restartReasons: (($x.restartReasons // []) + ($restartAdd | if type == "array" then . else [] end) | unique | sort),
			reasonsDetail: $x.restart, unreclaimed: ($u[0].unreclaimed // []), extraRefsRetained: ($u[0].extraRefsRetained // []),
			protection: {guardActive: (($rt.guard.active // false) == true), liveQueryAvailable: ($fq != 1), retainRecoveryPoint: true},
			preferences: {batch: ($x.opts.batch // "0"), fpDnsmasq: ($x.opts.fpDnsmasq // "0"), fpChnroute: ($x.opts.fpChnroute // "0"), fpXray: ($x.opts.fpXray // "0"), fpAirport: ($x.opts.fpAirport // "0")},
			fingerprints: ($x.fpReport // {}), interruption: ($x.interruption // $x.interrupt // {}),
			normalized: {
				loadedRevision: ($rt.loadedRevision // null), runEpoch: ($rt.runEpoch // null), bootId: ($rt.bootId // null), wanEpoch: ($rt.wanEpoch // null),
				routes4: ([ $rt.routes4[]? | {matchKey, action, tag, uid, pathUids} ]),
				routes6: ([ $rt.routes6[]? | {matchKey, action, tag, uid, pathUids} ]),
				outbounds: ([ ($rt.outbounds // {}) | to_entries[] | select((.value.builtin // false) == false) |
					{key: .key, value: {uid: (.value.uid // ""), pathUids: (.value.pathUids // []), dialerTag: (.value.dialerTag // ""), specDigest: (.value.specDigest // "")}} ] | sort_by(.key) | from_entries),
				exceptions: ([ ($rt.exceptions // {}) | keys[] ] | sort | unique),
				tables: ([ ($rt.tables // {}) | to_entries[] | {key: .key, value: (.value.digest // "")} ] | sort_by(.key) | from_entries),
				listeners: ($rt.listeners // {}),
				activeHelpers: ([ ($rt.helpers // {}) | to_entries[] | select((.value | type) == "object" and (.value.running != false)) | .key ] | sort)
			}
		  }
	' > "${out}" 2>/dev/null
}

sh_report_model_init() {
	# Normalize interruption field naming once for report builder.
	"${SH_JQ}" -c '.interruption = .interrupt' "${SH_MODEL}" > "${SH_WORK}/model.withint.json" && mv -f "${SH_WORK}/model.withint.json" "${SH_MODEL}"
}

# Protected terminal without attempting further rollback (load_fail / verify_fail / guard on unknown).
# Args: code path rb_kind
sh_go_protected() {
	local code="$1" path="$2" rb_kind="${3:-unavailable}" cur_sv cur_rn cur_rt="${SH_WORK}/rt.prot.json" rep_f="${SH_WORK}/rep.prot.json" comp_f
	sh_step "protected" "intent"
	# Best-effort set mock fail-closed guard active on current on-disk scope state without clobbering others.
	if [ -f "${SH_SS_TARGET}" ] && [ ! -L "${SH_SS_TARGET}" ]; then
		local dhash
		dhash="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null || printf '')"
		if [ "${dhash}" = "${SH_SS_HASH}" ] && "${SH_JQ}" -c '(.runtime.guard.active) = true | (.runtime.guard.ipv4) = true | (.runtime.guard.ipv6) = (.runtime.guard.ipv6 // false)' "${SH_SS_TARGET}" > "${SH_WORK}/ss.gon.json" 2>/dev/null; then
			"${SH_JQ}" -c '.runtime' "${SH_WORK}/ss.gon.json" > "${cur_rt}" 2>/dev/null && sh_ss_persist_rt "${cur_rt}" || true
		fi
	fi
	sh_set_txn_guard "${code}"
	cur_sv="${SH_OLD_SAVED}"; cur_rn="${SH_OLD_RUN}"
	if fss4_txn_load_evidence "${SH_WORK}/prot.ev" 2>/dev/null; then
		cur_sv="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/prot.ev/evidence.json" 2>/dev/null || printf '%s' "${SH_OLD_SAVED}")"
		cur_rn="$("${SH_JQ}" -r '.epoch.runEpoch' "${SH_WORK}/prot.ev/evidence.json" 2>/dev/null || printf '%s' "${SH_OLD_RUN}")"
		SH_STORE_HASH="${FSS4_STORE_HASH}"
	fi
	case "${cur_sv}" in ""|*[!0-9]*) cur_sv="${SH_OLD_SAVED}" ;; esac
	case "${cur_rn}" in ""|*[!0-9]*) cur_rn="${SH_OLD_RUN}" ;; esac
	if [ -f "${cur_rt}" ]; then cp "${cur_rt}" "${SH_RT_FILE}" 2>/dev/null || true; fi
	sh_build_report "${rep_f}" "protected" "protected" "${rb_kind}" "null" "${cur_rn}" "${cur_sv}" && \
		sh_ss_persist_rt "${SH_RT_FILE}" "${rep_f}" || true
	comp_f="$(sh_comp_file '{"config":"unknown","runtime":"unknown","protection":"verified"}')" || comp_f="$(sh_comp_file '{"config":"unknown"}')"
	sh_receipt "${SH_OUT}/receipt.json" "protected" "${cur_sv}" "null" "${cur_rn}" "${comp_f}" "${SH_GSTATE}" "${rb_kind}" "reconcile" "${code}" "${path}"
	sh_step "protected" "ok"
	return 0
}

# Reverse-order compensation over journal entries for only this run's mutations.
# Args: cause_code cause_path
sh_compensate_and_report() {
	local cause_code="$1" cause_path="$2" jlen i rb_ok=1 rb_saved="${SH_OLD_SAVED}" rb_run="${SH_OLD_RUN}" comp_f rep_f
	sh_step "rollback" "intent"
	jlen="$("${SH_JQ}" -r 'length' "${SH_JOURNAL}" 2>/dev/null || printf '0')"
	case "${jlen}" in ""|*[!0-9]*) jlen=0 ;; esac

	if [ "${SH_UNDO_FAIL}" = "1" ]; then
		rb_ok=0
		sh_step "rollback" "failed"
	else
		i=$((jlen - 1))
		while [ "${i}" -ge 0 ]; do
			"${SH_JQ}" -c ".[${i}]" "${SH_JOURNAL}" > "${SH_WORK}/undo.act.json" 2>/dev/null || { rb_ok=0; break; }

			"${SH_JQ}" -c --slurpfile a "${SH_WORK}/undo.act.json" --arg undoFirst "${SH_UNDO_TABLE1_UNKNOWN}" \
				"${FSS4_SHUNT_JQ_UNDO}" "${SH_RT_FILE}" > "${SH_WORK}/rt.undo.next.json" 2>/dev/null || { rb_ok=0; break; }
			if ! sh_ss_persist_rt "${SH_WORK}/rt.undo.next.json"; then
				rb_ok=0; sh_step "rollback_item" "failed"; break
			fi
			cp "${SH_WORK}/rt.undo.next.json" "${SH_RT_FILE}"
			sh_step "rollback_item" "compensated"
			i=$((i - 1))
		done
	fi

	# Restore persisted mock store kv/loadedKv/loadedRevision/runEpoch if this run touched the store, or kv diverged.
	if [ "${rb_ok}" = "1" ]; then
		if ! fss4_txn_load_evidence "${SH_WORK}/rb.pre.ev" || [ "${FSS4_STORE_HASH}" != "${SH_STORE_HASH}" ]; then
			rb_ok=0
		else
			local cur_sv kv_now_h kv_orig_h need_store_rb=0
			cur_sv="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/rb.pre.ev/evidence.json")"
			"${SH_JQ}" -c '.kv' "${FSS4_MOCK_STORE_FILE}" > "${SH_WORK}/rb.kv.now.json" 2>/dev/null || rb_ok=0
			kv_now_h="$(fss4_shunt_hash_file_canon "${SH_WORK}/rb.kv.now.json" 2>/dev/null || printf 'x')"
			kv_orig_h="${SH_ORIG_KV_HASH}"
			[ "${kv_now_h}" = "${kv_orig_h}" ] || need_store_rb=1
			[ "${SH_STORE_DIRTY}" = "1" ] && need_store_rb=1
			if [ "${need_store_rb}" = "1" ] && [ "${rb_ok}" = "1" ]; then
				local new_sv=$((cur_sv + 1)) lrev_json="${SH_ORIG_LOADED_JSON}"
				"${SH_JQ}" -n -c --slurpfile cur "${FSS4_MOCK_STORE_FILE}" --slurpfile orig "${SH_ORIG_STORE}" \
					--argjson ns "${new_sv}" --argjson nl "${lrev_json}" --argjson nr "${SH_OLD_RUN}" '
					($cur[0] | .kv = $orig[0].kv | .loadedKv = $orig[0].loadedKv
					  | .savedRevision = $ns | .epoch.savedRevision = $ns
					  | .loadedRevision = $nl | .epoch.loadedRevision = $nl
					  | .epoch.runEpoch = $nr)' > "${SH_WORK}/store.undo.json" 2>/dev/null || rb_ok=0
				if [ "${rb_ok}" = "1" ] && sh_store_write "${SH_WORK}/store.undo.json"; then
					sh_step "rollback_store" "ok"
				else
					rb_ok=0
				fi
			fi
		fi
	fi

	# Full readback proof of store + mock runtime + live labels. Query capability absence forbids verified claim.
	if [ "${rb_ok}" = "1" ]; then
		if [ "${SH_FORCE_RB_FAIL}" = "1" ] || [ "${SH_NO_QUERY}" = "1" ]; then
			rb_ok=0
		elif fss4_txn_load_evidence "${SH_WORK}/rb.ev"; then
			SH_STORE_HASH="${FSS4_STORE_HASH}"
			rb_saved="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/rb.ev/evidence.json")"
			rb_run="$("${SH_JQ}" -r '.epoch.runEpoch' "${SH_WORK}/rb.ev/evidence.json")"
			local lrev_now
			lrev_now="$("${SH_JQ}" -r '.loadedRevision | tostring' "${SH_WORK}/rb.ev/evidence.json")"
			[ "${lrev_now}" = "${SH_ORIG_LOADED_STR}" ] || rb_ok=0
			[ "${rb_run}" = "${SH_OLD_RUN}" ] || rb_ok=0
			"${SH_JQ}" -c '.kv' "${FSS4_MOCK_STORE_FILE}" > "${SH_WORK}/rb.kv.final.json" 2>/dev/null || rb_ok=0
			[ "$(fss4_shunt_hash_file_canon "${SH_WORK}/rb.kv.final.json" 2>/dev/null)" = "${SH_ORIG_KV_HASH}" ] || rb_ok=0
			"${SH_JQ}" -c '.loadedKv' "${FSS4_MOCK_STORE_FILE}" > "${SH_WORK}/rb.lkv.final.json" 2>/dev/null || rb_ok=0
			[ "$(fss4_shunt_hash_file_canon "${SH_WORK}/rb.lkv.final.json" 2>/dev/null)" = "${SH_ORIG_LKV_HASH}" ] || rb_ok=0

			# Fresh scopeState runtime readback from disk.
			if [ "${rb_ok}" = "1" ] && "${SH_JQ}" -c '.runtime // {}' "${SH_SS_TARGET}" > "${SH_WORK}/rb.rt.json" 2>/dev/null; then
				"${SH_JQ}" -n -e --slurpfile cur "${SH_WORK}/rb.rt.json" --slurpfile orig "${SH_ORIG_RT}" '
					($cur[0]) as $c | ($orig[0]) as $o |
					([ $c.routes4[]? | [.matchKey,.action,.tag] ]) == ($o.routeSig4 // ([ $o.routes4[]? | [.matchKey,.action,.tag] ])) and
					([ $c.routes6[]? | [.matchKey,.action,.tag] ]) == ($o.routeSig6 // ([ $o.routes6[]? | [.matchKey,.action,.tag] ])) and
					(($c.exceptions // {}) | keys | sort) == (($o.exceptions // {}) | keys | sort) and
					([ $o.routes4[]?, $o.routes6[]? | .tag ] | all(. as $t | ($c.liveTags // []) | index($t) != null)) and
					([ ($o.helpers // {}) | to_entries[] | select(.value.running == true) | .key ] | all(. as $u | ($c.helpers[$u].running // false) == true)) and
					(($c.process.helperAlive != false)) and (($c.process.alive != false)) and
					(($c.tables // {}) | to_entries | all(. as $e | ($o.tables[$e.key].digest // $e.value.digest) == ($c.tables[$e.key].digest // $e.value.digest)))
				' >/dev/null 2>&1 || rb_ok=0
			else
				rb_ok=0
			fi
		else
			rb_ok=0
		fi
	fi

	if [ "${rb_ok}" = "1" ]; then
		sh_step "rollback" "compensated"
		sh_step "rollback_readback" "readback"
		comp_f="$(sh_comp_file '{"config":"restored","runtime":"restored","tables":"restored","outbounds":"restored","fronts":"restored","exceptions":"restored"}')"
		# Persist lastReport with CAS before returning verified old_running; CAS conflict forbids verified claim.
		local rep_ok_f="${SH_WORK}/rep.oldrun.json"
		SH_GSTATE="restored"
		if ! sh_build_report "${rep_ok_f}" "old_running" "old_running" "restored" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" "${rb_saved}" || \
		   ! sh_ss_persist_rt "${SH_RT_FILE}" "${rep_ok_f}"; then
			sh_step "rollback_report" "unverified"
			sh_go_protected "ROLLBACK_UNVERIFIED" "rollbackReport" "failed"
			return $?
		fi
		sh_receipt "${SH_OUT}/receipt.json" "old_running" "${rb_saved}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" "${comp_f}" \
			"restored" "restored" "apply" "ROLLBACK_VERIFIED" "${cause_path}"
		return $?
	fi

	sh_step "rollback" "unverified"
	# Unknown / protected recovery: keep fail-closed guard, set & verify txn guard.json.
	if [ -f "${SH_RT_FILE}" ]; then
		"${SH_JQ}" -c '.guard.active = true | .guard.ipv4 = true' "${SH_RT_FILE}" > "${SH_WORK}/rt.gup.json" 2>/dev/null && cp "${SH_WORK}/rt.gup.json" "${SH_RT_FILE}" || true
	fi
	sh_go_protected "ROLLBACK_UNVERIFIED" "${cause_path}" "$([ "${SH_NO_QUERY}" = "1" ] && printf unavailable || printf failed)"
	return $?
}

sh_push_field_prev() {
	local field="$1" pf="${SH_WORK}/prev.${field}.json" af="${SH_WORK}/act.${field}.json"
	"${SH_JQ}" -c --arg f "${field}" '.[$f]' "${SH_RT_FILE}" > "${pf}" 2>/dev/null || return 1
	sh_j_action_file "field_set" "${field}" "${pf}" "" "" "${af}" || return 1
	sh_j_push "${af}"
}

sh_out_upsert() {
	local tag="$1" prevf="${SH_WORK}/ob.prev.json" af="${SH_WORK}/ob.act.json" pl nx="${SH_WORK}/rt.next.json"
	"${SH_JQ}" -c --arg t "${tag}" '.outbounds[$t] // null' "${SH_RT_FILE}" > "${prevf}" 2>/dev/null || return 1
	pl="$("${SH_JQ}" -r --arg t "${tag}" 'if ((.liveTags // []) | index($t)) != null then "true" else "false" end' "${SH_RT_FILE}" 2>/dev/null)" || return 1
	sh_j_action_file "outbound_set" "${tag}" "${prevf}" "" "${pl}" "${af}" || return 1
	sh_j_push "${af}" || return 1
	"${SH_JQ}" -n -c --arg t "${tag}" --slurpfile r "${SH_RT_FILE}" --slurpfile m "${SH_MODEL}" '
		($r[0]) as $rt | ($m[0].desired.outbounds[$t]) as $ob |
		$rt | .outbounds[$t] = ($ob + {
			disk: (if (($rt.outbounds[$t] | type) == "object" and ($rt.outbounds[$t] | has("disk"))) then $rt.outbounds[$t].disk else true end),
			marker: (if (($rt.outbounds[$t] | type) == "object" and ($rt.outbounds[$t] | has("marker"))) then $rt.outbounds[$t].marker else true end),
			bypass: (if (($rt.outbounds[$t] | type) == "object" and ($rt.outbounds[$t] | has("bypass"))) then $rt.outbounds[$t].bypass else true end)
		}) | .liveTags = ((($rt.liveTags // []) + [$t]) | unique | sort) | .labels = .liveTags
	' > "${nx}" 2>/dev/null || return 1
	sh_ss_persist_rt "${nx}" || return 1
	cp "${nx}" "${SH_RT_FILE}" 2>/dev/null
}

sh_exc_upsert() {
	local id="$1" fam prevf="${SH_WORK}/ex.prev.json" af="${SH_WORK}/ex.act.json" nx="${SH_WORK}/rt.next.json"
	case "${id}" in e6_*) fam="6" ;; *) fam="4" ;; esac
	"${SH_JQ}" -c --arg t "${id}" '.exceptions[$t] // null' "${SH_RT_FILE}" > "${prevf}" 2>/dev/null || return 1
	sh_j_action_file "exception_set" "${id}" "${prevf}" "" "" "${af}" || return 1
	sh_j_push "${af}" || return 1
	"${SH_JQ}" -n -c --arg t "${id}" --arg f "${fam}" --slurpfile r "${SH_RT_FILE}" \
		'($r[0]) as $rt | $rt | .exceptions[$t] = {id:$t, family:$f}' > "${nx}" 2>/dev/null || return 1
	sh_ss_persist_rt "${nx}" || return 1
	cp "${nx}" "${SH_RT_FILE}" 2>/dev/null
}

sh_verify_live_runtime() {
	local rb_dir="${SH_WORK}/live.rb" d0="${SH_WORK}/rt.livecheck.json"
	mkdir -p "${rb_dir}" 2>/dev/null || return 1
	[ "${SH_NO_QUERY}" = "0" ] || return 1
	[ -f "${SH_SS_TARGET}" ] && [ ! -L "${SH_SS_TARGET}" ] || return 1
	"${SH_JQ}" -c '.runtime // {}' "${SH_SS_TARGET}" > "${d0}" 2>/dev/null || return 1
	"${SH_JQ}" -n -e --slurpfile m "${SH_MODEL}" --slurpfile r "${d0}" '
		def chain_ok($out; $tag; $depth):
			if $tag == "" then true
			elif $depth >= 8 then false
			elif ($out | has($tag) | not) then false
			else chain_ok($out; ($out[$tag].dialerTag // ""); ($depth + 1)) end;
		($m[0].desired) as $d | ($r[0]) as $rt |
		([ $rt.routes4[]? | [.matchKey, .action, .tag] ]) == $d.routeSig4 and
		([ $rt.routes6[]? | [.matchKey, .action, .tag] ]) == $d.routeSig6 and
		($d.candOutTags | all(. as $t |
			(($rt.liveTags // []) | index($t)) != null and
			($rt.outbounds[$t] != null) and
			($rt.outbounds[$t].specDigest == $d.outbounds[$t].specDigest) and
			chain_ok($rt.outbounds; $t; 0))) and
		($d.exceptions | keys | all(. as $id | ($rt.exceptions | has($id)))) and
		($d.helpers | keys | all(. as $u | ($rt.helpers[$u].running // false) == true)) and
		(($rt.process.alive != false)) and (($rt.process.helperAlive != false)) and
		($rt.process.port == $d.listeners.port) and
		($rt.listeners.port == $d.listeners.port) and (($rt.listeners.tcp != false) == ($d.listeners.tcp != false)) and
		(($rt.listeners.udp != false) == ($d.listeners.udp != false))
	' >/dev/null 2>&1
}

fss4_shunt_exec() (
	umask 077
	local plan_file="$1" task_file="$2" scope_state_file="$3" recovery_file="$4" fault_file="$5" out_dir="$6"
	SH_OUT="${out_dir}"; SH_WORK="${out_dir}/work"; SH_MODEL="${out_dir}/work/model.json"
	mkdir -p "${SH_WORK}" 2>/dev/null || return 1
	chmod 700 "${SH_WORK}" "${SH_OUT}" 2>/dev/null || true
	printf '[]\n' > "${SH_OUT}/stages.json"; printf '[]\n' > "${SH_WORK}/journal.json"
	SH_JOURNAL="${SH_WORK}/journal.json"; SH_RT_FILE="${SH_WORK}/rt.cur.json"; SH_ORIG_RT="${SH_WORK}/orig.rt.json"
	SH_JQ="$(fss4_shunt_jq_bin)" || return 1
	SH_SHA="$(fss4_shunt_sha_bin)" || return 1
	FSS4_TXN_JQ="${SH_JQ}"; FSS4_TXN_SHA="${SH_SHA}"; export FSS4_TXN_JQ FSS4_TXN_SHA
	FSS4_TXN_ROOT="${FSS4_TXN_ROOT:-${FSS4_TXN_DIR:-}}"; export FSS4_TXN_ROOT
	FSS4_TXN_WORK="${FSS4_TXN_WORK:-${SH_WORK}}"; export FSS4_TXN_WORK

	SH_RID="$("${SH_JQ}" -r '.requestId // ""' "${task_file}" 2>/dev/null)"
	SH_PLAN_ID="$("${SH_JQ}" -r '.planId // ""' "${task_file}" 2>/dev/null)"
	[ -n "${SH_RID}" ] || return 1
	SH_GSTATE="unchanged"; SH_EXTRA_REASONS_JSON="[]"; SH_STORE_DIRTY=0; SH_SS_HASH=""; SH_GUARD_WRITE_FAIL=0
	SH_CAS_CONFLICT=0; SH_EV_SAVED_SS_HASH=""; SH_EV_LOADED_SS_HASH=""
	trap sh_exec_exit_evidence EXIT
	if [ "$("${SH_JQ}" -r 'if .guardWrite == false then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then SH_GUARD_WRITE_FAIL=1; fi

	# Input snapshot -> raw scopeState baseline.
	"${SH_JQ}" -c 'if type == "object" and (.scopeState | type) == "object" then .scopeState else . end' "${scope_state_file}" > "${SH_WORK}/ss.snap.json" 2>/dev/null || return 1
	if [ -n "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ] && [ -f "${FSS4_MOCK_SCOPE_STATE_FILE}" ] && [ ! -L "${FSS4_MOCK_SCOPE_STATE_FILE}" ]; then
		SH_SS_TARGET="${FSS4_MOCK_SCOPE_STATE_FILE}"
		# Prefer canonical wrapper scopeState file when external env file is a wrapper.
		if "${SH_JQ}" -e 'type == "object" and (.scopeState | type) == "object"' "${SH_SS_TARGET}" >/dev/null 2>&1; then
			# External mock state files for shunt are plain scopeState documents; unwrap only for model comparison.
			"${SH_JQ}" -c '.scopeState' "${SH_SS_TARGET}" > "${SH_WORK}/ss.env.json"
		fi
	else
		SH_SS_TARGET="${FSS4_EXEC_CTX_DIR:-${SH_WORK}}/mock_scope_state.runtime.json"
		case "${SH_SS_TARGET}" in /*) ;; *) SH_SS_TARGET="${SH_WORK}/mock_scope_state.runtime.json" ;; esac
		cp "${SH_WORK}/ss.snap.json" "${SH_SS_TARGET}" 2>/dev/null && chmod 600 "${SH_SS_TARGET}" || return 1
	fi
	SH_SS_HASH="$(fss4_shunt_hash_file_canon "${SH_SS_TARGET}" 2>/dev/null)" || return 1
	# ScopeState target must be the raw scopeState object; if wrapper supplied, unwrap its current .scopeState via CAS once.
	if "${SH_JQ}" -e 'type == "object" and (.scopeState | type) == "object"' "${SH_SS_TARGET}" >/dev/null 2>&1; then
		"${SH_JQ}" -c '.scopeState' "${SH_SS_TARGET}" > "${SH_WORK}/ss.unwrap.json" 2>/dev/null && sh_ss_write_doc "${SH_WORK}/ss.unwrap.json" || return 1
	fi

	# Fault fixture (router only populates when FSS4_TEST_MODE=1). Never read FSS4_FAULT directly here.
	local fault="" f_undo f_rb
	fault="$("${SH_JQ}" -r '.fault // ""' "${fault_file}" 2>/dev/null || printf '')"
	case "${fault}" in
	prewrite|before_write|prepared) fault="pre_write" ;;
	write_fail|write_mid) fault="mid_write" ;;
	undo_ok|rollback_success) fault="rollback_ok" ;;
	undo_fail|rollback_failed) fault="rollback_fail" ;;
	load|loading) fault="load_fail" ;;
	table2_fail|second_table|second_table_fail|commit_table2) fault="table2" ;;
	family2_fail|ipv6_fail|ipv6_table_fail|second_family|second_family_fail) fault="family2" ;;
	old_label_stuck|label_stuck|remove_stuck) fault="stale_label" ;;
	helper_exited|aux_exit) fault="helper_exit" ;;
	no_live_query|no_tag_query) fault="no_query" ;;
	listener_verify_fail|port_verify_fail) fault="listen_verify_fail" ;;
	prepare_fail|outbound_fail) fault="add_fail" ;;
	esac
	f_undo="$("${SH_JQ}" -r 'if .undo == false then "1" else "0" end' "${fault_file}" 2>/dev/null)"
	f_rb="$("${SH_JQ}" -r 'if .readback == false then "1" else "0" end' "${fault_file}" 2>/dev/null)"
	SH_UNDO_FAIL="0"; SH_FORCE_RB_FAIL="0"; SH_UNDO_TABLE1_UNKNOWN="0"
	[ "${fault}" = "rollback_fail" ] && SH_UNDO_FAIL=1
	[ "${f_undo}" = "1" ] && SH_UNDO_FAIL=1
	[ "${f_rb}" = "1" ] && SH_FORCE_RB_FAIL=1
	if [ "$("${SH_JQ}" -r 'if .undoTable1 == "unknown" then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then
		SH_UNDO_TABLE1_UNKNOWN="1"; SH_FORCE_RB_FAIL=1
	fi
	if [ "${fault}" = "" ]; then
		if [ "$("${SH_JQ}" -r 'if .staleLabel == true or .labelStuck == true then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then fault="stale_label"; fi
		if [ "$("${SH_JQ}" -r 'if .helperExit == true then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then fault="helper_exit"; fi
		if [ "$("${SH_JQ}" -r 'if .noQuery == true then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then fault="no_query"; fi
	fi

	# Verified preimage + store evidence before any write.
	sh_step "verify_recovery" "intent"
	if ! fss4_txn_load_evidence "${SH_WORK}/ev0"; then
		sh_step "verify_recovery" "failed"
		return 1
	fi
	SH_STORE_HASH="${FSS4_STORE_HASH}"
	"${SH_JQ}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${SH_WORK}/store.pre.json"
	local pd_name pd_digest pre_full rec_sd
	pd_name="$("${SH_JQ}" -r '.preimageDataFile // ""' "${recovery_file}" 2>/dev/null)"
	pd_digest="$("${SH_JQ}" -r '.preimageDigest // ""' "${recovery_file}" 2>/dev/null)"
	rec_sd="$("${SH_JQ}" -r '.storeDigest // ""' "${recovery_file}" 2>/dev/null)"
	case "${pd_name}" in preimage-*.json) ;; *)
		sh_step "verify_recovery" "failed"; return 1 ;; esac
	case "${pd_name}" in */*|*..*) sh_step "verify_recovery" "failed"; return 1 ;; esac
	pre_full="${FSS4_TXN_DIR}/recovery/${pd_name}"
	if [ "$("${SH_JQ}" -r '.verified // false' "${recovery_file}" 2>/dev/null)" != "true" ] || [ ! -f "${pre_full}" ] || [ -L "${pre_full}" ] || \
	   [ "$(fss4_sha256_stdin "${SH_SHA}" < "${pre_full}" 2>/dev/null)" != "${pd_digest}" ] || \
	   [ "${rec_sd}" != "${SH_STORE_HASH}" ]; then
		sh_step "verify_recovery" "failed"
			local cf0; cf0="$(sh_comp_file '{"config":"unchanged","runtime":"unchanged"}')"
		SH_BOOT="$("${SH_JQ}" -r '.epoch.bootId' "${FSS4_MOCK_STORE_FILE}")"; SH_WAN="$("${SH_JQ}" -r '.epoch.wanEpoch' "${FSS4_MOCK_STORE_FILE}")"
		sh_receipt "${SH_OUT}/receipt.json" "failed" "$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/store.pre.json")" \
			"$("${SH_JQ}" -r '.loadedRevision | tostring' "${SH_WORK}/store.pre.json")" "$("${SH_JQ}" -r '.epoch.runEpoch' "${SH_WORK}/store.pre.json")" \
			"${cf0}" "unchanged" "not_required" "preview" "RECOVERY_INVALID" "recovery"
		return $?
	fi
	SH_ORIG_STORE="${SH_WORK}/orig.store.json"; cp "${pre_full}" "${SH_ORIG_STORE}"
	"${SH_JQ}" -c '.kv' "${SH_ORIG_STORE}" > "${SH_WORK}/orig.kv.json"
	"${SH_JQ}" -c '.loadedKv' "${SH_ORIG_STORE}" > "${SH_WORK}/orig.lkv.json"
	SH_ORIG_KV_HASH="$(fss4_shunt_hash_file_canon "${SH_WORK}/orig.kv.json")"
	SH_ORIG_LKV_HASH="$(fss4_shunt_hash_file_canon "${SH_WORK}/orig.lkv.json")"
	SH_ORIG_LOADED_JSON="$("${SH_JQ}" -r '.loadedRevision | tostring' "${SH_WORK}/store.pre.json")"
	SH_ORIG_LOADED_STR="${SH_ORIG_LOADED_JSON}"
	SH_OLD_SAVED="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/store.pre.json")"
	SH_OLD_RUN="$("${SH_JQ}" -r '.epoch.runEpoch' "${SH_WORK}/store.pre.json")"
	SH_BOOT="$("${SH_JQ}" -r '.epoch.bootId' "${SH_WORK}/store.pre.json")"
	SH_WAN="$("${SH_JQ}" -r '.epoch.wanEpoch' "${SH_WORK}/store.pre.json")"
	sh_step "verify_recovery" "ok"

	# Recompute plan model and bind to plan digests before any business write.
	sh_step "verify_scope" "intent"
	fss4_shunt_plan_input_changes "${plan_file}" > "${SH_WORK}/schanges.json"
	fss4_shunt_build_model "${SH_WORK}/store.pre.json" "${SH_WORK}/ss.snap.json" "${SH_WORK}/schanges.json" "${SH_WORK}/mw" "${SH_MODEL}" || {
		sh_step "verify_scope" "failed"; sh_go_protected "MODEL_UNAVAILABLE" "plan" "unavailable"; return 0; }
	sh_report_model_init
	local m_ok want_kh got_kh want_sd got_sd want_df got_df
	m_ok="$("${SH_JQ}" -r '.ok // false' "${SH_MODEL}")"
	want_kh="$("${SH_JQ}" -r '[.changes[] | select(.field == "shunt.candidateKvHash") | .after][0] // ""' "${plan_file}")"
	want_sd="$("${SH_JQ}" -r '[.changes[] | select(.field == "shunt.scopeDigest") | .after][0] // ""' "${plan_file}")"
	want_df="$("${SH_JQ}" -r '[.changes[] | select(.field == "shunt.diff") | .after][0] // ""' "${plan_file}")"
	got_kh="$("${SH_JQ}" -r '.candidateKvHash // ""' "${SH_MODEL}")"
	got_sd="$("${SH_JQ}" -r '.scopeDigest // ""' "${SH_MODEL}")"
	got_df="$("${SH_JQ}" -r '.diffCompact // ""' "${SH_MODEL}")"
	SH_NO_QUERY=0
	if [ "$("${SH_JQ}" -r '.caps.liveListQueryable != false' "${SH_MODEL}")" != "true" ]; then SH_NO_QUERY=1; fi
	[ "${fault}" = "no_query" ] && SH_NO_QUERY=1
	SH_MODE="$("${SH_JQ}" -r '.mode' "${SH_MODEL}")"
	SH_RUNNER="$("${SH_JQ}" -r '.runner // "hot"' "${SH_MODEL}")"
	SH_USE_GUARD=0
	[ "$("${SH_JQ}" -r '.useGuard // false' "${SH_MODEL}")" = "true" ] && SH_USE_GUARD=1
	SH_FIREWALL_MODE="$("${SH_JQ}" -r '.firewallMode // "legacy"' "${SH_MODEL}")"
	if [ "${fault}" = "no_query" ] && [ "${SH_USE_GUARD}" != "1" ] && [ "${SH_MODE}" != "noop" ]; then
		SH_MODE="protected_rebuild"; SH_USE_GUARD=1; SH_EXTRA_REASONS_JSON='["LIVE_LIST_UNVERIFIABLE"]'
	fi
	if [ "${m_ok}" != "true" ] || [ "${want_kh}" != "${got_kh}" ] || [ "${want_sd}" != "${got_sd}" ] || [ "${want_df}" != "${got_df}" ]; then
		sh_step "verify_scope" "failed"
			local cf1; cf1="$(sh_comp_file '{"config":"unchanged","runtime":"unchanged"}')"
		sh_receipt "${SH_OUT}/receipt.json" "failed" "${SH_OLD_SAVED}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" \
			"${cf1}" "unchanged" "not_required" "preview" "PLAN_DIGEST_MISMATCH" "changes"
		return $?
	fi
	sh_step "verify_scope" "ok"

	"${SH_JQ}" -c --arg b "${SH_BOOT}" --arg w "${SH_WAN}" '.live + {bootId: $b, wanEpoch: $w}' "${SH_MODEL}" > "${SH_ORIG_RT}"
	cp "${SH_ORIG_RT}" "${SH_RT_FILE}"

	if [ "${fault}" = "pre_write" ]; then
		sh_step "pre_write" "failed"
		local cfp; cfp="$(sh_comp_file '{"config":"unchanged","runtime":"unchanged"}')"
		sh_receipt "${SH_OUT}/receipt.json" "failed" "${SH_OLD_SAVED}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" \
			"${cfp}" "unchanged" "not_required" "preview" "PRE_WRITE_ABORT" "candidate"
		return $?
	fi
	if [ "${fault}" = "low_space" ]; then
		sh_step "pre_write" "failed"
		local cfl; cfl="$(sh_comp_file '{"config":"unchanged","runtime":"unchanged"}')"
			sh_receipt "${SH_OUT}/receipt.json" "failed" "${SH_OLD_SAVED}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" \
			"${cfl}" "unchanged" "not_required" "repair" "NO_SPACE" "space"
		return $?
	fi

	# Phase 1: prepare helpers, new/drifted outbounds (dialer chain order) BEFORE touching routes.
	sh_step "prepare_outbounds" "intent"
	local upsert_list="${SH_WORK}/upsert.tags.json" up_count ui
	if [ "${SH_MODE}" = "full_restart" ] || [ "${SH_MODE}" = "protected_rebuild" ]; then
		"${SH_JQ}" -c '[.desired.outbounds | keys[] | select(. != "direct" and . != "reject")]' "${SH_MODEL}" > "${upsert_list}"
	else
		"${SH_JQ}" -c '[.add[] | select(.kind == "outbound") | .tag] | unique | sort' "${SH_MODEL}" > "${upsert_list}"
	fi
	up_count="$("${SH_JQ}" -r 'length' "${upsert_list}")"
	ui=0
	local tag_idx_done=0 add_fail_at
	add_fail_at="$("${SH_JQ}" -r '.index // 1 | tonumber' "${fault_file}" 2>/dev/null || printf 1)"
	case "${add_fail_at}" in ""|*[!0-9]*) add_fail_at=1 ;; esac
	# Ensure required helpers are running first (front-to-landing helper order follows desired helpers map).
	local h_uids h_uid h_prev h_af h_nx
	h_uids="$("${SH_JQ}" -r '.desired.helpers | keys[]' "${SH_MODEL}" 2>/dev/null)" || h_uids=""
	for h_uid in ${h_uids}; do
		case "${h_uid}" in *[!A-Za-z0-9._:-]*) continue ;; esac
		if [ "$("${SH_JQ}" -r --arg u "${h_uid}" '(.helpers[$u].running // false)' "${SH_RT_FILE}")" != "true" ]; then
			h_prev="${SH_WORK}/h.prev.json"; h_af="${SH_WORK}/h.act.json"
			"${SH_JQ}" -c --arg u "${h_uid}" '.helpers[$u] // null' "${SH_RT_FILE}" > "${h_prev}"
			sh_j_action_file "helper_set" "${h_uid}" "${h_prev}" "" "" "${h_af}" && sh_j_push "${h_af}" || true
			h_nx="${SH_WORK}/rt.hnext.json"
			"${SH_JQ}" -c --arg u "${h_uid}" '.helpers[$u] = {uid:$u, running:true, refs:0}' "${SH_RT_FILE}" > "${h_nx}" && \
				sh_ss_persist_rt "${h_nx}" && cp "${h_nx}" "${SH_RT_FILE}" || true
		fi
	done

	for tag in $("${SH_JQ}" -r '.[]' "${upsert_list}" 2>/dev/null); do
		case "${tag}" in ""|*[!A-Za-z0-9._:-]*) continue ;; esac
		tag_idx_done=$((tag_idx_done + 1))
		sh_out_upsert "${tag}" || { sh_compensate_and_report "OUTBOUND_PREPARE_FAILED" "outbounds"; return 0; }
		if [ "${fault}" = "add_fail" ] && [ "${tag_idx_done}" -eq "${add_fail_at}" ]; then
			sh_step "prepare_outbounds" "failed"
			sh_compensate_and_report "OUTBOUND_PREPARE_FAILED" "outbounds"; return 0
		fi
	done
	# Ensure builtins present in outbounds map and desired liveTags baseline maintained.
	"${SH_JQ}" -n -c --slurpfile r "${SH_RT_FILE}" --slurpfile m "${SH_MODEL}" '
		($r[0]) as $rt | ($m[0]) as $x |
		$rt | .outbounds.direct = $x.desired.outbounds.direct | .outbounds.reject = $x.desired.outbounds.reject
		| .liveTags = (($rt.liveTags + [$x.desired.liveTags[]? | select(. == "direct" or . == "reject")]) | unique | sort) | .labels = .liveTags
	' > "${SH_WORK}/rt.b2.json" 2>/dev/null && cp "${SH_WORK}/rt.b2.json" "${SH_RT_FILE}" || true
	sh_ss_persist_rt "${SH_RT_FILE}" || { sh_compensate_and_report "OUTBOUND_PREPARE_FAILED" "outbounds"; return 0; }
	sh_step "prepare_outbounds" "ok"

	# Prepare node server IPv4/IPv6 direct exceptions before switching routes.
	sh_step "prepare_exceptions" "intent"
	local exc_ids eid ex_idx=0 ex_fail_at
	exc_ids="$("${SH_JQ}" -r '.add[] | select(.kind == "exception") | .id' "${SH_MODEL}" 2>/dev/null)"
	ex_fail_at="$("${SH_JQ}" -r '.index // 1 | tonumber' "${fault_file}" 2>/dev/null || printf 1)"
	case "${ex_fail_at}" in ""|*[!0-9]*) ex_fail_at=1 ;; esac
	for eid in ${exc_ids}; do
		case "${eid}" in ""|*[!A-Za-z0-9._:-]*) continue ;; esac
		ex_idx=$((ex_idx + 1))
		sh_exc_upsert "${eid}" || { sh_compensate_and_report "EXCEPTION_PREPARE_FAILED" "exceptions"; return 0; }
		if [ "${fault}" = "exception_fail" ] && [ "${ex_idx}" -eq "${ex_fail_at}" ]; then
			sh_step "prepare_exceptions" "failed"
			sh_compensate_and_report "EXCEPTION_PREPARE_FAILED" "exceptions"; return 0
		fi
	done
	sh_step "prepare_exceptions" "ok"

	# Verify each hop, dialer port/binding, and required exceptions before route switch.
	sh_step "verify_hops" "intent"
	if [ "${fault}" = "hop_verify_fail" ] || [ "${fault}" = "verify_hop" ]; then
		sh_step "verify_hops" "failed"
		sh_compensate_and_report "HOP_VERIFY_FAILED" "outbounds"; return 0
	fi
	"${SH_JQ}" -n -e --slurpfile m "${SH_MODEL}" --slurpfile r "${SH_RT_FILE}" '
		def chain_ok($out; $tag; $depth):
			if $tag == "" then true
			elif $depth >= 8 then false
			elif ($out | has($tag) | not) then false
			else chain_ok($out; ($out[$tag].dialerTag // ""); ($depth + 1)) end;
		($m[0].desired) as $d | ($r[0]) as $rt |
		($d.candOutTags | all(. as $t |
			($rt.outbounds | has($t)) and
			($rt.outbounds[$t].specDigest == $d.outbounds[$t].specDigest) and
			(($rt.outbounds[$t].dialerTag // "") == ($d.outbounds[$t].dialerTag // "")) and
			(($d.outbounds[$t].serverPort // "") == "" or ($rt.outbounds[$t].serverPort // "") == ($d.outbounds[$t].serverPort // "")) and
			chain_ok($rt.outbounds; $t; 0))) and
		($d.exceptions | keys | all(. as $id | ($rt.exceptions | has($id))))
	' >/dev/null 2>&1 || { sh_step "verify_hops" "failed"; sh_compensate_and_report "HOP_VERIFY_FAILED" "outbounds"; return 0; }
	sh_step "verify_hops" "ok"

	# Phase 2: save candidate kv (if changed) and persist checkpoint before load.
	sh_step "save_candidate" "intent"
	"${SH_JQ}" -c '.candidateKv' "${SH_MODEL}" > "${SH_WORK}/cand.kv.json"
	local cand_kv_hash cur_kv_hash new_saved cur_sv_save expected_saved_hash
	cand_kv_hash="$(fss4_shunt_hash_file_canon "${SH_WORK}/cand.kv.json")"
	"${SH_JQ}" -c '.kv' "${FSS4_MOCK_STORE_FILE}" > "${SH_WORK}/cur.kv.pre.json"
	cur_kv_hash="$(fss4_shunt_hash_file_canon "${SH_WORK}/cur.kv.pre.json")"
	cur_sv_save="$("${SH_JQ}" -r '.savedRevision' "${FSS4_MOCK_STORE_FILE}")"
	if [ "${cand_kv_hash}" != "${cur_kv_hash}" ]; then
		new_saved=$((cur_sv_save + 1))
		"${SH_JQ}" -n -c --slurpfile s "${FSS4_MOCK_STORE_FILE}" --slurpfile k "${SH_WORK}/cand.kv.json" --argjson ns "${new_saved}" \
			'$s[0] | .kv = $k[0] | .savedRevision = $ns | .epoch.savedRevision = $ns' > "${SH_WORK}/store.save.json" 2>/dev/null || true
		if ! sh_store_write "${SH_WORK}/store.save.json"; then
			sh_step "save_candidate" "failed"
			sh_compensate_and_report "STORE_WRITE_FAILED" "candidate"; return 0
		fi
	else
		new_saved="${cur_sv_save}"
	fi
	expected_saved_hash="${SH_STORE_HASH}"
	SH_EV_SAVED_SS_HASH="${SH_SS_HASH}"
	sh_step "save_candidate" "ok"
	sh_step "readback_candidate" "readback"

	local saved_rec="${SH_WORK}/rec.saved.json" comp_saved comp_load
	comp_saved="$(sh_comp_file '{"config":"verified","runtime":"unchanged"}')"
	sh_receipt "${saved_rec}" "saved" "${new_saved}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" "${comp_saved}" \
		"unchanged" "not_required" "query" "" "" || { sh_go_protected "CHECKPOINT_FAILED" "receipt" "unavailable"; return 0; }
	if ! sh_exec_checkpoint "saved" "${saved_rec}" "1" "${expected_saved_hash}" "${SH_EV_SAVED_SS_HASH}"; then
		sh_go_protected "CHECKPOINT_FAILED" "task" "unavailable"; return 0
	fi
	fss4_exec_hold_hook "saved"

	if [ "${fault}" = "load_fail" ]; then
		sh_step "load_candidate" "failed"
		if [ "${SH_RUNNER}" = "failover" ]; then
			sh_compensate_and_report "LOAD_PROOF_UNAVAILABLE" "load"; return 0
		fi
		sh_go_protected "LOAD_PROOF_UNAVAILABLE" "load" "unavailable"; return 0
	fi

	comp_load="$(sh_comp_file '{"config":"verified","runtime":"pending"}')"
	sh_receipt "${SH_WORK}/rec.loading.json" "loading" "${new_saved}" "${SH_ORIG_LOADED_JSON}" "${SH_OLD_RUN}" \
		"${comp_load}" "unchanged" "not_required" "query" "" "" || true
	sh_exec_checkpoint "loading" "${SH_WORK}/rec.loading.json" "false" "" "${SH_SS_HASH}" || true
	fss4_exec_hold_hook "loading"

	# Phase 3: optional FSS_FC_GUARD mock protection before protected rebuild table commit.
	if [ "${SH_USE_GUARD}" = "1" ]; then
		sh_step "guard" "intent"
		sh_push_field_prev "guard" && "${SH_JQ}" -c '.guard = {active:true, ipv4:true, ipv6:(.guard.ipv6 // false), name:"FSS_FC_GUARD"}' \
			"${SH_RT_FILE}" > "${SH_WORK}/rt.g.json" && sh_ss_persist_rt "${SH_WORK}/rt.g.json" && cp "${SH_WORK}/rt.g.json" "${SH_RT_FILE}" || {
			sh_compensate_and_report "GUARD_INSTALL_FAILED" "guard"; return 0; }
		sh_step "guard" "ok"
	fi

	# Phase 4: commit firewall tables with per-table intent/readback and fault points.
	local tables_list="${SH_WORK}/commit_tables.json" tc_n t_idx=0 t_name want_digest t_fault=0 first_commit_flag
	"${SH_JQ}" -c '.tablesToCommit // []' "${SH_MODEL}" > "${tables_list}"
	# Ensure at least 2 commit tables exist for table2 fault injection when business diff has >=1 table.
	tc_n="$("${SH_JQ}" -r 'length' "${tables_list}")"
	if [ "${tc_n}" -lt 2 ] && { [ "${fault}" = "table2" ] || [ "${fault}" = "mid_write" ] || [ "${fault}" = "rollback_fail" ] || [ "${fault}" = "rollback_ok" ]; }; then
		"${SH_JQ}" -c 'if (index("nat4") | not) then ["nat4"] + . elif (index("mangle4") | not) then . + ["mangle4"] else . end' "${tables_list}" > "${SH_WORK}/ct2.json" && mv -f "${SH_WORK}/ct2.json" "${tables_list}"
		tc_n="$("${SH_JQ}" -r 'length' "${tables_list}")"
	fi
	local mid_write_done=0
	t_idx=0
	for t_name in $("${SH_JQ}" -r '.[]' "${tables_list}" 2>/dev/null); do
		case "${t_name}" in *[!a-z0-9_]*) continue ;; esac
		t_fault=0
		if [ "${fault}" = "table2" ] && [ "${t_idx}" = "1" ]; then t_fault=1; fi
		if [ "${fault}" = "table_fail" ]; then
			local ft_name ft_idx
			ft_name="$("${SH_JQ}" -r '.table // ""' "${fault_file}")"
			ft_idx="$("${SH_JQ}" -r '.tableIndex // 0 | tonumber' "${fault_file}" 2>/dev/null || printf 0)"
			if [ -n "${ft_name}" ] && [ "${ft_name}" = "${t_name}" ]; then t_fault=1; fi
			if fss4_shunt_is_uint "${ft_idx}" && [ "${ft_idx}" -gt 0 ] && [ "${ft_idx}" = "$((t_idx + 1))" ]; then t_fault=1; fi
		fi
		# family2 failure triggers on first IPv6 table commit.
		if [ "${fault}" = "family2" ]; then
			case "${t_name}" in nat6|mangle6|acl6)
				if [ ! -f "${SH_WORK}/fam2.triggered" ]; then
					printf '1\n' > "${SH_WORK}/fam2.triggered" && chmod 600 "${SH_WORK}/fam2.triggered"
					t_fault=1
				fi ;;
			esac
		fi
		want_digest="$("${SH_JQ}" -r --arg t "${t_name}" '.desired.tables[$t].digest // .live.tables[$t].digest // ""' "${SH_MODEL}")"
		if [ -z "${want_digest}" ]; then
			want_digest="$("${SH_JQ}" -r --arg t "${t_name}" '.live.tables[$t].digest // "empty"' "${SH_MODEL}")"
		fi
		first_commit_flag="0"; [ "${t_idx}" = "0" ] && first_commit_flag="1"
		sh_step "table_${t_name}" "intent"
		"${SH_JQ}" -c --arg t "${t_name}" '.tables[$t] // {digest:"", committed:false}' "${SH_RT_FILE}" > "${SH_WORK}/t.prev.json"
		sh_j_action_file "table_set" "${t_name}" "${SH_WORK}/t.prev.json" "" "${first_commit_flag}" "${SH_WORK}/t.act.json" && sh_j_push "${SH_WORK}/t.act.json" || true
		if [ "${t_fault}" = "1" ]; then
			"${SH_JQ}" -c --arg t "${t_name}" '.tables[$t] = {digest:("partial_" + $t), committed:false}' "${SH_RT_FILE}" > "${SH_WORK}/rt.tpart.json" && \
				sh_ss_persist_rt "${SH_WORK}/rt.tpart.json" && cp "${SH_WORK}/rt.tpart.json" "${SH_RT_FILE}" || true
			sh_step "table_${t_name}" "failed"
			sh_compensate_and_report "TABLE_COMMIT_FAILED" "table.${t_name}"; return 0
		fi
		"${SH_JQ}" -c --arg t "${t_name}" --arg d "${want_digest}" '.tables[$t] = {digest:$d, committed:true}' "${SH_RT_FILE}" > "${SH_WORK}/rt.tnext.json" && \
			sh_ss_persist_rt "${SH_WORK}/rt.tnext.json" && cp "${SH_WORK}/rt.tnext.json" "${SH_RT_FILE}" || {
			sh_compensate_and_report "TABLE_COMMIT_FAILED" "table.${t_name}"; return 0; }
		sh_step "table_${t_name}" "ok"
		sh_step "table_${t_name}" "readback"
		t_idx=$((t_idx + 1))
		# mid_write / rollback_ok / rollback_fail inject after table 1 commit (partial apply).
		if [ "${mid_write_done}" = "0" ] && { [ "${fault}" = "mid_write" ] || [ "${fault}" = "rollback_ok" ] || [ "${fault}" = "rollback_fail" ]; }; then
			mid_write_done=1
			sh_step "mid_apply" "failed"
			sh_compensate_and_report "PARTIAL_COMMIT_ABORT" "table.${t_name}"; return 0
		fi
	done

	# Phase 5: switch routes/listeners in mock runtime and process binding.
	sh_step "switch_routes" "intent"
	for f_name in routes4 routes6 routes listeners; do
		case "${f_name}" in
		routes4|routes6) "${SH_JQ}" -c --arg f "${f_name}" --slurpfile m "${SH_MODEL}" '.[$f] = $m[0].desired[$f]' "${SH_RT_FILE}" > "${SH_WORK}/rt.f.json" ;;
		routes) "${SH_JQ}" -c '.routes = ((.routes4 // []) + (.routes6 // []))' "${SH_RT_FILE}" > "${SH_WORK}/rt.f.json" ;;
		listeners) "${SH_JQ}" -c --slurpfile m "${SH_MODEL}" '.listeners = $m[0].desired.listeners' "${SH_RT_FILE}" > "${SH_WORK}/rt.f.json" ;;
		esac
		sh_push_field_prev "${f_name}" && cp "${SH_WORK}/rt.f.json" "${SH_RT_FILE}" || {
			sh_compensate_and_report "ROUTE_SWITCH_FAILED" "routes"; return 0; }
	done
	sh_push_field_prev "process"
	local old_pid new_pid proc_flag_restart=0
	old_pid="$("${SH_JQ}" -r '.process.pid // 1000' "${SH_RT_FILE}" 2>/dev/null || printf 1000)"
	case "${old_pid}" in ""|*[!0-9]*) old_pid=1000 ;; esac
	if [ "${SH_USE_GUARD}" = "1" ] || [ "${SH_MODE}" = "full_restart" ]; then proc_flag_restart=1; fi
	if [ "${proc_flag_restart}" = "1" ]; then new_pid=$((old_pid + 1)); else new_pid="${old_pid}"; fi
	"${SH_JQ}" -c --argjson np "${new_pid}" --slurpfile m "${SH_MODEL}" \
		'.process = ($m[0].live.process + {alive:true, port:$m[0].desired.listeners.port, tcp:($m[0].desired.listeners.tcp != false), udp:($m[0].desired.listeners.udp != false), pid:$np, helperAlive:true})' \
		"${SH_RT_FILE}" > "${SH_WORK}/rt.p.json" && sh_ss_persist_rt "${SH_WORK}/rt.p.json" && cp "${SH_WORK}/rt.p.json" "${SH_RT_FILE}" || {
		sh_compensate_and_report "ROUTE_SWITCH_FAILED" "runtime"; return 0; }
	sh_step "switch_routes" "ok"
	sh_step "switch_routes" "readback"

	# Inject auxiliary/helper exit fault (only journal this helper change for inverse restore).
	if [ "${fault}" = "helper_exit" ]; then
		local h_target
		h_target="$("${SH_JQ}" -r '(.desired.helpers | keys[0]) // (.live.helpers | keys[0]) // ""' "${SH_MODEL}")"
		if [ -n "${h_target}" ] && "${SH_JQ}" -e --arg u "${h_target}" '.helpers[$u] != null' "${SH_RT_FILE}" >/dev/null 2>&1; then
			"${SH_JQ}" -c --arg u "${h_target}" '.helpers[$u]' "${SH_RT_FILE}" > "${SH_WORK}/h.p.json"
			sh_j_action_file "helper_set" "${h_target}" "${SH_WORK}/h.p.json" "" "" "${SH_WORK}/h.a.json" && sh_j_push "${SH_WORK}/h.a.json" || true
			"${SH_JQ}" -c --arg u "${h_target}" '.helpers[$u].running = false' "${SH_RT_FILE}" > "${SH_WORK}/rt.hx.json" && \
				sh_ss_persist_rt "${SH_WORK}/rt.hx.json" && cp "${SH_WORK}/rt.hx.json" "${SH_RT_FILE}" || true
		else
			sh_push_field_prev "process" || true
			"${SH_JQ}" -c '.process.helperAlive = false' "${SH_RT_FILE}" > "${SH_WORK}/rt.hx.json" && \
				sh_ss_persist_rt "${SH_WORK}/rt.hx.json" && cp "${SH_WORK}/rt.hx.json" "${SH_RT_FILE}" || true
		fi
	fi

	# Phase 6: route/live-tag/listener verification before retiring old labels or advancing loadedRevision.
	sh_step "verify_routes" "intent"
	if ! sh_verify_live_runtime; then
		sh_step "verify_routes" "unverified"
		local vcode="ROUTE_VERIFY_FAILED" vpath="liveTags"
		if [ "${SH_NO_QUERY}" = "1" ]; then vcode="LIVE_LIST_UNVERIFIABLE"; vpath="liveTags"
		elif [ "${fault}" = "helper_exit" ]; then vcode="HELPER_EXITED"; vpath="helpers"
		fi
		sh_compensate_and_report "${vcode}" "${vpath}"; return 0
	fi
	sh_step "verify_routes" "readback"
	sh_step "verify_listeners" "intent"
	if [ "${fault}" = "listen_verify_fail" ] || [ "${fault}" = "listen_verify" ] || [ "${fault}" = "port_verify_fail" ]; then
		sh_step "verify_listeners" "unverified"
		sh_compensate_and_report "LISTENER_VERIFY_FAILED" "inbound"; return 0
	fi
	sh_step "verify_listeners" "readback"

	# Phase 7: retire old outbounds only when live list disappearance and zero remaining refs are proven, then disk/markers/bypass.
	sh_step "retire_old" "intent"
	local rm_tags rm_t stale_used=0
	rm_tags="$("${SH_JQ}" -r --slurpfile m "${SH_MODEL}" '[$m[0].remove[] | select(.kind == "outbound") | .tag] as $ts |
		[$ts[] | . as $t | {tag:$t, d:(($m[0].live.outbounds[$t].pathUids // []) | length)}] | sort_by([(-1 * .d), .tag]) | map(.tag) | .[]' "${SH_MODEL}" 2>/dev/null)"
	local stale_target=""
	stale_target="$("${SH_JQ}" -r '.staleTag // ""' "${fault_file}")"
	for rm_t in ${rm_tags}; do
		case "${rm_t}" in ""|*[!A-Za-z0-9._:-]*) continue ;; esac
		# Live remaining reference count over routes + child outbounds + extraRefs.
		local rem_refs
		rem_refs="$("${SH_JQ}" -r --arg t "${rm_t}" '
			([ .routes[]? | select(.tag == $t) ] | length) +
			([ .outbounds | to_entries[]? | select(.key != $t and .value.dialerTag == $t) ] | length) +
			(.extraRefs[$t] // 0)' "${SH_RT_FILE}")"
		if ! fss4_shunt_is_uint "${rem_refs}" || [ "${rem_refs}" -ne 0 ]; then
			# Never touch an object with nonzero remaining references.
			continue
		fi
		local prevl
		prevl="$("${SH_JQ}" -r --arg t "${rm_t}" 'if ((.liveTags // []) | index($t)) != null then "true" else "false" end' "${SH_RT_FILE}")"
		"${SH_JQ}" -c --arg t "${rm_t}" '.outbounds[$t] // null' "${SH_RT_FILE}" > "${SH_WORK}/rm.prev.json"
		sh_j_action_file "outbound_set" "${rm_t}" "${SH_WORK}/rm.prev.json" "" "${prevl}" "${SH_WORK}/rm.act.json" && sh_j_push "${SH_WORK}/rm.act.json" || true

		# Simulate label removal command: returns success, then re-read live label list.
		local simulate_stuck=0
		if [ "${fault}" = "stale_label" ]; then
			if [ -n "${stale_target}" ] && [ "${stale_target}" = "${rm_t}" ]; then simulate_stuck=1; fi
			if [ -z "${stale_target}" ] && [ "${stale_used}" = "0" ]; then simulate_stuck=1; fi
		fi
		if [ "${simulate_stuck}" = "1" ]; then stale_used=1; else
			"${SH_JQ}" -c --arg t "${rm_t}" '.liveTags = ((.liveTags // []) | map(select(. != $t))) | .labels = .liveTags' "${SH_RT_FILE}" > "${SH_WORK}/rt.lrm.json" && \
				sh_ss_persist_rt "${SH_WORK}/rt.lrm.json" && cp "${SH_WORK}/rt.lrm.json" "${SH_RT_FILE}" || {
				sh_compensate_and_report "RETIRE_WRITE_FAILED" "retire"; return 0; }
		fi
		# Readback liveTags from disk scopeState before cleaning disk/marker/bypass.
		local still_live="0"
		still_live="$("${SH_JQ}" -r --arg t "${rm_t}" 'if ((.runtime.liveTags // []) | index($t)) != null then "1" else "0" end' "${SH_SS_TARGET}" 2>/dev/null)"
		if [ "${still_live}" != "0" ]; then
			sh_step "retire_outbound" "unverified"
			sh_compensate_and_report "OLD_LABEL_STILL_PRESENT" "retire"; return 0
		fi
		# Re-verify remaining refs still zero on current runtime before deleting disk/marker/bypass entry.
		rem_refs="$("${SH_JQ}" -r --arg t "${rm_t}" '([ .routes[]? | select(.tag == $t) ] | length) + ([ .outbounds | to_entries[]? | select(.key != $t and .value.dialerTag == $t) ] | length) + (.extraRefs[$t] // 0)' "${SH_RT_FILE}")"
		if [ "${rem_refs}" != "0" ]; then continue; fi
		"${SH_JQ}" -c --arg t "${rm_t}" '.outbounds = (.outbounds | del(.[$t])) | .cleanedDisk = ((.cleanedDisk // []) + [$t] | unique)' "${SH_RT_FILE}" > "${SH_WORK}/rt.clean.json" && \
			sh_ss_persist_rt "${SH_WORK}/rt.clean.json" && cp "${SH_WORK}/rt.clean.json" "${SH_RT_FILE}" || {
			sh_compensate_and_report "RETIRE_CLEANUP_FAILED" "retire"; return 0; }
	done

	# Retire unreferenced helpers and exceptions (never while referenced by IPv6/shared front/other active outbounds).
	local rm_h rm_h_list rm_e
	rm_h_list="$("${SH_JQ}" -r '[.remove[] | select(.kind == "helper") | .uid] | .[]' "${SH_MODEL}")"
	for rm_h in ${rm_h_list}; do
		case "${rm_h}" in ""|*[!A-Za-z0-9._:-]*) continue ;; esac
		local h_used
		h_used="$("${SH_JQ}" -r --arg u "${rm_h}" '[.outbounds | to_entries[]? | select(.value.helperUid == $u)] | length' "${SH_RT_FILE}")"
		[ "${h_used}" = "0" ] || continue
		"${SH_JQ}" -c --arg u "${rm_h}" '.helpers[$u] // null' "${SH_RT_FILE}" > "${SH_WORK}/rh.prev.json"
		sh_j_action_file "helper_set" "${rm_h}" "${SH_WORK}/rh.prev.json" "" "" "${SH_WORK}/rh.act.json" && sh_j_push "${SH_WORK}/rh.act.json" || true
		"${SH_JQ}" -c --arg u "${rm_h}" '.helpers = (.helpers | del(.[$u])) | .retiredHelpers = ((.retiredHelpers // []) + [$u] | unique)' "${SH_RT_FILE}" > "${SH_WORK}/rt.hr.json" && \
			sh_ss_persist_rt "${SH_WORK}/rt.hr.json" && cp "${SH_WORK}/rt.hr.json" "${SH_RT_FILE}" || true
	done

	local rm_e_list
	rm_e_list="$("${SH_JQ}" -r '[.remove[] | select(.kind == "exception") | .id] | .[]' "${SH_MODEL}")"
	for rm_e in ${rm_e_list}; do
		case "${rm_e}" in ""|*[!A-Za-z0-9._:-]*) continue ;; esac
		local e_used
		e_used="$("${SH_JQ}" -r --arg id "${rm_e}" '[.outbounds | to_entries[]? | select((.value.exceptions // []) | index($id) != null)] | length' "${SH_RT_FILE}")"
		[ "${e_used}" = "0" ] || continue
		"${SH_JQ}" -c --arg t "${rm_e}" '.exceptions[$t] // null' "${SH_RT_FILE}" > "${SH_WORK}/re.prev.json"
		sh_j_action_file "exception_set" "${rm_e}" "${SH_WORK}/re.prev.json" "" "" "${SH_WORK}/re.act.json" && sh_j_push "${SH_WORK}/re.act.json" || true
		"${SH_JQ}" -c --arg t "${rm_e}" '.exceptions = (.exceptions | del(.[$t]))' "${SH_RT_FILE}" > "${SH_WORK}/rt.er.json" && \
			sh_ss_persist_rt "${SH_WORK}/rt.er.json" && cp "${SH_WORK}/rt.er.json" "${SH_RT_FILE}" || true
	done
	sh_step "retire_old" "ok"
	sh_step "retire_old" "readback"

	# Phase 8: release mock fail-closed guard after verification, write loaded store revision + readback proof.
	if [ "${SH_USE_GUARD}" = "1" ]; then
		sh_step "release_guard" "intent"
		"${SH_JQ}" -c '.guard = {active:false, ipv4:false, ipv6:false, name:"FSS_FC_GUARD"}' "${SH_RT_FILE}" > "${SH_WORK}/rt.grel.json" && \
			cp "${SH_WORK}/rt.grel.json" "${SH_RT_FILE}" || true
	fi

	if ! fss4_txn_load_evidence "${SH_WORK}/pre_load_ev" || [ "${FSS4_STORE_HASH}" != "${SH_STORE_HASH}" ]; then
		sh_go_protected "STORE_CHANGED_BEFORE_LOAD" "load" "unavailable"; return 0
	fi
	SH_STORE_HASH="${FSS4_STORE_HASH}"
	local final_saved final_run cur_loaded_str target_loaded target_loaded_json
	final_saved="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/pre_load_ev/evidence.json")"
	cur_loaded_str="$("${SH_JQ}" -r '.loadedRevision | tostring' "${SH_WORK}/pre_load_ev/evidence.json")"
	if [ "${SH_MODE}" = "noop" ] && [ "${cur_loaded_str}" = "${final_saved}" ]; then
		final_run="${SH_OLD_RUN}"; target_loaded="${final_saved}"; target_loaded_json="${final_saved}"
	else
		final_run=$((SH_OLD_RUN + 1)); target_loaded="${final_saved}"; target_loaded_json="${final_saved}"
	fi

	sh_step "load_store" "intent"
	if [ "${SH_MODE}" != "noop" ] || [ "${target_loaded_json}" != "${cur_loaded_str}" ]; then
		"${SH_JQ}" -n -c --slurpfile s "${FSS4_MOCK_STORE_FILE}" --slurpfile k "${SH_WORK}/cand.kv.json" \
			--argjson ns "${final_saved}" --argjson nr "${final_run}" '
			$s[0] | .kv = $k[0] | .loadedKv = $k[0] | .loadedRevision = $ns | .epoch.loadedRevision = $ns
			| .epoch.runEpoch = $nr | .epoch.savedRevision = $ns' > "${SH_WORK}/store.load.json" 2>/dev/null || {
			sh_go_protected "LOAD_WRITE_FAILED" "load" "unavailable"; return 0; }
		if ! sh_store_write "${SH_WORK}/store.load.json"; then
			sh_go_protected "LOAD_WRITE_FAILED" "load" "unavailable"; return 0
		fi
	fi
	local load_store_hash="${SH_STORE_HASH}"

	# Final runtime metadata + loadedTable + report persisted atomically in scopeState.
	"${SH_JQ}" -c --argjson lr "${final_saved}" --argjson nr "${final_run}" --argjson gw "${SH_WAN}" --arg bt "${SH_BOOT}" \
		--slurpfile m "${SH_MODEL}" '
		. + {loadedRevision:$lr, runEpoch:$nr, wanEpoch:$gw, bootId:$bt, fingerprints:$m[0].desired.fingerprints,
		     guard:$m[0].desired.guard}' "${SH_RT_FILE}" > "${SH_WORK}/rt.final.json" && cp "${SH_WORK}/rt.final.json" "${SH_RT_FILE}"
	if [ "${SH_USE_GUARD}" = "1" ]; then SH_GSTATE="restored"; else SH_GSTATE="unchanged"; fi
	local comp_fin rep_fin
	comp_fin="$(sh_comp_file "{\"config\":\"verified\",\"runtime\":\"verified\",\"tables\":\"verified\",\"outbounds\":\"verified\",\"fronts\":\"verified\",\"exceptions\":\"verified\"}")"
	sh_build_report "${SH_WORK}/rep.fin.json" "loaded" "verified" "not_required" "${final_saved}" "${final_run}" "${final_saved}" || true
	local ss_fin_f="${SH_WORK}/ss.fin.json"
	"${SH_JQ}" -n -c --slurpfile s "${SH_SS_TARGET}" --slurpfile r "${SH_WORK}/rt.final.json" \
		--slurpfile m "${SH_MODEL}" --slurpfile p "${SH_WORK}/rep.fin.json" '
		($s[0] + {runtime: ($r[0] | del(.loadedTableToSave)), loadedTable: $m[0].candTableMeta, lastReport: $p[0]})' > "${ss_fin_f}" 2>/dev/null || true
	if ! sh_ss_write_doc "${ss_fin_f}"; then
		sh_go_protected "STATE_PERSIST_FAILED" "scopeState" "unavailable"; return 0
	fi
	sh_step "load_store" "ok"
	sh_step "readback_loaded" "readback"

	fss4_exec_hold_hook "load_written"

	local final_ok=1 disk_sv disk_ld disk_rn
	if [ "${fault}" = "verify_fail" ] || [ "$("${SH_JQ}" -r 'if .verifyFail == true then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then
		final_ok=0
	elif ! fss4_txn_load_evidence "${SH_WORK}/final_ev"; then
		final_ok=0
	else
		disk_sv="$("${SH_JQ}" -r '.savedRevision' "${SH_WORK}/final_ev/evidence.json")"
		disk_ld="$("${SH_JQ}" -r '.loadedRevision | tostring' "${SH_WORK}/final_ev/evidence.json")"
		disk_rn="$("${SH_JQ}" -r '.epoch.runEpoch' "${SH_WORK}/final_ev/evidence.json")"
		if [ "${FSS4_STORE_HASH}" != "${load_store_hash}" ] || [ "${disk_sv}" != "${final_saved}" ] || [ "${disk_ld}" != "${final_saved}" ] || [ "${disk_rn}" != "${final_run}" ]; then
			final_ok=0
		fi
	fi
	if [ "${final_ok}" = "1" ] && ! sh_verify_live_runtime; then final_ok=0; fi
	if [ "${final_ok}" != "1" ]; then
		sh_step "verify_loaded" "unverified"
		if [ "${SH_RUNNER}" = "failover" ]; then
			sh_compensate_and_report "LOAD_VERIFY_FAILED" "load"; return 0
		fi
		sh_go_protected "LOAD_VERIFY_FAILED" "load" "unavailable"; return 0
	fi
	sh_step "verify_loaded" "ok"

	# Bind final evidence to actual on-disk scopeState digest and re-verify before claiming loaded.
	SH_EV_LOADED_SS_HASH="${SH_SS_HASH}"
	if ! sh_write_evidence 1 || ! sh_verify_loaded_evidence; then
		sh_step "verify_evidence" "unverified"
		sh_go_protected "EVIDENCE_UNVERIFIED" "evidence" "unavailable"; return 0
	fi
	sh_step "verify_evidence" "ok"

	local rep_loaded
	sh_receipt "${SH_OUT}/receipt.json" "loaded" "${final_saved}" "${final_saved}" "${final_run}" "${comp_fin}" \
		"${SH_GSTATE}" "not_required" "none" "" ""
	rep_loaded=$?
	if [ "${rep_loaded}" -ne 0 ]; then
		sh_go_protected "RECEIPT_BUILD_FAILED" "receipt" "unavailable"; return 0
	fi
	return 0
)

fss4_shunt_cli_diff() (
	local tmp jq_bin in_f
	jq_bin="$(fss4_shunt_jq_bin)" || return 1
	tmp="$(fss4_mktemp_dir "fss4-shcli")" || return 1
	chmod 700 "${tmp}" 2>/dev/null || true
	trap 'rm -rf "${tmp}"' EXIT
	trap 'exit 1' HUP INT TERM
	cat > "${tmp}/in.json" 2>/dev/null || return 1
	"${jq_bin}" -e 'type == "object"' "${tmp}/in.json" >/dev/null 2>&1 || {
		printf '{"ok":false,"code":"INVALID_REQUEST","path":"request","businessWrites":0}\n'; return 0; }
	local store_file ss_file
	if "${jq_bin}" -e '.store | type == "object"' "${tmp}/in.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.store' "${tmp}/in.json" > "${tmp}/store.json"
	elif [ -n "${FSS4_MOCK_STORE_FILE:-}" ] && [ -f "${FSS4_MOCK_STORE_FILE}" ]; then
		"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${tmp}/store.json"
	else
		"${jq_bin}" -n --slurpfile d "${tmp}/in.json" '
			{schema:2, snapshotId:"R0", savedRevision:0, loadedRevision:0,
			 epoch:{bootId:"B0",wanEpoch:0,runEpoch:0,savedRevision:0,loadedRevision:0,resourceDigest:"",capabilityDigest:""},
			 kv:($d[0].kv // {}), loadedKv:{"ss_basic_dns_plan":($d[0].kv.ss_basic_dns_plan // "1")}}' > "${tmp}/store.json"
	fi
	store_file="${tmp}/store.json"
	if "${jq_bin}" -e '.scopeState | type == "object"' "${tmp}/in.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.scopeState' "${tmp}/in.json" > "${tmp}/ss.json"
	elif [ -n "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ] && [ -f "${FSS4_MOCK_SCOPE_STATE_FILE}" ]; then
		fss4_shunt_read_scope_state "${tmp}/ss.json" || cp "${FSS4_MOCK_SCOPE_STATE_FILE}" "${tmp}/ss.json"
	else
		printf '{}\n' > "${tmp}/ss.json"
	fi
	ss_file="${tmp}/ss.json"
	"${jq_bin}" -c '.changes // []' "${tmp}/in.json" > "${tmp}/chg.json"
	fss4_shunt_build_model "${store_file}" "${ss_file}" "${tmp}/chg.json" "${tmp}/mw" "${tmp}/model.json" || {
		printf '{"ok":false,"code":"MODEL_ERROR","path":"model","businessWrites":0}\n'; return 1; }
	fss4_shunt_public_diff "${tmp}/model.json"
)

if [ "${0##*/}" = "ss_fss4_shunt.sh" ]; then
	case "${1:-}" in
	register)
		if fss4_shunt_register ""; then
			printf '{"ok":true}\n'; exit 0
		fi
		printf '{"ok":false,"code":"SCOPE_DENIED"}\n'; exit 1 ;;
	plan|diff)
		umask 077
		fss4_shunt_cli_diff ;;
	normalized)
		fss4_shunt_normalized_runtime "${2:-${FSS4_MOCK_SCOPE_STATE_FILE:-}}" ;;
	change.preview)
		fss4_shunt_preview /dev/stdin ;;
	*)
		printf '%s\n' '{"v":1,"method":"change.preview","kind":"error","data":{"code":"INVALID_REQUEST","path":"method","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}}'
		exit 1 ;;
	esac
fi
