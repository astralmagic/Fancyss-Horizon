#!/bin/sh

# Fancyss Horizon 4.0 #104 mock backup/restore/clear adapter (on #107 PR 3 exec router).
# Pure data parsing via awk/jq/sha256sum/stat/df only. NEVER executes or sources uploaded scripts,
# NEVER calls dbus, iptables, service, reload, install or firmware commands.
# Credentials only live in 0600 restricted files (mock store, preimage data, staged input, private context);
# plans, receipts, task logs and error objects never contain credential values.

FSS4_BAK_OPT_KEYS="ss_basic_fw_batch_restore ss_basic_fp_reuse_dnsmasq ss_basic_fp_reuse_chnroute ss_basic_fp_reuse_xray ss_basic_fp_reuse_airport_dns"

FSS4_BAK_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_BAK_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_BAK_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview || [ -z "${FSS4_EPOCH_VALID_JQ:-}" ]; then
	for fss4_bak_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_BAK_SCRIPT_DIR}/ss_fss4_change.sh" \
		"./ss_fss4_change.sh" "fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_bak_cand}" ] && [ -f "${fss4_bak_cand}" ] && [ "${fss4_bak_cand##*/}" != "ss_fss4_backup.sh" ]; then
			. "${fss4_bak_cand}"
			break
		fi
	done
fi

FSS4_BAK_JQ_COMMON='
def is_canon_id: (type == "string") and test("^[1-9][0-9]{0,8}$");
def scalar_str: if type == "string" then . else tostring end;
def isGlobalVal: (. != null) and (. as $v | (["string","number","boolean"] | index($v | type)) != null);
def isNodeVal: (. == null) or (. as $v | (["string","number","boolean"] | index($v | type)) != null);
def opt_keys: ["ss_basic_fw_batch_restore","ss_basic_fp_reuse_dnsmasq","ss_basic_fp_reuse_chnroute","ss_basic_fp_reuse_xray","ss_basic_fp_reuse_airport_dns"];
def pref_keys: ["ss_basic_node_ipv4_only"] + opt_keys;
def internal_drop: ["ss_basic_enable","ss_basic_version_local","ss_basic_version_online","ss_basic_version","ss_basic_anytls_udp","fss_data_migrating","fss_data_migrated","fss_data_migration_notice","fss_data_migration_time","fss_data_legacy_snapshot"];
def version_keep: ["ss_basic_version_local","ss_basic_version_online","ss_basic_version"];
def supported_types($pkg): if $pkg == "lite" then ["0","1","3","4","5","8","10"] else ["0","1","3","4","5","6","7","8","9","10"] end;
def binding_for($v; $kind):
	if $v == "" then (if $kind == "front" then "inherit" else "empty" end)
	elif ($v | test("^[1-9][0-9]{0,8}$")) then "fixed"
	elif $v == "follow" then "follow"
	elif $v == "inherit" then "inherit"
	elif ($v == "NONE" or $v == "none") then "none"
	elif $v == "direct" then "direct"
	elif $v == "reject" then "reject"
	else "invalid" end;
def ref_obj($v; $kind): ($v // "") as $s | {value: $s, binding: binding_for($s; $kind)};
def parse_rules($raw):
	if $raw == "" then []
	else (try ($raw | fromjson) catch (try ($raw | @base64d | fromjson) catch null)) end
	| if type == "array" then . else null end;
def issue($code; $p; $sev): {code: $code, path: $p, severity: $sev};
def walk_chain($map; $cur; $seen; $depth):
	if ($cur | type) != "string" or (($cur | test("^[1-9][0-9]{0,8}$")) | not) then "ok"
	elif (($seen | index($cur)) != null) then "cycle"
	elif $depth >= 8 then "deep"
	else walk_chain($map; ($map[$cur]._dialer_proxy // ""); ($seen + [$cur]); ($depth + 1))
	end;
'

# Input: slurped raw JSON array ($d = .[0]); args: maxNodes, common defs prepended.
FSS4_BAK_JQ_NORM_JSON='
def allowed_top: ["acl","created_at","format","global","node_current","node_failover_backup","node_next_id","node_order","nodes","plugin_version","schema_version","storage_schema"];
def isIdKey: test("^(ss|ssconf|fss)_[A-Za-z0-9_]{1,124}$");
def isProfileKey: test("^ss_subprof_[A-Za-z0-9_.-]{1,64}\\z") and (endswith("_state") | not);
def nodeFieldKey: test("^[A-Za-z_][A-Za-z0-9_]{0,120}$");
if (length != 1 or (.[0] | type) != "object") then {ok:false, path:"format"}
else
	.[0] as $d
	| (($d.global // {}) | if type == "object" then keys else [] end) as $gk0
	| (($d.acl // {}) | if type == "object" then keys else [] end) as $ak0
	| ([
		(if (($d.format != "fancyss-backup") or (($d.schema_version | tostring) != "2")) then "format" else empty end),
		(if (((($d | keys) - allowed_top) | length) > 0) then "format" else empty end),
		(if (($d.global | type) != "object") then "global" else empty end),
		(if ((($d.acl // {}) | type) != "object") then "global" else empty end),
		(if (([$gk0[] | select((isIdKey or isProfileKey) | not)] + [$ak0[] | select(isIdKey | not)] | length) > 0) then "global" else empty end),
		(if (([(($d.global // {}) | if type == "object" then .[] else empty end), (($d.acl // {}) | if type == "object" then .[] else empty end)] | map(select(isGlobalVal | not)) | length) > 0) then "global" else empty end),
		(if ([$d | .. | strings | select(contains("\u0000"))] | length) > 0 then "format" else empty end),
		(if (($d.storage_schema // "2" | tostring) as $ss | ($ss != "1" and $ss != "2")) then "storage_schema" else empty end),
		(if (($d.nodes | type) != "array") then "nodes" else empty end),
		(if (($d.nodes | type) == "array" and ($d.nodes | length) > $maxNodes) then "nodes" else empty end),
		(if (($d.node_order | type) != "array") then "node_order" else empty end),
		(if ([$d.nodes[]? | select(type != "object")] | length) > 0 then "nodes" else empty end)
	  ]) as $e1
	| if ($e1 | length) > 0 then {ok:false, path:$e1[0]}
	  else
		($d.node_order | map(tostring)) as $ord
		| ( [ $d.nodes[]? | select(type == "object") | with_entries(select(.value != null) | .value |= scalar_str) ] ) as $nraw
		| ( [ $nraw[] | ((._id // "") | tostring) ] ) as $ids
		| ( [ $nraw[] | ((.type // "0") | tostring) ] ) as $types
		| ([
			(if ([$d.nodes[]? | select(type == "object") | keys[] | select(nodeFieldKey | not)] | length) > 0 then "nodes" else empty end),
			(if ([$d.nodes[]? | select(type == "object") | to_entries[]? | .value | select(isNodeVal | not)] | length) > 0 then "nodes" else empty end),
			(if ([$ids[] | select(is_canon_id | not)] | length) > 0 then "nodes" else empty end),
			(if ([$types[] | select(test("^[0-9]{1,2}$") | not)] | length) > 0 then "nodes" else empty end),
			(if (($ids | length) != ($ids | unique | length)) then "nodes" else empty end),
			(if ([$ord[] | select(is_canon_id | not)] | length) > 0 then "node_order" else empty end),
			(if (($ord | length) != ($ord | unique | length)) then "node_order" else empty end),
			(if (($ord | map(tonumber) | sort) != ($ids | map(tonumber) | sort)) then "node_order" else empty end)
		  ]) as $e2
		| (reduce range(0; ($ids | length)) as $i ({}; .[$ids[$i]] = ($nraw[$i] + {_id: $ids[$i], type: ($types[$i])}))) as $nmap
		| (($d.node_current // "") | tostring) as $curId
		| (($d.node_failover_backup // "") | tostring) as $fbId
		| (($d.node_next_id // ((($ord | map(tonumber) | max // 0) + 1) | tostring)) | tostring) as $nextId
		| ($e2 + [
			(if (($curId | test("[[:cntrl:]]")) or ($fbId | test("[[:cntrl:]]"))) then "node_current" else empty end),
			(if ($nextId | test("^[0-9]{1,10}$") | not) then "node_next_id" else empty end)
		  ]) as $allErr
		| if ($allErr | length) > 0 then {ok:false, path:$allErr[0]}
		  else {
			ok: true, sourceKind: "json", storageSchema: ($d.storage_schema // "2" | tostring),
			globalKv: (($d.global + ($d.acl // {})) | with_entries(.value |= scalar_str)),
			order: $ord, nodesById: $nmap, current: $curId, failover: $fbId, nextId: $nextId
		  }
		end
	end
end
'

FSS4_BAK_JQ_NORM_LEGACY='
. as $pairs
| ($pairs | keys) as $ks
| [ $ks[] | select(test("^ssconf_basic_.+_[0-9]{1,9}$")) ] as $nodeKeys
| [ $nodeKeys[] | sub("^ssconf_basic_"; "") | capture("^(?<f>.+)_(?<id>[0-9]{1,9})$") ] as $caps
| if ([$caps[] | select((.id | is_canon_id) | not)] | length) > 0 then {ok:false, path:"nodes"}
  elif ([$caps[] | select((.f | test("^[A-Za-z_][A-Za-z0-9_]{0,120}$")) | not)] | length) > 0 then {ok:false, path:"nodes"}
  else
	(reduce $caps[] as $c ({}; .[$c.id][$c.f] = $pairs["ssconf_basic_\($c.f)_\($c.id)"])) as $rNodes
	| ([ $rNodes | keys[] ] | map(tonumber) | unique | sort | map(tostring)) as $order
	| (reduce $order[] as $id ({}; .[$id] = ($rNodes[$id] + {_id: $id, type: ($rNodes[$id].type // "0")}))) as $nmap
	| (reduce $nodeKeys[] as $k ($pairs; del(.[$k]))) as $gkv
	| {
		ok: true, sourceKind: "legacy", storageSchema: "1",
		globalKv: $gkv, order: $order, nodesById: $nmap,
		current: ($gkv.ssconf_basic_node // ""), failover: ($gkv.ss_failover_s4_3 // ""),
		nextId: ((($order | map(tonumber) | max // 0) + 1) | tostring)
	  }
  end
'

# Args: storeSchema (number), pkgType (string); slurpfiles: norm, cur, um.
FSS4_BAK_JQ_REPORT='
	($norm[0]) as $n
	| ($cur[0] // {}) as $ck
	| (if ($um[0] | type) == "array" then $um[0] else [] end) as $umap
	| ($n.globalKv // {}) as $g0
	| ($n.order // []) as $order
	| ($n.nodesById // {}) as $nb
	| ($order | map({key: ., value: true}) | from_entries) as $idset
	| pref_keys as $pkeys
	| ($g0 | keys) as $gk
	| ( [ $gk[] | select(
		(. | test("^fss_node_[0-9]+$")) or (. == "fss_node_order") or (. == "fss_node_next_id")
		or (. as $k | ((internal_drop | index($k)) != null)) or (. == "ss_acl_default_port")
		or (if $storeSchema == 2 then (. == "ssconf_basic_node" or . == "ss_failover_s4_3") else (. == "fss_node_current" or . == "fss_node_failover_backup") end)
	  ) ] | unique ) as $dropG
	| ( [ $gk[] | . as $k | select(((internal_drop | index($k)) != null) or ($k == "ss_acl_default_port")) ] | unique ) as $filteredKeys
	| (reduce $dropG[] as $k ($g0; del(.[$k]))) as $gClean0
	| ($gClean0 + (if (($gClean0 | has("ss_acl_default_ports")) | not) and ($g0 | has("ss_acl_default_port")) then {ss_acl_default_ports: $g0.ss_acl_default_port} else {} end)) as $gClean
	| (reduce $pkeys[] as $k ({}; .[$k] = (if $gClean[$k] == "1" then "1" else "0" end))) as $prefDefaults
	| [ $pkeys[] | select(. as $k | (($gClean | has($k)) | not)) ] as $defaultedPrefs
	| (($gClean | has("ss_basic_dns_plan")) | not) as $dnsMissing
	| ($gClean.ss_basic_dns_plan // "1") as $dnsRaw
	| (if $dnsRaw == "1" or $dnsRaw == "2" then $dnsRaw else "1" end) as $dnsSafe
	| ( ($gClean + $prefDefaults + {ss_basic_dns_plan: $dnsSafe})
	    + (reduce version_keep[] as $k ({}; if ($ck | has($k)) then .[$k] = $ck[$k] else . end))
	    + {ss_basic_enable: "0"} ) as $baseKv
	| (reduce $order[] as $id ({}; .["fss_node_\($id)"] = ($nb[$id] | tojson))) as $v2NodeKv
	| (reduce $order[] as $id ({};
		. as $acc
		| (reduce ($nb[$id] | keys[]) as $f ({}; if $f == "_id" then . else .["ssconf_basic_\($f)_\($id)"] = $nb[$id][$f] end)) as $piece
		| ($acc + $piece))) as $v1NodeKv
	| (if $storeSchema == 2 then
		$baseKv + {fss_data_schema: "2", fss_node_order: ($order | join(",")), fss_node_current: $n.current, fss_node_failover_backup: $n.failover, fss_node_next_id: $n.nextId} + $v2NodeKv
	   else
		$baseKv + {ssconf_basic_node: $n.current, ss_failover_s4_3: $n.failover} + $v1NodeKv
	   end) as $kv

	| ($gClean.ss_basic_shunt_default_node // "") as $defNode
	| ($gClean.ss_basic_shunt_default_dialer_node // "") as $dialerNode
	| ($gClean.ss_basic_proxy_ipv6_node // "") as $v6Node
	| ($gClean.ss_basic_block_webrtc_node // "") as $rtcNode
	| (($gClean.ss_basic_block_webrtc // "0") == "1" and ($gClean.ss_basic_block_webrtc_action // "reject") == "proxy") as $rtcActive
	| parse_rules($gClean.ss_basic_shunt_rules // "") as $rules
	| (if $rules == null then [] else [ $rules[]? | select(type == "object") | (.target_node_id, .dialer_node_id, .ipv6_node_id, .ipv6_dialer_node_id) | select(. != null) | tostring ] end) as $ruleTargets
	| (if $rules == null then [] else [ $rules[]? | select(type == "object" and (.enabled != false) and (((.enabled // 1) | tostring) != "0")) | (.target_node_id, .dialer_node_id, .ipv6_node_id, .ipv6_dialer_node_id) | select(. != null) | tostring ] end) as $activeRuleTargets
	| ([ $n.current, $n.failover, $defNode, $dialerNode, $v6Node, (if $rtcActive then $rtcNode else "" end) ] + $activeRuleTargets) as $rawRefs
	| ( [ $rawRefs[] | select(test("^[1-9][0-9]{0,8}$")) ] | unique ) as $activeRefs
	| ( [ $nb[] | select((._identity // "") != "") | ._identity ] | group_by(.) | map(select(length > 1)) | length ) as $dupIdentGroups
	| supported_types($pkgType) as $supTypes
	| [ $order[] | . as $id | select(($supTypes | index($nb[$id].type // "0")) == null) ] as $unsupportedIds
	| [ $unsupportedIds[] | select(. as $id | (($activeRefs | index($id)) != null)) ] as $activeUnsupportedIds

	| ( [ {field:"ss_basic_shunt_default_node", v:$defNode, kind:"fallback"},
	      {field:"ss_basic_shunt_default_dialer_node", v:$dialerNode, kind:"front"},
	      {field:"ss_basic_proxy_ipv6_node", v:$v6Node, kind:"ipv6"} ] ) as $rf
	| ( [ $rf[] | . as $r | select(binding_for($r.v; $r.kind) == "invalid") | issue("INVALID_REF_VALUE"; $r.field; "error") ] ) as $igRef1
	| ( [ $rf[] | . as $r | select((binding_for($r.v; $r.kind) == "fixed") and (($idset | has($r.v)) | not)) | issue("DANGLING_NODE_REF"; $r.field; "error") ] ) as $igRef2
	| ( [ $ruleTargets[] | . as $rt | select(($rt | test("^[1-9][0-9]{0,8}$")) and (($idset | has($rt)) | not)) ] | length ) as $ruleDangCount
	| ( [ $nb | to_entries[] | .key as $k | walk_chain($nb; (.value._dialer_proxy // ""); [$k]; 1) ] ) as $chains
	| ( [ $umap[]? | select(type == "object") ] ) as $umClean
	| ( [ $nb | to_entries[] | .key as $loc | (.value._identity // "") as $ident | select($ident != "") | $umClean[] | select(((.locator // "") | tostring) == $loc) | select(((.identity // "") != $ident)) ] | length ) as $umClash

	| (if $n.current != "" and (($idset | has($n.current)) | not) then [issue("DANGLING_CURRENT_REF"; "node_current"; "error")]
	   elif ($n.current == "" and (($order | length) > 0)) then [issue("MISSING_CURRENT_REF"; "node_current"; "error")] else [] end) as $igCur
	| (if ($n.failover != "" and (($idset | has($n.failover)) | not)) then [issue("DANGLING_FAILOVER_REF"; "node_failover_backup"; "error")] else [] end) as $igFb
	| (if ($rtcActive and $rtcNode != "" and (($rtcNode | test("^[1-9][0-9]{0,8}$")) | not)) then [issue("INVALID_REF_VALUE"; "ss_basic_block_webrtc_node"; "error")]
	   elif ($rtcActive and $rtcNode != "" and (($idset | has($rtcNode)) | not)) then [issue("DANGLING_NODE_REF"; "ss_basic_block_webrtc_node"; "error")] else [] end) as $igRtc
	| (if $rules == null then [issue("INVALID_SHUNT_RULES"; "ss_basic_shunt_rules"; "error")]
	   elif $ruleDangCount > 0 then [issue("DANGLING_RULE_REF"; "ss_basic_shunt_rules"; "error")] else [] end) as $igRules
	| (if $dupIdentGroups > 0 then [issue("IDENTITY_CONFLICT"; "nodes"; "error")] else [] end) as $igDupId
	| (if ([ $nb[] | select((._identity // "") == "") ] | length) > 0 then [issue("IDENTITY_MISSING"; "nodes"; "warning")] else [] end) as $igMissId
	| (if ([ $pkeys[] | select(. as $pk | ($gClean | has($pk)) and (($gClean[$pk] != "0") and ($gClean[$pk] != "1"))) ] | length) > 0 then [issue("INVALID_PREFERENCE_VALUE"; "preferences"; "error")] else [] end) as $igPref
	| (if ($dnsRaw != "1" and $dnsRaw != "2") then [issue("INVALID_DNS_PLAN"; "ss_basic_dns_plan"; "error")] else [] end) as $igDns
	| ( ([ $gk[] | startswith("fss_node_")] | any) or ($n.storageSchema == "2") ) as $legacyCross
	| (if ($n.sourceKind == "legacy" and $legacyCross) then [issue("CROSS_FORMAT_RESIDUAL"; "format"; "warning")]
	   elif ($n.sourceKind == "json" and ($n.storageSchema != ($storeSchema | tostring))) then [issue("CROSS_FORMAT_SCHEMA"; "storage_schema"; "warning")] else [] end) as $igCross
	| (if ([ $nb[] | (.type // "0") as $t | select((["0","1","3","4","5","6","7","8","9","10"] | index($t)) == null) ] | length) > 0 then [issue("UNSUPPORTED_PROTOCOL_TYPE"; "nodes"; "error")] else [] end) as $igType
	| (if ($pkgType == "lite" and (($unsupportedIds | length) > 0)) then [issue("FULL_ONLY_QUARANTINED"; "nodes"; (if (($activeUnsupportedIds | length) > 0) then "error" else "warning" end))] else [] end) as $igQ
	| (if (($activeUnsupportedIds | length) > 0) then [issue("FULL_ONLY_ACTIVE_REF"; "scope"; "error")] else [] end) as $igActCap
	| (if ([ $chains[] | select(. == "cycle") ] | length) > 0 then [issue("FRONT_CHAIN_CYCLE"; "dialer"; "error")] else [] end) as $igCycle
	| (if ([ $chains[] | select(. == "deep") ] | length) > 0 then [issue("FRONT_CHAIN_TOO_DEEP"; "dialer"; "error")] else [] end) as $igDeep
	| (if ($umClash > 0) then [issue("IDENTITY_CONFLICT"; "uidMap"; "error")] else [] end) as $igUidClash
	| ($igCur + $igFb + $igRef1 + $igRef2 + $igRtc + $igRules + $igDupId + $igMissId + $igPref + $igDns + $igCross + $igType + $igActCap + $igQ + $igCycle + $igDeep + $igUidClash) as $issues

	| [ $order[] | . as $id | {locator: ($id | tonumber), id: $id, type: ($nb[$id].type // "0"), hasIdentity: ((($nb[$id]._identity // "") != "")), sourceKind: (if (($nb[$id]._source // "") == "subscribe") or (($nb[$id]._profile_id // "") != "") then "subscribe" elif (($nb[$id]._source // "") == "" or ($nb[$id]._source // "") == "local" or ($nb[$id]._source // "") == "restore") then "local" else "other" end)} ] as $nodeSummaries
	| (reduce ($rules // [])[]? as $r ({}; (($r.ipv6_mode // "inherit") | tostring) as $m | .[$m] = ((.[$m] // 0) + 1))) as $ipv6ModeCounts
	| {
		kv: $kv,
		issues: $issues,
		allowed: (([ $issues[] | select(.severity == "error") ] | length) == 0),
		summary: {
			format: $n.sourceKind,
			storageSchema: $n.storageSchema,
			nodeCount: ($order | length),
			order: $order,
			nodes: $nodeSummaries,
			current: $n.current,
			failover: $n.failover,
			mode: ($gClean.ss_basic_mode // ""),
			dns: $dnsRaw,
			fallback: $defNode,
			front: $dialerNode,
			ipv6Node: $v6Node,
			references: {
				system: ref_obj($n.current; "system"),
				failover: ref_obj($n.failover; "failover"),
				fallback: ref_obj($defNode; "fallback"),
				front: ref_obj($dialerNode; "front"),
				ipv6Node: ref_obj($v6Node; "ipv6Node"),
				webrtc: {enabled: ($gClean.ss_basic_block_webrtc // "0"), action: ($gClean.ss_basic_block_webrtc_action // ""), node: ref_obj($rtcNode; "webrtc"), ipv6: ($gClean.ss_basic_block_webrtc_ipv6 // "")},
				rules: {count: (if $rules == null then 0 else ($rules | length) end), ipv6Modes: $ipv6ModeCounts}
			},
			acl: {
				matchCount: ([ $gClean | keys[] | select(test("^ss_acl_match_[0-9]+$")) ] | length),
				emptyMatchCount: ([ $gClean | to_entries[] | select(.key | test("^ss_acl_match_[0-9]+$")) | select(.value == "") ] | length),
				defaultMode: ($gClean.ss_acl_default_mode // ""),
				defaultPorts: ($gClean.ss_acl_default_ports // "")
			},
			preferences: {
				ipv4Only: {present: ($gClean | has("ss_basic_node_ipv4_only")), effective: (if $gClean.ss_basic_node_ipv4_only == "1" then "1" else "0" end)},
				optimization: (reduce opt_keys[] as $k ({}; .[$k] = {present: ($gClean | has($k)), effective: (if $gClean[$k] == "1" then "1" else "0" end)}))
			},
			capabilities: {pkgType: $pkgType, supportedTypes: ($supTypes | map(tonumber)), fullOnlyTypes: [6, 7, 9]},
			filteredKeys: $filteredKeys,
			defaultsApplied: ($defaultedPrefs + (if $dnsMissing then ["ss_basic_dns_plan"] else [] end)),
			quarantinedNodeIds: $unsupportedIds,
			losses: [ (if $n.sourceKind == "legacy" then "legacyFixedBindingOnly" else empty end), (if (($unsupportedIds | length) > 0) then "liteCapabilityIsolation" else empty end) ],
			binaryRollbackIncluded: false
		}
	}
'

# Args: mode (all|nodes|subscriptions); slurpfile s = current full store JSON.
FSS4_BAK_JQ_CLEAR='
def node_storage_id($k):
	if ($k | test("^fss_node_[0-9]+$")) then ($k | sub("^fss_node_"; ""))
	elif ($k | test("^ssconf_basic_.+_[0-9]{1,9}$")) then ($k | sub("^.*_"; ""))
	else "" end;
def safe_parse_node($v):
	if ($v | type) != "string" then {}
	else ((try ($v | fromjson) catch null) // (try ($v | @base64d | fromjson) catch null)) as $p
	| if ($p | type) == "object" then $p else {} end end;
def is_sub_node($o):
	(($o._source // "") == "subscribe") or (($o._profile_id // "") != "") or
	((($o._source // "") != "") and (($o._source // "") != "local") and (($o._source // "") != "restore")) or
	((($o._source_scope // "") != "") and (($o._source_scope // "") != "local"));
def is_active_rule($r): (($r.enabled != false) and ((($r.enabled // 1) | tostring) != "0"));
def val_in_rem($v; $rem):
	if ($v == null) or (($v | tostring) == "") then false else (($rem | index(($v | tostring))) != null) end;
def rule_ptr_clean_value($fld): if $fld == "target_node_id" then "NONE" else "" end;
def clean_one_rule($r; $rem):
	if ($r | type) != "object" then {obj:$r, labels:[]}
	else
		($r | is_active_rule(.)) as $active
		| [
			{f:"target_node_id", i:"target_node_identity", slotActive:true},
			{f:"dialer_node_id", i:"dialer_node_identity", slotActive:true},
			{f:"ipv6_node_id", i:"ipv6_node_identity", slotActive:(($r.ipv6_mode // "inherit") == "node")},
			{f:"ipv6_dialer_node_id", i:"ipv6_dialer_node_identity", slotActive:true}
		  ] as $specs
		| (reduce $specs[] as $sp ({o:$r, labels:[]};
			. as $acc
			| (($r[$sp.f] // "") | if type == "string" then . else tostring end) as $v
			| if (($v != "") and (val_in_rem($v; $rem)) and (($active | not) or ($sp.slotActive | not))) then
				{o: ($acc.o + {($sp.f): rule_ptr_clean_value($sp.f)} + (if ($r | has($sp.i)) then {($sp.i): ""} else {} end)),
				 labels: ($acc.labels + ["rule." + $sp.f])}
			  else $acc end
		  )) as $res
		| {obj: $res.o, labels: $res.labels}
	end;
def active_rule_dang($r; $rem):
	if ($r | type) != "object" or (is_active_rule($r) | not) then false
	else (val_in_rem($r.target_node_id; $rem) or val_in_rem($r.dialer_node_id; $rem)
	      or val_in_rem($r.ipv6_dialer_node_id; $rem)
	      or ((($r.ipv6_mode // "inherit") == "node") and val_in_rem($r.ipv6_node_id; $rem))) end;
	($s[0].kv // {}) as $kv
	| ([ $kv | keys[] | select(test("^fss_node_[0-9]+$")) | sub("^fss_node_"; "") | select(test("^[1-9][0-9]{0,8}$")) ]) as $v2raw
	| ([ $kv | keys[] | select(test("^ssconf_basic_.+_[0-9]{1,9}$")) | sub("^.*_"; "") | select(is_canon_id) ]) as $v1raw
	| ($v1raw + $v2raw | unique) as $allIds
	| (reduce ($kv | to_entries[]) as $e ({}; $e.key as $k |
		if ($k | test("^ssconf_basic_.+_[0-9]{1,9}$")) then
			($k | capture("^ssconf_basic_(?<f>.+)_(?<id>[0-9]{1,9})$")) as $c
			| if ($c.f | test("^[A-Za-z_][A-Za-z0-9_]{0,120}$")) then (.[$c.id][$c.f] = $e.value) else . end
		else . end)) as $v1ById
	| (reduce $allIds[] as $id ({}; . as $acc | ($acc + {($id): ((safe_parse_node($kv["fss_node_\($id)"])) + ($v1ById[$id] // {}) + {_id: $id})}))) as $nodeObjs
	| ( [ $allIds[] | select(is_sub_node($nodeObjs[.])) ] | map(tonumber) | sort | map(tostring) ) as $subIds
	| (if $mode == "subscriptions" then $subIds else $allIds end) as $removeIds
	| ($kv | keys) as $allKeys
	| (reduce $allKeys[] as $k ([]; . as $acc |
		if (if $mode == "all" then
			((($k | test("^ss_basic_version")) or ($k == "fss_node_next_id") or ($k == "fss_data_schema")) | not)
		  elif $mode == "nodes" then
			(($k | test("^fss_node_[0-9]+$")) or ($k | test("^ssconf_basic_.+_[0-9]{1,9}$")) or (["fss_node_order","fss_node_current","fss_node_failover_backup","ssconf_basic_node","ss_failover_s4_3","ss_basic_shunt_default_node","ss_basic_shunt_default_dialer_node","ss_basic_proxy_ipv6_node","ss_basic_block_webrtc_node"] | index($k) != null))
		  else
			((node_storage_id($k)) as $nid | (($nid != "") and (($removeIds | index($nid)) != null)))
		  end)
		then ($acc + [$k]) else $acc end)) as $dropKeys
	| (reduce $dropKeys[] as $k ($kv; del(.[$k]))) as $kv1

	# Rules cleanup (subscriptions mode only cleans disabled rules and inactive ipv6 slots; active slots untouched).
	| ($kv1.ss_basic_shunt_rules // "") as $rulesRaw
	| parse_rules($rulesRaw) as $rules
	| (if ($rules != null) then
		(reduce $rules[] as $r ({arr:[], labels:[]}; . as $acc |
			clean_one_rule($r; $removeIds) as $c | {arr:($acc.arr + [$c.obj]), labels:($acc.labels + $c.labels)}))
	  else {arr:[], labels:[]} end) as $cr
	| (if ($mode != "subscriptions" or $rules == null) then $rulesRaw
	   elif (($cr.labels | length) == 0) then $rulesRaw
	   elif ((($rulesRaw | try fromjson catch null) | type) == "array") then ($cr.arr | tojson)
	   else ($cr.arr | tojson | @base64)
	  end) as $rcRaw
	| (if $mode == "subscriptions" then ($cr.labels | unique) else [] end) as $rcLabels
	# Non-active WebRTC node pointer cleaned to empty and recorded (only subscriptions mode).
	| ($kv1.ss_basic_block_webrtc_node // "") as $wRaw
	| ($wRaw | if type == "string" then . else "" end) as $wVal
	| (($kv1.ss_basic_block_webrtc // "0") == "1" and ($kv1.ss_basic_block_webrtc_action // "reject") == "proxy") as $wActive
	| (($mode == "subscriptions") and ($wVal != "") and (val_in_rem($wVal; $removeIds)) and ($wActive | not)) as $cleanWebrtc
	| (if $mode == "all" then
		$kv1 + {ss_basic_enable: "0", ss_basic_dns_plan: "1", ss_basic_node_ipv4_only: "0", ss_basic_fw_batch_restore: "0", ss_basic_fp_reuse_dnsmasq: "0", ss_basic_fp_reuse_chnroute: "0", ss_basic_fp_reuse_xray: "0", ss_basic_fp_reuse_airport_dns: "0"}
	   elif $mode == "nodes" then
		$kv1 + {fss_node_order: "", fss_node_current: "", fss_node_failover_backup: "", ss_basic_shunt_default_node: "NONE", ss_basic_shunt_default_dialer_node: "", ss_basic_proxy_ipv6_node: "NONE", ss_basic_block_webrtc_node: ""}
		+ (if ($kv | has("ssconf_basic_node")) then {ssconf_basic_node: ""} else {} end)
		+ (if ($kv | has("ss_failover_s4_3")) then {ss_failover_s4_3: ""} else {} end)
	   else
		$kv1
		+ (if ($kv | has("fss_node_order")) then {fss_node_order: ([ (($kv.fss_node_order // "") | split(",") | map(select(length > 0)))[] | select(. as $oid | (($removeIds | index($oid)) == null)) ] | join(","))} else {} end)
		+ (if $cleanWebrtc then {ss_basic_block_webrtc_node: ""} else {} end)
		+ (if ($kv1 | has("ss_basic_shunt_rules")) then {ss_basic_shunt_rules: $rcRaw} else {} end)
	   end) as $kvBase
	| ($kvBase + {ss_basic_dns_plan: (if ($kvBase.ss_basic_dns_plan == "1" or $kvBase.ss_basic_dns_plan == "2") then $kvBase.ss_basic_dns_plan else "1" end)}) as $kvFinal

	# Dangling active-reference detection on resulting candidate (subscriptions mode strict; never loaded with dangling refs).
	| ( [ $nodeObjs | to_entries[] | .key as $id | select((($removeIds | index($id)) == null)) | .value ] | length ) as $remNodeCount
	| ( [ $nodeObjs | to_entries[] | .key as $id | select((($removeIds | index($id)) == null)) | .value | select(val_in_rem(._dialer_proxy; $removeIds)) ] | length ) as $dialerDangCount
	| ( [ $rules // [] | .[]? | select(active_rule_dang(.; $removeIds)) ] | length ) as $ruleDangCount
	| ($kvFinal.ss_basic_shunt_default_node // "") as $p0 | ($kvFinal.ss_basic_shunt_default_dialer_node // "") as $p1 | ($kvFinal.ss_basic_proxy_ipv6_node // "") as $p2
	| ( if $mode != "subscriptions" then {issues: [], cleared: []}
	    else
	      ([
	        ($p0 as $v | select(val_in_rem($v; $removeIds)) | issue("DANGLING_NODE_REF"; "ss_basic_shunt_default_node"; "error")),
	        ($p1 as $v | select(val_in_rem($v; $removeIds)) | issue("DANGLING_NODE_REF"; "ss_basic_shunt_default_dialer_node"; "error")),
	        ($p2 as $v | select(val_in_rem($v; $removeIds)) | issue("DANGLING_NODE_REF"; "ss_basic_proxy_ipv6_node"; "error"))
	      ]) as $igPtr
	      | ( [ ($kvFinal.fss_node_current // ""), ($kvFinal.ssconf_basic_node // "") ] | map(tostring) | any(val_in_rem(.; $removeIds)) ) as $curDang
	      | ( [ ($kvFinal.fss_node_failover_backup // ""), ($kvFinal.ss_failover_s4_3 // "") ] | map(tostring) | any(val_in_rem(.; $removeIds)) ) as $fbDang
	      | (if $curDang then [issue("DANGLING_CURRENT_REF"; "node_current"; "error")] else [] end) as $igCur
	      | (if $fbDang then [issue("DANGLING_FAILOVER_REF"; "node_failover_backup"; "error")] else [] end) as $igFb
	      | (if ($wActive and val_in_rem(($kvFinal.ss_basic_block_webrtc_node // "") | tostring; $removeIds)) then [issue("DANGLING_NODE_REF"; "ss_basic_block_webrtc_node"; "error")] else [] end) as $igW
	      | (if ($rulesRaw != "" and $rules == null) then [issue("INVALID_SHUNT_RULES"; "ss_basic_shunt_rules"; "error")] elif $ruleDangCount > 0 then [issue("DANGLING_RULE_REF"; "ss_basic_shunt_rules"; "error")] else [] end) as $igR
	      | (if $dialerDangCount > 0 then [issue("DANGLING_DIALER_REF"; "_dialer_proxy"; "error")] else [] end) as $igD
	      | { issues: ($igCur + $igFb + $igPtr + $igW + $igR + $igD),
	          cleared: (($rcLabels + (if $cleanWebrtc then ["ss_basic_block_webrtc_node"] else [] end)) | unique) }
	    end ) as $dec
	| {
		kv: $kvFinal,
		issues: $dec.issues,
		allowed: (([ $dec.issues[] | select(.severity == "error") ] | length) == 0),
		summary: {
			format: "clear",
			clearMode: $mode,
			nodeCountBefore: ($allIds | length),
			nodeCountAfter: ($remNodeCount),
			removedNodeIds: $removeIds,
			removedNodeCount: ($removeIds | length),
			clearedInactiveRefs: ($dec.cleared),
			affectedCategories: (if $mode == "all" then ["nodes","subscriptions","rules","acl","globalSettings","activeReferences"] elif $mode == "nodes" then ["nodes","activeNodeReferences"] else ["subscriptionNodes","nonActiveReferences"] end),
			retainedKeys: ($kvFinal | keys),
			resetFields: (if $mode == "all" then ["ss_basic_*","ss_acl_*","ssconf_basic_*"] else [] end),
			losses: (if $mode == "all" then ["allBusinessConfig","nodes","subscriptions","aclRules","preferences"] elif $mode == "subscriptions" then ["subscriptionNodes"] else ["clearedNodeSet"] end),
			binaryRollbackIncluded: false
		}
	}
'
FSS4_BAK_JQ_STAGE_VALID='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_upload_id: (type == "string") and test("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$") and ((contains("..")) | not);
def f($code; $p; $retry): {code:$code, path:$p, retry:$retry, writes:0, requestId:null, expected:null, observed:null};
if $dup or (length != 1) or (.[0] | type) != "object" then f("INVALID_REQUEST"; "request"; "repair")
else .[0] as $r
| if (($r | keys | sort) != ["data","kind","method","v"]) then f("INVALID_REQUEST"; "request"; "repair")
  elif ($r.v != 1) or ($r.method != "input.stage") or ($r.kind != "request") or (($r.data | type) != "object") then f("INVALID_REQUEST"; "data"; "repair")
  else $r.data as $d
  | if ((($d | keys) - ["byteCount","format","uploadId","filename"] | length) > 0) or ((["byteCount","format","uploadId"] - ($d | keys) | length) > 0) then f("INVALID_REQUEST"; "data"; "repair")
    elif ($d.uploadId | is_upload_id | not) then f("INVALID_INPUT"; "uploadId"; "repair")
    elif (($d.format | type) != "string") or ((["json","legacy","auto"] | index($d.format)) == null) then f("INVALID_INPUT"; "format"; "repair")
    elif ($d.byteCount | is_uint | not) then f("INVALID_REQUEST"; "byteCount"; "repair")
    elif (($d | has("filename")) and ((($d.filename | type) != "string") or (($d.filename | length) < 1) or (($d.filename | length) > 255) or ($d.filename | test("[/\\\\]")) or ($d.filename == ".") or ($d.filename == "..") or ($d.filename | contains("..")))) then f("INVALID_INPUT"; "filename"; "repair")
    else {__ok: {uploadId: $d.uploadId, format: $d.format, byteCount: $d.byteCount}}
    end
  end
end
'

FSS4_BAK_JQ_PREFLIGHT_VALID='
def is_id: (type == "string") and (length >= 1) and (length <= 128) and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def f($code; $p): {code:$code, path:$p, retry:"repair", writes:0, requestId:null, expected:null, observed:null};
if $dup or (length != 1) or (.[0] | type) != "object" then f("INVALID_REQUEST"; "request")
else .[0] as $r
| if (($r | keys | sort) != ["data","kind","method","v"]) or ($r.v != 1) or ($r.method != $m) or ($r.kind != "request") then f("INVALID_REQUEST"; "request")
  elif (($r.data | type) != "object") or (($r.data | keys) != ["inputHandle"]) then f("INVALID_REQUEST"; "data")
  elif (($r.data.inputHandle | is_id | not) or ($r.data.inputHandle == ".") or ($r.data.inputHandle == "..")) then f("INVALID_REQUEST"; "inputHandle")
  else {__ok: true}
  end
end
'

# Uses FSS4_EPOCH_VALID_JQ prepended by caller when invoking.
FSS4_BAK_JQ_PREVIEW_VALID='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def f($code; $p; $retry): {code:$code, path:$p, retry:$retry, writes:0, requestId:null, expected:null, observed:null};
def req_keys: ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"];
if $dupKeys or (length != 1) or (.[0] | type) != "object" then f("INVALID_REQUEST"; "request"; "preview")
else .[0] as $r
| if (($r | keys | sort) != ["data","kind","method","v"]) or ($r.v != 1) or ($r.method != "change.preview") or ($r.kind != "request") then f("INVALID_REQUEST"; "request"; "preview")
  elif (($r.data | type) != "object") or (($r.data | keys | sort) != req_keys) then f("INVALID_REQUEST"; "data"; "preview")
  else $r.data as $d
  | if (($d.scope | type) != "array") or (($d.scope | length) == 0) then f("SCOPE_DENIED"; "scope"; "preview")
    elif ($d.scope | length) > 1 then f("SCOPE_DENIED"; "scope.1"; "preview")
    elif ($d.scope[0] != "backup.restore" and $d.scope[0] != "backup.clear") then f("SCOPE_DENIED"; "scope.0"; "preview")
    elif $d.op != "apply" then f("INVALID_REQUEST"; "op"; "preview")
    elif ($d.baseRevision | is_uint | not) then f("INVALID_REQUEST"; "baseRevision"; "preview")
    elif ($d.epoch | valid_epoch | not) then f("INVALID_REQUEST"; "epoch"; "preview")
    elif (($d.inputHandle != null) and ($d.inputHandle | is_id | not)) then f("INVALID_REQUEST"; "inputHandle"; "preview")
    elif (($d.grantId != null) and ($d.grantId | is_id | not)) then f("INVALID_REQUEST"; "grantId"; "preview")
    elif $d.grantId == null then f("GRANT_REQUIRED"; "grantId"; "preview")
    elif ($d.scope[0] == "backup.restore" and $d.inputHandle == null) then f("INVALID_INPUT"; "inputHandle"; "preview")
    elif ($d.scope[0] == "backup.clear" and $d.inputHandle != null) then f("INVALID_REQUEST"; "inputHandle"; "preview")
    elif (($d.changes | type) != "array") or ([ $d.changes[]? | type == "object" and ((keys | sort) == ["after","before","field"]) and (.field | type == "string") and (.before | type == "string") and (.after | type == "string") ] | all(. == true) | not) then f("INVALID_REQUEST"; "changes"; "preview")
    elif ($d.scope[0] == "backup.restore" and (($d.changes | length) > 0)) then f("SCOPE_DENIED"; "changes.0.field"; "preview")
    elif ($d.scope[0] == "backup.clear" and (($d.changes | length) > 1 or (($d.changes | length) == 1 and $d.changes[0].field != "backup.clearMode"))) then f("SCOPE_DENIED"; "changes.0.field"; "preview")
    elif (($d.changes | length) == 1 and ((["all","nodes","subscriptions"] | index($d.changes[0].after)) == null)) then f("INVALID_INPUT"; "changes.0.after"; "preview")
    elif (($d.changes | length) == 1 and $d.changes[0].before != "none") then f("CONFLICT"; "changes.0.before"; "preview")
    else {__ok: {baseRevision: $d.baseRevision, epoch: $d.epoch, op: $d.op, scope: $d.scope, changes: $d.changes, inputHandle: $d.inputHandle, grantId: $d.grantId}}
    end
  end
end
'

fss4_backup_is_uint() {
	case "$1" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_backup_is_id() {
	local s="${1:-}"
	[ "${#s}" -ge 1 ] && [ "${#s}" -le 128 ] || return 1
	case "${s}" in
	.|..|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	return 0
}

fss4_backup_pkg_type() {
	if [ "${FSS4_TEST_MODE:-0}" != "1" ]; then printf 'full\n'; return 0; fi
	local p="${FSS4_PKG_TYPE:-${FSS4_MOCK_PKG_TYPE:-full}}"
	case "${p}" in
	lite) printf 'lite\n' ;;
	*) printf 'full\n' ;;
	esac
}

fss4_backup_detect_kind() {
	local file="$1" c
	[ -f "${file}" ] && [ -r "${file}" ] && [ ! -L "${file}" ] || return 1
	c="$(awk 'NF { sub(/^[ \t\r]+/, ""); print substr($0, 1, 1); exit }' "${file}" 2>/dev/null)" || return 1
	case "${c}" in
	\{|\[) printf 'json\n' ;;
	*) printf 'legacy\n' ;;
	esac
}

fss4_backup_parse_legacy() {
	local file="$1" out_json="$2" dir tmp_raw
	dir="${out_json%/*}"
	tmp_raw="${dir}/legacy.records"
	[ ! -L "${out_json}" ] || return 1
	if ! awk -v SQ="'" '
		BEGIN {
			for (i = 1; i < 32; i++) { if (i == 9) continue; ctl[i] = sprintf("%c", i) }
			ctl[127] = sprintf("%c", 127)
			safe_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/,+%@=-"
		}
		function has_ctl(s,   i) {
			for (i in ctl) if (index(s, ctl[i]) > 0) return 1
			return 0
		}
		function decode_token(raw,   c, n, inner, i, pos, nx, ch) {
			decoded_val = ""
			if (raw == "") { return 1 }
			c = substr(raw, 1, 1); n = length(raw)
			if (c == SQ) {
				if (n < 2 || substr(raw, n, 1) != SQ) return 0
				inner = substr(raw, 2, n - 2)
				pos = 1
				while (pos <= length(inner)) {
					if (substr(inner, pos, 4) == (SQ "\\" SQ SQ)) { decoded_val = decoded_val SQ; pos += 4 }
					else {
						ch = substr(inner, pos, 1)
						if (ch == SQ) return 0
						decoded_val = decoded_val ch; pos++
					}
				}
				if (has_ctl(decoded_val)) return 0
				return 1
			}
			if (c == "\"") {
				if (n < 2 || substr(raw, n, 1) != "\"") return 0
				inner = substr(raw, 2, n - 2); i = 1
				while (i <= length(inner)) {
					ch = substr(inner, i, 1)
					if (ch == "\\") {
						if (i == length(inner)) return 0
						nx = substr(inner, i + 1, 1)
						if (nx != "\"" && nx != "\\") return 0
						decoded_val = decoded_val nx; i += 2
					} else {
						if (ch == "\"" || ch == "$" || ch == "`") return 0
						decoded_val = decoded_val ch; i++
					}
				}
				return 1
			}
			for (i = 1; i <= n; i++) if (index(safe_chars, substr(raw, i, 1)) == 0) return 0
			decoded_val = raw; return 1
		}
		{
			line = $0
			sub(/\r$/, "", line)
			if (has_ctl(line)) exit 10
			sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
			if (line == "" || substr(line, 1, 1) == "#" || line == "source /koolshare/scripts/base.sh") next
			if (line !~ /^dbus[ \t]+set[ \t]+/) exit 10
			rest = line
			sub(/^dbus[ \t]+set[ \t]+/, "", rest)
			eq = index(rest, "=")
			if (eq <= 1) exit 10
			key = substr(rest, 1, eq - 1)
			profile_key = (key ~ /^ss_subprof_[A-Za-z0-9_.-]+$/ && length(key) <= 75 && key !~ /_state$/)
			if ((!profile_key && key !~ /^(ss|ssconf|fss)_[A-Za-z0-9_]+$/) || length(key) > 128) exit 10
			if (seen[key]++) exit 11
			val = substr(rest, eq + 1)
			sub(/[ \t]+$/, "", val)
			if (!decode_token(val)) exit 10
			printf "%s\037%s\n", key, decoded_val
			count++
		}
		END { if (count == 0) exit 10 }
	' "${file}" > "${tmp_raw}" 2>/dev/null; then
		rm -f "${tmp_raw}" "${out_json}" 2>/dev/null || true
		return 1
	fi
	"${FSS4_BACKUP_JQ}" -Rn '[inputs | split("\u001f") | {key: .[0], value: .[1]}] | from_entries' \
		"${tmp_raw}" > "${out_json}" 2>/dev/null || { rm -f "${tmp_raw}" "${out_json}"; return 1; }
	rm -f "${tmp_raw}" 2>/dev/null || true
	"${FSS4_BACKUP_JQ}" -e 'type == "object" and (length > 0)' "${out_json}" >/dev/null 2>&1
}

# Inspect backup into private work_dir (0700). Semantic issues -> allowed=false but rc 0.
# Returns rc 1 on syntax/format failure (FSS4_BACKUP_FAULT_PATH set), rc 2 on tool/store read failure.
fss4_backup_inspect() {
	local payload_file="$1" work="$2" jq_bin sha_bin store_file pkg_type store_schema kind max_bytes max_nodes actual_bytes
	mkdir -p "${work}" 2>/dev/null || { FSS4_BACKUP_FAULT_PATH="work"; return 1; }
	chmod 700 "${work}" 2>/dev/null || true
	jq_bin="${FSS4_BACKUP_JQ:-$(fss4_pick_jq 2>/dev/null)}"
	sha_bin="${FSS4_BACKUP_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	if [ -z "${jq_bin}" ] || [ ! -x "${jq_bin}" ] || [ -z "${sha_bin}" ]; then
		FSS4_BACKUP_FAULT_PATH="jq"
		return 2
	fi
	FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA

	[ -f "${payload_file}" ] && [ -r "${payload_file}" ] && [ ! -L "${payload_file}" ] || { FSS4_BACKUP_FAULT_PATH="uploadId"; return 1; }
	actual_bytes="$(fss4_stat_size "${payload_file}")" || { FSS4_BACKUP_FAULT_PATH="byteCount"; return 1; }
	fss4_backup_is_uint "${actual_bytes}" || { FSS4_BACKUP_FAULT_PATH="byteCount"; return 1; }
	max_bytes="$([ "${FSS4_TEST_MODE:-0}" = "1" ] && printf '%s' "${FSS4_MAX_INPUT_BYTES:-16777216}" || printf '16777216')"
	fss4_backup_is_uint "${max_bytes}" || max_bytes=16777216
	if [ "${actual_bytes}" -le 0 ] || [ "${actual_bytes}" -gt "${max_bytes}" ]; then
		FSS4_BACKUP_FAULT_PATH="byteCount"
		return 1
	fi

	store_file="${FSS4_MOCK_STORE_FILE:-}"
	if [ -z "${store_file}" ] || [ ! -f "${store_file}" ] || [ -L "${store_file}" ]; then
		FSS4_BACKUP_FAULT_PATH="mockStore"
		return 2
	fi
	store_schema="$("${jq_bin}" -er 'select(.schema == 1 or .schema == 2) | .schema' "${store_file}" 2>/dev/null)" || { FSS4_BACKUP_FAULT_PATH="mockStore"; return 2; }
	"${jq_bin}" -c '.kv | select(type == "object")' "${store_file}" > "${work}/cur_kv.json" 2>/dev/null || { FSS4_BACKUP_FAULT_PATH="mockStore"; return 2; }
	chmod 600 "${work}/cur_kv.json" 2>/dev/null || true
	pkg_type="$(fss4_backup_pkg_type)"
	max_nodes="$([ "${FSS4_TEST_MODE:-0}" = "1" ] && printf '%s' "${FSS4_MAX_NODES:-512}" || printf '512')"
	fss4_backup_is_uint "${max_nodes}" || max_nodes=512

	if [ -n "${FSS4_METADATA_FILE:-}" ] && [ -f "${FSS4_METADATA_FILE}" ] && [ ! -L "${FSS4_METADATA_FILE}" ]; then
		"${jq_bin}" -c 'if type == "object" and (.uidMap | type == "array") then .uidMap else [] end' "${FSS4_METADATA_FILE}" > "${work}/uidmap.json" 2>/dev/null || printf '[]\n' > "${work}/uidmap.json"
	else
		printf '[]\n' > "${work}/uidmap.json"
	fi

	kind="$(fss4_backup_detect_kind "${payload_file}")" || { FSS4_BACKUP_FAULT_PATH="format"; return 1; }
	if [ "${kind}" = "json" ]; then
		local dup
		dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${payload_file}" 2>/dev/null)" || dup="error"
		if [ "${dup}" != "false" ]; then
			FSS4_BACKUP_FAULT_PATH="format"
			return 1
		fi
		"${jq_bin}" -s -c --argjson maxNodes "${max_nodes}" "${FSS4_BAK_JQ_COMMON}${FSS4_BAK_JQ_NORM_JSON}" \
			"${payload_file}" > "${work}/norm_check.json" 2>/dev/null || { FSS4_BACKUP_FAULT_PATH="format"; return 1; }
	else
		local legacy_kv="${work}/legacy_kv.json"
		if ! fss4_backup_parse_legacy "${payload_file}" "${legacy_kv}"; then
			FSS4_BACKUP_FAULT_PATH="format"
			return 1
		fi
		"${jq_bin}" -c "${FSS4_BAK_JQ_COMMON}${FSS4_BAK_JQ_NORM_LEGACY}" "${legacy_kv}" > "${work}/norm_check.json" 2>/dev/null || { FSS4_BACKUP_FAULT_PATH="nodes"; return 1; }
	fi

	if ! "${jq_bin}" -e '.ok == true' "${work}/norm_check.json" >/dev/null 2>&1; then
		FSS4_BACKUP_FAULT_PATH="$("${jq_bin}" -r '.path // "format"' "${work}/norm_check.json" 2>/dev/null)"
		case "${FSS4_BACKUP_FAULT_PATH}" in
		format|global|nodes|node_order|node_current|node_next_id|storage_schema) ;;
		*) FSS4_BACKUP_FAULT_PATH="format" ;;
		esac
		return 1
	fi
	"${jq_bin}" -c '.' "${work}/norm_check.json" > "${work}/norm.json" 2>/dev/null || return 1
	rm -f "${work}/norm_check.json" 2>/dev/null || true

	"${jq_bin}" -cn --slurpfile norm "${work}/norm.json" --slurpfile cur "${work}/cur_kv.json" \
		--slurpfile um "${work}/uidmap.json" --argjson storeSchema "${store_schema}" --arg pkgType "${pkg_type}" \
		"${FSS4_BAK_JQ_COMMON}${FSS4_BAK_JQ_REPORT}" > "${work}/report_all.json" 2>/dev/null || { FSS4_BACKUP_FAULT_PATH="format"; return 1; }

	# Old program / dependencies recoverability folded into preflight summary and issues.
	fss4_backup_old_program_state "${work}/old_program.json" || { FSS4_BACKUP_FAULT_PATH="mockStore"; return 2; }
	"${jq_bin}" -cn --slurpfile r "${work}/report_all.json" --slurpfile op "${work}/old_program.json" '
		($r[0]) as $r0 | ($op[0]) as $o |
		$r0 | .summary.oldProgram = {oldBinaryRecoverable: $o.oldBinaryRecoverable, oldDependencies: $o.oldDependencies}
		| if $o.ok == false then
			.issues = ((.issues // []) + [{code:"OLD_PROGRAM_UNAVAILABLE", path:"recovery", severity:"error"}])
			| .allowed = false
		  else . end
	' > "${work}/report_all.merged.json" 2>/dev/null && mv -f "${work}/report_all.merged.json" "${work}/report_all.json" || return 1
	"${jq_bin}" -c '.kv' "${work}/report_all.json" > "${work}/candidate_kv.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.summary' "${work}/report_all.json" > "${work}/summary.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.issues' "${work}/report_all.json" > "${work}/issues.json" 2>/dev/null || return 1
	"${jq_bin}" -e '[ .[] | type == "string" ] | all' "${work}/candidate_kv.json" >/dev/null 2>&1 || { FSS4_BACKUP_FAULT_PATH="format"; return 1; }
	chmod 600 "${work}/norm.json" "${work}/report_all.json" "${work}/candidate_kv.json" 2>/dev/null || true
	"${jq_bin}" -cS '.' "${work}/candidate_kv.json" | fss4_sha256_stdin "${sha_bin}" > "${work}/candidate_digest.txt" || return 1

	local file_digest allowed state
	file_digest="$(fss4_sha256_stdin "${sha_bin}" < "${payload_file}")" || { FSS4_BACKUP_FAULT_PATH="format"; return 2; }
	allowed="$("${jq_bin}" -r '.allowed' "${work}/report_all.json")"
	state="$("${jq_bin}" -r 'if .allowed then (if ([.issues[] | select(.severity == "warning")] | length) > 0 then "needs_review" else "ready" end) else "invalid" end' "${work}/report_all.json")"
	"${jq_bin}" -cn --arg fmt "${kind}" --argjson bc "${actual_bytes}" --arg fd "${file_digest}" --arg st "${state}" --argjson al "${allowed}" \
		'{format:$fmt, byteCount:$bc, fileDigest:$fd, state:$st, allowed:$al}' > "${work}/meta.json" 2>/dev/null || return 1
	chmod 600 "${work}/meta.json" "${work}/candidate_digest.txt" 2>/dev/null || true
	return 0
}

fss4_backup_copy_exact() {
	local target="$1" src="$2" dir tmp
	dir="${target%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	tmp="$(fss4_mktemp_file "${dir}" ".tmp")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null || ! cat "${src}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${tmp}" >/dev/null 2>&1 || ! mv -f "${tmp}" "${target}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	sync "${dir}" >/dev/null 2>&1
}

fss4_backup_handle_key() {
	local h="$1"
	case "${h}" in
	F[0-9a-f]*) ;;
	*) printf '%s' "${h}" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}"; return $? ;;
	esac
	if [ "${#h}" -eq 65 ]; then
		case "${h#F}" in *[!0-9a-f]*) ;; *) printf '%s\n' "${h#F}"; return 0 ;; esac
	fi
	printf '%s' "${h}" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}"
}

fss4_backup_check_space() {
	local txn="$1" need_bytes="$2" avail="" sp_dir="${1:-}"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_FAULT:-}" = "low_space" ]; then
		return 1
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && fss4_backup_is_uint "${FSS4_FREE_BYTES:-}"; then
		avail="${FSS4_FREE_BYTES}"
	elif [ "${FSS4_TEST_MODE:-0}" = "1" ] && fss4_backup_is_uint "${FSS4_MOCK_FREE_BYTES:-}"; then
		avail="${FSS4_MOCK_FREE_BYTES}"
	else
		if [ -z "${sp_dir}" ] || [ ! -d "${sp_dir}" ]; then
			sp_dir="${sp_dir%/*}"
			[ -n "${sp_dir}" ] && [ -d "${sp_dir}" ] || sp_dir="${TMPDIR:-/tmp}"
		fi
		avail="$(df -Pk "${sp_dir}" 2>/dev/null | awk 'NR == 2 { a = $4 } END { if (a ~ /^[0-9]+$/) print a * 1024; else exit 1 }' 2>/dev/null)" || avail=""
	fi
	fss4_backup_is_uint "${avail}" || return 1
	[ "${avail}" -ge "${need_bytes}" ]
}

fss4_backup_budget_for() {
	local input_bytes="$1" store_size="$2"
	fss4_backup_is_uint "${input_bytes}" && fss4_backup_is_uint "${store_size}" || return 1
	printf '%s\n' $((input_bytes * 3 + store_size * 3 + 65536))
}

fss4_backup_fault_data() {
	local out="$1" code="$2" path="$3" retry="$4" exp="${5:-}" obs="${6:-}"
	mkdir -p "${out%/*}" 2>/dev/null || return 1
	"${FSS4_BACKUP_JQ}" -cn --arg c "${code}" --arg p "${path}" --arg r "${retry}" --arg e "${exp}" --arg o "${obs}" \
		'{code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:(if $e == "" then null else $e end), observed:(if $o == "" then null else $o end)}' > "${out}" 2>/dev/null
}

fss4_backup_verify_grant() {
	local scope="$1" grant_hash="$2"
	case "${grant_hash}" in ""|*[!0-9a-f]*) return 1 ;; esac
	[ "${#grant_hash}" -eq 64 ] || return 1
	local gf="${FSS4_GRANT_FILE:-}" gf_mode ghash
	[ -n "${gf}" ] || return 0
	[ -f "${gf}" ] && [ ! -L "${gf}" ] || return 1
	gf_mode="$(fss4_txn_stat_mode "${gf}" 2>/dev/null)" || return 1
	case "${gf_mode}" in 600|400|200|100) ;; *) return 1 ;; esac
	local gval
	gval="$("${FSS4_BACKUP_JQ}" -r --arg s "${scope}" '
		select(type == "object" and (.grantId | type == "string")) |
		if ((.scope | type) == "string" and .scope == $s) or ((.scopes | type) == "array" and (.scopes | index($s) != null)) then .grantId else empty end
	' "${gf}" 2>/dev/null)" || return 1
	[ -n "${gval}" ] || return 1
	ghash="$(printf '%s' "${gval}" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}")" || return 1
	[ -n "${ghash}" ] && [ "${ghash}" = "${grant_hash}" ]
}

# Quiet input record verification. On failure writes fault data to $5 and returns 1.
# Args: rec_file data_file hkey work fault_out
fss4_backup_verify_input_quiet() {
	local rec_file="$1" data_file="$2" hkey="$3" work="$4" fault_out="$5"
	local jq_bin="$FSS4_BACKUP_JQ" rec_hk rec_op operator consumed_by rec_fd pf live_fd now_ep created_ep exp_ep rec_boot cur_boot
	[ -f "${rec_file}" ] && [ ! -L "${rec_file}" ] || { fss4_backup_fault_data "${fault_out}" "INPUT_UNAVAILABLE" "inputHandle" "preview"; return 1; }
	rec_hk="$("${jq_bin}" -r '.handleHash // ""' "${rec_file}" 2>/dev/null)"
	if [ "${rec_hk}" != "${hkey}" ] || ! "${jq_bin}" -e '.kind == "fss4-input-record"' "${rec_file}" >/dev/null 2>&1; then
		fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1
	fi
	operator="$(fss4_txn_get_operator 2>/dev/null)" || { fss4_backup_fault_data "${fault_out}" "FORBIDDEN" "operator" "repair"; return 1; }
	rec_op="$("${jq_bin}" -r '.operatorId // ""' "${rec_file}" 2>/dev/null)"
	[ "${rec_op}" = "${operator}" ] || { fss4_backup_fault_data "${fault_out}" "FORBIDDEN" "inputHandle" "repair"; return 1; }
	consumed_by="$("${jq_bin}" -r 'if .consumedBy == null then "" else (.consumedBy | tostring) end' "${rec_file}" 2>/dev/null)"
	if [ -n "${consumed_by}" ]; then
		fss4_backup_fault_data "${fault_out}" "INPUT_USED" "inputHandle" "preview"; return 1
	fi
	rec_fd="$("${jq_bin}" -r '.fileDigest // ""' "${rec_file}" 2>/dev/null)"
	pf="$("${jq_bin}" -r '.payloadFile // ""' "${rec_file}" 2>/dev/null)"
	if [ "${pf}" != "${hkey}.data" ] || [ -L "${data_file}" ] || [ ! -f "${data_file}" ] || fss4_txn_path_has_symlink "${data_file}"; then
		fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1
	fi
	live_fd="$(fss4_sha256_stdin "${FSS4_BACKUP_SHA}" < "${data_file}")" || live_fd=""
	if [ -z "${live_fd}" ] || [ "${live_fd}" != "${rec_fd}" ]; then
		fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1
	fi
	if fss4_has_fn fss4_exec_now_epoch; then now_ep="$(fss4_exec_now_epoch)"; else now_ep=""; fi
	created_ep="$("${jq_bin}" -r '.createdAtEpoch // 0' "${rec_file}" 2>/dev/null)"
	exp_ep="$("${jq_bin}" -r '.expiresAtEpoch // 0' "${rec_file}" 2>/dev/null)"
	if [ -n "${now_ep}" ] && [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ]; then
		if ! fss4_backup_is_uint "${created_ep}" || ! fss4_backup_is_uint "${exp_ep}" || \
		   [ "${now_ep}" -lt "${created_ep}" ] || [ "${now_ep}" -ge "${exp_ep}" ]; then
			fss4_backup_fault_data "${fault_out}" "EXPIRED" "inputHandle" "preview"; return 1
		fi
	fi
	if ! fss4_txn_load_evidence "${work}/store_ev"; then
		fss4_backup_fault_data "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"; return 1
	fi
	rec_boot="$("${jq_bin}" -r '.bootId // ""' "${rec_file}")"
	cur_boot="$("${jq_bin}" -r '.epoch.bootId' "${work}/store_ev/evidence.json")"
	if [ "${rec_boot}" != "${cur_boot}" ]; then
		fss4_backup_fault_data "${fault_out}" "CONFLICT" "bootId" "preview"; return 1
	fi
	if ! fss4_backup_inspect "${data_file}" "${work}/inspect"; then
		fss4_backup_fault_data "${fault_out}" "INVALID_INPUT" "inputHandle" "repair"; return 1
	fi
	return 0
}

fss4_backup_check_input_handle_common() {
	local method="$1" rec_file="$2" data_file="$3" hkey="$4" work="$5"
	local fault_file="${work}/input_fault.json"
	mkdir -p "${work}" 2>/dev/null || return 1
	if fss4_backup_verify_input_quiet "${rec_file}" "${data_file}" "${hkey}" "${work}" "${fault_file}"; then
		return 0
	fi
	fss4_exec_emit_fault_file "${method}" "${fault_file}"
	return 1
}

# Mock old binary recoverability / dependency availability. Output {oldBinaryRecoverable, oldDependencies, ok} booleans.
# Sources (precedence low->high): scopeState fields, TEST_MODE=1 fixture file/JSON env, TEST_MODE=1 explicit env booleans.
fss4_backup_old_program_state() {
	local out="$1" jq_bin="$FSS4_BACKUP_JQ" work d tmp_ss
	d="$(fss4_mktemp_dir "fss4-op")" || return 1
	chmod 700 "${d}" 2>/dev/null || true
	tmp_ss="${d}/ss.json"
	printf '{}' > "${d}/base.json"
	if fss4_exec_read_raw_scope_state "${tmp_ss}" 2>/dev/null; then
		"${jq_bin}" -c '
			{
			  oldBinaryRecoverable: (if has("oldBinaryRecoverable") then .oldBinaryRecoverable elif (.oldProgram | type == "object") and (.oldProgram | has("oldBinaryRecoverable")) then .oldProgram.oldBinaryRecoverable else true end),
			  oldDependencies: (if has("oldDependencies") then .oldDependencies elif (.oldProgram | type == "object") and (.oldProgram | has("oldDependencies")) then .oldProgram.oldDependencies else true end)
			}
		' "${tmp_ss}" > "${d}/merged.json" 2>/dev/null || printf '{"oldBinaryRecoverable":true,"oldDependencies":true}\n' > "${d}/merged.json"
	else
		cp "${d}/base.json" "${d}/merged.json"
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		local jfile="${FSS4_OLD_PROGRAM_FILE:-${FSS4_MOCK_OLD_PROGRAM_FILE:-}}" jstr="${FSS4_OLD_PROGRAM_JSON:-}"
		if [ -n "${jfile}" ] && [ -f "${jfile}" ] && [ ! -L "${jfile}" ]; then
			"${jq_bin}" -s -c 'if length == 1 and (.[0] | type == "object") then .[0] else empty end' "${jfile}" > "${d}/jfile.norm.json" 2>/dev/null
			if [ -s "${d}/jfile.norm.json" ]; then
				"${jq_bin}" -c --slurpfile j "${d}/jfile.norm.json" '. + ($j[0] | {oldBinaryRecoverable, oldDependencies} | with_entries(select(.value != null)))' "${d}/merged.json" > "${d}/merged2.json" 2>/dev/null && mv -f "${d}/merged2.json" "${d}/merged.json"
			fi
		fi
		if [ -n "${jstr}" ] && printf '%s' "${jstr}" | "${jq_bin}" -e 'type == "object"' >/dev/null 2>&1; then
			printf '%s' "${jstr}" | "${jq_bin}" -c '{oldBinaryRecoverable, oldDependencies} | with_entries(select(.value != null))' > "${d}/jstr.json" 2>/dev/null
			"${jq_bin}" -cn --slurpfile m "${d}/merged.json" --slurpfile j "${d}/jstr.json" '$m[0] + $j[0]' > "${d}/merged4.json" 2>/dev/null && mv -f "${d}/merged4.json" "${d}/merged.json"
		fi
		if [ -n "${FSS4_OLD_BINARY_RECOVERABLE:-}" ]; then
			local vb="false"
			case "${FSS4_OLD_BINARY_RECOVERABLE}" in 1|true|TRUE) vb="true" ;; esac
			"${jq_bin}" -c --argjson v "${vb}" '.oldBinaryRecoverable = $v' "${d}/merged.json" > "${d}/m5.json" && mv -f "${d}/m5.json" "${d}/merged.json"
		fi
		if [ -n "${FSS4_OLD_DEPENDENCIES:-}" ]; then
			local vd="false"
			case "${FSS4_OLD_DEPENDENCIES}" in 1|true|TRUE) vd="true" ;; esac
			"${jq_bin}" -c --argjson v "${vd}" '.oldDependencies = $v' "${d}/merged.json" > "${d}/m6.json" && mv -f "${d}/m6.json" "${d}/merged.json"
		fi
	fi
	"${jq_bin}" -cn --slurpfile m "${d}/merged.json" '
		def as_bool($v):
			if $v == true or $v == "true" or $v == "1" or $v == 1 then true
			elif ($v | type) == "array" then (($v | length) == 0)
			else false end;
		($m[0] // {}) as $mm |
		{ oldBinaryRecoverable: as_bool($mm.oldBinaryRecoverable),
		  oldDependencies: as_bool($mm.oldDependencies) }
		| . + {ok: ((.oldBinaryRecoverable and .oldDependencies))}
	' > "${out}" 2>/dev/null
	local rc=$?
	rm -rf "${d}" 2>/dev/null || true
	return "${rc}"
}

fss4_backup_clear_build() {
	local clear_mode="$1" work="$2" jq_bin="$FSS4_BACKUP_JQ"
	case "${clear_mode}" in all|nodes|subscriptions) ;; *) return 1 ;; esac
	mkdir -p "${work}" 2>/dev/null || return 1
	chmod 700 "${work}" 2>/dev/null || true
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/cur_store_full.json" 2>/dev/null || return 1
	chmod 600 "${work}/cur_store_full.json"
	"${jq_bin}" -cn --arg mode "${clear_mode}" --slurpfile s "${work}/cur_store_full.json" \
		"${FSS4_BAK_JQ_COMMON}${FSS4_BAK_JQ_CLEAR}" > "${work}/clear_all.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.kv' "${work}/clear_all.json" > "${work}/candidate_kv.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.summary' "${work}/clear_all.json" > "${work}/summary.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.issues' "${work}/clear_all.json" > "${work}/issues.json" 2>/dev/null || return 1
	"${jq_bin}" -e '[.[] | type == "string"] | all' "${work}/candidate_kv.json" >/dev/null 2>&1 || return 1
	"${jq_bin}" -cS '.' "${work}/candidate_kv.json" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}" > "${work}/candidate_digest.txt"
	[ -s "${work}/candidate_digest.txt" ]
}

fss4_backup_input_stage() (
	umask 077
	local method="input.stage" jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA

	local txn="${FSS4_TXN_DIR:-}" work
	if [ -z "${txn}" ] || ! fss4_txn_check_dir_path "${txn}" "1" || ! fss4_txn_init_dirs "${txn}" || ! fss4_exec_ensure_subdir "${txn}/inputs"; then
		fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	work="$(fss4_mktemp_dir "fss4-bak-s")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	"${jq_bin}" -s --argjson dup "$([ "${dup}" = "false" ] && printf 'false' || printf 'true')" "${FSS4_BAK_JQ_STAGE_VALID}" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null || {
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""
		return 0
	}
	if ! "${jq_bin}" -e 'has("__ok")' "${work}/valid.json" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/valid.json")" "$("${jq_bin}" -r '.path' "${work}/valid.json")" "$("${jq_bin}" -r '.retry' "${work}/valid.json")" "0" "" "" ""
		return 0
	fi
	"${jq_bin}" -c '.__ok' "${work}/valid.json" > "${work}/data.json" 2>/dev/null

	local operator upload_id req_bytes src udir map_file map_path actual_bytes
	if ! operator="$(fss4_txn_get_operator)"; then
		fss4_exec_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "" "" ""
		return 0
	fi
	upload_id="$("${jq_bin}" -r '.uploadId' "${work}/data.json")"
	req_bytes="$("${jq_bin}" -r '.byteCount' "${work}/data.json")"

	map_file="${FSS4_UPLOAD_MAP_FILE:-}"
	if [ -n "${map_file}" ]; then
		[ -f "${map_file}" ] && [ ! -L "${map_file}" ] || { fss4_exec_emit_fault "${method}" "INVALID_INPUT" "uploadId" "repair" "0" "" "" ""; return 0; }
		map_path="$("${jq_bin}" -er --arg u "${upload_id}" 'select(type == "object") | .[$u] | select(type == "string" and startswith("/") and (contains("..") | not))' "${map_file}" 2>/dev/null)" || map_path=""
		src="${map_path}"
	else
		udir="${FSS4_UPLOAD_DIR:-${FSS4_UPLOAD_STAGE_DIR:-${txn}/inbox}}"
		case "${udir}" in /*) ;; *) fss4_exec_emit_fault "${method}" "INVALID_INPUT" "uploadId" "repair" "0" "" "" ""; return 0 ;; esac
		case "${udir}" in */../*|*/..|../*) fss4_exec_emit_fault "${method}" "INVALID_INPUT" "uploadId" "repair" "0" "" "" ""; return 0 ;; esac
		src="${udir%/}/${upload_id}"
	fi
	case "${src}" in /*) ;; *) fss4_exec_emit_fault "${method}" "INVALID_INPUT" "uploadId" "repair" "0" "" "" ""; return 0 ;; esac
	if [ -z "${src}" ] || [ ! -f "${src}" ] || [ ! -r "${src}" ] || [ -L "${src}" ] || fss4_txn_path_has_symlink "${src}"; then
		fss4_exec_emit_fault "${method}" "INVALID_INPUT" "uploadId" "repair" "0" "" "" ""
		return 0
	fi
	actual_bytes="$(fss4_stat_size "${src}")" || actual_bytes=""
	if [ "${actual_bytes}" != "${req_bytes}" ]; then
		fss4_exec_emit_fault "${method}" "INVALID_INPUT" "byteCount" "repair" "0" "" "" ""
		return 0
	fi

	local store_sz budget boot_id
	if ! fss4_txn_load_evidence "${work}/ev0"; then
		fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "mockStore" "repair" "0" "" "" ""
		return 0
	fi
	boot_id="$("${jq_bin}" -r '.epoch.bootId' "${work}/ev0/evidence.json")"
	store_sz="$(fss4_stat_size "${FSS4_MOCK_STORE_FILE}")" || store_sz=0
	budget="$(fss4_backup_budget_for "${actual_bytes}" "${store_sz}")" || budget=1048576
	if ! fss4_backup_check_space "${txn}" "${budget}"; then
		fss4_exec_emit_fault "${method}" "NO_SPACE" "space" "repair" "0" "" "" ""
		return 0
	fi

	if ! fss4_backup_inspect "${src}" "${work}/inspect"; then
		case "${FSS4_BACKUP_FAULT_PATH:-format}" in
		mockStore|jq) fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "mockStore" "repair" "0" "" "" "" ;;
		*) fss4_exec_emit_fault "${method}" "INVALID_INPUT" "${FSS4_BACKUP_FAULT_PATH:-format}" "repair" "0" "" "" "" ;;
		esac
		return 0
	fi
	local detected_fmt file_digest in_handle hkey now_ep created_ep expires_iso exp_val stage_nonce
	detected_fmt="$("${jq_bin}" -r '.format' "${work}/inspect/meta.json")"
	file_digest="$("${jq_bin}" -r '.fileDigest' "${work}/inspect/meta.json")"
	if fss4_has_fn fss4_exec_now_epoch; then now_ep="$(fss4_exec_now_epoch)"; else now_ep=""; fi
	created_ep="${now_ep:-0}"
	exp_val="null"
	expires_iso=""
	if [ -n "${now_ep}" ] && [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ]; then
		exp_val=$((now_ep + 300))
		expires_iso="$(fss4_epoch_plus_300_iso "${now_ep}" 2>/dev/null)" || expires_iso=""
	fi
	local hkey_ctr=0
	hkey="$(printf '%s' "${operator}:${boot_id}:${upload_id}:${file_digest}:${now_ep}" | fss4_sha256_stdin "${sha_bin}")"
	while [ -e "${txn}/inputs/${hkey}.json" ] || [ -e "${txn}/inputs/${hkey}.data" ]; do
		if [ -f "${txn}/inputs/${hkey}.json" ] && [ ! -L "${txn}/inputs/${hkey}.json" ] && \
		   [ -f "${txn}/inputs/${hkey}.data" ] && [ ! -L "${txn}/inputs/${hkey}.data" ] && \
		   "${jq_bin}" -e --arg opid "${operator}" --arg fd "${file_digest}" --arg boot "${boot_id}" \
		   '.operatorId == $opid and .fileDigest == $fd and .bootId == $boot and .consumedBy == null' \
		   "${txn}/inputs/${hkey}.json" >/dev/null 2>&1; then
			break
		fi
		hkey_ctr=$((hkey_ctr + 1))
		hkey="$(printf '%s' "${operator}:${boot_id}:${upload_id}:${file_digest}:${now_ep}:${hkey_ctr}" | fss4_sha256_stdin "${sha_bin}")"
	done
	in_handle="F${hkey}"

	"${jq_bin}" -cn --arg hk "${hkey}" --arg opid "${operator}" --arg fd "${file_digest}" --arg fmt "${detected_fmt}" \
		--argjson bc "${actual_bytes}" --argjson cr "${created_ep}" --argjson exp "${exp_val}" --arg boot "${boot_id}" --arg pf "${hkey}.data" '
		{schema:1, kind:"fss4-input-record", handleHash:$hk, operatorId:$opid, fileDigest:$fd, format:$fmt,
		 byteCount:$bc, createdAtEpoch:$cr, expiresAtEpoch:$exp, bootId:$boot, payloadFile:$pf, consumedBy:null}
	' > "${work}/input_rec.json" 2>/dev/null || { fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "inputRecord" "repair" "0" "" "" ""; return 0; }

	if ! fss4_backup_copy_exact "${txn}/inputs/${hkey}.data" "${src}" || ! fss4_txn_atomic_copy_json "${txn}/inputs/${hkey}.json" "${work}/input_rec.json"; then
		rm -f "${txn}/inputs/${hkey}.data" 2>/dev/null || true
		fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "inputRecord" "repair" "0" "" "" ""
		return 0
	fi
	if [ "$(fss4_sha256_stdin "${sha_bin}" < "${txn}/inputs/${hkey}.data")" != "${file_digest}" ]; then
		rm -f "${txn}/inputs/${hkey}.data" "${txn}/inputs/${hkey}.json" 2>/dev/null || true
		fss4_exec_emit_fault "${method}" "INPUT_CHANGED" "uploadId" "repair" "0" "" "" ""
		return 0
	fi

	"${jq_bin}" -cn --arg hk "${hkey}" --arg fd "${file_digest}" --arg fmt "${detected_fmt}" --argjson bc "${actual_bytes}" --arg ex "${expires_iso}" \
		'{v:1, method:"input.stage", kind:"response", data:{inputHandle:("F" + $hk), fileDigest:$fd, format:$fmt, byteCount:$bc, expiresAt:(if $ex == "" then null else $ex end)}}'
	return 0
)

fss4_backup_preflight() (
	umask 077
	local method="${1:-input.preflight}" jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA

	local txn="${FSS4_TXN_DIR:-}" work
	if [ -z "${txn}" ] || [ ! -d "${txn}" ]; then
		fss4_exec_emit_fault "${method}" "INPUT_UNAVAILABLE" "inputHandle" "query" "0" "" "" ""
		return 0
	fi
	work="$(fss4_mktemp_dir "fss4-bak-p")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	if ! "${jq_bin}" -s --arg m "${method}" --argjson dup "$([ "${dup}" = "false" ] && printf 'false' || printf 'true')" "${FSS4_BAK_JQ_PREFLIGHT_VALID}" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""
		return 0
	fi
	if ! "${jq_bin}" -e 'has("__ok")' "${work}/valid.json" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/valid.json")" "$("${jq_bin}" -r '.path' "${work}/valid.json")" "repair" "0" "" "" ""
		return 0
	fi

	local ih hkey rec_file data_file
	ih="$("${jq_bin}" -r '.data.inputHandle' "${work}/req.raw" 2>/dev/null)"
	if ! fss4_backup_is_id "${ih}"; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "inputHandle" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_txn_check_dir_path "${txn}" "0"; then
		fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	hkey="$(fss4_backup_handle_key "${ih}")" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	rec_file="${txn}/inputs/${hkey}.json"
	data_file="${txn}/inputs/${hkey}.data"
	if [ ! -d "${txn}/inputs" ] || [ -L "${txn}/inputs" ]; then
		fss4_exec_emit_fault "${method}" "INPUT_UNAVAILABLE" "inputHandle" "repair" "0" "" "" ""
		return 0
	fi

	local pkg_type
	if ! fss4_backup_check_input_handle_common "${method}" "${rec_file}" "${data_file}" "${hkey}" "${work}"; then
		return 0
	fi
	pkg_type="$(fss4_backup_pkg_type)"
	"${jq_bin}" -cn --arg m "${method}" --arg hk "${hkey}" --arg pkg "${pkg_type}" \
		--slurpfile meta "${work}/inspect/meta.json" --slurpfile s "${work}/inspect/summary.json" --slurpfile iss "${work}/inspect/issues.json" '
		($meta[0]) as $m0 | ($s[0]) as $s0 | ($iss[0] // []) as $i |
		{ v:1, method:$m, kind:"response",
		  data: {
		    inputHandle:("F" + $hk), fileDigest:$m0.fileDigest, format:$m0.format, byteCount:$m0.byteCount,
		    pkgType:$pkg, state:$m0.state, allowed:$m0.allowed,
		    summary: {
		      format:$s0.format, storageSchema:$s0.storageSchema, nodeCount:$s0.nodeCount, order:$s0.order,
		      nodes:$s0.nodes, current:$s0.current, failover:$s0.failover, mode:$s0.mode, dns:$s0.dns,
		      fallback:$s0.fallback, front:$s0.front, ipv6Node:$s0.ipv6Node, acl:$s0.acl,
		      references:$s0.references, preferences:$s0.preferences, capabilities:$s0.capabilities, oldProgram:$s0.oldProgram
		    },
		    issues:$i, losses:($s0.losses // []), quarantinedNodeIds:($s0.quarantinedNodeIds // []),
		    filteredKeys:($s0.filteredKeys // []), defaultsApplied:($s0.defaultsApplied // []), businessWrites:0
		  } }
	' 2>/dev/null
	return 0
)

FSS4_BAK_JQ_PREVIEW_PLAN='
	($d[0]) as $d0 | ($ev[0]) as $e0 |
	{
		baseRevision: $d0.baseRevision, epoch: $d0.epoch, op: $d0.op, scope: [$scope],
		changes: $ch[0],
		effects: (if $scope == "backup.restore" then
			["verify_recovery","verify_budget","verify_old_program","write_candidate","readback_candidate","load_candidate","verify_loaded_refs"] + (if $hasQuar then ["quarantine_lite_unsupported"] else [] end)
		  else
			["verify_recovery","verify_budget","write_clear_candidate","readback_candidate","load_clear_candidate"]
		  end),
		untouched: (if $scope == "backup.restore" then ["binaryVersion","packageArchive","pluginVersion","otherDrafts"] else ["binaryVersion","pluginVersion","versionKeys","packageArchive"] end),
		snapshotId: $e0.snapshotId
	} as $core
	| {
		core: $core,
		canonical: ($core + {
			inputHandleHash: (if $ihHash == "" then null else $ihHash end),
			fileDigest: (if $fileDigest == "" then null else $fileDigest end),
			grantHash: $grantHash
		})
	  }
'

fss4_backup_preview() (
	umask 077
	local req_file="$1" method="change.preview" jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA

	local work
	work="$(fss4_mktemp_dir "fss4-bak-v")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "preview" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${req_file}" "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }

	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	"${jq_bin}" -s --argjson dupKeys "$([ "${dup}" = "false" ] && printf 'false' || printf 'true')" \
		"${FSS4_EPOCH_VALID_JQ}${FSS4_BAK_JQ_COMMON}${FSS4_BAK_JQ_PREVIEW_VALID}" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null || {
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""
		return 0
	}
	if ! "${jq_bin}" -e 'has("__ok")' "${work}/valid.json" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/valid.json")" "$("${jq_bin}" -r '.path' "${work}/valid.json")" "$("${jq_bin}" -r '.retry' "${work}/valid.json")" "0" "" "" ""
		return 0
	fi
	"${jq_bin}" -c '.__ok' "${work}/valid.json" > "${work}/d.json" 2>/dev/null

	local txn="${FSS4_TXN_DIR:-}" scope clear_mode="all" grant_id grant_hash in_handle hkey rec_file data_file
	scope="$("${jq_bin}" -r '.scope[0]' "${work}/d.json")"
	grant_id="$("${jq_bin}" -r '.grantId' "${work}/d.json")"
	grant_hash="$(printf '%s' "${grant_id}" | fss4_sha256_stdin "${sha_bin}")"
	if ! fss4_backup_verify_grant "${scope}" "${grant_hash}"; then
		fss4_exec_emit_fault "${method}" "FORBIDDEN" "grantId" "repair" "0" "" "" ""
		return 0
	fi
	if [ "${scope}" = "backup.restore" ]; then
		if [ -z "${txn}" ] || ! fss4_txn_check_dir_path "${txn}" "2"; then
			fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
			return 0
		fi
	elif [ -n "${txn}" ] && ! fss4_txn_check_dir_path "${txn}" "2"; then
		fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi

	local store_path="${FSS4_MOCK_STORE_FILE:-}" ev_file="${work}/ev/evidence.json"
	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "mockStore" "repair" "0" "" "" ""
		return 0
	fi
	local base_req base_live epoch_diff
	base_req="$("${jq_bin}" -r '.baseRevision' "${work}/d.json")"
	base_live="$("${jq_bin}" -r '.savedRevision' "${ev_file}")"
	if [ "${base_req}" != "${base_live}" ]; then
		fss4_exec_emit_fault "${method}" "CONFLICT" "baseRevision" "preview" "0" "" "${base_live}" "${base_req}"
		return 0
	fi
	epoch_diff="$("${jq_bin}" -rn --slurpfile r "${work}/d.json" --slurpfile e "${ev_file}" '
		["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"]
		| map(select(. as $k | $r[0].epoch[$k] != $e[0].epoch[$k])) | .[0] // ""
	')"
	if [ -n "${epoch_diff}" ]; then
		fss4_exec_emit_fault "${method}" "CONFLICT" "epoch.${epoch_diff}" "preview" "0" "" "" ""
		return 0
	fi

	local snapshot_id store_schema store_sz budget_bytes input_bytes=0 file_digest="" cand_digest pre_kv_digest
	snapshot_id="$("${jq_bin}" -r '.snapshotId' "${ev_file}")"
	store_sz="$(fss4_stat_size "${store_path}")" || store_sz=0
	pre_kv_digest="$("${jq_bin}" -cS '.kv' "${store_path}" | fss4_sha256_stdin "${sha_bin}")"
	local changes_json effects_file="${work}/effects.json" q_count=0

	if [ "${scope}" = "backup.restore" ]; then
		in_handle="$("${jq_bin}" -r '.inputHandle' "${work}/d.json")"
		hkey="$(fss4_backup_handle_key "${in_handle}")" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
		if [ ! -d "${txn}/inputs" ] || [ -L "${txn}/inputs" ]; then
			fss4_exec_emit_fault "${method}" "INPUT_UNAVAILABLE" "inputHandle" "preview" "0" "" "" ""
			return 0
		fi
		rec_file="${txn}/inputs/${hkey}.json"
		data_file="${txn}/inputs/${hkey}.data"
		if ! fss4_backup_check_input_handle_common "${method}" "${rec_file}" "${data_file}" "${hkey}" "${work}/inverify"; then
			return 0
		fi
		local ins="${work}/inverify/inspect" iallowed icode
		ialowed="$("${jq_bin}" -r '.allowed' "${ins}/meta.json")"
		if [ "${ialowed}" != "true" ]; then
			icode="$("${jq_bin}" -r 'first(.[] | select(.severity == "error") | .code) // "INVALID_INPUT"' "${ins}/issues.json")"
			if [ "${icode}" = "OLD_PROGRAM_UNAVAILABLE" ]; then
				fss4_exec_emit_fault "${method}" "${icode}" "recovery" "repair" "0" "" "" "${icode}"
			else
				fss4_exec_emit_fault "${method}" "${icode}" "inputHandle" "repair" "0" "" "" "${icode}"
			fi
			return 0
		fi
		file_digest="$("${jq_bin}" -r '.fileDigest' "${ins}/meta.json")"
		cand_digest="$(cat "${ins}/candidate_digest.txt")"
		input_bytes="$("${jq_bin}" -r '.byteCount' "${ins}/meta.json")"
		q_count="$("${jq_bin}" -r '.quarantinedNodeIds | length' "${ins}/summary.json")"
		"${jq_bin}" -cn --arg pre "${pre_kv_digest}" --arg fd "${file_digest}" --arg cd "${cand_digest}" \
			'[{field:"backup.fileDigest", before:$pre, after:$fd}, {field:"backup.candidateDigest", before:$pre, after:$cd}]' > "${work}/changes.json"
		"${jq_bin}" -cn --argjson q "$([ "${q_count}" -gt 0 ] && printf 'true' || printf 'false')" \
			'["verify_recovery","verify_budget","verify_old_program","write_candidate","readback_candidate","load_candidate","verify_loaded_refs"] + (if $q then ["quarantine_lite_unsupported"] else [] end)' > "${effects_file}"
	else
		if [ "$("${jq_bin}" -r '.changes | length' "${work}/d.json")" = "1" ]; then
			clear_mode="$("${jq_bin}" -r '.changes[0].after' "${work}/d.json")"
		fi
		fss4_backup_clear_build "${clear_mode}" "${work}/cb" || { fss4_exec_emit_fault "${method}" "INVALID_INPUT" "changes" "preview" "0" "" "" ""; return 0; }
		if [ "$("${jq_bin}" -r '.allowed' "${work}/cb/clear_all.json")" != "true" ]; then
			local ccode cpath
			ccode="$("${jq_bin}" -r 'first(.issues[]? | select(.severity == "error") | .code) // "DANGLING_NODE_REF"' "${work}/cb/clear_all.json")"
			cpath="$("${jq_bin}" -r 'first(.issues[]? | select(.severity == "error") | .path) // "changes"' "${work}/cb/clear_all.json")"
			case "${cpath}" in *[!A-Za-z0-9_.:-]*|"") cpath="changes" ;; esac
			fss4_exec_emit_fault "${method}" "${ccode}" "${cpath}" "preview" "0" "" "" "${ccode}"
			return 0
		fi
		cand_digest="$(cat "${work}/cb/candidate_digest.txt")"
		"${jq_bin}" -cn --arg cm "${clear_mode}" --arg pre "${pre_kv_digest}" --arg cd "${cand_digest}" \
			'[{field:"backup.clearMode", before:"none", after:$cm}, {field:"backup.candidateDigest", before:$pre, after:$cd}]' > "${work}/changes.json"
		printf '["verify_recovery","verify_budget","write_clear_candidate","readback_candidate","load_clear_candidate"]\n' > "${effects_file}"
	fi

	budget_bytes="$(fss4_backup_budget_for "${input_bytes}" "${store_sz}")"
	if ! fss4_backup_check_space "${txn}" "${budget_bytes}"; then
		fss4_exec_emit_fault "${method}" "NO_SPACE" "space" "repair" "0" "" "" ""
		return 0
	fi

	local input_handle_hash="" unt_json
	[ -n "${in_handle}" ] && input_handle_hash="$(printf '%s' "${in_handle}" | fss4_sha256_stdin "${sha_bin}")"
	"${jq_bin}" -cn --slurpfile d "${work}/d.json" --slurpfile ch "${work}/changes.json" --slurpfile ev "${ev_file}" \
		--arg scope "${scope}" --arg ihHash "${input_handle_hash}" --arg fileDigest "${file_digest}" \
		--arg grantHash "${grant_hash}" --argjson hasQuar "$([ "${q_count}" -gt 0 ] && printf 'true' || printf 'false')" \
		"${FSS4_BAK_JQ_PREVIEW_PLAN}" > "${work}/plan_core.json" 2>/dev/null || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "plan" "preview" "0" "" "" ""; return 0; }

	"${jq_bin}" -jcS '.canonical' "${work}/plan_core.json" > "${work}/canonical.json" 2>/dev/null || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "canonical" "preview" "0" "" "" ""; return 0; }
	local input_digest plan_id expires_at=""
	input_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/canonical.json")" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "preview" "0" "" "" ""; return 0; }
	plan_id="P${input_digest}"
	local _now_ep=""
	if fss4_has_fn fss4_exec_now_epoch; then _now_ep="$(fss4_exec_now_epoch)"; fi
	if [ -n "${_now_ep}" ] && [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ] && fss4_backup_is_uint "${_now_ep}"; then
		expires_at="$(fss4_epoch_plus_300_iso "${_now_ep}" 2>/dev/null)" || expires_at=""
	fi

	"${jq_bin}" -cn --slurpfile p "${work}/plan_core.json" --arg idg "${input_digest}" --arg pid "${plan_id}" --arg ex "${expires_at}" '
		{v:1, method:"change.preview", kind:"response",
		 data: ($p[0].core + {planId:$pid, inputDigest:$idg, expiresAt:(if $ex == "" then null else $ex end), ttlSec:300})}
	' 2>/dev/null

	if [ -n "${FSS4_PREVIEW_META_OUT:-}" ]; then
		local hk_json="null" fd_json="null" clear_refs_json="[]"
		[ -n "${hkey:-}" ] && hk_json="\"${hkey}\""
		[ -n "${file_digest}" ] && fd_json="\"${file_digest}\""
		if [ "${scope}" = "backup.clear" ] && [ -f "${work}/cb/summary.json" ]; then
			clear_refs_json="$("${jq_bin}" -c '.clearedInactiveRefs // []' "${work}/cb/summary.json" 2>/dev/null)" || clear_refs_json="[]"
		fi
		"${jq_bin}" -cn --arg sc "${scope}" --arg hk "${hk_json}" --arg fd "${fd_json}" --arg gh "${grant_hash}" \
			--argjson bb "${budget_bytes}" --arg cm "${clear_mode}" --argjson cr "${clear_refs_json}" \
			'{scope:$sc, inputRecordKey:($hk|fromjson), inputFileDigest:($fd|fromjson), grantHash:$gh, budgetBytes:$bb, clearMode:$cm, clearedInactiveRefs:$cr}' \
			> "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || return 0
	fi
	return 0
)

fss4_backup_precheck() {
	local plan_file="$1" plan_rec_file="$2" rec_file="$3" work="$4" fault_out="$5"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA
	mkdir -p "${work}" 2>/dev/null && chmod 700 "${work}" 2>/dev/null || return 1

	local scope gh bb budget
	scope="$("${jq_bin}" -r '.scope[0] // ""' "${plan_file}" 2>/dev/null)"
	case "${scope}" in backup.restore|backup.clear) ;; *)
		fss4_backup_fault_data "${fault_out}" "SCOPE_DENIED" "scope.0" "preview"; return 1 ;;
	esac
	gh="$("${jq_bin}" -r '.grantHash // ""' "${plan_rec_file}" 2>/dev/null)"
	if ! fss4_backup_verify_grant "${scope}" "${gh}"; then
		fss4_backup_fault_data "${fault_out}" "FORBIDDEN" "grantId" "repair"; return 1
	fi
	bb="$("${jq_bin}" -r '.budgetBytes // 0' "${rec_file}" 2>/dev/null)"
	fss4_backup_is_uint "${bb}" || bb=0
	budget="$("${jq_bin}" -r '.budgetBytes // 0' "${plan_rec_file}" 2>/dev/null)"
	if fss4_backup_is_uint "${budget}" && [ "${budget}" -gt "${bb}" ]; then bb="${budget}"; fi
	if [ "${bb}" = "0" ] || ! fss4_backup_check_space "${FSS4_TXN_DIR}" "${bb}"; then
		fss4_backup_fault_data "${fault_out}" "NO_SPACE" "space" "repair"; return 1
	fi

	local pd_file pd_digest preimage_full
	pd_file="$("${jq_bin}" -r '.preimageDataFile // ""' "${rec_file}" 2>/dev/null)"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${rec_file}" 2>/dev/null)"
	case "${pd_file}" in
	preimage-*.json) ;;
	*) fss4_backup_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;;
	esac
	case "${pd_file}" in */*|*..*) fss4_backup_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	preimage_full="${FSS4_TXN_DIR}/recovery/${pd_file}"
	if [ ! -f "${preimage_full}" ] || [ -L "${preimage_full}" ] || [ -z "${pd_digest}" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${preimage_full}" 2>/dev/null)" != "${pd_digest}" ]; then
		fss4_backup_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1
	fi

	local plan_cd
	plan_cd="$("${jq_bin}" -r '[.changes[]? | select(.field == "backup.candidateDigest") | .after][0] // ""' "${plan_file}" 2>/dev/null)"
	case "${plan_cd}" in ""|*[!0-9a-f]*) fss4_backup_fault_data "${fault_out}" "REPLAN" "inputDigest" "preview"; return 1 ;; esac

	if [ "${scope}" = "backup.restore" ]; then
		local hk ifd irec idata
		hk="$("${jq_bin}" -r '.inputRecordKey // ""' "${plan_rec_file}" 2>/dev/null)"
		ifd="$("${jq_bin}" -r '.inputFileDigest // ""' "${plan_rec_file}" 2>/dev/null)"
		case "${hk}" in ""|*[!0-9a-f]*) fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1 ;; esac
		[ "${#hk}" -eq 64 ] || { fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1; }
		irec="${FSS4_TXN_DIR}/inputs/${hk}.json"
		idata="${FSS4_TXN_DIR}/inputs/${hk}.data"
		if ! fss4_backup_verify_input_quiet "${irec}" "${idata}" "${hk}" "${work}/iv" "${fault_out}"; then
			return 1
		fi
		local meta_fd cand_d allowed first_code
		meta_fd="$("${jq_bin}" -r '.fileDigest // ""' "${work}/iv/inspect/meta.json")"
		if [ "${meta_fd}" != "${ifd}" ]; then
			fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1
		fi
		cand_d="$(cat "${work}/iv/inspect/candidate_digest.txt")"
		if [ "${cand_d}" != "${plan_cd}" ]; then
			fss4_backup_fault_data "${fault_out}" "INPUT_CHANGED" "inputHandle" "repair"; return 1
		fi
		allowed="$("${jq_bin}" -r '.allowed' "${work}/iv/inspect/meta.json")"
		if [ "${allowed}" != "true" ]; then
			first_code="$("${jq_bin}" -r 'first(.[] | select(.severity == "error") | .code) // "INVALID_INPUT"' "${work}/iv/inspect/issues.json")"
			fss4_backup_fault_data "${fault_out}" "${first_code}" "inputHandle" "repair" "" "${first_code}"
			return 1
		fi
		fss4_backup_old_program_state "${work}/old_program.json" || { fss4_backup_fault_data "${fault_out}" "OLD_PROGRAM_UNAVAILABLE" "recovery" "repair"; return 1; }
		if [ "$("${jq_bin}" -r '.ok' "${work}/old_program.json")" != "true" ]; then
			fss4_backup_fault_data "${fault_out}" "OLD_PROGRAM_UNAVAILABLE" "recovery" "repair"
			return 1
		fi
	else
		local cm cd_work cand_d
		cm="$("${jq_bin}" -r '[.changes[]? | select(.field == "backup.clearMode") | .after][0] // "all"' "${plan_file}" 2>/dev/null)"
		if ! fss4_backup_clear_build "${cm}" "${work}/cb"; then
			fss4_backup_fault_data "${fault_out}" "INVALID_INPUT" "changes" "preview"; return 1
		fi
		if [ "$("${jq_bin}" -r '.allowed' "${work}/cb/clear_all.json")" != "true" ]; then
			local ccode cpath
			ccode="$("${jq_bin}" -r 'first(.issues[]? | select(.severity == "error") | .code) // "DANGLING_NODE_REF"' "${work}/cb/clear_all.json")"
			cpath="$("${jq_bin}" -r 'first(.issues[]? | select(.severity == "error") | .path) // "changes"' "${work}/cb/clear_all.json")"
			case "${cpath}" in *[!A-Za-z0-9_.:-]*|"") cpath="changes" ;; esac
			fss4_backup_fault_data "${fault_out}" "${ccode}" "${cpath}" "preview"
			return 1
		fi
		cand_d="$(cat "${work}/cb/candidate_digest.txt")"
		if [ "${cand_d}" != "${plan_cd}" ]; then
			fss4_backup_fault_data "${fault_out}" "CONFLICT" "mockStore" "preview"; return 1
		fi
	fi
	return 0
}

fss4_bak_step() {
	local st="$1" oc="$2" sf="${FSS4_BAK_OUT}/stages.json"
	st="$(printf '%.64s' "${st}")"
	"${FSS4_BAK_JQ}" -cn --arg s "${st}" --arg o "${oc}" --slurpfile old "${sf}" '
		($old[0] // []) as $arr |
		if ($arr | length) < 195 then ($arr + [{stage:$s, outcome:$o}])
		elif ($arr | length) == 195 then ($arr + [{stage:"stages_truncated", outcome:"ok"}])
		else $arr end
	' > "${FSS4_BAK_OUT}/stages.next.json" 2>/dev/null && \
	mv -f "${FSS4_BAK_OUT}/stages.next.json" "${sf}" 2>/dev/null || return 1
}

fss4_bak_receipt() {
	local out="$1" state="$2" saved="$3" loaded="$4" run="$5" comp="$6" guard="$7" rb="$8" next="$9" fcode="${10}" fpath="${11}"
	[ -n "${FSS4_BAK_RID}" ] || return 1
	"${FSS4_BAK_JQ}" -cn --arg rid "${FSS4_BAK_RID}" --arg st "${state}" \
		--argjson sv "${saved}" --argjson ld "${loaded}" --argjson rn "${run}" \
		--arg comp "${comp}" --arg g "${guard}" --arg rb "${rb}" --arg nx "${next}" --arg fc "${fcode}" --arg fp "${fpath}" \
		--arg b "${FSS4_BAK_BOOT}" --argjson w "${FSS4_BAK_WAN}" '
		{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		 components:($comp | fromjson), guardState:$g, rollback:$rb, nextAction:$nx,
		 failure:(if $fc == "" then null else {code:$fc, path:$fp} end)}
	' > "${out}" 2>/dev/null || return 1
	"${FSS4_BAK_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

fss4_bak_store_doc() {
	"${FSS4_BAK_JQ}" -cn --slurpfile s "$1" --slurpfile k "$2" --slurpfile lk "$3" \
		--argjson ns "$4" --argjson nl "$5" --argjson rn "$6" \
		'$s[0] | .kv = $k[0] | .loadedKv = $lk[0] | .savedRevision = $ns | .epoch.savedRevision = $ns | .loadedRevision = $nl | .epoch.loadedRevision = $nl | .epoch.runEpoch = $rn' \
		> "$7" 2>/dev/null
}

# Reverse-order compensation of only keys this run changed.
# Args: work fail_undo(0|1). Sets FSS4_BAK_RB_* globals.
fss4_bak_compensate() {
	local work="$1" fail_undo="$2" jq_bin="$FSS4_BAK_JQ"
	FSS4_BAK_RB_OK="0"
	if ! fss4_txn_load_evidence "${work}/rb_pre_ev" || [ "${FSS4_STORE_HASH}" != "${FSS4_BAK_LAST_STORE_HASH}" ]; then
		return 0
	fi
	local cur_saved total_keys keep_keys=0
	cur_saved="$("${jq_bin}" -r '.savedRevision' "${FSS4_MOCK_STORE_FILE}")" || return 0
	total_keys="$("${jq_bin}" -r 'length' "${work}/changed_keys.json")" || total_keys=0
	if [ "${fail_undo}" = "1" ] || [ "${FSS4_BAK_FAULT_UNDO_OK:-true}" = "false" ]; then
		keep_keys=0
	else
		keep_keys="${total_keys}"
	fi

	"${jq_bin}" -cn --argjson takeN "${keep_keys}" --slurpfile ks "${work}/changed_keys.json" '($ks[0] | .[:$takeN] | reverse)' > "${work}/restore_keys.json" 2>/dev/null || return 0
	local rk rk_cnt=0 rk_overflow=0 rk_stage
	for rk in $( "${jq_bin}" -r '.[]' "${work}/restore_keys.json" 2>/dev/null ); do
		case "${rk}" in *[!A-Za-z0-9_]*) continue ;; esac
		rk_cnt=$((rk_cnt + 1))
		if [ "${rk_cnt}" -le 64 ]; then
			rk_stage="$(printf '%.64s' "rollback_${rk}")"
			fss4_bak_step "${rk_stage}" "intent" || true
		else
			rk_overflow=1
		fi
	done
	if [ "${rk_overflow}" = "1" ]; then
		fss4_bak_step "rollback_keys_overflow" "intent" || true
	fi

	"${jq_bin}" -cn --slurpfile now "${FSS4_MOCK_STORE_FILE}" --slurpfile orig "${work}/orig_kv.json" \
		--slurpfile keys "${work}/restore_keys.json" '
		reduce ($keys[0][]) as $k ($now[0].kv;
			if ($orig[0] | has($k)) then .[$k] = $orig[0][$k] else del(.[$k]) end)
	' > "${work}/undo_kv.json" 2>/dev/null || return 0

	local new_saved=$((cur_saved + 1)) undo_doc="${work}/undo_store.json"
	"${jq_bin}" -cn --slurpfile s "${FSS4_MOCK_STORE_FILE}" --slurpfile k "${work}/undo_kv.json" --argjson ns "${new_saved}" '
		$s[0] | .kv = $k[0] | .savedRevision = $ns | .epoch.savedRevision = $ns
	' > "${undo_doc}" 2>/dev/null || return 0

	if ! fss4_exec_store_write_doc "${FSS4_BAK_LAST_STORE_HASH}" "${undo_doc}"; then
		fss4_bak_step "rollback_write" "failed" || true
		return 0
	fi
	FSS4_BAK_LAST_STORE_HASH="${FSS4_EXPECT_STORE_HASH}"
	fss4_bak_step "rollback_readback" "readback" || true
	if [ "${FSS4_BAK_FAULT_READBACK_OK:-true}" = "false" ]; then
		fss4_bak_step "rollback_readback" "unverified" || true
		return 0
	fi

	local orig_kv_hash rb_kv_hash orig_lkv_hash cur_lkv_hash
	orig_kv_hash="$("${jq_bin}" -cS '.' "${work}/orig_kv.json" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}")"
	rb_kv_hash="$("${jq_bin}" -cS '.kv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}")"
	orig_lkv_hash="$("${jq_bin}" -cS '.' "${work}/orig_loaded_kv.json" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}")"
	cur_lkv_hash="$("${jq_bin}" -cS '.loadedKv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_BACKUP_SHA}")"
	if [ "${orig_kv_hash}" = "${rb_kv_hash}" ] && [ "${orig_lkv_hash}" = "${cur_lkv_hash}" ]; then
		if fss4_txn_load_evidence "${work}/rb_done_ev"; then
			FSS4_BAK_RB_SAVED="$("${jq_bin}" -r '.savedRevision' "${work}/rb_done_ev/evidence.json")"
			FSS4_BAK_RB_RUN="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/rb_done_ev/evidence.json")"
			FSS4_BAK_RB_LOADED="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/rb_done_ev/evidence.json")"
			FSS4_BAK_RB_OK="1"
		fi
	fi
	return 0
}

fss4_bak_fail_protected() {
	local work="$1" code="$2" path="$3" rb_state="$4" comp="$5" saved_hint="$6" run_hint="$7"
	local rid="${FSS4_BAK_RID}" gstate sv="${saved_hint}" rn="${run_hint}"
	fss4_txn_set_guard_and_verify "active" "${rid}" "${code}" "${work}/guard_flag.txt"
	gstate="$(cat "${work}/guard_flag.txt" 2>/dev/null)"
	case "${gstate}" in active) ;; *) gstate="unknown" ;; esac
	if fss4_txn_load_evidence "${work}/prot_ev"; then
		sv="$("${FSS4_BAK_JQ}" -r '.savedRevision' "${work}/prot_ev/evidence.json")"
		rn="$("${FSS4_BAK_JQ}" -r '.epoch.runEpoch' "${work}/prot_ev/evidence.json")"
	fi
	if fss4_bak_receipt "${FSS4_BAK_OUT}/receipt.json" "protected" "${sv}" "null" "${rn}" "${comp}" "${gstate}" "${rb_state}" "reconcile" "${code}" "${path}"; then
		return 0
	fi
	fss4_bak_receipt "${FSS4_BAK_OUT}/receipt.json" "unknown" "${sv}" "null" "${rn}" '{"config":"unknown"}' "${gstate}" "unavailable" "reconcile" "${code}" "${path}"
}

fss4_backup_execute_impl() (
	umask 077
	local plan_file="$1" task_file="$2" scope_state_file="$3" recovery_file="$4" fault_file="$5" out_dir="$6"
	FSS4_BAK_OUT="${out_dir}"
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	printf '[]\n' > "${out_dir}/stages.json"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_BAK_JQ="${jq_bin}"; FSS4_BACKUP_JQ="${jq_bin}"; FSS4_BAK_SHA="${sha_bin}"; FSS4_BACKUP_SHA="${sha_bin}"
	FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	FSS4_BAK_FAULT_UNDO_OK="true"; FSS4_BAK_FAULT_READBACK_OK="true"
	export FSS4_BACKUP_JQ FSS4_BACKUP_SHA FSS4_TXN_JQ FSS4_TXN_SHA FSS4_BAK_FAULT_UNDO_OK FSS4_BAK_FAULT_READBACK_OK

	local work="${out_dir}/work" ctx_file="${FSS4_EXEC_CTX_DIR:-}/context.json"
	mkdir -p "${work}" 2>/dev/null && chmod 700 "${work}" 2>/dev/null || return 1
	[ -n "${FSS4_EXEC_CTX_DIR:-}" ] && [ -f "${ctx_file}" ] || return 1

	FSS4_BAK_RID="$("${jq_bin}" -r '.requestId' "${task_file}")"
	FSS4_BAK_BOOT="$("${jq_bin}" -r '.bootId' "${task_file}")"
	FSS4_BAK_WAN="$("${jq_bin}" -r '.wanEpoch' "${task_file}")"
	local old_saved old_loaded_json old_run scope fault
	old_saved="$("${jq_bin}" -r '.savedBefore' "${task_file}")"
	old_loaded_json="$("${jq_bin}" -r '.loadedBefore | tostring' "${task_file}")"
	old_run="$("${jq_bin}" -r '.runEpoch' "${task_file}")"
	scope="$("${jq_bin}" -r '.scope[0]' "${plan_file}")"
	fault="$("${jq_bin}" -r '.fault // ""' "${fault_file}" 2>/dev/null)"
	case "${fault}" in
	prewrite|before_write|prepared) fault="pre_write" ;;
	write_fail|write_mid) fault="mid_write" ;;
	load|loading) fault="load_fail" ;;
	undo_ok|rollback_success) fault="rollback_ok" ;;
	undo_fail|rollback_failed) fault="rollback_fail" ;;
	esac
	if [ "$("${jq_bin}" -r 'if has("readback") then (.readback | tostring) else "" end' "${fault_file}" 2>/dev/null)" = "false" ]; then
		FSS4_BAK_FAULT_READBACK_OK="false"; export FSS4_BAK_FAULT_READBACK_OK
	fi
	if [ "$("${jq_bin}" -r 'if has("undo") then (.undo | tostring) else "" end' "${fault_file}" 2>/dev/null)" = "false" ]; then
		FSS4_BAK_FAULT_UNDO_OK="false"; export FSS4_BAK_FAULT_UNDO_OK
	fi

	# 1. Recovery point and disk budget before candidate write.
	fss4_bak_step "verify_recovery" "intent"
	local pre_store_hash pd_name preimage_full preimage_digest
	fss4_txn_load_evidence "${work}/ev_init" || { fss4_bak_step "verify_recovery" "failed"; return 1; }
	pre_store_hash="${FSS4_STORE_HASH}"
	pd_name="$("${jq_bin}" -r '.preimageDataFile // ""' "${recovery_file}")"
	preimage_full="${FSS4_TXN_DIR}/recovery/${pd_name}"
	preimage_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${recovery_file}")"
	if [ "$("${jq_bin}" -r '.verified' "${recovery_file}")" != "true" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${preimage_full}" 2>/dev/null)" != "${preimage_digest}" ] || \
	   [ "${pre_store_hash}" != "$("${jq_bin}" -r '.storeDigest' "${recovery_file}")" ]; then
		fss4_bak_step "verify_recovery" "failed"
		fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
			'{"config":"unchanged"}' "unchanged" "not_required" "preview" "RECOVERY_INVALID" "recovery"
		return $?
	fi
	fss4_bak_step "verify_recovery" "ok"

	local budget_b
	budget_b="$("${jq_bin}" -r '.budgetBytes // 0' "${recovery_file}")"
	if ! fss4_backup_is_uint "${budget_b}" || [ "${budget_b}" = "0" ] || ! fss4_backup_check_space "${FSS4_TXN_DIR}" "${budget_b}"; then
		fss4_bak_step "verify_budget" "failed"
		fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
			'{"config":"unchanged"}' "unchanged" "not_required" "repair" "NO_SPACE" "space"
		return $?
	fi
	fss4_bak_step "verify_budget" "ok"
	if [ "${scope}" = "backup.restore" ]; then
		fss4_bak_step "verify_old_program" "intent"
		if ! fss4_backup_old_program_state "${work}/old_program.json" || [ "$("${jq_bin}" -r '.ok' "${work}/old_program.json" 2>/dev/null)" != "true" ]; then
			fss4_bak_step "verify_old_program" "failed"
			fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
				'{"config":"unchanged"}' "unchanged" "not_required" "repair" "OLD_PROGRAM_UNAVAILABLE" "recovery"
			fss4_exec_write_evidence "${out_dir}" >/dev/null 2>&1 || true
			return $?
		fi
		fss4_bak_step "verify_old_program" "ok"
	fi

	"${jq_bin}" -c '.kv' "${preimage_full}" > "${work}/orig_kv.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.loadedKv' "${preimage_full}" > "${work}/orig_loaded_kv.json" 2>/dev/null || return 1
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/pre_store.json" 2>/dev/null || return 1

	# 2. Recompute candidate from staged input / clear spec and verify plan binding.
	local cand_dir="${work}/cand" cand_digest plan_cd
	mkdir -p "${cand_dir}"
	if [ "${scope}" = "backup.restore" ]; then
		local input_payload expected_fd
		input_payload="$("${jq_bin}" -r '.inputPayloadFile // ""' "${ctx_file}")"
		expected_fd="$("${jq_bin}" -r '.inputFileDigest // ""' "${ctx_file}")"
		if [ -z "${input_payload}" ] || [ ! -f "${input_payload}" ] || [ -L "${input_payload}" ] || ! fss4_backup_inspect "${input_payload}" "${cand_dir}"; then
			fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
				'{"config":"unchanged"}' "unchanged" "not_required" "preview" "INPUT_CHANGED" "inputHandle"
			return $?
		fi
		if [ "$( "${jq_bin}" -r '.fileDigest' "${cand_dir}/meta.json" )" != "${expected_fd}" ] || [ "$("${jq_bin}" -r '.allowed' "${cand_dir}/meta.json")" != "true" ]; then
			fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
				'{"config":"unchanged"}' "unchanged" "not_required" "preview" "INPUT_CHANGED" "inputHandle"
			return $?
		fi
		cp "${cand_dir}/candidate_kv.json" "${work}/candidate_kv.json"
	else
		local cm
		cm="$("${jq_bin}" -r '[.changes[]? | select(.field == "backup.clearMode") | .after][0] // "all"' "${plan_file}")"
		fss4_backup_clear_build "${cm}" "${cand_dir}" || return 1
		cp "${cand_dir}/candidate_kv.json" "${work}/candidate_kv.json"
	fi
	cand_digest="$(cat "${cand_dir}/candidate_digest.txt")"
	plan_cd="$("${jq_bin}" -r '[.changes[]? | select(.field == "backup.candidateDigest") | .after][0] // ""' "${plan_file}")"
	if [ "${cand_digest}" != "${plan_cd}" ]; then
		fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
			'{"config":"unchanged"}' "unchanged" "not_required" "preview" "PLAN_DIGEST_MISMATCH" "changes"
		return $?
	fi
	"${jq_bin}" -cn --slurpfile a "${work}/orig_kv.json" --slurpfile b "${work}/candidate_kv.json" '
		(($a[0] | keys) + ($b[0] | keys) | unique) | [ .[] | select(($a[0][.]) != ($b[0][.])) ]
	' > "${work}/changed_keys.json" 2>/dev/null || return 1
	fss4_bak_step "prepare_candidate" "ok"

	if [ "${fault}" = "pre_write" ]; then
		fss4_bak_step "write_candidate" "failed"
		fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
			'{"config":"unchanged"}' "unchanged" "not_required" "preview" "PRE_WRITE_ABORT" "candidate"
		return $?
	fi

	local cur_lkv_file="${work}/cur_lkv.json" save_doc="${work}/save_store.json"
	"${jq_bin}" -c '.loadedKv' "${FSS4_MOCK_STORE_FILE}" > "${cur_lkv_file}" 2>/dev/null || return 1

	# Faults: mid_write, rollback_ok, rollback_fail -> partial write then reverse compensation.
	if [ "${fault}" = "mid_write" ] || [ "${fault}" = "rollback_ok" ] || [ "${fault}" = "rollback_fail" ]; then
		"${jq_bin}" -cn --slurpfile ks "${work}/changed_keys.json" '($ks[0] | .[0:((length / 2) | floor | if . < 1 then 1 else . end)])' > "${work}/half_keys.json"
		"${jq_bin}" -cn --slurpfile kv "${work}/orig_kv.json" --slurpfile c "${work}/candidate_kv.json" --slurpfile ks "${work}/half_keys.json" '
			reduce ($ks[0][]) as $k ($kv[0]; if ($c[0] | has($k)) then .[$k] = $c[0][$k] else del(.[$k]) end)
		' > "${work}/partial_kv.json" 2>/dev/null || return 1

		local new_saved=$((old_saved + 1))
		fss4_bak_store_doc "${work}/pre_store.json" "${work}/partial_kv.json" "${cur_lkv_file}" "${new_saved}" "${old_loaded_json}" "${old_run}" "${save_doc}" || return 1
		fss4_bak_step "write_candidate" "intent"
		if ! fss4_exec_store_write_doc "${pre_store_hash}" "${save_doc}"; then
			fss4_bak_step "write_candidate" "failed"
			if fss4_txn_load_evidence "${work}/after_fail_ev" && [ "${FSS4_STORE_HASH}" = "${pre_store_hash}" ]; then
				fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
					'{"config":"unchanged"}' "unchanged" "not_required" "preview" "STORE_WRITE_FAILED" "candidate"
				return $?
			fi
			fss4_bak_fail_protected "${work}" "STORE_WRITE_UNVERIFIED" "candidate" "unavailable" '{"config":"unknown"}' "${new_saved}" "${old_run}"
			return $?
		fi
		FSS4_BAK_LAST_STORE_HASH="${FSS4_EXPECT_STORE_HASH}"
		fss4_bak_step "write_candidate" "failed"
		fss4_bak_step "rollback" "intent"

		if [ "${fault}" = "rollback_fail" ]; then
			fss4_bak_compensate "${work}" "1"
		else
			fss4_bak_compensate "${work}" "0"
		fi
		if [ "${FSS4_BAK_RB_OK}" = "1" ]; then
			fss4_bak_step "compensated" "compensated"
			fss4_bak_receipt "${out_dir}/receipt.json" "old_running" "${FSS4_BAK_RB_SAVED}" "${FSS4_BAK_RB_LOADED}" "${FSS4_BAK_RB_RUN}" \
				'{"config":"restored","runtime":"unchanged"}' "restored" "restored" "apply" "ROLLBACK_VERIFIED" "candidate"
			return $?
		fi
		fss4_bak_step "compensated" "unverified"
		fss4_bak_fail_protected "${work}" "ROLLBACK_UNVERIFIED" "rollback" "failed" '{"config":"unknown","rollback":"failed"}' "${new_saved}" "${old_run}"
		return $?
	fi

	# Normal candidate write (and load_fail fault).
	local new_saved=$((old_saved + 1))
	fss4_bak_store_doc "${work}/pre_store.json" "${work}/candidate_kv.json" "${cur_lkv_file}" "${new_saved}" "${old_loaded_json}" "${old_run}" "${save_doc}" || return 1
	fss4_bak_step "write_candidate" "intent"
	if ! fss4_exec_store_write_doc "${pre_store_hash}" "${save_doc}"; then
		fss4_bak_step "write_candidate" "failed"
		if fss4_txn_load_evidence "${work}/save_fail_ev" && [ "${FSS4_STORE_HASH}" = "${pre_store_hash}" ]; then
			fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" \
				'{"config":"unchanged"}' "unchanged" "not_required" "preview" "STORE_WRITE_FAILED" "candidate"
			return $?
		fi
		fss4_bak_fail_protected "${work}" "STORE_WRITE_UNVERIFIED" "candidate" "unavailable" '{"config":"unknown"}' "${new_saved}" "${old_run}"
		return $?
	fi
	local expected_saved_hash="${FSS4_EXPECT_STORE_HASH}"
	FSS4_BAK_LAST_STORE_HASH="${expected_saved_hash}"
	fss4_bak_step "write_candidate" "ok"
	fss4_bak_step "readback_candidate" "readback"

	local saved_rec="${work}/rec.saved.json"
	fss4_bak_receipt "${saved_rec}" "saved" "${new_saved}" "${old_loaded_json}" "${old_run}" \
		'{"config":"pending"}' "unchanged" "not_required" "query" "" "" || return 1
	fss4_exec_checkpoint "saved" "${saved_rec}" "true" "${expected_saved_hash}" || return 1

	if [ "${fault}" = "load_fail" ]; then
		fss4_bak_step "load_candidate" "failed"
		fss4_bak_fail_protected "${work}" "LOAD_PROOF_UNAVAILABLE" "load" "unavailable" '{"config":"verified","runtime":"failed"}' "${new_saved}" "${old_run}"
		return $?
	fi

	fss4_bak_step "load_candidate" "intent"
	local loading_rec="${work}/rec.loading.json"
	fss4_bak_receipt "${loading_rec}" "loading" "${new_saved}" "${old_loaded_json}" "${old_run}" \
		'{"config":"verified","runtime":"pending"}' "unchanged" "not_required" "query" "" "" || return 1
	fss4_exec_checkpoint "loading" "${loading_rec}" "false" || return 1
	fss4_exec_hold_hook "loading"

	if ! fss4_txn_load_evidence "${work}/preload_ev" || [ "${FSS4_STORE_HASH}" != "${expected_saved_hash}" ]; then
		fss4_bak_fail_protected "${work}" "STORE_CHANGED_BEFORE_LOAD" "load" "unavailable" '{"config":"unknown","runtime":"unknown"}' "${new_saved}" "${old_run}"
		return $?
	fi

	local new_run=$((old_run + 1)) load_doc="${work}/load_store.json"
	fss4_bak_store_doc "${save_doc}" "${work}/candidate_kv.json" "${work}/candidate_kv.json" "${new_saved}" "${new_saved}" "${new_run}" "${load_doc}" || return 1
	if ! fss4_exec_store_write_doc "${expected_saved_hash}" "${load_doc}"; then
		fss4_bak_fail_protected "${work}" "LOAD_WRITE_FAILED" "load" "unavailable" '{"config":"verified","runtime":"unknown"}' "${new_saved}" "${new_run}"
		return $?
	fi
	fss4_exec_hold_hook "load_written"

	local load_hash="${FSS4_EXPECT_STORE_HASH}" rb_ok=1 rb_saved="${new_saved}" rb_run="${new_run}" rb_hash=""
	if fss4_txn_load_evidence "${work}/final_ev"; then
		rb_hash="${FSS4_STORE_HASH}"
		rb_saved="$("${jq_bin}" -r '.savedRevision' "${work}/final_ev/evidence.json")"
		rb_run="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/final_ev/evidence.json")"
		if [ "${rb_hash}" != "${load_hash}" ] || [ "${rb_saved}" != "${new_saved}" ] || [ "${rb_run}" != "${new_run}" ]; then
			rb_ok=0
		fi
	else
		rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ] && [ "${fault}" != "verify_fail" ]; then
		fss4_bak_step "readback_loaded" "readback"
		fss4_bak_step "verify_loaded_refs" "ok"
		fss4_bak_receipt "${out_dir}/receipt.json" "loaded" "${new_saved}" "${new_saved}" "${new_run}" \
			'{"config":"verified","runtime":"verified"}' "unchanged" "not_required" "none" "" ""
		return $?
	fi

	fss4_bak_step "readback_loaded" "unverified"
	fss4_bak_fail_protected "${work}" "LOAD_VERIFY_FAILED" "load" "failed" '{"config":"unknown","runtime":"unknown"}' "${rb_saved}" "${rb_run}"
	return $?
)

# Router-facing backup executor wrapper: always attempts evidence.json and a fallback receipt on early abort.
fss4_backup_execute() {
	local out_dir="${6:-}" work_tmp rc
	fss4_backup_execute_impl "$@"
	rc=$?
	if [ -n "${out_dir}" ] && [ -d "${out_dir}" ]; then
		# If old program unavailable pre-write or any other early abort produced no receipt, emit valid failed receipt.
		if [ ! -s "${out_dir}/receipt.json" ]; then
			local jq_bin="${FSS4_TXN_JQ:-${FSS4_BACKUP_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
			local rid sv ld rn bt wn
			rid="$("${jq_bin}" -r '.requestId // "U_unknown"' "$2" 2>/dev/null)"
			sv="$("${jq_bin}" -r '.savedBefore // 0' "$2" 2>/dev/null)"
			ld="$("${jq_bin}" -r '.loadedBefore | tostring' "$2" 2>/dev/null)"
			rn="$("${jq_bin}" -r '.runEpoch // 0' "$2" 2>/dev/null)"
			bt="$("${jq_bin}" -r '.bootId // "B1"' "$2" 2>/dev/null)"
			wn="$("${jq_bin}" -r '.wanEpoch // 0' "$2" 2>/dev/null)"
			FSS4_BAK_JQ="${jq_bin}" FSS4_BAK_RID="${rid}" FSS4_BAK_BOOT="${bt}" FSS4_BAK_WAN="${wn}" \
				fss4_bak_receipt "${out_dir}/receipt.json" "failed" "${sv}" "${ld}" "${rn}" '{"config":"unchanged"}' "unchanged" "not_required" "repair" "EXECUTOR_ABORTED" "candidate" 2>/dev/null || true
			[ -f "${out_dir}/stages.json" ] || printf '[]\n' > "${out_dir}/stages.json"
		fi
		fss4_exec_write_evidence "${out_dir}" >/dev/null 2>&1 || true
	fi
	return "${rc}"
}
