#!/bin/sh

# Fancyss Horizon 4.0 reference lifecycle precheck service (#89).
# Full dry-run boundary:
# - Reuses refs.plan pure model (model_envelope from FSS4_REFS_PURE_JQ) and routes.compile pure model
#   (compute_routes_compile). Does NOT build another reference graph model.
# - Computes saved/loaded/candidate views from caller-supplied kv JSON objects via the pure snapshot
#   PR1 jq stages (PHASE_A / CANON / META / PHASE_B) and sha256. Never calls dbus (not even `dbus list`),
#   service, cron, dummy_script.sh, node-tool/sub-tool, probes or process reload.
# - Never synthesizes missing/incomplete metadata (uidMap, revision, storageDigest) or loadedEvidence.
# - Never writes business keys, never publishes runtime caches and never publishes route tables
#   (FSS4_ROUTES_TABLE_DIR / FSS4_TEST_MODE / FSS4_METADATA_FILE env hooks are isolated).
# - Only writes inside its private mktemp work directory, removed on exit. Optional stage fixture
#   dump to FSS4_REF_LC_STAGE_OUT requires FSS4_TEST_MODE=1 and uses fss4_write_test_model.

FSS4_REF_LC_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_REF_LC_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_rlc_common in "${FSS4_COMMON_SH:-}" \
		"${FSS4_REF_LC_SCRIPT_DIR:+${FSS4_REF_LC_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_rlc_common}" ] && [ -f "${fss4_rlc_common}" ]; then
			. "${fss4_rlc_common}"
			break
		fi
	done
	unset fss4_rlc_common
fi

if ! fss4_has_fn fss4_snapshot_read || [ -z "${FSS4_PHASE_B_JQ:-}" ]; then
	for fss4_rlc_snap in "${FSS4_SNAPSHOT_SH:-}" \
		"${FSS4_REF_LC_SCRIPT_DIR:+${FSS4_REF_LC_SCRIPT_DIR}/ss_fss4_snapshot.sh}" \
		"./ss_fss4_snapshot.sh" "fancyss/scripts/ss_fss4_snapshot.sh" "/koolshare/scripts/ss_fss4_snapshot.sh"; do
		if [ -n "${fss4_rlc_snap}" ] && [ -f "${fss4_rlc_snap}" ] && [ "${fss4_rlc_snap##*/}" != "ss_fss4_ref_lifecycle.sh" ]; then
			. "${fss4_rlc_snap}"
			break
		fi
	done
	unset fss4_rlc_snap
fi

if ! fss4_has_fn fss4_refs_pure || [ -z "${FSS4_REFS_PURE_JQ:-}" ]; then
	for fss4_rlc_refs in "${FSS4_REFS_SH:-}" \
		"${FSS4_REF_LC_SCRIPT_DIR:+${FSS4_REF_LC_SCRIPT_DIR}/ss_fss4_refs.sh}" \
		"./ss_fss4_refs.sh" "fancyss/scripts/ss_fss4_refs.sh" "/koolshare/scripts/ss_fss4_refs.sh"; do
		if [ -n "${fss4_rlc_refs}" ] && [ -f "${fss4_rlc_refs}" ] && [ "${fss4_rlc_refs##*/}" != "ss_fss4_ref_lifecycle.sh" ]; then
			. "${fss4_rlc_refs}"
			break
		fi
	done
	unset fss4_rlc_refs
fi

if [ -z "${FSS4_ROUTES_PURE_JQ:-}" ]; then
	for fss4_rlc_routes in "${FSS4_ROUTES_SH:-}" \
		"${FSS4_REF_LC_SCRIPT_DIR:+${FSS4_REF_LC_SCRIPT_DIR}/ss_fss4_routes.sh}" \
		"./ss_fss4_routes.sh" "fancyss/scripts/ss_fss4_routes.sh" "/koolshare/scripts/ss_fss4_routes.sh"; do
		if [ -n "${fss4_rlc_routes}" ] && [ -f "${fss4_rlc_routes}" ] && [ "${fss4_rlc_routes##*/}" != "ss_fss4_ref_lifecycle.sh" ]; then
			. "${fss4_rlc_routes}"
			break
		fi
	done
	unset fss4_rlc_routes
fi

FSS4_REF_LC_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def is_lbl: (type == "string") and (test("^[A-Za-z0-9._:-]{1,64}$")) and (. != ".") and (. != "..");
def is_pos_loc: (type == "number") and (floor == .) and (. >= 1) and (. <= 999999999);
def valid_ep_str: (type == "string") and (length >= 1) and (length <= 128) and (all(explode[]; . >= 32 and . != 127));
def fault($p): {__fault:{code:"INVALID_REQUEST", path:$p, retry:"preview"}};
def lc_valid_draft_item($x):
	if ($x | type) != "object" then "type"
	elif (($x | keys | sort) != (["owner","role","family","active","binding","uid","locator","front","frontUid"] | sort)) then "keys"
	elif (($x.owner | is_lbl) | not) then "owner"
	elif (($x.role | is_lbl) | not) then "role"
	elif ($x.family != "4" and $x.family != "6" and $x.family != "both") then "family"
	elif (($x.active | type) != "boolean") then "active"
	elif (["fixed","follow","legacy","direct","reject","none","inherit"] | index($x.binding)) == null then "binding"
	elif ($x.uid != null and ($x.uid | is_id | not)) then "uid"
	elif ($x.locator != null and ($x.locator | is_pos_loc | not)) then "locator"
	elif (["inherit","none","fixed"] | index($x.front)) == null then "front"
	elif ($x.frontUid != null and ($x.frontUid | is_id | not)) then "frontUid"
	elif ($x.binding == "fixed" and $x.locator == null) then "locator"
	elif ($x.binding != "fixed" and ($x.uid != null or $x.locator != null)) then "binding"
	elif ($x.front == "fixed" and $x.frontUid == null) then "frontUid"
	elif ($x.front != "fixed" and $x.frontUid != null) then "frontUid"
	else null end;
def lc_valid_kv_map($m; $allowNull):
	if ($m | type) != "object" then false
	else all($m | to_entries[]; ($allowNull and .value == null) or ((.value | type) == "string") or ((.value | type) == "number") or ((.value | type) == "boolean")) end;
def lc_valid_route_opts($ro):
	if $ro == null then true
	elif ($ro | type) != "object" then false
	else
		([ $ro | keys[] as $k | select((["resolver","nodeV4Only","entry6","policy6"] | index($k)) == null) ] | length == 0)
		and (($ro.resolver == null) or ($ro.resolver == "china") or ($ro.resolver == "smart"))
		and (($ro.nodeV4Only == null) or (($ro.nodeV4Only | type) == "boolean"))
		and (($ro.entry6 == null) or (($ro.entry6 | type) == "boolean"))
		and (($ro.policy6 == null) or ($ro.policy6 == "override") or ($ro.policy6 == "fallback"))
	end;

if $dupKeys then fault("request")
elif (length != 1 or (.[0] | type) != "object") then fault("request")
else
	(.[0]) as $r
	| if (($r | keys | sort) != (["v","method","kind","data"] | sort)) then fault("request")
	  elif ($r.v != 1 or ($r.v | type) != "number") then fault("v")
	  elif ($r.method != "reference.precheck" and $r.method != "reference.viewsPack") then fault("method")
	  elif ($r.kind != "request") then fault("kind")
	  elif (($r.data | type) != "object") then fault("data")
	  else
		($r.data) as $d
		| if (($d | keys | sort) != (["snapshotId","epoch","op","subjects","candidateId","nextEdition","draftRefs","draftKv","savedKv","loadedKv","loadedEvidence","metadata","metadataPresent","sim","repairs","routeSnapshot","routeOptions","disabledSources","localCopyEdits","confirmLocalMigration"] | sort)) then fault("data")
		  elif ($d.snapshotId | is_id | not) then fault("data.snapshotId")
		  elif (($d.epoch | type) != "object") or (($d.epoch | keys | sort) != (["bootId","capabilityDigest","loadedRevision","resourceDigest","runEpoch","savedRevision","wanEpoch"] | sort)) then fault("data.epoch")
		  elif (($d.epoch.bootId | valid_ep_str) | not) or (($d.epoch.resourceDigest | valid_ep_str) | not) or (($d.epoch.capabilityDigest | valid_ep_str) | not) then fault("data.epoch")
		  elif (($d.epoch.wanEpoch | is_uint) | not) or (($d.epoch.runEpoch | is_uint) | not) or (($d.epoch.savedRevision | is_uint) | not) then fault("data.epoch")
		  elif (($d.epoch.loadedRevision != null) and (($d.epoch.loadedRevision | is_uint) | not)) then fault("data.epoch.loadedRevision")
		  elif (["delete","batch.delete","profile.remove","profile.purge","profile.disable","subscription.refresh","restore","edition.change"] | index($d.op)) == null then fault("data.op")
		  elif (($d.subjects | type) != "array" or ($d.subjects | length) > 512) then fault("data.subjects")
		  elif ([ $d.subjects[]? | is_id ] | all | not) then fault("data.subjects")
		  elif (($d.subjects | unique | length) != ($d.subjects | length)) then fault("data.subjects")
		  elif (($d.op != "edition.change" and $d.op != "restore" and $d.op != "batch.delete" and ($d.subjects | length) == 0)) then fault("data.subjects")
		  elif ($d.candidateId != null and ($d.candidateId | is_id | not)) then fault("data.candidateId")
		  elif ($d.nextEdition != null and $d.nextEdition != "full" and $d.nextEdition != "lite") then fault("data.nextEdition")
		  elif ($d.op == "edition.change" and ($d.nextEdition != "full" and $d.nextEdition != "lite")) then fault("data.nextEdition")
		  elif (($d.draftRefs | type) != "array" or ($d.draftRefs | length) > 256) then fault("data.draftRefs")
		  elif (([ range(0; ($d.draftRefs | length)) as $i | (lc_valid_draft_item($d.draftRefs[$i])) as $w | select($w != null) | {i:$i, w:$w} ][0]) != null) then fault("data.draftRefs")
		  elif ([ $d.draftRefs[] | (.owner + "|" + .role + "|" + .family) ] | unique | length) != ($d.draftRefs | length) then fault("data.draftRefs")
		  elif (lc_valid_kv_map($d.draftKv; true) | not) then fault("data.draftKv")
		  elif (lc_valid_kv_map($d.savedKv; false) | not) then fault("data.savedKv")
		  elif ($d.loadedKv != null and (lc_valid_kv_map($d.loadedKv; false) | not)) then fault("data.loadedKv")
		  elif ($d.loadedEvidence != null and ($d.loadedEvidence | type) != "object") then fault("data.loadedEvidence")
		  elif ($d.metadata != null and ($d.metadata | type) != "object") then fault("data.metadata")
		  elif (($d.metadataPresent | type) != "boolean") then fault("data.metadataPresent")
		  elif (($d.sim | type) != "object") then fault("data.sim")
		  elif (($d.repairs | type) != "array" or ($d.repairs | length) > 256) then fault("data.repairs")
		  elif ([ $d.repairs[]? |
			  if (type != "object") then "item"
			  elif ((keys | sort) != (["action","candidateId","family","owner","role"] | sort)) then "keys"
			  elif ((.owner | is_lbl) | not) or ((.role | is_lbl) | not) then "slot"
			  elif (.family != "4" and .family != "6" and .family != "both") then "family"
			  elif (.action as $ra | (["retain","replace","local","pause"] | index($ra)) == null) then "action"
			  elif (.candidateId != null and (.candidateId | is_id | not)) then "candidateId"
			  else null end ] | map(select(. != null)) | length) > 0 then fault("data.repairs")
		  elif ([ $d.repairs[] | (.owner + "|" + .role + "|" + .family) ] | unique | length) != ($d.repairs | length) then fault("data.repairs")
		  elif ($d.routeSnapshot != null and ($d.routeSnapshot | type) != "object") then fault("data.routeSnapshot")
		  elif (lc_valid_route_opts($d.routeOptions) | not) then fault("data.routeOptions")
		  elif (($d.disabledSources | type) != "array") or ([ $d.disabledSources[]? | is_id ] | all | not) then fault("data.disabledSources")
		  elif (($d.disabledSources | unique | length) != ($d.disabledSources | length)) then fault("data.disabledSources")
		  elif (($d.localCopyEdits | type) != "array" or ($d.localCopyEdits | length) > 64) then fault("data.localCopyEdits")
		  elif ([ $d.localCopyEdits[]? | select((type != "object") or ((keys | sort) != ["changes","uid"]) or (.uid | is_id | not) or ((.changes | type) != "object")) ] | length) > 0 then fault("data.localCopyEdits")
		  elif (($d.confirmLocalMigration | type) != "boolean") then fault("data.confirmLocalMigration")
		  else {data:$d} end
	end
end
'

# Pure lifecycle model. Evaluated after FSS4_ACL_PURE_JQ + FSS4_REFS_PURE_JQ + FSS4_ROUTES_PURE_JQ.
FSS4_REF_LC_MODEL_JQ='
def lc_nstr($v): if $v == null then "" else ($v | tostring) end;
def lc_canon_kv($kv): reduce (($kv // {}) | to_entries)[] as $e ({}; if $e.value == null then . else .[$e.key] = ($e.value | tostring) end);
def lc_apply_kv_patch($base; $patch): reduce (($patch // {}) | to_entries)[] as $e (($base // {}); if $e.value == null then del(.[$e.key]) else .[$e.key] = ($e.value | tostring) end);
def lc_slot_key($r): ($r.owner + "|" + $r.role + "|" + $r.family);
def lc_cmp_view($v): if $v == "saved" then 0 elif $v == "loaded" then 1 else 2 end;
def lc_node_by_loc($nodes; $loc): if $loc == null then null else ([ $nodes[]? | select(.locator == $loc) ][0] // null) end;
def lc_node_by_uid($nodes; $uid): if $uid == null then null else ([ $nodes[]? | select(.uid == $uid) ][0] // null) end;
def lc_node_by_key($nodes; $key):
	if ($key | type) != "string" then null
	elif ($key | startswith("loc:")) then ($key[4:] | (tonumber? // null)) as $l | lc_node_by_loc($nodes; $l)
	else (lc_node_by_uid($nodes; $key) // lc_node_by_loc($nodes; ($key | (tonumber? // null)))) end;
def lc_ref_at($refs; $k): ([ ($refs // [])[]? | select((lc_slot_key(.)) == $k) ][0] // null);
def lc_max_loc($nodes): [ ($nodes // [])[]? | .locator | select(type == "number") ] as $ls | if ($ls | length) == 0 then 0 else ($ls | max) end;
def lc_uniq_uid($base; $used): if ($used | has($base)) then lc_uniq_uid((($base | .[0:116])) + "_x"; $used) else $base end;
def lc_safe_lbl($s): (lc_nstr($s) | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64]) as $t | if ($t | length) > 0 then $t else "x" end;
def lc_path_str($s): (lc_nstr($s) | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]) as $t | if ($t | length) > 0 then $t else "refs.unknown" end;
def lc_fault_item($code; $path):
	{code:$code, path:lc_path_str($path), retry:"repair", writes:0, requestId:null, expected:null, observed:null};
def lc_node_brief($n):
	{uid:($n.uid // null), locator:($n.locator // null), source:($n.source // "local"),
	 identity:($n.identity // null), type:($n.type // null), state:($n.state // null)};
def lc_route_node($n; $rsNodes):
	(lc_node_by_uid($rsNodes; $n.uid)) as $rn
	| ($n + (if $rn != null then ($rn | {server, host, a, aaaa, nodeA, nodeAAAA} | with_entries(select(.value != null))) else {} end)
	   + (if ($n.server == null and $n.host == null and ($rn == null or ($rn.server == null and $rn.host == null))) and ($n.nodeA == null and ($rn == null or ($rn.nodeA == null))) then {nodeA:1} else {} end));

def lc_b64_fields: ["password","naive_pass","v2ray_json","xray_json","tuic_json","l3_finalmask_json","wg_secret_key","wg_preshared_key","wg_fm_pass","masque_pass","masque_warp_privkey"];
def lc_tracked_fields: [
	"type","server","port","name","method","password","ss_obfs","ss_obfs_host",
	"xray_uuid","xray_prot","xray_encryption","xray_flow","xray_network","xray_network_security","xray_network_security_sni","xray_network_path","xray_network_host",
	"v2ray_uuid","v2ray_network","v2ray_network_security","v2ray_network_security_sni","v2ray_network_path","v2ray_network_host",
	"trojan_uuid","trojan_sni",
	"hy2_server","hy2_port","hy2_pass","hy2_sni",
	"anytls_server","anytls_port","anytls_pass","anytls_sni",
	"naive_server","naive_port","naive_user","naive_pass",
	"l3_proto","l3_domain_strategy","l3_remote_dns","l3_finalmask_json",
	"wg_secret_key","wg_public_key","wg_preshared_key","wg_local_addr","wg_reserved","wg_mtu","wg_keepalive","wg_no_kernel_tun","wg_fm_mode","wg_fm_pass",
	"masque_mode","masque_alpn","masque_sni","masque_fingerprint","masque_pcs","masque_vcn","masque_host","masque_path","masque_user","masque_pass","masque_warp_privkey","masque_warp_pubkey","masque_local_addr","masque_ip_stack",
	"tuic_json","v2ray_json","xray_json","_dialer_proxy","_dialer_proxy_identity"
];
def lc_strict_b64d($s):
	if ($s | type) != "string" or $s == "" then ""
	else
		($s | gsub("[[:space:]]"; "")) as $c
		| if (($c | length) > 0) and ((($c | length) % 4) == 0) and ($c | test("^[A-Za-z0-9+/]+={0,2}$")) then
			(try ($c | @base64d) catch $s)
		  else $s end
	end;
def lc_kv_node_doc($kv; $loc):
	($loc | tostring) as $ls
	| (if (($kv.fss_data_schema // "") == "2") then 2 else 1 end) as $sch
	| if $sch == 2 then
		((try (($kv["fss_node_" + $ls] // "") | gsub("[[:space:]]"; "") | @base64d | fromjson) catch null)
		 | if type == "object" then . else {} end)
	  else
		("ssconf_basic_") as $pre
		| ("_" + $ls) as $suf
		| reduce (($kv // {}) | to_entries)[] as $e ({};
			if (($e.key | startswith($pre)) and ($e.key | endswith($suf)) and (($e.key | length) > (($pre | length) + ($suf | length)))) then
				($e.key[($pre | length):(($e.key | length) - ($suf | length))]) as $f
				| .[$f] = ($e.value | tostring)
			else . end)
	  end;
def lc_norm_field_val($doc; $f; $isLegacy):
	($doc[$f] | if . == null then "" else tostring end) as $v
	| if ($v != "" and ((lc_b64_fields | index($f)) != null) and ($isLegacy or (($doc._b64_mode // "") != "raw" and ($doc._source // "") == "subscribe"))) then
		lc_strict_b64d($v)
	  else $v end;
def lc_parse_kv_rules($kv):
	(rt_parse_rules_str($kv.ss_basic_shunt_rules // "")) as $raw
	| [ range(0; ($raw | length)) as $i
	    | ($raw[$i]) as $r
	    | select(($r | type) == "object")
	    | (($r.id // $r.ruleId // $r.owner // ("rule_" + ($i | tostring))) | tostring) as $rid
	    | ($r + {id:$rid}) ];

def lc_local_copy_plan($req; $refsOp; $nodes; $extras; $draftBaseAll; $g0):
	([ $req.localCopyEdits[]? | {fromUid:.uid, changedFields:(.changes | keys | sort), forceMigrate:$req.confirmLocalMigration,
	     edits:(.changes | with_entries(select(.key == "type" or .key == "ss_obfs" or .key == "ssObfs" or .key == "_dialer_proxy" or .key == "_dialer_proxy_identity")))} ]) as $reqs0
	| (lc_max_loc($nodes) + 1) as $startLoc
	| (reduce ($nodes[]? | select(.uid != null) | .uid) as $u ({}; .[$u] = true)) as $initUsed
	| (reduce range(0; ($reqs0 | length)) as $i ({loc:$startLoc, used:$initUsed, byFrom:{}, bySlot:{}, byFrontSlot:{}, nodeDialerUpdates:[], nodes:[], extras:{}, issues:[]};
		($reqs0[$i]) as $er
		| (lc_node_by_uid($nodes; $er.fromUid)) as $orig
		| if $orig == null then
			.issues = (.issues + [{code:"LOCAL_COPY_SOURCE_MISSING", path:lc_path_str("nodes." + $er.fromUid)}])
		  else
			. as $a
			| (lc_uniq_uid(("lc." + lc_safe_lbl($er.fromUid) + "." + ($a.loc | tostring))[0:120]; $a.used)) as $cuid
			| (norm_type($er.edits.type // null)) as $nt
			| ($orig + {uid:$cuid, locator:$a.loc, source:"local", state:"ready", connectionDigest:null}
			   + (if $nt != null then {type:$nt} else {} end)) as $cnode
			| ($extras[($orig.locator | tostring)] // {ssObfs:"", dialerRaw:"", dialerIdent:""}) as $ex0
			| ($ex0
			   + (if ($er.edits.ss_obfs | type) == "string" then {ssObfs:$er.edits.ss_obfs}
			      elif ($er.edits.ssObfs | type) == "string" then {ssObfs:$er.edits.ssObfs}
			      else {} end)
			   + (if ($er.edits._dialer_proxy | type) == "string" then {dialerRaw:$er.edits._dialer_proxy} else {} end)
			   + (if ($er.edits._dialer_proxy_identity | type) == "string" then {dialerIdent:$er.edits._dialer_proxy_identity} else {} end)) as $cex
			| ([ $draftBaseAll[] | select(.binding == "fixed" and ((.uid != null and .uid == $er.fromUid) or (.uid == null and .locator == $orig.locator))) | lc_slot_key(.) ]) as $allFixedSlots
			| ([ $draftBaseAll[] | select(.front == "fixed" and .frontUid != null and .frontUid == $er.fromUid) | lc_slot_key(.) ]) as $allFrontSlots
			| ([ $nodes[]? | select(.locator != null and .locator != $orig.locator)
			     | ($extras[(.locator | tostring)] // {}) as $nex
			     | (parse_dialer($nex.dialerRaw // "")) as $ndp
			     | select(($ndp.invalid | not) and ($ndp.stop | not) and $ndp.loc == $orig.locator
			              and (($nex.dialerIdent // "") == "" or ($orig.identity // null) == null or $nex.dialerIdent == $orig.identity))
			     | . ]) as $allDialerOwners
			| ($er.forceMigrate or $req.confirmLocalMigration) as $doMig
			| ((if $doMig then $allFixedSlots else [] end) | unique | sort) as $migFixedSlots
			| ((if $doMig then $allFrontSlots else [] end) | unique | sort) as $migFrontSlots
			| ((if $doMig then $allDialerOwners else [] end)) as $migDialerOwners
			| (($migFixedSlots + $migFrontSlots) | unique | sort) as $migSlots
			| ([ $migDialerOwners[] | (.uid // ("loc:" + (.locator | tostring))) ] | unique | sort) as $migDialerKeys
			| ([ $migDialerOwners[] | {ownerLoc:.locator, ownerUid:(.uid // null), fromLoc:$orig.locator, fromUid:$er.fromUid, toLoc:$a.loc, toUid:$cuid, toIdent:($orig.identity // "")} ]) as $dialerUpds
			| .used[$cuid] = true
			| .nodes += [$cnode]
			| .extras[($a.loc | tostring)] = $cex
			| .byFrom[$er.fromUid] = {fromUid:$er.fromUid, copyUid:$cuid, locator:$a.loc, source:"local",
			    identity:($orig.identity // null), type:($cnode.type // null), changedFields:($er.changedFields | unique | sort),
			    originalRetained:true, resyncOverwrite:false,
			    refMigration:(if (($migSlots | length) > 0 or ($migDialerKeys | length) > 0) then "confirmed_in_preview" else "confirm_required" end),
			    migratedSlots:$migSlots, migratedDialerNodes:$migDialerKeys}
			| (reduce $migFixedSlots[] as $sk ({}; .[$sk] = {uid:$cuid, locator:$a.loc})) as $sm
			| (reduce $migFrontSlots[] as $sk ({}; .[$sk] = {front:"fixed", frontUid:$cuid})) as $sfm
			| .bySlot = (.bySlot + $sm)
			| .byFrontSlot = (.byFrontSlot + $sfm)
			| .nodeDialerUpdates += $dialerUpds
			| .loc = ($a.loc + 1)
		  end)) as $cp
	| {
		copies:($cp.byFrom | to_entries | map(.value)),
		byFrom:$cp.byFrom, bySlot:$cp.bySlot, byFrontSlot:$cp.byFrontSlot,
		nodeDialerUpdates:$cp.nodeDialerUpdates,
		issues:$cp.issues,
		nodes:$cp.nodes, extras:$cp.extras
	};

# Candidate placement check on an arbitrary slot ref reusing refs.plan chain and capability helpers.
# Distinguishes landing replacement vs branch-level dialer replacement vs node-level dialer replacement.
def lc_eval_slot_candidate($g; $r; $cid; $removeLocs):
	($g.byUid[$cid] // null) as $cn
	| if $cid == null or $cn == null or ($cn.state != null and $cn.state != "ready") then {ok:false, reason:"CANDIDATE_MISSING"}
	  elif ($removeLocs | index($cn.locator)) != null then {ok:false, reason:"CANDIDATE_SELF"}
	  else
		(expand_ref_chain($g; $r)) as $cr
		| ($cr.seq // []) as $seq
		| ([ range(0; ($seq | length)) as $k | select(($removeLocs | index($seq[$k])) != null) | $k ]) as $remIdxAll
		| ((($remIdxAll | index(0)) != null)
		   or ($cr.code == "REFERENCE_DANGLING")
		   or ($cr.code == "REFERENCE_PENDING")
		   or ($r.binding == "fixed" and $r.locator != null and ($removeLocs | index($r.locator)) != null)) as $landHit
		| ([ $remIdxAll[] | select(. > 0) ]) as $frontRemIdx
		| (($r.front == "fixed") and (($cr.code == "FRONT_DANGLING") or ($cr.code == "FRONT_PENDING"))) as $branchBroken
		| if $landHit then
			if (($frontRemIdx | length) > 0 and $r.front == "fixed") then {ok:false, reason:"IN_USE"}
			elif ($r.front == "fixed" and $r.frontUid != null and $r.frontUid == $cid) then {ok:false, reason:"CANDIDATE_SELF"}
			else
				($r + {binding:"fixed", uid:$cid, locator:$cn.locator}) as $r2
				| (expand_ref_chain($g; $r2)) as $ec
				| if ($ec.kind != "node") or ($ec.code != null) then {ok:false, reason:($ec.code // "REFERENCE_DANGLING")}
				  elif ([ $ec.seq[] | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0 then {ok:false, reason:"IN_USE"}
				  else
					($g.byLoc[($ec.loc | tostring)] // {type:null}) as $land
					| (node_cap($land; $g.extras; $g.edition; $g.anytlsUdp)[node_required_cap($r; $g.kvFlags)] == true) as $landOk
					| (reduce $ec.seq[1:][] as $fl (true; . and front_cap_at($g; $fl))) as $frontsOk
					| if (($landOk | not) or ($frontsOk | not)) then {ok:false, reason:"CAPABILITY_LOSS"}
					  else {ok:true, mode:"landing", path:($ec.path // []), nextRef:$r2, nodeDialerPatch:null} end
				  end
			end
		  elif (($frontRemIdx | length) > 1) then {ok:false, reason:"IN_USE"}
		  elif (($frontRemIdx | length) == 1) or $branchBroken then
			($frontRemIdx[0] // 1) as $remIdx
			| (if ($remIdx == 1 and $r.role == "service" and $r.family == "6" and $r.binding == "inherit" and $r.front == "inherit") then
				($g.refByKey[($r.owner + "|" + $r.role + "|4")] // null)
			   else null end) as $r4Inh
			| (($r.front == "fixed" and $remIdx == 1) or ($r4Inh != null and $r4Inh.front == "fixed" and $remIdx == 1)) as $isBranchFront
			| if $isBranchFront then
				if (($seq | length) > 0 and $cn.locator == $seq[0]) then {ok:false, reason:"CANDIDATE_SELF"}
				else
					($r + {front:"fixed", frontUid:$cid}) as $r2
					| (expand_ref_chain($g; $r2)) as $ec
					| if ($ec.kind != "node") or ($ec.code != null) then {ok:false, reason:($ec.code // "FRONT_DANGLING")}
					  elif ([ $ec.seq[] | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0 then {ok:false, reason:"IN_USE"}
					  else
						($g.byLoc[($ec.loc | tostring)] // {type:null}) as $land
						| (node_cap($land; $g.extras; $g.edition; $g.anytlsUdp)[node_required_cap($r; $g.kvFlags)] == true) as $landOk
						| (reduce $ec.seq[1:][] as $fl (true; . and front_cap_at($g; $fl))) as $frontsOk
						| if (($landOk | not) or ($frontsOk | not)) then {ok:false, reason:"CAPABILITY_LOSS"}
						  else {ok:true, mode:"branch_front", path:($ec.path // []), nextRef:$r2, nodeDialerPatch:null} end
					  end
				end
			  else
				($seq[($remIdx - 1)]) as $ownerLoc
				| ($seq[$remIdx]) as $fromLoc
				| if (($seq[:$remIdx] | index($cn.locator)) != null) then {ok:false, reason:"CANDIDATE_SELF"}
				  else
					($ownerLoc | tostring) as $ols
					| (($g.extras[$ols] // {ssObfs:"", dialerRaw:"", dialerIdent:""}) + {dialerRaw:($cn.locator | tostring), dialerIdent:($cn.identity // "")}) as $newEx
					| ($g | .extras[$ols] = $newEx) as $g2
					| (expand_ref_chain($g2; $r)) as $ec
					| if ($ec.kind != "node") or ($ec.code != null) then {ok:false, reason:($ec.code // "FRONT_DANGLING")}
					  elif ([ $ec.seq[] | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0 then {ok:false, reason:"IN_USE"}
					  else
						($g2.byLoc[($ec.loc | tostring)] // {type:null}) as $land
						| (node_cap($land; $g2.extras; $g2.edition; $g2.anytlsUdp)[node_required_cap($r; $g2.kvFlags)] == true) as $landOk
						| (reduce $ec.seq[1:][] as $fl (true; . and front_cap_at($g2; $fl))) as $frontsOk
						| if (($landOk | not) or ($frontsOk | not)) then {ok:false, reason:"CAPABILITY_LOSS"}
						  else
							{ok:true, mode:"node_front", path:($ec.path // []), nextRef:$r,
							 nodeDialerPatch:{
								ownerLoc:$ownerLoc,
								ownerUid:(($g.byLoc[$ols] // {}).uid // null),
								fromLoc:$fromLoc,
								fromUid:(($g.byLoc[($fromLoc | tostring)] // {}).uid // null),
								toLoc:$cn.locator,
								toUid:$cid,
								toIdent:($cn.identity // "")
							 }}
						  end
					  end
				  end
			  end
		  else
			($r + {binding:"fixed", uid:$cid, locator:$cn.locator}) as $r2
			| (expand_ref_chain($g; $r2)) as $ec
			| if ($ec.kind != "node") or ($ec.code != null) then {ok:false, reason:($ec.code // "REFERENCE_DANGLING")}
			  elif ([ $ec.seq[] | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0 then {ok:false, reason:"IN_USE"}
			  else
				($g.byLoc[($ec.loc | tostring)] // {type:null}) as $land
				| (node_cap($land; $g.extras; $g.edition; $g.anytlsUdp)[node_required_cap($r; $g.kvFlags)] == true) as $landOk
				| (reduce $ec.seq[1:][] as $fl (true; . and front_cap_at($g; $fl))) as $frontsOk
				| if (($landOk | not) or ($frontsOk | not)) then {ok:false, reason:"CAPABILITY_LOSS"}
				  else {ok:true, mode:"landing", path:($ec.path // []), nextRef:$r2, nodeDialerPatch:null} end
			  end
		  end
	  end;

def lc_eval_unbound_dialer_candidate($g; $landLoc; $cid; $removeLocs):
	($g.byUid[$cid] // null) as $cn
	| if $cid == null or $cn == null or ($cn.state != null and $cn.state != "ready") then {ok:false, reason:"CANDIDATE_MISSING"}
	  elif ($removeLocs | index($cn.locator)) != null then {ok:false, reason:"CANDIDATE_SELF"}
	  else
		(walk_node_fronts($g; $landLoc)) as $w
		| ($w.seq // []) as $seq
		| ([ range(1; ($seq | length)) as $k | select(($removeLocs | index($seq[$k])) != null) | $k ]) as $frem
		| if ($frem | length) != 1 then {ok:false, reason:"IN_USE"}
		  else
			($frem[0]) as $remIdx
			| ($seq[($remIdx - 1)]) as $ownerLoc
			| ($seq[$remIdx]) as $fromLoc
			| if (($seq[:$remIdx] | index($cn.locator)) != null) then {ok:false, reason:"CANDIDATE_SELF"}
			  else
				($ownerLoc | tostring) as $ols
				| (($g.extras[$ols] // {ssObfs:"", dialerRaw:"", dialerIdent:""}) + {dialerRaw:($cn.locator | tostring), dialerIdent:($cn.identity // "")}) as $newEx
				| ($g | .extras[$ols] = $newEx) as $g2
				| (walk_node_fronts($g2; $landLoc)) as $w2
				| if ($w2.code != null) then {ok:false, reason:$w2.code}
				  elif ([ $w2.seq[] | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0 then {ok:false, reason:"IN_USE"}
				  elif (reduce $w2.seq[1:][] as $fl (true; . and front_cap_at($g2; $fl))) | not then {ok:false, reason:"CAPABILITY_LOSS"}
				  else
					{ok:true, mode:"node_front", path:([($w2.seq | reverse)[] | key_of_loc($g2; .)] | .[:8]),
					 nodeDialerPatch:{
						ownerLoc:$ownerLoc,
						ownerUid:(($g.byLoc[$ols] // {}).uid // null),
						fromLoc:$fromLoc,
						fromUid:(($g.byLoc[($fromLoc | tostring)] // {}).uid // null),
						toLoc:$cn.locator,
						toUid:$cid,
						toIdent:($cn.identity // "")
					 }}
				  end
			  end
		  end
	  end;

def lc_refresh_additions($savedNodes; $candNodes; $refsSubjects; $refCtx; $refPlan):
	if ($refCtx.mode != "ok" or $refCtx.inc == null) then {nodes:[], extras:{}}
	else
		(if ($refCtx.profile | type) == "string" and ($refCtx.profile | length) > 0 then [$refCtx.profile] else $refsSubjects end) as $pSrcs
		| ($pSrcs[0] // $refsSubjects[0] // "local") as $p0
		| (lc_max_loc($candNodes) + 1) as $startLoc
		| (reduce ($candNodes[]? | select(.uid != null) | .uid) as $u ({}; .[$u] = true)) as $initUsed
		| (reduce ($candNodes[]? | select(.locator != null) | (.locator | tostring)) as $l ({}; .[$l] = true)) as $initLocs
		| (reduce ($refCtx.inc[]) as $raw ({loc:$startLoc, used:$initUsed, locs:$initLocs, nodes:[], extras:{}};
			if ($raw | type) != "object" then .
			else
				(norm_incoming($raw; $p0)) as $ni
				| ($ni.source // $p0) as $src
				| ($ni.identity // null) as $ident
				| (any($savedNodes[]?; . as $sn | (($pSrcs | index($sn.source)) != null and refresh_ident_match($ni; $sn.identity; $sn.source))
				                       or ($ni.uid != null and $sn.uid != null and $sn.uid == $ni.uid))) as $matchedSaved
				| ($ni.locator != null and lc_node_by_loc($savedNodes; $ni.locator) != null) as $collidesSavedLoc
				| if ($matchedSaved or $collidesSavedLoc) then .
				  else
					. as $a
					| (if ($ni.locator != null and ($a.locs[($ni.locator | tostring)] != true)) then $ni.locator else $a.loc end) as $aloc
					| (if $ni.uid != null and ($a.used[$ni.uid] != true) then $ni.uid
					   else lc_uniq_uid(($src + ":" + ($ident // ("new_" + ($aloc | tostring))))[0:120]; $a.used) end) as $auid
					| ($a
					   | .used[$auid] = true
					   | .locs[($aloc | tostring)] = true
					   | .nodes += [{uid:$auid, source:$src, identity:$ident, locator:$aloc, type:$ni.type,
					                 state:(if $ident != null then "ready" else "pending" end), connectionDigest:null}]
					   | .extras[($aloc | tostring)] = {ssObfs:($ni.ssObfs // ""), dialerRaw:lc_nstr($raw._dialer_proxy), dialerIdent:lc_nstr($raw._dialer_proxy_identity)}
					   | .loc = (if $aloc >= $a.loc then ($aloc + 1) else $a.loc end))
				  end
			end)) as $acc
		| {nodes:$acc.nodes, extras:$acc.extras}
	end;

# Restore selection by source+identity. Exclusions are listed and block confirmation (never silently dropped).
def lc_prepare_restore($rawSubs; $uidSubs; $rawRestore; $savedNodes; $mum):
	([ $savedNodes[] | select(.uid != null and (.uid as $u | ($uidSubs | index($u)) != null) and .identity != null)
	   | {source:(.source // "local"), identity:.identity} ]
	 + [ ($mum // [])[] | select(.uid != null and (.uid as $u | ($uidSubs | index($u)) != null) and .identity != null)
	     | {source:(.source // "local"), identity:.identity} ]
	 + [ $rawSubs[]? | select(type == "string" and test(":")) | (split(":")) as $sp
	     | {source:$sp[0], identity:($sp[1:] | join(":"))} | select(.source != "" and .identity != "") ]) as $subjPairs
	| ($rawRestore // []) as $allItems
	| (([ $allItems[]? | select(type == "object") | (norm_incoming(.; null) | .locator) | select(. != null) ] + [ $savedNodes[] | .locator | select(. != null) ]) | max) as $maxL0
	| ((if $maxL0 == null then 0 else $maxL0 end) + 1) as $startLoc
	| (reduce ($savedNodes[]? | select(.uid != null) | .uid) as $u ({}; .[$u] = true)) as $u0
	| (reduce ($mum[]? | select(.uid != null) | .uid) as $u ($u0; .[$u] = true)) as $initUsed
	| (reduce range(0; ($allItems | length)) as $i ({loc:$startLoc, used:$initUsed, restRaw:[], selected:[], excluded:[]};
		($allItems[$i]) as $raw
		| if ($raw | type) != "object" then
			.excluded += [{index:$i, locator:null, source:null, identity:null, reason:"RESTORE_INVALID_ENTRY"}]
		  else
			(norm_incoming($raw; null)) as $ni
			| ($ni.identity // null) as $ident
			| ($ni.source // null) as $srcRaw
			| (if ($srcRaw | type) == "string" and ($srcRaw | length) > 0 then $srcRaw else "local" end) as $srcEff
			| ($ni.locator // null) as $loc0
			| ($ni.uid // null) as $rawUid
			| (any($subjPairs[]; .source == $srcEff and .identity == $ident)) as $pairHit
			| if ($ident == null or ($ident | tostring) == "") then
				.excluded += [{index:$i, locator:$loc0, source:$srcEff, identity:null, reason:"RESTORE_IDENTITY_MISSING"}]
			  elif (($rawSubs | length) > 0 and ($pairHit | not)) then
				.excluded += [{index:$i, locator:$loc0, source:$srcEff, identity:$ident, reason:"RESTORE_FILTERED_BY_SUBJECTS"}]
			  else
				([ $savedNodes[] | select(.identity == $ident and (.source // "local") == $srcEff) ][0] // null) as $sm
				| ([ ($mum // [])[] | select(.identity == $ident and .source == $srcEff) ][0] // null) as $mm
				| (if $loc0 != null then {loc:$loc0, mode:"backup_locator"}
				   elif $sm != null then {loc:$sm.locator, mode:"matched_saved_locator"}
				   elif ($mm != null and $mm.locator != null) then {loc:$mm.locator, mode:"matched_meta_locator"}
				   else {loc:.loc, mode:"assigned_new_locator"} end) as $lm
				| (if $rawUid != null then {uid:$rawUid, assigned:false}
				   elif ($sm != null and $sm.uid != null) then {uid:$sm.uid, assigned:false}
				   elif ($mm != null and $mm.uid != null) then {uid:$mm.uid, assigned:false}
				   else {uid:lc_uniq_uid(("lr." + lc_safe_lbl($srcEff) + "." + lc_safe_lbl($ident))[0:120]; .used), assigned:true} end) as $um
				| ($raw + {locator:$lm.loc, _id:($lm.loc | tostring), uid:$um.uid, identity:$ident, source:$srcEff}) as $prep
				| .restRaw += [$prep]
				| .selected += [{index:$i, locator:$lm.loc, source:$srcEff, identity:$ident, uid:$um.uid, locatorMode:$lm.mode, uidAssigned:$um.assigned}]
				| if $um.uid != null then .used[$um.uid] = true else . end
				| .loc = (if ($lm.loc | type) == "number" and $lm.loc >= .loc then ($lm.loc + 1) else .loc end)
			  end
		  end)) as $pr
	| {restRaw:$pr.restRaw, selected:$pr.selected, excluded:$pr.excluded};

def lc_apply_dialer_patches($extras; $patches):
	reduce ($patches // [])[] as $p (($extras // {});
		($p.ownerLoc | tostring) as $ols
		| .[$ols] = ((.[$ols] // {ssObfs:"", dialerRaw:"", dialerIdent:""}) + {dialerRaw:($p.toLoc | tostring), dialerIdent:($p.toIdent // "")}));

def lc_dedup_dialer_patches($patches):
	(reduce ($patches // [])[] as $p ({byOwner:{}, order:[]};
		($p.ownerLoc | tostring) as $k
		| (if (.byOwner | has($k)) then . else .order += [$k] end)
		| .byOwner[$k] = $p)) as $acc
	| [ $acc.order[] as $k | $acc.byOwner[$k] ];

def lc_unbound_candidates($g; $landLoc; $removeLocs):
	(reduce ($g.nodes // [])[] as $n ({seen:{}, candidates:[], rejected:{}};
		($n.uid // null) as $u
		| if ($u != null and ($u | type) == "string" and (.seen[$u] != true)) then
			.seen[$u] = true
			| (lc_eval_unbound_dialer_candidate($g; $landLoc; $u; $removeLocs)) as $res
			| if $res.ok then .candidates += [$u] else .rejected[$u] = $res.reason end
		  else . end)) as $acc
	| {candidates:($acc.candidates | sort), rejected:$acc.rejected};

def lc_unbound_indirect_for_view($viewName; $g; $removeLocs):
	([ $g.refs[]? | expand_ref_chain($g; .) | select(.kind == "node" and .loc != null) | .loc ] | unique) as $boundLandLocs
	| [ ($g.nodes // [])[]? as $n
	    | select($n.locator != null and (($removeLocs | index($n.locator)) == null) and (($boundLandLocs | index($n.locator)) == null))
	    | (walk_node_fronts($g; $n.locator)) as $w
	    | ([ $w.seq[1:][]? | select(. as $x | ($removeLocs | index($x)) != null) ]) as $hitFronts
	    | select(($hitFronts | length) > 0)
	    | (key_of_loc($g; $n.locator)) as $nKey
	    | (lc_safe_lbl($nKey)) as $owner
	    | {
	        view:$viewName, owner:$owner, role:"indirect_landing", family:"both",
	        slotKey:($owner + "|indirect_landing|both"),
	        landingLoc:$n.locator, landingUid:($n.uid // null), landingKey:$nKey,
	        hitFrontLocs:$hitFronts,
	        hitFrontKeys:([ $hitFronts[] | key_of_loc($g; .) ] | unique | sort),
	        seq:$w.seq,
	        path:([ ($w.seq | reverse)[] | key_of_loc($g; .) ] | .[:8])
	      } ];
'

FSS4_REF_LC_MODEL_B_JQ='
def build_lc_stage1:
	. as $vp
	| ($vp.req) as $req
	| ($vp.savedView) as $sv
	| ($sv.nodes // []) as $savedNodes
	| ($vp.candViewBase) as $candBaseIn
	| (if (($req.draftKv // {}) | length) > 0 then $candBaseIn else $sv end) as $candBase
	| ($candBase.refs // []) as $candBaseRefs
	| (overlay_draft($candBaseRefs; ($req.draftRefs // []))) as $draftBaseAll
	| (if $req.op == "profile.disable" then "subscription.refresh" else $req.op end) as $refsOp
	| ($req.subjects // []) as $rawSubjects
	| (reduce $rawSubjects[] as $s ([]; . as $a
		| (if ($s | startswith("loc:")) then
				($s[4:] | (tonumber? // null)) as $ll
				| (lc_node_by_loc($savedNodes; $ll)) as $mn
				| (if ($mn != null and ($mn.uid // null) != null) then $mn.uid else $s end)
		   else $s end) as $mapped
		| if ($a | index($mapped)) == null then $a + [$mapped] else $a end)) as $refsSubjects
	| (if $req.op == "profile.disable" then
			(($req.sim // {}) + {refreshResult: (($req.sim.refreshResult // {status:"unchanged", profile:($refsSubjects[0] // null)}))})
	   else ($req.sim // {}) end) as $simRaw
	| ($simRaw + {nodeOverrides:(if ($simRaw.nodeOverrides | type) == "object" then $simRaw.nodeOverrides else {} end)}) as $simBase
	| (refresh_context($refsOp; $simBase)) as $refCtx
	| ($req.candidateId // null) as $candidateId
	| ($vp.baseEdition // "full") as $baseEd
	| ($req.nextEdition // $baseEd) as $capEd
	| ($vp.anytlsUdp // "0") as $au
	| (make_graph($candBase; {}; $au; $capEd; false)) as $gCandBase
	| (subject_resolve($savedNodes; ($vp.metaUidMap // []); $refsSubjects)) as $delRes
	| (if ($refsOp == "delete" or $refsOp == "batch.delete") then $delRes
	   elif ($refsOp == "profile.purge" or $refsOp == "profile.remove") then
			{unresIdx:[($refsSubjects | to_entries)[] | select(. as $e | ([$savedNodes[] | select(.source == $e.value)] | length) == 0) | .key],
			 locs:(if $refsOp == "profile.purge" then [$savedNodes[] | select(.source as $s | ($refsSubjects | index($s)) != null) | .locator] else [] end),
			 conflicts:[]}
	   else {unresIdx:[], locs:[], conflicts:[]} end) as $subjInfo
	| (refresh_plan($savedNodes; $refsSubjects; $refCtx)) as $refPlan
	| (merge_unique_locs($subjInfo.locs + ($refPlan.extraRem // []))) as $baseRemoveLocs
	| (lc_local_copy_plan($req; $refsOp; ($candBase.nodes // []); ($candBase.extras // {}); $draftBaseAll; $gCandBase)) as $lcPlan
	| (lc_apply_dialer_patches((($candBase.extras // {}) + $lcPlan.extras); $lcPlan.nodeDialerUpdates)) as $candCopiesExtras
	| ($candBase + {nodes:(($candBase.nodes // []) + $lcPlan.nodes), extras:$candCopiesExtras}) as $candWithCopies
	| (make_graph($candWithCopies + {refs:$draftBaseAll}; {}; $au; $capEd; false)) as $gLocBase
	| (reduce ($req.repairs[]? | select(.action == "local" and $refsOp != "profile.remove")) as $rp
		({locs:[], skipped:[], issues:[]};
			(lc_slot_key($rp)) as $sk
			| (if $rp.role == "indirect_landing" then
				([ ($candWithCopies.nodes // [])[]? | select(lc_safe_lbl(key_of_loc($gLocBase; .locator)) == $rp.owner) ][0] // null) as $un
				| if $un != null then
					(walk_node_fronts($gLocBase; $un.locator)) as $uw
					| ([ ($uw.seq[1:] // [])[] | select(. as $x | ($baseRemoveLocs | index($x)) != null) ])
				  else [] end
			   else
				(lc_ref_at($draftBaseAll; $sk)) as $dr
				| if $dr != null then
					(expand_ref_chain($gLocBase; $dr)) as $ec
					| ([ ($ec.seq // [])[] | select(. as $x | ($baseRemoveLocs | index($x)) != null) ]) as $hitBase
					| if ($hitBase | length) > 0 then $hitBase
					  elif ($ec.loc != null and lc_node_by_loc($candWithCopies.nodes; $ec.loc) != null) then [$ec.loc]
					  else [] end
				  else [] end
			   end) as $targetLocs
			| if ($targetLocs | length) > 0 then
				reduce $targetLocs[] as $tl (.; if (.locs | index($tl)) == null then .locs += [$tl] else . end)
			  else
				.skipped += [{owner:$rp.owner, role:$rp.role, family:$rp.family, action:"local", reason:"LOCALIZE_TARGET_MISSING"}]
				| .issues += [{code:"LOCALIZE_TARGET_MISSING", path:lc_path_str("repairs." + ($sk | gsub("[|]"; ".")))}]
			  end)) as $locPlan
	| ($locPlan.locs | sort) as $localizeLocs
	| ([ $baseRemoveLocs[] | select(. as $l | ($localizeLocs | index($l)) == null) ]) as $removeLocs
	| (lc_prepare_restore($rawSubjects; $refsSubjects; ($simBase.restoreNodes // []); $savedNodes; ($vp.metaUidMap // []))) as $restPrep
	| (((($req.sim // {}) | has("restoreNodes")) and (($req.sim.restoreNodes | type) == "array"))) as $restoreHasInput
	| ($simBase + (if $refsOp == "restore" then {restoreNodes:(if $restoreHasInput then $restPrep.restRaw else null end)} else {} end)) as $simForRefs
	| ($simForRefs.nodeOverrides // {}) as $simOvBase
	| (reduce (($refPlan.ov // {}) | to_entries)[] as $e ($simOvBase; .[$e.key] = ((.[$e.key] // {}) + $e.value))) as $mergedOvRaw
	| (norm_overrides($mergedOvRaw)) as $mergedOv
	| (apply_overrides($candWithCopies; $mergedOv)) as $candBase1
	| (reduce ($candBase1.nodes // [])[] as $n ([]; . + [ (if ($localizeLocs | index($n.locator)) != null then ($n + {source:"local"}) else $n end) ])) as $candLocNodes
	| ($candBase1 + {nodes:$candLocNodes}) as $candLocView
	| (if ($refsOp == "subscription.refresh") then lc_refresh_additions($savedNodes; ($candLocView.nodes // []); $refsSubjects; $refCtx; $refPlan) else {nodes:[], extras:{}} end) as $refreshAdd
	| ($candLocView + {nodes:(($candLocView.nodes // []) + $refreshAdd.nodes), extras:(($candLocView.extras // {}) + $refreshAdd.extras)}) as $candPostRefresh
	| (if ($refsOp == "restore") then $restPrep.restRaw else [] end) as $restInRaw
	| (if ($refsOp == "edition.change" and $req.nextEdition == "full") then
		(norm_quarantine_list($vp.metaQuarantine // []) + norm_quarantine_list($simForRefs.quarantineIndex // []))
		| (reduce .[] as $q ({seen:{}, list:[]};
			(($q.locator | tostring) + "|" + ($q.uid // "")) as $qk
			| if .seen[$qk] == true then . else .seen[$qk] = true | .list += [$q] end) | .list)
	   else [] end) as $quarRestoreIn
	| (if ($refsOp == "restore") then restore_apply($candPostRefresh; $restInRaw)
	   elif (($quarRestoreIn | length) > 0) then restore_apply($candPostRefresh; $quarRestoreIn)
	   else {nodes:$candPostRefresh.nodes, extras:$candPostRefresh.extras, conflicts:[]} end) as $restAcc0
	| ($restAcc0.nodes | map(. as $nn | (if ($localizeLocs | index($nn.locator)) != null then ($nn + {source:"local"}) else $nn end))) as $propNodesLocal
	| ($restAcc0 + {nodes:$propNodesLocal}) as $restAcc
	| (if ($req.op == "profile.remove") then
			[ $savedNodes[] | select(.source as $s | ($refsSubjects | index($s)) != null)
			  | {uid:(.uid // null), locator:.locator, identity:(.identity // null), fromSource:.source, toSource:"local"} ]
	   else [] end) as $profUnbind
	| ([ $savedNodes[] | select(.locator as $l | ($localizeLocs | index($l)) != null)
	     | {uid:(.uid // null), locator:.locator, identity:(.identity // null), fromSource:.source, toSource:"local"} ]) as $rowLocalUnbind
	| (reduce ($profUnbind + $rowLocalUnbind)[] as $u ([]; if any(.[]; .locator == $u.locator) then . else . + [$u] end)) as $unbindList
	| ($candPostRefresh + {nodes:$restAcc.nodes, extras:$restAcc.extras}) as $afterBasePrePatchView
	| (make_graph($afterBasePrePatchView + {refs:$draftBaseAll}; {}; $au; $capEd; false)) as $gCandEval
	| (reduce ($req.repairs // [])[] as $rp ({}; .[lc_slot_key($rp)] = $rp)) as $repBySlotStage
	| (if ($candidateId != null) then
			(reduce range(0; ($draftBaseAll | length)) as $i ({list:($draftBaseAll | map(.)), applied:[], rejected:[], dialerPatches:[]};
				($draftBaseAll[$i]) as $dr
				| (lc_slot_key($dr)) as $dsk
				| if ($repBySlotStage | has($dsk)) then .
				  else
					(expand_ref_chain($gCandEval; $dr)) as $cr0
					| (([$cr0.seq[]? | select(. as $x | ($removeLocs | index($x)) != null)] | length) > 0 or ($dr.locator != null and ($removeLocs | index($dr.locator)) != null)) as $hitR
					| if ($hitR and ($dr.binding == "fixed" or $dr.binding == "follow" or $dr.binding == "inherit")) then
						(lc_eval_slot_candidate($gCandEval; $dr; $candidateId; $removeLocs)) as $ev
						| if ($dr.binding == "follow" or $dr.binding == "inherit") then
							if ($ev.ok and $ev.mode == "branch_front") then
								((.list[$i] = $ev.nextRef) | (.applied += [$dsk]))
							elif ($ev.ok and $ev.mode == "node_front" and $ev.nodeDialerPatch != null) then
								((.dialerPatches += [$ev.nodeDialerPatch]) | (.applied += [$dsk]))
							else . end
						  else
							if $ev.ok then
								if ($ev.mode == "node_front" and $ev.nodeDialerPatch != null) then
									((.dialerPatches += [$ev.nodeDialerPatch]) | (.applied += [$dsk]))
								else
									((.list[$i] = $ev.nextRef) | (.applied += [$dsk]))
								end
							else (.rejected += [{owner:$dr.owner, role:$dr.role, family:$dr.family, reason:$ev.reason}]) end
						  end
					  else . end
				  end))
		 else {list:$draftBaseAll, applied:[], rejected:[], dialerPatches:[]} end) as $batchRes
	| (reduce ($lcPlan.bySlot | to_entries)[] as $m ($batchRes;
		. as $a
		| ([range(0; ($a.list | length)) as $i | select(lc_slot_key($a.list[$i]) == $m.key) | $i][0]) as $ix
		| if $ix != null then .list[$ix] = (.list[$ix] + {binding:"fixed", uid:$m.value.uid, locator:$m.value.locator}) else . end)) as $afterCopyLanding
	| (reduce ($lcPlan.byFrontSlot | to_entries)[] as $m ($afterCopyLanding;
		. as $a
		| ([range(0; ($a.list | length)) as $i | select(lc_slot_key($a.list[$i]) == $m.key) | $i][0]) as $ix
		| if $ix != null then .list[$ix] = (.list[$ix] + {front:"fixed", frontUid:$m.value.frontUid}) else . end)) as $afterCopyMig
	| (reduce $req.repairs[] as $rp ({list:$afterCopyMig.list, skipped:($locPlan.skipped // []), dialerPatches:($lcPlan.nodeDialerUpdates + $batchRes.dialerPatches)};
		(lc_slot_key($rp)) as $sk
		| if $rp.role == "indirect_landing" then
			([ ($afterBasePrePatchView.nodes // [])[]? | select(lc_safe_lbl(key_of_loc($gCandEval; .locator)) == $rp.owner) ][0] // null) as $un
			| if $un == null then
				if $rp.action == "local" then . else .skipped += [{owner:$rp.owner, role:$rp.role, family:$rp.family, action:$rp.action, reason:"SLOT_NOT_FOUND"}] end
			  elif $rp.action == "retain" or $rp.action == "local" or $rp.action == "pause" then .
			  elif $rp.action == "replace" then
				($rp.candidateId // $candidateId) as $cid
				| (lc_eval_unbound_dialer_candidate($gCandEval; $un.locator; $cid; $removeLocs)) as $ev
				| if ($ev.ok and $ev.nodeDialerPatch != null) then .dialerPatches += [$ev.nodeDialerPatch]
				  else .skipped += [{owner:$rp.owner, role:$rp.role, family:$rp.family, action:$rp.action, reason:($ev.reason // "CANDIDATE_MISSING")}] end
			  else . end
		  else
			([range(0; (.list | length)) as $i | select(lc_slot_key(.list[$i]) == $sk) | $i][0]) as $ix
			| if $ix == null then
				if $rp.action == "local" then . else .skipped += [{owner:$rp.owner, role:$rp.role, family:$rp.family, action:$rp.action, reason:"SLOT_NOT_FOUND"}] end
			  elif $rp.action == "retain" then
				((lc_ref_at($draftBaseAll; $sk)) // .list[$ix]) as $origR
				| .list[$ix] = $origR
			  elif $rp.action == "local" then .
			  elif $rp.action == "pause" then
				((lc_ref_at($draftBaseAll; $sk)) // .list[$ix]) as $origR
				| .list[$ix] = ($origR + {active:false})
			  elif $rp.action == "replace" then
				($rp.candidateId // $candidateId) as $cid
				| ((lc_ref_at($draftBaseAll; $sk)) // .list[$ix]) as $origR
				| (lc_eval_slot_candidate($gCandEval; $origR; $cid; $removeLocs)) as $ev
				| if $ev.ok then
					if ($ev.mode == "node_front" and $ev.nodeDialerPatch != null) then
						(.list[$ix] = $origR) | (.dialerPatches += [$ev.nodeDialerPatch])
					else .list[$ix] = $ev.nextRef end
				  else .skipped += [{owner:$rp.owner, role:$rp.role, family:$rp.family, action:$rp.action, reason:$ev.reason}] end
			  else . end
		  end)) as $rpAcc
	| ($rpAcc.list) as $finalDraftRefs
	| (lc_dedup_dialer_patches($rpAcc.dialerPatches)) as $nodeDialerChanges
	| (lc_apply_dialer_patches($afterBasePrePatchView.extras; $nodeDialerChanges)) as $afterExtrasPatched
	| ($afterBasePrePatchView + {extras:$afterExtrasPatched}) as $afterBaseView
	| (lc_apply_dialer_patches($candPostRefresh.extras; $nodeDialerChanges)) as $candPatchedExtras
	| ($candPostRefresh + {extras:$candPatchedExtras}) as $candPatchedView
	| ([ $sv.refs[]? | lc_slot_key(.) ]
	   + [ $draftBaseAll[]? | lc_slot_key(.) ]
	   + [ ($vp.loadedView.refs // [])[]? | lc_slot_key(.) ] | unique | sort) as $slotKeys
	| (reduce $slotKeys[] as $sk ({}; .[$sk] = (lc_ref_at($finalDraftRefs; $sk) // lc_ref_at($draftBaseAll; $sk) // lc_ref_at($sv.refs; $sk)))) as $slotRefMap
	| (make_graph($sv; ($vp.roleBindings // {}); $au; $baseEd; false)) as $gSaved
	| (make_graph($afterBasePrePatchView + {refs:$draftBaseAll}; {}; $au; $capEd; false)) as $gDraftBase
	| (make_graph($afterBaseView + {refs:$finalDraftRefs}; {}; $au; $capEd; false)) as $gDraftFinal
	| (reduce $sv.refs[]? as $r ({}; .[lc_slot_key($r)] = $r)) as $savedSlotRefs
	| (reduce ($vp.loadedView.refs // [])[]? as $r ({}; .[lc_slot_key($r)] = $r)) as $loadedSlotRefs
	| (reduce $sv.refs[]? as $r ({}; .[lc_slot_key($r)] = (expand_ref_chain($gSaved; $r).path))) as $savedPaths
	| (if ($vp.loadedView != null) then
			(make_graph($vp.loadedView; {}; $au; $capEd; false)) as $gl
			| (reduce ($vp.loadedView.refs // [])[]? as $r ({}; .[lc_slot_key($r)] = (expand_ref_chain($gl; $r).path)))
	   else {} end) as $loadedPaths
	| (reduce $draftBaseAll[]? as $r ({}; .[lc_slot_key($r)] = (expand_ref_chain($gDraftBase; $r).path))) as $draftOldPaths
	| (reduce $finalDraftRefs[]? as $r ({}; .[lc_slot_key($r)] = (expand_ref_chain($gDraftFinal; $r).path))) as $draftFinalPaths
	| (reduce $slotKeys[] as $sk ({};
		.[("saved|" + $sk)] = ($savedPaths[$sk] // [])
		| .[("loaded|" + $sk)] = ($loadedPaths[$sk] // [])
		| .[("draft|" + $sk)] = ($draftOldPaths[$sk] // []))) as $oldPaths
	| (reduce $slotKeys[] as $sk ({};
		.[("saved|" + $sk)] = ($savedSlotRefs[$sk] // $slotRefMap[$sk])
		| .[("loaded|" + $sk)] = ($loadedSlotRefs[$sk] // $slotRefMap[$sk])
		| .[("draft|" + $sk)] = (lc_ref_at($finalDraftRefs; $sk) // $slotRefMap[$sk]))
	   | with_entries(select(.value != null))) as $slotRefs
	| ($afterBasePrePatchView + {refs:$draftBaseAll}) as $candListView
	| (reduce $slotKeys[] as $sk ({};
		(lc_ref_at($draftBaseAll; $sk) // lc_ref_at($sv.refs; $sk) // $slotRefMap[$sk] // null) as $dr0
		| if $dr0 != null then
			(expand_ref_chain($gDraftBase; $dr0)) as $ecPre
			| (if (([ $ecPre.seq[]? | select(. as $x | ($removeLocs | index($x)) != null) ] | length) == 0)
			      and (([ $ecPre.seq[]? | select(. as $x | ($baseRemoveLocs | index($x)) != null) ] | length) > 0) then $baseRemoveLocs else $removeLocs end) as $effRemLocs
			| .[$sk] = (list_repair_candidates($candListView; $dr0; $effRemLocs; ($vp.roleBindings // {}); $au; $capEd)
			          | {candidates:(.candidates | sort), rejected:.rejected})
		  else . end)) as $candidatesBySlot
	| (lc_unbound_indirect_for_view("saved"; $gSaved; $removeLocs)) as $unboundSaved
	| (lc_unbound_indirect_for_view("draft"; $gDraftFinal; $removeLocs)) as $unboundDraft
	| (reduce $unboundSaved[] as $ub ($candidatesBySlot;
		.[$ub.slotKey] = lc_unbound_candidates($gDraftBase; $ub.landingLoc; $removeLocs))) as $candidatesBySlotAll
	| (norm_loaded({kvProvided:($vp.loadedView != null), kvDigest:($vp.loadedKvSha // null), evidence:($vp.loadedEvidence // null), view:$vp.loadedView}; $req.epoch)) as $lNorm
	| (if ($lNorm.known == true and $vp.loadedView != null) then
			lc_unbound_indirect_for_view("loaded"; (make_graph($vp.loadedView; {}; $au; $capEd; false)); $removeLocs)
	   else [] end) as $unboundLoaded
	| (if $req.op == "profile.disable" then
			([ $sv.refs[]? as $r | (expand_ref_chain($gSaved; $r)) as $cr
			   | select(profile_chain_hit($gSaved; $cr.seq; $refsSubjects))
			   | {view:"saved", owner:$r.owner, role:$r.role, family:$r.family, path:$cr.path} ]
			 + (if ($lNorm.known == true and $vp.loadedView != null) then
					(make_graph($vp.loadedView; {}; $au; $capEd; false)) as $gl2
					| [ $vp.loadedView.refs[]? as $r | (expand_ref_chain($gl2; $r)) as $cr
					    | select(profile_chain_hit($gl2; $cr.seq; $refsSubjects))
					    | {view:"loaded", owner:$r.owner, role:$r.role, family:$r.family, path:$cr.path} ]
				else [] end)
			 + [ $finalDraftRefs[]? as $r | (expand_ref_chain($gDraftFinal; $r)) as $cr
			     | select(profile_chain_hit($gDraftFinal; $cr.seq; $refsSubjects))
			     | {view:"draft", owner:$r.owner, role:$r.role, family:$r.family, path:$cr.path} ])
	   else [] end) as $disableAffectedRefs
	| (build_usage_graph($sv; ($vp.roleBindings // {}); $au; $baseEd) | .nodeConsumers) as $consumerMap0
	| (reduce $unboundSaved[] as $ub ($consumerMap0;
		reduce $ub.hitFrontKeys[] as $fk (.; .[$fk] = ((.[$fk] // []) + [$ub.slotKey])))) as $consumerMap1
	| (reduce ($consumerMap1 | to_entries)[] as $e ({}; .[$e.key] = ($e.value | unique | sort))) as $consumerMap
	| ([ $removeLocs[] as $rl | (key_of_loc($gSaved; $rl)) ]) as $removedKeys
	| (if ($req.repairs | length) > 0 then null else $candidateId end) as $modelCandidateId
	| (effective_rules($gSaved; $gSaved.refs; []; null) | length) as $effBefore
	| (effective_rules($gDraftFinal; $gDraftFinal.refs; $removeLocs; $modelCandidateId) | length) as $effAfter
	| ([ $finalDraftRefs[]? | . as $dr
	     | select($dr.active == true and ($dr.binding == "fixed" or $dr.binding == "follow" or $dr.binding == "inherit" or $dr.binding == "legacy"))
	     | (expand_ref_chain($gDraftFinal; $dr)) as $ec
	     | select(($ec.code != null) or ([ $ec.seq[]? | select(. as $x | ($removeLocs | index($x)) != null) ] | length) > 0)
	     | lc_slot_key($dr) ] | unique | sort) as $draftUnresolvedSlots
	| (lc_canon_kv($req.savedKv) | lc_apply_kv_patch(.; $req.draftKv)) as $mergedKv
	| ($req.routeOptions // {}) as $ro
	| ({
		snapshotId:$req.snapshotId, epoch:$req.epoch, view:"draft",
		resolver:(if ($ro.resolver == "china" or $ro.resolver == "smart") then $ro.resolver else "china" end),
		nodeV4Only:(if ($ro.nodeV4Only | type) == "boolean" then $ro.nodeV4Only else ((($mergedKv.ss_basic_node_ipv4_only // "") | tostring) == "1") end),
		entry6:(if ($ro.entry6 | type) == "boolean" then $ro.entry6 else ((($mergedKv.ss_basic_proxy_ipv6 // "") | tostring) == "1") end),
		policy6:(if ($ro.policy6 == "override" or $ro.policy6 == "fallback") then $ro.policy6
		         else (if ($mergedKv.ss_basic_proxy_ipv6_priority == "override" or $mergedKv.ss_basic_proxy_ipv6_priority == "fallback") then $mergedKv.ss_basic_proxy_ipv6_priority else "fallback" end) end)
	  }) as $routesReqData
	| (if ($req.routeSnapshot | type) == "object" then $req.routeSnapshot else {} end) as $rs0
	| ($rs0.nodes // []) as $rsNodes
	| ([ ($afterBaseView.nodes // [])[] | select(.locator as $l | ($removeLocs | index($l)) == null) | lc_route_node(.; $rsNodes) ]) as $routeNodes
	| ([ $finalDraftRefs[] | select(is_rule_ref(.)) | .owner ] | unique | sort) as $ruleOwners
	| (lc_parse_kv_rules($mergedKv)) as $kvRules
	| (if (($rs0.rules | type) == "array" and ($rs0.rules | length) > 0) then
			([ $rs0.rules[]? | select(type == "object") | ((.id // .ruleId // .owner // "") | tostring) ] | map(select(. != "")))
	   else
			([ $kvRules[]? | .id ])
	   end) as $prefOrder0
	| (reduce ($prefOrder0 + $ruleOwners)[] as $rid ([]; if (($ruleOwners | index($rid)) != null and (. | index($rid)) == null) then . + [$rid] else . end)) as $orderedRuleOwners
	| ([ $orderedRuleOwners[] as $rid
	      | ([ $kvRules[]? | select(.id == $rid) ][0] // null) as $kvR
	      | ([ $rs0.rules[]? | select(type == "object" and ((.id // .ruleId // .owner // "") | tostring) == $rid) ][0] // null) as $rsR
	      | (any($finalDraftRefs[]; is_rule_ref(.) and .owner == $rid and .active == true)) as $anyAct
	      | ((if ($kvR | type) == "object" then $kvR else {} end)
	         + (if ($rsR | type) == "object" then $rsR else {} end)
	         + {id:$rid, enabled:(if $anyAct then 1 else 0 end)}) ]) as $routeRules
	| ({
		nodes:$routeNodes, refs:$finalDraftRefs, kv:$mergedKv, rules:$routeRules,
		extras:($afterBaseView.extras // {}), fronts:($afterBaseView.fronts // {}),
		acl:(if (($rs0.acl | type) == "object") or (($rs0.acl | type) == "array") then $rs0.acl else {rows:[], mainMode:7, dnsHijack:true} end),
		capabilities:(if ($rs0.capabilities | type) == "object" then $rs0.capabilities else {udp:true, ext:true, mangle:true, entry6:true, tproxy6:true} end),
		global6:($rs0.global6 // null)
	  }) as $viewDraft
	| ($rs0 + {
		snapshotId:$routesReqData.snapshotId, epoch:$routesReqData.epoch,
		schema:($rs0.schema // $vp.schemaNum // 2), edition:($req.nextEdition // $baseEd),
		nodes:$routeNodes, refs:$finalDraftRefs, kv:$mergedKv, rules:$routeRules,
		views:(($rs0.views // {}) + {draft:$viewDraft}),
		draft:{kv:{}, refs:[], replaceRefs:false},
		params:{}
	  }) as $routesSnap
	| (if ($refsOp == "restore") then []
	   elif (($localizeLocs | length) > 0 and ($refsOp == "delete" or $refsOp == "batch.delete" or $refsOp == "profile.purge")) then
			([ $removeLocs[] as $l | (lc_node_by_loc($savedNodes; $l)) | select(. != null and .uid != null) | .uid ] | unique)
	   else $refsSubjects end) as $modelSubjects
	| (if ($localizeLocs | length) > 0 and $refsOp == "profile.purge" then "batch.delete" else $refsOp end) as $modelOp
	| ({
		req: {snapshotId:$req.snapshotId, epoch:$req.epoch, op:$modelOp, subjects:$modelSubjects,
		      candidateId:$modelCandidateId, nextEdition:$req.nextEdition, draftRefs:$finalDraftRefs},
		anytlsUdp:$au, edition:$baseEd,
		hasKvPatch:((($req.draftKv // {}) | length) > 0 or ($lcPlan.nodes | length) > 0 or ($nodeDialerChanges | length) > 0 or ($refreshAdd.nodes | length) > 0),
		metaUidMap:($vp.metaUidMap // []), roleBindings:($vp.roleBindings // {}),
		metaTombstones:($vp.metaTombstones // []), metaQuarantine:($vp.metaQuarantine // []),
		saved:$sv, candidate:$candPatchedView,
		loaded:{kvProvided:($vp.loadedView != null), kvDigest:($vp.loadedKvSha // null), evidence:($vp.loadedEvidence // null), view:$vp.loadedView},
		sim:$simForRefs
	  }) as $postModel
	| ($postModel | .req.draftRefs = $draftBaseAll | .candidate = $candPostRefresh) as $baseModel
	| ($postModel | .hasKvPatch = false | .candidate = $sv | .sim.nodeOverrides = {} | .req.draftRefs = [] | .req.candidateId = null) as $bgModel
	| ({
		requestedSubjects:$rawSubjects, selected:($restPrep.selected), excluded:($restPrep.excluded),
		mergeConflicts:($restAcc.conflicts // []), conflictCount:([ $restAcc.conflicts[]? ] | length),
		missingInput:(if $refsOp == "restore" then ($restoreHasInput | not) else false end)
	  }) as $restorePlan
	| {
		req:$req, refsOp:$refsOp, refsSubjects:$refsSubjects,
		postModel:$postModel, baseModel:$baseModel, bgModel:$bgModel,
		removeLocs:$removeLocs, baseRemoveLocs:$baseRemoveLocs, removedKeys:$removedKeys, unbindList:$unbindList, localizeLocs:$localizeLocs,
		localCopies:$lcPlan.copies, localCopyIssues:(($lcPlan.issues + $locPlan.issues) | map({code, path})),
		nodeDialerChanges:$nodeDialerChanges,
		skippedRepairs:$rpAcc.skipped, proposedNodes:$restAcc.nodes, proposedExtras:$afterBaseView.extras,
		draftBaseRefs:$draftBaseAll, proposedRefsDraft:$finalDraftRefs, candBaseRefs:$candBaseRefs,
		oldPaths:$oldPaths, slotRefs:$slotRefs, candidatesBySlot:$candidatesBySlotAll, consumerMap:$consumerMap, draftFinalPaths:$draftFinalPaths,
		unboundIndirect:($unboundSaved + $unboundLoaded + $unboundDraft),
		disableAffectedRefs:$disableAffectedRefs,
		routesReqData:$routesReqData, routesSnap:$routesSnap,
		activeRulesBefore:$effBefore, activeRulesAfter:$effAfter,
		loadedKnown:($lNorm.known == true), loadedReason:$lNorm.reason, loadedUnknown:($lNorm.known != true),
		refreshMode:$refCtx.mode, refreshProfile:$refCtx.profile,
		disabledSources:((($req.disabledSources // []) + (if $req.op == "profile.disable" then $refsSubjects else [] end)) | unique | sort),
		refsPlanOptions:repair_options($refsOp; true),
		draftUnresolvedSlots:$draftUnresolvedSlots, restorePlan:$restorePlan,
		candidatePlan:{candidateId:$candidateId, appliedSlots:($batchRes.applied // []), rejectedSlots:($batchRes.rejected // [])}
	};
'

FSS4_REF_LC_RESULT_JQ='
def lc_update_fields($n; $pn; $oldEx; $newEx; $savedKv; $mergedKv; $incDoc; $ovRaw):
	($n.locator) as $loc
	| (($savedKv.fss_data_schema // "") != "2") as $oldLegacy
	| (($mergedKv.fss_data_schema // "") != "2") as $newLegacy
	| (lc_kv_node_doc($savedKv; $loc)) as $oldDoc
	| (lc_kv_node_doc($mergedKv; $loc)) as $candDoc
	| (if ($ovRaw | type) == "object" then (($ovRaw[($loc | tostring)] // null) // (if $n.uid != null then ($ovRaw[$n.uid] // null) else null end)) else null end) as $ovObj
	| (
		([] + (if (($pn.type // null) != ($n.type // null)) then ["type"] else [] end)
		 + (if (($newEx.ssObfs // "") != ($oldEx.ssObfs // "")) then ["ssObfs"] else [] end)
		 + (if (($newEx.dialerRaw // "") != ($oldEx.dialerRaw // "") or ($newEx.dialerIdent // "") != ($oldEx.dialerIdent // "")) then ["_dialer_proxy"] else [] end)
		 + [ lc_tracked_fields[] as $f
		     | (lc_norm_field_val($oldDoc; $f; $oldLegacy)) as $ov
		     | (lc_norm_field_val($candDoc; $f; $newLegacy)) as $cv
		     | select(($candDoc | has($f)) and $ov != $cv)
		     | (if $f == "ss_obfs" then "ssObfs" else $f end) ]
		 + (if ($incDoc | type) == "object" then
			[ lc_tracked_fields[] as $f
			  | select($incDoc | has($f))
			  | (lc_norm_field_val($oldDoc; $f; $oldLegacy)) as $ov
			  | (lc_norm_field_val($incDoc; $f; false)) as $iv
			  | select($ov != $iv)
			  | (if $f == "ss_obfs" then "ssObfs" else $f end) ]
		   else [] end)
		 + (if ($ovObj | type) == "object" then
			[ lc_tracked_fields[] as $f
			  | select($ovObj | has($f))
			  | (lc_norm_field_val($oldDoc; $f; $oldLegacy)) as $ov
			  | (lc_nstr($ovObj[$f])) as $iv
			  | select($ov != $iv)
			  | (if $f == "ss_obfs" then "ssObfs" else $f end) ]
		   else [] end))
		| unique | sort
	  );
def lc_det_sort_key($d): [lc_cmp_view($d.view), $d.owner, $d.role, $d.family, $d.reason, $d.status, ($d.path | join(","))];
def lc_vc($arr; $st): ([ $arr[] | select(.status == $st) ] | length);
def lc_risk($imp):
	if ($imp.status == "blocked" or $imp.status == "unknown") then
		(if ($imp.reason | test("IDENTITY_MISMATCH|AMBIGUOUS|MERGE_CONFLICT|TOMBSTONE")) then {level:"high", label:"身份冲突阻断"}
		 elif $imp.status == "unknown" or ($imp.reason | test("^LOADED_")) then {level:"high", label:"已加载状态未知"}
		 elif $imp.reason == "RECOMPILATION_REQUIRED" then {level:"high", label:"末条有效规则需重编译"}
		 elif $imp.reason == "CAPABILITY_LOSS" or $imp.reason == "ACTIVE_UNSUPPORTED" then {level:"high", label:"协议或能力不兼容"}
		 elif $imp.reason == "CHAIN_CYCLE" or $imp.reason == "CHAIN_DEPTH" then {level:"high", label:"前置成环或超深"}
		 elif $imp.reason == "IN_USE" then {level:"high", label:"在用引用未解决"}
		 else {level:"high", label:"引用阻断"} end)
	elif $imp.reason == "RECOMPILATION_REQUIRED" and $imp.status == "ok" then {level:"low", label:"重编译校验通过"}
	elif $imp.reason == "SOURCE_DISABLED_KEEP_NODES" then {level:"low", label:"来源已停用（节点保留）"}
	elif $imp.reason == "INDIRECT_DIALER_REMOVED" then {level:"medium", label:"间接落地前置受影响"}
	elif $imp.reason == "KEEP_OLD_ON_SYNC_FAIL" then {level:"medium", label:"同步失败保留旧组"}
	elif $imp.reason == "EMPTY_RESULT_KEEP_OLD" then {level:"medium", label:"空结果保留旧组"}
	elif $imp.status == "paused" then {level:"medium", label:"暂停使用"}
	elif $imp.status == "changed" then
		(if $imp.reason == "REPLACED" then {level:"low", label:"替换目标"}
		 elif $imp.reason == "UNBIND_TO_LOCAL" then {level:"low", label:"解绑转本地"}
		 elif $imp.reason == "QUARANTINE_FULL_ONLY" then {level:"low", label:"降版隔离"}
		 elif $imp.reason == "RESTORE_FULL_ONLY" then {level:"low", label:"恢复隔离"}
		 else {level:"low", label:"引用更新"} end)
	else {level:"none", label:"保持不变"} end;

def lc_default_action($req; $imp):
	if $req.op == "profile.remove" then "local"
	elif ($imp.reason == "KEEP_OLD_ON_SYNC_FAIL" or $imp.reason == "EMPTY_RESULT_KEEP_OLD" or $imp.reason == "SOURCE_DISABLED_KEEP_NODES") then "retain"
	elif ($req.candidateId != null and $imp.reason == "REPLACED") then "replace"
	else "retain" end;

def lc_lifecycle_result:
	. as $E
	| ($E.stage1) as $S
	| ($S.req) as $req
	| ($E.refsPost) as $envPost
	| ($E.refsBase) as $envBase
	| ($E.refsBg) as $envBg
	| ($E.routesEnv) as $rEnv
	| (if ($envPost | type) == "object" and $envPost.kind == "response" then $envPost.data
	   else {allowed:false, impacts:[], losses:[], issues:(if ($envPost | type) == "object" and ($envPost.data | type) == "object" then [$envPost.data] else [] end), requiresConfirm:false} end) as $rp
	| (if ($envBase | type) == "object" and $envBase.kind == "response" then $envBase.data else {impacts:[], issues:[]} end) as $rpBase
	| (if ($envBg | type) == "object" and $envBg.kind == "response" then $envBg.data else {allowed:false, issues:[]} end) as $rpBg
	| (["REFERENCE_DANGLING","REFERENCE_PENDING","FRONT_DANGLING","FRONT_PENDING","INVALID_FRONT_TARGET","CHAIN_CYCLE","CHAIN_DEPTH"]) as $invReasons
	| (["SUBSCRIPTION_SYNC_FAILED","CORRUPT_BASE64","CORRUPT_JSON","CORRUPT_RULES","CORRUPT_RULE_ENTRY"]) as $resolveFailIssueCodes
	| (["EMPTY_DIRECT_FALLBACK","WEBRTC_TARGET_INVALID","NO_NODE_A","DUPLICATE_RULE_ID","ROW_LIMIT","TARGET_LIMIT","ROUTE_COMPILE_BLOCKED"]) as $rtBlockCodes
	| ([ range(0; ($S.proposedRefsDraft | length)) as $i
	     | ($S.proposedRefsDraft[$i]) as $dr
	     | (lc_ref_at($S.candBaseRefs; (lc_slot_key($dr)))) as $origR
	     | select(($origR == null) or (($origR | tojson) != ($dr | tojson))) ] | length) as $refDiffCount
	| (($S.nodeDialerChanges // []) | length) as $dialerDiffCount
	| (if (($req.candidateId != null) or ([ $req.repairs[]? | select(.action == "replace") ] | length) > 0) and $refDiffCount == 0 and $dialerDiffCount == 0 then [lc_fault_item("CANDIDATE_NO_EFFECT"; "candidateId")] else [] end) as $noEffectIss
	| (if (($S.restorePlan.excluded // []) | length) > 0 then [lc_fault_item("RESTORE_EXCLUDED_ITEMS"; "restore.excluded")] else [] end) as $restExIss
	| (($S.localCopyIssues | map(lc_fault_item(.code; .path))) + $noEffectIss + $restExIss) as $lcIss
	| (if ($envPost | type) == "object" and $envPost.kind == "error" then [$envPost.data] else [] end) as $postErrIss
	| (if ($rEnv != null and ($rEnv | type) == "object" and $rEnv.kind == "response") then $rEnv.data else {tableId:null, issues:[]} end) as $rtOut
	| ($rtOut.issues // []) as $rtIssues
	| ($rEnv != null and ($rEnv | type) == "object" and $rEnv.kind == "response" and ($rtOut.tableId != null)) as $routesGateOk
	| (if ($rEnv | type) == "object" and $rEnv.kind == "error" then
			[$rEnv.data | {code:("ROUTE_COMPILE_" + (.code // "ERROR")), path:("routes.compile." + (.path // "model")), retry:"preview", writes:0, requestId:null, expected:null, observed:null}]
	   elif ($rEnv != null and ($rEnv | type) == "object" and $rEnv.kind == "response" and $rtOut.tableId == null) then
			([ $rtIssues[]? | select((.code as $c | ($rtBlockCodes | index($c)) != null)) ]) as $rbi
			| if ($rbi | length) > 0 then $rbi else [lc_fault_item("ROUTE_COMPILE_BLOCKED"; "routes.compile")] end
	   else [] end) as $rtIss
	| ($rp.issues + $lcIss + $postErrIss + $rtIss | map(select(type == "object"))) as $rawAllIss
	| (reduce $rawAllIss[] as $i ({seen:{}, out:[]};
		(($i.code | tostring) + "|" + ($i.path | tostring)) as $ik
		| if .seen[$ik] then . else .seen[$ik] = true | .out += [{
			code:($i.code | tostring | gsub("[^A-Z0-9_]"; "_") | .[0:64]),
			path:($i.path | tostring | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]),
			retry:(if $i.retry == "repair" then "repair" else "preview" end),
			writes:0, requestId:null,
			expected:(if ($i | has("expected")) then $i.expected else null end),
			observed:(if ($i | has("observed")) then $i.observed else null end)}] end)) as $issAcc
	| ($issAcc.out) as $issuesAll
	| (([ $rp.impacts[] | select(.reason == "RECOMPILATION_REQUIRED") ] | length > 0)
	   or ([ $rp.issues[]? | select(.code == "RECOMPILATION_REQUIRED") ] | length > 0)
	   or ($routesGateOk | not)) as $recompRequired
	| (reduce $req.repairs[] as $r ({}; .[(lc_slot_key($r))] = $r)) as $repBySlot
	| ($S.candBaseRefs) as $candBaseRefs
	| ($S.proposedNodes // $S.postModel.candidate.nodes // []) as $candDirNodes
	| ($S.proposedNodes) as $propNodes
	| ($S.proposedExtras) as $propExtras
	| ($S.removeLocs) as $removeLocs
	| ($S.removedKeys) as $removedKeys
	| ($S.consumerMap) as $cmap
	| ([ $removeLocs[] as $l | (lc_node_by_loc($S.postModel.saved.nodes; $l)) | select(. != null) ]) as $remNodes
	| ($S.unbindList) as $unbindList
	| ($S.disabledSources) as $disabledSources
	| ([ $rp.impacts[] | . as $imp0
		 | (if ($imp0.reason == "RECOMPILATION_REQUIRED" and $routesGateOk) then ($imp0 + {status:"ok"}) else $imp0 end) as $imp
		 | ($imp.owner + "|" + $imp.role + "|" + $imp.family) as $sk
		 | ($imp.view + "|" + $sk) as $vk
		 | ($S.slotRefs[$vk] // {owner:$imp.owner, role:$imp.role, family:$imp.family, active:true, binding:"fixed", uid:null, locator:null, front:"inherit", frontUid:null}) as $sr
		 | ($S.oldPaths[$vk] // $imp.path // []) as $oldP
		 | ($repBySlot[$sk] // null) as $ch
		 | (if $ch != null then $ch.action else lc_default_action($req; $imp) end) as $act
		 | (if $imp.role == "system" then "system"
		    elif $imp.role == "fallback" then "fallback"
		    elif $imp.role == "backup" then "backup"
		    elif $imp.role == "ipv6" then "globalIpv6"
		    elif $imp.role == "webrtc" then "webrtc"
		    elif $imp.family == "6" then "dualstack"
		    else "rule" end) as $kind
		 | (($sr.front == "fixed") and ((($oldP | length) > 1) or ($imp.reason | test("FRONT")))) as $brFront
		 | (($sr.front == "inherit") and (($oldP | length) > 1) and ($brFront | not)) as $nFront
		 | ([$imp.path[]? | select(. as $p | ($removedKeys | index($p)) != null)] | length > 0) as $hitRemoved
		 | ($imp.path // []) as $ip
		 | ($ip | if length > 0 then .[length-1] else null end) as $lastImpP
		 | (($lastImpP != null) and (($removedKeys | index($lastImpP)) != null)) as $landRemoved
		 | ((if ($imp.path | length) > 1 then ([$imp.path[:-1][] | select(. as $p | ($removedKeys | index($p)) != null)] | length > 0) else false end)
		    or ((($sr.binding == "follow") or ($sr.binding == "inherit")) and $hitRemoved)) as $indirect
		 | ([ $imp.path[]? ] + $oldP | unique) as $pathKeys
		 | ([ $pathKeys[] as $pk | (lc_node_by_key($S.postModel.saved.nodes; $pk)) ] | map(select(. != null))) as $pnodesRaw
		 | (reduce $pnodesRaw[] as $n ([]; if any(.[]; .locator == $n.locator) then . else . + [$n] end)) as $pnodes
		 | (if ($pnodes | length) == 0 then [] else ([ $pnodes[] | (.source // "local") ] | unique | sort) end) as $sources
		 | (if ($sources | length) > 0 then $sources[0] else "unknown" end) as $src
		 | ([ $pathKeys[] as $pk | (($cmap[$pk] // []) | length) ] | if length == 0 then 0 else max end) as $maxCons
		 | ($imp.reason | gsub("[^A-Z0-9_]"; "_") | .[0:64]) as $code0
		 | {
			view:$imp.view, owner:lc_safe_lbl($imp.owner), role:lc_safe_lbl($imp.role), family:$imp.family, slotKey:$sk, kind:$kind,
			active:($sr.active == true), binding:($sr.binding // ""), source:$src, sources:$sources,
			oldPath:$oldP, proposedPath:($imp.path // []), path:($imp.path // []),
			status:$imp.status, reason:$code0,
			action:$act, defaultAction:lc_default_action($req; $imp),
			allowedActions:["retain","replace","local","pause"], refsPlanActions:($S.refsPlanOptions),
			flags:{dualstack:($imp.family == "6" or $imp.role == "ipv6"), branchFront:$brFront, nodeFront:$nFront,
			       indirect:$indirect, indirectLanding:false, directLanding:$landRemoved, backup:($imp.role == "backup"),
			       global6:($imp.role == "ipv6"), webrtc:($imp.role == "webrtc"), shared:($maxCons > 1)},
			risk:(lc_risk($imp) | . + {code:$code0}),
			affectedUids:([$pnodes[]?.uid | select(. != null)] | unique | sort),
			affectedIdentities:([$pnodes[]?.identity | select(. != null and . != "")] | unique | sort),
			repairLocation:{
				refPath:lc_path_str("refs." + lc_safe_lbl($imp.owner) + "." + lc_safe_lbl($imp.role) + "." + ($imp.family | tostring)),
				targetUid:($sr.uid // $lastImpP),
				targetLocator:$sr.locator,
				issuePaths:([ $issuesAll[]? | select(.code == $code0) | .path ] | unique | sort | .[:8])
			},
			candidates:($S.candidatesBySlot[$sk].candidates // []),
			rejectedCandidates:($S.candidatesBySlot[$sk].rejected // {})
		 } ]) as $detailsFromImpacts
	| ([ ($S.unboundIndirect // [])[] | . as $ub
		 | ($ub.slotKey) as $sk
		 | ($repBySlot[$sk] // null) as $ch
		 | (if $ch != null then $ch.action else "retain" end) as $act
		 | ([ $ub.path[]? as $pk | (lc_node_by_key($S.postModel.saved.nodes; $pk)) ] | map(select(. != null))) as $pnodesRaw
		 | (reduce $pnodesRaw[] as $n ([]; if any(.[]; .locator == $n.locator) then . else . + [$n] end)) as $pnodes
		 | (if ($pnodes | length) == 0 then [] else ([ $pnodes[] | (.source // "local") ] | unique | sort) end) as $sources
		 | (if ($sources | length) > 0 then $sources[0] else "unknown" end) as $src
		 | ([ $ub.path[]? as $pk | (($cmap[$pk] // []) | length) ] | if length == 0 then 0 else max end) as $maxCons
		 | {
			view:$ub.view, owner:$ub.owner, role:"indirect_landing", family:"both", slotKey:$sk, kind:"indirectLanding",
			active:false, binding:"node_dialer", source:$src, sources:$sources,
			oldPath:$ub.path, proposedPath:$ub.path, path:$ub.path,
			status:"paused", reason:"INDIRECT_DIALER_REMOVED",
			action:$act, defaultAction:"retain",
			allowedActions:["retain","replace","local","pause"], refsPlanActions:($S.refsPlanOptions),
			flags:{dualstack:false, branchFront:false, nodeFront:true,
			       indirect:true, indirectLanding:true, directLanding:false, backup:false,
			       global6:false, webrtc:false, shared:($maxCons > 1)},
			risk:(lc_risk({status:"paused", reason:"INDIRECT_DIALER_REMOVED"}) | . + {code:"INDIRECT_DIALER_REMOVED"}),
			affectedUids:([$pnodes[]?.uid | select(. != null)] | unique | sort),
			affectedIdentities:([$pnodes[]?.identity | select(. != null and . != "")] | unique | sort),
			repairLocation:{
				refPath:lc_path_str("nodes." + $ub.owner + ".dialer"),
				targetUid:($ub.hitFrontKeys[0] // $ub.landingUid),
				targetLocator:$ub.landingLoc,
				issuePaths:[]
			},
			candidates:($S.candidatesBySlot[$sk].candidates // []),
			rejectedCandidates:($S.candidatesBySlot[$sk].rejected // {})
		 } ]) as $detailsUnbound
	| ([ ($S.disableAffectedRefs // [])[] | . as $da
		 | ($da.owner + "|" + $da.role + "|" + $da.family) as $sk
		 | ($da.view + "|" + $sk) as $vk
		 | select(any($detailsFromImpacts[]; .view == $da.view and .slotKey == $sk) | not)
		 | ($S.slotRefs[$vk] // {owner:$da.owner, role:$da.role, family:$da.family, active:true, binding:"fixed", uid:null, locator:null, front:"inherit", frontUid:null}) as $sr
		 | (if $da.role == "system" then "system"
		    elif $da.role == "fallback" then "fallback"
		    elif $da.role == "backup" then "backup"
		    elif $da.role == "ipv6" then "globalIpv6"
		    elif $da.role == "webrtc" then "webrtc"
		    elif $da.family == "6" then "dualstack"
		    else "rule" end) as $kind
		 | (($sr.front == "fixed") and (($da.path | length) > 1)) as $brFront
		 | (($sr.front == "inherit") and (($da.path | length) > 1) and ($brFront | not)) as $nFront
		 | ([ $da.path[]? as $pk | (lc_node_by_key($S.postModel.saved.nodes; $pk)) ] | map(select(. != null))) as $pnodesRaw
		 | (reduce $pnodesRaw[] as $n ([]; if any(.[]; .locator == $n.locator) then . else . + [$n] end)) as $pnodes
		 | (if ($pnodes | length) == 0 then [] else ([ $pnodes[] | (.source // "local") ] | unique | sort) end) as $sources
		 | (if ($sources | length) > 0 then $sources[0] else "unknown" end) as $src
		 | ([ $da.path[]? as $pk | (($cmap[$pk] // []) | length) ] | if length == 0 then 0 else max end) as $maxCons
		 | {
			view:$da.view, owner:lc_safe_lbl($da.owner), role:lc_safe_lbl($da.role), family:$da.family, slotKey:$sk, kind:$kind,
			active:($sr.active == true), binding:($sr.binding // ""), source:$src, sources:$sources,
			oldPath:$da.path, proposedPath:$da.path, path:$da.path,
			status:"unchanged", reason:"SOURCE_DISABLED_KEEP_NODES",
			action:"retain", defaultAction:"retain",
			allowedActions:["retain","replace","local","pause"], refsPlanActions:($S.refsPlanOptions),
			flags:{dualstack:($da.family == "6" or $da.role == "ipv6"), branchFront:$brFront, nodeFront:$nFront,
			       indirect:(($da.path | length) > 1), indirectLanding:false, directLanding:false, backup:($da.role == "backup"),
			       global6:($da.role == "ipv6"), webrtc:($da.role == "webrtc"), shared:($maxCons > 1)},
			risk:(lc_risk({status:"unchanged", reason:"SOURCE_DISABLED_KEEP_NODES"}) | . + {code:"SOURCE_DISABLED_KEEP_NODES"}),
			affectedUids:([$pnodes[]?.uid | select(. != null)] | unique | sort),
			affectedIdentities:([$pnodes[]?.identity | select(. != null and . != "")] | unique | sort),
			repairLocation:{
				refPath:lc_path_str("refs." + lc_safe_lbl($da.owner) + "." + lc_safe_lbl($da.role) + "." + ($da.family | tostring)),
				targetUid:($sr.uid // ($da.path | if length > 0 then .[length-1] else null end)),
				targetLocator:$sr.locator,
				issuePaths:[]
			},
			candidates:[], rejectedCandidates:{}
		 } ]) as $detailsDisable
	| ($detailsFromImpacts + $detailsUnbound + $detailsDisable) as $detailsRaw
	| (reduce $detailsRaw[] as $d ({seen:{}, list:[]};
		(($d.view + "|" + $d.slotKey + "|" + $d.status + "|" + $d.reason + "|" + ($d.path | join(","))) as $dk | if .seen[$dk] then . else .seen[$dk] = true | .list += [$d] end)) | .list) as $detailsDedup
	| ($detailsDedup | sort_by([lc_cmp_view(.view), .owner, .role, .family, .reason, .status, (.path | join(","))])) as $details
	| ([ $details[] | select(.status == "paused") ] | length) as $pausedRefs
	| ([ $details[] | select(.status == "blocked") ] | length) as $blockedImpacts
	| ([ $details[] | select(.status == "unknown") ] | length) as $unknownImpacts
	| ([ $details[] | select((.reason as $r | ($invReasons | index($r)) != null)) | .slotKey ] | unique | sort) as $invalidSlots
	| ([ $issuesAll[] | select((.code as $c | ($resolveFailIssueCodes | index($c)) != null)) | (.code + "|" + .path) ] | unique | length) as $resolveFailIssueCount
	| ([ $details[] | select(.status == "blocked" or .status == "unknown" or .reason == "KEEP_OLD_ON_SYNC_FAIL" or .reason == "EMPTY_RESULT_KEEP_OLD") | .slotKey ] | unique | sort) as $pendingSlots
	| ([ $issuesAll[] | select(.code | test("IDENTITY_MISMATCH|AMBIGUOUS|MERGE_CONFLICT|TOMBSTONE|SOURCE_MISMATCH")) | (.code + "|" + .path) ] | unique | length) as $identIssueCount
	| ([ $remNodes[] | lc_node_brief(.) + {cause:(if $S.refsOp == "subscription.refresh" then "remoteMissing" else "manualDelete" end)} ]) as $removedList
	| ([ $propNodes[] as $pn | select((lc_node_by_loc($S.postModel.saved.nodes; $pn.locator)) == null and ($pn.uid == null or lc_node_by_uid($S.postModel.saved.nodes; $pn.uid) == null)) | lc_node_brief($pn) ]) as $addedList
	| (lc_canon_kv($req.savedKv)) as $savedKvCanon
	| ($savedKvCanon | lc_apply_kv_patch(.; $req.draftKv)) as $mergedKvCanon
	| (if ($S.refsOp == "subscription.refresh" and $S.refreshMode == "ok" and (($req.sim.refreshResult.nodes // null) | type) == "array") then $req.sim.refreshResult.nodes else [] end) as $refreshIncRaw
	| (if ($S.refsOp == "restore" and (($req.sim.restoreNodes // null) | type) == "array") then $req.sim.restoreNodes else [] end) as $restoreIncRaw
	| (if (($S.refreshProfile // null) | type) == "string" and (($S.refreshProfile // "") | length) > 0 then [$S.refreshProfile] else $S.refsSubjects end) as $refreshPSrcs
	| ($refreshPSrcs[0] // $S.refsSubjects[0] // null) as $refreshP0
	| (reduce $S.postModel.saved.nodes[] as $n ({upd:[], unb:[], unch:[], kept:[]};
		($n.locator as $l | ($removeLocs | index($l)) != null) as $isRem
		| if $isRem then . else
			. as $acc
			| (lc_node_by_loc($propNodes; $n.locator)) as $pn
			| (($unbindList | map(.locator) | index($n.locator)) != null) as $isUnb
			| (if ($S.refsOp == "subscription.refresh" and ($refreshPSrcs | index($n.source)) != null) then
				([ $refreshIncRaw[] | select(type == "object") | select(refresh_ident_match(norm_incoming(.; $refreshP0); $n.identity; $n.source)) ] | if length == 1 then .[0] else null end)
			   elif ($S.refsOp == "restore") then
				([ $restoreIncRaw[] | select(type == "object") | . as $rr | (norm_incoming($rr; null)) as $ni
				   | select(($ni.identity != null and $n.identity != null and $ni.identity == $n.identity and (($ni.source // "local") == ($n.source // "local")))
				            or ($ni.uid != null and $n.uid != null and $ni.uid == $n.uid)) ] | if length == 1 then .[0] else null end)
			   else null end) as $matchedInc
			| (lc_update_fields($n; ($pn // $n); ($S.postModel.saved.extras[($n.locator|tostring)] // {}); ($propExtras[($n.locator|tostring)] // {}); $savedKvCanon; $mergedKvCanon; $matchedInc; ($req.sim.nodeOverrides // {}))) as $uFields
			| .kept = ($acc.kept + [$n])
			| .unb = (if $isUnb then ($acc.unb + [$n]) else $acc.unb end)
			| .upd = (if (($uFields | length) > 0 and ($isUnb | not)) then ($acc.upd + [$n + {__fields:$uFields}]) else $acc.upd end)
			| .unch = (if (($uFields | length) == 0 and ($isUnb | not)) then ($acc.unch + [$n]) else $acc.unch end)
		  end)) as $nacc
	| ([ $nacc.upd[] | (lc_node_brief(.) + {fields:.__fields}) ]) as $updList
	| ($unbindList) as $unbOut
	| ([ $S.postModel.saved.nodes[] | select(.source != null and (.source as $ds | ($disabledSources | index($ds)) != null) and (.locator as $l | ($removeLocs | index($l)) == null)) | lc_node_brief(.) + {reason:"SOURCE_DISABLED"} ]) as $disKept
	| ([ $details[] | select(.reason == "QUARANTINE_FULL_ONLY") | (.proposedPath[0] // .path[0]) ] | unique) as $quarKeys
	| ([ $quarKeys[] as $qk | (lc_node_by_key($S.postModel.saved.nodes; $qk)) | select(. != null) | lc_node_brief(.) + {reason:"QUARANTINE_FULL_ONLY"} ]) as $quarList
	| ($nacc.kept | length) as $keptCount
	| ($removedList | length) as $remCount
	| ($updList | length) as $updCount
	| ($unbOut | length) as $unbCount
	| (reduce ["saved","loaded","draft"][] as $vw ({}; .[$vw] = ([ $details[] | select(.view == $vw) ]))) as $detByV
	| (reduce ["saved","loaded","draft"][] as $vw ({};
		($detByV[$vw]) as $a
		| .[$vw] = {total:($a|length), blocked:lc_vc($a;"blocked"), unknown:lc_vc($a;"unknown"), changed:lc_vc($a;"changed"), paused:lc_vc($a;"paused"), ok:lc_vc($a;"ok"), unchanged:lc_vc($a;"unchanged")})) as $byView
	| (reduce ($propNodes + $S.postModel.saved.nodes)[] as $n ({}; .[($n.source // "local")] = true) | keys | sort) as $allSources
	| (reduce $allSources[] as $src ({}; .[$src] = {
			added:([ $addedList[] | select(.source == $src) ] | length),
			updated:([ $updList[] | select(.source == $src) ] | length),
			kept:([ $S.postModel.saved.nodes[] | select((.source // "local") == $src and (.locator as $l | ($removeLocs | index($l)) == null)) ] | length),
			removed:([ $removedList[] | select(.source == $src) ] | length),
			unboundLocal:([ $unbOut[] | select(.fromSource == $src) ] | length),
			invalid:([ $details[] | select(.source == $src and (.reason as $r | ($invReasons | index($r)) != null)) | .slotKey ] | unique | length),
			pendingRepair:([ $details[] | select(.source == $src and (.status == "blocked" or .status == "unknown" or .reason == "KEEP_OLD_ON_SYNC_FAIL" or .reason == "EMPTY_RESULT_KEEP_OLD")) | .slotKey ] | unique | length)
	  })) as $bySource
	| ($S.refsOp) as $refsOp
	| (if $req.op == "profile.disable" then
			{mode:"source_disabled", reason:"SOURCE_DISABLED_KEEP_NODES", message:"来源停用：保留全部节点，不删除节点", businessWrites:0, keepOldGroup:true, removedCount:$remCount}
	   elif $refsOp != "subscription.refresh" then
			{mode:"none", reason:"NOT_SUBSCRIPTION_REFRESH", message:"", businessWrites:0, keepOldGroup:false, removedCount:$remCount}
	   elif $S.refreshMode == "failed" then
			{mode:"failed", reason:"KEEP_OLD_ON_SYNC_FAIL", message:"订阅同步失败，已保留旧节点组，未按全删处理", businessWrites:0, keepOldGroup:true, removedCount:$remCount}
	   elif $S.refreshMode == "empty" then
			{mode:"empty", reason:"EMPTY_RESULT_KEEP_OLD", message:"订阅返回空结果，已保留旧节点组并待确认，未解释为全部删除", businessWrites:0, keepOldGroup:true, removedCount:$remCount}
	   elif $S.refreshMode == "unchanged" then
			{mode:"unchanged", reason:"UNCHANGED_ZERO_WRITE", message:"订阅内容无变化，业务写入为零", businessWrites:0, keepOldGroup:false, removedCount:$remCount}
	   elif $S.refreshMode == "ok" then
			{mode:"ok", reason:(if $remCount > 0 then "REMOTE_MISSING_PENDING_CONFIRM" else "NO_NODE_REMOVED" end),
			 message:(if $remCount > 0 then "远端有节点未再返回，需确认后才会移除并迁移引用" else "同步未发现需要移除的旧节点" end),
			 businessWrites:0, keepOldGroup:false, removedCount:$remCount}
	   else {mode:"input_required", reason:"REFRESH_INPUT_REQUIRED", message:"缺少订阅结果输入，保留旧组", businessWrites:0, keepOldGroup:true, removedCount:$remCount}
	end) as $syncDisp
	| ([ $removedKeys[] as $rk0
		 | ($cmap[$rk0] // []) as $cons
		 | ([ $cons[]? | split("|") as $p | {owner:$p[0], role:($p[1] // ""), family:($p[2] // "both")} ]) as $cRefs
		 | {key:$rk0, consumers:($cons // []), consumerCount:($cons | length), shared:(($cons | length) > 1),
		    affectedServices:([ $cRefs[] | select(.role != "indirect_landing") | .owner ] | unique | sort),
		    indirectLandings:([ $cRefs[] | select(.role == "indirect_landing") | .owner ] | unique | sort),
		    consumerRefs:$cRefs} ]) as $consumerSummary
	| ($S.localCopies) as $localCopies
	| ([ $details[] | select(.role != "node" and .role != "identity" and .role != "merge" and .role != "usage" and .role != "indirect_landing") | .owner ] | unique | sort) as $affSvc
	| (["SUBJECT_NOT_FOUND","IDENTITY_MISMATCH","AMBIGUOUS","AMBIGUOUS_IDENTITY","MERGE_CONFLICT","TOMBSTONE_REUSED","SOURCE_MISMATCH","METADATA_MISSING","METADATA_INVALID","METADATA_REVISION_MISSING","METADATA_STORAGE_DIGEST_MISSING","METADATA_REVISION_MISMATCH","METADATA_STORAGE_DIGEST_MISMATCH","CORRUPT_BASE64","CORRUPT_JSON","CORRUPT_RULES","CORRUPT_RULE_ENTRY","SNAPSHOT_INVALID","UNKNOWN_SCHEMA","SUBSCRIPTION_SYNC_FAILED","SUBSCRIPTION_EMPTY_RESULT","REFRESH_INPUT_REQUIRED","RESTORE_INPUT_REQUIRED","LOCAL_COPY_SOURCE_MISSING","PRECHECK_MODEL_ERROR","PRECHECK_TRANSPORT_UNAVAILABLE","INVALID_REQUEST","INVALID_RESPONSE","LOCALIZE_TARGET_MISSING","RESTORE_EXCLUDED_ITEMS","CANDIDATE_NO_EFFECT","EMPTY_DIRECT_FALLBACK","WEBRTC_TARGET_INVALID","NO_NODE_A","DUPLICATE_RULE_ID","ROW_LIMIT","TARGET_LIMIT","ROUTE_COMPILE_BLOCKED"]) as $hardCodes
	| ([ $issuesAll[] | select(((.code as $ic | ($hardCodes | index($ic))) != null) or (.code | startswith("LOADED_")) or (.code | startswith("ROUTE_COMPILE_"))) ]) as $hardIssues
	| ([ ($rpBg.issues // [])[] | select(((.code as $ic | ($hardCodes | index($ic))) != null) or (.code | startswith("LOADED_")) or (.code | startswith("ROUTE_COMPILE_"))) ]) as $bgHardIssues
	| ([ ($details[] | select(.view == "draft" and (.status == "blocked" or .status == "unknown")) | .slotKey) ] + ($S.draftUnresolvedSlots // []) | unique | sort) as $draftBlockKeys
	| (($recompRequired or ($S.activeRulesBefore > 0 and $S.activeRulesAfter == 0)) and ($routesGateOk | not)) as $recompPostNeeded
	| (([ $details[] | select(.view == "loaded" and (.status == "blocked" or .status == "unknown")) ] | length) == 0) as $loadedClear
	| ([ $hardIssues[] | {code, path, view:"", owner:"", role:"", family:"both"} ]
	   + [ $details[] | select(((.view == "draft" or .view == "loaded") and (.status == "blocked" or .status == "unknown")) or .reason == "KEEP_OLD_ON_SYNC_FAIL" or .reason == "EMPTY_RESULT_KEEP_OLD")
	       | {code:.reason, path:.repairLocation.refPath, view:.view, owner:.owner, role:.role, family:.family} ]
	   + (if $recompPostNeeded then [{code:"RECOMPILATION_REQUIRED", path:"routes.compile", view:"draft", owner:"", role:"", family:"both"}] else [] end)) as $rawReasons
	| (reduce $rawReasons[] as $r ({seen:{}, list:[]};
		([($r.code // "BLOCKED"), ($r.path // ""), ($r.view // ""), ($r.owner // ""), ($r.role // ""), ($r.family // "both")] | map(tostring)) as $rk0
		| ($rk0 | join("|")) as $key
		| if .seen[$key] then . else .seen[$key] = true | .list += [{
			code:($rk0[0] | gsub("[^A-Z0-9_]"; "_") | .[0:64]),
			path:($rk0[1] | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]),
			view:($rk0[2]), owner:($rk0[3] | if length > 0 then lc_safe_lbl(.) else "" end),
			role:($rk0[4] | if length > 0 then lc_safe_lbl(.) else "" end),
			family:(if ($rk0[5] == "4" or $rk0[5] == "6" or $rk0[5] == "both") then $rk0[5] else "both" end)}] end)) as $rAcc
	| ($rAcc.list | sort_by([.code, .path, .view, .owner, .role, .family])) as $reasons
	| (($req.sim.scope // null) | if type == "string" and length > 0 then . else null end) as $opScope
	| (if $S.loadedUnknown then "loaded_unknown"
	   elif ($envPost | type) != "object" or $envPost.kind != "response" then "blocked"
	   elif $req.op == "subscription.refresh" and $S.refreshMode == "unchanged" and ($pendingSlots | length) == 0 and $remCount == 0 and $updCount == 0 and ($addedList | length) == 0 and $unbCount == 0 and ($hardIssues | length) == 0 and ($draftBlockKeys | length) == 0 and $loadedClear and $routesGateOk and ($lcIss | length) == 0 and ($postErrIss | length) == 0 then "no_change"
	   elif $req.op == "batch.delete" and ($req.subjects | length) == 0 and ($opScope != "clear_config") and ($pendingSlots | length) == 0 and $remCount == 0 and $updCount == 0 and ($addedList | length) == 0 and $unbCount == 0 and ($hardIssues | length) == 0 and ($draftBlockKeys | length) == 0 and $loadedClear and $routesGateOk and ($lcIss | length) == 0 and ($postErrIss | length) == 0 then "no_change"
	   elif ($draftBlockKeys | length) == 0 and $loadedClear and ($hardIssues | length) == 0 and ($recompPostNeeded | not) and $routesGateOk and ($rEnv | type == "object" and $rEnv.kind == "response") and ($lcIss | length) == 0 and ($postErrIss | length) == 0 then "ready_preview"
	   else "blocked" end) as $gateState
	| ($gateState == "ready_preview") as $canConfirm
	| ($S.loadedKnown and ($envBg | type == "object" and $envBg.kind == "response") and $rpBg.allowed == true and ($bgHardIssues | length) == 0 and $routesGateOk and ($lcIss | length) == 0) as $bgAllowed
	| ({
		manualDelete:([ $removedList[] | select(.cause == "manualDelete") ] | length),
		sourceDisabled:($disKept | length),
		remoteMissing:([ $removedList[] | select(.cause == "remoteMissing") ] | length),
		resolveFailed:(($invalidSlots | length) + $resolveFailIssueCount),
		identityConflict:$identIssueCount
	  }) as $byCause
	| ([ {code:"manualDelete", label:"主动删除"}, {code:"sourceDisabled", label:"停用"}, {code:"remoteMissing", label:"远端消失"},
	     {code:"resolveFailed", label:"解析失败"}, {code:"identityConflict", label:"身份冲突"} ]
	    | map(. + {count:$byCause[.code]})) as $causes
	| ([ range(0; ($S.proposedRefsDraft | length)) as $i
		  | ($S.proposedRefsDraft[$i]) as $dr
		  | (lc_ref_at($candBaseRefs; (lc_slot_key($dr)))) as $origR
		  | select(($origR == null) or (($origR | tojson) != ($dr | tojson)))
		  | (lc_slot_key($dr)) as $dsk
		  | {owner:$dr.owner, role:$dr.role, family:$dr.family, binding:$dr.binding, active:$dr.active,
		     uid:$dr.uid, locator:$dr.locator, front:$dr.front, frontUid:$dr.frontUid, path:($S.draftFinalPaths[$dsk] // [])} ]) as $refBindingChanges
	| ([ $localCopies[] | .locator ]) as $copyLocs
	| ([ ($S.nodeDialerChanges // [])[] | {ownerLoc, ownerUid, fromLoc, fromUid, toLoc, toUid} ]) as $nodeDialerOut
	| (if $opScope == "clear_config" then
		(if ($req.sim.affectedScopes | type) == "array" and ($req.sim.affectedScopes | length) > 0 then $req.sim.affectedScopes
		 else ["nodes","rules","acl","dns","profiles","settings"] end)
	   else null end) as $clearAffectedScopes
	| ({
		planId:("RDP" + rt_hash32(({op:$req.op, refsOp:$refsOp, scope:$opScope, subjects:$req.subjects, nextEdition:$req.nextEdition, removeLocs:$removeLocs, refBindings:$refBindingChanges, nodeDialerChanges:$nodeDialerOut, disabledSources:(if $req.op == "profile.disable" then $disabledSources else [] end), localCopies:($localCopies | map({copyUid, locator, fromUid}))}) | rt_canon)),
		baseRevision:$req.epoch.savedRevision, op:$req.op, refsOp:$refsOp, view:"draft",
		scope:$opScope,
		affectedScopes:$clearAffectedScopes,
		nodeRemovals:([ $removedList[] | {uid, locator, identity, source, cause} ]),
		sourceChanges:([ $unbOut[] | {uid, locator, fromSource, toSource:"local"} ]),
		disabledSources:(if $req.op == "profile.disable" then $disabledSources else [] end),
		nodeAdditions:([ $localCopies[] | {uid:.copyUid, locator, source:"local", fromUid} ] + [ $addedList[] | select((.locator as $l | ($copyLocs | index($l)) == null)) | {uid, locator, source} ]),
		localCopies:$localCopies,
		refBindings:$refBindingChanges,
		nodeDialerChanges:$nodeDialerOut,
		quarantinedUids:([ $quarList[].uid ] | map(select(. != null))),
		routeRecompilation:{required:$recompRequired, called:true, ok:($routesGateOk), result:(if ($rEnv | type) == "object" and $rEnv.kind == "response" then (if $rtOut.tableId != null then "ok" else ($rtIssues[0].code // "blocked") end) else "error" end)},
		effects:(
			["precheck_revalidated"]
			+ (if ($refBindingChanges | length) > 0 then ["update_ref_bindings"] else [] end)
			+ (if ($nodeDialerOut | length) > 0 then ["update_node_dialers"] else [] end)
			+ (if ($localCopies | length) > 0 then ["stage_local_copies"] else [] end)
			+ (if ($unbOut | length) > 0 then ["unbind_profile_to_local"] else [] end)
			+ (if $req.op == "profile.disable" then ["disable_subscription_profile"] else [] end)
			+ (if $opScope == "clear_config" then ["clear_config_scope"] else [] end)
			+ (if ($removedList | length) > 0 then ["stage_node_removals"] else [] end)
			+ (if $recompRequired or ($refBindingChanges | length) > 0 then ["verify_routes_compile"] else [] end)
			+ ["confirm_in_open_txn_scope_required"]
		),
		predictedOnly:true, canConfirm:$canConfirm, realWriteOpen:false, executed:false, persisted:false,
		cachePublished:false, cacheRefreshed:false, businessWrites:0, writes:0, ttlSec:300, expiresAt:null
	  }) as $pendingDiff
	| ([ $req.repairs[] | . as $rpIt
		  | (lc_slot_key($rpIt)) as $sk
		  | ([ $rpBase.impacts[]? | select(.view == "draft" and (.owner + "|" + .role + "|" + .family) == $sk) ][0]
		      // ([ $rpBase.impacts[]? | select(.view == "saved" and (.owner + "|" + .role + "|" + .family) == $sk) ][0]) // null) as $bImp
		  | ([ $rp.impacts[]? | select(.view == "draft" and (.owner + "|" + .role + "|" + .family) == $sk) ][0]
		      // ([ $rp.impacts[]? | select(.view == "saved" and (.owner + "|" + .role + "|" + .family) == $sk) ][0]) // null) as $aImp
		  | {slot:($rpIt.owner + "." + $rpIt.role + "." + $rpIt.family), owner:$rpIt.owner, role:$rpIt.role, family:$rpIt.family,
		     action:$rpIt.action, candidateId:$rpIt.candidateId,
		     applied:([ $S.skippedRepairs[] | select(.owner == $rpIt.owner and .role == $rpIt.role and .family == $rpIt.family) ] | length == 0),
		     before:(if $bImp != null then {status:$bImp.status, reason:$bImp.reason, path:$bImp.path} else null end),
		     after:(if $aImp != null then {status:$aImp.status, reason:$aImp.reason, path:$aImp.path} else null end),
		     resolved:(if $aImp != null then ($aImp.status != "blocked" and $aImp.status != "unknown") else ([ $S.skippedRepairs[] | select(.owner == $rpIt.owner and .role == $rpIt.role and .family == $rpIt.family) ] | length == 0) end)}
		]) as $repairPlanItems
	| {
		op:$req.op, refsOp:$refsOp, snapshotId:$req.snapshotId, epoch:$req.epoch, baseRevision:$req.epoch.savedRevision,
		allowed:$canConfirm,
		gate:{
			state:$gateState, canConfirm:$canConfirm,
			loadedKnown:$S.loadedKnown, loadedReason:$S.loadedReason, loadedUnknown:$S.loadedUnknown,
			reasons:$reasons, backgroundAllowed:$bgAllowed, backgroundUsesDraft:false, draftAuthorized:false,
			draftOverlayMatchesServer:true, realWriteOpen:false, writeScope:null,
			mode:"read_only_precheck", readOnlyPrecheck:true
		},
		summary:{
			added:($addedList | length), updated:$updCount, kept:$keptCount, unchanged:($nacc.unch | length),
			removed:$remCount, invalid:($invalidSlots | length), pendingRepair:($pendingSlots | length),
			unboundLocal:$unbCount, quarantined:($quarList | length), pausedRefs:$pausedRefs,
			blockedImpacts:$blockedImpacts, unknownImpacts:$unknownImpacts,
			byCause:$byCause, bySource:$bySource, byView:$byView
		},
		causes:$causes,
		details:$details,
		affectedServices:$affSvc,
		consumerSummary:$consumerSummary,
		nodeChanges:{
			added:$addedList, updated:$updList, removed:$removedList, keptCount:$keptCount,
			unboundToLocal:$unbOut, disabledKept:$disKept, quarantined:$quarList, localCopies:$localCopies
		},
		localCopies:$localCopies,
		nodeDirectory:([ $candDirNodes[]? | lc_node_brief(.) ] | sort_by(.locator)),
		syncDisposition:$syncDisp,
		recompilation:{
			required:$recompRequired, called:true, method:"routes.compile",
			ok:$routesGateOk,
			candidateTableId:(if ($rEnv != null and $rEnv.kind == "response") then $rtOut.tableId else null end),
			keepOld:(if ($rEnv != null and $rEnv.kind == "response") then $rtOut.tableId == null else true end),
			result:(if ($rEnv != null and $rEnv.kind == "response") then (if $rtOut.tableId != null then "ok" else ($rtIssues[0].code // "BLOCKED") end) else "ERROR" end),
			tablePublished:false, applied:false, writes:0,
			activeRulesBefore:$S.activeRulesBefore, activeRulesAfter:$S.activeRulesAfter,
			issues:([ $rtIssues[]? | {code, path} ] | .[:16])
		},
		repairOptions:["retain","replace","local","pause"],
		refsPlanActions:$S.refsPlanOptions,
		repairPlan:$repairPlanItems,
		pendingDiff:$pendingDiff,
		issues:$issuesAll,
		refsPlan:$rp, restorePlan:$S.restorePlan, candidatePlan:$S.candidatePlan,
		businessWrites:0, writes:0, persisted:false, cachePublished:false, cacheRefreshed:false
	};
'

fss4_ref_lc_fault_envelope() {
	local jq_bin="${1:-}" code="${2:-INVALID_REQUEST}" path="${3:-request}" retry="${4:-preview}"
	case "${code}" in *[!A-Z0-9_]*|"") code="INVALID_REQUEST" ;; esac
	case "${path}" in *[!A-Za-z0-9_.:-]*|"") path="request" ;; esac
	case "${retry}" in repair|preview) ;; *) retry="preview" ;; esac
	if [ -z "${jq_bin}" ]; then
		jq_bin="$(fss4_pick_jq 2>/dev/null || true)"
	fi
	if [ -n "${jq_bin}" ] && [ -x "${jq_bin}" ]; then
		"${jq_bin}" -cn --arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
			'{v:1, method:"reference.precheck", kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null, expected:null, observed:null}}' 2>/dev/null
	else
		printf '%s\n' '{"v":1,"method":"reference.precheck","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
	fi
}

# Compute pure snapshot view + extras from kv JSON file without DBus.
# Never fabricates uidMap or backfills missing/invalid/mismatched metadata.
# Args: jq_bin sha_bin kv_file meta_raw_file meta_present(0|1) epoch_file adapt_digest(0|1) out_dir
fss4_ref_lc_view_from_kv() (
	local jq_bin="$1" sha_bin="$2" kv_file="$3" meta_raw_file="$4" meta_present="$5" epoch_file="$6" adapt_digest="$7" out_dir="$8"
	local kvsha epoch_json req_schema req_saved_rev c_loc c_b64 c_digest
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	"${jq_bin}" -cS 'if type != "object" then {} else with_entries(select(.value != null) | .value |= (if type == "string" then . else tostring end)) end' "${kv_file}" > "${out_dir}/canon.json" 2>/dev/null || return 1
	kvsha="$(fss4_sha256_stdin "${sha_bin}" < "${out_dir}/canon.json")" || return 1
	printf '%s\n' "${kvsha}" > "${out_dir}/kvsha.txt"
	"${jq_bin}" -n --slurpfile kv "${out_dir}/canon.json" "${FSS4_PHASE_A_JQ}" > "${out_dir}/pa.json" 2>/dev/null || return 1

	: > "${out_dir}/digests.jsonl" || return 1
	: > "${out_dir}/hash_ok"
	"${jq_bin}" -r "${FSS4_CANON_JQ}" "${out_dir}/pa.json" 2>/dev/null | while IFS=' ' read -r c_loc c_b64 || [ -n "${c_loc}" ]; do
		[ -n "${c_loc}" ] || continue
		case "${c_loc}" in *[!0-9]*) continue ;; esac
		if c_digest="$(printf '%s' "${c_b64}" | fss4_sha256_stdin "${sha_bin}")"; then
			printf '{"key":"%s","value":"%s"}\n' "${c_loc}" "${c_digest}" >> "${out_dir}/digests.jsonl"
		else
			rm -f "${out_dir}/hash_ok"
		fi
	done
	[ -f "${out_dir}/hash_ok" ] || return 1

	epoch_json="$("${jq_bin}" -c '.' "${epoch_file}")" || return 1
	req_schema="$("${jq_bin}" -r 'if (.fss_data_schema // "") == "2" then 2 else 1 end' "${out_dir}/canon.json")" || return 1
	req_saved_rev="$("${jq_bin}" -c '.savedRevision' "${epoch_file}")" || return 1

	if [ "${meta_present}" = "1" ] && [ "${adapt_digest}" = "1" ]; then
		"${jq_bin}" -c --slurpfile ep "${epoch_file}" --arg sd "${kvsha}" '
			if type == "object" then (. + {revision:$ep[0].savedRevision, storageDigest:$sd}) else . end
		' "${meta_raw_file}" > "${out_dir}/meta_in.json" 2>/dev/null || return 1
	else
		cat "${meta_raw_file}" > "${out_dir}/meta_in.json" 2>/dev/null || return 1
	fi
	"${jq_bin}" -Rs --arg present "${meta_present}" "${FSS4_META_JQ}" "${out_dir}/meta_in.json" > "${out_dir}/meta.json" 2>/dev/null || return 1

	"${jq_bin}" -n -c \
		--slurpfile kv "${out_dir}/canon.json" \
		--slurpfile meta "${out_dir}/meta.json" \
		--slurpfile pa "${out_dir}/pa.json" \
		--slurpfile dlines "${out_dir}/digests.jsonl" \
		--argjson epoch "${epoch_json}" \
		--argjson reqSchema "${req_schema}" \
		--argjson reqSavedRev "${req_saved_rev}" \
		--arg allkvDigest "${kvsha}" \
		"${FSS4_PHASE_B_JQ}" > "${out_dir}/pb.json" 2>/dev/null || return 1

	"${jq_bin}" "${FSS4_REFS_KV_META_JQ}" "${out_dir}/canon.json" > "${out_dir}/meta_extras.json" 2>/dev/null || return 1
	"${jq_bin}" -c -n --slurpfile s "${out_dir}/pb.json" --slurpfile x "${out_dir}/meta_extras.json" \
		'{state:$s[0].state, nodes:$s[0].nodes, refs:$s[0].refs, issues:$s[0].issues, extras:$x[0].extras, fronts:$x[0].fronts, kvFlags:$x[0].kvFlags}' \
		> "${out_dir}/view.json" 2>/dev/null || return 1
	return 0
)

fss4_ref_lifecycle_precheck() (
	umask 077
	local service_mode="${1:-precheck}"
	local jq_bin sha_bin work fault_path meta_present saved_kvsha saved_meta_usable has_loaded model_prog_file
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || {
		fss4_ref_lc_fault_envelope "" "TOOL_UNAVAILABLE" "jq" "repair"
		return 0
	}
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	# Isolate all storage/table/cache/test-hook env pointers so pure model cannot touch external stores.
	unset FSS4_ROUTES_TABLE_DIR FSS4_ROUTES_PUBLISH FSS4_ROUTES_TABLE_FILE FSS4_MOCK_STORE_FILE \
		FSS4_METADATA_FILE FSS4_CURRENT_METADATA_FILE FSS4_REFS_MODEL_OUT FSS4_ROUTES_DETAIL_OUT
	LC_ALL=C
	export LC_ALL

	work="$(fss4_mktemp_dir "fss4-rlc" 2>/dev/null)" || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "tmp" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	}
	local dup_json
	dup_json="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup_json="true"
	if [ "${dup_json}" != "false" ]; then
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if ! "${jq_bin}" -s --argjson dupKeys "${dup_json}" "${FSS4_REF_LC_VALIDATE_JQ}" "${work}/req.raw" > "${work}/req.valid.json" 2>/dev/null; then
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.valid.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path // "data"' "${work}/req.valid.json" 2>/dev/null)"
		case "${fault_path}" in *[!A-Za-z0-9_.:-]*|"") fault_path="data" ;; esac
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi
	"${jq_bin}" -c '.data' "${work}/req.valid.json" > "${work}/data.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data" "preview"
		return 0
	}
	"${jq_bin}" -c '.epoch' "${work}/data.json" > "${work}/epoch.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data.epoch" "preview"
		return 0
	}
	"${jq_bin}" -c '.savedKv | with_entries(select(.value != null) | .value |= (if type == "string" then . else tostring end))' "${work}/data.json" > "${work}/saved_kv_in.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "savedKv" "preview"
		return 0
	}
	"${jq_bin}" -c '.draftKv' "${work}/data.json" > "${work}/draft_kv.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "draftKv" "preview"
		return 0
	}
	"${jq_bin}" -c -n --slurpfile b "${work}/saved_kv_in.json" --slurpfile p "${work}/draft_kv.json" '
		($b[0]) as $kv | reduce ($p[0] | to_entries)[] as $e ($kv; if $e.value == null then del(.[$e.key]) else .[$e.key] = ($e.value | tostring) end)
	' > "${work}/cand_kv_in.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "candidate" "preview"
		return 0
	}

	# Never fabricate metadata: when metadataPresent==false or metadata==null, treat metadata as missing.
	"${jq_bin}" -c 'if (.metadata | type) == "object" then .metadata else {} end' "${work}/data.json" > "${work}/meta_raw.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "metadata" "preview"
		return 0
	}
	meta_present="$("${jq_bin}" -r 'if (.metadataPresent == true and (.metadata | type) == "object") then "1" else "0" end' "${work}/data.json" 2>/dev/null)" || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data.metadata" "preview"
		return 0
	}

	if ! fss4_ref_lc_view_from_kv "${jq_bin}" "${sha_bin}" "${work}/saved_kv_in.json" "${work}/meta_raw.json" "${meta_present}" "${work}/epoch.json" 0 "${work}/saved" 2>/dev/null; then
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "saved" "preview"
		return 0
	fi
	saved_kvsha="$(cat "${work}/saved/kvsha.txt" 2>/dev/null || true)"
	saved_meta_usable="$("${jq_bin}" -r --slurpfile ep "${work}/epoch.json" --arg sd "${saved_kvsha}" '
		if (.present == true and .valid == true and .revisionPresent == true and .revision == $ep[0].savedRevision
		    and .storageDigest != null and .storageDigest != "" and .storageDigest == $sd) then "1" else "0" end
	' "${work}/saved/meta.json" 2>/dev/null || printf '0\n')"

	if [ -s "${work}/draft_kv.json" ] && "${jq_bin}" -e 'length > 0' "${work}/draft_kv.json" >/dev/null 2>&1; then
		if ! fss4_ref_lc_view_from_kv "${jq_bin}" "${sha_bin}" "${work}/cand_kv_in.json" "${work}/meta_raw.json" "${meta_present}" "${work}/epoch.json" "${saved_meta_usable}" "${work}/cand" 2>/dev/null; then
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "candidate" "preview"
			return 0
		fi
	else
		mkdir -p "${work}/cand" 2>/dev/null || {
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "candidate" "preview"
			return 0
		}
		cp "${work}/saved/view.json" "${work}/cand/view.json" 2>/dev/null || {
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "candidate" "preview"
			return 0
		}
	fi

	has_loaded="$("${jq_bin}" -r 'if (.loadedKv | type) == "object" then "1" else "0" end' "${work}/data.json" 2>/dev/null)" || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data.loadedKv" "preview"
		return 0
	}
	printf 'null\n' > "${work}/loaded_view.json"
	printf 'null\n' > "${work}/loaded_sha.json"
	if [ "${has_loaded}" = "1" ]; then
		"${jq_bin}" -c '.loadedKv' "${work}/data.json" > "${work}/loaded_kv_in.json" 2>/dev/null || {
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "loadedKv" "preview"
			return 0
		}
		if ! fss4_ref_lc_view_from_kv "${jq_bin}" "${sha_bin}" "${work}/loaded_kv_in.json" "${work}/meta_raw.json" "${meta_present}" "${work}/epoch.json" "${saved_meta_usable}" "${work}/loaded" 2>/dev/null; then
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "loaded" "preview"
			return 0
		fi
		cp "${work}/loaded/view.json" "${work}/loaded_view.json" 2>/dev/null || {
			fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "loaded" "preview"
			return 0
		}
		printf '"%s"\n' "$(cat "${work}/loaded/kvsha.txt")" > "${work}/loaded_sha.json"
	fi

	"${jq_bin}" -c '.loadedEvidence' "${work}/data.json" > "${work}/loaded_ev_in.json" 2>/dev/null || printf 'null\n' > "${work}/loaded_ev_in.json"
	# Never synthesize verified evidence: pass caller's loadedEvidence verbatim (null/missing/incomplete -> norm_loaded known=false).
	"${jq_bin}" -n -c --slurpfile le "${work}/loaded_ev_in.json" '$le[0]' \
		> "${work}/loaded_evidence.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "loadedEvidence" "preview"
		return 0
	}

	model_prog_file="${work}/model.jq"
	printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
		"${FSS4_ACL_PURE_JQ}" "${FSS4_REFS_PURE_JQ}" "${FSS4_ROUTES_PURE_JQ}" \
		"${FSS4_REF_LC_MODEL_JQ}" "${FSS4_REF_LC_MODEL_B_JQ}" "${FSS4_REF_LC_RESULT_JQ}" \
		'build_lc_stage1 as $stage1
		| ($stage1.postModel | model_envelope) as $postEnv
		| ($stage1.baseModel | model_envelope) as $baseEnv
		| ($stage1.bgModel | model_envelope) as $bgEnv
		| ({req:$stage1.routesReqData, snap:$stage1.routesSnap, ctx:{}} | compute_routes_compile) as $rcRaw
		| (if ($rcRaw | has("fault")) then
				($rcRaw.fault) as $f
				| {v:1, method:"routes.compile", kind:"error",
				   data:{code:($f.code // "INVALID_REQUEST"), path:($f.path // "data"), retry:(if $f.retry == "repair" then "repair" else "preview" end),
				         writes:0, requestId:null, expected:(if ($f | has("expected")) then $f.expected else null end), observed:(if ($f | has("observed")) then $f.observed else null end)}}
		   else {v:1, method:"routes.compile", kind:"response", data:$rcRaw.out} end) as $routesEnv
		| ({stage1:$stage1, refsPost:$postEnv, refsBase:$baseEnv, refsBg:$bgEnv, routesEnv:$routesEnv} | lc_lifecycle_result) as $data
		| {response:{v:1, method:"reference.precheck", kind:"response", data:$data}, viewsPack:., stage1:$stage1}' \
		> "${model_prog_file}" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "model" "preview"
		return 0
	}

	"${jq_bin}" -c -n \
		--slurpfile req "${work}/data.json" \
		--slurpfile sv "${work}/saved/view.json" \
		--slurpfile cv "${work}/cand/view.json" \
		--slurpfile lv "${work}/loaded_view.json" \
		--slurpfile lsha "${work}/loaded_sha.json" \
		--slurpfile lev "${work}/loaded_evidence.json" \
		--slurpfile meta "${work}/saved/meta.json" \
		--arg hasLoaded "${has_loaded}" \
		--arg au "$("${jq_bin}" -r 'if (.sim.anytlsUdp | type) == "string" then .sim.anytlsUdp else (.savedKv.ss_basic_anytls_udp // "0") end' "${work}/data.json")" \
		--arg ed "$("${jq_bin}" -r 'if .sim.edition == "lite" then "lite" else "full" end' "${work}/data.json")" \
		--arg schemaNum "$("${jq_bin}" -r 'if .fss_data_schema == "2" then "2" else "1" end' "${work}/saved_kv_in.json")" \
		'{
			req:$req[0], savedView:$sv[0], candViewBase:$cv[0], loadedView:$lv[0],
			loadedKvSha:(if $hasLoaded == "1" then $lsha[0] else null end),
			loadedEvidence:$lev[0],
			metaUidMap:([ $meta[0].allEntries[]? | {uid, locator, source, identity} ]),
			roleBindings:($meta[0].roleBindings // {}),
			metaTombstones:($meta[0].tombstones // []),
			metaQuarantine:($meta[0].quarantineIndex // []),
			anytlsUdp:$au, baseEdition:$ed, schemaNum:($schemaNum | tonumber)
		}' > "${work}/vp.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelInput" "preview"
		return 0
	}

	if [ "${service_mode}" = "views" ]; then
		"${jq_bin}" -c '{v:1, method:"reference.viewsPack", kind:"response", data:.}' "${work}/vp.json" 2>/dev/null || {
			fss4_ref_lc_fault_envelope "${jq_bin}" "PRECHECK_MODEL_ERROR" "viewsPack" "preview"
		}
		return 0
	fi

	if ! "${jq_bin}" -c -f "${model_prog_file}" "${work}/vp.json" > "${work}/out.json" 2>"${work}/jq.err"; then
		fss4_ref_lc_fault_envelope "${jq_bin}" "PRECHECK_MODEL_ERROR" "model" "preview"
		return 0
	fi
	if [ "${FSS4_TEST_MODE:-}" = "1" ] && [ -n "${FSS4_REF_LC_STAGE_OUT:-}" ]; then
		"${jq_bin}" -c '{viewsPack, stage1}' "${work}/out.json" > "${work}/stage_out.tmp" 2>/dev/null && \
			fss4_write_test_model "${work}/stage_out.tmp" "${FSS4_REF_LC_STAGE_OUT}"
	fi
	"${jq_bin}" -c '.response' "${work}/out.json" 2>/dev/null || {
		fss4_ref_lc_fault_envelope "${jq_bin}" "PRECHECK_MODEL_ERROR" "response" "preview"
	}
	return 0
)


FSS4_REF_LC_GUARD_JQ='
. as $raw
| (if ($raw | type) != "object" then null
   elif ($raw.gate | type) == "object" then $raw.gate
   elif ($raw.data | type) == "object" and ($raw.data.gate | type) == "object" then $raw.data.gate
   else null end) as $g
| if $g == null then
	{mode:"read_only_precheck", precheckPassed:false, backgroundAllowed:false, loadedUnknown:true,
	 clearAllowed:false, writeAllowed:false, canClear:false, willClear:false, executed:false, realWriteOpen:false,
	 writes:0, businessWrites:0, code:"INVALID_PRECHECK", reasons:["INVALID_PRECHECK"]}
  else
	(($g.loadedUnknown == true) or ($g.loadedKnown != true)) as $lu
	| (($g.backgroundAllowed == true) and ($g.backgroundUsesDraft == false) and ($g.draftAuthorized == false)) as $bg
	| {mode:"read_only_precheck", precheckPassed:($bg and ($lu | not)), backgroundAllowed:$bg, loadedUnknown:$lu,
	   clearAllowed:false, writeAllowed:false, canClear:false, willClear:false, executed:false, realWriteOpen:false,
	   writes:0, businessWrites:0,
	   code:(if $lu then "LOADED_UNKNOWN" elif ($bg | not) then "REFS_UNRESOLVED" else "REAL_WRITE_CLOSED" end),
	   reasons:([ ($g.reasons // [])[]?.code | select(type == "string") ] | unique | sort | .[:16])}
  end
'

# Sourced read-only guard for backend timer/subscription/clear paths. Never authorizes real clear/write in dry-run phase.
# Input on stdin: either a reference.precheck request envelope, a reference.precheck response envelope, or precheck data.
fss4_ref_lc_background_guard() {
	local raw jq_bin res out
	raw="$(cat)"
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || {
		printf '%s\n' '{"mode":"read_only_precheck","precheckPassed":false,"backgroundAllowed":false,"loadedUnknown":true,"clearAllowed":false,"writeAllowed":false,"canClear":false,"willClear":false,"executed":false,"realWriteOpen":false,"writes":0,"businessWrites":0,"code":"TOOL_UNAVAILABLE","reasons":["TOOL_UNAVAILABLE"]}'
		return 0
	}
	if printf '%s' "${raw}" | "${jq_bin}" -e 'type == "object" and .kind == "request" and .method == "reference.precheck"' >/dev/null 2>&1; then
		res="$(printf '%s' "${raw}" | fss4_ref_lifecycle_precheck precheck 2>/dev/null)"
		raw="${res}"
	fi
	out="$(printf '%s' "${raw}" | "${jq_bin}" -c "${FSS4_REF_LC_GUARD_JQ}" 2>/dev/null || true)"
	case "${out}" in
	'{'*) printf '%s\n' "${out}" ;;
	*) printf '%s\n' '{"mode":"read_only_precheck","precheckPassed":false,"backgroundAllowed":false,"loadedUnknown":true,"clearAllowed":false,"writeAllowed":false,"canClear":false,"willClear":false,"executed":false,"realWriteOpen":false,"writes":0,"businessWrites":0,"code":"INVALID_PRECHECK","reasons":["INVALID_PRECHECK"]}' ;;
	esac
}

if [ "${0##*/}" = "ss_fss4_ref_lifecycle.sh" ]; then
	if [ "$#" -gt 1 ]; then
		fss4_ref_lc_fault_envelope "$(fss4_pick_jq 2>/dev/null || true)" "INVALID_REQUEST" "request" "preview"
		exit 0
	fi
	case "${1:-reference.precheck}" in
	reference.precheck|refs.lifecycle)
		fss4_ref_lifecycle_precheck precheck
		;;
	reference.viewsPack)
		fss4_ref_lifecycle_precheck views
		;;
	reference.guard|reference.backgroundGuard)
		fss4_ref_lc_background_guard
		;;
	*)
		fss4_ref_lc_fault_envelope "$(fss4_pick_jq 2>/dev/null || true)" "INVALID_REQUEST" "method" "preview"
		;;
	esac
fi
