#!/bin/sh

# Fancyss Horizon 4.0 role separation, 3.x migration preview and reversible structural install (#81).
# Boundaries:
# - roles.read / roles.resolve / roles.migration.preview / roles.edition are read-only.
# - roles.migration.confirm only builds a candidate payload after explicit confirmation and a verified
#   recovery point; it never persists business keys and never registers an executor scope.
# - roles.install and roles.compat are simulated install-time capabilities only: install.sh is NOT wired,
#   and they operate ONLY on an explicit fixture directory inside TMPDIR
#   (FSS4_INSTALL_DIR). They never call dbus, service, cron, dummy_script.sh or node getters.

FSS4_ROLES_SCRIPT_DIR=""
case "$0" in
	*/*) FSS4_ROLES_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_roles_common in "${FSS4_COMMON_SH:-}" \
		"${FSS4_ROLES_SCRIPT_DIR:+${FSS4_ROLES_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_roles_common}" ] && [ -f "${fss4_roles_common}" ]; then
			. "${fss4_roles_common}"
			break
		fi
	done
	unset fss4_roles_common
fi

if ! fss4_has_fn fss4_snapshot_read || [ -z "${FSS4_PHASE_A_JQ:-}" ]; then
	for fss4_roles_snap in "${FSS4_SNAPSHOT_SH:-}" \
		"${FSS4_ROLES_SCRIPT_DIR:+${FSS4_ROLES_SCRIPT_DIR}/ss_fss4_snapshot.sh}" \
		"./ss_fss4_snapshot.sh" "fancyss/scripts/ss_fss4_snapshot.sh" "/koolshare/scripts/ss_fss4_snapshot.sh"; do
		if [ -n "${fss4_roles_snap}" ] && [ -f "${fss4_roles_snap}" ] && [ "${fss4_roles_snap##*/}" != "ss_fss4_roles.sh" ]; then
			. "${fss4_roles_snap}"
			break
		fi
	done
	unset fss4_roles_snap
fi

if ! fss4_has_fn fss4_refs_plan || [ -z "${FSS4_REFS_PURE_JQ:-}" ]; then
	for fss4_roles_refs in "${FSS4_REFS_SH:-}" \
		"${FSS4_ROLES_SCRIPT_DIR:+${FSS4_ROLES_SCRIPT_DIR}/ss_fss4_refs.sh}" \
		"./ss_fss4_refs.sh" "fancyss/scripts/ss_fss4_refs.sh" "/koolshare/scripts/ss_fss4_refs.sh"; do
		if [ -n "${fss4_roles_refs}" ] && [ -f "${fss4_roles_refs}" ] && [ "${fss4_roles_refs##*/}" != "ss_fss4_roles.sh" ]; then
			. "${fss4_roles_refs}"
			break
		fi
	done
	unset fss4_roles_refs
fi

FSS4_ROLES_PURE_JQ='
def sort_obj:
	if type == "object" then (to_entries | sort_by(.key) | map(.value = (.value | sort_obj)) | from_entries)
	elif type == "array" then map(sort_obj)
	else . end;
def nstr($v): if $v == null then "" elif ($v | type) == "string" then $v else ($v | tostring) end;
def nes($v): (nstr($v)) as $s | if ($s | length) > 0 then $s else null end;
def posloc($v):
	if ($v | type) == "number" and ($v | floor) == $v and $v >= 1 and $v <= 999999999 then $v
	elif ($v | type) == "string" and ($v | test("^[0-9]{1,9}$")) and (($v | tonumber) >= 1) and (($v | tonumber) <= 999999999) then ($v | tonumber)
	else null end;
def posloc: posloc(.);
def norm_type($v):
	if ($v | type) == "number" and ($v | floor) == $v and $v >= 0 and $v <= 999 then $v
	elif ($v | type) == "string" and ($v | test("^[0-9]{1,3}$")) then ($v | tonumber)
	else null end;
def source_of($doc):
	(nes($doc._profile_id)) as $pid | (nes($doc._source_scope)) as $scope
	| if $pid != null then $pid
	  elif $scope != null and $scope != "local" then $scope
	  elif ($doc._source == "manual" or $doc._source == "local") then "local"
	  elif ($doc._schema == 2) then "local"
	  else null end;
def safe_prim($v):
	if $v == null or ($v | type) == "number" or ($v | type) == "boolean" then $v
	elif ($v | type) == "string" then
		if ($v | contains("://")) or ($v | explode | any(. < 32)) or ($v | ascii_downcase | test("password|passwd|_pass|passphrase|secret|token|uuid|publickey|privkey|preshared|finalmask|shortid|online_links|base64_links|_json|subscribe_profile_payload")) then null else ($v[0:64]) end
	else null end;
def issue_item($code; $path; $retry; $exp; $obs):
	{code:$code, path:($path | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]), retry:$retry, writes:0, requestId:null,
	 expected:safe_prim($exp),
	 observed:safe_prim($obs)};
def valid_single_mode($m):
	($m == "1" or $m == "2" or $m == "3" or $m == "5");
def node_new_defaults($nodeType):
	{isNew:true, nodeType:norm_type($nodeType), mode:"2", defaultMode:"2", source:"new_node_default",
	 requiresReselect:false, needsReselect:false, reselectReason:null,
	 canFillFromGlobal:false, globalFillForbidden:true};
def node_edit_defaults($doc; $gmode):
	(if ($doc | type) == "object" then $doc else {} end) as $d
	| ($d | has("mode")) as $mp
	| (if $d.mode == null then null
	   elif ($d.mode | type) == "string" then $d.mode
	   elif ($d.mode | type) == "number" or ($d.mode | type) == "boolean" then ($d.mode | tostring)
	   else "" end) as $mraw
	| (valid_single_mode($mraw)) as $hasMode
	| {isNew:false, present:$mp, raw:(if $mp then ($mraw // "") else null end),
	   mode:(if $hasMode then $mraw else null end),
	   requiresReselect:($hasMode | not), needsReselect:($hasMode | not),
	   reselectReason:(if $hasMode then null elif ($mp | not) then "missing" elif $mraw == "7" then "shunt_mode_7" elif ($mraw // "") == "" then "empty" else "invalid_mode" end),
	   legacyEffective:(if $hasMode then $mraw elif ($gmode // "") == "7" then "2" else "1" end),
	   legacyExplanationOnly:true,
	   source:(if $hasMode then "stored_node_preference" else "missing_requires_reselect" end),
	   canFillFromGlobal:false, globalFillForbidden:true};
def canon_pairs($o):
	($o | to_entries | sort_by(.key) | map((.key | tostring) + "=" + ((.value // "") | tostring | length | tostring) + ":" + ((.value // "") | tostring)) | join("\n"));
def compute_digests($kv):
	($kv | with_entries(select((.key | startswith("ss_basic_")) and (.key | contains("dns"))))) as $dnsAll
	| ($kv | with_entries(select(.key | startswith("ss_acl_")))) as $aclAll
	| ($kv | with_entries(select(.key == "ss_basic_proxy_ipv6" or .key == "ss_basic_proxy_ipv6_node" or .key == "ss_basic_proxy_ipv6_node_identity" or (.key | startswith("ss_basic_block_webrtc"))))) as $ip6All
	| ($kv | with_entries(select((.key | test("^fss_node_[0-9]+$")) or (.key | test("^ssconf_basic_.+_[0-9]{1,9}$"))))) as $nodesKv
	| {kv:canon_pairs($kv), rules:nstr($kv.ss_basic_shunt_rules), dns:canon_pairs($dnsAll), acl:canon_pairs($aclAll), ipv6:canon_pairs($ip6All), nodeBlobs:canon_pairs($nodesKv)};

def parse_rules($kv):
	(nstr($kv.ss_basic_shunt_rules)) as $raw
	| if $raw == "" then {rules:[], present:false, corrupt:false}
	  else
	    (try ($raw | @base64d | fromjson) catch null) as $j1
	    | (if ($j1 | type) == "array" then $j1 else (try ($raw | fromjson) catch null) end) as $j
	    | if ($j | type) == "array" then {rules:$j, present:true, corrupt:false} else {rules:[], present:true, corrupt:true} end
	  end;

def norm_rb_entry($key; $v):
	if ($v | type) == "string" then
		if ($v | length) > 0 then {key:$key, binding:"fixed", uid:$v} else empty end
	elif ($v | type) == "object" then
		((($v.owner // "") | tostring) as $o | (($v.role // "") | tostring) as $r
		 | if ($o | length) > 0 and ($r | length) > 0 then ($o + "|" + $r + "|" + (($v.family // "both") | tostring)) else $key end) as $k
		| ($v.binding // null) as $b | (nes($v.uid)) as $u
		| (if ($b == "follow" or $b == "fixed") then $b elif $u != null then "fixed" else null end) as $bb
		| if $bb != null and ($k | length) > 0 then {key:$k, binding:$bb, uid:$u} else empty end
	else empty end;
def meta_rb_map($m):
	($m // {}) as $raw
	| (if ($raw | type) == "object" then [$raw | to_entries[] | norm_rb_entry(.key; .value)]
	   elif ($raw | type) == "array" then [$raw[] | select(type == "object") | norm_rb_entry(""; .)]
	   else [] end) as $list
	| reduce $list[] as $e ({}; .[$e.key] = {binding:$e.binding, uid:$e.uid});

def build_node_base($ctx):
	($ctx.kv) as $kv | ($ctx.pa) as $pa | ($ctx.metaRaw) as $mr | ($kv.ss_basic_mode // "") as $gmode
	| ([ $pa.items[] | select(.locator != null) | .locator ]) as $locs
	| (reduce $locs[] as $l ({}; .[($l | tostring)] = ((.[$l | tostring] // 0) + 1))) as $lc
	| (if ($mr | type) == "object" then ($mr.uidMap // {}) else {} end) as $um
	| (if ($um | type) == "object" then [$um | to_entries[] | select(.key | test("^[0-9]{1,9}$")) | {l:(.key|tonumber), v:.value}]
	   elif ($um | type) == "array" then [$um[] | select(type == "object") | (.locator // ._id // .id // null) as $l0 | (posloc($l0)) as $l | select($l != null) | {l:$l, v:.}]
	   else [] end
	  | map(. + {e:(if (.v | type) == "string" then {uid:(if (.v|length)>0 then .v else null end), source:null, identity:null}
	                 elif (.v | type) == "object" then {uid:nes(.v.uid), source:(if (.v.source|type)=="string" then nes(.v.source) else null end), identity:(if (.v.identity|type)=="string" then nes(.v.identity) else null end)}
	                 else {uid:null, source:null, identity:null} end)})
	  | map(select(.e.uid != null))) as $uentries
	| (reduce $uentries[] as $u ({}; .[($u.l | tostring)] = ((.[$u.l | tostring] // 0) + 1))) as $ucnt
	| [ $pa.items[] | select(.locator != null) | . as $it | ($it.locator | tostring) as $ls | ($lc[$ls] // 1) as $lcN
	    | ($it.doc // {}) as $d
	    | (if $it.status == "ok" then nes($d._identity) else null end) as $idt
	    | (if $it.status == "ok" then source_of($d) else null end) as $src
	    | (if $it.status == "ok" then norm_type($d.type) else null end) as $typ
	    | (if ($ucnt[$ls] // 0) == 1 then
	         [$uentries[] | select(.l == $it.locator and .e.uid != null
	             and ((.e.identity == null) or ($idt != null and .e.identity == $idt))
	             and ((.e.source == null) or ($src == null or .e.source == $src))) | .e.uid][0] // null
	       else null end) as $uid0
	    | (if $pa.schema == 2 then
	         ($d | has("mode")) as $mp | (if $d.mode == null then null elif ($d.mode|type) == "string" then $d.mode elif ($d.mode|type) == "number" or ($d.mode|type) == "boolean" then ($d.mode|tostring) else "" end) as $mraw
	         | {present:$mp, raw:$mraw, cross:($kv["ssconf_basic_mode_" + $ls] != null and (($kv["ssconf_basic_mode_" + $ls] // "") != ($mraw // "")))}
	       else
	         ($kv | has("ssconf_basic_mode_" + $ls)) as $mp
	         | (if $mp then ($kv["ssconf_basic_mode_" + $ls] // "") else null end) as $mraw
	         | {present:$mp, raw:$mraw, cross:false}
	       end) as $mi
	    | (valid_single_mode($mi.raw)) as $hasMode
	    | {locator:$it.locator, index:$it.index, status:$it.status, token:$it.token, doc:$d,
	       source:$src, identity:$idt, type:$typ, obfs:nstr($d.ss_obfs), uid0:$uid0,
	       dupLoc:($lcN > 1), itemOk:($it.status == "ok"),
	       modePresent:$mi.present, modeRaw:(if $mi.present then ($mi.raw // "") else null end),
	       mode:(if $hasMode then $mi.raw else null end),
	       needsReselect:($hasMode | not),
	       requiresReselect:($hasMode | not),
	       reselectReason:(if $hasMode then null elif ($mi.present | not) then "missing" elif $mi.raw == "7" then "shunt_mode_7" elif ($mi.raw // "") == "" then "empty" else "invalid_mode" end),
	       legacyEffective:(if $hasMode then $mi.raw elif $gmode == "7" then "2" else "1" end),
	       crossFormatResidual:$mi.cross}
	  ] as $nb0
	| ([ $nb0[] | .uid0 | select(. != null) ] | group_by(.) | map(select(length > 1) | .[0])) as $dupUids
	| (reduce ($nb0[] | select(.identity != null) | ((.source // "") + "\u0000" + .identity)) as $k ({}; .[$k] = ((.[$k] // 0) + 1))) as $idCnt
	| [ $nb0[] | . as $n | (($n.source // "") + "\u0000" + ($n.identity // "")) as $ik
	    | ($n.uid0 != null and (($dupUids | index($n.uid0)) != null)) as $dupU
	    | $n + {uid:(if $dupU then null else $n.uid0 end),
	            ambId:(($idCnt[$ik] // 0) > 1 or $dupU),
	            baseOk:($n.itemOk and ($n.dupLoc | not) and ($n.ambId | not) and $n.type != null and $n.identity != null),
	            storageKey:(if $pa.schema == 2 then ("fss_node_" + ($n.locator | tostring) + ".mode") else ("ssconf_basic_mode_" + ($n.locator | tostring)) end)}
	  ];
def clean_owner_local($v; $fb):
	($v | tostring) as $s
	| if ($s | length) == 0 or ($s | contains("://")) then $fb
	  else ($s | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64]) as $c
	    | if ($c | length) > 0 and $c != "." and $c != ".." then $c else $fb end end;

def mr_safe($m): if ($m | type) == "object" then $m else {} end;

def is_compat_shunt_type($t; $obfs):
	if $t == 0 then ($obfs == "" or $obfs == "0" or $obfs == "http")
	elif ($t == 3 or $t == 4 or $t == 5 or $t == 8) then true
	else false end;

def is_run_type($t; $ed):
	if $ed == "lite" then ($t == 0 or $t == 1 or $t == 3 or $t == 4 or $t == 5 or $t == 8)
	else ($t == 0 or $t == 1 or $t == 3 or $t == 4 or $t == 5 or $t == 6 or $t == 7 or $t == 8 or $t == 9) end;

def requires_shunt_cap($rk):
	($rk != "sys|system|both" and $rk != "bk|backup|both");

def chain_has_cycle($g; $cur; $visited; $depth):
	if $cur == null or $depth > 8 then false
	elif (($visited | index($cur)) != null) then true
	else
		($g.byLoc[($cur | tostring)] // null) as $n
		| if $n == null then false
		  else
			(nstr($n.doc._dialer_proxy)) as $dr
			| (if ($dr | test("^[0-9]{1,9}$")) and (($dr | tonumber) >= 1) and (($dr | tonumber) <= 999999999) then ($dr | tonumber) else null end) as $next
			| if $next == null then false
			  else chain_has_cycle($g; $next; ($visited + [$cur]); ($depth + 1)) end
		  end
	end;

def node_dialer_eval($g; $loc):
	if $loc == null then {ok:true, effectiveLocator:null, state:"inherit", code:null}
	else ($g.byLoc[($loc | tostring)] // null) as $n
	  | if $n == null then {ok:true, effectiveLocator:null, state:"inherit", code:null}
	    else (nstr($n.doc._dialer_proxy)) as $dr | ($dr | ascii_upcase) as $du
	      | if ($dr == "" or $du == "NONE" or $du == "0" or $du == "DIRECT") then
	          {ok:true, effectiveLocator:null, state:"inherit", code:null}
	        elif ($dr | test("^[0-9]{1,9}$")) and (($dr | tonumber) >= 1) and (($dr | tonumber) <= 999999999) then
	          ($dr | tonumber) as $dl | ($g.byLocAll[($dl | tostring)] // null) as $fn
	          | (nes($n.doc._dialer_proxy_identity)) as $didt
	          | if $dl == $loc or chain_has_cycle($g; $dl; [$loc]; 0) then
	              {ok:false, effectiveLocator:null, state:"cycle", code:"CHAIN_CYCLE"}
	            elif $fn == null then
	              {ok:false, effectiveLocator:null, state:"dangling", code:"REFERENCE_DANGLING"}
	            elif $fn.dupLoc then
	              {ok:false, effectiveLocator:null, state:"ambiguous", code:"DUPLICATE_LOCATOR"}
	            elif $didt != null and ($fn.identity == null or $fn.identity != $didt) then
	              {ok:false, effectiveLocator:null, state:"identity_mismatch", code:"IDENTITY_MISMATCH", expectedIdent:$didt, observedIdent:$fn.identity}
	            elif $fn.type == null or ($fn.itemOk | not) then
	              {ok:false, effectiveLocator:null, state:"invalid", code:"INVALID_NODE_TYPE"}
	            elif (is_compat_shunt_type($fn.type; $fn.obfs) | not) then
	              {ok:false, effectiveLocator:null, state:"incompatible", code:"INCOMPATIBLE_PROTOCOL"}
	            else
	              {ok:true, effectiveLocator:$dl, state:"inherit", code:null}
	            end
	        else
	          {ok:false, effectiveLocator:null, state:"invalid", code:"INVALID_FRONT_TARGET"}
	        end
	    end
	end;

def make_ctx($ctx):
	($ctx.kv) as $kv | ($ctx.pa) as $pa
	| build_node_base($ctx) as $nb
	| (reduce $nb[] as $n ({}; if ($n.dupLoc | not) then .[($n.locator | tostring)] = $n else . end)) as $byLoc
	| (reduce $nb[] as $n ({}; .[($n.locator | tostring)] = (if (.[($n.locator | tostring)] | type) == "object" then .[($n.locator | tostring)] else $n end))) as $byLocAll
	| (meta_rb_map(if ($ctx.metaRaw | type) == "object" then ($ctx.metaRaw.roleBindings // {}) else {} end)) as $rb
	| (parse_rules($kv)) as $pr
	| ($kv.ss_basic_mode // "") as $gmode
	| {kv:$kv, pa:$pa, metaRaw:mr_safe($ctx.metaRaw), metaPresent:($ctx.metaPresent == true),
	   edition:($ctx.edition // "full"),
	   nodes:$nb, byLoc:$byLoc, byLocAll:$byLocAll, metaRb:$rb, rules:$pr, gmode:$gmode,
	   activeRuleLocs:[], activeRuleCount:0,
	   sysRaw:(if $pa.schema == 2 then nstr($kv.fss_node_current) else nstr($kv.ssconf_basic_node) end),
	   sysPresent:(if $pa.schema == 2 then ($kv | has("fss_node_current")) else ($kv | has("ssconf_basic_node")) end),
	   sysIdentRaw:(if ($kv.fss_node_current_identity // "") != "" then $kv.fss_node_current_identity else ($kv.fss_current_node_identity // "") end),
	   sysIdentConflict:(($kv.fss_node_current_identity // "") != "" and ($kv.fss_current_node_identity // "") != "" and ($kv.fss_node_current_identity // "") != ($kv.fss_current_node_identity // "")),
	   bkRaw:(if $pa.schema == 2 then nstr($kv.fss_node_failover_backup) else nstr($kv.ss_failover_s4_3) end),
	   bkPresent:(if $pa.schema == 2 then ($kv | has("fss_node_failover_backup")) else ($kv | has("ss_failover_s4_3")) end),
	   bkIdentRaw:(if ($kv.fss_node_failover_identity // "") != "" then $kv.fss_node_failover_identity else ($kv.fss_failover_node_identity // "") end)};

def eval_target($g; $raw; $identRaw; $present; $rk; $emptyMode):
	($raw // "") as $r | ($r | ascii_upcase) as $u | (nes($identRaw)) as $idt
	| (if ($g.metaRb | has($rk)) then $g.metaRb[$rk] else null end) as $m
	| (if $r == "" then
	     if $emptyMode == "none" then {binding:"none", state:"ok", code:null, uid:null, locator:null, identity:null}
	     elif $emptyMode == "inherit" then {binding:"inherit", state:"ok", code:null, uid:null, locator:null, identity:null}
	     elif $emptyMode == "follow" then {binding:"follow", state:"ok", code:null, uid:null, locator:null, identity:null}
	     else {binding:"legacy", state:"unconfirmed", code:null, uid:null, locator:null, identity:null} end
	   elif $u == "DIRECT" then {binding:"direct", state:"ok", code:null, uid:null, locator:null, identity:null}
	   elif $u == "REJECT" then {binding:"reject", state:"ok", code:null, uid:null, locator:null, identity:null}
	   elif $u == "FOLLOW" then {binding:"follow", state:"ok", code:null, uid:null, locator:null, identity:null}
	   elif $u == "NONE" then {binding:"none", state:"ok", code:null, uid:null, locator:null, identity:null}
	   elif $u == "INHERIT" then {binding:"inherit", state:"ok", code:null, uid:null, locator:null, identity:null}
	   elif ($r | test("^[0-9]{1,9}$")) and (($r | tonumber) >= 1) and (($r | tonumber) <= 999999999) then
	     ($r | tonumber) as $loc | ($loc | tostring) as $ls | ($g.byLocAll[$ls] // null) as $n
	     | if $n == null then
	         {binding:"fixed", state:"dangling", code:"REFERENCE_DANGLING", uid:null, locator:$loc, identity:$idt}
	       elif $n.dupLoc then
	         {binding:"fixed", state:"ambiguous", code:"DUPLICATE_LOCATOR", uid:null, locator:$loc, identity:$idt}
	       elif $idt != null and ($n.identity == null or $n.identity != $idt) then
	         {binding:"fixed", state:"identity_mismatch", code:"IDENTITY_MISMATCH", uid:null, locator:$loc, identity:$idt, expectedIdent:$idt, observedIdent:$n.identity}
	       elif $n.identity == null then
	         {binding:"fixed", state:"identity_missing", code:"MISSING_IDENTITY", uid:null, locator:$loc, identity:null}
	       elif $n.ambId then
	         {binding:"fixed", state:"ambiguous", code:"AMBIGUOUS_IDENTITY", uid:null, locator:$loc, identity:$n.identity}
	       elif $n.type == null or ($n.itemOk | not) then
	         {binding:"fixed", state:"invalid", code:"INVALID_NODE_TYPE", uid:null, locator:$loc, identity:$n.identity}
	       else
	         ($g.metaPresent == true and $m != null and $m.binding == "fixed" and $m.uid != null) as $metaFix
	         | if $metaFix and ($n.uid == null or $m.uid != $n.uid) then
	             {binding:"fixed", state:"identity_mismatch", code:"IDENTITY_MISMATCH", uid:null, locator:$loc, identity:$idt, expectedIdent:$m.uid, observedIdent:$n.uid}
	           elif $idt == null and ($metaFix | not) then
	             {binding:"fixed", state:"identity_missing", code:"MISSING_REFERENCE_IDENTITY", uid:null, locator:$loc, identity:null, relationOrigin:"legacy_unverified"}
	           elif (requires_shunt_cap($rk) and (is_compat_shunt_type($n.type; $n.obfs) | not))
	                or ((requires_shunt_cap($rk) | not) and (is_run_type($n.type; $g.edition) | not)) then
	             {binding:"fixed", state:"incompatible", code:"INCOMPATIBLE_PROTOCOL", uid:$n.uid, locator:$loc, identity:$n.identity}
	             + (if $idt == null and $metaFix then {relationOrigin:"metadata"} else {} end)
	           else
	             {binding:"fixed", state:"ok", code:null, uid:$n.uid, locator:$loc, identity:$n.identity}
	             + (if $idt == null and $metaFix then {relationOrigin:"metadata"} else {} end)
	           end
	       end
	   elif $u == "UNRESOLVED" then
	     {binding:"legacy", state:"invalid_target", code:"UNRESOLVED_TARGET", uid:null, locator:null, identity:$idt}
	   else
	     {binding:"legacy", state:"invalid_target", code:"INVALID_REFERENCE_TARGET", uid:null, locator:null, identity:$idt}
	   end) as $t
	| (if ($g.metaPresent == true and $m != null) then
	     if ($m.binding == "follow" and ($t.binding == "legacy" or $t.binding == "fixed" or $t.binding == "follow")) then
	       $t + {binding:"follow", state:"ok", code:null, uid:null, locator:null, identity:null, relationOrigin:"metadata"}
	     elif ($m.binding == "fixed" and $m.uid != null and $t.binding == "fixed" and ($t.state == "ok" or $t.state == "identity_missing") and ($t.uid == null or $m.uid != $t.uid)) then
	       $t + {uid:null, state:"identity_mismatch", code:"IDENTITY_MISMATCH", expectedIdent:$m.uid, observedIdent:$t.uid}
	     else $t end
	   else $t end)
	| . + {raw:$r, present:($present == true), identityRaw:(if $identRaw == null then "" else ($identRaw | tostring) end),
	       identityPresent:($identRaw != null and ($identRaw | tostring) != ""),
	       relationOrigin:(.relationOrigin // (if .binding == "follow" and $u == "FOLLOW" then "explicit_key"
	                                         elif .binding == "legacy" then "legacy_unconfirmed" else "key" end))};

def eval_front($g; $raw; $identRaw; $present; $targetLoc):
	($raw // "") as $r | ($r | ascii_upcase) as $u | (nes($identRaw)) as $idt
	| (if $r == "" then
	     {mode:"inherit", state:"inherit", code:null, uid:null, locator:null, identity:null}
	   elif $u == "NONE" or $u == "DIRECT" then
	     {mode:"none", state:"none", code:null, uid:null, locator:null, identity:null}
	   elif ($r | test("^[0-9]{1,9}$")) and (($r | tonumber) >= 1) and (($r | tonumber) <= 999999999) then
	     ($r | tonumber) as $loc | ($loc | tostring) as $ls | ($g.byLocAll[$ls] // null) as $n
	     | if $n == null then {mode:"fixed", state:"dangling", code:"REFERENCE_DANGLING", uid:null, locator:$loc, identity:$idt}
	       elif $n.dupLoc then {mode:"fixed", state:"ambiguous", code:"DUPLICATE_LOCATOR", uid:null, locator:$loc, identity:$idt}
	       elif $idt != null and ($n.identity == null or $n.identity != $idt) then
	         {mode:"fixed", state:"identity_mismatch", code:"IDENTITY_MISMATCH", uid:null, locator:$loc, identity:$idt, expectedIdent:$idt, observedIdent:$n.identity}
	       elif $n.identity == null then {mode:"fixed", state:"identity_missing", code:"MISSING_IDENTITY", uid:null, locator:$loc, identity:null}
	       elif $n.ambId then {mode:"fixed", state:"ambiguous", code:"AMBIGUOUS_IDENTITY", uid:null, locator:$loc, identity:$n.identity}
	       elif $n.type == null or ($n.itemOk | not) then {mode:"fixed", state:"invalid", code:"INVALID_NODE_TYPE", uid:null, locator:$loc, identity:$n.identity}
	       elif $idt == null then
	         {mode:"fixed", state:"identity_missing", code:"MISSING_REFERENCE_IDENTITY", uid:null, locator:$loc, identity:null}
	       elif ($targetLoc != null and ($loc == $targetLoc or chain_has_cycle($g; $loc; [$targetLoc]; 0)))
	            or ($targetLoc == null and chain_has_cycle($g; $loc; []; 0)) then
	         {mode:"fixed", state:"cycle", code:"CHAIN_CYCLE", uid:$n.uid, locator:$loc, identity:$n.identity}
	       elif (is_compat_shunt_type($n.type; $n.obfs) | not) then
	         {mode:"fixed", state:"incompatible", code:"INCOMPATIBLE_PROTOCOL", uid:$n.uid, locator:$loc, identity:$n.identity}
	       else {mode:"fixed", state:"ok", code:null, uid:$n.uid, locator:$loc, identity:$n.identity} end
	   else
	     {mode:"fixed", state:"invalid", code:"INVALID_FRONT_TARGET", uid:null, locator:null, identity:$idt}
	   end)
	| . + {raw:$r, present:($present == true), identityRaw:(if $identRaw == null then "" else ($identRaw | tostring) end),
	       identityPresent:($identRaw != null and ($identRaw | tostring) != "")};

def build_detail($g; $owner; $role; $family; $active; $raw; $identRaw; $present; $emptyMode; $fraw; $fidentRaw; $fpresent; $inheritTargetLoc):
	($owner + "|" + $role + "|" + $family) as $rk
	| eval_target($g; $raw; $identRaw; $present; $rk; $emptyMode) as $t
	| (if $t.binding == "fixed" then $t.locator elif $t.binding == "inherit" then $inheritTargetLoc else null end) as $effTargetLoc
	| eval_front($g; $fraw; $fidentRaw; $fpresent; $effTargetLoc) as $f0
	| ($t.binding == "direct" or $t.binding == "reject" or $t.binding == "none") as $noFront
	| (if $noFront then {applicable:false, effectiveLocator:null, state:$f0.state, code:$f0.code}
	   elif $f0.mode == "none" then {applicable:true, effectiveLocator:null, state:$f0.state, code:$f0.code}
	   elif $f0.mode == "fixed" then {applicable:true, effectiveLocator:(if $f0.state == "ok" then $f0.locator else null end), state:$f0.state, code:$f0.code}
	   else
	     (node_dialer_eval($g; $effTargetLoc)) as $nd
	     | {applicable:true, effectiveLocator:$nd.effectiveLocator, state:$nd.state, code:$nd.code,
	        expectedIdent:($nd.expectedIdent // null), observedIdent:($nd.observedIdent // null)}
	   end) as $fe
	| ($f0 + $fe + {expectedIdent:($fe.expectedIdent // $f0.expectedIdent // null), observedIdent:($fe.observedIdent // $f0.observedIdent // null)}) as $front
	| ($rk == "def|fallback|both" and $t.binding == "direct" and $g.activeRuleCount < 1) as $dirNoRule
	| ((($g.metaPresent | not) or (($g.metaRb | has($rk)) | not))
	   and $rk == "def|fallback|both" and $t.binding == "fixed" and $t.locator != null
	   and ($g.sysRaw | posloc) != null and ($g.sysRaw | posloc) == $t.locator) as $sameSysLegacy
	| ($t.binding == "legacy" or $sameSysLegacy or ($t.binding == "fixed" and $t.state != "ok")) as $tNeed
	| ($front.applicable and ($front.state != "ok" and $front.state != "inherit" and $front.state != "none")) as $fNeed
	| (if $t.binding == "legacy" then
	     ($g.sysRaw | posloc) as $sl | ($g.byLoc[($sl | tostring)] // null) as $sn
	     | (if $rk == "sys|system|both" then
	          if $sl != null and $sn != null and $sn.type != null then {effectiveLocator:$sl, source:"system_key"} else {effectiveLocator:null, source:"none"} end
	        else
	          if $sl != null and $sn != null and ($sn.baseOk or ($sn.type != null and ($sn.dupLoc | not))) and is_compat_shunt_type($sn.type; $sn.obfs) then
	            {effectiveLocator:$sl, source:"system_current"}
	          else
	            (reduce $g.activeRuleLocs[] as $l (null; . // $l)) as $rl
	            | if $rl != null then {effectiveLocator:$rl, source:"first_rule"}
	              else
	                ([ $g.nodes[] | select(.baseOk and is_compat_shunt_type(.type; .obfs)) | .locator ][0] // null) as $fl
	                | {effectiveLocator:$fl, source:(if $fl != null then "first_node" else "none" end)}
	              end
	          end
	        end)
	     | . + {note:"legacy 3.6 linkage explanation, unconfirmed", unconfirmed:true, notInferredFollow:true}
	   elif $sameSysLegacy then
	     {effectiveLocator:$t.locator, source:"same_locator_as_system", sameLocatorAsSystem:true,
	      note:"legacy 3.6 same-locator fallback, unconfirmed; choose fixed or follow",
	      unconfirmed:true, notInferredFollow:true}
	   else null end) as $ll
	| {owner:$owner, role:$role, family:$family, active:($active == true), binding:$t.binding, relationOrigin:$t.relationOrigin,
	   state:$t.state, code:(if $dirNoRule then "DIRECT_NO_ACTIVE_RULE" elif $t.code != null then $t.code elif $front.applicable then $front.code else null end),
	   targetCode:$t.code, frontCode:(if $front.applicable then $front.code else null end),
	   raw:$t.raw, present:$t.present, identityRaw:$t.identityRaw, identityPresent:$t.identityPresent,
	   uid:(if $t.binding == "fixed" then $t.uid else null end), locator:(if $t.binding == "fixed" then $t.locator else null end),
	   identity:(if $t.binding == "fixed" then $t.identity else null end),
	   expectedIdent:($t.expectedIdent // null), observedIdent:($t.observedIdent // null),
	   front:$front, frontApplicable:$front.applicable, frontEffectiveLocator:$front.effectiveLocator,
	   legacyLinkage:$ll,
	   repairIssue:(if $dirNoRule then "#88" elif ($tNeed or $fNeed) then "#89" else null end),
	   requiresChoice:($tNeed or $fNeed or $dirNoRule)};

def build_detail($g; $owner; $role; $family; $active; $raw; $identRaw; $present; $emptyMode; $fraw; $fidentRaw; $fpresent):
	build_detail($g; $owner; $role; $family; $active; $raw; $identRaw; $present; $emptyMode; $fraw; $fidentRaw; $fpresent; null);

def ref_of($d):
	{owner:$d.owner, role:$d.role, family:$d.family, active:$d.active, binding:$d.binding,
	 uid:(if $d.binding == "fixed" then $d.uid else null end),
	 locator:(if $d.binding == "fixed" then $d.locator else null end),
	 front:$d.front.mode,
	 frontUid:(if $d.front.mode == "fixed" then $d.front.uid else null end)};

def resolve_one($details; $sysDetail; $d; $depth):
	if $depth > 6 then {targetKind:"unresolved", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false}
	else
		($d.binding) as $b
		| if $b == "fixed" then
			(if $d.state == "ok" then {targetKind:"node", resolvedLocator:$d.locator, resolvedUid:$d.uid, resolvedIdentity:$d.identity, viaFollow:false}
			 else {targetKind:"unresolved", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false} end)
		  elif $b == "follow" then
			(if $sysDetail != null and $sysDetail.binding == "fixed" and $sysDetail.state == "ok" then
				{targetKind:"node", resolvedLocator:$sysDetail.locator, resolvedUid:$sysDetail.uid, resolvedIdentity:$sysDetail.identity, viaFollow:true}
			 else {targetKind:"unresolved", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false} end)
		  elif $b == "inherit" then
			(if $d.family == "6" then ($details[($d.owner + "|" + $d.role + "|4")] // null) else null end) as $r4
			| if $r4 != null and ($r4.binding != "inherit") then resolve_one($details; $sysDetail; $r4; ($depth + 1))
			  elif $sysDetail != null and $sysDetail.binding == "fixed" and $sysDetail.state == "ok" and ($d.owner + "|" + $d.role + "|" + $d.family) != "sys|system|both" then
				{targetKind:"node", resolvedLocator:$sysDetail.locator, resolvedUid:$sysDetail.uid, resolvedIdentity:$sysDetail.identity, viaFollow:false}
			  else {targetKind:"unresolved", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false} end
		  elif $b == "direct" then {targetKind:"direct", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false}
		  elif $b == "reject" then {targetKind:"reject", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false}
		  elif $b == "none" then {targetKind:"none", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false}
		  else {targetKind:"legacy", resolvedLocator:null, resolvedUid:null, resolvedIdentity:null, viaFollow:false} end
	end;

def make_v6_detail($g; $ow; $rl; $ract; $r; $v4Loc):
	($r.ipv6_dialer_node_id // "") as $d6raw | ($r.ipv6_dialer_node_identity // null) as $d6id
	| (if $r.ipv6_mode == null then "inherit" else ($r.ipv6_mode | tostring) end) as $v6m
	| (if $v6m == "inherit" then
	     build_detail($g; $ow; $rl; "6"; $ract; "INHERIT"; null; true; "legacy"; $d6raw; $d6id; ($r | has("ipv6_dialer_node_id")); $v4Loc)
	     | . + {raw:nstr($r.ipv6_node_id), present:($r | has("ipv6_node_id")), binding:"inherit", state:"ok", code:(if .frontApplicable then .front.code else null end)}
	   elif $v6m == "reject" or $v6m == "direct" then
	     build_detail($g; $ow; $rl; "6"; $ract; ($v6m | ascii_upcase); null; true; "legacy"; ""; null; false; null)
	   elif $v6m == "node" then
	     build_detail($g; $ow; $rl; "6"; $ract; nstr($r.ipv6_node_id); ($r.ipv6_node_identity // null); ($r | has("ipv6_node_id")); "legacy"; $d6raw; $d6id; ($r | has("ipv6_dialer_node_id")); null)
	     | . + {ipv6Mode:"node"}
	   else
	     build_detail($g; $ow; $rl; "6"; $ract; "INHERIT"; null; true; "legacy"; $d6raw; $d6id; ($r | has("ipv6_dialer_node_id")); $v4Loc)
	     | . + {code:"INVALID_IPV6_MODE", targetCode:"INVALID_IPV6_MODE", state:"invalid", requiresChoice:true}
	   end)
	| . + {ipv6Mode:$v6m};

def ract_val($r): (($r.enabled // "1") | tostring) != "0";
def v6m_val($r): if $r.ipv6_mode == null then "inherit" else ($r.ipv6_mode | tostring) end;

def build_roles($ctx):
	(make_ctx($ctx)) as $g0
	| ($g0.gmode) as $gmode
	| (build_detail($g0; "sys"; "system"; "both"; true; $g0.sysRaw; $g0.sysIdentRaw; $g0.sysPresent; "legacy"; ""; null; false)) as $sysD0
	| (if $g0.sysIdentConflict then $sysD0 + {state:"identity_mismatch", uid:null, code:"IDENTITY_KEY_CONFLICT", requiresChoice:true} else $sysD0 end) as $sysD
	| (if $sysD.locator != null then ($g0.byLoc[($sysD.locator | tostring)] // null) else null end) as $sysNode
	| ($sysD.binding == "fixed" and $sysD.state == "ok" and $sysNode != null and is_compat_shunt_type($sysNode.type; $sysNode.obfs)) as $sysShuntOk
	| (if $sysD.locator != null then (node_dialer_eval($g0; $sysD.locator).ok == true) else false end) as $sysDialerOk
	| (reduce range(0; ($g0.rules.rules | length)) as $ri ({list:[], used:{("sys"):true, ("def"):true, ("bk"):true, ("rtc"):true}};
	     ($g0.rules.rules[$ri]) as $r0
	     | (if ($r0 | type) == "object" then $r0 else {} end) as $r
	     | (clean_owner_local(nes($r.id) // nes($r.owner) // ("rule_" + ($ri | tostring)); "rule_\($ri)")) as $ow0
	     | (if ($r0 | type) == "object" then clean_owner_local(nes($r.role) // "service"; "service") else "service" end) as $rl
	     | (if .used[$ow0] == true then ($ow0 + "_r" + ($ri | tostring)) else $ow0 end) as $ow
	     | (.used[$ow] = true) as $acc1
	     | (ract_val($r)) as $ract
	     | (build_detail($g0; $ow; $rl; "4"; $ract; nstr($r.target_node_id); ($r.target_node_identity // null); ($r | has("target_node_id")); "legacy"; ($r.dialer_node_id // ""); ($r.dialer_node_identity // null); ($r | has("dialer_node_id")))) as $e4
	     | (make_v6_detail($g0; $ow; $rl; $ract; $r; (if $e4.binding == "fixed" then $e4.locator else null end))) as $e6b
	     | ($e6b.front) as $f6
	     | (v6m_val($r) == "inherit" and $f6.mode == "inherit") as $inhF
	     | ($e6b + {front:($f6 + {effectiveLocator:(if $inhF then $e4.frontEffectiveLocator else $f6.effectiveLocator end)})}) as $e6c
	     | ($e6c + {frontEffectiveLocator:$e6c.front.effectiveLocator}) as $e6
	     | ($acc1 | .list += [{rk:($ow + "|" + $rl + "|4"), d:($e4 + {ruleIndex:$ri})}, {rk:($ow + "|" + $rl + "|6"), d:($e6 + {ruleIndex:$ri})}])
	   ) | .list) as $ruleList
	| (if ($g0.rules.corrupt | not) then
	     [ $ruleList[] | .d | select(.family == "4" and .active == true)
	       | select(.front.state == "ok" or .front.state == "inherit" or .front.state == "none")
	       | if (.binding == "fixed" and .state == "ok") then .locator
	         elif (.binding == "follow" and .state == "ok" and $sysShuntOk
	               and (if .front.mode == "fixed" then (.front.locator != $sysD.locator and (chain_has_cycle($g0; .front.locator; [$sysD.locator]; 0) | not))
	                    elif .front.mode == "inherit" then $sysDialerOk
	                    else true end)) then $sysD.locator
	         else empty end ]
	   else [] end) as $activeRuleLocs
	| ($g0 + {activeRuleLocs:$activeRuleLocs, activeRuleCount:($activeRuleLocs | length)}) as $g
	| (build_detail($g; "def"; "fallback"; "both"; ($gmode == "7"); nstr($g.kv.ss_basic_shunt_default_node); ($g.kv.ss_basic_shunt_default_node_identity // null); ($g.kv | has("ss_basic_shunt_default_node")); "legacy"; nstr($g.kv.ss_basic_shunt_default_dialer_node); ($g.kv.ss_basic_shunt_default_dialer_node_identity // null); ($g.kv | has("ss_basic_shunt_default_dialer_node")))) as $defD
	| (build_detail($g; "bk"; "backup"; "both"; true; $g.bkRaw; $g.bkIdentRaw; $g.bkPresent; "none"; ""; null; false)) as $bkD
	| ([{rk:"sys|system|both", d:$sysD}, {rk:"def|fallback|both", d:$defD}, {rk:"bk|backup|both", d:$bkD}]) as $base3
	| ((($g.kv.ss_basic_proxy_ipv6 // "0") == "1")) as $ip6En
	| (if (nstr($g.kv.ss_basic_proxy_ipv6_node)) != "" or $ip6En then
	     [{rk:"sys|ipv6|6", d:(build_detail($g; "sys"; "ipv6"; "6"; (($g.kv.ss_basic_proxy_ipv6 // "1") != "0"); nstr($g.kv.ss_basic_proxy_ipv6_node); ($g.kv.ss_basic_proxy_ipv6_node_identity // null); ($g.kv | has("ss_basic_proxy_ipv6_node")); (if $ip6En then "follow" else "inherit" end); ""; null; false))}]
	   else [] end) as $g6
	| ((($g.kv.ss_basic_block_webrtc // "0") == "1" and ($g.kv.ss_basic_block_webrtc_action // "") == "proxy")) as $wAct
	| (build_detail($g; "rtc"; "webrtc"; "4"; $wAct; nstr($g.kv.ss_basic_block_webrtc_node); ($g.kv.ss_basic_block_webrtc_node_identity // null); ($g.kv | has("ss_basic_block_webrtc_node")); "follow"; ""; null; false)) as $w4D
	| ($base3 + $g6 + $ruleList + [{rk:"rtc|webrtc|4", d:$w4D}]
	   + (if ($g.kv.ss_basic_block_webrtc_ipv6 // "0") == "1" then [{rk:"rtc|webrtc|6", d:($w4D + {family:"6"})}] else [] end)) as $entries0
	| ($entries0 | map(.d + {key:.rk})) as $detailsList
	| (reduce $detailsList[] as $d ({}; .[$d.key] = $d)) as $dmap
	| ([ $entries0[] | ref_of(.d) ]) as $refs
	| {g:$g, entries:$entries0, refs:$refs, roleDetails:$dmap,
	   resolvedRefs:([ $entries0[] | .d as $d | (resolve_one($dmap; $sysD; $d; 0)) as $res
	     | {owner:$d.owner, role:$d.role, family:$d.family, active:$d.active, binding:$d.binding,
	        targetKind:$res.targetKind, resolvedLocator:$res.resolvedLocator, resolvedUid:$res.resolvedUid,
	        resolvedIdentity:$res.resolvedIdentity, viaFollow:$res.viaFollow,
	        frontEffectiveLocator:$d.frontEffectiveLocator, frontApplicable:$d.frontApplicable} ])};

def fresh_rec($g):
	([ $g.nodes[] | select(.itemOk and (.dupLoc | not) and .type != null and is_compat_shunt_type(.type; .obfs)) ] | length) as $cnt
	| {recommended:($cnt > 0), planMode:"7", entryMode:"2", fallback:{binding:"follow"},
	   autoEnable:false, enableNow:false, writes:0, compatibleNodeCount:$cnt,
	   appliesToNewInstallOnly:true,
	   reason:(if $cnt > 0 then "compatible_node_available" else "no_compatible_node" end)};

def gmode_is_shunt($kv): (($kv.ss_basic_mode // "") == "7");

def role_model($in):
	($in.kv) as $kv
	| ($in.pa) as $pa
	| ($in.digests // {}) as $cdig
	| (build_roles($in)) as $r
	| ($r.g) as $g
	| ($r.roleDetails) as $dmap
	| ($in.focusLocator // null) as $fl
	| (if $fl == null then {locator:null, uid:null, identity:null, nodeFound:false}
	   else ($g.byLoc[($fl | tostring)] // null) as $fn
	     | if $fn != null then {locator:$fl, uid:$fn.uid, identity:$fn.identity, nodeFound:true}
	       else {locator:$fl, uid:null, identity:null, nodeFound:false} end
	   end) as $focus
	| ([ $g.nodes[] | {locator:.locator, uid:.uid, identity:.identity, present:.modePresent, raw:.modeRaw, mode:.mode, needsReselect:.needsReselect,
	                  requiresReselect:.requiresReselect, reselectReason:.reselectReason, legacyEffective:.legacyEffective, legacyExplanationOnly:true, storageKey:.storageKey, crossFormatResidual:.crossFormatResidual} ]) as $nmodes
	| ($dmap["sys|system|both"]) as $sysD
	| ($sysD.locator) as $sysLoc
	| (if $sysLoc != null then ($g.byLocAll[($sysLoc | tostring)] // null) else null end) as $ctxNode
	| (if $ctxNode != null then
	     {context:"system_current_node", nodeLocator:$sysLoc, present:$ctxNode.modePresent, raw:$ctxNode.modeRaw,
	      mode:$ctxNode.mode, needsReselect:$ctxNode.needsReselect, requiresReselect:$ctxNode.requiresReselect, reselectReason:$ctxNode.reselectReason,
	      legacyEffective:$ctxNode.legacyEffective, legacyExplanationOnly:true, storageKey:$ctxNode.storageKey,
	      newNodeDefaultMode:"2", newNodeDefaultSource:"new_node_default",
	      canFillFromGlobal:false, globalFillForbidden:true}
	   else
	     {context:"system_current_node", nodeLocator:$sysLoc, present:false, raw:null, mode:null,
	      needsReselect:true, requiresReselect:true, reselectReason:"missing", legacyEffective:null, legacyExplanationOnly:true,
	      storageKey:null, newNodeDefaultMode:"2", newNodeDefaultSource:"new_node_default",
	      canFillFromGlobal:false, globalFillForbidden:true} end) as $singlePref
	| ((($kv.ss_basic_proxy_ipv6 // "0") == "1")) as $ip6EnModel
	| (build_detail($g; "sys"; "ipv6"; "6"; (($kv.ss_basic_proxy_ipv6 // "1") != "0"); nstr($kv.ss_basic_proxy_ipv6_node); ($kv.ss_basic_proxy_ipv6_node_identity // null); ($kv | has("ss_basic_proxy_ipv6_node")); (if $ip6EnModel then "follow" else "inherit" end); ""; null; false)) as $g6D
	| ([ $r.entries[] | .d | select(.ipv6Mode != null) |
	     {owner, role, family, ipv6Mode, binding, locator, uid, active,
	      independent:(.ipv6Mode == "node" and .binding == "fixed"), front:.front.mode, frontEffectiveLocator} ]) as $v6rules
	| (($kv | with_entries(select((.key | startswith("ss_basic_")) and (.key | contains("dns"))))) | keys | length) as $dnsKeys
	| ($kv | with_entries(select(.key | startswith("ss_acl_"))) | keys | length) as $aclKeys
	| ($kv | to_entries | map(select(.key | test("^ss_acl_(ip|mode)_[0-9]+$"))) | length) as $aclRows
	| {mode:{
	     raw:($kv.ss_basic_mode // ""), present:($kv | has("ss_basic_mode")),
	     planMode:(if ($kv.ss_basic_mode // "") == "1" or ($kv.ss_basic_mode // "") == "2" or ($kv.ss_basic_mode // "") == "3" or ($kv.ss_basic_mode // "") == "5" or ($kv.ss_basic_mode // "") == "7" then $kv.ss_basic_mode else null end),
	     usage:(if gmode_is_shunt($kv) then "shunt" elif ($kv.ss_basic_mode // "") == "1" or ($kv.ss_basic_mode // "") == "2" or ($kv.ss_basic_mode // "") == "3" or ($kv.ss_basic_mode // "") == "5" then "single" else "unknown" end),
	     shuntActive:(gmode_is_shunt($kv)),
	     lastSingleMode:(if ($kv.ss_basic_mode // "") == "1" or ($kv.ss_basic_mode // "") == "2" or ($kv.ss_basic_mode // "") == "3" or ($kv.ss_basic_mode // "") == "5" then $kv.ss_basic_mode else null end),
	     shuntEntry:{raw:($kv.ss_basic_shunt_ingress_mode // ""), present:($kv | has("ss_basic_shunt_ingress_mode")),
	                 effective:(if ($kv.ss_basic_shunt_ingress_mode // "") == "5" then "5" else "2" end),
	                 supported:(($kv.ss_basic_shunt_ingress_mode // "2") == "2" or ($kv.ss_basic_shunt_ingress_mode // "2") == "5")},
	     enable:{raw:($kv.ss_basic_enable // ""), present:($kv | has("ss_basic_enable")), effective:(($kv.ss_basic_enable // "0") == "1")}
	   },
	   focus:$focus,
	   system:$sysD, fallback:($dmap["def|fallback|both"]), backup:($dmap["bk|backup|both"]),
	   independent6:{enabled:{raw:($kv.ss_basic_proxy_ipv6 // null), present:($kv | has("ss_basic_proxy_ipv6")), effective:(($kv.ss_basic_proxy_ipv6 // "0") == "1")},
	                 global:$g6D, globalRefEmitted:((nstr($kv.ss_basic_proxy_ipv6_node)) != "" or $ip6EnModel), rules:$v6rules},
	   singleNodePreference:$singlePref,
	   nodeModes:$nmodes,
	   nodes:[ $g.nodes[] | {locator, uid, source, identity, type, obfs,
	                         dialerProxy:safe_prim(nes(.doc._dialer_proxy)),
	                         dialerProxyIdentity:safe_prim(nes(.doc._dialer_proxy_identity))} ],
	   refs:$r.refs, roleDetails:$dmap, resolvedRefs:$r.resolvedRefs,
	   freshRecommendation:fresh_rec($g),
	   metaPresent:($in.metaPresent == true), activeRuleCount:($g.activeRuleCount),
	   preserved:{
	     mode:{raw:($kv.ss_basic_mode // null), present:($kv | has("ss_basic_mode"))},
	     enable:{raw:($kv.ss_basic_enable // null), present:($kv | has("ss_basic_enable"))},
	     ingress:{raw:($kv.ss_basic_shunt_ingress_mode // null), present:($kv | has("ss_basic_shunt_ingress_mode"))},
	     rules:{present:($kv | has("ss_basic_shunt_rules")), count:($g.rules.rules | length), corrupt:$g.rules.corrupt, digest:($cdig.rules // null)},
	     dns:{planRaw:($kv.ss_basic_dns_plan // null), planPresent:($kv | has("ss_basic_dns_plan")), keyCount:$dnsKeys, digest:($cdig.dns // null)},
	     devices:{keyCount:$aclKeys, rowCount:$aclRows, digest:($cdig.acl // null)},
	     recovery:{batchRestoreRaw:($kv.ss_basic_fw_batch_restore // null), batchRestorePresent:($kv | has("ss_basic_fw_batch_restore")),
	               flags:{dnsmasq:($kv.ss_basic_fp_reuse_dnsmasq // null), chnroute:($kv.ss_basic_fp_reuse_chnroute // null), xray:($kv.ss_basic_fp_reuse_xray // null), airportDns:($kv.ss_basic_fp_reuse_airport_dns // null)}},
	     ipv6:{enabledRaw:($kv.ss_basic_proxy_ipv6 // null), nodeRaw:($kv.ss_basic_proxy_ipv6_node // null), digest:($cdig.ipv6 // null)},
	     nodeBlobsDigest:($cdig.nodeBlobs // null), kvDigest:($cdig.kv // null),
	     legacyCompat:{
	       nodeIpv4Only:(($kv.ss_basic_node_ipv4_only // "0") == "1"),
	       nodeIpv4OnlyPresent:($kv | has("ss_basic_node_ipv4_only")),
	       match:(if ($kv.ss_acl_match // "") == "" then "auto" else ($kv.ss_acl_match // "") end),
	       matchPresent:($kv | has("ss_acl_match")),
	       flags:((if ($kv.ss_basic_fw_batch_restore // "0") == "1" then "1" else "0" end)
	              + (if ($kv.ss_basic_fp_reuse_dnsmasq // "0") == "1" then "1" else "0" end)
	              + (if ($kv.ss_basic_fp_reuse_chnroute // "0") == "1" then "1" else "0" end)
	              + (if ($kv.ss_basic_fp_reuse_xray // "0") == "1" then "1" else "0" end)
	              + (if ($kv.ss_basic_fp_reuse_airport_dns // "0") == "1" then "1" else "0" end)),
	       inferredAuthorization:false
	     }
	   }} as $baseOut
	| ([
	     $pa.items[] | select(.status == "bad_token") | issue_item("INVALID_ORDER_ENTRY"; "order.\(.index)"; "repair"; "positive integer"; null)
	   ] + [
	     $pa.items[] | select(.status != "ok" and .status != "bad_token") |
	     (if .status == "missing" then "MISSING_NODE" elif .status == "empty" then "EMPTY_NODE" elif .status == "bad_base64" then "CORRUPT_BASE64" else "CORRUPT_JSON" end) as $c
	     | issue_item($c; "nodes.\(.locator)"; "repair"; "node record"; .status)
	   ] + ([ $g.nodes[] | select(.dupLoc) | .locator ] | unique | map(. as $l | issue_item("DUPLICATE_LOCATOR"; "nodes.\($l)"; "repair"; 1; null)))
	   + [ $pa.orphans[] | issue_item("ORPHAN_NODE"; "nodes.\(.locator)"; "repair"; "in explicit order"; "orphan") ]
	   + (if $g.pa.schema == 2 then
	        [ (if (($kv.ssconf_basic_node // "") != "" and (($kv.fss_node_current // "") != ($kv.ssconf_basic_node // ""))) then issue_item("CROSS_FORMAT_RESIDUAL"; "ssconf_basic_node"; "repair"; ($kv.fss_node_current // ""); $kv.ssconf_basic_node) else empty end),
	          (if (($kv.ss_failover_s4_3 // "") != "" and (($kv.fss_node_failover_backup // "") != ($kv.ss_failover_s4_3 // ""))) then issue_item("CROSS_FORMAT_RESIDUAL"; "ss_failover_s4_3"; "repair"; ($kv.fss_node_failover_backup // ""); $kv.ss_failover_s4_3) else empty end) ]
	      else
	        [ (if (($kv.fss_node_current // "") != "" and (($kv.ssconf_basic_node // "") != ($kv.fss_node_current // ""))) then issue_item("CROSS_FORMAT_RESIDUAL"; "fss_node_current"; "repair"; ($kv.ssconf_basic_node // ""); $kv.fss_node_current) else empty end),
	          (if (($kv.fss_node_failover_backup // "") != "" and (($kv.ss_failover_s4_3 // "") != ($kv.fss_node_failover_backup // ""))) then issue_item("CROSS_FORMAT_RESIDUAL"; "fss_node_failover_backup"; "repair"; ($kv.ss_failover_s4_3 // ""); $kv.fss_node_failover_backup) else empty end) ]
	      end)
	   + [ $nmodes[] | select(.crossFormatResidual) | issue_item("CROSS_FORMAT_RESIDUAL"; "nodes.\(.locator).mode"; "repair"; null; null) ]
	   + (if $g.sysIdentConflict then [issue_item("IDENTITY_KEY_CONFLICT"; "fss_node_current_identity"; "repair"; null; null)] else [] end)
	   + (if ($g.rules.corrupt) then [issue_item("CORRUPT_RULES"; "ss_basic_shunt_rules"; "repair"; "array"; "invalid")] else [] end)
	   + [ $g.nodes[] | select(.itemOk and .type == null) | issue_item("MISSING_NODE_FIELD"; "nodes.\(.locator).type"; "repair"; "protocol type"; null) ]
	   + (reduce ($dmap | to_entries | sort_by(.key))[] as $e ( [];
	       ($e.value) as $d | ($d.owner + "." + $d.role + "." + $d.family) as $rp
	       | (if $d.targetCode != null then issue_item($d.targetCode; ("refs." + $rp); "repair"; (safe_prim($d.expectedIdent)); (safe_prim($d.observedIdent))) else null end) as $i1
	       | (if $d.code == "DIRECT_NO_ACTIVE_RULE" then issue_item("DIRECT_NO_ACTIVE_RULE"; ("refs." + $rp); "repair"; "active rule"; 0) else null end) as $i2
	       | (if $d.frontApplicable and $d.front.code != null then issue_item($d.front.code; ("refs." + $rp + ".front"); "repair"; (safe_prim($d.front.expectedIdent)); (safe_prim($d.front.observedIdent))) else null end) as $i3
	       | . + [ $i1, $i2, $i3 ] | map(select(. != null))
	     ))
	   + [ $nmodes[] | select(.needsReselect) | issue_item("NODE_MODE_RESELECT"; "nodes.\(.locator).mode"; "preview"; "explicit node mode"; (if .raw == "7" then "7" else null end)) ]
	   + (if (($in.metaPresent == true) | not) then [issue_item("METADATA_MISSING"; "metadata"; "repair"; "metadata-v1"; "missing")] else [] end)
	   ) as $rawIssues
	| (reduce $rawIssues[] as $i ({seen:{}, out:[]}; ($i.code + "|" + $i.path) as $k | if .seen[$k] == true then . else .seen[$k] = true | .out += [$i] end)) as $iu
	| (($pa.items | length) == 0 and ($pa.orphans | length) == 0) as $pureEmpty
	| (["UNKNOWN_SCHEMA","INVALID_ORDER_ENTRY","DUPLICATE_LOCATOR","MISSING_NODE","EMPTY_NODE","CORRUPT_BASE64","CORRUPT_JSON"] as $invCodes
	    | ([ $iu.out[] | select(.code as $c | ($invCodes | index($c)) != null) ] | length)) as $invCount
	| ($iu.out) as $issuesClean
	| (if $pa.schema == 0 or $invCount > 0 then "invalid"
	   elif $pureEmpty then "empty"
	   elif ($issuesClean | length) > 0 or ($nmodes | map(select(.needsReselect)) | length) > 0 or any($dmap[]; .requiresChoice == true) then "needs_review"
	   else "ready" end) as $st
	| ($baseOut + {state:$st, writes:0, inferFollow:false, epoch:$in.epoch, snapshotId:$in.snapshotId, schema:$in.schema, edition:$in.edition, view:$in.view,
	   issues:(if $pureEmpty then [] else $issuesClean end),
	   nodes:(if $pureEmpty then [] else $baseOut.nodes end),
	   refs:(if $pureEmpty then [] else $r.refs end),
	   resolvedRefs:(if $pureEmpty then [] else $r.resolvedRefs end),
	   nodeModes:(if $pureEmpty then [] else $nmodes end)})
	| if $pureEmpty then . + {roleDetails:{}} else . end;

def resolve_against_system:
	(.model) as $m | (.target) as $t
	| (if $t.binding == "fixed" then
	     ([ $m.nodes[] | select(.locator == $t.locator) ][0] // null) as $n
	     | if $n == null or $n.type == null then {binding:"fixed", state:"unresolved", locator:$t.locator, uid:null, identity:$t.identity}
	       elif $t.identity != null and $n.identity != $t.identity then {binding:"fixed", state:"identity_mismatch", locator:$t.locator, uid:null, identity:$t.identity}
	       else {binding:"fixed", state:"ok", locator:$n.locator, uid:$n.uid, identity:$n.identity} end
	   elif $t.binding == "direct" then {binding:"direct", state:"ok", locator:null, uid:null, identity:null}
	   else {binding:"reject", state:"ok", locator:null, uid:null, identity:null} end) as $sn
	| {systemTarget:{binding:$t.binding, locator:(if $t.binding == "fixed" then $t.locator else null end), uid:$sn.uid, identity:$sn.identity, state:$sn.state},
	   resolved:[ $m.refs[] | . as $rf | ($rf.owner + "|" + $rf.role + "|" + $rf.family) as $rk
	     | ($m.roleDetails[$rk]) as $d | (resolve_one($m.roleDetails; $sn; $d; 0)) as $res
	     | {owner:$d.owner, role:$d.role, family:$d.family, active:$d.active, binding:$d.binding,
	        targetKind:$res.targetKind, resolvedLocator:$res.resolvedLocator, resolvedUid:$res.resolvedUid,
	        resolvedIdentity:$res.resolvedIdentity, viaFollow:$res.viaFollow,
	        frontEffectiveLocator:$d.frontEffectiveLocator, frontApplicable:$d.frontApplicable} ],
	   writes:0};

def sel_keys_ok($o; $keys):
	if ($o | type) != "object" then false else (($o | keys | sort) == ($keys | sort)) end;

def role_allowed_bindings($rk; $fam):
	if $rk == "sys|system|both" then ["fixed"]
	elif $rk == "def|fallback|both" then ["fixed","follow","direct"]
	elif $rk == "bk|backup|both" then ["fixed","follow","none"]
	elif $rk == "sys|ipv6|6" then ["fixed","follow","inherit","none"]
	elif $fam == "6" then ["fixed","follow","direct","reject","inherit"]
	else ["fixed","follow","direct","reject"] end;

def valid_fixed_loc($v):
	if ($v | type) == "number" and ($v | floor) == $v and $v >= 1 and $v <= 999999999 then true else false end;

def eval_node_fixed_sel($nodes; $loc; $ident):
	if (valid_fixed_loc($loc) | not) then {ok:false, proposed:null, node:null, err:"INVALID_LOCATOR"}
	elif $ident != null and (($ident | type) != "string" or ($ident | length) == 0 or ($ident | length) > 128) then
		{ok:false, proposed:null, node:null, err:"INVALID_IDENTITY"}
	else
		([ $nodes[] | select(.locator == $loc) ][0] // null) as $n
		| if $n == null or $n.type == null then {ok:false, proposed:null, node:null, err:"REFERENCE_DANGLING"}
		  elif $ident != null and $n.identity != $ident then {ok:false, proposed:null, node:null, err:"IDENTITY_MISMATCH"}
		  else {ok:true, proposed:{locator:$n.locator, uid:$n.uid, identity:$n.identity}, node:$n, err:null} end
	end;

def eval_role_sel($nodes; $s; $allowed; $rk; $edition):
	if (sel_keys_ok($s; ["binding","locator","identity"]) | not) then {ok:false, proposed:null, err:"INVALID_SELECTION"}
	elif (($allowed | index($s.binding)) == null) then {ok:false, proposed:null, err:"BINDING_NOT_ALLOWED"}
	elif $s.binding == "fixed" then
		(eval_node_fixed_sel($nodes; $s.locator; $s.identity)) as $r
		| if ($r.ok | not) then {ok:false, proposed:null, err:$r.err}
		  elif (requires_shunt_cap($rk) and (is_compat_shunt_type($r.node.type; ($r.node.obfs // "")) | not))
		       or ((requires_shunt_cap($rk) | not) and (is_run_type($r.node.type; ($edition // "full")) | not)) then
		    {ok:false, proposed:null, err:"INCOMPATIBLE_PROTOCOL"}
		  else {ok:true, proposed:({binding:"fixed"} + $r.proposed), err:null} end
	else
		if $s.locator != null or ($s.identity != null and $s.identity != "") then {ok:false, proposed:null, err:"INVALID_SELECTION"}
		else {ok:true, proposed:{binding:$s.binding, locator:null, uid:null, identity:null}, err:null} end
	end;

def eval_front_sel($nodes; $s; $targetLoc):
	if (sel_keys_ok($s; ["front","locator","identity"]) | not) then {ok:false, proposed:null, err:"INVALID_SELECTION"}
	elif (($s.front == "inherit" or $s.front == "none") and $s.locator == null and ($s.identity == null or $s.identity == "")) then
		{ok:true, proposed:{front:$s.front, locator:null, uid:null, identity:null}, err:null}
	elif $s.front == "fixed" then
		(eval_node_fixed_sel($nodes; $s.locator; $s.identity)) as $r
		| if ($r.ok | not) then {ok:false, proposed:null, err:$r.err}
		  elif ($targetLoc != null and $r.proposed.locator == $targetLoc) then
		    {ok:false, proposed:null, err:"CHAIN_CYCLE"}
		  elif (is_compat_shunt_type($r.node.type; ($r.node.obfs // "")) | not) then
		    {ok:false, proposed:null, err:"INCOMPATIBLE_PROTOCOL"}
		  else {ok:true, proposed:({front:"fixed"} + $r.proposed), err:null} end
	else {ok:false, proposed:null, err:"INVALID_FRONT_TARGET"} end;

def simple_mode_sel($s; $allowed; $errCode):
	if (sel_keys_ok($s; ["mode"]) | not) then {ok:false, err:"INVALID_SELECTION"}
	elif ($s.mode | type) != "string" then {ok:false, err:$errCode}
	elif (($allowed | index($s.mode)) == null) then {ok:false, err:$errCode}
	else {ok:true, err:null} end;

def ref_follows_system($m; $resMap; $x):
	($x.owner + "|" + $x.role + "|" + $x.family) as $xk
	| ($m.roleDetails[$xk] // null) as $xd
	| if $xk == "sys|system|both" then false
	  elif $x.binding == "follow" then true
	  elif ($x.binding == "inherit" and $x.family == "6" and $x.owner != "sys"
	        and (($m.roleDetails[$x.owner + "|" + $x.role + "|4"].binding // "") == "follow")) then true
	  elif ($xk == "sys|ipv6|6" and ($x.binding == "inherit" or $x.binding == "follow")) then true
	  elif (($resMap[$xk].viaFollow // false) == true) then true
	  else false end;

def migration_preview:
	(.model) as $m | (.selections // {}) as $sel
	| (reduce ($m.resolvedRefs // [])[] as $x ({}; .[($x.owner + "|" + $x.role + "|" + $x.family)] = $x)) as $resMap
	| ([ $m.refs[] | select(.active == true and ref_follows_system($m; $resMap; .)) | (.owner + "|" + .role + "|" + .family) ] | unique) as $sysActiveFollow
	| ([ $m.refs[] | select(.active != true and ref_follows_system($m; $resMap; .)) | (.owner + "|" + .role + "|" + .family) ] | unique) as $sysInactiveFollow
	| ([ $m.refs[] | (.owner + "|" + .role + "|" + .family) as $rk | ($m.roleDetails[$rk]) as $d
	     | (role_allowed_bindings($rk; $d.family)) as $allowedB
	     | ($d.legacyLinkage != null and ($d.legacyLinkage.unconfirmed == true)) as $isLegacyLink
	     | (if ($sel[$rk] != null) then
	          (eval_role_sel($m.nodes; $sel[$rk]; $allowedB; $rk; ($m.edition // "full"))) as $ev
	          | (if $ev.ok then
	               (if ($rk == "def|fallback|both" and $ev.proposed.binding == "direct" and ($m.activeRuleCount // 0) < 1) then
	                  {proposed:$ev.proposed, req:true, err:"DIRECT_NO_ACTIVE_RULE"}
	                else {proposed:$ev.proposed, req:false, err:null} end)
	             else {proposed:$ev.proposed, req:true, err:$ev.err} end)
	        else
	          (if $d.binding == "legacy" or $isLegacyLink then {proposed:null, req:true, err:null}
	           elif $d.binding == "fixed" then
	             (if $d.state == "ok" then
	                {proposed:{binding:"fixed", locator:$d.locator, uid:$d.uid, identity:(if $d.identity != null then $d.identity elif $d.identityRaw != "" then $d.identityRaw else null end)}, req:false, err:null}
	              elif $d.state == "identity_missing" then
	                {proposed:null, req:true, err:null}
	              else
	                {proposed:{binding:"fixed", locator:$d.locator, uid:$d.uid, identity:(if $d.identity != null then $d.identity elif $d.identityRaw != "" then $d.identityRaw else null end)}, req:true, err:null}
	              end)
	           else
	             {proposed:{binding:$d.binding, locator:null, uid:null, identity:null}, req:(if ($rk == "def|fallback|both" and $d.binding == "direct" and ($m.activeRuleCount // 0) < 1) then true else false end),
	              err:(if ($rk == "def|fallback|both" and $d.binding == "direct" and ($m.activeRuleCount // 0) < 1) then "DIRECT_NO_ACTIVE_RULE" else null end)}
	           end)
	        end) as $p
	     | {slot:$rk, kind:"role", owner:$d.owner, role:$d.role, family:$d.family,
	        legacyValue:{raw:$d.raw, present:$d.present, identityRaw:$d.identityRaw, identityPresent:$d.identityPresent},
	        legacyLinkage:$isLegacyLink,
	        currentInterpretation:{binding:$d.binding, state:$d.state, code:$d.code, relationOrigin:$d.relationOrigin,
	          resolvedLocator:(if $resMap[$rk] != null then $resMap[$rk].resolvedLocator else null end), legacyLinkage:$d.legacyLinkage,
	          frontMode:$d.front.mode, frontState:$d.front.state},
	        proposedRelation:$p.proposed, requiresChoice:$p.req, choices:$allowedB, selectionError:$p.err,
	        repairIssue:(if $p.err == "DIRECT_NO_ACTIVE_RULE" then "#88" elif $p.req then (if $d.repairIssue != null then $d.repairIssue else "#89" end) else null end),
	        impactScope:(if $rk == "sys|system|both" then (["sys|system|both"] + $sysActiveFollow | unique) else [$rk] end),
	        inactiveImpactScope:(if $rk == "sys|system|both" then $sysInactiveFollow else [] end)}
	  ]) as $roleRows
	| (reduce ($roleRows[]) as $rr ({}; .[$rr.slot] = $rr.proposedRelation)) as $rolePropMap
	| (reduce ($m.refs[]) as $rf ({}; .[($rf.owner + "|" + $rf.role + "|" + $rf.family)] = (if ($sel[($rf.owner + "|" + $rf.role + "|" + $rf.family)] != null and ($sel[($rf.owner + "|" + $rf.role + "|" + $rf.family)] | type) == "object" and ($sel[($rf.owner + "|" + $rf.role + "|" + $rf.family)].binding | type) == "string") then $sel[($rf.owner + "|" + $rf.role + "|" + $rf.family)].binding else $rf.binding end))) as $propBindMap
	| ([ $m.refs[] | (.owner + "|" + .role + "|" + .family) as $rk | ($m.roleDetails[$rk]) as $d
	     | select($rk != "sys|system|both" and $rk != "bk|backup|both" and $rk != "rtc|webrtc|4" and $rk != "rtc|webrtc|6")
	     | ($propBindMap[$rk] // $d.binding) as $tb
	     | (($tb != "direct" and $tb != "reject" and $tb != "none")) as $appl
	     | (if ($rolePropMap[$rk] != null and $rolePropMap[$rk].binding == "fixed") then $rolePropMap[$rk].locator
	        elif ($d.binding == "fixed") then $d.locator
	        elif ($d.binding == "inherit" and $d.family == "6" and $d.owner != "sys") then
	          (($rolePropMap[$d.owner + "|" + $d.role + "|4"].locator // $m.roleDetails[$d.owner + "|" + $d.role + "|4"].locator) // null)
	        else null end) as $tLocForFront
	     | ("front:" + $rk) as $slot
	     | (if ($sel[$slot] != null) then
	          (eval_front_sel($m.nodes; $sel[$slot]; $tLocForFront)) as $ev
	          | {proposed:$ev.proposed, req:($ev.ok | not), err:(if $ev.ok then null else $ev.err end)}
	        else
	          {proposed:(if $d.front.state == "identity_missing" then null else {front:$d.front.mode, locator:$d.front.locator, uid:$d.front.uid, identity:$d.front.identity} end),
	           req:($appl and ($d.front.state != "ok" and $d.front.state != "inherit" and $d.front.state != "none")), err:null}
	        end) as $fp
	     | {slot:$slot, kind:"front", owner:$d.owner, role:$d.role, family:$d.family,
	        legacyValue:{raw:$d.front.raw, present:$d.front.present, identityRaw:$d.front.identityRaw, identityPresent:$d.front.identityPresent},
	        currentInterpretation:{front:$d.front.mode, state:$d.front.state, effectiveLocator:$d.frontEffectiveLocator, applicable:$d.frontApplicable},
	        proposedRelation:$fp.proposed, requiresChoice:$fp.req, choices:["inherit","none","fixed"],
	        selectionError:$fp.err, repairIssue:(if $fp.req then "#89" else null end), impactScope:[$rk]}
	  ]) as $frontRows
	| (if ($sel.planMode != null) then
	     (simple_mode_sel($sel.planMode; ["1","2","3","5","7"]; "INVALID_PLAN_MODE")) as $pm
	     | {proposed:(if $pm.ok then {planMode:$sel.planMode.mode} else null end), req:($pm.ok | not), err:$pm.err}
	   else {proposed:{planMode:$m.mode.planMode}, req:($m.mode.planMode == null), err:null} end) as $pmr
	| (if ($sel.shuntEntry != null) then
	     (simple_mode_sel($sel.shuntEntry; ["2","5"]; "INVALID_ENTRY_MODE")) as $se
	     | {proposed:(if $se.ok then {entryMode:$sel.shuntEntry.mode} else null end), req:($se.ok | not), err:$se.err}
	   else {proposed:{entryMode:$m.mode.shuntEntry.effective}, req:false, err:null} end) as $ser
	| (if ($sel.singleMode != null) then
	     (simple_mode_sel($sel.singleMode; ["1","2","3","5"]; (if $sel.singleMode.mode == "7" or $sel.singleMode.mode == 7 then "INVALID_NODE_MODE" else "INVALID_SINGLE_MODE" end))) as $sm
	     | {proposed:(if $sm.ok then {singleMode:$sel.singleMode.mode} else null end), req:($sm.ok | not), err:$sm.err}
	   else {proposed:{singleMode:($m.mode.lastSingleMode // "2"), source:(if $m.mode.lastSingleMode != null then "saved_non7" else "scheme_default_hint" end)}, req:false, err:null} end) as $smr
	| ([ $m.nodeModes[] | . as $nm | ("nodeMode:" + ($nm.locator | tostring)) as $slot
	     | (if ($sel[$slot] != null) then
	          (simple_mode_sel($sel[$slot]; ["1","2","3","5"]; "INVALID_NODE_MODE")) as $ns
	          | (if $ns.ok then {proposed:{mode:$sel[$slot].mode}, req:false, err:null, inv7:false}
	             else {proposed:{mode:null}, req:true, err:"INVALID_NODE_MODE", inv7:($sel[$slot].mode == "7" or $sel[$slot].mode == 7)} end)
	        else {proposed:{mode:$nm.mode}, req:$nm.needsReselect, err:null, inv7:false} end) as $np
	     | {slot:$slot, kind:"nodeMode", locator:$nm.locator,
	        legacyValue:{raw:$nm.raw, present:$nm.present}, currentInterpretation:{mode:$nm.mode, needsReselect:$nm.needsReselect, requiresReselect:$nm.requiresReselect, legacyEffective:$nm.legacyEffective, globalFillForbidden:true},
	        proposedRelation:$np.proposed, requiresChoice:$np.req, choices:["1","2","3","5"], selectionError:$np.err, invalidNodeMode7:$np.inv7, impactScope:[("node:" + ($nm.locator | tostring))]}
	  ]) as $nodeRows
	| ([ {slot:"planMode", kind:"mode", legacyValue:{raw:$m.mode.raw, present:$m.mode.present}, currentInterpretation:{planMode:$m.mode.planMode, usage:$m.mode.usage}, proposedRelation:$pmr.proposed, requiresChoice:$pmr.req, choices:["7","1","2","3","5"], selectionError:$pmr.err, impactScope:["scheme"]},
	     {slot:"shuntEntry", kind:"mode", legacyValue:{raw:$m.mode.shuntEntry.raw, present:$m.mode.shuntEntry.present}, currentInterpretation:{effective:$m.mode.shuntEntry.effective}, proposedRelation:$ser.proposed, requiresChoice:$ser.req, choices:["2","5"], selectionError:$ser.err, impactScope:["shuntEntry"]},
	     {slot:"singleMode", kind:"mode", legacyValue:{raw:$m.mode.lastSingleMode, present:($m.mode.lastSingleMode != null)}, currentInterpretation:{mode:$m.mode.lastSingleMode}, proposedRelation:$smr.proposed, requiresChoice:$smr.req, choices:["1","2","3","5"], selectionError:$smr.err, impactScope:["singleScheme"]} ]
	   + $roleRows + $frontRows + $nodeRows) as $allRows
	| ([ $allRows[] | select(.requiresChoice) | .slot ]) as $blockers
	| ($blockers | length > 0) as $blocked
	| {schema:$m.schema, edition:$m.edition, view:$m.view, snapshotId:$m.snapshotId, epoch:$m.epoch,
	   state:$m.state, migrationState:(if $blocked then "needs_review" else "ready_to_confirm" end),
	   semanticConfirmed:false, businessPayload:null, canConfirm:($blocked | not), confirmBlockers:$blockers,
	   base:{schema:$m.schema, savedRevision:($m.epoch.savedRevision // null), kvDigest:$m.preserved.kvDigest},
	   rows:$allRows, writes:0, businessWrites:0, cron:0, preserved:$m.preserved};

def put_if($k; $v; $allow):
	if ($allow == true) then
		if has($k) or $v != "" then .[$k] = $v else . end
	else . end;

def put_if_present($k; $v):
	if has($k) then .[$k] = $v else . end;

def target_kv_pair($prop):
	if $prop == null then {target:"", ident:""}
	elif $prop.binding == "fixed" then {target:($prop.locator | tostring), ident:($prop.identity // "")}
	elif $prop.binding == "follow" then {target:"FOLLOW", ident:""}
	elif $prop.binding == "direct" then {target:"DIRECT", ident:""}
	elif $prop.binding == "reject" then {target:"REJECT", ident:""}
	elif $prop.binding == "inherit" then {target:"", ident:""}
	else {target:"NONE", ident:""} end;

def front_kv_pair($fprop):
	if $fprop == null then {front:"", frontIdent:""}
	elif $fprop.front == "fixed" then {front:($fprop.locator | tostring), frontIdent:($fprop.identity // "")}
	elif $fprop.front == "none" then {front:"NONE", frontIdent:""}
	else {front:"", frontIdent:""} end;

def confirm_payload:
	(.kv) as $kv | (.model) as $m | (.preview) as $pv | (.selections // {}) as $sel
	| ($pv.rows) as $rows
	| (reduce $rows[] as $r ({}; if $r.kind == "role" then .[$r.slot] = $r.proposedRelation else . end)) as $roleProp
	| (reduce $rows[] as $r ({}; if $r.kind == "front" then .[$r.slot] = $r.proposedRelation else . end)) as $frontProp
	| ([ $rows[] | select(.kind == "nodeMode") ]) as $nodeRows
	| ($roleProp["def|fallback|both"]) as $defProp
	| ($frontProp["front:def|fallback|both"] // {front:($m.fallback.front.mode), locator:$m.fallback.front.locator, uid:$m.fallback.front.uid, identity:$m.fallback.front.identity}) as $defFProp
	| (target_kv_pair($defProp)) as $defTp
	| (front_kv_pair($defFProp)) as $defFp0
	| (if ($defProp != null and ($defProp.binding == "direct" or $defProp.binding == "reject")) then {front:"", frontIdent:""} else $defFp0 end) as $defFp
	| ($sel["def|fallback|both"] != null) as $defSel
	| (($sel["front:def|fallback|both"] != null) or $defSel) as $defFSel
	| ($m.schema // 1) as $schema
	| ([ $rows[] | select(.slot == "planMode") ][0].proposedRelation.planMode) as $pmMode
	| ([ $rows[] | select(.slot == "shuntEntry") ][0].proposedRelation.entryMode) as $entryMode
	| ([ $rows[] | select(.slot == "singleMode") ][0].proposedRelation.singleMode) as $smMode
	| ($kv | put_if("ss_basic_mode"; $pmMode; ($sel.planMode != null))
	       | put_if("ss_basic_shunt_ingress_mode"; $entryMode; ($sel.shuntEntry != null))
	       | put_if("ss_basic_shunt_default_node"; $defTp.target; $defSel)
	       | put_if("ss_basic_shunt_default_node_identity"; $defTp.ident; $defSel)
	       | put_if("ss_basic_shunt_default_dialer_node"; $defFp.front; $defFSel)
	       | put_if("ss_basic_shunt_default_dialer_node_identity"; $defFp.frontIdent; $defFSel)) as $kv1
	| ($kv1
	   | (if $sel["sys|system|both"] != null then
	        (target_kv_pair($roleProp["sys|system|both"])) as $stp
	        | if $schema == 2 then
	            (. + {fss_node_current:$stp.target, fss_node_current_identity:$stp.ident})
	          else
	            put_if("ssconf_basic_node"; $stp.target; true)
	            | . + {fss_current_node_identity:($stp.ident // "")}
	            | put_if_present("fss_node_current_identity"; $stp.ident)
	          end
	      else . end)
	   | (if $sel["bk|backup|both"] != null then
	        ($roleProp["bk|backup|both"]) as $bp
	        | (if $bp.binding == "none" then "" else (target_kv_pair($bp)).target end) as $bt
	        | ($bp.identity // "") as $bi
	        | if $schema == 2 then
	            (. + {fss_node_failover_backup:$bt, fss_node_failover_identity:$bi})
	          else
	            put_if("ss_failover_s4_3"; $bt; true)
	            | put_if("fss_failover_node_identity"; $bi; true)
	            | put_if_present("fss_node_failover_identity"; $bi)
	          end
	      else . end)
	   | (if $sel["sys|ipv6|6"] != null then
	        (target_kv_pair($roleProp["sys|ipv6|6"])) as $tp6
	        | put_if("ss_basic_proxy_ipv6_node"; $tp6.target; true)
	        | put_if("ss_basic_proxy_ipv6_node_identity"; $tp6.ident; true)
	      else . end)) as $kv2
	| (reduce ($m.roleDetails | to_entries)[] as $e ({}; if ($e.value.ruleIndex != null and $e.value.family == "4") then .[($e.value.ruleIndex | tostring)] = {rk:$e.key, d:$e.value} else . end)) as $r4map
	| (reduce ($m.roleDetails | to_entries)[] as $e ({}; if ($e.value.ruleIndex != null and $e.value.family == "6") then .[($e.value.ruleIndex | tostring)] = {rk:$e.key, d:$e.value} else . end)) as $r6map
	| (parse_rules($kv)) as $pr
	| (reduce range(0; ($pr.rules | length)) as $i ({rules:$pr.rules, changed:false};
	     ($r4map[($i | tostring)] // {rk:null, d:null}) as $r4i
	     | ($r6map[($i | tostring)] // {rk:null, d:null}) as $r6i
	     | (if $r4i.rk != null then ($sel[$r4i.rk] != null or $sel["front:" + $r4i.rk] != null) else false end) as $s4
	     | (if $r6i.rk != null then ($sel[$r6i.rk] != null or $sel["front:" + $r6i.rk] != null) else false end) as $s6
	     | (.rules[$i]) as $rOrig
	     | (if ($rOrig | type) != "object" or (($s4 or $s6) | not) then $rOrig
	        else
	          ($rOrig) as $r0
	          | $r0
	          | (if $s4 and $roleProp[$r4i.rk] != null then
	               (target_kv_pair($roleProp[$r4i.rk])) as $t4p
	               | (front_kv_pair($frontProp["front:" + $r4i.rk] // {front:($r4i.d.front.mode), locator:$r4i.d.front.locator, identity:$r4i.d.front.identity})) as $f4p
	               | (if $roleProp[$r4i.rk].binding == "direct" or $roleProp[$r4i.rk].binding == "reject" then {front:"", frontIdent:""} else $f4p end) as $f4u
	               | (if ($sel[$r4i.rk] != null or $t4p.target != ($r0.target_node_id // null) or $t4p.ident != ($r0.target_node_identity // "")) then .target_node_id = $t4p.target else . end)
	               | (if ($t4p.ident != "" or ($r0 | has("target_node_identity")) or $sel[$r4i.rk] != null) then .target_node_identity = $t4p.ident else . end)
	               | (if ($f4u.front != "" or ($r0 | has("dialer_node_id")) or $s4) then .dialer_node_id = $f4u.front else . end)
	               | (if ($f4u.frontIdent != "" or ($r0 | has("dialer_node_identity")) or $s4) then .dialer_node_identity = $f4u.frontIdent else . end)
	             else . end)
	          | (if $s6 and $r6i.rk != null and $roleProp[$r6i.rk] != null then
	               ($roleProp[$r6i.rk]) as $p6
	               | (front_kv_pair($frontProp["front:" + $r6i.rk] // {front:($r6i.d.front.mode), locator:$r6i.d.front.locator, identity:$r6i.d.front.identity})) as $f6p
	               | (if $p6.binding == "inherit" then .ipv6_mode = "inherit"
	                  elif $p6.binding == "direct" then (.ipv6_mode = "direct")
	                  elif $p6.binding == "reject" then (.ipv6_mode = "reject")
	                  else
	                    (target_kv_pair($p6)) as $t6p
	                    | .ipv6_mode = "node"
	                    | .ipv6_node_id = $t6p.target
	                    | .ipv6_node_identity = $t6p.ident
	                  end)
	               | (if ($f6p.front != "" or ($r0 | has("ipv6_dialer_node_id")) or $s6) then .ipv6_dialer_node_id = $f6p.front else . end)
	               | (if ($f6p.frontIdent != "" or ($r0 | has("ipv6_dialer_node_identity")) or $s6) then .ipv6_dialer_node_identity = $f6p.frontIdent else . end)
	             else . end)
	        end) as $rNew
	     | .rules[$i] = $rNew | .changed = (.changed or ($rNew != $rOrig))
	   )) as $ruleAcc
	| (if $ruleAcc.changed then ($kv2 + {ss_basic_shunt_rules:($ruleAcc.rules | map(sort_obj) | tojson | @base64)}) else $kv2 end) as $kv3
	| (reduce ($m.nodeModes)[] as $nm ({}; .[($nm.locator | tostring)] = $nm)) as $nmMap
	| (reduce $nodeRows[] as $nr ({kv:$kv3, changes:[]};
	     ($nr.slot | sub("^nodeMode:"; "")) as $locs
	     | ($nmMap[$locs] // null) as $nm
	     | ($nr.proposedRelation.mode // null) as $mode
	     | if $nm == null or $mode == null or $mode == "7" then .
	       elif ($nm.raw != $mode or ($nm.present | not)) then
	         .changes += [{locator:$nm.locator, field:"mode", before:(if $nm.present then $nm.raw else null end), beforePresent:($nm.present == true),
	                       after:$mode, storageKey:$nm.storageKey, inKvPatch:($schema == 1), applyVia:(if $schema == 1 then "kv" else "node_editor" end)}]
	         | (if $schema == 1 then .kv["ssconf_basic_mode_" + $locs] = $mode else . end)
	       else . end
	   )) as $nmAcc
	| ($nmAcc.kv) as $kvFinal
	| ((($kvFinal | keys) + ($kv | keys) | unique | sort)) as $allK
	| ([ $allK[] | . as $f | select(($kvFinal[$f] // null) != ($kv[$f] // null))
	     | {field:$f, before:(if ($kv | has($f)) then $kv[$f] else "" end), beforePresent:($kv | has($f)), after:$kvFinal[$f]} ]) as $changes
	| ($changes | map(.field)) as $changedFields
	| ($changes | map(select(.beforePresent | not) | .field)) as $addedKeys
	| (reduce $changes[] as $c ({}; .[$c.field] = $c.after)) as $kvPatch
	| (reduce ($roleProp | to_entries)[] as $e ({}; if ($e.key == "def|fallback|both" or $sel[$e.key] != null) and $e.value != null then .[$e.key] = {binding:$e.value.binding, uid:(if $e.value.binding == "fixed" then $e.value.uid else null end)} else . end)) as $rbPatch
	| (($schema == 2) and (("fss_node_failover_backup" | IN($changedFields[])) or ("fss_node_failover_identity" | IN($changedFields[])))) as $bkT
	| (($schema == 1) and (("ss_failover_s4_3" | IN($changedFields[])) or ("fss_failover_node_identity" | IN($changedFields[])))) as $bkL
	| (("ss_basic_shunt_rules" | IN($changedFields[]))) as $rulesCh
	| (("ss_basic_proxy_ipv6_node" | IN($changedFields[])) or ("ss_basic_proxy_ipv6_node_identity" | IN($changedFields[]))) as $ip6Ch
	| (("ss_basic_shunt_ingress_mode" | IN($changedFields[]))) as $ingCh
	| ([ "dns", "devices", "acl", "recoveryPolicy", "nodeBlobs", "hiddenFields", "nodePasswords" ]
	   + (if $rulesCh then [] else ["rules"] end)
	   + (if ($rulesCh or $ip6Ch) then [] else ["businessIPv6"] end)
	   + (if $ingCh then [] else ["ingress"] end)
	   + (if ($bkT or $bkL) then [] else ["backup"] end)) as $untouched
	| ((compute_digests($kv)) as $cd0 | (compute_digests($kvFinal)) as $cd1
	   | ($cd0.dns == $cd1.dns and $cd0.acl == $cd1.acl and ($kv.ss_basic_fw_batch_restore // null) == ($kvFinal.ss_basic_fw_batch_restore // null))) as $presOk
	| {ready:($pv.migrationState == "ready_to_confirm" and ($pv.confirmBlockers | length) == 0 and $presOk),
	   businessPayload:{
	     scope:"roles.plan", persisted:false, writes:0, businessWrites:0,
	     planMode:$pmMode, entryMode:$entryMode, singleMode:$smMode,
	     kvPatch:$kvPatch, changes:$changes, changedFields:$changedFields, addedKeys:$addedKeys,
	     nodeModeChanges:$nmAcc.changes, roleBindings:$rbPatch, metadataRoleBindingsPatch:$rbPatch,
	     untouched:$untouched, preservedVerified:$presOk,
	     shuntPlan:{mode:"7", entryMode:$entryMode, rulesDigest:$m.preserved.rules.digest, rulesChanged:$rulesCh, fallback:$roleProp["def|fallback|both"]},
	     singlePlan:{mode:$smMode, nodeModes:([ $nodeRows[] | {locator:.locator, mode:.proposedRelation.mode} ])}
	   }};

def restore_same_node_q($occ; $q):
	(($occ.uid != null) and ($q.uid != null) and ($occ.uid == $q.uid))
	and (($q.identity == null) or (($occ.identity // null) == $q.identity))
	and (($q.source == null) or (($occ.source // null) == $q.source));

def quar_roles_for($m; $fn):
	[ (($m.roleDetails // {}) | to_entries | sort_by(.key))[] | .value as $d
	  | (($d.binding == "fixed") and (($fn.uid != null and $d.uid == $fn.uid) or ($d.locator == $fn.locator))) as $asT
	  | (($d.front.mode == "fixed") and (($fn.uid != null and $d.front.uid == $fn.uid) or ($d.front.locator == $fn.locator))) as $asF
	  | select($asT or $asF)
	  | {slot:$d.key, owner:$d.owner, role:$d.role, family:$d.family, binding:$d.binding, active:$d.active,
	     locator:$d.locator, uid:$d.uid, identity:(nes($d.identity) // nes($d.identityRaw)),
	     front:$d.front.mode, frontLocator:$d.front.locator, frontUid:$d.front.uid,
	     frontIdentity:(nes($d.front.identity) // nes($d.front.identityRaw)),
	     frontRaw:($d.front.raw // ""), asTarget:$asT, asFront:$asF} ];

def quar_original_dialers($fn; $qRoles):
	(nes($fn.dialerProxy)) as $dp
	| {nodeDialer:(if $dp != null then {raw:$dp, locator:posloc($dp), identity:nes($fn.dialerProxyIdentity)} else null end),
	   roleDialers:[ $qRoles[] | select(.asFront or .front == "fixed" or .front == "none")
	                 | {slot:.slot, owner:.owner, role:.role, family:.family, front:.front,
	                    locator:.frontLocator, uid:.frontUid, identity:.frontIdentity, raw:.frontRaw, asFront:.asFront} ]};

def edition_summary:
	(.model) as $m | (.refsPlan // {}) as $rp | (.nextEdition) as $ned
	| (($m.nodes // [])) as $nodes
	| ([ $nodes[] | select(.type == 6 or .type == 7 or .type == 9) ]) as $fullOnly
	| (if $ned == "lite" then
	     ([ $fullOnly[] as $fn
	        | (if $fn.uid != null then $fn.uid else ("loc:" + ($fn.locator | tostring)) end) as $k
	        | ([ $rp.impacts[]? | select(.status == "blocked" and .reason == "ACTIVE_UNSUPPORTED" and ((.path // []) | index($k)) != null) ]) as $bl
	        | ([ $bl[] | select(.view == "saved") | (.owner + "|" + .role + "|" + .family) ] | unique) as $savedKeys
	        | ([ $bl[] | select(.view == "loaded") ] | length) as $lCount
	        | (if ($savedKeys | length) > 0 or $lCount > 0 then
	             [{uid:$fn.uid, locator:$fn.locator, identity:$fn.identity, source:$fn.source, type:$fn.type,
	               code:"ACTIVE_UNSUPPORTED", activeRefs:$savedKeys, loadedBlockedCount:$lCount,
	               choices:["replace","disable"],
	               alternatives:([ $nodes[] | select(is_compat_shunt_type(.type; (.obfs // "")) and $fn.locator != .locator)
	                               | (if .uid != null then .uid else ("loc:" + (.locator | tostring)) end) ] | unique),
	               disableOption:{action:"disable", draftActive:false, autoApply:false, requiresConfirm:true},
	               useFirst:false, autoSelected:null}]
	           else [] end)
	     ] | add // []) as $actUnsup
	     | ([ $rp.impacts[]? | select(.owner == "quarantine" and .reason == "QUARANTINE_FULL_ONLY") | (.path // [])[0] ] | map(select(. != null))) as $qKeys
	     | ([ $fullOnly[] as $fn
	          | (if $fn.uid != null then $fn.uid else ("loc:" + ($fn.locator | tostring)) end) as $k
	          | select(($qKeys | index($k)) != null)
	          | select([$actUnsup[] | select(.locator == $fn.locator)] | length == 0)
	          | (quar_roles_for($m; $fn)) as $qRoles
	          | (quar_original_dialers($fn; $qRoles)) as $origD
	          | {locator:$fn.locator, uid:$fn.uid, source:$fn.source, identity:$fn.identity, type:$fn.type,
	             dialerProxy:($fn.dialerProxy // null), dialerProxyIdentity:($fn.dialerProxyIdentity // null),
	             roles:$qRoles, originalDialers:$origD,
	             enabled:false, autoEnable:false} ]) as $quar
	     | ($actUnsup | length == 0 and ($rp.allowed == true)) as $allowed
	     | {nextEdition:$ned, currentEdition:$m.edition, allowed:$allowed,
	        code:(if ($actUnsup | length) > 0 then "ACTIVE_UNSUPPORTED" elif ($rp.allowed == false) then (($rp.issues // [])[0].code // "BLOCKED") else null end),
	        useFirst:false, autoSelectFirst:false, overwrites:0, writes:0, businessWrites:0,
	        activeUnsupported:$actUnsup, quarantine:$quar, isolated:($quar | length), restored:0, enabled:false, loadedUnknown:(any(($rp.issues // [])[]?; .code | tostring | startswith("LOADED_EVIDENCE_"))),
	        restore:[], conflicts:[], requiresConfirm:($rp.requiresConfirm == true), refsPlan:$rp}
	   else
	     ([ (.quarantineIndex // [])[] | select(type == "object") | . as $o
	        | (posloc($o.locator // $o._id // $o.id)) as $loc
	        | select($loc != null)
	        | (nes($o.dialerProxy // $o._dialer_proxy)) as $qdp
	        | (nes($o.dialerProxyIdentity // $o._dialer_proxy_identity)) as $qdpi
	        | (if ($o.roles | type) == "array" then $o.roles else [] end) as $qr
	        | (if ($o.originalDialers | type) == "object" then
	             {nodeDialer:($o.originalDialers.nodeDialer // (if $qdp != null then {raw:$qdp, locator:posloc($qdp), identity:$qdpi} else null end)),
	              roleDialers:(if ($o.originalDialers.roleDialers | type) == "array" then $o.originalDialers.roleDialers else [] end)}
	           else
	             {nodeDialer:(if $qdp != null then {raw:$qdp, locator:posloc($qdp), identity:$qdpi} else null end),
	              roleDialers:[ $qr[]? | select(type == "object" and (.asFront == true or .front == "fixed" or .front == "none"))
	                            | {slot:(.slot // ((.owner // "") + "|" + (.role // "") + "|" + (.family // ""))),
	                               owner:(.owner // null), role:(.role // null), family:(.family // null),
	                               front:(.front // "inherit"), locator:(.frontLocator // .locator // null),
	                               uid:(.frontUid // null), identity:(.frontIdentity // null), raw:(.frontRaw // ""), asFront:(.asFront == true)} ]}
	           end) as $od
	        | {locator:$loc, uid:nes($o.uid), source:(if ($o.source | type) == "string" then nes($o.source) else null end),
	           identity:(if ($o.identity | type) == "string" then nes($o.identity) else null end), type:norm_type($o.type),
	           dialerProxy:$qdp, dialerProxyIdentity:$qdpi, roles:$qr, originalDialers:$od} ]) as $qIn
	     | (reduce $nodes[] as $n ({}; if .[($n.locator | tostring)] == null then .[($n.locator | tostring)] = $n else . end)) as $byLoc
	     | (reduce $nodes[] as $n ({}; if ($n.uid != null and .[$n.uid] == null) then .[$n.uid] = $n else . end)) as $byUid
	     | ($m.roleDetails // {}) as $rdMap
	     | ([ $qIn[] as $q
	          | ($byLoc[($q.locator | tostring)] // null) as $occ
	          | (if $q.uid != null then ($byUid[$q.uid] // null) else null end) as $occU
	          | (if $occ == null and $occU == null then false
	             elif $occ == null then (restore_same_node_q($occU; $q) | not)
	             else (restore_same_node_q($occ; $q) | not) end) as $conf
	          | (if $conf then "MERGE_CONFLICT" else null end) as $cc
	          | ([ $q.roles[]? | select(type == "object") | (.slot // ((.owner // "") + "|" + (.role // "") + "|" + (.family // ""))) | select(length > 0) ] | unique) as $savedSlots
	          | ([ ($rdMap | to_entries | sort_by(.key))[] | .value as $d
	               | (($q.uid != null and $d.uid == $q.uid)
	                  or ($q.uid != null and $d.front.uid == $q.uid)
	                  or ($d.binding == "fixed" and $d.locator == $q.locator and ($q.identity == null or $d.identityRaw == "" or $d.identityRaw == $q.identity))
	                  or ($d.front.mode == "fixed" and $d.front.locator == $q.locator and ($q.identity == null or $d.front.identityRaw == "" or $d.front.identityRaw == $q.identity))
	                  or (($savedSlots | index($d.key)) != null)) as $hit
	               | select($hit)
	               | {slot:$d.key, owner:$d.owner, role:$d.role, family:$d.family, binding:$d.binding, active:$d.active,
	                  locator:$d.locator, identity:(nes($d.identity) // nes($d.identityRaw)),
	                  front:$d.front.mode, frontLocator:$d.front.locator, frontUid:$d.front.uid,
	                  frontIdentity:(nes($d.front.identity) // nes($d.front.identityRaw))} ]) as $rolesInM
	          | ($q.originalDialers.nodeDialer) as $nd0
	          | (if $nd0 == null then null
	             else
	               ($nd0.locator) as $ndl | ($byLoc[($ndl | tostring)] // null) as $ndn
	               | {raw:$nd0.raw, locator:$ndl, identity:$nd0.identity,
	                  status:(if $ndn == null then "missing"
	                          elif ($nd0.identity != null and $ndn.identity != $nd0.identity) then "identity_mismatch"
	                          else "available" end),
	                  occupantMatch:(if $occ != null then (($occ.dialerProxy // null) == $nd0.raw and ($nd0.identity == null or ($occ.dialerProxyIdentity // null) == $nd0.identity)) else null end)}
	             end) as $ndRec
	          | ([ ($q.originalDialers.roleDialers // [])[] | . as $rd0
	               | ($rdMap[($rd0.slot // "")] // null) as $curD
	               | {slot:$rd0.slot, savedFront:$rd0.front, savedLocator:$rd0.locator, savedIdentity:$rd0.identity,
	                  currentFront:(if $curD != null then $curD.front.mode else null end),
	                  currentLocator:(if $curD != null then $curD.front.locator else null end),
	                  currentIdentity:(if $curD != null then (nes($curD.front.identity) // nes($curD.front.identityRaw)) else null end),
	                  matches:($curD != null and $curD.front.mode == $rd0.front and $curD.front.locator == $rd0.locator and ($rd0.identity == null or (nes($curD.front.identity) // nes($curD.front.identityRaw)) == $rd0.identity))} ]) as $rdRecs
	          | ((if $ndRec != null then ($ndRec.status == "available" and ($ndRec.occupantMatch != false)) else true end)
	             and (all($rdRecs[]; .matches == true))) as $dialerOk
	          | {uid:$q.uid, source:$q.source, identity:$q.identity, locator:$q.locator, type:$q.type,
	             dialerProxy:$q.dialerProxy, dialerProxyIdentity:$q.dialerProxyIdentity,
	             originalDialers:$q.originalDialers,
	             quarantinedRoles:$q.roles,
	             dialerRecovery:{nodeDialer:$ndRec, roleDialers:$rdRecs, allMatched:$dialerOk},
	             comparison:{identity:$q.identity, source:$q.source,
	                         identityMatch:(if $occ != null then (($occ.identity // null) == $q.identity) else true end),
	                         sourceMatch:(if $occ != null then (($occ.source // null) == $q.source) else true end),
	                         roleCount:($rolesInM | length), savedRoleCount:($q.roles | length),
	                         dialerMatch:$dialerOk},
	             status:(if $conf then "conflict_pending" else "restored" end), code:$cc,
	             conflictCode:$cc, occupantUid:(if $conf then ($occ.uid // null) else null end),
	             overwrites:0, autoEnable:false, enabled:false,
	             rolesInModel:$rolesInM}
	        ]) as $restore
	     | ([ $restore[] | select(.status == "conflict_pending") | {code:.code, path:("nodes." + (.uid // ("loc:" + (.locator | tostring)))), retry:"repair", writes:0, requestId:null, expected:null, observed:null} ]) as $confs
	     | ($confs | length == 0 and ($rp.allowed == true)) as $allowed
	     | ([ $restore[] | select(.status == "restored") ] | length) as $restored
	     | {nextEdition:$ned, currentEdition:$m.edition, allowed:$allowed,
	        code:(if ($confs | length) > 0 then "MERGE_CONFLICT" elif ($rp.allowed == false) then (($rp.issues // [])[0].code // "BLOCKED") else null end),
	        useFirst:false, autoSelectFirst:false, overwrites:0, writes:0, businessWrites:0,
	        activeUnsupported:[], quarantine:[], isolated:0, restored:$restored, enabled:false,
	        restore:$restore, conflicts:$confs, requiresConfirm:($rp.requiresConfirm == true), refsPlan:$rp, loadedUnknown:(any(($rp.issues // [])[]?; .code | tostring | startswith("LOADED_EVIDENCE_")))}
	   end);

def missing_keys_of($pa):
	([ $pa.items[]? | select(.status == "ok") | .doc | keys[] ] + ["mode", "name", "type"]) | unique | sort as $fu
	| [ $pa.items[]? | select(.locator != null) as $it
	    | $fu[] as $f
	    | select((($it.doc | has($f)) | not) or (($it.doc[$f] // "") == ""))
	    | (($it.locator | tostring) + ":" + $f) ] | sort;

def install_metrics:
	(.model) as $m | (.pa) as $pa
	| {nodeCount: (([ $pa.items[]? | select(.status == "ok" and .locator != null) | .locator ] + [ $pa.orphans[]? | select(.status == "ok" and .locator != null) | .locator ]) | unique | length),
	   entryCount: (($pa.items | length) + ($pa.orphans | length)),
	   order: (if $pa.schema == 2 then [ $pa.items[]? | .token ] else [ $pa.items[]? | .sid ] end),
	   orderPresent: $pa.orderPresent,
	   missingKeys: missing_keys_of($pa),
	   identities: [ $pa.items[]? | select(.locator != null) | {locator, identity: (.doc._identity // null)} ] | sort_by(.locator),
	   roles: {refs: $m.refs, roleDetails: $m.roleDetails, nodeModes: ($m.nodeModes | map({locator, mode, needsReselect}))},
	   plan: {mode: $m.mode, rulesDigest: $m.preserved.rules.digest, nodeCount: ($m.nodes | length)},
	   kvSha256: .kvSha256};
'

FSS4_ROLES_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_pos_loc: (type == "number") and (floor == .) and (. >= 1) and (. <= 999999999);
def is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def valid_ep_str: (type == "string") and (length >= 1) and (length <= 128) and (all(explode[]; . >= 32 and . != 127));
def valid_epoch:
	(type == "object") and ((keys | sort) == (["bootId","capabilityDigest","loadedRevision","resourceDigest","runEpoch","savedRevision","wanEpoch"] | sort))
	and (all([.bootId, .resourceDigest, .capabilityDigest][]; valid_ep_str))
	and (all([.wanEpoch, .runEpoch, .savedRevision][]; is_uint))
	and ((.loadedRevision == null) or (.loadedRevision | is_uint));
def fault($code; $p; $retry): {code:$code, path:$p, retry:$retry, writes:0, requestId:null, expected:null, observed:null};
def safe_id_text: (type == "string") and (length <= 128) and (all(explode[]; . >= 32 and . != 127));
def valid_draft_item:
	(type == "object") and ((keys | sort) == (["active","binding","family","front","frontUid","locator","owner","role","uid"] | sort))
	and (.owner | type == "string" and (.owner | length) <= 64 and (.owner | test("^[A-Za-z0-9._:-]{1,64}$")))
	and ((.role | type) == "string" and (.role | test("^[A-Za-z0-9._:-]{1,64}$")))
	and (.family == "4" or .family == "6" or .family == "both")
	and ((.active | type) == "boolean")
	and (["fixed","follow","legacy","direct","reject","none","inherit"] | index(.binding) != null)
	and ((.uid == null) or (.uid | is_id))
	and ((.locator == null) or (.locator | is_pos_loc))
	and (["inherit","none","fixed"] | index(.front) != null)
	and ((.frontUid == null) or (.frontUid | is_id))
	and (if .binding == "fixed" then .locator != null else (.uid == null and .locator == null) end)
	and (if .front == "fixed" then .frontUid != null else .frontUid == null end);

if $dupKeys then fault("INVALID_REQUEST"; "request"; "preview")
elif (length != 1 or (.[0] | type) != "object") then fault("INVALID_REQUEST"; "request"; "preview")
else
	(.[0]) as $r
	| if (($r | keys | sort) != ["data","kind","method","v"]) then fault("INVALID_REQUEST"; "request"; "preview")
	  elif (($r.v | type) != "number" or $r.v != 1) then fault("INVALID_REQUEST"; "v"; "preview")
	  elif (($r.kind | type) != "string" or $r.kind != "request") then fault("INVALID_REQUEST"; "kind"; "preview")
	  elif (($r.method | type) != "string" or $r.method != $method) then fault("INVALID_REQUEST"; "method"; "preview")
	  elif (($r.data | type) != "object") then fault("INVALID_REQUEST"; "data"; "preview")
	  else
	    ($r.data) as $d
	    | if $method == "roles.install" then
	        if (($d | keys | sort) != ["edition","fromVersion","jobId","op","schema"]) then fault("INVALID_REQUEST"; "data"; "preview")
	        elif ($d.jobId | is_id | not) then fault("INVALID_REQUEST"; "jobId"; "preview")
	        elif ($d.op != "run" and $d.op != "query" and $d.op != "rollback") then fault("INVALID_REQUEST"; "op"; "preview")
	        elif ($d.schema != 1 and $d.schema != 2) then fault("INVALID_REQUEST"; "schema"; "preview")
	        elif ($d.edition != "full" and $d.edition != "lite") then fault("INVALID_REQUEST"; "edition"; "preview")
	        elif (($d.fromVersion | type) != "string") or ($d.fromVersion | test("^[A-Za-z0-9._-]{1,32}$") | not) then fault("INVALID_REQUEST"; "fromVersion"; "preview")
	        else {__ok:$d} end
	      elif $method == "roles.compat" then
	        if (($d | keys | sort) != ["allowLossy","format","jobId"]) then fault("INVALID_REQUEST"; "data"; "preview")
	        elif ($d.jobId | is_id | not) then fault("INVALID_REQUEST"; "jobId"; "preview")
	        elif ($d.format != "legacy" and $d.format != "json") then fault("INVALID_REQUEST"; "format"; "preview")
	        elif ($d.allowLossy | type) != "boolean" then fault("INVALID_REQUEST"; "allowLossy"; "preview")
	        else {__ok:$d} end
	      else
	        ($d | keys | sort) as $keys
	        | (["schema","edition","view","snapshotId","epoch"]) as $baseReq
	        | (if $method == "roles.read" then $baseReq + ["focusLocator"]
	           elif $method == "roles.resolve" then $baseReq + ["target"]
	           elif $method == "roles.migration.preview" then $baseReq + ["focusLocator","selections"]
	           elif $method == "roles.migration.confirm" then $baseReq + ["focusLocator","selections","planDigest","confirmed","recoveryJobId"]
	           elif $method == "roles.edition" then $baseReq + ["nextEdition","quarantineIndex","draftRefs"]
	           else [] end) as $allowedAll
	        | if ($baseReq - $keys | length) != 0 then fault("INVALID_REQUEST"; "data"; "preview")
	          elif ($keys - $allowedAll | length) != 0 then fault("INVALID_REQUEST"; "data"; "preview")
	          elif ($d.schema != 1 and $d.schema != 2) then fault("INVALID_REQUEST"; "data.schema"; "preview")
	          elif ($d.edition != "full" and $d.edition != "lite") then fault("INVALID_REQUEST"; "data.edition"; "preview")
	          elif $d.view != "saved" then fault("UNSUPPORTED_VIEW"; "data.view"; "preview")
	          elif ($d.snapshotId | is_id | not) then fault("INVALID_REQUEST"; "data.snapshotId"; "preview")
	          elif ($d.epoch | valid_epoch | not) then fault("INVALID_REQUEST"; "data.epoch"; "preview")
	          elif ($d | has("focusLocator")) and ($d.focusLocator != null) and ($d.focusLocator | is_pos_loc | not) then fault("INVALID_REQUEST"; "data.focusLocator"; "preview")
	          elif $method == "roles.resolve" then
	            if (($d.target | type) != "object") or (($d.target | keys | sort) != ["binding","identity","locator"]) then fault("INVALID_REQUEST"; "data.target"; "preview")
	            elif (["fixed","direct","reject"] | index($d.target.binding)) == null then fault("INVALID_REQUEST"; "data.target.binding"; "preview")
	            elif $d.target.binding == "fixed" then
	              if ($d.target.locator | is_pos_loc | not) then fault("INVALID_REQUEST"; "data.target.locator"; "preview")
	              elif $d.target.identity != null and ($d.target.identity | safe_id_text | not) then fault("INVALID_REQUEST"; "data.target.identity"; "preview")
	              else {__ok:$d} end
	            elif $d.target.locator != null or $d.target.identity != null then fault("INVALID_REQUEST"; "data.target.locator"; "preview")
	            else {__ok:$d} end
	          elif $method == "roles.migration.preview" then
	            if ($d | has("selections")) and (($d.selections | type) != "object" or ($d.selections | length) > 512) then fault("INVALID_REQUEST"; "data.selections"; "preview")
	            else {__ok:$d} end
	          elif $method == "roles.migration.confirm" then
	            if (($d.selections | type) != "object") or (($d.selections | length) > 512) then fault("INVALID_REQUEST"; "data.selections"; "preview")
	            elif ($d.confirmed != true) then fault("CONFIRMATION_REQUIRED"; "data.confirmed"; "confirm")
	            elif (($d.planDigest | type) != "string") or ($d.planDigest | test("^[0-9a-f]{64}$") | not) then fault("INVALID_REQUEST"; "data.planDigest"; "preview")
	            elif ($d.recoveryJobId | is_id | not) then fault("INVALID_REQUEST"; "data.recoveryJobId"; "preview")
	            else {__ok:$d} end
	          elif $method == "roles.edition" then
	            if ($d.nextEdition != "full" and $d.nextEdition != "lite") then fault("INVALID_REQUEST"; "data.nextEdition"; "preview")
	            elif ($d | has("quarantineIndex")) and (($d.quarantineIndex | type) != "array" or ($d.quarantineIndex | length) > 512) then fault("INVALID_REQUEST"; "data.quarantineIndex"; "preview")
	            elif ($d | has("draftRefs")) and (($d.draftRefs | type) != "array" or ($d.draftRefs | length) > 256 or ([ $d.draftRefs[]? | valid_draft_item ] | all(. == true) | not)) then fault("INVALID_REQUEST"; "data.draftRefs"; "preview")
	            else {__ok:$d} end
	          else {__ok:$d} end
	      end
	  end
	end
'
fss4_roles_fault() {
	local method="$1" code="$2" path="$3" retry="$4" jq_bin
	jq_bin="${FSS4_ROLES_JQ:-$(fss4_pick_jq 2>/dev/null)}"
	if [ -z "${jq_bin}" ] || [ ! -x "${jq_bin}" ]; then
		printf '%s\n' '{"v":1,"method":"roles","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	fi
	"${jq_bin}" -cn --arg m "${method}" --arg code "${code}" --arg p "${path}" --arg r "${retry}" \
		'{v:1, method:$m, kind:"error", data:{code:$code, path:$p, retry:$r, writes:0, requestId:null, expected:null, observed:null}}'
}

fss4_roles_emit_err_obj() {
	local method="$1" err_file="$2" jq_bin="${3:-}"
	[ -n "${jq_bin}" ] || jq_bin="$(fss4_pick_jq 2>/dev/null)" || return 1
	"${jq_bin}" -cn --arg m "${method}" --slurpfile e "${err_file}" \
		'{v:1, method:$m, kind:"error", data:{code:($e[0].code // "STORAGE_READ_ERROR"), path:($e[0].path // "storage"), retry:($e[0].retry // "preview"),
		  writes:0, requestId:null, expected:($e[0].expected // null), observed:($e[0].observed // null)}}'
}

fss4_roles_emit_resp() {
	local method="$1" data_file="$2" jq_bin="${3:-}"
	[ -n "${jq_bin}" ] || jq_bin="$(fss4_pick_jq 2>/dev/null)" || return 1
	"${jq_bin}" -c --arg m "${method}" '{v:1, method:$m, kind:"response", data:.}' "${data_file}"
}

fss4_roles_write_fault_obj() {
	local out="$1" code="$2" path="$3" retry="$4"
	printf '{"code":"%s","path":"%s","retry":"%s","expected":null,"observed":null}\n' "${code}" "${path}" "${retry}" > "${out}"
}

fss4_roles_is_id() {
	local s="${1:-}"
	[ -n "${s}" ] && [ "${#s}" -le 128 ] || return 1
	case "${s}" in
	.|..|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	return 0
}

fss4_roles_pure() {
	local filter="$1" input="${2:-}" jq_bin prog
	jq_bin="$(fss4_pick_jq)" || return 1
	prog="$(printf '%s\n%s\n' "${FSS4_ROLES_PURE_JQ}" "${filter}")" || return 1
	if [ -n "${input}" ]; then
		"${jq_bin}" -c "${prog}" "${input}"
	else
		"${jq_bin}" -c "${prog}"
	fi
}

fss4_roles_pure_to() {
	local filter="$1" input="$2" out="$3" jq_bin prog
	jq_bin="$(fss4_pick_jq)" || return 1
	prog="$(printf '%s\n%s\n' "${FSS4_ROLES_PURE_JQ}" "${filter}")" || return 1
	"${jq_bin}" -c "${prog}" "${input}" > "${out}" 2>/dev/null
}

fss4_roles_canon_kv() {
	local jq_bin="$1" src="$2" dst="$3"
	"${jq_bin}" -cS 'if type != "object" then {} else with_entries(select(.value != null) | .value |= (if type == "string" then . elif type == "number" or type == "boolean" then tostring else "" end)) end' "${src}" > "${dst}" 2>/dev/null
}

fss4_roles_atomic_json() {
	local jq_bin="$1" dst="$2" ddir tmp
	ddir="${dst%/*}"
	tmp="$(fss4_mktemp_file "${ddir}" ".fss4-role")" || return 1
	chmod 600 "${tmp}" 2>/dev/null || true
	if ! "${jq_bin}" -c '.' > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	sync "${tmp}" >/dev/null 2>&1 || sync >/dev/null 2>&1 || true
	if ! mv -f "${tmp}" "${dst}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	return 0
}

fss4_roles_atomic_copy() {
	local src="$1" dst="$2" ddir tmp
	ddir="${dst%/*}"
	tmp="$(fss4_mktemp_file "${ddir}" ".fss4-copy")" || return 1
	chmod 600 "${tmp}" 2>/dev/null || true
	if ! cp "${src}" "${tmp}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	chmod 600 "${tmp}" 2>/dev/null || true
	sync "${tmp}" >/dev/null 2>&1 || sync >/dev/null 2>&1 || true
	if ! mv -f "${tmp}" "${dst}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	return 0
}

fss4_roles_load_meta() {
	local meta_path="$1" out_json="$2" jq_bin="$3"
	if [ -n "${meta_path}" ] && [ -f "${meta_path}" ] && [ ! -L "${meta_path}" ] && [ -r "${meta_path}" ]; then
		if fss4_refs_read_json_obj "${jq_bin}" "${meta_path}" "${out_json}"; then
			printf '1'
			return 0
		fi
	fi
	printf '{}\n' > "${out_json}"
	printf '0'
	return 0
}

fss4_roles_collect_extended_kv() {
	local dir="$1" jq_bin="$2" out_json="$3"
	mkdir -p "${dir}" 2>/dev/null || return 1
	chmod 700 "${dir}" 2>/dev/null || true
	fss4_collect_kv "${dir}/base" "${jq_bin}" > "${dir}/base_out.json" 2>/dev/null || return 1
	local prefix f line key value
	: > "${dir}/extra.nul"
	for prefix in ss_basic_ ss_acl_; do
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
			"${prefix}"?*) ;;
			*) continue ;;
			esac
			case "${key}" in
			*[!A-Za-z0-9_]*) continue ;;
			esac
			printf '%s\0%s\0' "${key}" "${value}" >> "${dir}/extra.nul" || return 1
		done < "${f}"
	done
	"${jq_bin}" -Rs -cS --slurpfile b "${dir}/base/allkv.json" '
		($b[0]) as $base
		| (split("\u0000") as $a
		   | reduce range(0; ($a | length); 2) as $i ({}; . as $acc | ($a[$i] // "") as $k | if $k == "" or ($i + 1) >= ($a | length) then $acc else $acc + {($k): ($a[$i + 1] // "")} end)) as $ex
		| ($base + $ex)
	' "${dir}/extra.nul" > "${out_json}" 2>/dev/null || return 1
	return 0
}

fss4_roles_digests_hex() {
	local jq_bin="$1" sha_bin="$2" kv_file="$3" out_file="$4" canon_f h_kv h_rules h_dns h_acl h_ip6 h_nb
	canon_f="${out_file}.canon"
	fss4_roles_pure_to 'compute_digests(.)' "${kv_file}" "${canon_f}" || return 1
	# Hash exact canonical strings without newline via jq -j output files.
	"${jq_bin}" -j '.kv' "${canon_f}" > "${out_file}.s_kv"
	"${jq_bin}" -j '.rules' "${canon_f}" > "${out_file}.s_rules"
	"${jq_bin}" -j '.dns' "${canon_f}" > "${out_file}.s_dns"
	"${jq_bin}" -j '.acl' "${canon_f}" > "${out_file}.s_acl"
	"${jq_bin}" -j '.ipv6' "${canon_f}" > "${out_file}.s_ipv6"
	"${jq_bin}" -j '.nodeBlobs' "${canon_f}" > "${out_file}.s_nb"
	h_kv="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_kv")" || return 1
	h_rules="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_rules")" || return 1
	h_dns="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_dns")" || return 1
	h_acl="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_acl")" || return 1
	h_ip6="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_ipv6")" || return 1
	h_nb="$(fss4_sha256_stdin "${sha_bin}" < "${out_file}.s_nb")" || return 1
	rm -f "${out_file}.s_"* 2>/dev/null || true
	"${jq_bin}" -cn --arg kv "${h_kv}" --arg r "${h_rules}" --arg d "${h_dns}" --arg a "${h_acl}" --arg i "${h_ip6}" --arg n "${h_nb}" \
		'{kv:$kv, rules:$r, dns:$d, acl:$a, ipv6:$i, nodeBlobs:$n}' > "${out_file}" 2>/dev/null
}

fss4_roles_build_context() (
	local jq_bin="$1" sha_bin="$2" data_file="$3" work="$4" err_file="$5"
	local meta_path mp kv1 kv2 h1 h2 pa_f dig_f mp_json
	meta_path="$(fss4_metadata_path)"
	if [ -n "${FSS4_KV_FILE:-}" ]; then
		if [ ! -f "${FSS4_KV_FILE}" ] || [ -L "${FSS4_KV_FILE}" ] || [ ! -r "${FSS4_KV_FILE}" ]; then
			fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "kvFile" "repair"
			exit 1
		fi
		kv1="${work}/kv1.json"
		fss4_roles_canon_kv "${jq_bin}" "${FSS4_KV_FILE}" "${kv1}" || { fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "kvFile" "repair"; exit 1; }
		pa_f="${work}/pa.json"
		"${jq_bin}" -n --slurpfile kv "${kv1}" "${FSS4_PHASE_A_JQ}" > "${pa_f}" 2>/dev/null || { fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "snapshot" "preview"; exit 1; }
		mp="$(fss4_roles_load_meta "${meta_path}" "${work}/meta_raw.json" "${jq_bin}")"
		dig_f="${work}/digests.json"
		fss4_roles_digests_hex "${jq_bin}" "${sha_bin}" "${kv1}" "${dig_f}" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
		kv2="${work}/kv2.json"
		fss4_roles_canon_kv "${jq_bin}" "${FSS4_KV_FILE}" "${kv2}" || { fss4_roles_write_fault_obj "${err_file}" "CONFLICT" "kvFile" "preview"; exit 1; }
		h1="$(fss4_sha256_stdin "${sha_bin}" < "${kv1}")" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
		h2="$(fss4_sha256_stdin "${sha_bin}" < "${kv2}")" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
		if [ "${h1}" != "${h2}" ]; then
			fss4_roles_write_fault_obj "${err_file}" "CONFLICT" "epoch" "preview"
			exit 1
		fi
		"${jq_bin}" -n -c --slurpfile kv "${kv1}" --slurpfile pa "${pa_f}" --slurpfile mr "${work}/meta_raw.json" \
			--slurpfile dg "${dig_f}" --slurpfile d "${data_file}" --argjson mp "${mp}" \
			'{kv:$kv[0], pa:$pa[0], metaRaw:$mr[0], metaPresent:($mp == 1), digests:$dg[0],
			  focusLocator:($d[0].focusLocator // null), epoch:$d[0].epoch, snapshotId:$d[0].snapshotId,
			  schema:$pa[0].schema, edition:$d[0].edition, view:$d[0].view}' > "${work}/ctx.json" 2>/dev/null || {
			fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "context" "preview"
			exit 1
		}
		exit 0
	fi

	fss4_roles_collect_extended_kv "${work}/c1" "${jq_bin}" "${work}/kv1.json" || { fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "dbus" "preview"; exit 1; }
	"${jq_bin}" -n -c --slurpfile d "${data_file}" \
		'{v:1, method:"snapshot.read", kind:"request", data:{schema:$d[0].schema, edition:$d[0].edition, view:"saved", snapshotId:$d[0].snapshotId, epoch:$d[0].epoch}}' \
		> "${work}/snap_req.json" 2>/dev/null || { fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "snapshot" "preview"; exit 1; }
	fss4_snapshot_read < "${work}/snap_req.json" > "${work}/snap_out.json" 2>/dev/null || {
		fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "snapshot" "preview"
		exit 1
	}
	if "${jq_bin}" -e '.kind == "error"' "${work}/snap_out.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.data | {code, path, retry, expected, observed}' "${work}/snap_out.json" > "${err_file}" 2>/dev/null || true
		exit 1
	fi
	pa_f="${work}/pa.json"
	"${jq_bin}" -n --slurpfile kv "${work}/kv1.json" "${FSS4_PHASE_A_JQ}" > "${pa_f}" 2>/dev/null || { fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "snapshot" "preview"; exit 1; }
	mp="$(fss4_roles_load_meta "${meta_path}" "${work}/meta_raw.json" "${jq_bin}")"
	dig_f="${work}/digests.json"
	fss4_roles_digests_hex "${jq_bin}" "${sha_bin}" "${work}/kv1.json" "${dig_f}" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
	fss4_roles_collect_extended_kv "${work}/c2" "${jq_bin}" "${work}/kv2.json" || { fss4_roles_write_fault_obj "${err_file}" "CONFLICT" "storage" "preview"; exit 1; }
	h1="$(fss4_sha256_stdin "${sha_bin}" < "${work}/kv1.json")" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
	h2="$(fss4_sha256_stdin "${sha_bin}" < "${work}/kv2.json")" || { fss4_roles_write_fault_obj "${err_file}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; exit 1; }
	if [ "${h1}" != "${h2}" ]; then
		fss4_roles_write_fault_obj "${err_file}" "CONFLICT" "epoch" "preview"
		exit 1
	fi
	"${jq_bin}" -n -c --slurpfile kv "${work}/kv1.json" --slurpfile pa "${pa_f}" --slurpfile mr "${work}/meta_raw.json" \
		--slurpfile dg "${dig_f}" --slurpfile d "${data_file}" --argjson mp "${mp}" \
		'{kv:$kv[0], pa:$pa[0], metaRaw:$mr[0], metaPresent:($mp == 1), digests:$dg[0],
		  focusLocator:($d[0].focusLocator // null), epoch:$d[0].epoch, snapshotId:$d[0].snapshotId,
		  schema:$pa[0].schema, edition:$d[0].edition, view:$d[0].view}' > "${work}/ctx.json" 2>/dev/null || {
		fss4_roles_write_fault_obj "${err_file}" "STORAGE_READ_ERROR" "context" "preview"
		exit 1
	}
	exit 0
)

fss4_roles_prep() {
	# Args: method data_out_dir -> populates dir/req.raw, dir/data.json; returns 0 or emits fault to stdout.
	local method="$1" work="$2" jq_bin sha_bin raw dup_json
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_roles_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 1; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_roles_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; return 1; }
	FSS4_ROLES_JQ="${jq_bin}"
	cat > "${work}/req.raw" 2>/dev/null || { fss4_roles_fault "${method}" "INVALID_REQUEST" "request" "preview"; return 1; }
	dup_json="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null || printf 'true')"
	case "${dup_json}" in true|false) ;; *) dup_json="true" ;; esac
	"${jq_bin}" -s --argjson dupKeys "${dup_json}" --arg method "${method}" "${FSS4_ROLES_VALIDATE_JQ}" "${work}/req.raw" > "${work}/validated.json" 2>/dev/null || {
		fss4_roles_fault "${method}" "INVALID_REQUEST" "request" "preview"
		return 1
	}
	if ! "${jq_bin}" -e 'has("__ok")' "${work}/validated.json" >/dev/null 2>&1; then
		"${jq_bin}" -cn --arg m "${method}" --slurpfile f "${work}/validated.json" \
			'{v:1, method:$m, kind:"error", data:($f[0] | . + {writes:0, requestId:null})}' 2>/dev/null
		return 1
	fi
	"${jq_bin}" -c '.__ok' "${work}/validated.json" > "${work}/data.json" 2>/dev/null || {
		fss4_roles_fault "${method}" "INVALID_REQUEST" "request" "preview"
		return 1
	}
	return 0
}

fss4_roles_read() (
	umask 077
	local method="roles.read" work jq_bin sha_bin
	work="$(fss4_mktemp_dir "fss4-roles")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	if ! fss4_roles_build_context "${jq_bin}" "${sha_bin}" "${work}/data.json" "${work}" "${work}/err.json"; then
		fss4_roles_emit_err_obj "${method}" "${work}/err.json" "${jq_bin}"
		return 0
	fi
	if ! fss4_roles_pure_to 'role_model(.)' "${work}/ctx.json" "${work}/out.json"; then
		fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "model" "preview"
		return 0
	fi
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

fss4_roles_resolve() (
	umask 077
	local method="roles.resolve" work jq_bin sha_bin
	work="$(fss4_mktemp_dir "fss4-roles")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	if ! fss4_roles_build_context "${jq_bin}" "${sha_bin}" "${work}/data.json" "${work}" "${work}/err.json"; then
		fss4_roles_emit_err_obj "${method}" "${work}/err.json" "${jq_bin}"
		return 0
	fi
	fss4_roles_pure_to 'role_model(.)' "${work}/ctx.json" "${work}/model.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "model" "preview"; return 0; }
	"${jq_bin}" -n -c --slurpfile m "${work}/model.json" --slurpfile d "${work}/data.json" '{model:$m[0], target:$d[0].target}' > "${work}/rin.json"
	fss4_roles_pure_to 'resolve_against_system' "${work}/rin.json" "${work}/out.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "resolve" "preview"; return 0; }
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

fss4_roles_migration_preview() (
	umask 077
	local method="roles.migration.preview" work jq_bin sha_bin pd
	work="$(fss4_mktemp_dir "fss4-roles")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	if ! fss4_roles_build_context "${jq_bin}" "${sha_bin}" "${work}/data.json" "${work}" "${work}/err.json"; then
		fss4_roles_emit_err_obj "${method}" "${work}/err.json" "${jq_bin}"
		return 0
	fi
	fss4_roles_pure_to 'role_model(.)' "${work}/ctx.json" "${work}/model.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "model" "preview"; return 0; }
	"${jq_bin}" -n -c --slurpfile m "${work}/model.json" --slurpfile d "${work}/data.json" '{model:$m[0], selections:($d[0].selections // {})}' > "${work}/pvin.json"
	fss4_roles_pure_to 'migration_preview' "${work}/pvin.json" "${work}/pv_pure.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "preview" "preview"; return 0; }
	"${jq_bin}" -cS '.' "${work}/pv_pure.json" > "${work}/pv_canon.json" 2>/dev/null || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "preview" "preview"; return 0; }
	pd="$(fss4_sha256_stdin "${sha_bin}" < "${work}/pv_canon.json")" || { fss4_roles_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; return 0; }
	"${jq_bin}" -c --arg pd "${pd}" '. + {planDigest:$pd, planId:("MP" + $pd), businessPayload:null}' "${work}/pv_pure.json" > "${work}/out.json" 2>/dev/null || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "preview" "preview"; return 0; }
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

fss4_roles_migration_confirm() (
	umask 077
	local method="roles.migration.confirm" work jq_bin sha_bin pd dir rec_job mpd bind_rc
	work="$(fss4_mktemp_dir "fss4-roles")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	dir="$(fss4_roles_install_root_ok)" || {
		fss4_roles_fault "${method}" "RECOVERY_UNAVAILABLE" "installDir" "repair"
		return 0
	}
	rec_job="$("${jq_bin}" -r '.recoveryJobId' "${work}/data.json")"
	if ! fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${rec_job}"; then
		fss4_roles_fault "${method}" "NO_SNAPSHOT" "recoveryJobId" "repair"
		return 0
	fi
	if ! fss4_roles_build_context "${jq_bin}" "${sha_bin}" "${work}/data.json" "${work}" "${work}/err.json"; then
		fss4_roles_emit_err_obj "${method}" "${work}/err.json" "${jq_bin}"
		return 0
	fi
	"${jq_bin}" -c '.kv' "${work}/ctx.json" > "${work}/ctx_kv.json"
	bind_rc=0
	fss4_roles_recovery_matches_store "${jq_bin}" "${sha_bin}" "${dir}" "${rec_job}" "${work}/ctx_kv.json" || bind_rc=$?
	if [ "${bind_rc}" = "2" ]; then
		fss4_roles_fault "${method}" "NO_SNAPSHOT" "recovery" "repair"
		return 0
	elif [ "${bind_rc}" != "0" ]; then
		fss4_roles_fault "${method}" "CONFLICT" "recovery" "preview"
		return 0
	fi
	if [ "$("${jq_bin}" -r '.savedRevision' "${dir}/recovery/${rec_job}/manifest.json")" != "$("${jq_bin}" -r '.epoch.savedRevision' "${work}/data.json")" ]; then
		fss4_roles_fault "${method}" "CONFLICT" "recovery" "preview"
		return 0
	fi
	fss4_roles_pure_to 'role_model(.)' "${work}/ctx.json" "${work}/model.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "model" "preview"; return 0; }
	"${jq_bin}" -n -c --slurpfile m "${work}/model.json" --slurpfile d "${work}/data.json" '{model:$m[0], selections:($d[0].selections // {})}' > "${work}/pvin.json"
	fss4_roles_pure_to 'migration_preview' "${work}/pvin.json" "${work}/pv_pure.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "preview" "preview"; return 0; }
	"${jq_bin}" -cS '.' "${work}/pv_pure.json" > "${work}/pv_canon.json" 2>/dev/null || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "preview" "preview"; return 0; }
	pd="$(fss4_sha256_stdin "${sha_bin}" < "${work}/pv_canon.json")" || { fss4_roles_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair"; return 0; }
	if [ "${pd}" != "$("${jq_bin}" -r '.planDigest' "${work}/data.json")" ]; then
		fss4_roles_fault "${method}" "CONFLICT" "planDigest" "preview"
		return 0
	fi
	if ! "${jq_bin}" -e '.migrationState == "ready_to_confirm" and (.confirmBlockers | length) == 0' "${work}/pv_pure.json" >/dev/null 2>&1; then
		if "${jq_bin}" -e 'any(.rows[]?; .invalidNodeMode7 == true)' "${work}/pv_pure.json" >/dev/null 2>&1; then
			fss4_roles_fault "${method}" "INVALID_NODE_MODE" "selections" "repair"
		else
			fss4_roles_fault "${method}" "CHOICE_REQUIRED" "selections" "repair"
		fi
		return 0
	fi
	"${jq_bin}" -n -c --slurpfile kv "${work}/ctx.json" --slurpfile m "${work}/model.json" --slurpfile pv "${work}/pv_pure.json" --slurpfile d "${work}/data.json" \
		'{kv:$kv[0].kv, model:$m[0], preview:$pv[0], selections:($d[0].selections // {})}' > "${work}/cfin.json"
	fss4_roles_pure_to 'confirm_payload' "${work}/cfin.json" "${work}/cfout.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "payload" "repair"; return 0; }
	if ! "${jq_bin}" -e '.ready == true and .businessPayload.preservedVerified == true' "${work}/cfout.json" >/dev/null 2>&1; then
		fss4_roles_fault "${method}" "SCOPE_VIOLATION" "payload" "repair"
		return 0
	fi
	mpd="$(fss4_roles_file_sha "${sha_bin}" "${dir}/recovery/${rec_job}/manifest.json")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "recovery" "repair"; return 0; }
	"${jq_bin}" -n -c --arg pd "${pd}" --arg mpd "${mpd}" --slurpfile mf "${dir}/recovery/${rec_job}/manifest.json" --slurpfile cf "${work}/cfout.json" \
		'($mf[0]) as $m | {confirmed:true, semanticConfirmed:true, persisted:false, writes:0, businessWrites:0,
		  planDigest:$pd, planId:("MP" + $pd), scope:"roles.plan",
		  recovery:{jobId:$m.jobId, verified:true, digest:$mpd, storageDigest:$m.storageDigest, savedRevision:$m.savedRevision}, payload:$cf[0].businessPayload}' > "${work}/out.json"
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

fss4_roles_edition() (
	umask 077
	local method="roles.edition" work jq_bin sha_bin
	work="$(fss4_mktemp_dir "fss4-roles")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	"${jq_bin}" -n -c --slurpfile d "${work}/data.json" \
		'{v:1, method:"refs.plan", kind:"request", data:{snapshotId:$d[0].snapshotId, epoch:$d[0].epoch, op:"edition.change",
		  subjects:[], candidateId:null, nextEdition:$d[0].nextEdition, draftRefs:($d[0].draftRefs // [])}}' > "${work}/refs_req.json" 2>/dev/null || {
		fss4_roles_fault "${method}" "INVALID_REQUEST" "data" "preview"
		return 0
	}
	printf '{}\n' > "${work}/refs_sim_base.json"
	if [ -n "${FSS4_REFS_SIM_FILE:-}" ] && [ -f "${FSS4_REFS_SIM_FILE}" ] && [ ! -L "${FSS4_REFS_SIM_FILE}" ]; then
		fss4_refs_read_json_obj "${jq_bin}" "${FSS4_REFS_SIM_FILE}" "${work}/refs_sim_base.json" || printf '{}\n' > "${work}/refs_sim_base.json"
	fi
	"${jq_bin}" -n -c --slurpfile b "${work}/refs_sim_base.json" --slurpfile d "${work}/data.json" \
		'($b[0] + {edition:$d[0].edition, quarantineIndex:($d[0].quarantineIndex // ($b[0].quarantineIndex // []))})' > "${work}/refs_sim.json"
	(
		export FSS4_REFS_SIM_FILE="${work}/refs_sim.json"
		export FSS4_REFS_MODEL_OUT="${work}/refs_model.json"
		unset FSS4_MOCK_STORE_FILE
		fss4_refs_plan < "${work}/refs_req.json" > "${work}/refs_out.json" 2>/dev/null
	)
	if [ ! -s "${work}/refs_out.json" ]; then
		fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "refsPlan" "preview"
		return 0
	fi
	if "${jq_bin}" -e '.kind == "error"' "${work}/refs_out.json" >/dev/null 2>&1; then
		"${jq_bin}" -c --arg m "${method}" '{v:1, method:$m, kind:"error", data:.data}' "${work}/refs_out.json"
		return 0
	fi
	if ! fss4_roles_build_context "${jq_bin}" "${sha_bin}" "${work}/data.json" "${work}" "${work}/err.json"; then
		fss4_roles_emit_err_obj "${method}" "${work}/err.json" "${jq_bin}"
		return 0
	fi
	fss4_roles_pure_to 'role_model(.)' "${work}/ctx.json" "${work}/model.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "model" "preview"; return 0; }
	"${jq_bin}" -n -c --slurpfile m "${work}/model.json" --slurpfile rp "${work}/refs_out.json" --slurpfile d "${work}/data.json" \
		'{model:$m[0], refsPlan:$rp[0].data, nextEdition:$d[0].nextEdition, quarantineIndex:($d[0].quarantineIndex // [])}' > "${work}/ed_in.json"
	fss4_roles_pure_to 'edition_summary' "${work}/ed_in.json" "${work}/out.json" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "editionSummary" "preview"; return 0; }
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

fss4_roles_install_root_ok() {
	local d="${FSS4_INSTALL_DIR:-}" real_d tmp_root mode
	[ -n "${d}" ] && [ -d "${d}" ] && [ ! -L "${d}" ] || return 1
	if fss4_path_has_symlink "${d}"; then return 1; fi
	real_d="$(cd "${d}" 2>/dev/null && pwd -P)" || return 1
	tmp_root="$(cd "${TMPDIR:-/tmp}" 2>/dev/null && pwd -P)" || return 1
	[ -n "${real_d}" ] && [ -n "${tmp_root}" ] && [ "${real_d}" != "${tmp_root}" ] || return 1
	case "${real_d}" in
	"${tmp_root}"/*) ;;
	*) return 1 ;;
	esac
	mode="$(fss4_stat_mode "${real_d}" 2>/dev/null || true)"
	[ "${mode}" = "700" ] || return 1
	printf '%s\n' "${real_d}"
}

fss4_roles_file_sha() {
	local sha_bin="$1" f="$2"
	[ -n "${f}" ] && [ -f "${f}" ] && [ ! -L "${f}" ] || return 1
	fss4_sha256_stdin "${sha_bin}" < "${f}"
}

fss4_roles_file_bytes() {
	fss4_stat_size "$1"
}

fss4_roles_kv_saved_revision() {
	local jq_bin="$1" kv_file="$2"
	"${jq_bin}" -r '(.fss4_saved_revision // "") as $s | ($s | tostring) as $t | if ($t | test("^[0-9]{1,15}$")) then ($t | tonumber) else 0 end' "${kv_file}" 2>/dev/null
}

fss4_roles_kv_storage_digest() {
	local jq_bin="$1" sha_bin="$2" kv_file="$3" prog out
	prog="$(printf '%s\ncompute_digests(.) | .kv\n' "${FSS4_ROLES_PURE_JQ}")" || return 1
	out="$("${jq_bin}" -j "${prog}" "${kv_file}" 2>/dev/null | fss4_sha256_stdin "${sha_bin}")" || return 1
	[ "${#out}" -eq 64 ] || return 1
	printf '%s\n' "${out}"
}

fss4_roles_verify_recovery() {
	local jq_bin="$1" sha_bin="$2" dir="$3" job_id="$4"
	local rdir mf mp exp_kv h_kv b_kv exp_kb exp_m h_m b_m exp_mb
	fss4_roles_is_id "${job_id}" || return 1
	rdir="${dir}/recovery/${job_id}"
	[ -d "${rdir}" ] && [ ! -L "${rdir}" ] || return 1
	mf="${rdir}/manifest.json"
	[ -f "${mf}" ] && [ ! -L "${mf}" ] || return 1
	"${jq_bin}" -e --arg j "${job_id}" '
		.jobId == $j and .verified == true and (.kvSha256 | type) == "string" and (.kvBytes | type) == "number"
		and (.storageDigest | type) == "string" and ((.storageDigest | test("^[0-9a-f]{64}$")))
		and (.savedRevision | type) == "number" and ((.savedRevision | floor) == .savedRevision) and (.savedRevision >= 0)
		and (.metaPresent | type) == "boolean"
		and (if .metaPresent then ((.metaSha256 | type) == "string" and (.metaBytes | type) == "number") else true end)
	' "${mf}" >/dev/null 2>&1 || return 1
	exp_kv="$("${jq_bin}" -r '.kvSha256' "${mf}")"
	exp_kb="$("${jq_bin}" -r '.kvBytes' "${mf}")"
	h_kv="$(fss4_roles_file_sha "${sha_bin}" "${rdir}/kv.raw")" || return 1
	b_kv="$(fss4_stat_size "${rdir}/kv.raw")" || return 1
	[ "${h_kv}" = "${exp_kv}" ] && [ "${b_kv}" = "${exp_kb}" ] || return 1
	mp="$("${jq_bin}" -r '.metaPresent' "${mf}")"
	if [ "${mp}" = "true" ]; then
		exp_m="$("${jq_bin}" -r '.metaSha256' "${mf}")"
		exp_mb="$("${jq_bin}" -r '.metaBytes' "${mf}")"
		h_m="$(fss4_roles_file_sha "${sha_bin}" "${rdir}/meta.raw")" || return 1
		b_m="$(fss4_stat_size "${rdir}/meta.raw")" || return 1
		[ "${h_m}" = "${exp_m}" ] && [ "${b_m}" = "${exp_mb}" ] || return 1
	fi
	return 0
}

# Returns 0 when recovery self-verifies and is bound to current kv_file digest/savedRevision;
# returns 2 for invalid/missing self-verifying recovery, 1 for storage digest/revision mismatch.
fss4_roles_recovery_matches_store() {
	local jq_bin="$1" sha_bin="$2" dir="$3" job_id="$4" kv_file="$5"
	local mf m_sd m_sr c_sd c_sr
	if ! fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}"; then
		return 2
	fi
	mf="${dir}/recovery/${job_id}/manifest.json"
	m_sd="$("${jq_bin}" -r '.storageDigest' "${mf}")"
	m_sr="$("${jq_bin}" -r '.savedRevision' "${mf}")"
	c_sd="$(fss4_roles_kv_storage_digest "${jq_bin}" "${sha_bin}" "${kv_file}")" || return 2
	c_sr="$(fss4_roles_kv_saved_revision "${jq_bin}" "${kv_file}")" || return 2
	[ -n "${c_sd}" ] || return 2
	if [ "${m_sd}" != "${c_sd}" ] || [ "${m_sr}" != "${c_sr}" ]; then
		return 1
	fi
	return 0
}

fss4_roles_status_patch() {
	local jq_bin="$1" sf="$2" prog="$3"
	"${jq_bin}" -c "${prog}" "${sf}" 2>/dev/null | fss4_roles_atomic_json "${jq_bin}" "${sf}"
}

fss4_roles_step() {
	local jq_bin="$1" sf="$2" st="$3" rs="$4"
	"${jq_bin}" -c --arg st "${st}" --arg rs "${rs}" \
		'.steps = ((.steps // []) + [{seq:((.steps // [] | length) + 1), stage:$st, result:$rs}])' "${sf}" 2>/dev/null \
		| fss4_roles_atomic_json "${jq_bin}" "${sf}"
}

fss4_roles_restore_from_capture() {
	local jq_bin="$1" sha_bin="$2" dir="$3" job_dir="$4"
	local cap_kv cap_meta_present cur h_meta
	[ -f "${job_dir}/capture/manifest.json" ] || return 1
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && { [ "${FSS4_ROLES_INJECT:-}" = "fail_restore" ] || [ "${FSS4_ROLES_INJECT:-}" = "fail_after_publish_and_restore" ]; }; then return 1; fi
	cap_kv="$("${jq_bin}" -r '.kvSha256' "${job_dir}/capture/manifest.json" 2>/dev/null)" || return 1
	cap_meta_present="$("${jq_bin}" -r '.metaPresent' "${job_dir}/capture/manifest.json" 2>/dev/null)" || return 1
	if [ -f "${dir}/kv.json" ] && [ ! -L "${dir}/kv.json" ]; then
		cur="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
		if [ "${cur}" != "${cap_kv}" ]; then
			fss4_roles_atomic_copy "${job_dir}/capture/kv.raw" "${dir}/kv.json" || return 1
		fi
	else
		fss4_roles_atomic_copy "${job_dir}/capture/kv.raw" "${dir}/kv.json" || return 1
	fi
	if [ "${cap_meta_present}" = "true" ]; then
		fss4_roles_atomic_copy "${job_dir}/capture/meta.raw" "${dir}/metadata-v1.json" || return 1
		h_meta="$(fss4_roles_file_sha "${sha_bin}" "${dir}/metadata-v1.json")" || return 1
		[ "${h_meta}" = "$("${jq_bin}" -r '.metaSha256' "${job_dir}/capture/manifest.json")" ] || return 1
	else
		[ ! -L "${dir}/metadata-v1.json" ] && rm -f "${dir}/metadata-v1.json"
	fi
	cur="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json")" || return 1
	[ "${cur}" = "${cap_kv}" ]
}

fss4_roles_install_emit() {
	local jq_bin="$1" sha_bin="$2" dir="$3" op="$4" sf="$5" job_id="$6" found="$7" out_dir="${8:-}"
	local out_f cur_kv rec_desc_f
	if [ -n "${out_dir}" ]; then out_f="${out_dir}/install_emit.json"; else out_f="${sf}.emit.json"; fi
	rec_desc_f="${out_f}.rec.json"
	printf 'null\n' > "${rec_desc_f}"
	if fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}"; then
		"${jq_bin}" -c '{jobId, verified:true, storageDigest, savedRevision, kvSha256}' "${dir}/recovery/${job_id}/manifest.json" > "${rec_desc_f}" 2>/dev/null || printf 'null\n' > "${rec_desc_f}"
	fi
	if [ -f "${dir}/kv.json" ] && [ ! -L "${dir}/kv.json" ]; then
		cur_kv="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
	else
		cur_kv=""
	fi
	"${jq_bin}" -n -c --slurpfile s "${sf}" --slurpfile rc "${rec_desc_f}" --arg jid "${job_id}" --arg op "${op}" --arg ckv "${cur_kv}" --argjson fnd "${found}" \
		'($s[0]) as $x | ($x.kvDigest // "") as $okv
		| {jobId:$jid, op:$op, found:$fnd, state:($x.state // "not_found"),
		   ok:($x.state == "published" or $x.state == "rolled_back"),
		   code:(if $x.state == "paused_before_publish" then "PAUSED_BEFORE_PUBLISH" elif $x.state == "failed" then ($x.errorCode // "INSTALL_FAILED") else null end),
		   failedStage:($x.failedStage // null),
		   active:(if $x.state == "published" then "new" elif $x.state == "protected" then "protected" else "old" end),
		   rollback:($x.rollback // "not_required"),
		   steps:($x.steps // []),
		   stages:([ ($x.steps // [])[]? | select(.result == "ok") | .stage | select(. as $g | (["capture","verify","stage","compare","publish"] | index($g)) != null) ]),
		   publishCount:($x.publishCount // 0), publishTotal:($x.publishTotal // 0), captureRuns:($x.captureRuns // 0), attempt:($x.attempt // 0),
		   resumed:($x.resumed // false), alreadyPublished:($x.alreadyPublished // false),
		   recoveryVerified:($x.recoveryVerified // false), recovery:$rc[0],
		   kvPreserved:($okv != "" and $ckv == $okv),
		   partialVisible:false, jobs:0, businessWrites:0, kvWrites:0, writes:0,
		   kvDigest:(if $ckv == "" then null else $ckv end),
		   mismatchFields:($x.mismatchFields // [])}' > "${out_f}" 2>/dev/null
	fss4_roles_emit_resp "roles.install" "${out_f}" "${jq_bin}"
	rm -f "${rec_desc_f}" 2>/dev/null || true
}

fss4_roles_fail_stage() {
	local jq_bin="$1" sha_bin="$2" dir="$3" sf="$4" job_id="$5" stage="$6" code="$7" mm_file="$8" rb_mode="$9" out_dir="${10:-}"
	local rb_eff="${rb_mode}" st_eff="failed" mm_json="[]" tmp_mm
	if [ "${stage}" = "publish" ] && [ -d "${dir}/jobs/${job_id}" ]; then
		if fss4_roles_restore_from_capture "${jq_bin}" "${sha_bin}" "${dir}" "${dir}/jobs/${job_id}" >/dev/null 2>&1; then
			rb_eff="verified"; st_eff="failed"
		else
			rb_eff="failed"; st_eff="protected"
		fi
	fi
	tmp_mm="${sf}.mm.tmp"
	if [ -n "${mm_file}" ] && [ -f "${mm_file}" ]; then
		"${jq_bin}" -c '[.[]? | tostring]' "${mm_file}" > "${tmp_mm}" 2>/dev/null || printf '[]\n' > "${tmp_mm}"
	else
		printf '[]\n' > "${tmp_mm}"
	fi
	"${jq_bin}" -c --arg st "${stage}" --arg code "${code}" --arg rb "${rb_eff}" --arg ste "${st_eff}" --slurpfile mm "${tmp_mm}" '
		.state = $ste | .failedStage = $st | .errorCode = $code | .rollback = $rb | .partialVisible = false
		| .publishCount = (if $ste == "failed" then 0 else .publishCount end)
		| .mismatchFields = ($mm[0] // [])' "${sf}" 2>/dev/null \
		| fss4_roles_atomic_json "${jq_bin}" "${sf}"
	rm -f "${tmp_mm}" 2>/dev/null || true
	fss4_roles_step "${jq_bin}" "${sf}" "${stage}" "failed" >/dev/null 2>&1 || true
	fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "run" "${sf}" "${job_id}" "true" "${out_dir}"
}

fss4_roles_side_metrics() {
	local jq_bin="$1" sha_bin="$2" kv_file="$3" meta_file="$4" mp="$5" tag="$6" work="$7" out_f="$8"
	local ck pa_f dig_f ctx_f mod_f kvsha
	ck="${work}/sm_${tag}_kv.json"
	pa_f="${work}/sm_${tag}_pa.json"
	dig_f="${work}/sm_${tag}_dg.json"
	ctx_f="${work}/sm_${tag}_ctx.json"
	mod_f="${work}/sm_${tag}_mod.json"
	fss4_roles_canon_kv "${jq_bin}" "${kv_file}" "${ck}" || return 1
	"${jq_bin}" -n --slurpfile kv "${ck}" "${FSS4_PHASE_A_JQ}" > "${pa_f}" 2>/dev/null || return 1
	fss4_roles_digests_hex "${jq_bin}" "${sha_bin}" "${ck}" "${dig_f}" || return 1
	kvsha="$(fss4_roles_file_sha "${sha_bin}" "${kv_file}")" || return 1
	"${jq_bin}" -n -c --slurpfile kv "${ck}" --slurpfile pa "${pa_f}" --slurpfile mr "${meta_file}" --slurpfile dg "${dig_f}" \
		--argjson mp "${mp}" \
		'{kv:$kv[0], pa:$pa[0], metaRaw:$mr[0], metaPresent:($mp == 1), digests:$dg[0], focusLocator:null,
		  epoch:{savedRevision:0}, snapshotId:"INSTALL", schema:$pa[0].schema, edition:"full", view:"saved"}' > "${ctx_f}" 2>/dev/null || return 1
	fss4_roles_pure_to 'role_model(.)' "${ctx_f}" "${mod_f}" || return 1
	"${jq_bin}" -n -c --slurpfile pa "${pa_f}" --slurpfile m "${mod_f}" --arg kvsha "${kvsha}" \
		'{pa:$pa[0], model:$m[0], kvSha256:$kvsha}' > "${work}/sm_${tag}_in.json"
	fss4_roles_pure_to 'install_metrics' "${work}/sm_${tag}_in.json" "${out_f}"
}

fss4_roles_corrupt_stage_kv() {
	local jq_bin="$1" inject="$2" kv_file="$3" pa_file="$4" loc tmp_f filt schema
	schema="${5:-2}"
	case "${schema}" in 1|2) ;; *) return 1 ;; esac
	loc="$("${jq_bin}" -r '([.items[] | select(.status == "ok") | select(((.doc.name // "") | tostring) != "") | .locator] + [.items[0].locator] | map(select(. != null)))[0] // 1' "${pa_file}")"
	case "${loc}" in ""|*[!0-9]*) loc="1" ;; esac
	tmp_f="${kv_file}.corr"
	filt=""
	case "${inject}" in
	corrupt_stage_count)
		filt='if ($schema == 2) then del(.["fss_node_" + $l])
		      else with_entries(select(((.key | startswith("ssconf_basic_")) | not) or ((.key | endswith("_" + $l)) | not))) end' ;;
	corrupt_stage_order)
		filt='if ($schema == 2) then
		        (.fss_node_order // "") as $o
		        | ((( $o | split(",")) | reverse) | join(",")) as $rev
		        | .fss_node_order = (if $rev != $o and ($o | length) > 0 then $rev else ($o + ",0") end)
		      else
		        (to_entries | map(if (.key | startswith("ssconf_basic_")) and (.key | endswith("_" + $l)) then .key = ((.key | sub("_" + $l + "$"; "_")) + "999999999") else . end) | from_entries)
		      end' ;;
	corrupt_stage_missing)
		filt='if ($schema == 2) then
		        (["fss_node_" + $l]) as $ks | ($ks[0]) as $k
		        | if (.[$k] != null) then .[$k] = ((.[$k] | @base64d | fromjson | del(.name) | tojson | @base64)) else . end
		      else del(.["ssconf_basic_name_" + $l]) end' ;;
	corrupt_stage_identity)
		filt='if ($schema == 2) then
		        (["fss_node_" + $l]) as $ks | ($ks[0]) as $k
		        | if (.[$k] != null) then .[$k] = ((.[$k] | @base64d | fromjson | .["_identity"] = "altered_identity_x" | tojson | @base64)) else . end
		      else .["ssconf_basic__identity_" + $l] = "altered_identity_x" end' ;;
	corrupt_stage_role)
		filt='.ss_basic_shunt_default_node = (if (.ss_basic_shunt_default_node // "") == "DIRECT" then "REJECT" else "DIRECT" end)' ;;
	corrupt_stage_plan)
		filt='.ss_basic_mode = (if (.ss_basic_mode // "") == "7" then "2" else "7" end)' ;;
	*) return 1 ;;
	esac
	"${jq_bin}" -c --arg l "${loc}" --argjson schema "${schema}" "${filt}" "${kv_file}" > "${tmp_f}" 2>/dev/null || { rm -f "${tmp_f}"; return 1; }
	chmod 600 "${tmp_f}" 2>/dev/null || true
	mv -f "${tmp_f}" "${kv_file}" 2>/dev/null
}

fss4_roles_install() (
	umask 077
	local method="roles.install" work jq_bin sha_bin flock_bin dir job_id op sf job_dir lockd lockf lock_pid inject="" got_lock=0 got_flock=0
	local old_f req_schema cur_kv_sha cur_meta_sha orig_mp orig_msha meta_sha mp_bool att next_att prev_tot
	local rdir kvsha kbytes mbytes exp_schema kv_canon_sha cap_meta_src cand_sha pa_f struct_ok cap_sdig cap_srev rb_mf rb_ok bind_rc
	local res_state

	work="$(fss4_mktemp_dir "fss4-inst")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	lockd=""
	lockf=""
	trap 'if [ "${got_flock:-0}" = "1" ]; then exec 9>&- 2>/dev/null || true; fi; if [ "${got_lock:-0}" = "1" ] && [ -n "${lockd}" ]; then rm -f "${lockd}/pid" 2>/dev/null || true; rmdir "${lockd}" 2>/dev/null || true; fi; rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	dir="$(fss4_roles_install_root_ok)" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "installDir" "repair"; return 0; }
	job_id="$("${jq_bin}" -r '.jobId' "${work}/data.json")"
	op="$("${jq_bin}" -r '.op' "${work}/data.json")"
	req_schema="$("${jq_bin}" -r '.schema' "${work}/data.json")"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then inject="${FSS4_ROLES_INJECT:-}"; fi

	job_dir="${dir}/jobs/${job_id}"
	sf="${job_dir}/status.json"
	printf '{}\n' > "${work}/empty.json"
	printf '[]\n' > "${work}/empty_arr.json"

	if [ "${op}" = "query" ]; then
		if [ -f "${sf}" ] && [ ! -L "${sf}" ] && fss4_refs_read_json_obj "${jq_bin}" "${sf}" "${work}/qstatus.json"; then
			fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${work}/qstatus.json" "${job_id}" "true" "${work}"
		else
			cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" 2>/dev/null || true)"
			"${jq_bin}" -n --arg ck "${cur_kv_sha}" '{state:"not_found", steps:[], kvDigest:$ck, recoveryVerified:false}' | fss4_roles_atomic_json "${jq_bin}" "${work}/qstatus.json"
			fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${work}/qstatus.json" "${job_id}" "false" "${work}"
		fi
		return 0
	fi

	# Protect BOTH op=run AND op=rollback under the same exclusive install lock.
	if [ "${FSS4_FLOCK_BIN+x}" = "x" ]; then
		if [ -n "${FSS4_FLOCK_BIN}" ] && [ -x "${FSS4_FLOCK_BIN}" ]; then
			flock_bin="${FSS4_FLOCK_BIN}"
		else
			flock_bin=""
		fi
	else
		flock_bin="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	if [ -n "${flock_bin}" ] && [ -x "${flock_bin}" ]; then
		lockf="${dir}/.install.lock"
		if [ -L "${lockf}" ] || [ -d "${lockf}" ]; then
			fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "installLock" "repair"
			return 0
		fi
		exec 9>>"${lockf}" 2>/dev/null || {
			fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "installLock" "repair"
			return 0
		}
		chmod 600 "${lockf}" 2>/dev/null || true
		if ! "${flock_bin}" -n 9 >/dev/null 2>&1; then
			exec 9>&- 2>/dev/null || true
			fss4_roles_fault "${method}" "BUSY" "install" "query"
			return 0
		fi
		got_flock=1
	else
		lockd="${dir}/.install.lock.d"
		if ! mkdir "${lockd}" 2>/dev/null; then
			lock_pid=""
			if [ -f "${lockd}/pid" ] && [ ! -L "${lockd}/pid" ]; then
				lock_pid="$(cat "${lockd}/pid" 2>/dev/null | tr -dc '0-9')"
			fi
			if [ -n "${lock_pid}" ] && ! kill -0 "${lock_pid}" 2>/dev/null; then
				rm -f "${lockd}/pid" 2>/dev/null || true
				rmdir "${lockd}" 2>/dev/null || true
				if ! mkdir "${lockd}" 2>/dev/null; then
					fss4_roles_fault "${method}" "BUSY" "install" "query"
					return 0
				fi
			else
				fss4_roles_fault "${method}" "BUSY" "install" "query"
				return 0
			fi
		fi
		chmod 700 "${lockd}" 2>/dev/null || true
		got_lock=1
		printf '%s\n' "$$" > "${lockd}/pid" 2>/dev/null || true
		chmod 600 "${lockd}/pid" 2>/dev/null || true
	fi

	if [ "${op}" = "rollback" ]; then
		cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" 2>/dev/null || true)"
		if ! fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}"; then
			"${jq_bin}" -n --arg ck "${cur_kv_sha}" '{state:"failed", errorCode:"NO_SNAPSHOT", failedStage:"rollback", rollback:"not_required", steps:[], kvDigest:$ck, recoveryVerified:false, mismatchFields:[]}' \
				| fss4_roles_atomic_json "${jq_bin}" "${work}/rstatus.json"
			fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${work}/rstatus.json" "${job_id}" "true" "${work}"
			return 0
		fi
		rdir="${dir}/recovery/${job_id}"
		if ! fss4_roles_atomic_copy "${rdir}/kv.raw" "${dir}/kv.json"; then
			fss4_roles_fault "${method}" "ROLLBACK_FAILED" "kv.json" "repair"
			return 0
		fi
		orig_mp="$("${jq_bin}" -r '.metaPresent' "${rdir}/manifest.json")"
		if [ "${orig_mp}" = "true" ]; then
			fss4_roles_atomic_copy "${rdir}/meta.raw" "${dir}/metadata-v1.json" || {
				fss4_roles_fault "${method}" "ROLLBACK_FAILED" "metadata" "repair"
				return 0
			}
		else
			[ ! -L "${dir}/metadata-v1.json" ] && rm -f "${dir}/metadata-v1.json"
		fi
		if [ -d "${job_dir}" ] && [ -f "${sf}" ]; then
			fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "rolled_back" | .errorCode = null | .failedStage = null | .rollback = "verified"' || true
		fi
		rb_mf="${rdir}/manifest.json"
		rb_ok=1
		[ "$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)" = "$("${jq_bin}" -r '.kvSha256' "${rb_mf}")" ] || rb_ok=0
		fss4_roles_recovery_matches_store "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}" "${dir}/kv.json" >/dev/null 2>&1 || rb_ok=0
		if [ "${rb_ok}" != "1" ]; then
			fss4_roles_fault "${method}" "ROLLBACK_VERIFY_FAILED" "kv.json" "repair"
			return 0
		fi
		kvsha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
		"${jq_bin}" -n --arg ck "${kvsha}" --arg rj "${job_id}" \
			'{jobId:$rj, structureVersion:1, state:"rolled_back", kvDigest:$ck}' | fss4_roles_atomic_json "${jq_bin}" "${dir}/active.json"
		if [ -f "${sf}" ] && [ ! -L "${sf}" ] && fss4_refs_read_json_obj "${jq_bin}" "${sf}" "${work}/oldr.json"; then
			"${jq_bin}" -c '.steps = ((.steps // []) + [{seq:((.steps // [] | length) + 1), stage:"rollback", result:"ok"}]) | .state = "rolled_back" | .errorCode = null | .failedStage = null | .rollback = "verified" | .recoveryVerified = true | .kvDigest = (.kvDigest // "")' "${work}/oldr.json" \
				| fss4_roles_atomic_json "${jq_bin}" "${work}/rstatus.json"
			"${jq_bin}" -c --arg ck "${kvsha}" '.kvDigest = $ck' "${work}/rstatus.json" | fss4_roles_atomic_json "${jq_bin}" "${work}/rstatus.json"
		else
			"${jq_bin}" -n --arg ck "${kvsha}" '{state:"rolled_back", steps:[{seq:1, stage:"rollback", result:"ok"}], kvDigest:$ck, recoveryVerified:true, rollback:"verified"}' \
				| fss4_roles_atomic_json "${jq_bin}" "${work}/rstatus.json"
		fi
		fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${work}/rstatus.json" "${job_id}" "true" "${work}"
		return 0
	fi

	if [ ! -f "${dir}/kv.json" ] || [ -L "${dir}/kv.json" ] || ! "${jq_bin}" -e 'type == "object" and all(.[]; type == "string")' "${dir}/kv.json" >/dev/null 2>&1; then
		fss4_roles_fault "${method}" "INVALID_INPUT" "kv.json" "repair"
		return 0
	fi

	mkdir -p "${dir}/jobs" "${job_dir}" "${dir}/recovery" 2>/dev/null || {
		fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "jobDir" "repair"
		return 0
	}
	chmod 700 "${dir}/jobs" "${job_dir}" "${dir}/recovery" 2>/dev/null || true
	[ ! -L "${job_dir}" ] || { fss4_roles_fault "${method}" "INVALID_INPUT" "jobDir" "repair"; return 0; }

	if [ -f "${sf}" ] && [ ! -L "${sf}" ] && fss4_refs_read_json_obj "${jq_bin}" "${sf}" "${work}/old_status.json"; then
		:
	else
		printf '{"state":"new","publishTotal":0,"attempt":0,"steps":[],"captureRuns":0}\n' > "${work}/old_status.json"
	fi

	# Already published: idempotent query-like return with zero storage writes.
	if "${jq_bin}" -e '.state == "published"' "${work}/old_status.json" >/dev/null 2>&1; then
		cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
		orig_msha="$("${jq_bin}" -r '.metaDigest // ""' "${work}/old_status.json")"
		cur_meta_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/metadata-v1.json" 2>/dev/null || true)"
		if [ "${cur_kv_sha}" = "$("${jq_bin}" -r '.kvDigest // ""' "${work}/old_status.json")" ] && [ "${cur_meta_sha}" = "${orig_msha}" ]; then
			"${jq_bin}" -c '.alreadyPublished = true' "${work}/old_status.json" | fss4_roles_atomic_json "${jq_bin}" "${work}/qstatus.json"
			fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${work}/qstatus.json" "${job_id}" "true" "${work}"
			return 0
		fi
		fss4_roles_fault "${method}" "CONFLICT" "kv.json" "preview"
		return 0
	fi

	res_state="$("${jq_bin}" -r '.state // "new"' "${work}/old_status.json")"
	if [ "${res_state}" = "staged" ] || [ "${res_state}" = "compared" ] || [ "${res_state}" = "paused_before_publish" ]; then
		# Resume from verified checkpoint without repeating capture/verify.
		cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
		cur_meta_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/metadata-v1.json" 2>/dev/null || true)"
		orig_msha="$("${jq_bin}" -r '.origMetaSha // ""' "${work}/old_status.json")"
		orig_mp="$("${jq_bin}" -r '.origMetaPresent // false' "${work}/old_status.json")"
		fss4_roles_recovery_matches_store "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}" "${dir}/kv.json" >/dev/null 2>&1 || {
			fss4_roles_fault "${method}" "CONFLICT" "recovery" "preview"
			return 0
		}
		if ! fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}" \
			|| [ "${cur_kv_sha}" != "$("${jq_bin}" -r '.kvDigest' "${work}/old_status.json")" ] \
			|| [ "${cur_meta_sha}" != "${orig_msha}" ] \
			|| [ "$(if [ -f "${dir}/metadata-v1.json" ]; then printf true; else printf false; fi)" != "${orig_mp}" ]; then
			fss4_roles_fault "${method}" "CONFLICT" "storage" "preview"
			return 0
		fi
		"${jq_bin}" -c '
			([range(0; (.steps | length)) as $i | select(.steps[$i].stage == "verify" and .steps[$i].result == "ok") | $i][0] // -1) as $vi
			| .steps = (if $vi >= 0 then .steps[:( $vi + 1 )] else .steps end)
			| .resumed = true | .state = "verified" | .failedStage = null | .errorCode = null' "${work}/old_status.json" \
			| fss4_roles_atomic_json "${jq_bin}" "${sf}" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "checkpoint" "repair"; return 0; }
	else
		# Fresh attempt: capture -> verify.
		next_att=$(( $("${jq_bin}" -r '.attempt // 0' "${work}/old_status.json") + 1 ))
		prev_tot="$("${jq_bin}" -r '.publishTotal // 0' "${work}/old_status.json")"
		rm -rf "${job_dir}/stage" "${dir}/recovery/${job_id}"
		rm -rf "${job_dir}/capture"
		mkdir -p "${job_dir}/capture" && chmod 700 "${job_dir}/capture" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "captureDir" "repair"; return 0; }

		"${jq_bin}" -n --arg jid "${job_id}" --argjson att "${next_att}" --argjson ptot "${prev_tot}" \
			'{jobId:$jid, attempt:$att, state:"new", publishCount:0, publishTotal:$ptot, steps:[], errorCode:null, failedStage:null, rollback:"not_required", recoveryVerified:false, resumed:false, mismatchFields:[], captureRuns:0}' \
			| fss4_roles_atomic_json "${jq_bin}" "${sf}" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }

		if [ -L "${dir}/metadata-v1.json" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "UNSAFE_METADATA_PATH" "" "not_required" "${work}"
			return 0
		fi
		mp_bool="false"
		if [ -f "${dir}/metadata-v1.json" ]; then mp_bool="true"; fi
		fss4_roles_atomic_copy "${dir}/kv.json" "${job_dir}/capture/kv.raw" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_READ_FAILED" "" "not_required" "${work}"; return 0; }
		printf '{}\n' > "${work}/meta_valid_obj.json"
		if [ "${mp_bool}" = "true" ]; then
			fss4_roles_atomic_copy "${dir}/metadata-v1.json" "${job_dir}/capture/meta.raw" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_READ_FAILED" "" "not_required" "${work}"; return 0; }
			fss4_refs_read_json_obj "${jq_bin}" "${job_dir}/capture/meta.raw" "${work}/meta_valid_obj.json" || printf '{}\n' > "${work}/meta_valid_obj.json"
		fi
		fss4_roles_atomic_copy "${work}/meta_valid_obj.json" "${job_dir}/capture/meta_valid_obj.json" || true
		kvsha="$(fss4_roles_file_sha "${sha_bin}" "${job_dir}/capture/kv.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_HASH_FAILED" "" "not_required" "${work}"; return 0; }
		kbytes="$(fss4_stat_size "${job_dir}/capture/kv.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_SIZE_FAILED" "" "not_required" "${work}"; return 0; }
		mbytes="0"
		meta_sha=""
		if [ "${mp_bool}" = "true" ]; then
			meta_sha="$(fss4_roles_file_sha "${sha_bin}" "${job_dir}/capture/meta.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_HASH_FAILED" "" "not_required" "${work}"; return 0; }
			mbytes="$(fss4_stat_size "${job_dir}/capture/meta.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_SIZE_FAILED" "" "not_required" "${work}"; return 0; }
		fi
		exp_schema="$("${jq_bin}" -r '(.fss_data_schema // "")' "${dir}/kv.json")"
		case "${exp_schema}" in
		2) exp_schema=2 ;;
		""|1) exp_schema=1 ;;
		*) exp_schema=0 ;;
		esac
		cap_sdig="$(fss4_roles_kv_storage_digest "${jq_bin}" "${sha_bin}" "${job_dir}/capture/kv.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_DIGEST_FAILED" "" "not_required" "${work}"; return 0; }
		cap_srev="$(fss4_roles_kv_saved_revision "${jq_bin}" "${job_dir}/capture/kv.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_REV_FAILED" "" "not_required" "${work}"; return 0; }
		"${jq_bin}" -n --arg jid "${job_id}" --arg ksha "${kvsha}" --argjson kb "${kbytes}" --argjson mpb "${mp_bool}" \
			--arg msha "${meta_sha}" --argjson mb "${mbytes}" --arg sdig "${cap_sdig}" --argjson srev "${cap_srev}" \
			--argjson sc "${exp_schema}" --arg fv "$("${jq_bin}" -r '.fromVersion' "${work}/data.json")" \
			'{jobId:$jid, kvSha256:$ksha, kvBytes:$kb, storageDigest:$sdig, savedRevision:$srev, metaPresent:$mpb, metaSha256:(if $msha == "" then null else $msha end), metaBytes:$mb, schema:$sc, fromVersion:$fv, verified:true}' \
			| fss4_roles_atomic_json "${jq_bin}" "${job_dir}/capture/manifest.json" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "CAPTURE_MANIFEST_FAILED" "" "not_required" "${work}"; return 0; }

		if [ "${exp_schema}" != "${req_schema}" ] || [ "${exp_schema}" -lt 1 ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "capture" "SCHEMA_MISMATCH" "" "not_required" "${work}"
			return 0
		fi
		"${jq_bin}" -c --arg ksha "${kvsha}" --argjson mpb "${mp_bool}" --arg msha "${meta_sha}" \
			'.state = "captured" | .kvDigest = $ksha | .origMetaPresent = $mpb | .origMetaSha = $msha | .captureRuns = ((.captureRuns // 0) + 1)' "${sf}" \
			| fss4_roles_atomic_json "${jq_bin}" "${sf}"
		fss4_roles_step "${jq_bin}" "${sf}" "capture" "ok" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }

		# verify stage: capture hashes, structural sanity and verified recovery point.
		if [ "$(fss4_roles_file_sha "${sha_bin}" "${job_dir}/capture/kv.raw" || true)" != "${kvsha}" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "CAPTURE_TAMPERED" "" "not_required" "${work}"
			return 0
		fi
		if [ "${inject}" = "fail_verify" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "INJECTED_VERIFY_FAILURE" "" "not_required" "${work}"
			return 0
		fi
		fss4_roles_canon_kv "${jq_bin}" "${job_dir}/capture/kv.raw" "${work}/cap_kv_canon.json" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "VERIFY_PARSE_FAILED" "" "not_required" "${work}"; return 0; }
		pa_f="${work}/cap_pa.json"
		"${jq_bin}" -n --slurpfile kv "${work}/cap_kv_canon.json" "${FSS4_PHASE_A_JQ}" > "${pa_f}" 2>/dev/null
		struct_ok="$("${jq_bin}" -r 'if ((.schema == 1 or .schema == 2) and ([.items[] | select(.status != "ok")] | length) == 0 and ([.items[].locator | select(. != null)] | group_by(.) | map(select(length > 1)) | length) == 0) then "1" else "0" end' "${pa_f}" 2>/dev/null || printf '0')"
		if [ "${struct_ok}" != "1" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "VERIFY_SNAPSHOT_INVALID" "" "not_required" "${work}"
			return 0
		fi
		rdir="${dir}/recovery/${job_id}"
		mkdir -p "${rdir}" && chmod 700 "${rdir}"
		fss4_roles_atomic_copy "${job_dir}/capture/kv.raw" "${rdir}/kv.raw" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_WRITE_FAILED" "" "not_required" "${work}"; return 0; }
		if [ "${mp_bool}" = "true" ]; then
			fss4_roles_atomic_copy "${job_dir}/capture/meta.raw" "${rdir}/meta.raw" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_WRITE_FAILED" "" "not_required" "${work}"; return 0; }
		fi
		if [ "$(fss4_roles_file_sha "${sha_bin}" "${rdir}/kv.raw" || true)" != "${kvsha}" ] || [ "$(fss4_stat_size "${rdir}/kv.raw" || true)" != "${kbytes}" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_READBACK_FAILED" "" "not_required" "${work}"
			return 0
		fi
		"${jq_bin}" -n --arg jid "${job_id}" --arg ksha "${kvsha}" --argjson kb "${kbytes}" --argjson mpb "${mp_bool}" \
			--arg msha "${meta_sha}" --argjson mb "${mbytes}" --arg sdig "${cap_sdig}" --argjson srev "${cap_srev}" \
			--argjson sc "${exp_schema}" --arg fv "$("${jq_bin}" -r '.fromVersion' "${work}/data.json")" \
			'{jobId:$jid, kvSha256:$ksha, kvBytes:$kb, storageDigest:$sdig, savedRevision:$srev, metaPresent:$mpb, metaSha256:(if $msha == "" then null else $msha end), metaBytes:$mb, schema:$sc, fromVersion:$fv, verified:true}' \
			| fss4_roles_atomic_json "${jq_bin}" "${rdir}/manifest.json" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_MANIFEST_FAILED" "" "not_required" "${work}"; return 0; }
		if ! fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}"; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_UNVERIFIED" "" "not_required" "${work}"
			return 0
		fi
		if ! fss4_roles_recovery_matches_store "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}" "${dir}/kv.json" >/dev/null 2>&1 \
			|| [ "$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)" != "${kvsha}" ]; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "verify" "RECOVERY_STORE_MISMATCH" "" "not_required" "${work}"
			return 0
		fi
		fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "verified" | .recoveryVerified = true' || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }
		fss4_roles_step "${jq_bin}" "${sf}" "verify" "ok" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }
	fi

	# stage step (always rebuilt deterministically from verified capture; never alters active store).
	rm -rf "${job_dir}/stage"
	mkdir -p "${job_dir}/stage" && chmod 700 "${job_dir}/stage" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "stageDir" "repair"; return 0; }
	fss4_roles_atomic_copy "${job_dir}/capture/kv.raw" "${job_dir}/stage/kv.json" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "STAGE_COPY_FAILED" "" "not_required" "${work}"; return 0; }
	orig_mp="$("${jq_bin}" -r '.origMetaPresent' "${sf}")"
	cap_meta_src="${job_dir}/capture/meta_valid_obj.json"
	if [ ! -f "${cap_meta_src}" ]; then cap_meta_src="${work}/meta_valid_obj.json"; fi
	kv_canon_sha="$(fss4_roles_kv_storage_digest "${jq_bin}" "${sha_bin}" "${job_dir}/capture/kv.raw")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "STAGE_DIGEST_FAILED" "" "not_required" "${work}"; return 0; }
	"${jq_bin}" -n -c --slurpfile m "${cap_meta_src}" --argjson schema "${req_schema}" --arg sd "${kv_canon_sha}" '
		($m[0] | if type == "object" then . else {} end) as $x
		| {structureVersion:1, schema:$schema,
		   revision:(if ($x.revision | type) == "number" then $x.revision else 0 end),
		   storageDigest:$sd,
		   uidMap:(if (($x.uidMap | type) == "object" or ($x.uidMap | type) == "array") then $x.uidMap else {} end),
		   roleBindings:(if (($x.roleBindings | type) == "object" or ($x.roleBindings | type) == "array") then $x.roleBindings else {} end),
		   tombstones:(if (($x.tombstones | type) == "array" or ($x.tombstones | type) == "object") then $x.tombstones else [] end),
		   quarantineIndex:(if (($x.quarantineIndex | type) == "array" or ($x.quarantineIndex | type) == "object") then $x.quarantineIndex else [] end)}' \
		> "${job_dir}/stage/meta_cand.raw" 2>/dev/null || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "STAGE_META_FAILED" "" "not_required" "${work}"; return 0; }
	fss4_roles_atomic_copy "${job_dir}/stage/meta_cand.raw" "${job_dir}/stage/metadata-v1.json" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "STAGE_META_WRITE_FAILED" "" "not_required" "${work}"; return 0; }

	if [ "${inject}" = "fail_stage" ]; then
		rm -rf "${job_dir}/stage"
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "INJECTED_STAGE_FAILURE" "" "not_required" "${work}"
		return 0
	fi
	case "${inject}" in
	corrupt_stage_*)
		"${jq_bin}" -n --slurpfile kv "${job_dir}/stage/kv.json" "${FSS4_PHASE_A_JQ}" > "${work}/stage_pa.json" 2>/dev/null || true
		if ! fss4_roles_corrupt_stage_kv "${jq_bin}" "${inject}" "${job_dir}/stage/kv.json" "${work}/stage_pa.json" "${req_schema}"; then
			fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "stage" "STAGE_CORRUPT_FAILED" "" "not_required" "${work}"
			return 0
		fi
		;;
	esac
	fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "staged"' || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }
	fss4_roles_step "${jq_bin}" "${sf}" "stage" "ok" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }

	# compare step across node count, order, missing-key positions, identities, roles and plan.
	cap_meta_src="${job_dir}/capture/meta_valid_obj.json"
	if [ ! -f "${cap_meta_src}" ]; then cap_meta_src="${work}/meta_valid_obj.json"; fi
	mp_bool="1"
	if ! fss4_roles_side_metrics "${jq_bin}" "${sha_bin}" "${job_dir}/capture/kv.raw" "${cap_meta_src}" "${mp_bool}" "before" "${work}" "${work}/metrics_before.json"; then
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "compare" "COMPARE_EXEC_FAILED" "" "not_required" "${work}"
		return 0
	fi
	if ! fss4_roles_side_metrics "${jq_bin}" "${sha_bin}" "${job_dir}/stage/kv.json" "${job_dir}/stage/metadata-v1.json" "1" "after" "${work}" "${work}/metrics_after.json"; then
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "compare" "COMPARE_EXEC_FAILED" "" "not_required" "${work}"
		return 0
	fi
	"${jq_bin}" -n -c --slurpfile b "${work}/metrics_before.json" --slurpfile a "${work}/metrics_after.json" '
		($b[0]) as $b | ($a[0]) as $a
		| (["nodeCount","order","missingKeys","identities","roles","plan"]) as $dims
		| ([ $dims[] | . as $d | select($b[$d] != $a[$d]) ]) as $mm
		| ($mm + (if $b.kvSha256 != $a.kvSha256 then ["kvSha256"] else [] end)) as $allMm
		| {equal:(($allMm | length) == 0), mismatchFields:$allMm}' > "${work}/cmp_res.json"
	fss4_roles_atomic_json "${jq_bin}" "${job_dir}/compare-report.json" < "${work}/cmp_res.json" >/dev/null 2>&1 || true
	if [ "${inject}" = "fail_compare" ] || ! "${jq_bin}" -e '.equal == true' "${work}/cmp_res.json" >/dev/null 2>&1; then
		"${jq_bin}" -r '.mismatchFields[]?' "${work}/cmp_res.json" > "${work}/mm_list.txt"
		if [ "${inject}" = "fail_compare" ] && [ ! -s "${work}/mm_list.txt" ]; then printf 'compare\n' > "${work}/mm_list.txt"; fi
		"${jq_bin}" -R '.' "${work}/mm_list.txt" | "${jq_bin}" -s '.' > "${work}/mm_arr.json"
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "compare" "COMPARE_MISMATCH" "${work}/mm_arr.json" "not_required" "${work}"
		return 0
	fi
	fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "compared" | .mismatchFields = []' || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }
	fss4_roles_step "${jq_bin}" "${sf}" "compare" "ok" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "status" "repair"; return 0; }

	if [ "${inject}" = "cut_before_publish" ]; then
		fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "paused_before_publish" | .failedStage = null | .errorCode = null'
		fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${sf}" "${job_id}" "true" "${work}"
		return 0
	fi

	# publish step: re-verify external state, atomic swap of sidecar metadata only, readback or rollback.
	cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
	orig_msha="$("${jq_bin}" -r '.origMetaSha // ""' "${sf}")"
	cur_meta_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/metadata-v1.json" 2>/dev/null || true)"
	if [ "${cur_kv_sha}" != "$("${jq_bin}" -r '.kvDigest' "${sf}")" ] || [ "${cur_meta_sha}" != "${orig_msha}" ]; then
		fss4_roles_status_patch "${jq_bin}" "${sf}" '.state = "failed" | .errorCode = "CONFLICT" | .failedStage = "publish" | .publishCount = 0'
		fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${sf}" "${job_id}" "true" "${work}"
		return 0
	fi
	if [ "${inject}" = "fail_publish" ]; then
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "publish" "INJECTED_PUBLISH_FAILURE" "" "not_required" "${work}"
		return 0
	fi
	if ! fss4_roles_atomic_copy "${job_dir}/stage/metadata-v1.json" "${dir}/metadata-v1.json"; then
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "publish" "PUBLISH_WRITE_FAILED" "" "not_required" "${work}"
		return 0
	fi
	cand_sha="$(fss4_roles_file_sha "${sha_bin}" "${job_dir}/stage/metadata-v1.json")" || { fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "publish" "PUBLISH_READBACK_FAILED" "" "not_required" "${work}"; return 0; }
	cur_meta_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/metadata-v1.json" 2>/dev/null || true)"
	cur_kv_sha="$(fss4_roles_file_sha "${sha_bin}" "${dir}/kv.json" || true)"
	if [ "${inject}" = "fail_after_publish" ] || [ "${inject}" = "fail_after_publish_and_restore" ] || [ "${cur_meta_sha}" != "${cand_sha}" ] || [ "${cur_kv_sha}" != "$("${jq_bin}" -r '.kvDigest' "${sf}")" ]; then
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "publish" "PUBLISH_READBACK_FAILED" "" "not_required" "${work}"
		return 0
	fi
	"${jq_bin}" -n --arg jid "${job_id}" --arg ksha "$("${jq_bin}" -r '.kvDigest' "${sf}")" --arg msha "${cand_sha}" \
		'{jobId:$jid, structureVersion:1, state:"published", kvDigest:$ksha, metaDigest:$msha}' \
		| fss4_roles_atomic_json "${jq_bin}" "${dir}/active.json" || {
		fss4_roles_fail_stage "${jq_bin}" "${sha_bin}" "${dir}" "${sf}" "${job_id}" "publish" "ACTIVE_PTR_FAILED" "" "not_required" "${work}"
		return 0
	}
	"${jq_bin}" -c --arg msha "${cand_sha}" \
		'.state = "published" | .publishCount = 1 | .publishTotal = ((.publishTotal // 0) + 1) | .metaDigest = $msha | .errorCode = null | .failedStage = null | .rollback = "not_required" | .steps = ((.steps // []) + [{seq:((.steps // [] | length) + 1), stage:"publish", result:"ok"}])' "${sf}" \
		| fss4_roles_atomic_json "${jq_bin}" "${sf}" || { fss4_roles_fault "${method}" "DURABILITY_UNAVAILABLE" "status" "reconcile"; return 0; }
	fss4_roles_install_emit "${jq_bin}" "${sha_bin}" "${dir}" "${op}" "${sf}" "${job_id}" "true" "${work}"
	return 0
)

fss4_roles_compat() (
	umask 077
	local method="roles.compat" work jq_bin sha_bin dir job_id format allow_lossy rdir losses_f cur_meta_f rec_meta_f
	local out_b path_name base_name bsha bbytes export_flag code_s mp_ok mbp

	work="$(fss4_mktemp_dir "fss4-comp")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_roles_prep "${method}" "${work}" || return 0
	jq_bin="${FSS4_ROLES_JQ}"; sha_bin="$(fss4_pick_sha256)"
	dir="$(fss4_roles_install_root_ok)" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "installDir" "repair"; return 0; }
	job_id="$("${jq_bin}" -r '.jobId' "${work}/data.json")"
	format="$("${jq_bin}" -r '.format' "${work}/data.json")"
	allow_lossy="$("${jq_bin}" -r '.allowLossy' "${work}/data.json")"

	cur_meta_f="${work}/cur_meta.json"
	printf '{}\n' > "${cur_meta_f}"
	if [ -f "${dir}/metadata-v1.json" ] && [ ! -L "${dir}/metadata-v1.json" ]; then
		fss4_refs_read_json_obj "${jq_bin}" "${dir}/metadata-v1.json" "${cur_meta_f}" || printf '{}\n' > "${cur_meta_f}"
	fi
	losses_f="${work}/losses.json"
	"${jq_bin}" -n -c --slurpfile m "${cur_meta_f}" '
		($m[0]) as $m0
		| (if (($m0.roleBindings // {}) | type) == "object" then [$m0.roleBindings[]?] elif (($m0.roleBindings // {}) | type) == "array" then $m0.roleBindings else [] end) as $rbv
		| ([ $rbv[] | select(type == "object" and .binding == "follow") ] | length > 0) as $rbFollow
		| ([
		    (if $rbFollow then {feature:"explicitFollow", reason:"LEGACY_EXPORT_CANNOT_EXPRESS_EXPLICIT_FOLLOW_BINDING"} else null end),
		    (if ((($m0.scopeGrants | type) == "object" or ($m0.scopeGrants | type) == "array") and (($m0.scopeGrants | length) > 0))
		         or (($m0.grants | type) == "object" and (($m0.grants | length) > 0)) then
		       {feature:"scopeGrant", reason:"LEGACY_EXPORT_HAS_NO_SCOPE_AUTHORIZATION"} else null end)
		  ] | map(select(. != null))) as $l
		| {lossList:$l, losses:($l | length), lossCount:($l | length)}' > "${losses_f}" 2>/dev/null || {
		fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "metadata" "preview"
		return 0
	}
	if [ -f "${dir}/kv.json" ] && [ ! -L "${dir}/kv.json" ]; then
		"${jq_bin}" -n -c --slurpfile l "${losses_f}" --slurpfile cur "${dir}/kv.json" '
			($l[0]) as $base | ($cur[0] | if type == "object" then . else {} end) as $kv0
			| (["ss_basic_shunt_default_node","ss_basic_proxy_ipv6_node","ss_basic_block_webrtc_node","fss_node_failover_backup","ss_failover_s4_3"]
			   | any(.[]; (($kv0[.] // "") | tostring | ascii_upcase) == "FOLLOW")) as $kvFollow
			| (($kv0.ss_basic_shunt_rules // "") | tostring) as $rawR
			| (if $rawR == "" then []
			   else ((try ($rawR | @base64d | fromjson) catch null) as $j1
			         | if ($j1 | type) == "array" then $j1 else (try ($rawR | fromjson) catch []) end)
			   end) as $rArr
			| (if ($rArr | type) == "array" then
			     any($rArr[]; type == "object" and (((( .target_node_id // "") | tostring | ascii_upcase) == "FOLLOW") or (((.ipv6_node_id // "") | tostring | ascii_upcase) == "FOLLOW")))
			   else false end) as $ruleFollow
			| ($base.lossList
			   + (if $kvFollow and (any($base.lossList[]; .feature == "explicitFollow") | not) then
			        [{feature:"explicitFollow", reason:"LEGACY_EXPORT_CANNOT_EXPRESS_EXPLICIT_FOLLOW_TOKEN"}]
			      else [] end)
			   + (if $ruleFollow then
			        [{feature:"explicitFollowRule", reason:"LEGACY_EXPORT_CANNOT_EXPRESS_EXPLICIT_FOLLOW_RULE_TARGET"}]
			      else [] end)) as $nl
			| {lossList:$nl, losses:($nl | length), lossCount:($nl | length)}
		' | fss4_roles_atomic_json "${jq_bin}" "${losses_f}" || {
			fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "kv.json" "preview"
			return 0
		}
	fi

	mp_ok="0"
	if fss4_roles_verify_recovery "${jq_bin}" "${sha_bin}" "${dir}" "${job_id}"; then mp_ok="1"; fi
	rdir="${dir}/recovery/${job_id}"

	export_flag="false"
	code_s=""
	if [ "${mp_ok}" != "1" ]; then
		code_s="NO_SNAPSHOT"
	elif [ "${format}" = "legacy" ] && [ "$("${jq_bin}" -r '.losses' "${losses_f}")" != "0" ] && [ "${allow_lossy}" != "true" ]; then
		code_s="LOSSY_CONFIRM_REQUIRED"
	else
		export_flag="true"
	fi

	base_name=""
	bsha=""
	bbytes="0"
	if [ "${export_flag}" = "true" ]; then
		mkdir -p "${dir}/downloads" 2>/dev/null && chmod 700 "${dir}/downloads" 2>/dev/null || {
			fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "downloads" "repair"
			return 0
		}
		base_name="${job_id}-${format}.json"
		path_name="${dir}/downloads/${base_name}"
		if [ "${format}" = "json" ]; then
			rec_meta_f="${work}/rec_meta_obj.json"
			mbp="false"
			if [ "$("${jq_bin}" -r '.metaPresent' "${rdir}/manifest.json")" = "true" ]; then mbp="true"; fi
			if [ "${mbp}" = "true" ]; then
				fss4_refs_read_json_obj "${jq_bin}" "${rdir}/meta.raw" "${work}/rec_meta_tmp.json" && cp "${work}/rec_meta_tmp.json" "${rec_meta_f}" || printf '{}\n' > "${rec_meta_f}"
			else
				printf '{}\n' > "${rec_meta_f}"
			fi
			"${jq_bin}" -n -c --arg jid "${job_id}" --slurpfile kv "${rdir}/kv.raw" --slurpfile m "${rec_meta_f}" --argjson mp "${mbp}" --slurpfile mf "${rdir}/manifest.json" \
				'{kind:"fss4-full-recovery", jobId:$jid, kv:$kv[0], metadata:(if $mp then $m[0] else null end), recoveryManifest:$mf[0]}' \
				| fss4_roles_atomic_json "${jq_bin}" "${path_name}" || { fss4_roles_fault "${method}" "STORAGE_WRITE_ERROR" "export" "repair"; return 0; }
		else
			"${jq_bin}" -n -c --slurpfile cur "${dir}/kv.json" '
				def strip_follow_key($k; $ik):
					if ((.[$k] // "") | tostring | ascii_upcase) == "FOLLOW" then
						.[$k] = "" | (if $ik != "" and has($ik) then .[$ik] = "" else . end)
					else . end;
				def strip_rules_follow:
					if (has("ss_basic_shunt_rules") and ((.ss_basic_shunt_rules // "") | tostring) != "") then
						(.ss_basic_shunt_rules | tostring) as $rawR
						| (try ($rawR | @base64d | fromjson) catch null) as $j1
						| (if ($j1 | type) == "array" then {arr:$j1, b64:true}
						   else ((try ($rawR | fromjson) catch null) as $j2 | if ($j2 | type) == "array" then {arr:$j2, b64:false} else null end) end) as $parsed
						| if $parsed != null and any($parsed.arr[]; type == "object" and ((((.target_node_id // "") | tostring | ascii_upcase) == "FOLLOW") or (((.ipv6_node_id // "") | tostring | ascii_upcase) == "FOLLOW"))) then
							($parsed.arr | map(
								if type == "object" then
									(if (((.target_node_id // "") | tostring | ascii_upcase) == "FOLLOW") then
										.target_node_id = "" | (if has("target_node_identity") then .target_node_identity = "" else . end)
									 else . end)
									| (if (((.ipv6_node_id // "") | tostring | ascii_upcase) == "FOLLOW") then
										.ipv6_mode = "inherit" | .ipv6_node_id = "" | (if has("ipv6_node_identity") then .ipv6_node_identity = "" else . end)
									   else . end)
								else . end
							)) as $cleaned
							| .ss_basic_shunt_rules = (if $parsed.b64 then ($cleaned | tojson | @base64) else ($cleaned | tojson) end)
						  else . end
					else . end;
				($cur[0]) as $kv0
				| ($kv0 | with_entries(select((.key | test("^(ssconf_basic_|ss_basic_|ss_failover_|ss_acl_|fss_node_)")) or (.key == "fss_data_schema") or (.key == "fss_current_node_identity") or (.key == "fss_failover_node_identity")))) as $k1
				| ($k1 | strip_follow_key("ss_basic_shunt_default_node"; "ss_basic_shunt_default_node_identity")
				       | strip_follow_key("ss_basic_proxy_ipv6_node"; "ss_basic_proxy_ipv6_node_identity")
				       | strip_follow_key("ss_basic_block_webrtc_node"; "ss_basic_block_webrtc_node_identity")
				       | strip_follow_key("fss_node_failover_backup"; "fss_node_failover_identity")
				       | strip_follow_key("ss_failover_s4_3"; "fss_failover_node_identity")
				       | strip_rules_follow) as $k2
				| {kind:"legacy-kv", kv:$k2}' > "${work}/legacy_bundle.json" 2>/dev/null || { fss4_roles_fault "${method}" "STORAGE_WRITE_ERROR" "export" "repair"; return 0; }
			fss4_roles_atomic_json "${jq_bin}" "${path_name}" < "${work}/legacy_bundle.json" || { fss4_roles_fault "${method}" "STORAGE_WRITE_ERROR" "export" "repair"; return 0; }
		fi
		chmod 600 "${path_name}" 2>/dev/null || true
		bsha="$(fss4_roles_file_sha "${sha_bin}" "${path_name}")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "export" "repair"; return 0; }
		bbytes="$(fss4_stat_size "${path_name}")" || { fss4_roles_fault "${method}" "STORAGE_READ_ERROR" "export" "repair"; return 0; }
	fi

	"${jq_bin}" -n -c --arg code "${code_s}" --arg ex "${export_flag}" --arg jid "${job_id}" --arg fmt "${format}" 		--arg fn "${base_name}" --arg sha "${bsha}" --argjson bc "${bbytes}" --argjson mpok "${mp_ok}" --slurpfile l "${losses_f}" '
		{jobId:$jid, export:($ex == "true"), code:(if $code == "" then null else $code end), format:$fmt,
		 fileName:(if $fn == "" then null else $fn end), handle:(if $ex == "true" then ("E" + $jid) else null end),
		 sha256:(if $sha == "" then null else $sha end), byteCount:$bc,
		 losses:$l[0].losses, lossCount:$l[0].lossCount, lossList:$l[0].lossList, downgradeList:$l[0].lossList,
		 recoveryVerified:($mpok == 1), writes:0, businessWrites:0}' > "${work}/out.json"
	fss4_roles_emit_resp "${method}" "${work}/out.json" "${jq_bin}"
)

if [ "${0##*/}" = "ss_fss4_roles.sh" ]; then
	if [ "$#" -gt 1 ]; then
		fss4_roles_fault "${1:-roles}" "INVALID_REQUEST" "request" "preview"
		exit 0
	fi
	case "${1:-}" in
	roles.read) fss4_roles_read ;;
	roles.resolve) fss4_roles_resolve ;;
	roles.migration.preview) fss4_roles_migration_preview ;;
	roles.migration.confirm) fss4_roles_migration_confirm ;;
	roles.edition) fss4_roles_edition ;;
	roles.install) fss4_roles_install ;;
	roles.compat) fss4_roles_compat ;;
	*) fss4_roles_fault "${1:-roles}" "INVALID_REQUEST" "method" "preview" ;;
	esac
fi
