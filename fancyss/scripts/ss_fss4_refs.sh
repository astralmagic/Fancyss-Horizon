#!/bin/sh

# Fancyss Horizon 4.0 read-only identity usage graph, refs.plan and capability matrix (#106 PR 2 / #89).
# Reuses snapshot.read via ss_fss4_snapshot.sh and PR1 jq stages for loaded/candidate kv projections.
# Storage access is restricted to "dbus list". Never calls set/remove, service, cron, node-tool, sub-tool,
# dummy_script.sh, caches, txns or routes.compile. No real delete/write/migration is performed.

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	FSS4_REFS_SCRIPT_DIR=""
	case "$0" in
	*/*) FSS4_REFS_SCRIPT_DIR="${0%/*}" ;;
	esac
	for fss4_refs_common in "${FSS4_COMMON_SH:-}" \
		"${FSS4_REFS_SCRIPT_DIR:+${FSS4_REFS_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"${FSS4_REFS_SH:+${FSS4_REFS_SH%/*}/ss_fss4_common.sh}" \
		"${FSS4_SNAPSHOT_SH:+${FSS4_SNAPSHOT_SH%/*}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_refs_common}" ] && [ -f "${fss4_refs_common}" ]; then
			. "${fss4_refs_common}"
			break
		fi
	done
	unset fss4_refs_common FSS4_REFS_SCRIPT_DIR
fi

if ! fss4_has_fn fss4_snapshot_read || [ -z "${FSS4_PHASE_B_JQ:-}" ]; then
	FSS4_REFS_SCRIPT_DIR=""
	case "$0" in
	*/*) FSS4_REFS_SCRIPT_DIR="${0%/*}" ;;
	esac
	for fss4_refs_cand in "${FSS4_SNAPSHOT_SH:-}" \
		"${FSS4_REFS_SCRIPT_DIR:+${FSS4_REFS_SCRIPT_DIR}/ss_fss4_snapshot.sh}" \
		"./ss_fss4_snapshot.sh" "fancyss/scripts/ss_fss4_snapshot.sh" "/koolshare/scripts/ss_fss4_snapshot.sh"; do
		if [ -n "${fss4_refs_cand}" ] && [ -f "${fss4_refs_cand}" ] && [ "${fss4_refs_cand##*/}" != "ss_fss4_refs.sh" ]; then
			. "${fss4_refs_cand}"
			break
		fi
	done
	unset fss4_refs_cand FSS4_REFS_SCRIPT_DIR
fi

FSS4_REFS_PURE_JQ='
def BINDINGS: ["fixed","follow","legacy","direct","reject","none","inherit"];
def FULL_TYPES: [0,1,3,4,5,6,7,8,9,10];
def LITE_TYPES: [0,1,3,4,5,8,10];
def LOSS_REASONS: ["CAPABILITY_LOSS","ACTIVE_UNSUPPORTED"];
def REPAIR_ACTIONS: ["retain","replace","local","pause"];

def nstr($v): if $v == null then "" elif ($v | type) == "string" then $v else ($v | tostring) end;
def safe_label($v):
	(nstr($v) | gsub("[^A-Za-z0-9._:-]"; "_")) as $s
	| ($s[0:64]) as $t | if ($t | length) > 0 then $t else "x" end;
def norm_type($v):
	if ($v | type) == "number" and ($v | floor) == $v and $v >= 0 and $v <= 999 then $v
	elif ($v | type) == "string" and ($v | test("^[0-9]{1,3}$")) then ($v | tonumber)
	else null end;
def norm_loc($v):
	if ($v | type) == "number" and ($v | floor) == $v and $v >= 1 and $v <= 999999999 then $v
	elif ($v | type) == "string" and ($v | test("^[0-9]{1,9}$")) and (($v | tonumber) >= 1) then ($v | tonumber)
	else null end;
def sens_key_text($s):
	(nstr($s) | ascii_downcase | [scan("[a-z0-9]+")]) as $parts
	| any($parts[]; . as $p | ((["password","passwd","pass","passphrase","secret","token","uuid","apikey","privatekey","privkey","psk","preshared","fmpass","finalmask"] | index($p)) != null or ($p | test("password$|passwd$|passphrase$|secret$|uuid$|token$|apikey$|privkey$|preshared$"))));
def issue_sensitive($code; $pathRaw):
	(sens_key_text($pathRaw)) or ($code | tostring | test("PASSWORD|PASSWD|TOKEN|UUID|SECRET|CREDENTIAL"));
def sanitize_prim($v):
	if $v == null or ($v | type) == "boolean" then $v
	elif ($v | type) == "number" then $v
	elif ($v | type) == "string" then
		if ($v | contains("://")) or ($v | test("[\n\r]")) or ($v | ascii_downcase | test("password|passwd")) then null else ($v[0:64]) end
	else null end;
def clean_issue_path($rawP; $sens):
	(if $sens then ($rawP | split(".") | map(. as $seg | if sens_key_text($seg) then "redacted" else $seg end) | join(".")) else $rawP end) as $p0
	| ($p0 | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]) as $p1
	| if ($p1 | length) > 0 then $p1 else "snapshot" end;

def is_use_json($v):
	if ($v == true or $v == 1 or $v == "1") then true
	elif ($v | type) == "object" then
		(($v.v2ray_use_json == "1" or $v.v2ray_use_json == true or $v.v2ray_use_json == 1)
		 or ($v.xray_use_json == "1" or $v.xray_use_json == true or $v.xray_use_json == 1)
		 or ($v.use_json == "1" or $v.use_json == true or $v.use_json == 1)
		 or ($v.useJson == true or $v.useJson == "1" or $v.useJson == 1))
	else false end;

def l3_addr_list_has_v6($raw):
	any((nstr($raw) | split(",") | map(split(";")) | flatten | map(split(" ")) | flatten)[];
		(sub("/[0-9]+$"; "") | gsub("^\\s+|\\s+$"; "")) as $s
		| ($s | contains(":")) and ($s | test("^[0-9A-Fa-f:.]+$")));

def l3_meta_for_node($n; $extras):
	(if ($n | type) == "object" then $n else {} end) as $node
	| (if ($node.locator != null) then ($extras[($node.locator | tostring)] // {}) else {} end) as $ex
	| (norm_type($node.type // null)) as $tn
	| (nstr($ex.customL3Proto // $node.customL3Proto // "") | ascii_downcase) as $customProto
	| (($tn == 10) or ($customProto == "wireguard") or ($customProto == "masque")) as $isL3
	| if ($isL3 | not) then
		{isL3:false, proto:null, masqueMode:null, masqueAlpn:null, requiresUdpFront:false, v6Ready:true, mtu:null, hasFinalMask:false}
	  else
		((if $tn == 10 then (nstr($ex.l3Proto // $node.l3_proto // $node.l3Proto // "") | ascii_downcase | if . == "" then "wireguard" else . end) else $customProto end)
		 | if . == "masque" then "masque" else "wireguard" end) as $proto
		| (if $proto == "masque" then (nstr($ex.masqueMode // $node.masque_mode // $node.masqueMode // "") | ascii_downcase | if . == "" then "standard" else . end) else null end) as $mMode
		| (if $proto == "masque" then (nstr($ex.masqueAlpn // $node.masque_alpn // $node.masqueAlpn // "") | ascii_downcase | if . == "" then "h3" else . end) else null end) as $mAlpn
		| ($proto == "wireguard" or ($proto == "masque" and $mAlpn != "h2")) as $reqUdp
		| (if ($ex | has("l3V6Ready")) and (($ex.l3V6Ready | type) == "boolean") then $ex.l3V6Ready
		   elif ($node | has("l3V6Ready")) and (($node.l3V6Ready | type) == "boolean") then $node.l3V6Ready
		   elif $tn == 10 then
			(if $proto == "masque" then
				(if $mMode == "warp" then
					(nstr($ex.masqueLocalAddr // $node.masque_local_addr // $node.masqueLocalAddr // "")) as $mAddr
					| if $mAddr != "" then l3_addr_list_has_v6($mAddr) else false end
				 else
					((nstr($ex.masqueIpStack // $node.masque_ip_stack // $node.masqueIpStack // "") | ascii_downcase) != "v4only")
				 end)
			 else
				(nstr($ex.wgLocalAddr // $node.wg_local_addr // $node.wgLocalAddr // "")) as $wAddr
				| if $wAddr != "" then l3_addr_list_has_v6($wAddr) else false end
			 end)
		   else true end) as $v6Ready
		| (nstr($ex.wgMtu // $node.wg_mtu // $node.wgMtu // "")) as $mtuRaw
		| (if ($mtuRaw | test("^[0-9]+$")) then ($mtuRaw | tonumber) else null end) as $mtu
		| (nstr($ex.wgFmMode // $node.wg_fm_mode // $node.wgFmMode // "") | ascii_downcase) as $fmMode
		| (($ex.l3HasFm == true) or ($node.l3HasFm == true)
		   or ($proto == "wireguard" and $fmMode != "" and $fmMode != "0")
		   or (nstr($node.l3_finalmask_json // $node.l3FinalmaskJson // "") != "")) as $hasFm
		| {isL3:true, proto:$proto, masqueMode:$mMode, masqueAlpn:$mAlpn, requiresUdpFront:$reqUdp, v6Ready:$v6Ready, mtu:$mtu, hasFinalMask:$hasFm}
	  end;

def cap_for_type($t; $obfs0; $ed; $au; $useJson0):
	($obfs0 // "" | tostring) as $obfs
	| (norm_type($t)) as $tn
	| ((FULL_TYPES | index($tn)) != null) as $inFull
	| ((LITE_TYPES | index($tn)) != null) as $inLite
	| (if $ed == "lite" then $inLite else $inFull end) as $inPkg
	| (($obfs == "" or $obfs == "0" or $obfs == "http")) as $ssOk
	| (is_use_json($useJson0)) as $customJson
	| if ($inFull and $inPkg and $tn != null) then
		{save:true, run:true,
		 shunt:(($tn == 0 and $ssOk) or (([3,4,5,8,10] | index($tn)) != null)),
		 front:(($tn == 0 and $ssOk) or (([3,4,5,8] | index($tn)) != null)),
		 udp:(if $tn == 6 then false elif $tn == 9 then ($au == "1") else true end),
		 share:($customJson | not)}
		+ (if $customJson then {shareReason:"UNSUPPORTED_SHARE"} else {} end)
	  else {save:false, run:false, shunt:false, front:false, udp:false, share:false} end;

def cap_for_type($t; $obfs0; $ed; $au):
	cap_for_type($t; $obfs0; $ed; $au; false);

def capability_matrix($ed; $au):
	reduce [0,1,3,4,5,6,7,8,9,10][] as $t ({}; .[($t | tostring)] = cap_for_type($t; "0"; $ed; $au));

def node_cap($n; $extras; $ed; $au):
	($extras[($n.locator | tostring)] // {}) as $ex
	| cap_for_type(($n.type // null); ($ex.ssObfs // ""); $ed; $au; (is_use_json($n) or is_use_json($ex)))
	| if (l3_meta_for_node($n; $extras).isL3) then (.front = false) else . end;

def repair_options($op; $active):
	if $op == "profile.remove" then ["retain","local","pause"]
	elif $op == "profile.purge" then ["replace","local","pause","retain"]
	elif $op == "subscription.refresh" then ["replace","local","pause","retain"]
	elif ($op == "delete" or $op == "batch.delete") then ["replace","pause","retain"]
	else ["retain","replace","pause"] end;

def parse_dialer($raw):
	(nstr($raw) | gsub("^[[:space:]]+|[[:space:]]+$"; "")) as $d
	| ($d | ascii_downcase) as $dl
	| if ($dl == "" or $dl == "none" or $dl == "0" or $dl == "inherit" or $dl == "direct") then
		{stop:true, loc:null, invalid:false}
	  elif ($d | test("^[0-9]{1,9}$")) then
		($d | tonumber) as $n
		| if $n <= 0 then {stop:false, loc:null, invalid:true} else {stop:false, loc:$n, invalid:false} end
	  else {stop:false, loc:null, invalid:true} end;

def key_of_loc($g; $loc):
	($g.byLoc[($loc | tostring)] // null) as $n
	| (($n.uid // null)) as $u
	| if ($u != null and ($u | type) == "string" and ($u | test("^[A-Za-z0-9._:-]{1,128}$"))) then $u
	  else ("loc:" + ($loc | tostring)) end;

def safe_issue_path($g; $loc):
	("nodes." + key_of_loc($g; $loc)) as $p
	| if ($p | test("^[A-Za-z0-9_.:-]{1,128}$")) then $p else ("nodes.loc." + ($loc | tostring)) end;
def safe_ref_path($r):
	("refs." + safe_label($r.owner) + "." + safe_label($r.role) + "." + ($r.family | tostring)) as $p
	| ($p | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:128]) as $q
	| if ($q | length) > 0 then $q else "refs.unknown" end;

def make_graph($view; $roleBindings; $anytlsUdp; $edition; $useRb):
	($view.nodes // []) as $nodes
	| ($view.refs // []) as $refs
	| (reduce $nodes[] as $n ({}; .[($n.locator | tostring)] = $n)) as $byLoc
	| (reduce [$nodes[] | select((.uid | type) == "string" and (.uid | length) > 0)][] as $n ({}; .[$n.uid] = $n)) as $byUid
	| (reduce $refs[] as $r ({}; .[($r.owner + "|" + $r.role + "|" + $r.family)] = $r)) as $refByKey
	| (([$refs[] | select(.role == "system" and .owner == "sys")][0]) // ([$refs[] | select(.role == "system")][0]) // null) as $sysRef
	| (([$refs[] | select(.role == "fallback" and .owner == "def")][0]) // ([$refs[] | select(.role == "fallback")][0]) // null) as $defRef
	| {nodes:$nodes, refs:$refs, extras:($view.extras // {}), fronts:($view.fronts // {}),
	   kvFlags:($view.kvFlags // {}), roleBindings:($roleBindings // {}), anytlsUdp:$anytlsUdp,
	   edition:$edition, useRb:$useRb, byLoc:$byLoc, byUid:$byUid, refByKey:$refByKey,
	   sysRef:$sysRef, defRef:$defRef};

def target_info($g; $r; $depth):
	($r.binding // "") as $b
	| if $b == "fixed" then
		($r.locator) as $loc
		| if ($loc == null or ($loc | type) != "number") then
			{kind:"unresolved", loc:null, code:"REFERENCE_DANGLING", expected:null, observed:null}
		  else
			($r.uid // null) as $u
			| ($g.byLoc[($loc | tostring)] // null) as $nL
			| (if ($g.useRb == true) then ($g.roleBindings[($r.owner + "|" + $r.role + "|" + $r.family)] // null) else null end) as $rb
			| if ($u != null and ($u | type) == "string" and ($u | length) > 0) then
				($g.byUid[$u] // null) as $nU
				| if $nU == null then
					{kind:"unresolved", loc:$loc,
					 code:(if ($nL != null and $nL.uid != null) then "IDENTITY_MISMATCH" else "REFERENCE_DANGLING" end),
					 expected:$u, observed:(if ($nL != null and $nL.uid != null) then ($nL.uid | tostring) else null end)}
				  elif ($nU.state == "invalid") then
					{kind:"unresolved", loc:($nU.locator), code:"REFERENCE_DANGLING", expected:null, observed:null}
				  elif ($nU.state != null and $nU.state != "ready") then
					{kind:"unresolved", loc:($nU.locator), code:"REFERENCE_PENDING", expected:null, observed:null}
				  elif ($rb != null and ($rb | type) == "string" and ($rb | length) > 0 and $nU.uid != null and $rb != $nU.uid) then
					{kind:"unresolved", loc:($nU.locator), code:"IDENTITY_MISMATCH", expected:$rb, observed:($nU.uid | tostring)}
				  else {kind:"node", loc:($nU.locator), code:null, expected:null, observed:null}
				  end
			  else
				if ($nL == null or $nL.state == "invalid") then
					{kind:"unresolved", loc:$loc, code:"REFERENCE_DANGLING", expected:null, observed:null}
				elif ($rb != null and ($rb | type) == "string" and ($rb | length) > 0 and (($nL.uid // null) != $rb)) then
					{kind:"unresolved", loc:$loc, code:"IDENTITY_MISMATCH", expected:$rb,
					 observed:(if ($nL.uid != null) then ($nL.uid | tostring) else ("loc:" + ($loc | tostring)) end)}
				elif ($nL.state != null and $nL.state != "ready") then
					{kind:"unresolved", loc:$loc, code:"REFERENCE_PENDING", expected:null, observed:null}
				else {kind:"node", loc:($nL.locator), code:null, expected:null, observed:null} end
			  end
		  end
	  elif $b == "follow" then
		($g.sysRef // null) as $sys
		| if ($sys == null or $depth >= 6 or ($sys.owner == $r.owner and $sys.role == $r.role and $sys.family == $r.family)) then
			{kind:"unresolved", loc:null, code:"REFERENCE_DANGLING", expected:null, observed:null}
		  else
			(target_info($g; $sys; ($depth + 1))) as $st
			| if $st.kind == "node" then {kind:"node", loc:$st.loc, code:null, expected:null, observed:null}
			  else {kind:"unresolved", loc:$st.loc, code:($st.code // "REFERENCE_DANGLING"), expected:($st.expected // null), observed:($st.observed // null)} end
		  end
	  elif $b == "legacy" then
		($g.kvFlags.legacySysLoc // null) as $ll
		| (if $ll != null and ($ll | type) == "number" then ($g.byLoc[($ll | tostring)] // null) else null end) as $ln
		| if ($ll != null and ($ll | type) == "number" and $ln != null) then
			if ($ln.state == "invalid") then
				{kind:"unresolved", loc:$ll, code:"REFERENCE_DANGLING", expected:null, observed:null}
			elif ($ln.state != null and $ln.state != "ready") then
				{kind:"unresolved", loc:$ll, code:"REFERENCE_PENDING", expected:null, observed:null}
			else
				{kind:"node", loc:($ln.locator), code:null, expected:null, observed:null}
			end
		  else {kind:"none", loc:null, code:null, expected:null, observed:null} end
	  elif $b == "inherit" then
		(if $r.family == "6" then ($r.owner + "|" + $r.role + "|4") else null end) as $mk
		| (if $mk != null then ($g.refByKey[$mk] // null) else null end) as $mr
		| if ($mk != null and $mr != null and $depth < 6 and ($mr.owner != $r.owner or $mr.role != $r.role or $mr.family != $r.family)) then
			target_info($g; $mr; ($depth + 1))
		  else
			($g.sysRef // null) as $sys
			| if ($sys != null and $depth < 6 and ($sys.owner != $r.owner or $sys.role != $r.role or $sys.family != $r.family)) then
				target_info($g; $sys; ($depth + 1))
			  else {kind:"none", loc:null, code:null, expected:null, observed:null} end
		  end
	  else {kind:"none", loc:null, code:null, expected:null, observed:null}
	  end;

def resolve_fixed_front($g; $r):
	($r.frontUid // null) as $fu
	| ($g.fronts[($r.owner + "|" + $r.role + "|" + $r.family)] // null) as $fmInfo
	| if ($fu != null and ($fu | type) == "string" and ($fu | length) > 0) then
		($g.byUid[$fu] // null) as $fn
		| if ($fn == null or $fn.state == "invalid") then
			(if ($fmInfo != null and $fmInfo.loc != null) then
				($g.byLoc[($fmInfo.loc | tostring)] // null) as $fOcc
				| if ($fOcc != null and $fOcc.state != "invalid" and $fOcc.uid != null and $fOcc.uid != $fu) then
					{loc:null, ident:null, code:"IDENTITY_MISMATCH"}
				  else {loc:null, ident:null, code:"FRONT_DANGLING"} end
			 else {loc:null, ident:null, code:"FRONT_DANGLING"} end)
		  elif ($fn.state != null and $fn.state != "ready") then
			{loc:null, ident:null, code:"FRONT_PENDING"}
		  else {loc:($fn.locator), ident:null, code:null} end
	  elif ($fmInfo != null and $fmInfo.loc != null) then
		($g.byLoc[($fmInfo.loc | tostring)] // null) as $fnL
		| if ($fnL == null or $fnL.state == "invalid") then
			{loc:null, ident:null, code:"FRONT_DANGLING"}
		  elif (($fmInfo.ident // "") != "" and (($fnL.identity // null) != $fmInfo.ident)) then
			{loc:null, ident:null, code:"IDENTITY_MISMATCH"}
		  elif ($fnL.state != null and $fnL.state != "ready") then
			{loc:null, ident:null, code:"FRONT_PENDING"}
		  else {loc:($fnL.locator), ident:null, code:null} end
	  else {loc:null, ident:null, code:"FRONT_DANGLING"} end;

def front_first($g; $r; $landingLoc):
	($r.front // "inherit") as $fm
	| if $fm == "none" then {loc:null, ident:null, code:null}
	  elif $fm == "fixed" then resolve_fixed_front($g; $r)
	  elif $fm == "inherit" then
		(if ($r.role == "service" and $r.family == "6" and $r.binding == "inherit") then
			($g.refByKey[($r.owner + "|" + $r.role + "|4")] // null)
		 else null end) as $r4
		| if ($r4 != null and $r4.front == "fixed") then resolve_fixed_front($g; $r4)
		  elif ($r4 != null and $r4.front == "none") then {loc:null, ident:null, code:null}
		  else
			(($g.extras[($landingLoc | tostring)] // {}).dialerRaw // "") as $dRaw
			| (parse_dialer($dRaw)) as $dp
			| if (($dp.invalid | not) and ($dp.stop | not)) then
				(($g.extras[($landingLoc | tostring)] // {}).dialerIdent // null) as $di
				| {loc:$dp.loc, ident:(if ($di != null and $di != "") then $di else null end), code:null}
			  elif $dp.invalid then {loc:null, ident:null, code:"INVALID_FRONT_TARGET"}
			  else {loc:null, ident:null, code:null} end
		  end
	  else {loc:null, ident:null, code:null} end;

def walk_loop($g; $seq; $cur; $expIdent):
	if $cur == null then {code:null, seq:$seq, cycle:[]}
	elif (($seq | index($cur)) != null) then
		(($seq | index($cur))) as $ix
		| {code:"CHAIN_CYCLE", seq:$seq, cycle:([($seq[$ix:][]), $cur] | map(key_of_loc($g; .)))}
	else
		($g.byLoc[($cur | tostring)] // null) as $cn
		| if ($cn == null or $cn.state == "invalid") then {code:"FRONT_DANGLING", seq:$seq, cycle:[]}
		  elif ($expIdent != null and $expIdent != "" and (($cn.identity // null) != $expIdent)) then
			{code:"IDENTITY_MISMATCH", seq:$seq, cycle:[]}
		  elif ($cn.state != null and $cn.state != "ready") then
			{code:"FRONT_PENDING", seq:$seq, cycle:[]}
		  elif (l3_meta_for_node($cn; $g.extras).isL3) then
			{code:"L3_FRONT_DISALLOWED", seq:$seq, cycle:[]}
		  else
			($seq + [$cur]) as $s2
			| if ($s2 | length) > 8 then {code:"CHAIN_DEPTH", seq:($s2[:8]), cycle:[]}
			  else
				(($g.extras[($cur | tostring)] // {}).dialerRaw // "") as $dr
				| (parse_dialer($dr)) as $dp
				| if $dp.invalid then {code:"INVALID_FRONT_TARGET", seq:$s2, cycle:[]}
				  elif $dp.stop then {code:null, seq:$s2, cycle:[]}
				  else
					(($g.extras[($cur | tostring)] // {}).dialerIdent // null) as $ndi0
					| walk_loop($g; $s2; $dp.loc; (if ($ndi0 != null and $ndi0 != "") then $ndi0 else null end))
				  end
			  end
		  end
	end;

def walk_chain($g; $landingLoc; $first):
	($g.byLoc[($landingLoc | tostring)] // null) as $ln
	| if ($ln == null or $ln.state == "invalid") then {code:"REFERENCE_DANGLING", seq:[$landingLoc], cycle:[]}
	  elif ($first.code != null) then {code:$first.code, seq:[$landingLoc], cycle:[]}
	  else walk_loop($g; [$landingLoc]; $first.loc; $first.ident)
	  end;

def expand_ref_chain($g; $r):
	(target_info($g; $r; 0)) as $t
	| if $t.kind == "none" then
		{code:$t.code, kind:"none", loc:null, seq:[], path:[], cycle:[], expected:$t.expected, observed:$t.observed}
	  elif $t.loc == null then
		{code:($t.code // "REFERENCE_DANGLING"), kind:"unresolved", loc:null, seq:[], path:[], cycle:[], expected:$t.expected, observed:$t.observed}
	  elif $t.kind == "unresolved" then
		{code:$t.code, kind:"unresolved", loc:$t.loc, seq:[$t.loc], path:[("loc:" + ($t.loc | tostring))], cycle:[], expected:$t.expected, observed:$t.observed}
	  else
		(front_first($g; $r; $t.loc)) as $f
		| (walk_chain($g; $t.loc; $f)) as $w
		| {code:$w.code, kind:"node", loc:$t.loc, seq:$w.seq,
		   path:([($w.seq | reverse)[] | key_of_loc($g; .)] | .[:8]), cycle:$w.cycle,
		   expected:$t.expected, observed:$t.observed}
	  end;

def walk_node_fronts($g; $landingLoc):
	(front_first($g; {front:"inherit", owner:"", role:"", family:"4", frontUid:null}; $landingLoc)) as $f
	| walk_chain($g; $landingLoc; $f);

def expand_node_chain($view; $landingLoc; $anytlsUdp; $edition):
	(make_graph($view; {}; $anytlsUdp; $edition; false)) as $g
	| (walk_node_fronts($g; $landingLoc)) as $w
	| {code:$w.code,
	   path:([($w.seq | reverse)[] | key_of_loc($g; .)] | .[:8]),
	   nodes:([($w.seq | reverse)[] | key_of_loc($g; .)] | .[:8]),
	   cycle:($w.cycle[:8])};

def effective_front($view; $r; $anytlsUdp; $edition):
	(make_graph($view; {}; $anytlsUdp; $edition; false)) as $g
	| (target_info($g; $r; 0)) as $t
	| if $t.loc == null then {effective:null, front:($r.front // "inherit"), collapsed:false}
	  else
		(front_first($g; $r; $t.loc)) as $f
		| {effective:(if $f.code == null then $f.loc else null end), front:($r.front // "inherit"), collapsed:false}
	  end;

def front_cap_at($g; $loc):
	(node_cap(($g.byLoc[($loc | tostring)] // {type:null}); $g.extras; $g.edition; $g.anytlsUdp) | .front);

def node_required_cap($r; $kvFlags):
	if ($r.role == "service" or $r.role == "ipv6" or $r.role == "webrtc") then "shunt"
	elif $r.role == "fallback" then (if ($kvFlags.mode == "7" or $kvFlags.mode == "") then "shunt" else "run" end)
	else "run" end;

def norm_patch($p):
	{hasType:(if ($p | type) == "object" then ($p | has("type")) else false end),
	 type:norm_type(if ($p | type) == "object" then $p.type else null end),
	 hasSsObfs:(if ($p | type) == "object" then (($p | has("ssObfs")) or ($p | has("ss_obfs"))) else false end),
	 ssObfs:(if ($p | type) == "object" then (if ($p.ssObfs | type) == "string" then $p.ssObfs elif ($p.ss_obfs | type) == "string" then $p.ss_obfs else "" end) else "" end)};

def norm_overrides($raw):
	if ($raw | type) != "object" then {}
	else reduce ($raw | to_entries)[] as $e ({}; .[$e.key] = norm_patch($e.value)) end;

def apply_overrides($view; $ovNorm):
	(reduce ($view.nodes // [])[] as $n ({nodes:[], extras:($view.extras // {})};
		(($ovNorm[($n.locator | tostring)] // null) // (if ($n.uid != null) then ($ovNorm[$n.uid] // null) else null end)) as $p
		| if $p == null then .nodes += [$n]
		  else
			(if $p.hasType then ($n + {type:$p.type}) else $n end) as $n2
			| .nodes += [$n2]
			| if $p.hasSsObfs then
				((.extras[($n.locator | tostring)]) // {}) as $exOld
				| .extras[($n.locator | tostring)] = ($exOld + {ssObfs:$p.ssObfs})
			  else . end
		  end)) as $acc
	| $view + {nodes:$acc.nodes, extras:$acc.extras};

def norm_incoming($n; $defSrc):
	(if ($n | type) != "object" then {} else $n end) as $o
	| (if ($o.locator | type) == "number" then $o.locator else ($o._id // $o.id // $o.locator // null) end) as $lraw
	| (norm_loc($lraw)) as $lt
	| {locator:$lt,
	   uid:(if ($o.uid | type) == "string" and ($o.uid | length) > 0 then $o.uid else null end),
	   identity:(if ($o.identity | type) == "string" and ($o.identity | length) > 0 then $o.identity elif ($o._identity | type) == "string" and ($o._identity | length) > 0 then $o._identity else null end),
	   source:(if ($o.source | type) == "string" and ($o.source | length) > 0 then $o.source elif ($o._profile_id | type) == "string" and ($o._profile_id | length) > 0 then $o._profile_id else $defSrc end),
	   type:norm_type($o.type),
	   hasSsObfs:(($o | has("ssObfs")) or ($o | has("ss_obfs"))),
	   ssObfs:(if ($o.ssObfs | type) == "string" then $o.ssObfs elif ($o.ss_obfs | type) == "string" then $o.ss_obfs else "" end)};

def overlay_draft($baseRefs; $draftRefs):
	(reduce $draftRefs[] as $d ({list:$baseRefs};
		($d.owner + "|" + $d.role + "|" + $d.family) as $k
		| ([range(0; (.list | length)) as $i | select((.list[$i].owner + "|" + .list[$i].role + "|" + .list[$i].family) == $k) | $i][0]) as $ix
		| if ($ix != null) then .list[$ix] = $d else .list += [$d] end)) as $acc
	| $acc.list;

def evaluate_candidate($g; $r; $candId; $removeLocs):
	(expand_ref_chain($g; $r)) as $cr
	| ($cr.seq) as $seq
	| ([$seq[] | select(. as $x | (($removeLocs | index($x)) != null))] | unique) as $removedInChain
	| ($g.byUid[$candId] // null) as $cand
	| if ($cand == null or ($cand.state != null and $cand.state != "ready")) then {ok:false, reason:"CANDIDATE_MISSING"}
	  elif (($removeLocs | index($cand.locator)) != null) then {ok:false, reason:"CANDIDATE_SELF"}
	  elif (($seq | length) == 0 or ($removedInChain | length) == 0) then {ok:false, reason:"IN_USE"}
	  elif (($removedInChain | length) > 1) then {ok:false, reason:"IN_USE"}
	  else
		([range(0; ($seq | length)) as $i | select(($removeLocs | index($seq[$i])) != null) | $i][0]) as $remIdx
		| if (($remIdx > 0) and (($seq[:$remIdx] | index($cand.locator)) != null)) then {ok:false, reason:"CANDIDATE_SELF"}
		  elif (($remIdx == 0) and ($r.front == "fixed") and (($seq[1:] | index($cand.locator)) != null)) then {ok:false, reason:"CANDIDATE_SELF"}
		  else
			(if ($remIdx == 0) then
				(front_first($g; $r; $cand.locator)) as $f0
				| (walk_chain($g; $cand.locator; $f0)) as $w0
				| {code:$w0.code, newSeq:$w0.seq}
			 else
				(walk_node_fronts($g; $cand.locator)) as $iw
				| if ($iw.code != null) then {code:$iw.code, newSeq:[]}
				  else {code:null, newSeq:($seq[:$remIdx] + $iw.seq + (if ($iw.seq | length) == 1 then $seq[($remIdx + 1):] else [] end))} end
			 end) as $built
			| if ($built.code != null) then {ok:false, reason:$built.code}
			  else
				($built.newSeq) as $newSeq
				| if (($newSeq | length) == 0) then {ok:false, reason:"REFERENCE_DANGLING"}
				  elif (($newSeq | length) > 8) then {ok:false, reason:"CHAIN_DEPTH"}
				  elif (($newSeq | unique | length) != ($newSeq | length)) then {ok:false, reason:"CHAIN_CYCLE"}
				  elif ([$newSeq[] | select(. as $x | (($removeLocs | index($x)) != null))] | length) > 0 then {ok:false, reason:"IN_USE"}
				  else
					(([ $newSeq[] | ($g.byLoc[(. | tostring)] // null) ] | map(select(. == null or (.state != null and .state != "ready"))) | length) > 0) as $missNode
					| if $missNode then {ok:false, reason:"REFERENCE_DANGLING"}
					  else
						($newSeq[0] | tostring) as $landKey
						| (node_cap(($g.byLoc[$landKey] // {type:null}); $g.extras; $g.edition; $g.anytlsUdp)[node_required_cap($r; $g.kvFlags)] == true) as $landOk
						| (reduce $newSeq[1:][] as $fl (true; . and front_cap_at($g; $fl))) as $frontsOk
						| if (($landOk | not) or ($frontsOk | not)) then {ok:false, reason:"CAPABILITY_LOSS"}
						  else {ok:true, path:[ ($newSeq | reverse)[] | key_of_loc($g; .) ]} end
					  end
				  end
			  end
		  end
	  end;

def list_repair_candidates($view; $r; $removeLocs; $roleBindings; $anytlsUdp; $edition):
	(make_graph($view; $roleBindings; $anytlsUdp; $edition; false)) as $g
	| (reduce ($view.nodes // [])[] as $n ({seen:{}, cands:[], rejected:{}};
		($n.uid // null) as $u
		| if ($u != null and ($u | type) == "string" and (.seen[$u] != true)) then
			.seen[$u] = true
			| (evaluate_candidate($g; $r; $u; $removeLocs)) as $res
			| if $res.ok then .cands += [$u] else .rejected[$u] = $res.reason end
		  else . end)) as $acc
	| {candidates:$acc.cands, rejected:$acc.rejected};

def is_rule_ref($r):
	($r.role != "system" and $r.role != "fallback" and $r.role != "backup" and $r.role != "webrtc" and $r.role != "ipv6");

def effective_rules($g; $refs; $removeLocs; $candidateId):
	(reduce $refs[] as $r ([]; if (is_rule_ref($r) and $r.active == true) then
		(expand_ref_chain($g; $r)) as $cr
		| ([$cr.seq[] | select(. as $x | (($removeLocs | index($x)) != null))] | length > 0) as $hit
		| if (($r.binding == "direct") or ($r.binding == "reject")) and ($cr.code == null) then
			. + [$r]
		  elif ($cr.kind == "node") and ($cr.code == null) and ($hit | not) then
			. + [$r]
		  elif ($cr.kind == "node") and ($cr.code == null) and $hit and ($candidateId != null)
		       and ($r.binding == "fixed" or $r.binding == "follow" or $r.binding == "inherit")
		       and (evaluate_candidate($g; $r; $candidateId; $removeLocs).ok == true) then
			. + [$r]
		  else . end
	  else . end)) as $out
	| $out;

def effective_rules($g; $refs; $removeLocs):
	effective_rules($g; $refs; $removeLocs; null);

def build_usage_graph($view; $roleBindings; $anytlsUdp; $edition):
	(make_graph($view; $roleBindings; $anytlsUdp; $edition; false)) as $g
	| (reduce ($g.refs)[] as $r ({paths:{}, nodeCons:{}, edgeList:[]};
		($r.owner + "|" + $r.role + "|" + $r.family) as $rk
		| (expand_ref_chain($g; $r)) as $cr
		| .paths[$rk] = $cr.path
		| ([$cr.seq[] | key_of_loc($g; .)] | unique) as $nks
		| .nodeCons = (reduce $nks[] as $k (.nodeCons; .[$k] = ((.[$k] // []) + [$rk])))
		| .edgeList += (if ($cr.seq | length) > 0 then
			[{from:("ref:" + $rk), to:key_of_loc($g; $cr.seq[0])}]
			+ [range(0; (($cr.seq | length) - 1)) as $i | {from:key_of_loc($g; $cr.seq[$i]), to:key_of_loc($g; $cr.seq[$i + 1])}]
		  else [] end))) as $acc
	| {edges: ($acc.edgeList | group_by(.from, .to) | map({from:.[0].from, to:.[0].to, count:length}) | sort_by(.from, .to)),
	   nodeConsumers: ($acc.nodeCons | with_entries(.value |= (unique | sort))),
	   paths: ($acc.paths)};

def graph_ref_targets($view; $roleBindings; $anytlsUdp; $edition):
	(make_graph($view; $roleBindings; $anytlsUdp; $edition; false)) as $g
	| [ $g.refs[] | . as $r | (expand_ref_chain($g; $r)) as $cr
		| {owner:$r.owner, role:$r.role, family:$r.family, binding:$r.binding, kind:$cr.kind,
		   locator:(if $cr.kind == "node" then $cr.loc else null end), path:$cr.path} ];

def safe_impact_item($viewName; $r; $status; $reason; $path):
	{view:$viewName, owner:safe_label($r.owner), role:safe_label($r.role),
	 family:(if ($r.family == "4" or $r.family == "6" or $r.family == "both") then $r.family else "both" end),
	 path:([($path // [])[:8][] | tostring | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:128]]), status:$status, reason:$reason};

def src_node_for($g; $r; $nT):
	if ($nT != null) then $nT elif ($r.locator != null) then ($g.byLoc[($r.locator | tostring)] // null) else null end;

def profile_chain_hit($g; $seq; $pSrcs):
	any($seq[]; . as $l | (($g.byLoc[($l | tostring)] // null).source // null) as $cs | ($cs != null and ($pSrcs | index($cs) != null)));

def eval_view($viewName; $view; $roleBindings; $anytlsUdp; $edition; $removeLocs; $candidateId; $opts):
	(make_graph($view; $roleBindings; $anytlsUdp; $edition; $opts.useRb)) as $g
	| (reduce ($g.refs)[] as $r ({impacts:[], issues:[]};
		. as $acc0
		| (expand_ref_chain($g; $r)) as $cr
		| ([$cr.seq[] | select(. as $x | (($removeLocs | index($x)) != null))]) as $hitLocs
		| (($hitLocs | length) > 0) as $hit
		| (if ($cr.loc != null) then ($g.byLoc[($cr.loc | tostring)] // null) else null end) as $nT
		| (if ($nT != null) then node_cap($nT; $g.extras; $edition; $anytlsUdp) else {run:false, shunt:false, front:false} end) as $tCap
		| (($opts.checkEdition and $r.active == true and (($cr.seq | length) > 0)
			and any($cr.seq[]; . as $hl | ($g.byLoc[($hl | tostring)] // null) as $hn
				| $hn != null and (node_cap($hn; $g.extras; $edition; $anytlsUdp).run == false)))) as $editionBad
		| ($tCap[node_required_cap($r; $g.kvFlags)] == true) as $tReqOk
		| (reduce $cr.seq[1:][] as $fl (true; . and front_cap_at($g; $fl))) as $frontCapsOk
		| ($opts.checkCap and $r.active == true and $nT != null and (($tReqOk | not) or ($frontCapsOk | not))) as $capLoss
		| (src_node_for($g; $r; $nT)) as $srcNode
		| ($opts.profileSources // []) as $pSrcs
		| (profile_chain_hit($g; $cr.seq; $pSrcs)) as $inProfChain
		| (($srcNode != null and ($pSrcs | index($srcNode.source) != null)) or $inProfChain) as $inProf
		| ($opts.quarantineLocs // []) as $qLocs
		| (([$cr.seq[] | select(. as $x | (($qLocs | index($x)) != null))] | length) > 0) as $inQuar
		| ($hit or ($cr.code != null and ($r.binding == "fixed" or $cr.kind != "none")) or ($r.active == true and ($editionBad or $capLoss))
			or ($opts.profileMode == "unbind" and $inProf)
			or ($opts.profileMode == "syncKeepOld" and $inProf and $r.active == true)
			or ($inQuar and $r.active == false)) as $include
		| if ($include | not) then . else
			($opts.allowCandidate and $candidateId != null and ($r.binding == "fixed" or $r.binding == "follow" or $r.binding == "inherit") and $hit) as $candTry
			| (if $candTry then evaluate_candidate($g; $r; $candidateId; $removeLocs) else {ok:false, reason:""} end) as $cres
			| (if ($opts.profileMode == "unbind" and $inProf and ($hit | not) and $cr.code == null) then
					{st:"ok", rs:"UNBIND_TO_LOCAL", p:$cr.path, blk:false}
				elif ($opts.profileMode == "syncKeepOld" and $inProf and $r.active == true) then
					{st:"unchanged", rs:$opts.syncKeepOldReason, p:$cr.path, blk:false}
				elif ($r.active == false) then
					(if ($candTry and $cres.ok) then {st:"changed", rs:"REPLACED", p:$cres.path, blk:false}
					 else {st:"paused", rs:(if ($cr.code != null) then $cr.code elif $editionBad then "ACTIVE_UNSUPPORTED" elif $inQuar then "QUARANTINE_FULL_ONLY" elif $hit then "TARGET_REMOVED" else "PAUSED" end), p:$cr.path, blk:false} end)
				else
					(if $candTry then
						(if $cres.ok then {st:"changed", rs:"REPLACED", p:$cres.path, blk:false}
						 else {st:"blocked", rs:$cres.reason, p:$cr.path, blk:true} end)
					 elif ($cr.code != null) then {st:"blocked", rs:$cr.code, p:$cr.path, blk:true}
					 elif $editionBad then {st:"blocked", rs:"ACTIVE_UNSUPPORTED", p:$cr.path, blk:true}
					 elif $capLoss then {st:"blocked", rs:"CAPABILITY_LOSS", p:$cr.path, blk:true}
					 elif $hit then {st:"blocked", rs:"IN_USE", p:$cr.path, blk:true}
					 else {st:"changed", rs:"UPDATED", p:$cr.path, blk:false} end)
				end) as $d
			| (safe_impact_item($viewName; $r; $d.st; $d.rs; $d.p)) as $imp
			| .impacts += [$imp]
			| if ($d.blk | not) then . else
				if ($d.rs == "IN_USE") then
					.issues += ([ $hitLocs[] as $hl | {code:"IN_USE", path:safe_issue_path($g; $hl), retry:"repair", writes:0, requestId:null, expected:null, observed:null} ])
				else
					.issues += [{code:$d.rs,
						path:(if ($d.rs == "CANDIDATE_SELF" or $d.rs == "CANDIDATE_MISSING") then "candidateId" else safe_ref_path($r) end),
						retry:"repair", writes:0, requestId:null,
						expected:(if ($d.rs == "IDENTITY_MISMATCH") then sanitize_prim($cr.expected) else null end),
						observed:(if ($d.rs == "IDENTITY_MISMATCH") then sanitize_prim($cr.observed) else null end)}]
				end
			  end
		  end)) as $acc
	| {impacts:$acc.impacts, issues:$acc.issues};

def clean_issues($issues):
	[ ($issues // [])[] | select(type == "object") | . as $i
	  | (nstr($i.code)) as $c0
	  | (nstr($i.path)) as $praw
	  | (issue_sensitive($c0; $praw)) as $sens
	  | {code:(if (($c0 | type) == "string") and ($c0 | test("^[A-Z0-9_]{1,64}$")) then $c0 else "SNAPSHOT_ISSUE" end),
	     path:clean_issue_path($praw; $sens),
	     retry:(if ($i.retry == "repair" or $i.retry == "preview") then $i.retry else "preview" end),
	     writes:0, requestId:null,
	     expected:(if $sens then null else sanitize_prim($i.expected) end),
	     observed:(if $sens then null else sanitize_prim($i.observed) end)} ];

def dedup_issues($issues):
	(reduce $issues[] as $i ({seen:{}, out:[]};
		($i.code + "|" + $i.path) as $k
		| if (.seen[$k] == true) then . else .seen[$k] = true | .out += [$i] end)) as $acc
	| $acc.out;

def dedup_items($items):
	(reduce $items[] as $i ({seen:{}, out:[]};
		($i.view + "|" + $i.owner + "|" + $i.role + "|" + $i.family + "|" + $i.status + "|" + $i.reason + "|" + ($i.path | join(","))) as $k
		| if (.seen[$k] == true) then . else .seen[$k] = true | .out += [$i] end)) as $acc
	| $acc.out;

def merge_unique_locs($arr):
	(reduce $arr[] as $x ([]; if (. | index($x)) == null then . + [$x] else . end)) as $out
	| $out | sort;

def norm_loaded($loaded; $ep):
	($loaded.kvProvided == true and $loaded.view != null) as $hasKv
	| if ($hasKv | not) then {known:false, reason:"LOADED_EVIDENCE_MISSING"}
	  elif ($ep.loadedRevision == null) then {known:false, reason:"LOADED_REVISION_UNKNOWN"}
	  else
		($loaded.evidence // null) as $ev
		| if ($ev == null or ($ev | type) != "object") then {known:false, reason:"LOADED_EVIDENCE_MISSING"}
		  elif (($ev | has("verified") and has("loadedRevision") and has("runEpoch") and has("bootId") and has("wanEpoch") and has("kvDigest")) | not) then {known:false, reason:"LOADED_EVIDENCE_MISSING"}
		  elif ($ev.verified != true) then {known:false, reason:"LOADED_EVIDENCE_UNVERIFIED"}
		  elif ($ev.loadedRevision == null or $ev.runEpoch == null or $ev.bootId == null or $ev.wanEpoch == null or $ev.kvDigest == null) then {known:false, reason:"LOADED_EVIDENCE_MISSING"}
		  elif ($ev.loadedRevision != $ep.loadedRevision or $ev.runEpoch != $ep.runEpoch or $ev.bootId != $ep.bootId or $ev.wanEpoch != $ep.wanEpoch) then {known:false, reason:"LOADED_EVIDENCE_STALE"}
		  elif ($ev.kvDigest != $loaded.kvDigest) then {known:false, reason:"LOADED_EVIDENCE_MISMATCH"}
		  elif ($loaded.view.state == "invalid") then {known:false, reason:"LOADED_SNAPSHOT_INVALID"}
		  else {known:true, reason:"OK"} end
	  end;

def refresh_context($op; $sim):
	if ($op != "subscription.refresh") then {mode:null, inc:null, profile:null}
	elif (($sim | has("refreshResult") | not) or ($sim.refreshResult | type) != "object") then {mode:"input_required", inc:null, profile:null}
	else ($sim.refreshResult) as $rr
	  | (if (($rr | type) == "object" and ($rr.profile | type) == "string" and ($rr.profile | length) > 0) then $rr.profile else null end) as $prof
	  | if ($rr.status == "unchanged") then {mode:"unchanged", inc:null, profile:$prof}
	    elif ($rr.status == "empty") then {mode:"empty", inc:null, profile:$prof}
	    elif ($rr.status == "failed") then {mode:"failed", inc:null, profile:$prof}
	    elif ($rr.status == "ok" and ($rr.nodes | type) == "array" and ($rr.nodes | length) > 0) then {mode:"ok", inc:$rr.nodes, profile:$prof}
	    elif ($rr.status == "ok" and ($rr.nodes | type) == "array" and ($rr.nodes | length) == 0) then {mode:"empty", inc:null, profile:$prof}
	    else {mode:"input_required", inc:null, profile:$prof} end
	end;

def refresh_ident_match($in; $nid; $nsrc):
	(($nid != null) and ($nid != "") and ($in.identity != null) and ($in.identity == $nid)
	 and (($in.source == null) or ($in.source == $nsrc)));

def refresh_plan($savedNodes; $subjects; $refCtx):
	if ($refCtx.mode == "ok" and $refCtx.inc != null) then
		(if ($refCtx.profile | type) == "string" and ($refCtx.profile | length) > 0 then [$refCtx.profile] else $subjects end) as $pSrcs
		| ($subjects[0] // null) as $p0
		| ([$refCtx.inc[] | norm_incoming(.; $p0)]) as $incN
		| (reduce $incN[] as $in ({};
			if ($in.locator != null) then .[($in.locator | tostring)] = ((.[$in.locator | tostring] // []) + [$in]) else . end)) as $byIncLoc
		| (reduce $savedNodes[] as $n ({extraRem:[], ov:{}, amb:false, conflicts:[]};
			. as $st0
			| ($n.locator | tostring) as $nls
			| ($byIncLoc[$nls] // []) as $atLoc
			| if (($pSrcs | index($n.source)) != null) then
				($n.identity // null) as $nid
				| (if ($nid == null or $nid == "") then [] else [$incN[] | select(refresh_ident_match(.; $nid; $n.source))] end) as $m
				| (if ($nid == null or $nid == "") then
						.amb = true
					elif (($m | length) == 1) then
						((if ($m[0].type != null) then {type:$m[0].type} else {} end)
						 + (if ($m[0].ssObfs != "") then {ssObfs:$m[0].ssObfs} else {} end)) as $patch
						| if ($patch | length) > 0 then .ov[$nls] = $patch else . end
					elif (($m | length) == 0) then
						.extraRem += [$n.locator]
					else .amb = true end)
				| ([ $atLoc[] | select(refresh_ident_match(.; $nid; $n.source) | not) ] | length) as $locOtherCnt
				| if ($locOtherCnt > 0 and ($st0.conflicts | index($n.locator)) == null) then .conflicts += [$n.locator] else . end
			  else
				if (($atLoc | length) > 0 and ($st0.conflicts | index($n.locator)) == null) then .conflicts += [$n.locator] else . end
			  end)) as $rp
		| $rp
	else {extraRem:[], ov:{}, amb:false, conflicts:[]} end;

def restore_same_node($occ; $in):
	(($occ.uid != null) and ($in.uid != null) and ($occ.uid == $in.uid)
	 and (($in.identity == null) or (($occ.identity // null) == $in.identity))
	 and (($in.source == null) or (($occ.source // null) == $in.source)));

def restore_apply($view; $restInRaw):
	([ ($restInRaw // [])[] | norm_incoming(.; null) | select(.locator != null) ]) as $restIn
	| (reduce $restIn[] as $in ({nodes:($view.nodes // []), extras:($view.extras // {}), conflicts:[]};
		. as $st
		| ($in.locator) as $iloc
		| ([range(0; ($st.nodes | length)) as $i | select($st.nodes[$i].locator == $iloc) | $i][0]) as $locIx
		| (if ($in.uid != null) then ([range(0; ($st.nodes | length)) as $i | select($st.nodes[$i].uid == $in.uid) | $i][0]) else null end) as $uidIx
		| if ($locIx == null and $uidIx == null) then
			.nodes += [{uid:$in.uid, source:($in.source // "local"), identity:$in.identity, locator:$iloc,
						type:$in.type, state:(if ($in.uid != null) then "ready" else "pending" end), connectionDigest:null}]
			| .extras[($iloc | tostring)] = {ssObfs:$in.ssObfs, dialerRaw:"", dialerIdent:""}
		  elif ($locIx == null) then
			($st.nodes[$uidIx]) as $occU
			| if (restore_same_node($occU; $in) | not) then
				(if ($st.conflicts | index($iloc)) == null then .conflicts += [$iloc] else . end)
			  else
				($uidIx) as $mi
				| (if ($in.type != null) then .nodes[$mi] = (.nodes[$mi] + {type:$in.type}) else . end)
				| (if ($in.hasSsObfs and $in.ssObfs != "") then (.nodes[$mi].locator | tostring) as $mls | .extras[$mls] = ((.extras[$mls] // {dialerRaw:"", dialerIdent:""}) + {ssObfs:$in.ssObfs}) else . end)
			  end
		  else
			($st.nodes[$locIx]) as $occ
			| if (restore_same_node($occ; $in) | not) then
				(if ($st.conflicts | index($iloc)) == null then .conflicts += [$iloc] else . end)
			  else
				($locIx) as $mi
				| .nodes[$mi] = ($occ + {type:(if ($in.type != null) then $in.type else $occ.type end)})
				| (if ($in.hasSsObfs and $in.ssObfs != "") then (.nodes[$mi].locator | tostring) as $mls | .extras[$mls] = ((.extras[$mls] // {dialerRaw:"", dialerIdent:""}) + {ssObfs:$in.ssObfs}) else . end)
			  end
		  end)) as $acc
	| $acc;

def norm_quarantine_list($raw):
	if ($raw | type) == "array" then
		[ $raw[] | select(type == "object") | norm_incoming(.; null) | select(.locator != null) ]
	elif ($raw | type) == "object" then
		[ $raw | to_entries[] | select(.value | type == "object") | . as $e
		  | (($e.value) + (if (($e.value.locator // $e.value._id // $e.value.id // $e.value.nodeId) == null and ($e.key | test("^[1-9][0-9]{0,8}$"))) then {locator:($e.key | tonumber)} else {} end)
		     + (if (($e.value.uid // null) == null and ($e.key | length) > 0 and ($e.key | test("^[0-9]+$") | not)) then {uid:$e.key} else {} end))
		  | norm_incoming(.; null) | select(.locator != null) ]
	else [] end;

def norm_tombstone_list($raw):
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
		  elif (.key | length) > 0 then {uid:.key, source:null, identity:null}
		  else empty end ]
	else [] end;

def tombstone_hits($incoming; $savedNodes; $tombs):
	if (($tombs | length) == 0 or ($incoming | length) == 0) then []
	else
		(reduce ($savedNodes // [])[] as $n ({}; .[($n.locator | tostring)] = $n)) as $sByLoc
		| [ $incoming[] as $ni
		    | ($sByLoc[($ni.locator | tostring)] // null) as $sn
		    | (($ni.uid != null) and any($tombs[]; .uid != null and .uid == $ni.uid)) as $uidHit
		    | (($sn != null) and ($sn.state == "ready") and ($sn.uid != null) and ($ni.uid != null) and ($sn.uid == $ni.uid) and ($uidHit | not)) as $alreadyActive
		    | (($ni.identity != null) and ($alreadyActive | not)
		       and any($tombs[]; .identity != null and .identity == $ni.identity and (.source == null or $ni.source == null or .source == $ni.source))) as $idHit
		    | select($uidHit or $idHit)
		    | $ni ]
	end;

def subject_resolve($savedNodes; $metaUidMap; $subjects):
	(reduce ($savedNodes // [])[] as $n ({}; if ($n.uid != null and ($n.uid | type) == "string" and ($n.uid | length) > 0) then .[$n.uid] = $n else . end)) as $byUid
	| (reduce ($savedNodes // [])[] as $n ({}; if ($n.locator != null) then .[($n.locator | tostring)] = $n else . end)) as $byLoc
	| (reduce ($metaUidMap // [])[] as $m ({}; if ($m.uid != null and ($m.uid | type) == "string" and ($m.uid | length) > 0) then .[$m.uid] = $m else . end)) as $mByUid
	| (reduce range(0; (($subjects // []) | length)) as $i ({locs:[], unresIdx:[], conflicts:[]};
		($subjects[$i]) as $s
		| ($byUid[$s] // null) as $n
		| ($mByUid[$s] // null) as $me
		| if ($n != null) then
			(($me != null and ($me.locator != null and $me.locator != $n.locator))
			 or ($me != null and ($me.source // null) != null and ($n.source // null) != null and $me.source != $n.source)
			 or ($me != null and ($me.identity // null) != null and ($n.identity // null) != null and $me.identity != $n.identity)) as $badM
			| if $badM then .conflicts += [{index:$i, loc:($me.locator // $n.locator), expected:$s, observed:($n.uid // null)}]
			  elif (.locs | index($n.locator)) == null then .locs += [$n.locator]
			  else . end
		  else
			(if ($me != null and ($me.locator | type) == "number") then ($byLoc[($me.locator | tostring)] // null) else null end) as $occ
			| if ($occ != null) then
				.conflicts += [{index:$i, loc:$me.locator, expected:$s, observed:(if ($occ.uid != null) then ($occ.uid | tostring) else ("loc:" + ($me.locator | tostring)) end)}]
			  else .unresIdx += [$i] end
		  end)) as $out
	| $out;

def compute_refs_plan_body($in):
	($in.saved) as $rootSaved
	| ($in.req) as $req
	| ($in.sim // {}) as $sim
	| (refresh_context($req.op; $sim)) as $refCtx
	| ($in.roleBindings // {}) as $roleBindings
	| ($in.metaUidMap // []) as $mumArr
	| ($req.candidateId // null) as $candidateId
	| ($in.edition // "full") as $baseEdition
	| ($in.anytlsUdp // "0") as $au
	| ($req.nextEdition // $baseEdition) as $capEdition
	| ($req.op) as $op
	| (subject_resolve($rootSaved.nodes; $mumArr; $req.subjects)) as $delRes
	| (if ($op == "delete" or $op == "batch.delete") then $delRes
	   elif ($op == "profile.purge" or $op == "profile.remove") then
			{unresIdx:[($req.subjects | to_entries)[] | select(. as $e | ([$rootSaved.nodes[] | select(.source == $e.value)] | length) == 0) | .key],
			 locs:(if ($op == "profile.purge") then [$rootSaved.nodes[] | select(.source as $s | ($req.subjects | index($s)) != null) | .locator] else [] end),
			 conflicts:[]}
	   else {unresIdx:[], locs:[], conflicts:[]} end) as $subjInfo
	| (refresh_plan(($rootSaved.nodes // []); $req.subjects; $refCtx)) as $refPlan
	| ($sim.nodeOverrides // {}) as $simOvBase
	| (reduce (($refPlan.ov // {}) | to_entries)[] as $e ($simOvBase; .[$e.key] = ((.[$e.key] // {}) + $e.value))) as $mergedOvRaw
	| (norm_overrides($mergedOvRaw)) as $mergedOv
	| (if ($in.hasKvPatch == true) then ($in.candidate // $rootSaved) else $rootSaved end) as $candBase0
	| (apply_overrides($candBase0; $mergedOv)) as $candBase1
	| ([ ($sim.restoreNodes // [])[] | select(((norm_incoming(.; null)) | .locator) != null) ]) as $restAllRaw
	| (if ($op == "restore" and ($req.subjects | length) > 0) then
		[$restAllRaw[] as $raw | (norm_incoming($raw; null)) as $ni | select((($ni.uid != null) and (($req.subjects | index($ni.uid)) != null)) or (($req.subjects | index(($ni.locator | tostring))) != null)) | $raw]
	   elif ($op == "restore") then $restAllRaw
	   else [] end) as $restInRaw
	| (if ($op == "edition.change" and $req.nextEdition == "full") then
		(norm_quarantine_list($in.metaQuarantine // []) + norm_quarantine_list($sim.quarantineIndex // []))
		| (reduce .[] as $q ({seen:{}, list:[]};
			(($q.locator | tostring) + "|" + ($q.uid // "")) as $qk
			| if .seen[$qk] == true then . else .seen[$qk] = true | .list += [$q] end) | .list)
	   else [] end) as $quarRestoreIn
	| (norm_tombstone_list($in.metaTombstones // []) + norm_tombstone_list($sim.tombstones // [])) as $allTombs
	| (if ($op == "restore") then restore_apply($candBase1; $restInRaw)
	   elif (($quarRestoreIn | length) > 0) then restore_apply($candBase1; $quarRestoreIn)
	   else {nodes:$candBase1.nodes, extras:$candBase1.extras, conflicts:[]} end) as $restAcc
	| (if ($op == "restore") then tombstone_hits([$restInRaw[] | norm_incoming(.; null) | select(.locator != null)]; ($rootSaved.nodes // []); $allTombs)
	   elif (($quarRestoreIn | length) > 0) then tombstone_hits($quarRestoreIn; ($rootSaved.nodes // []); $allTombs)
	   else [] end) as $tombHits
	| ($candBase1 + {nodes:$restAcc.nodes, extras:$restAcc.extras}) as $afterBaseView
	| (merge_unique_locs($subjInfo.locs + ($refPlan.extraRem // []))) as $removeLocs
	| ($afterBaseView.refs // []) as $candRefs
	| (if ($req.draftRefs | length) > 0 then overlay_draft($candRefs; $req.draftRefs) else $candRefs end) as $draftRefsAll
	| (($req.draftRefs | length) > 0 or ($in.hasKvPatch == true) or (($sim.nodeOverrides // {}) | length) > 0 or ($refPlan.ov | length) > 0 or $op == "restore" or ($refCtx.inc != null) or (($quarRestoreIn | length) > 0)) as $draftIncluded
	| (if $draftIncluded then $draftRefsAll else $candRefs end) as $proposedBaseRefs
	| (make_graph($afterBaseView + {refs:$proposedBaseRefs}; {}; $au; $capEdition; false)) as $afterGraph
	| (norm_loaded(($in.loaded // {}); $req.epoch)) as $lNorm
	| (if $lNorm.known then (make_graph($in.loaded.view; {}; $au; $capEdition; false)) else null end) as $loadedGraph
	| ([ $afterGraph.refs[] | select(.active == true) as $ar | expand_ref_chain($afterGraph; $ar) | .seq[] ]) as $activeChainLocs
	| (if ($loadedGraph != null) then [$loadedGraph.refs[] | select(.active == true) as $lr | expand_ref_chain($loadedGraph; $lr) | .seq[]] else [] end) as $lActiveChainLocs
	| (if ($op == "edition.change" and $req.nextEdition == "lite") then [$rootSaved.nodes[] | select(. as $fn | (LITE_TYPES | index($fn.type)) == null)] else [] end) as $fullOnlyNodes
	| ([$fullOnlyNodes[] | select(. as $fn | (($activeChainLocs + $lActiveChainLocs) | index($fn.locator)) == null)]) as $quarNodes
	| ([$quarNodes[] | .locator]) as $quarLocs
	| (make_graph($rootSaved; $roleBindings; $au; $baseEdition; false)) as $savedGraph0
	| (effective_rules($savedGraph0; $savedGraph0.refs; [])) as $effBefore0
	| (make_graph($afterBaseView + {refs:$proposedBaseRefs}; {}; $au; $capEdition; false)) as $proposedGraph
	| (effective_rules($proposedGraph; $proposedGraph.refs; $removeLocs; $candidateId)) as $effAfter0
	| ([$effBefore0[] | select(.binding == "direct") | .owner] | unique) as $dirB0
	| ([$effAfter0[] | select(.binding == "direct") | .owner] | unique) as $dirA0
	| (($dirB0 | length) > 0 and ($dirA0 | length) == 0) as $dirGone
	| (([$effBefore0[] | .owner] | unique | length) > 0 and ([$effAfter0[] | .owner] | unique | length) == 0) as $allRulesGone
	| ($proposedGraph.defRef // null) as $defAfter0
	| ($savedGraph0.defRef // null) as $defBefore0
	| ($dirGone or $allRulesGone
		or ($defBefore0 != null and ($defBefore0.binding == "reject" or $defBefore0.binding == "direct") and ($defAfter0 == null or $defAfter0.binding != $defBefore0.binding or $defAfter0.active != $defBefore0.active))) as $recompTriggered
	| {
		useRb:true, checkCap:false, checkEdition:($req.nextEdition != null),
		allowCandidate:true,
		profileSources:(if ($op == "profile.remove" or $op == "subscription.refresh") then $req.subjects else [] end),
		profileMode:(if ($op == "profile.remove") then "unbind" elif ($op == "subscription.refresh" and ($refCtx.mode == "failed" or $refCtx.mode == "empty")) then "syncKeepOld" else null end),
		syncKeepOldReason:(if ($refCtx.mode == "empty") then "EMPTY_RESULT_KEEP_OLD" else "KEEP_OLD_ON_SYNC_FAIL" end),
		quarantineLocs:$quarLocs
	  } as $baseEvalOpts
	| (eval_view("saved"; $rootSaved; $roleBindings; $au; $capEdition; $removeLocs; $candidateId; $baseEvalOpts)) as $savedEv
	| (if $lNorm.known then
			(eval_view("loaded"; $in.loaded.view; {}; $au; $capEdition; $removeLocs; null; ($baseEvalOpts + {useRb:false, allowCandidate:false, profileSources:[], profileMode:null, checkCap:false, checkEdition:($req.nextEdition != null)}))) as $lEv
			| {impacts:$lEv.impacts, issues:$lEv.issues}
	  else
			(if ($in.loaded.view != null) then (make_graph($in.loaded.view; {}; $au; $capEdition; false)) else null end) as $luGraph
			| (if ($luGraph != null) then
					[ $luGraph.refs[] | select(.active == true) as $lr | (expand_ref_chain($luGraph; $lr)) as $lcr
					  | select(($lcr.code != null) or ([$lcr.seq[] | select(. as $x | (($removeLocs | index($x)) != null))] | length) > 0)
					  | safe_impact_item("loaded"; $lr; "unknown"; $lNorm.reason; $lcr.path) ]
			  else [] end) as $luImp0
			| (if (($luImp0 | length) > 0) then $luImp0
			   else [$req.subjects[:16][] | {view:"loaded", owner:"loaded", role:"usage", family:"both", path:[.], status:"unknown", reason:$lNorm.reason}] end) as $luImp
			| {impacts:$luImp, issues:[{code:$lNorm.reason, path:"loaded", retry:"preview", writes:0, requestId:null, expected:null, observed:null}]}
	  end) as $loadedEv
	| (if $draftIncluded then
			(eval_view("draft"; ($afterBaseView + {refs:$draftRefsAll}); {}; $au; $capEdition; $removeLocs; $candidateId; ($baseEvalOpts + {useRb:false, checkCap:true, checkEdition:true}))) as $dEv
			| $dEv
	  else {impacts:[], issues:[]} end) as $draftEv
	| ([$quarNodes[] as $qn | {view:"saved", owner:"quarantine", role:"node", family:"both", path:[key_of_loc($savedGraph0; $qn.locator)], status:"changed", reason:"QUARANTINE_FULL_ONLY"}]) as $quarImp
	| ([$quarRestoreIn[] as $qi
		| select(($restAcc.conflicts | index($qi.locator)) == null
			and (([$candBase1.nodes[]? | select(.locator == $qi.locator or ($qi.uid != null and .uid == $qi.uid))] | length) == 0))
		| {view:"saved", owner:"quarantine", role:"node", family:"both",
		   path:[($qi.uid // ("loc:" + ($qi.locator | tostring)))], status:"changed", reason:"RESTORE_FULL_ONLY"}]) as $quarRestoreImp
	| ($savedEv.impacts + $quarImp + $quarRestoreImp) as $savedImpAll
	| ([$subjInfo.unresIdx[] as $i | {code:"SUBJECT_NOT_FOUND", path:("subjects." + ($i | tostring)), retry:"repair", writes:0, requestId:null, expected:null, observed:null}]) as $subjIss
	| ([$subjInfo.conflicts[] as $c | {code:"IDENTITY_MISMATCH", path:("subjects." + ($c.index | tostring)), retry:"repair", writes:0, requestId:null, expected:sanitize_prim($c.expected), observed:sanitize_prim($c.observed)}]) as $subjMismatchIss
	| ([$subjInfo.conflicts[] as $c | {view:"saved", owner:"subject", role:"identity", family:"both", path:[key_of_loc($savedGraph0; $c.loc)], status:"blocked", reason:"IDENTITY_MISMATCH"}]) as $subjMismatchImp
	| (if ($rootSaved.state == "invalid") then [{code:"SNAPSHOT_INVALID", path:"snapshot", retry:"repair", writes:0, requestId:null, expected:null, observed:null}] else [] end) as $invIss
	| ([$refPlan.conflicts[] as $l | {code:"IDENTITY_MISMATCH", path:safe_issue_path($savedGraph0; $l), retry:"repair", writes:0, requestId:null, expected:null, observed:null}]) as $refConfIss
	| ([$refPlan.conflicts[] as $l | {view:(if $draftIncluded then "draft" else "saved" end), owner:"refresh", role:"identity", family:"both", path:[key_of_loc($savedGraph0; $l)], status:"blocked", reason:"IDENTITY_MISMATCH"}]) as $refConfImp
	| (if ($refPlan.amb) then [{code:"AMBIGUOUS", path:"subscription.refresh", retry:"repair", writes:0, requestId:null, expected:null, observed:null}] else [] end) as $refAmbIss
	| (if ($op == "subscription.refresh" and $refCtx.mode == "failed") then [{code:"SUBSCRIPTION_SYNC_FAILED", path:"subscription.refresh", retry:"preview", writes:0, requestId:null, expected:null, observed:null}]
	   elif ($op == "subscription.refresh" and $refCtx.mode == "empty") then [{code:"SUBSCRIPTION_EMPTY_RESULT", path:"subscription.refresh", retry:"preview", writes:0, requestId:null, expected:null, observed:null}]
	   else [] end) as $syncIss
	| ($proposedGraph) as $pg0
	| ([$restAcc.conflicts[] as $l | {code:"MERGE_CONFLICT", path:safe_issue_path($pg0; $l), retry:"repair", writes:0, requestId:null, expected:null, observed:null}]) as $mergeIss
	| ([$restAcc.conflicts[] as $l | {view:(if $draftIncluded then "draft" else "saved" end), owner:"restore", role:"merge", family:"both", path:[key_of_loc($pg0; $l)], status:"blocked", reason:"MERGE_CONFLICT"}]) as $mergeImp
	| ([$tombHits[] as $th | {code:"TOMBSTONE_REUSED", path:("nodes." + ($th.uid // ("loc:" + ($th.locator | tostring)))), retry:"repair", writes:0, requestId:null, expected:null, observed:sanitize_prim($th.identity // $th.uid)}]) as $tombIss
	| ([$tombHits[] as $th | {view:(if $draftIncluded then "draft" else "saved" end), owner:"restore", role:"identity", family:"both", path:[($th.uid // ("loc:" + ($th.locator | tostring)))], status:"blocked", reason:"TOMBSTONE_REUSED"}]) as $tombImp
	| (if $recompTriggered then
			[{view:(if $draftIncluded then "draft" else "saved" end), owner:"def", role:"fallback", family:"both", path:[], status:"blocked", reason:"RECOMPILATION_REQUIRED"}]
	   else [] end) as $recompImp
	| (if $recompTriggered then [{code:"RECOMPILATION_REQUIRED", path:"routes.compile", retry:"preview", writes:0, requestId:null, expected:null, observed:null}] else [] end) as $recompIss
	| ($subjMismatchImp + $savedImpAll + $loadedEv.impacts + (if $draftIncluded then $draftEv.impacts else [] end) + $refConfImp + $mergeImp + $tombImp + $recompImp) as $allImpactsRaw
	| (([$allImpactsRaw[] | select(.status == "blocked" or .status == "unknown")] | length) > 0) as $anyImpactBlocked
	| ($lNorm.known and ([$loadedEv.impacts[] | select(.status == "blocked")] | length) == 0) as $loadedClear
	| (($subjInfo.unresIdx | length) > 0
		or (($subjInfo.conflicts // []) | length) > 0
		or ($rootSaved.state == "invalid")
		or ([$rootSaved.issues[]? | select(.code == "METADATA_REVISION_MISMATCH" or .code == "METADATA_STORAGE_DIGEST_MISMATCH" or .code == "CORRUPT_RULES" or .code == "CORRUPT_RULE_ENTRY" or .code == "TOMBSTONE_REUSED")] | length) > 0
		or ($op == "subscription.refresh" and ($refCtx.mode == "failed" or $refCtx.mode == "empty"))
		or ($refPlan.amb == true)
		or (($refPlan.conflicts | length) > 0)
		or (($restAcc.conflicts | length) > 0)
		or (($tombHits | length) > 0)
		or $recompTriggered) as $globalBlock
	| (($globalBlock or $anyImpactBlocked or ($loadedClear | not)) | not) as $allowed
	| (dedup_items($allImpactsRaw)) as $impFinal
	| (dedup_items([$impFinal[] | select(.reason as $r | ((LOSS_REASONS | index($r)) != null))])) as $lossFinal
	| (dedup_issues(clean_issues($rootSaved.issues + $savedEv.issues + $loadedEv.issues + $draftEv.issues + $subjIss + $subjMismatchIss + $invIss + $refConfIss + $refAmbIss + $syncIss + $mergeIss + $tombIss + $recompIss))) as $issFinal
	| ($allowed and (($impFinal | length) > 0 or $candidateId != null or ($removeLocs | length) > 0 or ($op == "delete" or $op == "batch.delete" or $op == "profile.remove" or $op == "profile.purge" or $op == "restore" or $op == "edition.change"))) as $reqConf
	| {allowed:$allowed, impacts:$impFinal, losses:$lossFinal, issues:$issFinal, requiresConfirm:$reqConf};

def compute_refs_plan:
	(.sim // {}) as $sim0
	| (.req) as $req0
	| (refresh_context($req0.op; $sim0)) as $rc0
	| if ($req0.op == "subscription.refresh" and $rc0.mode == "input_required") then
		{__fault:{code:"REFRESH_INPUT_REQUIRED", path:"refreshResult", retry:"preview", expected:null, observed:null}}
	  elif ($req0.op == "restore" and ((($sim0 | has("restoreNodes")) | not) or ($sim0.restoreNodes | type) != "array")) then
		{__fault:{code:"RESTORE_INPUT_REQUIRED", path:"restoreNodes", retry:"preview", expected:null, observed:null}}
	  else
		(compute_refs_plan_body(.))
	  end;

def model_envelope:
	compute_refs_plan
	| if (type == "object" and has("__fault")) then
		{v:1, method:"refs.plan", kind:"error",
		 data:{code:.__fault.code, path:.__fault.path, retry:.__fault.retry, writes:0, requestId:null, expected:.__fault.expected, observed:.__fault.observed}}
	  else {v:1, method:"refs.plan", kind:"response", data:.} end;
'


FSS4_REFS_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def valid_ep_str: (type == "string") and (length >= 1) and (length <= 128) and (all(explode[]; . >= 32 and . != 127));
def is_pos_loc: (type == "number") and (floor == .) and (. >= 1) and (. <= 999999999);
def is_id: (type == "string") and (test("^[A-Za-z0-9._:-]{1,128}$")) and (. != ".") and (. != "..");
def is_lbl: (type == "string") and (test("^[A-Za-z0-9._:-]{1,64}$")) and (. != ".") and (. != "..");
def fault($p): {__fault:{code:"INVALID_REQUEST", path:$p, retry:"preview"}};
def valid_draft_item($i):
	. as $x
	| if (($x | keys | sort) != (["owner","role","family","active","binding","uid","locator","front","frontUid"] | sort)) then "keys"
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
if $dupKeys then fault("request")
elif (length != 1 or (.[0] | type) != "object") then fault("request")
else
	(.[0]) as $r
	| if (($r | keys | sort) != (["v","method","kind","data"] | sort)) then fault("request")
	  elif (($r.v | type) != "number" or $r.v != 1) then fault("v")
	  elif ($r.method != "refs.plan") then fault("method")
	  elif ($r.kind != "request") then fault("kind")
	  elif (($r.data | type) != "object") then fault("data")
	  else
		($r.data) as $d
		| if (($d | keys | sort) != (["snapshotId","epoch","op","subjects","candidateId","nextEdition","draftRefs"] | sort)) then fault("data")
		  elif (($d.snapshotId | is_id) | not) then fault("data.snapshotId")
		  elif (($d.epoch | type) != "object") then fault("data.epoch")
		  elif (($d.epoch | keys | sort) != (["bootId","capabilityDigest","loadedRevision","resourceDigest","runEpoch","savedRevision","wanEpoch"] | sort)) then fault("data.epoch")
		  elif (($d.epoch.bootId | valid_ep_str) | not) or (($d.epoch.resourceDigest | valid_ep_str) | not) or (($d.epoch.capabilityDigest | valid_ep_str) | not) then fault("data.epoch")
		  elif (($d.epoch.wanEpoch | is_uint) | not) or (($d.epoch.runEpoch | is_uint) | not) or (($d.epoch.savedRevision | is_uint) | not) then fault("data.epoch")
		  elif (($d.epoch.loadedRevision != null) and (($d.epoch.loadedRevision | is_uint) | not)) then fault("data.epoch.loadedRevision")
		  elif ((["delete","batch.delete","profile.remove","profile.purge","subscription.refresh","restore","edition.change"] | index($d.op)) == null) then fault("data.op")
		  elif (($d.subjects | type) != "array" or ($d.subjects | length) > 512) then fault("data.subjects")
		  elif (([ $d.subjects[]? | is_id ] | all) | not) then fault("data.subjects")
		  elif (($d.subjects | unique | length) != ($d.subjects | length)) then fault("data.subjects")
		  elif (($d.op != "edition.change" and $d.op != "restore" and ($d.subjects | length) == 0)) then fault("data.subjects")
		  elif ($d.candidateId != null and ($d.candidateId | is_id | not)) then fault("data.candidateId")
		  elif ($d.nextEdition != null and $d.nextEdition != "full" and $d.nextEdition != "lite") then fault("data.nextEdition")
		  elif ($d.op == "edition.change" and ($d.nextEdition == null or ($d.nextEdition != "full" and $d.nextEdition != "lite"))) then fault("data.nextEdition")
		  elif (($d.draftRefs | type) != "array" or ($d.draftRefs | length) > 256) then fault("data.draftRefs")
		  else
			([ range(0; ($d.draftRefs | length)) as $i | (($d.draftRefs[$i] | valid_draft_item($i))) as $why | select($why != null) | {i:$i, why:$why} ][0]) as $bad
			| if $bad != null then fault("data.draftRefs.\($bad.i).\($bad.why)")
			  elif ([ $d.draftRefs[] | (.owner + "|" + .role + "|" + .family) ] | unique | length) != ($d.draftRefs | length) then fault("data.draftRefs")
			  else {data:$d}
			  end
		  end
	end
end
'

FSS4_REFS_KV_META_JQ='
def posloc($s): if ($s | type) == "string" and ($s | test("^[1-9][0-9]{0,8}$")) then ($s | tonumber) else null end;
def sstr($v): if $v == null then "" elif ($v | type) == "string" then $v else ($v | tostring) end;
def nes2($v): if $v == null then null elif ($v | type) == "string" then (if ($v | length) > 0 then $v else null end) else ($v | tostring) end;
def l3_kv_v6_ready($raw):
	any((sstr($raw) | split(",") | map(split(";")) | flatten | map(split(" ")) | flatten | map(split("\t")) | flatten)[];
		(sub("/[0-9]+$"; "") | gsub("^\\s+|\\s+$"; "")) as $s
		| ($s | contains(":")) and ($s | test("^[0-9A-Fa-f:.]+$")));
def l3_custom_json_meta($useJson; $rawJson):
	if ($useJson | not) or ($rawJson == "") then {}
	else
		((try ($rawJson | fromjson) catch (try ($rawJson | @base64d | fromjson) catch null))) as $j
		| (if ($j | type) == "object" then
			(if ($j.outbound | type) == "object" then $j.outbound
			 elif ($j.outbounds | type) == "array" and (($j.outbounds | length) > 0) then $j.outbounds[0]
			 else null end)
		   else null end) as $ob
		| (if ($ob | type) == "object" then (sstr($ob.protocol) | ascii_downcase) else "" end) as $p
		| if $p == "wireguard" then
			{customL3Proto:"wireguard", l3Proto:"wireguard",
			 l3V6Ready:(if (($ob.settings.address | type) == "array") then l3_kv_v6_ready(($ob.settings.address | map(tostring) | join(","))) else false end)}
		  elif $p == "masque" then
			(($ob.streamSettings.tlsSettings.alpn // []) | if type == "array" and length > 0 then (.[0] | tostring | ascii_downcase) else "h3" end) as $alpn
			| ($ob.streamSettings.masqueSettings.warp // null) as $warp
			| {customL3Proto:"masque", l3Proto:"masque", masqueAlpn:$alpn,
			   masqueMode:(if ($warp | type) == "object" then "warp" else "standard" end),
			   l3V6Ready:(if ($warp | type) == "object" then (if (($warp.address | type) == "array") then l3_kv_v6_ready(($warp.address | map(tostring) | join(","))) else false end) else true end)}
		  else {} end
	end;
def l3_doc_meta($doc):
	(sstr($doc.type)) as $t
	| if ($t == "10") then
		(sstr($doc.l3_proto) | ascii_downcase | if . == "masque" then "masque" else "wireguard" end) as $lp
		| (sstr($doc.masque_mode) | ascii_downcase | if . == "warp" then "warp" else "standard" end) as $mm
		| (sstr($doc.masque_alpn) | ascii_downcase | if . == "h2" then "h2" else "h3" end) as $ma
		| (sstr($doc.masque_ip_stack) | ascii_downcase | if . == "v4only" then "v4only" elif . == "v6only" then "v6only" else "dual" end) as $ms
		| (if $lp == "masque" then
			(if $mm == "warp" then l3_kv_v6_ready($doc.masque_local_addr) else ($ms != "v4only") end)
		   else l3_kv_v6_ready($doc.wg_local_addr) end) as $v6
		| {l3Proto:$lp, masqueMode:$mm, masqueAlpn:$ma, masqueIpStack:$ms, l3V6Ready:$v6,
		   wgMtu:sstr($doc.wg_mtu), wgFmMode:sstr($doc.wg_fm_mode),
		   l3HasFm:((sstr($doc.l3_finalmask_json) != "") or ($lp == "wireguard" and sstr($doc.wg_fm_mode) != "" and sstr($doc.wg_fm_mode) != "0"))}
	elif ($t == "4") then
		((sstr($doc.xray_use_json) == "1") or ($doc.xray_use_json == true)) as $xuj
		| if $xuj then l3_custom_json_meta(true; sstr($doc.xray_json)) else {} end
	elif ($t == "3") then
		((sstr($doc.v2ray_use_json) == "1") or ($doc.v2ray_use_json == true)) as $vuj
		| if $vuj then l3_custom_json_meta(true; sstr($doc.v2ray_json)) else {} end
	else
		{}
	end;
. as $kv
| (if ($kv.fss_data_schema // "") == "2" then 2 else 1 end) as $schema
| (if $schema == 2 then
		[$kv | to_entries[] | select(.key | test("^fss_node_[0-9]{1,9}$")) | (.key | sub("^fss_node_"; "") | tonumber) | select(. > 0)]
	 else
		[$kv | to_entries[] | select(.key | test("^ssconf_basic_.+_[0-9]{1,9}$")) | (.key | sub("^ssconf_basic_"; "") | capture("^.+_(?<id>[0-9]{1,9})$").id | tonumber) | select(. > 0)]
	 end | unique | sort) as $locs
| (reduce $locs[] as $l ({}; ($l | tostring) as $ls
	| if $schema == 2 then
		((try (($kv["fss_node_" + $ls] // "") | @base64d | fromjson) catch {}) | if type == "object" then . else {} end) as $doc
		| .[$ls] = ({ssObfs:sstr($doc.ss_obfs), dialerRaw:sstr($doc._dialer_proxy), dialerIdent:sstr($doc._dialer_proxy_identity),
			useJson:((sstr($doc.v2ray_use_json) == "1") or ($doc.v2ray_use_json == true) or (sstr($doc.xray_use_json) == "1") or ($doc.xray_use_json == true) or (sstr($doc.use_json) == "1") or ($doc.use_json == true))} + l3_doc_meta($doc))
	  else
		({type:$kv["ssconf_basic_type_" + $ls], l3_proto:$kv["ssconf_basic_l3_proto_" + $ls],
		  masque_mode:$kv["ssconf_basic_masque_mode_" + $ls], masque_alpn:$kv["ssconf_basic_masque_alpn_" + $ls],
		  masque_ip_stack:$kv["ssconf_basic_masque_ip_stack_" + $ls], masque_local_addr:$kv["ssconf_basic_masque_local_addr_" + $ls],
		  wg_local_addr:$kv["ssconf_basic_wg_local_addr_" + $ls], wg_mtu:$kv["ssconf_basic_wg_mtu_" + $ls],
		  wg_fm_mode:$kv["ssconf_basic_wg_fm_mode_" + $ls], l3_finalmask_json:$kv["ssconf_basic_l3_finalmask_json_" + $ls],
		  v2ray_use_json:$kv["ssconf_basic_v2ray_use_json_" + $ls], v2ray_json:$kv["ssconf_basic_v2ray_json_" + $ls],
		  xray_use_json:$kv["ssconf_basic_xray_use_json_" + $ls], xray_json:$kv["ssconf_basic_xray_json_" + $ls]}) as $s1doc
		| .[$ls] = ({ssObfs:sstr($kv["ssconf_basic_ss_obfs_" + $ls]), dialerRaw:sstr($kv["ssconf_basic__dialer_proxy_" + $ls]), dialerIdent:sstr($kv["ssconf_basic__dialer_proxy_identity_" + $ls]),
			useJson:((sstr($kv["ssconf_basic_v2ray_use_json_" + $ls]) == "1") or (sstr($kv["ssconf_basic_xray_use_json_" + $ls]) == "1") or (sstr($kv["ssconf_basic_use_json_" + $ls]) == "1"))} + l3_doc_meta($s1doc))
	  end)) as $extras
| (sstr($kv.ss_basic_shunt_default_dialer_node)) as $defFrontRaw
| ({"def|fallback|both": {raw:$defFrontRaw, loc:posloc($defFrontRaw), ident:sstr($kv.ss_basic_shunt_default_dialer_node_identity)}}) as $frontBase
| (sstr($kv.ss_basic_shunt_rules)) as $rulesRaw
| (try ($rulesRaw | fromjson) catch null) as $rulesJ1
| (if ($rulesJ1 | type) == "array" then $rulesJ1
   else
     ((try ($rulesRaw | @base64d | fromjson) catch null)) as $rulesJ2
     | if ($rulesJ2 | type) == "array" then $rulesJ2 else [] end
   end) as $rules
| (reduce range(0; ($rules | length)) as $ri ($frontBase;
	($rules[$ri]) as $r
	| if ($r | type) != "object" then . else
		((nes2($r.id) // nes2($r.owner) // ("rule_" + ($ri | tostring)))) as $owner
		| ((nes2($r.role) // "service")) as $role
		| .[($owner + "|" + $role + "|4")] = {raw:sstr($r.dialer_node_id), loc:posloc(sstr($r.dialer_node_id)), ident:sstr($r.dialer_node_identity)}
		| .[($owner + "|" + $role + "|6")] = {raw:sstr($r.ipv6_dialer_node_id), loc:posloc(sstr($r.ipv6_dialer_node_id)), ident:sstr($r.ipv6_dialer_node_identity)}
	  end)) as $fronts
| {extras:$extras, fronts:$fronts,
   kvFlags:{mode:sstr($kv.ss_basic_mode),
            sysRaw:(if $schema == 2 then sstr($kv.fss_node_current) else sstr($kv.ssconf_basic_node) end),
            legacySysLoc:posloc(if $schema == 2 then sstr($kv.fss_node_current) else sstr($kv.ssconf_basic_node) end),
            defFrontLoc:posloc($defFrontRaw),
            fallbackRaw:sstr($kv.ss_basic_shunt_default_node)}}'

fss4_refs_fault_envelope() {
	local jq_bin="$1" code="$2" path="$3" retry="$4"
	"${jq_bin}" -cn --arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
		'{v:1, method:"refs.plan", kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null, expected:null, observed:null}}'
}

fss4_refs_validate_request() {
	local jq_bin="$1" raw_file="$2" out="$3" dup_json
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${raw_file}" 2>/dev/null) || return 1
	case "${dup_json}" in
	true|false) ;;
	*) return 1 ;;
	esac
	"${jq_bin}" -s --argjson dupKeys "${dup_json}" "${FSS4_REFS_VALIDATE_JQ}" "${raw_file}" > "${out}" 2>/dev/null
}

# Read a local JSON object fixture strictly (single value, object, no duplicate keys).
fss4_refs_read_json_obj() {
	local jq_bin="$1" src="$2" dst="$3" dup_json
	[ -f "${src}" ] && [ -r "${src}" ] || return 1
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${src}" 2>/dev/null) || return 1
	[ "${dup_json}" = "false" ] || return 1
	"${jq_bin}" -e -s 'select(length == 1 and (.[0] | type) == "object") | .[0]' "${src}" > "${dst}" 2>/dev/null
}

# Run PR1 phase A/B/canon stages on a kv object JSON file (pure data, no DBus).
# Writes <out_dir>/pb.json, <out_dir>/canon.json, <out_dir>/view.json and <out_dir>/kvsha.txt.
fss4_refs_compute_from_kv() (
	local jq_bin="$1" sha_bin="$2" kv_file="$3" meta_raw_file="$4" meta_present="$5" um_file="$6" epoch_file="$7" out_dir="$8"
	local kvsha epoch_json req_schema req_saved_rev c_loc c_b64 c_digest
	mkdir -p "${out_dir}" || return 1
	"${jq_bin}" -cS 'if type != "object" then {} else with_entries(select(.value != null) | .value |= (if type == "string" then . else tostring end)) end' "${kv_file}" > "${out_dir}/canon.json" 2>/dev/null || return 1
	kvsha="$(fss4_sha256_stdin "${sha_bin}" < "${out_dir}/canon.json")" || return 1
	printf '%s\n' "${kvsha}" > "${out_dir}/kvsha.txt"
	"${jq_bin}" -n --slurpfile kv "${out_dir}/canon.json" "${FSS4_PHASE_A_JQ}" > "${out_dir}/pa.json" 2>/dev/null || return 1

	: > "${out_dir}/digests.jsonl"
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

	"${jq_bin}" -c --slurpfile ep "${epoch_file}" --slurpfile um "${um_file}" --arg sd "${kvsha}" '
		(. as $m | if ($m | type) == "object" then $m else {} end)
		| .uidMap = (if (.uidMap != null and ((.uidMap | type) == "array" or (.uidMap | type) == "object")) then .uidMap else ($um[0] // []) end)
		| .revision = ($ep[0].savedRevision)
		| .storageDigest = $sd
	' "${meta_raw_file}" > "${out_dir}/meta_in.json" 2>/dev/null || return 1
	"${jq_bin}" -Rs --arg present "1" "${FSS4_META_JQ}" "${out_dir}/meta_in.json" > "${out_dir}/meta.json" 2>/dev/null || return 1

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

# Sourced pure helper: run a jq filter with FSS4_REFS_PURE_JQ definitions on JSON stdin or file.
fss4_refs_pure() (
	local filter="$1" input="${2:-}" jq_bin prog
	jq_bin="$(fss4_pick_jq)" || return 1
	prog="$(printf '%s\n%s\n' "${FSS4_REFS_PURE_JQ}" "${filter}")" || return 1
	if [ -n "${input}" ]; then
		"${jq_bin}" -c "${prog}" "${input}"
	else
		"${jq_bin}" -c "${prog}"
	fi
)

fss4_refs_capability_matrix() {
	local edition="${1:-full}" anytls_udp="${2:-0}" jq_bin prog
	jq_bin="$(fss4_pick_jq)" || return 1
	prog="$(printf '%s\ncapability_matrix($ed; $au)\n' "${FSS4_REFS_PURE_JQ}")" || return 1
	"${jq_bin}" -cn --arg ed "${edition}" --arg au "${anytls_udp}" "${prog}"
}

fss4_refs_plan() (
	umask 077
	local jq_bin sha_bin work meta_path meta_present_pre meta_present_post meta_hash_pre meta_hash_post meta_present meta_raw_json
	local anytls_list anytls_udp schema base_edition edition_json fault_path d_pre d_post line
	local has_kv_patch loaded_kv_provided loaded_kv_sha_json loaded_kv_sha_val loaded_view_file candidate_view_file
	jq_bin="$(fss4_pick_jq)" || {
		printf '%s\n' '{"v":1,"method":"refs.plan","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	}
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_refs_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	fi
	sha_bin="$(fss4_pick_sha256)" || {
		fss4_refs_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	if ! fss4_has_fn fss4_snapshot_read; then
		fss4_refs_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "snapshot.sh" "repair"
		return 0
	fi

	work="$(fss4_mktemp_dir "fss4-refs" 2>/dev/null)" || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw"
	if ! fss4_refs_validate_request "${jq_bin}" "${work}/req.raw" "${work}/req.valid.json"; then
		fss4_refs_fault_envelope "${jq_bin}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if "${jq_bin}" -e 'has("__fault")' "${work}/req.valid.json" >/dev/null 2>&1; then
		fault_path="$("${jq_bin}" -r '.__fault.path' "${work}/req.valid.json" 2>/dev/null || printf 'request')"
		case "${fault_path}" in
		*[!A-Za-z0-9_.:-]*) fault_path="request" ;;
		esac
		fss4_refs_fault_envelope "${jq_bin}" "INVALID_REQUEST" "${fault_path}" "preview"
		return 0
	fi
	"${jq_bin}" -c '.data' "${work}/req.valid.json" > "${work}/data_in.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data" "preview"
		return 0
	}

	# Optional local read-only simulation fixtures (never written by refs.plan).
	printf '{}\n' > "${work}/store.json"
	if [ -n "${FSS4_MOCK_STORE_FILE:-}" ] && [ -f "${FSS4_MOCK_STORE_FILE}" ]; then
		if ! fss4_refs_read_json_obj "${jq_bin}" "${FSS4_MOCK_STORE_FILE}" "${work}/store.json"; then
			fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "mockStore" "preview"
			return 0
		fi
	fi
	printf '{}\n' > "${work}/sim_file.json"
	if [ -n "${FSS4_REFS_SIM_FILE:-}" ]; then
		if [ ! -f "${FSS4_REFS_SIM_FILE}" ] || ! fss4_refs_read_json_obj "${jq_bin}" "${FSS4_REFS_SIM_FILE}" "${work}/sim_file.json"; then
			fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "sim" "preview"
			return 0
		fi
	fi
	"${jq_bin}" -c -n --slurpfile st "${work}/store.json" --slurpfile sf "${work}/sim_file.json" '
		($st[0]) as $s
		| (reduce ["loadedKv","loadedEvidence","loadedRevision","nodeOverrides","refreshResult","restoreNodes","kvPatch","anytlsUdp","edition","uidMap","quarantineIndex","tombstones"][] as $k ({};
			if ($s | has($k)) then .[$k] = $s[$k] else . end)) as $fromStore
		| ($fromStore + $sf[0])
	' > "${work}/sim.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "sim" "preview"
		return 0
	}

	base_edition="$("${jq_bin}" -r 'if (.edition // "") == "lite" then "lite" else "full" end' "${work}/sim.json")"
	printf '%s\n' "${base_edition}" > "${work}/base_edition.txt"

	# Collect kv + metadata hash twice around snapshot.read to guarantee extras, metadata, and snapshot share one storage state.
	mkdir -p "${work}/pre" "${work}/post" 2>/dev/null || true
	meta_path="$(fss4_metadata_path)"
	meta_present_pre="0"
	: > "${work}/pre_meta.raw"
	if [ -n "${meta_path}" ] && [ -f "${meta_path}" ] && [ -r "${meta_path}" ]; then
		if cat "${meta_path}" > "${work}/pre_meta.raw" 2>/dev/null; then
			meta_present_pre="1"
		fi
	fi
	meta_hash_pre="$(fss4_sha256_stdin "${sha_bin}" < "${work}/pre_meta.raw")" || {
		fss4_refs_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	fss4_collect_kv "${work}/pre" "${jq_bin}" > "${work}/pre_snapshot.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	anytls_list="$(dbus list ss_basic_anytls_udp 2>/dev/null || true)"
	anytls_udp=""
	while IFS= read -r line || [ -n "${line}" ]; do
		if [ "${line%%=*}" = "ss_basic_anytls_udp" ] && [ "${line}" != "${line#*=}" ]; then
			anytls_udp="${line#*=}"
		fi
	done <<EOF_ANYTLS
${anytls_list}
EOF_ANYTLS

	schema="$("${jq_bin}" -r 'if (.fss_data_schema // "") == "2" then 2 else 1 end' "${work}/pre/allkv.json")"
	edition_json="$(printf '"%s"' "${base_edition}")"
	"${jq_bin}" -c -n --slurpfile d "${work}/data_in.json" --argjson schema "${schema}" --argjson ed "${edition_json}" \
		'{v:1, method:"snapshot.read", kind:"request", data:{schema:$schema, edition:$ed, view:"saved", snapshotId:$d[0].snapshotId, epoch:$d[0].epoch}}' \
		> "${work}/snap_req.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "INVALID_REQUEST" "data" "preview"
		return 0
	}
	fss4_snapshot_read < "${work}/snap_req.json" > "${work}/snap_out.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "snapshotExec" "preview"
		return 0
	}
	if [ ! -s "${work}/snap_out.json" ]; then
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "snapshotEmpty" "preview"
		return 0
	fi
	if "${jq_bin}" -e '.kind == "error"' "${work}/snap_out.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '{v:1, method:"refs.plan", kind:"error", data:.data}' "${work}/snap_out.json"
		return 0
	fi

	fss4_collect_kv "${work}/post" "${jq_bin}" > "${work}/post_snapshot.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	meta_present_post="0"
	: > "${work}/post_meta.raw"
	if [ -n "${meta_path}" ] && [ -f "${meta_path}" ] && [ -r "${meta_path}" ]; then
		if cat "${meta_path}" > "${work}/post_meta.raw" 2>/dev/null; then
			meta_present_post="1"
		fi
	fi
	meta_hash_post="$(fss4_sha256_stdin "${sha_bin}" < "${work}/post_meta.raw")" || {
		fss4_refs_fault_envelope "${jq_bin}" "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	d_pre="$(fss4_sha256_stdin "${sha_bin}" < "${work}/pre/allkv.json")"
	d_post="$(fss4_sha256_stdin "${sha_bin}" < "${work}/post/allkv.json")"
	if [ -z "${d_pre}" ] || [ "${d_pre}" != "${d_post}" ] || [ "${meta_present_pre}" != "${meta_present_post}" ] || [ -z "${meta_hash_pre}" ] || [ "${meta_hash_pre}" != "${meta_hash_post}" ]; then
		fss4_refs_fault_envelope "${jq_bin}" "CONFLICT" "epoch" "preview"
		return 0
	fi

	meta_present="0"
	printf '{}\n' > "${work}/meta_parsed.json"
	if [ "${meta_present_post}" = "1" ]; then
		if fss4_refs_read_json_obj "${jq_bin}" "${work}/post_meta.raw" "${work}/meta_parsed.json"; then
			meta_present="1"
		else
			printf '{}\n' > "${work}/meta_parsed.json"
		fi
	fi
	meta_raw_json="${work}/meta_parsed.json"

	"${jq_bin}" -Rs --arg present "${meta_present}" "${FSS4_META_JQ}" "${meta_raw_json}" 2>/dev/null | \
		"${jq_bin}" -c '{mum: [.allEntries[]? | {uid, locator, source, identity}], rb: (.roleBindings // {}), tombs: (.tombstones // []), quar: (.quarantineIndex // [])}' > "${work}/meta_inner.json" 2>/dev/null || printf '{"mum":[],"rb":{},"tombs":[],"quar":[]}\n' > "${work}/meta_inner.json"
	"${jq_bin}" -c '.mum' "${work}/meta_inner.json" > "${work}/meta_uidmap.json" 2>/dev/null || printf '[]\n' > "${work}/meta_uidmap.json"
	"${jq_bin}" -c '.rb' "${work}/meta_inner.json" > "${work}/role_bindings.json" 2>/dev/null || printf '{}\n' > "${work}/role_bindings.json"
	"${jq_bin}" -c '.tombs' "${work}/meta_inner.json" > "${work}/meta_tombstones.json" 2>/dev/null || printf '[]\n' > "${work}/meta_tombstones.json"
	"${jq_bin}" -c '.quar' "${work}/meta_inner.json" > "${work}/meta_quarantine.json" 2>/dev/null || printf '[]\n' > "${work}/meta_quarantine.json"

	printf '[]\n' > "${work}/um_fallback.json"
	"${jq_bin}" -c 'if (.uidMap | type) == "array" then .uidMap else [] end' "${work}/sim.json" > "${work}/um_fallback.json" 2>/dev/null || printf '[]\n' > "${work}/um_fallback.json"
	"${jq_bin}" -c '.epoch' "${work}/data_in.json" > "${work}/epoch.json"

	"${jq_bin}" "${FSS4_REFS_KV_META_JQ}" "${work}/post/allkv.json" > "${work}/saved_meta_extras.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "savedExtras" "preview"
		return 0
	}
	"${jq_bin}" -c -n --slurpfile s "${work}/snap_out.json" --slurpfile x "${work}/saved_meta_extras.json" \
		'{state:$s[0].data.state, nodes:$s[0].data.nodes, refs:$s[0].data.refs, issues:$s[0].data.issues, extras:$x[0].extras, fronts:$x[0].fronts, kvFlags:$x[0].kvFlags}' \
		> "${work}/saved_view.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "snapshot" "preview"
		return 0
	}

	printf '{}\n' > "${work}/kv_patch.json"
	"${jq_bin}" -c 'if (.kvPatch | type) == "object" then .kvPatch else {} end' "${work}/sim.json" > "${work}/kv_patch.json"
	has_kv_patch="$("${jq_bin}" -r 'if length > 0 then "true" else "false" end' "${work}/kv_patch.json")"
	if [ "${has_kv_patch}" = "true" ]; then
		"${jq_bin}" -c --slurpfile p "${work}/kv_patch.json" '
			. as $kv | reduce ($p[0] | to_entries)[] as $e ($kv; if $e.value == null then del(.[$e.key]) else .[$e.key] = ($e.value | tostring) end)
		' "${work}/post/allkv.json" > "${work}/cand_kv.json"
		if ! fss4_refs_compute_from_kv "${jq_bin}" "${sha_bin}" "${work}/cand_kv.json" "${meta_raw_json}" "${meta_present}" "${work}/um_fallback.json" "${work}/epoch.json" "${work}/cand_calc"; then
			fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "candidate" "preview"
			return 0
		fi
		candidate_view_file="${work}/cand_calc/view.json"
	else
		candidate_view_file="${work}/saved_view.json"
	fi

	printf 'null\n' > "${work}/loaded_view.json"
	loaded_kv_provided="$("${jq_bin}" -r 'if (.loadedKv | type) == "object" then "true" else "false" end' "${work}/sim.json")"
	loaded_kv_sha_json="null"
	if [ "${loaded_kv_provided}" = "true" ]; then
		"${jq_bin}" -c '.loadedKv' "${work}/sim.json" > "${work}/loaded_kv_raw.json"
		if ! fss4_refs_compute_from_kv "${jq_bin}" "${sha_bin}" "${work}/loaded_kv_raw.json" "${meta_raw_json}" "${meta_present}" "${work}/um_fallback.json" "${work}/epoch.json" "${work}/loaded_calc"; then
			fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "loadedKv" "preview"
			return 0
		fi
		loaded_kv_sha_val="$(cat "${work}/loaded_calc/kvsha.txt")"
		loaded_kv_sha_json="\"${loaded_kv_sha_val}\""
		loaded_view_file="${work}/loaded_calc/view.json"
	else
		loaded_view_file="${work}/loaded_view.json"
	fi

	"${jq_bin}" -c -n \
		--slurpfile req "${work}/data_in.json" \
		--slurpfile sim "${work}/sim.json" \
		--slurpfile sv "${work}/saved_view.json" \
		--slurpfile cv "${candidate_view_file}" \
		--slurpfile lv "${loaded_view_file}" \
		--slurpfile mum "${work}/meta_uidmap.json" \
		--slurpfile rb "${work}/role_bindings.json" \
		--slurpfile mt "${work}/meta_tombstones.json" \
		--slurpfile mq "${work}/meta_quarantine.json" \
		--arg au "${anytls_udp}" \
		--arg baseEdition "${base_edition}" \
		--argjson hasKvPatch "${has_kv_patch}" \
		--argjson kvProvided "${loaded_kv_provided}" \
		--argjson kvShaStr "${loaded_kv_sha_json}" \
		'($sim[0]) as $s
		 | {req:$req[0],
		    anytlsUdp:(if ($s.anytlsUdp | type) == "string" then $s.anytlsUdp else $au end),
		    edition:$baseEdition,
		    hasKvPatch:$hasKvPatch,
		    metaUidMap:$mum[0],
		    roleBindings:$rb[0],
		    metaTombstones:$mt[0],
		    metaQuarantine:$mq[0],
		    saved:$sv[0],
		    candidate:$cv[0],
		    loaded:{kvProvided:$kvProvided, kvDigest:$kvShaStr, evidence:(if ($s.loadedEvidence != null and ($s.loadedEvidence | type) == "object") then $s.loadedEvidence else null end), view:$lv[0]},
		    sim:($s + {nodeOverrides:(if ($s.nodeOverrides | type) == "object" then $s.nodeOverrides else {} end)})}' \
		> "${work}/model_input.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelInput" "preview"
		return 0
	}

	if [ "${FSS4_TEST_MODE:-}" = "1" ] && [ -n "${FSS4_REFS_MODEL_OUT:-}" ]; then
		cat "${work}/model_input.json" > "${FSS4_REFS_MODEL_OUT}" 2>/dev/null || true
	fi

	printf '%s\nmodel_envelope\n' "${FSS4_REFS_PURE_JQ}" > "${work}/model.jq"
	"${jq_bin}" -c -f "${work}/model.jq" "${work}/model_input.json" > "${work}/model_out.json" 2>/dev/null || {
		fss4_refs_fault_envelope "${jq_bin}" "STORAGE_READ_ERROR" "modelExec" "preview"
		return 0
	}
	cat "${work}/model_out.json"
	return 0
)

if [ "${0##*/}" = "ss_fss4_refs.sh" ]; then
	if [ "$#" -gt 1 ]; then
		fss4_refs_fault_envelope "$(fss4_pick_jq 2>/dev/null || printf jq)" "INVALID_REQUEST" "request" "preview" 2>/dev/null || true
		exit 0
	fi
	case "${1:-refs.plan}" in
	refs.plan)
		fss4_refs_plan
		;;
	*)
		fss4_refs_fault_envelope "$(fss4_pick_jq 2>/dev/null || printf jq)" "INVALID_REQUEST" "method" "preview" 2>/dev/null || true
		;;
	esac
fi
