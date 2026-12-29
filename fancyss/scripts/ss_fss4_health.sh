#!/bin/sh

# Fancyss Horizon 4.0 sample attribution, pure health.evaluate and server-only health.handoff (#109).
# Strict CLI entry: printf '%s' "$req" | sh ss_fss4_health.sh health.evaluate|health.handoff
# Sourced pure model: . ss_fss4_health.sh && fss4_health_pure '<jq filter>' [model.json]
# Server context for pure execution is read-only from FSS4_HEALTH_CTX_FILE (grant, proofs, round,
# currentEpoch, verification). Client data never supplies grant/proof context. No dbus writes,
# service, probes, cron, process changes, business files, flash logs, or network calls are made.
# Model scratch lives only in private temp dirs under TMPDIR and is removed on exit. Test model detail is
# written only when FSS4_TEST_MODE=1 and FSS4_HEALTH_DETAIL_OUT points inside TMPDIR.

FSS4_HEALTH_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_HEALTH_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_hl_common in "${FSS4_COMMON_SH:-}" "${FSS4_HEALTH_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_hl_common}" ] && [ -f "${fss4_hl_common}" ] && [ "${fss4_hl_common##*/}" != "ss_fss4_health.sh" ]; then
			. "${fss4_hl_common}"
			break
		fi
	done
	unset fss4_hl_common
fi

FSS4_HEALTH_PURE_JQ='def hl_epoch_keys: ["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"];
def hl_envelope_keys: ["v","method","kind","data"];
def hl_fault_keys: ["code","path","retry","writes","requestId","expected","observed"];
def hl_sample_keys: ["sampleId","seq","batchId","epoch","source","uid","target","family","method","protocol","connectionDigest","chainDigest","sampledAt","monoMs","result","latencyMs","layer"];
def hl_policy_keys: ["mode","grantId","action","strategy","backup","consecutive","countWindow","maxFailures","meanWindow","maxMeanMs","testPeriodSec","intervalClass","historyLines"];
def hl_cand_meta_keys: ["uid","protocol","connectionDigest","chainDigest","sampleSource","locator","type","ssObfs","edition","state","compatible","capOk","supported","protocolOk","linkOk","chainOk","frontOk","ok","missing","exists","identityValid","idReused","expectedUid","shuntRequired","cycle","code","skipChainCheck","chainChecked","identity"];
def hl_cand_entry_keys: hl_cand_meta_keys + ["samples","sample","meta"];
def hl_eval_data_keys: ["epoch","policy","window","candidates","nowMs","order","system","cooldownUntilMs","attempts","successStreak","warmupRemaining","eventId"];
def hl_eval_out_keys: ["eventId","decision","hits","candidate","reason","rejected","cooldownUntilMs","requestId","successStreak","attempts","warmupRemaining"];
def hl_handoff_data_keys: ["eventId","sampleId","epoch","grantId","candidate","verifiedPathDigest","followOwners","proofId"];
def hl_decisions: ["ignore","warmup","notify","hold","verify_candidate","request_action"];
def hl_ok_results: ["ok","S","success"];
def hl_fail_results: ["timeout","T","fail","F","failure","error","failed"];
def hl_t_values: [100,150,200,250,300,350,400,450,500,1000];
def hl_w_values: [10,15,20];
def hl_period_values: [900,1200,1800,3600];
def hl_history_values: [1000,2000,3000,4000];

def hl_in($arr; $v): ($arr | index($v)) != null;
def hl_alt($a; $b): if $a == null then $b else $a end;
def hl_exact($o; $ks): ($o | type) == "object" and (($o | keys | sort) == ($ks | sort));
def hl_is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def hl_clean_str($m): (type == "string") and (length <= $m) and all(explode[]; . >= 32);
def hl_nonempty($m): hl_clean_str($m) and (length > 0);
def hl_is_id: (type == "string") and test("^[A-Za-z0-9._:-]{1,128}$") and (. != ".") and (. != "..");
def hl_uniq: reduce .[] as $x ([]; if index($x) == null then . + [$x] else . end);
def hl_numval:
  if type == "number" then .
  elif type == "string" and test("^-?[0-9]+$") then tonumber
  else null end;

def hl_canon:
  if type == "object" then . as $o | "{" + ([$o | keys[] | . as $k | (($k | tojson) + ":" + (($o | getpath([$k])) | hl_canon))] | join(",")) + "}"
  elif type == "array" then "[" + ([.[] | hl_canon] | join(",")) + "]"
  else tojson end;
def hl_hex8($n): [range(0;8) as $i | ((($n / pow(2; 4*(7-$i))) | floor) % 16) as $x | ("0123456789abcdef")[$x:($x+1)]] | join("");
def hl_lane($seed; $mul; $s): reduce ($s | explode)[] as $b ($seed; ((. * $mul) + $b) % 4294967296);
def hl_hash32($s):
	(hl_lane(2166136261; 65599; $s)) as $a
	| (hl_lane(2246822519; 65521; $s)) as $b
	| (hl_lane(3266489917; 65593; $s)) as $c
	| (hl_lane(668265263; 65537; $s)) as $d
	| hl_hex8($a) + hl_hex8($b) + hl_hex8($c) + hl_hex8($d);
def hl_digest($v): hl_hash32($v | hl_canon);
def hl_safe_label($v): ($v // "" | tostring | gsub("[^A-Za-z0-9._:-]"; "_") | .[0:64]);

def hl_valid_epoch:
	. as $e | hl_exact($e; hl_epoch_keys)
	and ($e.bootId | hl_nonempty(128)) and ($e.resourceDigest | hl_clean_str(128)) and ($e.capabilityDigest | hl_clean_str(128))
	and ($e.wanEpoch | hl_is_uint) and ($e.runEpoch | hl_is_uint) and ($e.savedRevision | hl_is_uint)
	and (($e.loadedRevision == null) or ($e.loadedRevision | hl_is_uint));
def hl_epoch_same_gen($a; $b): ($a | type) == "object" and ($b | type) == "object" and $a.bootId == $b.bootId and $a.wanEpoch == $b.wanEpoch and $a.runEpoch == $b.runEpoch;
def hl_epoch_matches($a; $b):
	hl_epoch_same_gen($a; $b)
	and ($a.loadedRevision | hl_is_uint) and ($b.loadedRevision | hl_is_uint)
	and $a.loadedRevision == $b.loadedRevision
	and $a.resourceDigest == $b.resourceDigest and $a.capabilityDigest == $b.capabilityDigest;
def hl_epoch_strict_matches($a; $b):
	hl_epoch_matches($a; $b)
	and ($a.savedRevision | hl_is_uint) and ($b.savedRevision | hl_is_uint)
	and $a.savedRevision == $b.savedRevision;
def hl_is_ok_result($r): hl_in(hl_ok_results; $r);
def hl_is_fail_result($r): hl_in(hl_fail_results; $r);
def hl_is_canceled_result($r): $r == "canceled" or $r == "cancelled";

def hl_valid_sample:
	. as $s | hl_exact($s; hl_sample_keys)
	and ($s.sampleId | hl_is_id) and ($s.seq | hl_is_uint)
	and (($s.batchId == null) or ($s.batchId | hl_is_id)) and ($s.epoch | hl_valid_epoch)
	and ($s.source | hl_nonempty(64)) and ($s.uid | hl_is_id) and ($s.target | hl_nonempty(253))
	and ($s.family == "4" or $s.family == "6") and ($s.method | hl_nonempty(64))
	and ($s.protocol | hl_nonempty(64)) and ($s.connectionDigest | hl_nonempty(128)) and ($s.chainDigest | hl_nonempty(128))
	and ($s.sampledAt | hl_nonempty(64)) and ($s.monoMs | hl_is_uint)
	and ($s.result | hl_nonempty(32)) and (($s.latencyMs == null) or ($s.latencyMs | hl_is_uint)) and ($s.layer | hl_nonempty(32));
def hl_valid_window_sample:
	. as $s | hl_valid_sample and (if hl_is_ok_result($s.result) then ($s.latencyMs | hl_is_uint) else hl_is_fail_result($s.result) end);
def hl_valid_policy:
	. as $p | hl_exact($p; hl_policy_keys)
	and hl_in(["off","notify","auto"]; $p.mode)
	and (($p.grantId == null) or ($p.grantId | hl_is_id))
	and hl_in(["switch","restart","close","stop"]; $p.action)
	and hl_in(["backup","next","best_latency",1,2,3]; $p.strategy)
	and (($p.backup == null) or ($p.backup | hl_is_id))
	and all(["consecutive","countWindow","maxFailures","meanWindow","maxMeanMs","testPeriodSec"][]; . as $k | ($p[$k] == null or ($p[$k] | hl_is_uint)))
	and ($p.intervalClass | hl_is_uint) and ($p.historyLines | hl_is_uint);
def hl_valid_candidate_entry:
	. as $c | ($c | type) == "object" and
	  ((hl_exact($c; hl_sample_keys) and ($c | hl_valid_sample)) or
	   (($c.uid | hl_is_id) and all(($c | keys)[]; hl_in(hl_cand_entry_keys; .)) and
	    (($c | has("samples") | not) or (($c.samples | type) == "array" and all($c.samples[]?; hl_valid_sample))) and
	    (($c | has("sample") | not) or $c.sample == null or ($c.sample | hl_valid_sample)) and
	    (($c | has("meta") | not) or (($c.meta | type) == "object" and all(($c.meta | keys)[]; hl_in(hl_cand_meta_keys; .))))));
def hl_check_eval_data:
	. as $d | hl_exact($d; hl_eval_data_keys) and ($d.epoch | hl_valid_epoch) and ($d.policy | hl_valid_policy)
	and ($d.window | type) == "array" and ($d.candidates | type) == "array"
	and all($d.window[]?; hl_valid_window_sample) and all($d.candidates[]?; hl_valid_candidate_entry)
	and ($d.nowMs | hl_is_uint) and ($d.order | type) == "array" and ($d.system | hl_is_id)
	and all($d.order[]?; hl_is_id) and ($d.cooldownUntilMs | hl_is_uint) and ($d.attempts | hl_is_uint)
	and ($d.successStreak | hl_is_uint) and ($d.warmupRemaining | hl_is_uint) and ($d.eventId | hl_is_id);
def hl_check_handoff_data:
	. as $d | hl_exact($d; hl_handoff_data_keys) and ($d.eventId | hl_is_id) and ($d.sampleId | hl_is_id) and ($d.epoch | hl_valid_epoch)
	and ($d.grantId | hl_is_id) and ($d.candidate | hl_is_id) and ($d.verifiedPathDigest | hl_nonempty(128))
	and ($d.followOwners | type) == "array" and all($d.followOwners[]?; hl_is_id) and ($d.proofId | hl_is_id);
def hl_is_sensitive_key($k):
	($k | type) == "string" and ($k | length) > 0 and ($k | test("password|passwd|passphrase|secret|token|uuid|api_?key|private_?key|privkey|preshared|pre_?shared_?key|fm_?pass|masque_pass|finalmask|sub_?url"; "i"));
def hl_is_sensitive_string($s):
	($s | type) == "string" and ($s | length) > 0 and
	(($s | test("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"; "i")) or
	 ($s | test("(password|passwd|passphrase|secret|secretKey|token|uuid|api_?key|private_?key|privkey|preshared|preSharedKey|fm_?pass|masque_pass|finalmask|sub_?url)\\s*[:=]\\s*[^\\s,;&]+"; "i")) or
	 ($s | test("Bearer\\s+[A-Za-z0-9._~+/=-]{4,}|Basic\\s+[A-Za-z0-9+/=]{6,}")) or
	 ($s | contains("://")));
def hl_redact_value($v; $keyHint):
	if hl_is_sensitive_key($keyHint) then
		(if $v == null then null else ("sha:" + (hl_digest($v) | .[0:16])) end)
	elif ($v | type) == "string" then
		(if hl_is_sensitive_string($v) then ("sha:" + (hl_digest($v) | .[0:16])) else $v end)
	elif ($v | type) == "array" then [$v[] | hl_redact_value(.; null)]
	elif ($v | type) == "object" then (reduce ($v | keys[]) as $k ({}; .[$k] = hl_redact_value($v[$k]; $k)))
	else ($v // null) end;
def hl_redact_fault_prim($v; $keyHint):
	hl_redact_value($v; $keyHint) as $r
	| if $r == null or ($r | type) == "number" or ($r | type) == "boolean" then $r
	  elif ($r | type) == "string" then (if ($r | length) > 64 then $r[:64] else $r end)
	  else "sha:" + (hl_digest($r) | .[0:16]) end;
def hl_fault($code; $path; $retry; $exp; $obs):
	{fault: {code:$code, path:$path, retry:$retry,
		expected: hl_redact_fault_prim((if $exp == null then null else $exp end); $path),
		observed: hl_redact_fault_prim((if $obs == null then null else $obs end); $path)}};

def hl_norm_strategy($s):
	if $s == 1 or $s == "1" or $s == "backup" then "backup"
	elif $s == 2 or $s == "2" or $s == "next" then "next"
	elif $s == 3 or $s == "3" or $s == "best_latency" or $s == "latency" or $s == "min_latency" then "best_latency"
	else "backup" end;
def hl_norm_action($a):
	if $a == 0 or $a == "0" or $a == "close" or $a == "stop" then "close"
	elif $a == 1 or $a == "1" or $a == "restart" then "restart"
	elif $a == 2 or $a == "2" or $a == "switch" then "switch"
	else $a end;

def hl_policy_error($p):
	if ($p | type) != "object" then "policy"
	elif $p.consecutive != null and (($p.consecutive | hl_is_uint | not) or $p.consecutive < 2 or $p.consecutive > 5) then "policy.consecutive"
	elif $p.countWindow != null and (($p.countWindow | hl_is_uint | not) or (hl_in(hl_w_values; $p.countWindow) | not)) then "policy.countWindow"
	elif $p.maxFailures != null and (($p.maxFailures | hl_is_uint | not) or $p.maxFailures < 2 or $p.maxFailures > 8) then "policy.maxFailures"
	elif $p.countWindow != null and $p.maxFailures == null then "policy.maxFailures"
	elif $p.maxFailures != null and $p.countWindow == null then "policy.countWindow"
	elif $p.meanWindow != null and (($p.meanWindow | hl_is_uint | not) or (hl_in(hl_w_values; $p.meanWindow) | not)) then "policy.meanWindow"
	elif $p.maxMeanMs != null and (($p.maxMeanMs | hl_is_uint | not) or (hl_in(hl_t_values; $p.maxMeanMs) | not)) then "policy.maxMeanMs"
	elif $p.meanWindow != null and $p.maxMeanMs == null then "policy.maxMeanMs"
	elif $p.maxMeanMs != null and $p.meanWindow == null then "policy.meanWindow"
	elif $p.testPeriodSec != null and (($p.testPeriodSec | hl_is_uint | not) or (hl_in(hl_period_values; $p.testPeriodSec) | not)) then "policy.testPeriodSec"
	elif ($p.intervalClass | hl_is_uint | not) or $p.intervalClass < 1 or $p.intervalClass > 5 then "policy.intervalClass"
	elif (hl_in(hl_history_values; $p.historyLines) | not) then "policy.historyLines"
	elif $p.mode == "auto" and $p.consecutive == null and $p.countWindow == null and $p.meanWindow == null then "policy"
	else null end;

def hl_threshold_params($p):
	($p.consecutive // null) as $n | ($p.countWindow // null) as $w | ($p.maxFailures // null) as $k
	| ($p.meanWindow // null) as $mw | ($p.maxMeanMs // null) as $t
	| (($n | hl_is_uint) and $n >= 2 and $n <= 5) as $nOk
	| (($w | hl_is_uint) and hl_in(hl_w_values; $w) and ($k | hl_is_uint) and $k >= 2 and $k <= 8) as $wOk
	| (($mw | hl_is_uint) and hl_in(hl_w_values; $mw) and ($t | hl_is_uint) and hl_in(hl_t_values; $t)) as $mOk
	| {n: (if $nOk then $n else null end), w: (if $wOk then $w else null end), k: (if $wOk then $k else null end),
	   mw: (if $mOk then $mw else null end), t: (if $mOk then $t else null end)};
def hl_policy_thresholds_valid($p):
	($p | type) == "object" and (hl_policy_error($p) == null) and ($p.consecutive != null or $p.countWindow != null or $p.meanWindow != null);
def hl_has_any_threshold($p): (hl_threshold_params($p) | .n != null or .w != null or .mw != null);

def hl_evaluate_thresholds($win0; $pol):
	[($win0 // [])[] | select((type) == "object")
	 | select(if hl_is_ok_result(.result) then (.latencyMs | hl_is_uint)
	          else (hl_is_fail_result(.result) and ((.layer // "transport") == "transport")) end)] as $win
	| hl_threshold_params($pol) as $t
	| (if ($t.n != null and ($win | length) >= $t.n) then ([$win[-($t.n):][] | select(hl_is_fail_result(.result))] | length) == $t.n else false end) as $cHit
	| (if ($t.w != null and ($win | length) >= $t.w) then ([$win[-($t.w):][] | select(hl_is_fail_result(.result))] | length) > $t.k else false end) as $kHit
	| (if ($t.mw != null and ($win | length) >= $t.mw) then
		([$win[-($t.mw):][] | select(hl_is_ok_result(.result) and (.latencyMs | hl_is_uint)) | .latencyMs]) as $ls
		| ($ls | length) as $cnt
		| if $cnt > 0 then {m: (((((2 * ($ls | add)) + $cnt) / (2 * $cnt)) | floor) > $t.t), v: (((2 * ($ls | add)) + $cnt) / (2 * $cnt)) | floor} else {m:false, v:null} end
	  else {m:false, v:null} end) as $mm
	| {hits: ((if $cHit then ["consecutive"] else [] end) + (if $kHit then ["countWindow"] else [] end) + (if $mm.m then ["meanWindow"] else [] end)),
	   consecutive: $cHit, countWindow: $kHit, meanWindow: $mm.m, meanMs: $mm.v};

def hl_policy_period_sec($pol; $explicit):
	if ($explicit | type) == "number" and $explicit > 0 then $explicit
	elif (($pol.testPeriodSec // null) | type) == "number" and hl_in(hl_period_values; $pol.testPeriodSec) then $pol.testPeriodSec
	else 900 end;
def hl_sample_time_check($s; $nowMs; $periodSec):
	if ($s | type) != "object" or ($s.monoMs | hl_is_uint | not) or ($s.sampledAt | hl_nonempty(64) | not) then {ok:false, reason:"NO_TIME", ageMs:null}
	else ($nowMs - $s.monoMs) as $age | ($periodSec * 1000) as $pms
		| if $age < 0 then {ok:false, reason:"FUTURE_SAMPLE", ageMs:$age}
		  elif $age >= $pms then {ok:false, reason:"STALE_SAMPLE", ageMs:$age}
		  else {ok:true, reason:"OK", ageMs:$age} end
	end;
def hl_sample_age_eligible($ageSec; $periodSec): ($ageSec | type) == "number" and $ageSec >= 0 and $ageSec < $periodSec;
def hl_sample_identity_match($s; $ref; $o):
	if ($s | type) != "object" or ($ref | type) != "object" then false
	elif ($o.ignoreUid != true) and $s.uid != $ref.uid then false
	elif ($ref.target != null and $s.target != $ref.target) then false
	elif ($ref.method != null and $s.method != $ref.method) then false
	elif ($ref.family != null and ($s.family | tostring) != ($ref.family | tostring)) then false
	elif ($ref.protocol != null and $s.protocol != $ref.protocol) then false
	elif ($ref.connectionDigest != null and $s.connectionDigest != $ref.connectionDigest) then false
	elif ($ref.chainDigest != null and $s.chainDigest != $ref.chainDigest) then false
	elif ($ref.epoch != null and ($s.epoch | type) == "object") then
		($s.epoch.wanEpoch == $ref.epoch.wanEpoch) and (($o.ignoreBootRun == true) or ($s.epoch.bootId == $ref.epoch.bootId and $s.epoch.runEpoch == $ref.epoch.runEpoch))
	else true end;

def hl_cls_out($cls; $cat; $wr; $enter; $sw; $retry; $reason):
	{class:$cls, category:($cat // null), windowResult:$wr, enterWindow:($enter == true), switchable:($sw == true), retry:($retry // "none"), reason:($reason // $cls)};

def hl_classify($sample; $prior):
	(if ($sample | type) == "object" then $sample else {} end) as $s
	| (if ($prior | type) == "object" then $prior else {} end) as $p
	| (if ($s.source | type) == "string" then $s.source else "" end) as $src
	| (if ($s.family != null) then ($s.family | tostring) else "" end) as $fam
	| (if ($s.layer | type) == "string" then $s.layer else "" end) as $layer
	| (hl_alt($p.category; hl_alt($s.probeKind; ($s.category // null)))) as $cat0
	| if ($sample | type) != "object" then hl_cls_out("unattributable"; null; null; false; false; "later"; "SAMPLE_INVALID")
	  elif $p.canceled == true or $p.cancelled == true or $s.canceled == true or $s.batchCanceled == true or $p.batchCanceled == true or hl_is_canceled_result($s.result)
	    then hl_cls_out("canceled"; $cat0; null; false; false; "none"; "CANCELED")
	  elif $p.fromLog == true or ($p | has("httpLog")) or ($p | has("logText")) or ($p | has("logStatus")) or ($p | has("logLine")) or ($p | has("logBody")) or $p.fromBackupFile == true or hl_in(["log","http_log","webtest_backup","webtest_bakcup","webtest_bakcup.txt","history_log"]; $src)
	    then hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "UNTRUSTED_LOG")
	  elif $p.processReady == false or $p.processAlive == false or $p.runnerReady == false or $p.frameworkOk == false or hl_in(["no_listener","no_process","not_started","not_ready","framework_failed","no_runner"]; $p.runner) or $layer == "runner" or $layer == "framework"
	    then hl_cls_out("runner_error"; $cat0; null; false; false; "runner"; "RUNNER_NOT_READY")
	  elif $p.pidOk == false or $p.pidOwned == false or $p.pidMatch == false or $p.pidOwnerOk == false or $p.runner == "wrong_owner" or $p.wrongOwner == true
	    then hl_cls_out("runner_error"; $cat0; null; false; false; "runner"; "PID_OWNER_MISMATCH")
	  elif $p.listenerReady == false or $p.listenerMatch == false or $p.listenerOk == false then hl_cls_out("runner_error"; $cat0; null; false; false; "runner"; "LISTENER_NOT_READY")
	  elif $p.methodOk == false or $p.methodSupported == false then hl_cls_out("runner_error"; $cat0; null; false; false; "runner"; "METHOD_UNAVAILABLE")
	  elif $cat0 == "ipv6" or $src == "ipv6" or $fam == "6" then hl_cls_out("ipv6"; "ipv6"; null; false; false; "none"; "IPV6_INDEPENDENT")
	  elif $cat0 == "domestic" or $src == "domestic" then hl_cls_out("domestic"; "domestic"; null; false; false; "none"; "DOMESTIC_INDEPENDENT")
	  elif $cat0 == "netflix" or $cat0 == "business" or $src == "business" or $src == "netflix" then hl_cls_out("business"; hl_alt($cat0; "business"); null; false; false; "none"; "BUSINESS_INDEPENDENT")
	  elif $cat0 == "dialer" or $cat0 == "front" or $src == "dialer" or $src == "front" or $p.frontFailed == true or $p.frontOnlyFailed == true or $layer == "front" or (($p.layer // "") == "front") then hl_cls_out("front_failed"; "dialer"; null; false; false; "none"; "FRONT_INDEPENDENT")
	  elif $src != "system" then
		if $src == "webtest" or $cat0 == "webtest" then hl_cls_out("webtest"; "webtest"; null; false; false; "none"; "WEBTEST_POOL")
		else hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "NON_SYSTEM_SOURCE") end
	  elif $p.targetMatch == false or $p.targetAttributable == false or $p.targetKnown == false or $p.targetMismatch == true or $p.hasProvenance == false then hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "TARGET_UNATTRIBUTABLE")
	  elif $p.sourceAnomaly == true then hl_cls_out("source_anomaly"; $cat0; null; false; false; "later"; "SOURCE_ANOMALY")
	  else
		hl_alt($p.epoch; $p.currentEpoch) as $expEp
		| if ($expEp | type) == "object" and ($s.epoch | type) == "object" and (hl_epoch_matches($s.epoch; $expEp) | not)
		  then hl_cls_out("stale_epoch"; $cat0; null; false; false; "later"; "EPOCH_MISMATCH")
		  elif ($p.systemUid != null) and $s.uid != $p.systemUid then hl_cls_out("not_system"; $cat0; null; false; false; "none"; "SYSTEM_UID_MISMATCH")
		  elif (($p.expectedConnectionDigest // "") != "") and $s.connectionDigest != $p.expectedConnectionDigest then hl_cls_out("path_changed"; $cat0; null; false; false; "none"; "CONNECTION_CHANGED")
		  elif (($p.expectedChainDigest // "") != "") and $s.chainDigest != $p.expectedChainDigest then hl_cls_out("path_changed"; $cat0; null; false; false; "none"; "CHAIN_CHANGED")
		  elif (($p.target // "") != "") and $s.target != $p.target then hl_cls_out("target_changed"; $cat0; null; false; false; "none"; "TARGET_CHANGED")
		  elif (($p.method // "") != "") and $s.method != $p.method then hl_cls_out("method_changed"; $cat0; null; false; false; "none"; "METHOD_CHANGED")
		  elif hl_is_ok_result($s.result) then
			if ($s.latencyMs | hl_is_uint) then hl_cls_out("ok"; $cat0; "S"; true; true; "none"; "OK")
			else hl_cls_out("unattributable"; $cat0; null; false; false; "later"; "SAMPLE_INVALID") end
		  elif $s.result == "timeout" or $s.result == "T" then (if $layer == "transport" then hl_cls_out("timeout"; $cat0; "F"; true; true; "none"; "TIMEOUT") else hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "LAYER_UNATTRIBUTABLE") end)
		  elif hl_is_fail_result($s.result) then
			if $layer == "transport" then hl_cls_out("transport_fail"; $cat0; "F"; true; true; "none"; "ATTRIBUTABLE_FAIL")
			else hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "LAYER_UNATTRIBUTABLE") end
		  else hl_cls_out("unattributable"; $cat0; null; false; false; "none"; "RESULT_UNCLASSIFIED") end
	  end;

def hl_cap_for_type($t; $obfs0; $ed):
	($t | hl_numval) as $tn | ($obfs0 // "" | tostring) as $obfs
	| ($ed == "lite") as $isLite
	| (((if $isLite then [0,1,3,4,5,8,10] else [0,1,3,4,5,6,7,8,9,10] end | index($tn)) != null)) as $inPkg
	| (($obfs == "" or $obfs == "0" or $obfs == "http")) as $ssOk
	| if ($inPkg and $tn != null) then
		{save:true, run:true, shunt:(($tn == 0 and $ssOk) or hl_in([3,4,5,8,10]; $tn)), front:(($tn == 0 and $ssOk) or hl_in([3,4,5,8]; $tn))}
	  else {save:false, run:false, shunt:false, front:false} end;

def hl_parse_dialer($raw):
	($raw // "" | tostring | gsub("^[ \\t\\n\\r]+|[ \\t\\n\\r]+$"; "")) as $d
	| ($d | ascii_downcase) as $dl
	| if hl_in(["","none","0","inherit","direct"]; $dl) then {stop:true, loc:null, invalid:false}
	  elif ($d | test("^[0-9]{1,9}$")) then (($d | tonumber) as $n | if $n > 0 then {stop:false, loc:$n, invalid:false} else {stop:false, loc:null, invalid:true} end)
	  else {stop:false, loc:null, invalid:true} end;

def hl_node_key($byLoc; $l):
	($byLoc[($l | tostring)] // {}) as $n
	| if ($n.uid | type) == "string" and ($n.uid | test("^[A-Za-z0-9._:-]{1,128}$")) and $n.uid != "." and $n.uid != ".." then $n.uid else ("loc:" + ($l | tostring)) end;

def hl_walk_step($byLoc; $extras; $ed; $cur; $seq; $expIdent):
	if $cur == null then {seq:$seq, code:null, cycle:[]}
	elif ($seq | index($cur)) != null then
		($seq | index($cur)) as $ix
		| {seq:$seq, code:"CHAIN_CYCLE", cycle:(($seq[$ix:] + [$cur]) | map(hl_node_key($byLoc; .)))}
	else
		($byLoc[($cur | tostring)] // null) as $cn
		| if $cn == null or $cn.state == "invalid" then {seq:($seq + [$cur]), code:"FRONT_DANGLING", cycle:[]}
		  elif (($seq | length) > 0) and ($expIdent != null and $expIdent != "") and
		       (((($cn.identity // null) != null and ($cn.identity | tostring) != "" and ($cn.identity | tostring) == $expIdent) or
		         (($cn.uid // null) != null and ($cn.uid | tostring) == $expIdent)) | not) then
			{seq:($seq + [$cur]), code:"IDENTITY_MISMATCH", cycle:[]}
		  elif (($seq | length) > 0) and ($cn.state != null and $cn.state != "ready") then
			{seq:($seq + [$cur]), code:"FRONT_UNREADY", cycle:[]}
		  elif (($seq | length) > 0) and ($cn.type != null) and
		       ((($extras[($cur | tostring)] // {}).customL3Proto // $cn.customL3Proto // "" | tostring | ascii_downcase | (. == "wireguard" or . == "masque")) or
		        ((hl_cap_for_type($cn.type; (($extras[($cur | tostring)] // {}).ssObfs // ""); $ed) | .front) | not)) then
			{seq:($seq + [$cur]), code:"FRONT_INCOMPATIBLE", cycle:[]}
		  elif (($seq | length) + 1) > 8 then {seq:($seq + [$cur])[:8], code:"CHAIN_DEPTH", cycle:[]}
		  else
			($seq + [$cur]) as $s2
			| ($extras[($cur | tostring)] // {}) as $exC
			| hl_parse_dialer($exC.dialerRaw) as $dp
			| if $dp.invalid then {seq:$s2, code:"INVALID_FRONT_TARGET", cycle:[]}
			  elif $dp.stop then {seq:$s2, code:null, cycle:[]}
			  else
				($exC.dialerIdent // null) as $di0
				| (if ($di0 != null and ($di0 | tostring) != "") then ($di0 | tostring) else null end) as $nextId
				| hl_walk_step($byLoc; $extras; $ed; $dp.loc; $s2; $nextId)
			  end
		  end
	end;

def hl_expand_node_chain($view; $landingLoc):
	(if ($view | type) == "object" then $view else {} end) as $v
	| ($v.nodes // [] | if type == "array" then . else [] end) as $nodes
	| ($v.extras // {} | if type == "object" then . else {} end) as $extras
	| ($v.edition // "full") as $ed
	| (reduce $nodes[] as $n ({}; .[($n.locator | tostring)] = $n)) as $byLoc
	| ($landingLoc | hl_numval) as $lc
	| hl_walk_step($byLoc; $extras; $ed; $lc; []; null) as $w
	| ($w.seq | reverse | map(hl_node_key($byLoc; .)) | .[:8]) as $p
	| {code:$w.code, path:$p, nodes:$p, cycle:($w.cycle[:8])};

def hl_candidate_node_check($uid; $meta; $view; $opts):
	(if ($meta | type) == "object" then $meta else {} end) as $m
	| (if ($opts | type) == "object" then $opts else {} end) as $o
	| (if ($view | type) == "object" and ($view.nodes | type) == "array" then $view else null end) as $vw
	| (if $vw != null then ([$vw.nodes[]? | select(. != null and .uid == $uid)][0] // null) else null end) as $node
	| (if $vw != null and ($m.locator != null) then ([$vw.nodes[]? | select(. != null and .locator == $m.locator)][0] // null) else null end) as $byLocNode
	| if $m.missing == true or $m.exists == false or $m.state == "missing" or $m.state == "deleted" then {ok:false, reason:"MISSING"}
	  elif $vw != null and $node == null then {ok:false, reason:(if $byLocNode != null then "IDENTITY_MISMATCH" else "MISSING" end)}
	  elif $node != null and ($m.locator != null) and $node.locator != $m.locator then {ok:false, reason:"IDENTITY_MISMATCH"}
	  elif ($m.uid != null and $m.uid != $uid) then {ok:false, reason:"IDENTITY_MISMATCH"}
	  elif $m.identityValid == false or $m.idReused == true then {ok:false, reason:"IDENTITY_MISMATCH"}
	  elif ($m.expectedUid != null and $node != null and $node.uid != $m.expectedUid) then {ok:false, reason:"IDENTITY_MISMATCH"}
	  elif $m.compatible == false or $m.capOk == false or $m.supported == false or $m.protocolOk == false then {ok:false, reason:"INCOMPATIBLE"}
	  else
		(if $node != null then
			($node.type // $m.type) as $nt
			| (($vw.extras // {})[($node.locator | tostring)] // {}) as $exN
			| ($m.ssObfs // $exN.ssObfs // "") as $obfs
			| hl_cap_for_type($nt; $obfs; ($vw.edition // $m.edition // "full")) as $cap
			| ($vw.kv // {} | if type == "object" then . else {} end) as $kv
			| ($vw.kvFlags.mode // $kv.ss_basic_mode // "") as $kvm
			| ($o.shunt == true or $m.shuntRequired == true or ($kvm | tostring) == "7") as $needShunt
			| ((($kv.ss_basic_proxy_ipv6 // "") | tostring) == "1" or ($vw.entry6 == true)) as $ipv6Active
			| (($kv.ss_basic_proxy_ipv6_outbound // "follow") | tostring | if . == "" then "follow" else ascii_downcase end) as $g6Out
			| (($exN.customL3Proto // $node.customL3Proto // "") | tostring | ascii_downcase) as $custCand
			| (($nt | hl_numval) == 10 or $custCand == "wireguard" or $custCand == "masque") as $isL3Cand
			| (if ($exN | has("l3V6Ready")) and ($exN.l3V6Ready | type) == "boolean" then $exN.l3V6Ready
			   elif ($node | has("l3V6Ready")) and ($node.l3V6Ready | type) == "boolean" then $node.l3V6Ready
			   elif (($node.l3Meta | type) == "object") and ($node.l3Meta | has("v6Ready")) and ($node.l3Meta.v6Ready | type) == "boolean" then $node.l3Meta.v6Ready
			   else true end) as $v6ReadyCand
			| if ($nt != null and $needShunt and ($cap.shunt | not)) or ($nt != null and ($needShunt | not) and ($cap.run | not)) then {ok:false, reason:"INCOMPATIBLE"}
			  elif ($ipv6Active and $g6Out == "follow" and $isL3Cand and ($v6ReadyCand | not)) then {ok:false, reason:"INCOMPATIBLE"}
			  elif ($node.state == "invalid" or ($node.state != null and $node.state != "ready")) then {ok:false, reason:"LINK_INVALID"}
			  else null end
		 else null end) as $nc0
		| if $nc0 != null then $nc0
		  elif $m.cycle == true or (($m.cycle | type) == "array" and ($m.cycle | length) > 0) or $m.code == "CHAIN_CYCLE" then {ok:false, reason:"CHAIN_CYCLE"}
		  elif $m.linkOk == false or $m.chainOk == false or $m.ok == false or $m.frontOk == false then {ok:false, reason:"LINK_INVALID"}
		  elif (($m.code // null) != null and ($m.code | type) == "string" and ($m.code | length) > 0) then {ok:false, reason:"LINK_INVALID"}
		  elif $node != null and $m.skipChainCheck != true and $m.chainChecked != true then
			(hl_expand_node_chain($vw; $node.locator)) as $ch
			| if $ch.code != null or ($ch.cycle | length) > 0 then
				if $ch.code == "CHAIN_CYCLE" or ($ch.cycle | length) > 0 then {ok:false, reason:"CHAIN_CYCLE"}
				elif $ch.code == "IDENTITY_MISMATCH" then {ok:false, reason:"IDENTITY_MISMATCH"}
				elif $ch.code == "FRONT_INCOMPATIBLE" then {ok:false, reason:"INCOMPATIBLE"}
				else {ok:false, reason:"LINK_INVALID"} end
			  else {ok:true, reason:"OK"} end
		  else {ok:true, reason:"OK"}
		  end
	  end;

def hl_merge_meta_keys($m; $src):
	reduce ($src | keys[]) as $k ($m; .[$k] = $src[$k]);

def hl_normalize_meta($candidates; $extraMeta):
	reduce (($candidates // [])[]) as $c ({meta:{}, samples:{}};
		if ($c | type) != "object" or ($c.uid | type) != "string" then .
		else
			($c.uid) as $u
			| (hl_exact($c; hl_sample_keys) or
			   (($c | has("samples") | not) and ($c | has("sample") | not) and ($c.result | type) == "string" and ($c | has("monoMs") and ($c.monoMs != null)) and ($c.method != null))) as $isSamp
			| if $isSamp then
				.samples[$u] = ((.samples[$u] // []) + [$c])
			  else
				(if ($c.meta | type) == "object" then ($c + $c.meta) else $c end) as $srcMeta
				| (reduce ($srcMeta | keys[]) as $k ({}; if hl_in(["samples","sample","meta","uid"]; $k) then . else .[$k] = $srcMeta[$k] end)) as $cleanM
				| .meta[$u] = (hl_merge_meta_keys((.meta[$u] // {}); $cleanM))
				| (if ($c.samples | type) == "array" then
					reduce $c.samples[] as $s (.; if ($s | type) == "object" and ($s.uid | type) == "string" then .samples[$s.uid] = ((.samples[$s.uid] // []) + [$s]) else . end)
				   elif ($c.sample | type) == "object" and ($c.sample.uid | type) == "string" then
					.samples[$c.sample.uid] = ((.samples[$c.sample.uid] // []) + [$c.sample])
				   elif ($c.result | type) == "string" and ($c.monoMs != null) then
					.samples[$u] = ((.samples[$u] // []) + [$c])
				   else . end)
			  end
		end)
	| reduce ((($extraMeta // {}) | keys[])) as $u (.; .meta[$u] = hl_merge_meta_keys((.meta[$u] // {}); ($extraMeta[$u] // {})));

def hl_candidate_prov_meta($uid; $metaMap; $samplesByUid; $needSample):
	if (($metaMap | has($uid)) and (($metaMap[$uid] | type) == "object")) then
		($metaMap[$uid]) as $m
		| (if ($m.sampleSource | hl_nonempty(64)) then $m.sampleSource else "webtest" end) as $ssrc
		| if $needSample and (($m.protocol | hl_nonempty(64) | not) or ($m.connectionDigest | hl_nonempty(128) | not) or ($m.chainDigest | hl_nonempty(128) | not)) then
			{ok:false, reason:"CANDIDATE_METADATA_MISSING", meta:$m, sampleSource:$ssrc}
		  else {ok:true, reason:"OK", meta:$m, sampleSource:$ssrc} end
	elif $needSample then {ok:false, reason:"CANDIDATE_METADATA_MISSING", meta:null, sampleSource:"webtest"}
	else {ok:true, reason:"OK", meta:null, sampleSource:"webtest"} end;

def hl_sample_pool_reason($s; $meta; $ssrc; $rt; $rm; $rf; $periodSec; $nowMs; $epoch; $configEq):
	(if ($s.source | hl_nonempty(64) | not) or ($s.protocol | hl_nonempty(64) | not) or ($s.connectionDigest | hl_nonempty(128) | not) or ($s.chainDigest | hl_nonempty(128) | not) then "CANDIDATE_METADATA_MISSING"
	 elif $s.source != $ssrc then "SOURCE_MISMATCH"
	 elif $s.canceled == true or hl_is_canceled_result($s.result) then "CANCELED"
	 else null end) as $r0
	| (if $r0 != null then $r0
	   elif ($rt != null and $s.target != $rt) then "TARGET_MISMATCH"
	   elif ($rm != null and $s.method != $rm) then "METHOD_MISMATCH"
	   elif ($rf != null and ($s.family | tostring) != ($rf | tostring)) then "FAMILY_MISMATCH"
	   elif $s.protocol != $meta.protocol then "PROTOCOL_MISMATCH"
	   elif $s.connectionDigest != $meta.connectionDigest then "CONNECTION_MISMATCH"
	   elif $s.chainDigest != $meta.chainDigest then "CHAIN_MISMATCH"
	   else (hl_sample_time_check($s; $nowMs; $periodSec)) as $tc | (if $tc.ok then null else $tc.reason end)
	   end) as $rs1
	| if $rs1 != null then $rs1
	  elif (($epoch | type) != "object" or ($s.epoch | type) != "object" or (hl_epoch_matches($s.epoch; $epoch) | not) or
	        (($configEq | not) and $s.epoch.savedRevision != $epoch.savedRevision)) then "OLD_GENERATION"
	  else null end;

def hl_select_candidate($input):
	(if ($input | type) == "object" then $input else {} end) as $i
	| (if ($i.policy | type) == "object" then $i.policy else {} end) as $pol
	| hl_norm_strategy(hl_alt($i.strategy; hl_alt($pol.strategy; "backup"))) as $strategy
	| ($i.system // null) as $system
	| (($i.order // [] | if type == "array" then . else [] end) | map(select(type == "string")) | hl_uniq) as $ord
	| (if ($i.nowMs | hl_is_uint) then $i.nowMs else 0 end) as $nowMs
	| ($i.epoch // $pol.epoch // null) as $epoch
	| (hl_normalize_meta($i.candidates // []; ($i.meta // $i.metaByUid // {}))) as $nm
	| ($nm.meta) as $metaMap
	| ($nm.samples) as $samplesByUid
	| ($i.view // $i.graph // null) as $view
	| if $strategy == "backup" then
		hl_alt($i.backup; ($pol.backup // null)) as $b
		| if ($b == null or ($b | type) != "string" or $b == "") then {candidate:null, rejected:[{uid:null, reason:"BACKUP_UNSET"}], strategy:$strategy, reason:"NO_CANDIDATE"}
		  elif (($ord | length) > 0 and ($ord | index($b)) == null) then {candidate:null, rejected:[{uid:$b, reason:"MISSING"}], strategy:$strategy, reason:"NO_CANDIDATE"}
		  elif $b == $system then {candidate:null, rejected:[{uid:$b, reason:"SELF"}], strategy:$strategy, reason:"NO_CANDIDATE"}
		  else
			hl_candidate_prov_meta($b; $metaMap; $samplesByUid; false) as $pb
			| if ($pb.ok | not) then {candidate:null, rejected:[{uid:$b, reason:$pb.reason}], strategy:$strategy, reason:"NO_CANDIDATE"}
			  else
				hl_candidate_node_check($b; ($metaMap[$b] // {}); $view; {shunt:($i.shunt == true)}) as $nb
				| if $nb.ok then {candidate:$b, rejected:[], strategy:$strategy, reason:"OK"}
				  else {candidate:null, rejected:[{uid:$b, reason:$nb.reason}], strategy:$strategy, reason:"NO_CANDIDATE"} end
			  end
		  end
	elif $strategy == "next" then
		if ($ord | length) == 0 then {candidate:null, rejected:[], strategy:$strategy, reason:"NO_CANDIDATE"}
		else
			($ord | index($system)) as $si0 | (if $si0 == null then -1 else $si0 end) as $si
			| (reduce range(0; ($ord | length)) as $k ([]; . + [$ord[(($si + 1 + $k) % ($ord | length))]])) as $seqUids
			| (reduce $seqUids[] as $u ({done:null, rejected:[]};
				if .done != null then .
				elif $u == $system then .rejected = (.rejected + [{uid:$u, reason:"SELF"}])
				else
					hl_candidate_prov_meta($u; $metaMap; $samplesByUid; false) as $pnx
					| if ($pnx.ok | not) then .rejected = (.rejected + [{uid:$u, reason:$pnx.reason}])
					  else
						hl_candidate_node_check($u; ($metaMap[$u] // {}); $view; {shunt:($i.shunt == true)}) as $chk
						| if $chk.ok then .done = $u else .rejected = (.rejected + [{uid:$u, reason:$chk.reason}]) end
					  end
				end)) as $r
			| if $r.done != null then {candidate:$r.done, rejected:$r.rejected, strategy:$strategy, reason:"OK"}
			  else {candidate:null, rejected:$r.rejected, strategy:$strategy, reason:"NO_CANDIDATE"} end
		end
	else
		($i.refSample // null) as $refS
		| hl_alt($i.target; ($refS.target // null)) as $rt
		| hl_alt($i.method; ($refS.method // null)) as $rm
		| hl_alt($i.family; ($refS.family // null)) as $rf
		| hl_policy_period_sec($pol; $i.periodSec) as $periodSec
		| (reduce range(0; ($ord | length)) as $oi ({scored:[], rejected:[]};
			($ord[$oi]) as $uid2
			| if $uid2 == $system then .rejected = (.rejected + [{uid:$uid2, reason:"SELF"}])
			  else
				hl_candidate_prov_meta($uid2; $metaMap; $samplesByUid; true) as $pm
				| if ($pm.ok | not) then .rejected = (.rejected + [{uid:$uid2, reason:$pm.reason}])
				  else
					hl_candidate_node_check($uid2; ($metaMap[$uid2] // {}); $view; {shunt:($i.shunt == true)}) as $nchk
					| if ($nchk.ok | not) then .rejected = (.rejected + [{uid:$uid2, reason:$nchk.reason}])
					  else
						($pm.meta) as $meta
						| (reduce (($samplesByUid[$uid2] // []))[] as $s ({seen:[], arr:[]};
							if ($s | type) != "object" then .arr += [{s:$s, rsn:"CANDIDATE_METADATA_MISSING"}]
							elif (($s.sampleId | type) == "string") and (.seen | index($s.sampleId)) != null then .
							else
								(if ($s.sampleId | type) == "string" then .seen += [$s.sampleId] else . end)
								| .arr += [{s:$s, rsn:hl_sample_pool_reason($s; $meta; $pm.sampleSource; $rt; $rm; $rf; $periodSec; $nowMs; $epoch; ($i.configEquivalent == true))}]
							end)) as $ded
						| ($ded.arr | map(select(.rsn == null) | .s)) as $valid0
						| (reduce $ded.arr[] as $x ({lr:null}; if $x.rsn != null then .lr = $x.rsn else . end) | .lr) as $lastReason
						| if ($valid0 | length) == 0 then .rejected = (.rejected + [{uid:$uid2, reason:($lastReason // "NO_FRESH_SAMPLE")}])
						  else
							($valid0 | sort_by([(if (.monoMs | hl_is_uint) then .monoMs else 0 end), (if (.seq | hl_is_uint) then .seq else 0 end)]) | .[-1]) as $best
							| if (hl_is_ok_result($best.result) | not) or ($best.latencyMs | hl_is_uint | not) then .rejected = (.rejected + [{uid:$uid2, reason:"NO_SUCCESS"}])
							  else .scored = (.scored + [{uid:$uid2, latencyMs:$best.latencyMs, orderIdx:$oi, sample:$best}]) end
						  end
					  end
				  end
			  end
			)) as $acc
		| ($acc.scored | sort_by([.latencyMs, .orderIdx])) as $sc
		| if ($sc | length) == 0 then {candidate:null, rejected:$acc.rejected, strategy:$strategy, reason:"NO_CANDIDATE"}
		  else {candidate:$sc[0].uid, rejected:$acc.rejected, strategy:$strategy, reason:"OK"} end
	end;

def hl_ref_token($r): ($r.owner | tostring) + "." + ($r.family | tostring);
def hl_apply_switch_refs($refs; $candidateUid; $candidateLocator; $opts):
	(if ($opts | type) == "object" then $opts else {} end) as $o
	| ($o.swapBackup == true) as $swapBk
	| reduce ($refs // [])[] as $r ({refs:[], changed:[], followOwners:[], untouched:[]};
		$r as $rr
		| (if $rr.role == "system" then ($rr + {uid:$candidateUid} + (if $candidateLocator != null then {locator:$candidateLocator} else {} end))
		   elif $swapBk and $rr.role == "backup" then ($rr + (if ($o | has("newBackupUid")) then {uid:$o.newBackupUid} else {} end) + (if ($o.newBackupLocator // null) != null then {locator:$o.newBackupLocator} else {} end))
		   else $rr end) as $nr
		| .refs += [$nr]
		| if $rr.role == "system" then .changed += [hl_ref_token($rr)]
		  elif $swapBk and $rr.role == "backup" then .changed += [hl_ref_token($rr)]
		  elif $rr.binding == "follow" and $rr.active == true then .followOwners = ((.followOwners + [hl_ref_token($rr)]) | hl_uniq)
		  else .untouched += [hl_ref_token($rr)] end)
	| . + {partialSwap:false};

def hl_post_switch($i):
	hl_norm_strategy($i.strategy) as $strategy
	| ($i.candidate) as $cand | ($i.system) as $sys | ($i.backup // null) as $bk
	| ($strategy == "backup") as $swapBk
	| (if $swapBk then $sys else $bk end) as $newBk
	| (hl_alt(($i.systemLocator // null); (if ($i.refs | type) == "array" then ([$i.refs[] | select(. != null and .role == "system" and .locator != null) | .locator][0] // null) else null end))) as $sysLoc
	| (if ($i.refs | type) == "array" then hl_apply_switch_refs($i.refs; $cand; ($i.candidateLocator // null); {swapBackup:$swapBk, newBackupUid:$newBk, newBackupLocator:$sysLoc}) else null end) as $rr
	| {newSystem:$cand, newBackup:$newBk, swapBackup:$swapBk,
	   newFollow:(if $rr != null then ($rr.followOwners | map($cand)) elif ($i.follow != null) then $cand else null end),
	   followOwners:(if $rr != null then $rr.followOwners else ($i.followOwners // []) end),
	   refs:(if $rr != null then $rr.refs else null end), partialSwap:false, restoreMode:"manual"};

def hl_same_sig($a; $b):
	$a.uid == $b.uid and $a.target == $b.target and $a.method == $b.method and $a.connectionDigest == $b.connectionDigest and $a.chainDigest == $b.chainDigest;

def hl_usable_sys_sample($s; $sysUid; $epoch; $ctx):
	($s | type) == "object" and $s.source == "system" and $s.family == "4" and $s.uid == $sysUid
	and hl_epoch_matches($s.epoch; $epoch)
	and (if hl_is_ok_result($s.result) then ($s.latencyMs | hl_is_uint)
	     elif hl_is_fail_result($s.result) then ($s.layer == "transport")
	     else false end)
	and (($ctx.systemConnectionDigest // "") == "" or $s.connectionDigest == $ctx.systemConnectionDigest)
	and (($ctx.systemChainDigest // "") == "" or $s.chainDigest == $ctx.systemChainDigest);

def hl_effective_window($d; $ctx):
	($ctx.systemUid // $d.system) as $sysUid
	| (reduce ($d.window // [])[] as $s ({out:[], ids:[], seqs:[], maxSeq:null};
		if (hl_usable_sys_sample($s; $sysUid; $d.epoch; $ctx) | not) then .
		else
			($s.source + "|" + ($s.seq | tostring)) as $sk
			| if (.ids | index($s.sampleId)) != null or (.seqs | index($sk)) != null then .
			  elif (.maxSeq != null and $s.seq <= .maxSeq) then .
			  else .ids += [$s.sampleId] | .seqs += [$sk] | .maxSeq = $s.seq | .out += [$s]
			  end
		end) | .out) as $out
	| if ($out | length) == 0 then []
	  else
		(reduce range(1; $out | length) as $i ({start:0};
			($out[$i - 1]) as $p | ($out[$i]) as $c
			| if ($p.seq + 1) != $c.seq or $p.monoMs > $c.monoMs or (hl_same_sig($p; $c) | not) then .start = $i else . end) | .start) as $start
		| ($out[$start:])[-20:]
	  end;

def hl_eval_dec($d; $dec; $hits; $cand; $reason; $rej; $cd; $reqId; $streak; $att; $warm):
	{out:{eventId:$d.eventId, decision:$dec, hits:($hits // []), candidate:(if $cand == null then null else $cand end), reason:$reason,
		rejected:($rej // []), cooldownUntilMs:$cd, requestId:(if $reqId == null then null else $reqId end), successStreak:$streak, attempts:$att, warmupRemaining:$warm}};

def hl_evaluate_health($input):
	(if (($input | type) == "object") and (($input.req | type) == "object") then $input.req else $input end) as $d
	| (if (($input | type) == "object") and (($input.req | type) == "object") then ($input.ctx // {}) else {} end) as $ctx0
	| (if ($ctx0 | type) == "object" then $ctx0 else {} end) as $ctx
	| if (($d | type) != "object" or ($d.epoch | hl_valid_epoch | not) or ($d.policy | type) != "object" or ($d.window | type) != "array" or ($d.candidates | type) != "array" or
	      ($d.nowMs | hl_is_uint | not) or ($d.order | type) != "array" or ($d.system | type) != "string" or
	      ($d.cooldownUntilMs | hl_is_uint | not) or ($d.attempts | hl_is_uint | not) or ($d.successStreak | hl_is_uint | not) or ($d.warmupRemaining | hl_is_uint | not) or ($d.eventId | type) != "string") then
		hl_fault("INVALID_REQUEST"; "data"; "later"; null; null)
	  else
		(reduce range(0; ($d.window | length)) as $i (null; if . != null then . elif ($d.window[$i] | hl_valid_window_sample | not) then "window.\($i)" else null end)) as $badW
		| (reduce range(0; ($d.candidates | length)) as $i (null; if . != null then . elif ($d.candidates[$i] | hl_valid_candidate_entry | not) then "candidates.\($i)" else null end)) as $badC
		| $d.policy as $pol
		| (hl_policy_error($pol)) as $perr
		| if $badW != null then hl_fault("SAMPLE_INVALID"; $badW; "later"; null; null)
		  elif $badC != null then hl_fault("SAMPLE_INVALID"; $badC; "later"; null; null)
		  elif $perr != null then hl_fault("INVALID_POLICY"; $perr; "repair"; null; null)
		  elif $pol.mode == "off" then hl_eval_dec($d; "ignore"; []; null; "MODE_OFF"; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
		  elif ((($ctx.processedEventIds // []) | index($d.eventId)) != null) then hl_eval_dec($d; "ignore"; []; null; "DUPLICATE_EVENT"; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
		  elif (($ctx.currentEpoch | type) == "object" and (hl_epoch_matches($d.epoch; $ctx.currentEpoch) | not)) then
			hl_eval_dec($d; "ignore"; []; null; (if $ctx.currentEpoch.wanEpoch != $d.epoch.wanEpoch then "WAN_CHANGED" else "STALE_EPOCH" end); []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
		  elif $d.epoch.loadedRevision == null then
			hl_eval_dec($d; "ignore"; []; null; "LOADED_REVISION_UNKNOWN"; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
		  else
			($ctx.systemUid // $d.system) as $sysUidEff
			| (if ($ctx.currentSample != null and hl_usable_sys_sample($ctx.currentSample; $sysUidEff; $d.epoch; $ctx)) then $ctx.currentSample else null end) as $curCtx
			| (if $curCtx == null and ($d.window | length) > 0 then
				($d.window[-1]) as $rtail
				| if (hl_usable_sys_sample($rtail; $sysUidEff; $d.epoch; $ctx) | not) then "NON_SYSTEM_SAMPLE"
				  else
					(reduce range(0; ($d.window | length) - 1) as $ti ({dup:false, stale:false};
						if .dup then .
						else
							($d.window[$ti]) as $ts
							| if (hl_usable_sys_sample($ts; $sysUidEff; $d.epoch; $ctx) | not) then .
							  elif $ts.sampleId == $rtail.sampleId then .dup = true
							  elif $ts.seq >= $rtail.seq then .stale = true
							  else . end
						end)) as $tchk
					| if $tchk.dup then "DUPLICATE_SAMPLE" elif $tchk.stale then "STALE_SAMPLE" else null end
				  end
			   else null end) as $tailReject
			| if $tailReject != null then hl_eval_dec($d; "ignore"; []; null; $tailReject; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
			  else
				(hl_effective_window($d; $ctx)) as $win0
				| (if ($win0 | length) > 0 then $win0 else [] end) as $win
				| if ($win | length) == 0 and $curCtx == null then hl_eval_dec($d; "ignore"; []; null; "WINDOW_EMPTY"; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
				  else
					(if $curCtx != null then $curCtx else $win[-1] end) as $last
					| (if ($ctx.maxSampleAgeMs | hl_is_uint) then $ctx.maxSampleAgeMs elif (($pol.testPeriodSec | type) == "number" and $pol.testPeriodSec > 0) then ($pol.testPeriodSec * 1000) else 900000 end) as $streakCapMs
					| ($d.nowMs - $last.monoMs) as $sampleAgeMs
					| ($sampleAgeMs >= 0 and $sampleAgeMs < $streakCapMs) as $freshS
					| if ((($ctx.lastSampleId // null) != null and $ctx.lastSampleId == $last.sampleId) or
					     (($ctx.processedSampleIds | type) == "array" and ($ctx.processedSampleIds | index($last.sampleId)) != null) or
					     (($ctx.lastSeq | hl_is_uint) and $last.seq <= $ctx.lastSeq) or
					     (($ctx.lastSampleMonoMs | hl_is_uint) and $last.monoMs < $ctx.lastSampleMonoMs)) then
						hl_eval_dec($d; "ignore"; []; null; (if ($ctx.lastSampleId // null) != null and $ctx.lastSampleId == $last.sampleId then "DUPLICATE_SAMPLE" else "STALE_SAMPLE" end); []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
					  elif ($d.warmupRemaining > 0 and ($freshS | not)) then
						hl_eval_dec($d; "ignore"; []; null; (if $sampleAgeMs < 0 then "FUTURE_SAMPLE" else "STALE_SAMPLE" end); []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; $d.warmupRemaining)
					  elif $d.warmupRemaining > 0 then
						hl_eval_dec($d; "warmup"; []; null; "WARMUP"; []; $d.cooldownUntilMs; null; $d.successStreak; $d.attempts; ($d.warmupRemaining - 1))
					  else
						(hl_is_ok_result($last.result)) as $lastOk
						| (if ($freshS | not) then $d.successStreak elif $lastOk then (if ($d.successStreak + 1) >= 3 then 3 else ($d.successStreak + 1) end) else 0 end) as $newStreak
						| ($freshS and $lastOk and $newStreak >= 3) as $resetB
						| (if $resetB then 0 else $d.attempts end) as $newAtt
						| (if $resetB then 0 else $d.cooldownUntilMs end) as $newCd
						| (if ($ctx.lastActionEndMs | hl_is_uint) then $ctx.lastActionEndMs else null end) as $lastActionEnd
						| (if $lastActionEnd != null then [$win[] | select(.monoMs > $lastActionEnd)] else $win end) as $thWin
						| (hl_evaluate_thresholds($thWin; $pol)) as $th
						| ($th.hits) as $hits
						| (if (hl_has_any_threshold($pol) | not) then
								hl_eval_dec($d; (if $pol.mode == "auto" then "hold" else "ignore" end); []; null; "POLICY_INVALID"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif ($hits | length) == 0 then hl_eval_dec($d; "ignore"; []; null; (if ($lastActionEnd != null and ($thWin | length) == 0) then "NO_POST_ACTION_WINDOW" else "NO_HIT" end); []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $pol.mode == "notify" then hl_eval_dec($d; "notify"; $hits; null; "WINDOW_HIT"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $pol.mode != "auto" then hl_eval_dec($d; "ignore"; []; null; "MODE_UNKNOWN"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $ctx.protection == true or $ctx.unresolvedProtection == true or $ctx.guardState == "protected" or $ctx.guardState == "unknown" then hl_eval_dec($d; "hold"; $hits; null; "PENDING_PROTECTION"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $ctx.pendingReconcile == true or $ctx.unreconciled == true then hl_eval_dec($d; "hold"; $hits; null; "RECONCILE_REQUIRED"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $ctx.wanPending == true or $ctx.wanRecovering == true then hl_eval_dec($d; "hold"; $hits; null; "WAN_RECOVERING"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $newCd > 0 and $d.nowMs < $newCd then hl_eval_dec($d; "hold"; $hits; null; "COOLDOWN"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
							elif $ctx.inFlight == true or $ctx.actionInFlight == true then hl_eval_dec($d; "hold"; $hits; null; "BUSY"; []; $newCd; (if (($ctx.inFlightRequestId // "") | hl_is_id) then $ctx.inFlightRequestId else null end); $newStreak; $newAtt; $d.warmupRemaining)
							else
								($ctx.grantRevoked == true or (($ctx.grant | type) == "object" and $ctx.grant.revoked == true) or
								 $ctx.grantActive == false or (($ctx.grant | type) == "object" and $ctx.grant.active == false)) as $grantRevoked
								| hl_norm_action($pol.action) as $action
								| ($ctx.shunt == true or (($ctx.mode // "") | tostring) == "7") as $shunt
								| if $grantRevoked then hl_eval_dec($d; "hold"; $hits; null; "GRANT_REVOKED"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
								  elif (($pol.grantId // null) == null or ($pol.grantId | type) != "string" or $pol.grantId == "") then hl_eval_dec($d; "hold"; $hits; null; "NO_GRANT"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
								  elif $action == "restart" or $action == "close" then
									if $shunt then hl_eval_dec($d; "hold"; $hits; null; "ACTION_FORBIDDEN"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
									elif $action == "close" and ($ctx.closeConfirmed != true and $pol.closeConfirmed != true) then hl_eval_dec($d; "hold"; $hits; null; "CONFIRM_REQUIRED"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
									elif $action == "restart" and ($newAtt >= 3 or $ctx.restartLocked == true) then hl_eval_dec($d; "hold"; $hits; null; "RESTART_LIMIT"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
									else hl_eval_dec($d; "request_action"; $hits; null; "WINDOW_HIT"; []; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining) end
								  else
									{target:$last.target, method:$last.method, family:$last.family} as $lastRef
									| (hl_select_candidate({policy:$pol, strategy:$pol.strategy, backup:$pol.backup, order:$d.order, system:$d.system,
										candidates:$d.candidates, nowMs:$d.nowMs, epoch:$d.epoch, meta:($ctx.meta // $ctx.metaByUid // {}), view:($ctx.view // $ctx.graph // null),
										refSample:($ctx.refSample // $lastRef), target:($ctx.target // null), method:($ctx.method // null), family:($ctx.family // null),
										configEquivalent:($ctx.configEquivalent == true), shunt:($ctx.shunt // null)})) as $sel
									| if ($sel.candidate == null) then
										hl_eval_dec($d; "notify"; $hits; null; "NO_CANDIDATE"; $sel.rejected; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
									  else
										($ctx.verification // ($ctx.verifications // {})[$sel.candidate] // null) as $ver
										| if $ver != null and $ver.candidate == $sel.candidate and $ver.ok != false and $ver.verified != false and
										     (($ver.epoch == null) or hl_epoch_strict_matches($ver.epoch; $d.epoch)) and (($ver.sampleId // "") == "" or $ver.sampleId == $last.sampleId)
										  then hl_eval_dec($d; "request_action"; $hits; $sel.candidate; "CANDIDATE_VERIFIED"; $sel.rejected; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining)
										  else hl_eval_dec($d; "verify_candidate"; $hits; $sel.candidate; "WINDOW_HIT"; $sel.rejected; $newCd; null; $newStreak; $newAtt; $d.warmupRemaining) end
									  end
								  end
							  end)
						end
				  end
			  end
		  end
	  end;

def hl_canon_owners($arr): (($arr // []) | map(select(type == "string")) | hl_uniq | sort);
def hl_same_owners($a; $b): (hl_canon_owners($a) | hl_canon) == (hl_canon_owners($b) | hl_canon);

def hl_derive_grant($ctx):
	(if ($ctx.policy | type) == "object" then $ctx.policy else null end) as $pol
	| if ($ctx.grant | type) == "object" then
		$ctx.grant as $g
		| {grantId: hl_alt($g.grantId; (if $pol != null then ($pol.grantId // null) else null end)),
		   policyVersion: hl_alt($g.policyVersion; hl_alt($g.revision; ($ctx.policyVersion // null))),
		   policyDigest: hl_alt($g.policyDigest; ($ctx.policyDigest // null)),
		   systemRole: hl_alt($g.systemRole; "system"),
		   mode: hl_alt($g.mode; (if $pol != null then $pol.mode else null end)),
		   action: hl_norm_action(hl_alt($g.action; (if $pol != null then $pol.action else null end))),
		   strategy: hl_norm_strategy(hl_alt($g.strategy; (if $pol != null then $pol.strategy else null end))),
		   backup: hl_alt($g.backup; (if $pol != null then $pol.backup else null end)),
		   followOwners: hl_canon_owners(hl_alt($g.followOwners; (if ($pol != null and ($pol.followOwners | type)) == "array" then $pol.followOwners else ($ctx.authorizedFollowOwners // []) end))),
		   revoked: ($g.revoked == true or $ctx.grantRevoked == true),
		   active: ($g.active != false and $ctx.grantActive != false)}
	  elif $pol != null then
		{grantId: $pol.grantId, policyVersion: ($ctx.policyVersion // null), policyDigest: ($ctx.policyDigest // null),
		 systemRole: hl_alt($ctx.systemRole; "system"), mode: $pol.mode, action: hl_norm_action($pol.action),
		 strategy: hl_norm_strategy($pol.strategy), backup: ($pol.backup // null),
		 followOwners: hl_canon_owners(if ($pol.followOwners | type) == "array" then $pol.followOwners else ($ctx.authorizedFollowOwners // []) end),
		 revoked: ($ctx.grantRevoked == true), active: ($ctx.grantActive != false)}
	  else null end;

def hl_lookup_proof($proofs; $proofId):
	if ($proofs | type) == "array" then ([$proofs[] | select(. != null and .proofId == $proofId)][0] // null)
	elif ($proofs | type) == "object" and ($proofs[$proofId] | type) == "object" then $proofs[$proofId]
	else null end;

def hl_find_follow_ver($ctx; $tok):
	(if (($ctx.followVerifications | type) == "object") then ($ctx.followVerifications[$tok] // null) else null end) as $m
	| if $m != null then $m
	  elif (($ctx.followVerifications | type) == "array") then
		([$ctx.followVerifications[]? | select(. != null and ((.token // "") == $tok or (.followOwner // "") == $tok or ((.owner // "") != "" and (((.owner | tostring) + "." + (.family | tostring)) == $tok))))][0] // null)
	  elif (($ctx.verification | type) == "object" and ($ctx.verification.followVerifications | type) == "object") then ($ctx.verification.followVerifications[$tok] // null)
	  else null end;

def hl_loc_for_uid($uid; $ctx; $metaMap; $refsList):
	if $uid == null or $uid == "" then ""
	elif (($ctx.locatorByUid | type) == "object" and ($ctx.locatorByUid | has($uid)) and $ctx.locatorByUid[$uid] != null) then ($ctx.locatorByUid[$uid] | tostring)
	elif (($metaMap[$uid] | type) == "object" and $metaMap[$uid].locator != null) then ($metaMap[$uid].locator | tostring)
	else
		(if ($ctx.view | type) == "object" and ($ctx.view.nodes | type) == "array" then $ctx.view.nodes elif ($ctx.nodes | type) == "array" then $ctx.nodes else [] end) as $vnodes
		| ([$vnodes[]? | select(. != null and .uid == $uid and .locator != null) | .locator][0] // null) as $nl
		| if $nl != null then ($nl | tostring)
		  elif $refsList != null then
			(([$refsList[]? | select(. != null and .uid == $uid and .locator != null) | .locator][0] // null) as $rl | if $rl != null then ($rl | tostring) else ($uid | tostring) end)
		  else ($uid | tostring) end
	end;

def hl_ident_for_uid($uid; $ctx; $metaMap):
	if $uid == null or $uid == "" then null
	elif (($ctx.identityByUid | type) == "object" and ($ctx.identityByUid | has($uid)) and ($ctx.identityByUid[$uid] | hl_nonempty(128))) then $ctx.identityByUid[$uid]
	elif (($metaMap[$uid] | type) == "object" and ($metaMap[$uid].identity | hl_nonempty(128))) then $metaMap[$uid].identity
	else null end;

def hl_handoff_success($d; $ctx; $grant; $polStrategy; $curSys; $eventKey; $proof; $followDigests; $metaMap; $refsList):
	({eventId:$d.eventId, grantId:$d.grantId, epoch:$d.epoch, sampleId:$d.sampleId, candidate:$d.candidate,
	  verifiedPathDigest:$d.verifiedPathDigest, proofId:$d.proofId}) as $payload
	| (if ($ctx.planId // "") != "" then $ctx.planId
	   elif ($ctx.nextPlanId // "") != "" then $ctx.nextPlanId
	   elif ($ctx.ids | type) == "object" and (($ctx.ids.planId // "") | type) == "string" and $ctx.ids.planId != "" then $ctx.ids.planId
	   else "P" + hl_digest($payload) end) as $planId
	| (if ($ctx.requestId // "") != "" then $ctx.requestId
	   elif ($ctx.nextRequestId // "") != "" then $ctx.nextRequestId
	   elif ($ctx.ids | type) == "object" and (($ctx.ids.requestId // "") | type) == "string" and $ctx.ids.requestId != "" then $ctx.ids.requestId
	   else "U" + hl_digest({planId:$planId, candidate:$d.candidate, sampleId:$d.sampleId}) end) as $requestId
	| if ($planId | hl_is_id | not) or ($requestId | hl_is_id | not) then hl_fault("INVALID_REQUEST"; "planId"; "repair"; null; null)
	  else
		hl_alt($grant.backup; (if ($ctx.policy | type) == "object" then ($ctx.policy.backup // null) else null end)) as $oldBackup
		| ($polStrategy == "backup") as $swapBackup
		| (if $swapBackup then $curSys else $oldBackup end) as $newBackup
		| (if ((hl_alt($ctx.schema; 2) | tonumber?) == 1) then 1 else 2 end) as $schema
		| (if $schema == 1 then
			[{field:"shunt.runner", before:"hot", after:"failover"},
			 {field:"ssconf_basic_node", before:hl_loc_for_uid($curSys; $ctx; $metaMap; $refsList), after:hl_loc_for_uid($d.candidate; $ctx; $metaMap; $refsList)}]
			+ (if $swapBackup then [{field:"ss_failover_s4_3", before:hl_loc_for_uid($oldBackup; $ctx; $metaMap; $refsList), after:hl_loc_for_uid($newBackup; $ctx; $metaMap; $refsList)},
				{field:"fss_failover_node_identity", before:$oldBackup, after:$newBackup}] else [] end)
		   else
			hl_ident_for_uid($curSys; $ctx; $metaMap) as $curId
			| hl_ident_for_uid($d.candidate; $ctx; $metaMap) as $candId
			| hl_ident_for_uid($oldBackup; $ctx; $metaMap) as $bkId
			| [{field:"shunt.runner", before:"hot", after:"failover"},
			   {field:"fss_node_current", before:hl_loc_for_uid($curSys; $ctx; $metaMap; $refsList), after:hl_loc_for_uid($d.candidate; $ctx; $metaMap; $refsList)}]
			  + (if $swapBackup then [{field:"fss_node_failover_backup", before:hl_loc_for_uid($oldBackup; $ctx; $metaMap; $refsList), after:hl_loc_for_uid($newBackup; $ctx; $metaMap; $refsList)}] else [] end)
			  + (if $candId != null then [{field:"fss_node_current_identity", before:($curId // ""), after:$candId}] else [] end)
			  + (if $swapBackup and $curId != null then [{field:"fss_node_failover_identity", before:($bkId // ""), after:$curId}] else [] end)
		   end) as $previewChanges
		| {v:1, method:"change.preview", kind:"request",
		   data:{baseRevision:$d.epoch.savedRevision, epoch:$d.epoch, op:"apply", scope:["shunt.apply"],
		   	changes:$previewChanges, inputHandle:null, grantId:$d.grantId}} as $previewRequest
		| ($ctx
		   | .usedProofIds = (((.usedProofIds // []) + [$d.proofId]) | hl_uniq)
		   | .submittedEventKeys = (((.submittedEventKeys // []) + [$eventKey]) | hl_uniq)
		   | (if (.proofs | type) == "object" then .proofs[$d.proofId] = ($proof + {consumed:true}) else . end)
		   | .handoffs = ((.handoffs // {}) + {($d.eventId): {eventId:$d.eventId, planId:$planId, requestId:$requestId, proofId:$d.proofId,
		   	eventKey:$eventKey, candidate:$d.candidate, verifiedPathDigest:$d.verifiedPathDigest, grantId:$d.grantId, state:"submitted"}})) as $nextCtx
		| {planId:$planId, requestId:$requestId, op:"apply", scope:["shunt.apply"], method:"change.preview",
		   baseRevision:$d.epoch.savedRevision, changes:$previewChanges,
		   candidate:$d.candidate, oldSystem:$curSys, newSystem:$d.candidate,
		   oldBackup:$oldBackup, newBackup:$newBackup, swapBackup:$swapBackup,
		   followOwners:hl_canon_owners($d.followOwners), followPathDigests:$followDigests, verifiedPathDigest:$d.verifiedPathDigest,
		   epoch:$d.epoch, sampleId:$d.sampleId, proofId:$d.proofId,
		   inputDigest:hl_digest($payload), restoreMode:"manual", partialSwap:false} as $plan
		| {out:{eventId:$d.eventId, requestId:$requestId, planId:$planId, decision:"submitted", reason:"ACCEPTED"},
		   nextCtx:$nextCtx, previewRequest:$previewRequest, plan:$plan, detail:{submitted:true, executed:0, eventKey:$eventKey, partialSwap:false}}
	  end;

def hl_handoff($input):
	(if (($input | type) == "object") and (($input.req | type) == "object") then $input.req else $input end) as $d
	| (if (($input | type) == "object") and (($input.req | type) == "object") then ($input.ctx // {}) else {} end) as $ctx0
	| (if ($ctx0 | type) == "object" then $ctx0 else {} end) as $ctx
	| if ($d | hl_check_handoff_data | not) then hl_fault("INVALID_REQUEST"; "data"; "later"; null; null)
	  elif ($ctx.nowMs | hl_is_uint | not) then hl_fault("INVALID_REQUEST"; "nowMs"; "preview"; null; null)
	  else
		hl_derive_grant($ctx) as $grant
		| ($ctx.currentEpoch // $ctx.epoch // null) as $ce
		| hl_alt($ctx.policyVersion; hl_alt($ctx.currentPolicyVersion; (if ($ce | type) == "object" then ($ce.savedRevision // null) else null end))) as $curVer
		| (if ($ctx.order | type) == "array" then $ctx.order elif ($ctx.savedOrder | type) == "array" then $ctx.savedOrder else null end) as $savedOrder
		| (hl_normalize_meta(($ctx.candidates // []); ($ctx.meta // {})) | .meta) as $metaMap
		| ($metaMap[$d.candidate] // null) as $candMeta
		| hl_alt($ctx.system; ($ctx.currentSystem // null)) as $curSys
		| ($grant.strategy // "backup") as $polStrategy
		| (if ($ctx.refs | type) == "array" then $ctx.refs elif (($ctx.view | type) == "object" and ($ctx.view.refs | type) == "array") then $ctx.view.refs else null end) as $refsList
		| (if $refsList != null then
			(reduce $refsList[] as $r ({toks:[], v6:{}}; if ($r | type) == "object" and $r.binding == "follow" and $r.active == true then
				(($r.owner | tostring) + "." + ($r.family | tostring)) as $tk | .toks += [$tk] | (if ($r.family | tostring) == "6" then .v6[$tk] = true else . end)
			else . end)) as $act
			| {tokens:($act.toks | hl_uniq | sort), v6:$act.v6}
		  else {tokens:hl_canon_owners($d.followOwners), v6:{}} end) as $act0
		| (reduce $d.followOwners[] as $tk ($act0.v6; if (($tk | length) >= 2 and ($tk | .[-2:]) == ".6") then .[$tk] = true else . end)) as $v6Set
		| ($ctx.round // $ctx.event // (if ($ctx.events | type) == "object" then ($ctx.events[$d.eventId] // null) else null end)) as $round
		| (if ($round | type) == "object" then (if ($round.seq | hl_is_uint) then $round.seq elif ($round.lastSeq | hl_is_uint) then $round.lastSeq else null end) else null end) as $seq
		| ([$d.grantId, $d.epoch.bootId, ($d.epoch.wanEpoch | tostring), ($d.epoch.runEpoch | tostring), (if $seq != null then ($seq | tostring) else $d.sampleId end)] | join("|")) as $eventKey
		| (hl_lookup_proof($ctx.proofs; $d.proofId) // (if ($ctx.proof | type) == "object" and $ctx.proof.proofId == $d.proofId then $ctx.proof else null end)) as $proof
		| ($ctx.verification // (if ($ctx.verifications | type) == "object" then ($ctx.verifications[$d.candidate] // null) else null end)) as $ver
		| (if $ver != null then $ver.verifiedPathDigest else null end) as $verDigest
		| (if ($ver | type) == "object" and ($ver.path | type) == "array" and ($ver.path | length) > 0 then $ver.path
		   elif (($ctx.candidatePaths | type) == "object" and ($ctx.candidatePaths[$d.candidate] | type) == "array" and ($ctx.candidatePaths[$d.candidate] | length) > 0) then $ctx.candidatePaths[$d.candidate]
		   elif (($proof | type) == "object" and ($proof.path | type) == "array" and ($proof.path | length) > 0) then $proof.path
		   else null end) as $candPath
		| (hl_candidate_node_check($d.candidate; ($candMeta // {}); ($ctx.view // null); {shunt:($ctx.shunt == true)})) as $nck
		| ($polStrategy == "best_latency" and (($ctx.candidates | type) != "array" or ($ctx.candidates | length) == 0)) as $bestNoPool
		| (if $polStrategy == "next" or ($polStrategy == "best_latency" and ($bestNoPool | not)) then
			hl_select_candidate({policy:($ctx.policy // {strategy:$polStrategy, backup:$grant.backup}), strategy:$polStrategy, backup:$grant.backup,
				order:$savedOrder, system:($curSys // ""), candidates:($ctx.candidates // []), nowMs:$ctx.nowMs, epoch:$d.epoch,
				meta:$metaMap, view:($ctx.view // null), refSample:($ctx.refSample // null),
				target:($ctx.target // null), method:($ctx.method // null), family:($ctx.family // null), shunt:($ctx.shunt == true),
				configEquivalent:($ctx.configEquivalent == true)})
		  else null end) as $rsel
		| (reduce (if ($refsList != null) then ($act0.tokens // []) else hl_canon_owners($d.followOwners) end)[] as $tok ({fault:null, digests:{}}; 
			if .fault != null then .
			else
				(hl_find_follow_ver($ctx; $tok)) as $fvr
				| (($fvr.verifiedPathDigest // $fvr.pathDigest) // null) as $fdig
				| if $fvr == null then .fault = (hl_fault("FOLLOW_PATH_UNVERIFIED"; "followOwners"; "later"; null; null) | .fault)
				  elif $fvr.ok == false or $fvr.verified == false or ($fdig | hl_nonempty(128) | not) or (($fvr.path | type) != "array") or (($fvr.path | length) == 0) or
				       (($fvr.cycle | type) == "array" and ($fvr.cycle | length) > 0) or (($fvr.code | type) == "string" and ($fvr.code | length) > 0) then
					.fault = (hl_fault("FOLLOW_PATH_UNVERIFIED"; "followOwners"; "later"; null; null) | .fault)
				  elif (($fvr.epoch | type) != "object" or ($fvr.epoch | hl_valid_epoch | not) or (hl_epoch_strict_matches($fvr.epoch; $d.epoch) | not)) then
					.fault = (hl_fault("EPOCH_MISMATCH"; "followOwners"; "later"; null; null) | .fault)
				  elif ($v6Set[$tok] == true and $fvr.family != "6") then .fault = (hl_fault("FOLLOW_PATH_UNVERIFIED"; "followOwners"; "later"; null; null) | .fault)
				  elif (($fvr.landingUid // "") != "" and $fvr.landingUid != $d.candidate) then .fault = (hl_fault("FOLLOW_PATH_UNVERIFIED"; "followOwners"; "later"; null; null) | .fault)
				  elif (($proof.followPathDigests | type) == "object" and ($proof.followPathDigests | has($tok)) and $proof.followPathDigests[$tok] != $fdig) then
					.fault = (hl_fault("PATH_DIGEST_MISMATCH"; "followOwners"; "later"; null; null) | .fault)
				  elif (($ctx.liveFollowDigests | type) == "object" and ($ctx.liveFollowDigests | has($tok)) and $ctx.liveFollowDigests[$tok] != $fdig) then
					.fault = (hl_fault("PATH_DIGEST_MISMATCH"; "followOwners"; "later"; null; null) | .fault)
				  else .digests[$tok] = $fdig
				  end
			end)) as $fcheck
		| if $grant == null or ($grant.grantId // null) == null then hl_fault("GRANT_CHANGED"; "grantId"; "repair"; null; null)
		  elif $grant.revoked == true or $grant.active != true then hl_fault("GRANT_REVOKED"; "grantId"; "repair"; null; null)
		  elif $d.grantId != $grant.grantId then hl_fault("GRANT_CHANGED"; "grantId"; "repair"; null; null)
		  elif ($ctx.policy | type) == "object" and ($ctx.policy.grantId // null) != null and $ctx.policy.grantId != $d.grantId then hl_fault("GRANT_CHANGED"; "grantId"; "repair"; null; null)
		  elif $grant.policyVersion != null and $curVer != null and $grant.policyVersion != $curVer then hl_fault("GRANT_CHANGED"; "policyVersion"; "repair"; null; null)
		  elif ($grant.policyDigest // "") != "" and ($ctx.policyDigest // "") != "" and $grant.policyDigest != $ctx.policyDigest then hl_fault("GRANT_CHANGED"; "policyVersion"; "repair"; null; null)
		  elif $grant.mode != "auto" then hl_fault("GRANT_CHANGED"; "policy.mode"; "repair"; null; null)
		  elif $grant.systemRole != hl_alt($ctx.systemRole; "system") then hl_fault("GRANT_CHANGED"; "systemRole"; "repair"; null; null)
		  elif $grant.action != "switch" then hl_fault("ACTION_NOT_AUTHORIZED"; "grantId"; "repair"; null; null)
		  elif ($ctx.policy | type) == "object" and hl_norm_action($ctx.policy.action) != $grant.action then hl_fault("GRANT_CHANGED"; "policy.action"; "repair"; null; null)
		  elif ($ctx.policy | type) == "object" and hl_norm_strategy($ctx.policy.strategy) != $polStrategy then hl_fault("GRANT_CHANGED"; "strategy"; "repair"; null; null)
		  elif $savedOrder == null or ($savedOrder | length) == 0 then hl_fault("CANDIDATE_METADATA_MISSING"; "order"; "repair"; null; null)
		  elif ($savedOrder | index($d.candidate)) == null then hl_fault("CANDIDATE_NOT_IN_ORDER"; "candidate"; "repair"; null; null)
		  elif $candMeta == null or ($candMeta.protocol | hl_nonempty(64) | not) or ($candMeta.connectionDigest | hl_nonempty(128) | not) or ($candMeta.chainDigest | hl_nonempty(128) | not) then hl_fault("CANDIDATE_METADATA_MISSING"; "candidate"; "repair"; null; null)
		  elif ($polStrategy == "backup" and (($curSys | hl_is_id) | not)) then hl_fault("SYSTEM_UNKNOWN"; "system"; "repair"; null; null)
		  elif ($polStrategy == "backup" and (($grant.backup // null) == null or $grant.backup == "" or $grant.backup != $d.candidate)) then hl_fault("CANDIDATE_NOT_AUTHORIZED"; "candidate"; "repair"; null; null)
		  elif ($curSys != null and $d.candidate == $curSys) then hl_fault("CANDIDATE_NOT_AUTHORIZED"; "candidate"; "repair"; null; null)
		  elif (hl_same_owners($grant.followOwners; $d.followOwners) | not) then hl_fault("GRANT_CHANGED"; "followOwners"; "repair"; null; null)
		  elif ($refsList != null and (hl_same_owners($act0.tokens; $d.followOwners) | not)) then hl_fault("GRANT_CHANGED"; "followOwners"; "repair"; null; null)
		  elif $bestNoPool then hl_fault("NO_CANDIDATE"; "candidates"; "later"; null; null)
		  elif (($ctx.followOwners | type) == "array" and (hl_same_owners($ctx.followOwners; $d.followOwners) | not)) then hl_fault("GRANT_CHANGED"; "followOwners"; "repair"; null; null)
		  elif $rsel != null and $rsel.candidate != $d.candidate then hl_fault((if $rsel.candidate == null then "NO_CANDIDATE" else "CANDIDATE_ORDER_MISMATCH" end); "candidate"; "later"; null; null)
		  elif $ctx.protection == true or $ctx.unresolvedProtection == true or $ctx.guardState == "protected" or $ctx.guardState == "unknown" then hl_fault("PROTECTION_ACTIVE"; "eventId"; "later"; null; null)
		  elif $ctx.pendingReconcile == true or $ctx.unreconciled == true then hl_fault("RECONCILE_REQUIRED"; "eventId"; "later"; null; null)
		  elif $ctx.inFlight == true or $ctx.actionInFlight == true then hl_fault("BUSY"; "requestId"; "later"; null; null)
		  elif ($ce | type) != "object" or ($ce | hl_valid_epoch | not) then hl_fault("EPOCH_MISMATCH"; "epoch"; "later"; null; null)
		  elif $d.epoch.wanEpoch != $ce.wanEpoch then hl_fault("WAN_CHANGED"; "epoch.wanEpoch"; "later"; null; null)
		  elif (hl_epoch_strict_matches($d.epoch; $ce) | not) then hl_fault("EPOCH_MISMATCH"; "epoch"; "later"; null; null)
		  elif $ctx.wanPending == true or $ctx.wanRecovering == true then hl_fault("WAN_CHANGED"; "epoch.wanEpoch"; "later"; null; null)
		  elif ($round | type) != "object" then hl_fault("EVENT_UNKNOWN"; "eventId"; "later"; null; null)
		  elif ($round.eventId // "") != "" and $round.eventId != $d.eventId then hl_fault("EVENT_MISMATCH"; "eventId"; "later"; null; null)
		  elif (($round.decision // null) != null and (hl_in(["verify_candidate","request_action"]; $round.decision) | not)) then hl_fault("DECISION_NOT_ACTIONABLE"; "eventId"; "later"; null; null)
		  elif ($round.candidate // "") != "" and $round.candidate != $d.candidate then hl_fault("CANDIDATE_MISMATCH"; "candidate"; "repair"; null; null)
		  elif (hl_alt($round.sampleId; ($ctx.lastSampleId // null))) as $es | ($es != null and $es != $d.sampleId) then hl_fault("SAMPLE_MISMATCH"; "sampleId"; "later"; null; null)
		  elif (($ctx.usedProofIds | type) == "array" and ($ctx.usedProofIds | index($d.proofId)) != null) then hl_fault("PROOF_CONSUMED"; "proofId"; "later"; null; null)
		  elif (($ctx.handoffs | type) == "object" and ($ctx.handoffs[$d.eventId] | type) == "object") then
			if ($ctx.handoffs[$d.eventId].proofId == $d.proofId) then hl_fault("PROOF_CONSUMED"; "proofId"; "later"; null; null)
			else hl_fault("ROUND_ALREADY_SUBMITTED"; "eventId"; "later"; null; null) end
		  elif $round.submitted == true or (($ctx.submittedEventKeys | type) == "array" and ($ctx.submittedEventKeys | index($eventKey)) != null) then hl_fault("ROUND_ALREADY_SUBMITTED"; "eventKey"; "later"; null; null)
		  elif $proof == null then hl_fault("PROOF_INVALID"; "proofId"; "later"; null; null)
		  elif $proof.consumed == true then hl_fault("PROOF_CONSUMED"; "proofId"; "later"; null; null)
		  elif ($proof.epoch == null or ($proof.epoch | hl_valid_epoch | not) or ($proof.grantId // "") == "" or ($proof.candidate // "") == "" or ($proof.eventId | hl_is_id | not)) then hl_fault("PROOF_INVALID"; "proofId"; "later"; null; null)
		  elif $proof.ok == false or $proof.verified == false then hl_fault("VERIFY_FAILED"; "proofId"; "later"; null; null)
		  elif (hl_epoch_strict_matches($proof.epoch; $d.epoch) | not) then hl_fault("EPOCH_MISMATCH"; "proofId"; "later"; null; null)
		  elif $proof.eventId != $d.eventId then hl_fault("PROOF_MISMATCH"; "eventId"; "later"; null; null)
		  elif $proof.grantId != $d.grantId then hl_fault("GRANT_CHANGED"; "grantId"; "repair"; null; null)
		  elif $proof.candidate != $d.candidate then hl_fault("PROOF_MISMATCH"; "candidate"; "later"; null; null)
		  elif ($proof.sampleId // "") != "" and $proof.sampleId != $d.sampleId then hl_fault("PROOF_MISMATCH"; "sampleId"; "later"; null; null)
		  elif (($proof.seq | hl_is_uint) and $seq != null and $proof.seq != $seq) then hl_fault("PROOF_MISMATCH"; "proofId"; "later"; null; null)
		  elif $proof.verifiedPathDigest != $d.verifiedPathDigest then hl_fault("PATH_DIGEST_MISMATCH"; "verifiedPathDigest"; "later"; null; null)
		  elif ($proof.followOwners // null) != null and (hl_same_owners($proof.followOwners; $d.followOwners) | not) then hl_fault("GRANT_CHANGED"; "followOwners"; "repair"; null; null)
		  elif ($proof.expiresAtMs != null and (($proof.expiresAtMs | hl_is_uint | not) or $ctx.nowMs >= $proof.expiresAtMs)) then hl_fault((if ($proof.expiresAtMs | hl_is_uint) then "PROOF_EXPIRED" else "PROOF_INVALID" end); "proofId"; "later"; null; null)
		  elif (($proof.createdAtMs | hl_is_uint) and $ctx.nowMs < $proof.createdAtMs) then hl_fault("PROOF_INVALID"; "proofId"; "later"; null; null)
		  elif $ver == null then hl_fault("VERIFICATION_MISSING"; "candidate"; "later"; null; null)
		  elif ($ver.candidate != $d.candidate or $ver.ok == false or $ver.verified == false) then hl_fault("VERIFY_FAILED"; "candidate"; "later"; null; null)
		  elif (($ver.epoch | type) != "object" or ($ver.epoch | hl_valid_epoch | not) or (hl_epoch_strict_matches($ver.epoch; $d.epoch) | not)) then hl_fault("EPOCH_MISMATCH"; "verification"; "later"; null; null)
		  elif (($ver.sampleId // "") != "" and $ver.sampleId != $d.sampleId) then hl_fault("SAMPLE_MISMATCH"; "sampleId"; "later"; null; null)
		  elif $verDigest != $d.verifiedPathDigest then hl_fault("PATH_DIGEST_MISMATCH"; "verifiedPathDigest"; "later"; null; null)
		  elif $candPath == null then hl_fault("PATH_UNVERIFIED"; "candidate"; "later"; null; null)
		  elif (($ver.cycle | type) == "array" and ($ver.cycle | length) > 0) or (($ver.code | type) == "string" and ($ver.code | length) > 0) then hl_fault("CHAIN_CYCLE"; "candidate"; "later"; null; null)
		  elif $fcheck.fault != null then {fault:$fcheck.fault}
		  elif (($ctx.verifiedPaths | type) == "object" and ($ctx.verifiedPaths | has($d.candidate)) and $ctx.verifiedPaths[$d.candidate] != $d.verifiedPathDigest) then hl_fault("PATH_DIGEST_MISMATCH"; "verifiedPathDigest"; "later"; null; null)
		  elif ($ctx.livePathDigest // "") != "" and $ctx.livePathDigest != $d.verifiedPathDigest then hl_fault("PATH_DIGEST_MISMATCH"; "verifiedPathDigest"; "later"; null; null)
		  elif ($nck.ok | not) then hl_fault((if $nck.reason == "CHAIN_CYCLE" then "CHAIN_CYCLE" else "LINK_INVALID" end); "candidate"; "later"; null; null)
		  else hl_handoff_success($d; $ctx; $grant; $polStrategy; $curSys; $eventKey; $proof; $fcheck.digests; $metaMap; $refsList)
		  end
	  end;

def hl_event_fields: ["eventId","sampleId","type","kind","class","category","reason","decision","action","strategy","hits","candidate","rejected",
	"fromUid","toUid","uid","family","target","method","protocol","connectionDigest","chainDigest","verifiedPathDigest","followOwners","grantId",
	"policyVersion","epoch","wanEpoch","runEpoch","seq","monoMs","sampledAt","layer","result","latencyMs","switchable","status","roundId",
	"createdAtMs","cooldownUntilMs","attempts","verification","verifyResult","compensation","planId","requestId","windowLen"];

def hl_sanitize_event($ev):
	hl_redact_value((if ($ev | type) == "object" then $ev else {} end); null) as $red
	| (reduce hl_event_fields[] as $k ({}; if ($red | has($k)) then .[$k] = $red[$k] else . end)) as $base
	| $base + {dropCount: (if ($red.dropCount | hl_is_uint) then $red.dropCount else 0 end)};

def hl_event_size($ev): ($ev | tojson | utf8bytelength);
def hl_sum_bytes($events): (reduce ($events // [])[] as $e (0; . + hl_event_size($e)));
def hl_create_log: {events:[], bytes:0, evicted:0, merged:0};

def hl_evict_loop($l):
	if (($l.events | length) <= 256 and (hl_sum_bytes($l.events)) <= 262144) then $l
	else
		(reduce range(0; ($l.events | length)) as $j ({vi:-1};
			if .vi != -1 then .
			elif ($l.events[$j].status != "pending" and $l.events[$j].status != "open") then .vi = $j else . end) | .vi) as $v0
		| (if $v0 == -1 then 0 else $v0 end) as $vi
		| hl_evict_loop(($l | .events = (.events[:$vi] + .events[($vi + 1):]) | .evicted = ((.evicted // 0) + 1)))
	end;

def hl_append_event($logState; $ev):
	(if ($logState | type) == "object" and ($logState.events | type) == "array" then $logState else hl_create_log end) as $l0
	| hl_sanitize_event($ev) as $clean
	| (if ($clean.roundId // null) != null and ($l0.events | length) > 0 then
		(reduce range(($l0.events | length) - 1; -1; -1) as $i ({idx:-1};
			if .idx != -1 then .
			elif ($l0.events[$i].roundId == $clean.roundId and $l0.events[$i].reason == $clean.reason and $l0.events[$i]["class"] == $clean["class"] and $l0.events[$i].decision == $clean.decision) then .idx = $i
			else . end) | .idx)
	  else -1 end) as $mi
	| (if $mi != -1 then
		($l0.events[$mi] + {dropCount:(($l0.events[$mi].dropCount // 0) + 1)} + (if ($clean.monoMs | hl_is_uint) then {monoMs:$clean.monoMs} else {} end)) as $m
		| ($l0 | .events[$mi] = $m | .merged = ((.merged // 0) + 1))
	  else ($l0 | .events += [$clean]) end) as $l1
	| (hl_evict_loop($l1)) as $lf
	| $lf + {bytes: hl_sum_bytes($lf.events)};

def hl_cap_seen($arr): if ($arr | length) > 512 then $arr[-512:] else $arr end;
def hl_initial_state($epoch; $opts):
	(if ($opts | type) == "object" then $opts else {} end) as $o
	| {epoch:$epoch, systemUid:hl_alt($o.systemUid; "A:u2"),
	   target:hl_alt($o.target; null), method:hl_alt($o.method; null),
	   connectionDigest:hl_alt($o.connectionDigest; null), chainDigest:hl_alt($o.chainDigest; null),
	   window:[], warmupSamples:[], warmupRemaining:(if ($o.warmup | hl_is_uint) then $o.warmup else 2 end),
	   seenSampleIds:[], seenSeqKeys:[], lastSeq:null, lastMonoMs:null, lastEvalSampleId:null, lastEvalSeq:null, lastEvalMonoMs:null,
	   successStreak:0, attempts:0, cooldownUntilMs:0, lastActionEndMs:null,
	   guardState:hl_alt($o.guardState; "none"), duplicates:0, gaps:0, resets:0,
	   log:hl_create_log, inFlight:false, restartLocked:false};

def hl_reset_win($st):
	$st | .window = [] | .warmupSamples = [] | .warmupRemaining = 2
	| .lastSeq = null | .lastMonoMs = null | .lastEvalSeq = null | .lastEvalMonoMs = null | .lastEvalSampleId = null
	| .successStreak = 0 | .resets = ((.resets // 0) + 1);

def hl_ingest($state; $sample; $prior):
	($state | .) as $st0
	| (reduce ($prior // {} | keys[]) as $k ({}; .[$k] = $prior[$k])) as $p0
	| ($p0
	   + (if ($p0.systemUid // null) == null then {systemUid:$st0.systemUid} else {} end)
	   + (if $p0.epoch == null and $p0.currentEpoch == null then {epoch:$st0.epoch} else {} end)
	   + (if ($p0 | has("expectedConnectionDigest") | not) and $st0.connectionDigest != null then {expectedConnectionDigest:$st0.connectionDigest} else {} end)
	   + (if ($p0 | has("expectedChainDigest") | not) and $st0.chainDigest != null then {expectedChainDigest:$st0.chainDigest} else {} end)
	   + (if ($p0 | has("target") | not) and $st0.target != null then {target:$st0.target} else {} end)
	   + (if ($p0 | has("method") | not) and $st0.method != null then {method:$st0.method} else {} end)) as $p
	| hl_classify($sample; $p) as $cls
	| (if ($sample | type) == "object" and ($sample.sampleId | type) == "string" then $sample.sampleId else null end) as $sid
	| (def mk_ev($st):
		({kind:"sample_class", type:"sample", roundId:(if $sid != null then $sid else ("seq:" + ($st.lastSeq | tostring)) end), reason:$cls.reason, status:"completed"}
		 + (if $sid != null then {sampleId:$sid} else {} end) + {class:$cls.class}
		 + (if $cls.category != null then {category:$cls.category} else {} end)
		 + (if ($sample | type) == "object" and ($sample | has("seq")) then {seq:$sample.seq} else {} end)
		 + (if ($sample | type) == "object" and ($sample | has("monoMs")) then {monoMs:$sample.monoMs} else {} end)
		 + (if ($sample | type) == "object" and (($sample.layer // "") != "") then {layer:$sample.layer} else {} end)
		 + (if ($sample | type) == "object" and (($sample.family // "") != "") then {family:$sample.family} else {} end)); mk_ev($st0)) as $cev
	| if $cls.class == "source_anomaly" then
		((hl_reset_win($st0)) | .log = hl_append_event(.log; $cev)) as $st
		| {state:$st, accepted:false, failures:0, warmup:false, cls:$cls.class, windowResult:null, reason:$cls.reason}
	  elif ($cls.enterWindow | not) then
		(if ($cls.class == "path_changed" or $cls.class == "target_changed" or $cls.class == "method_changed") then
			((hl_reset_win($st0)) | .connectionDigest = $sample.connectionDigest | .chainDigest = $sample.chainDigest | .target = $sample.target | .method = $sample.method)
		 else $st0 end) as $stx
		| (($stx) | .log = hl_append_event(.log; $cev)) as $st
		| {state:$st, accepted:false, failures:0, warmup:false, cls:$cls.class, windowResult:null, reason:$cls.reason}
	  else
		([$sample.epoch.bootId, ($sample.epoch.wanEpoch | tostring), ($sample.epoch.runEpoch | tostring), $sample.source, ($sample.seq | tostring)] | join("|")) as $seqKey
		| if ($st0.seenSampleIds | index($sample.sampleId)) != null or ($st0.seenSeqKeys | index($seqKey)) != null then
			($st0 | .duplicates = ((.duplicates // 0) + 1)) as $st
			| {state:$st, accepted:false, failures:0, warmup:false, cls:$cls.class, windowResult:$cls.windowResult, reason:"DUPLICATE"}
		  elif $st0.lastSeq != null and $sample.seq <= $st0.lastSeq then
			($st0 | .seenSampleIds = hl_cap_seen(.seenSampleIds + [$sample.sampleId]) | .seenSeqKeys = hl_cap_seen(.seenSeqKeys + [$seqKey]) | .duplicates = ((.duplicates // 0) + 1)) as $st
			| {state:$st, accepted:false, failures:0, warmup:false, cls:$cls.class, windowResult:$cls.windowResult, reason:"OUT_OF_ORDER"}
		  else
			((if $st0.lastSeq != null and $sample.seq > $st0.lastSeq + 1 then (hl_reset_win($st0) | .gaps = ((.gaps // 0) + 1)) else $st0 end) as $g1
			 | (if $g1.lastMonoMs != null and $sample.monoMs < $g1.lastMonoMs then hl_reset_win($g1) else $g1 end)) as $st1
			| ($st1
			   | .target = (if .target == null then $sample.target else .target end)
			   | .method = (if .method == null then $sample.method else .method end)
			   | .connectionDigest = (if .connectionDigest == null then $sample.connectionDigest else .connectionDigest end)
			   | .chainDigest = (if .chainDigest == null then $sample.chainDigest else .chainDigest end)
			   | .seenSampleIds = hl_cap_seen(.seenSampleIds + [$sample.sampleId])
			   | .seenSeqKeys = hl_cap_seen(.seenSeqKeys + [$seqKey])
			   | .lastSeq = $sample.seq | .lastMonoMs = $sample.monoMs) as $st2
			| if $st2.warmupRemaining > 0 then
				($st2 | .warmupSamples += [$sample] | .warmupRemaining = (.warmupRemaining - 1)) as $st
				| {state:$st, accepted:true, failures:0, warmup:true, cls:$cls.class, windowResult:$cls.windowResult, reason:"WARMUP"}
			  else
				($st2 | .window = ((.window + [$sample])[-20:])) as $st
				| {state:$st, accepted:true, failures:(if $cls.windowResult == "F" then 1 else 0 end), warmup:false, cls:$cls.class, windowResult:$cls.windowResult, reason:"ACCEPTED"}
			  end
		  end
	  end;

def hl_epoch_finish($st1; $kind):
	($st1 + {inFlightStale: ($st1.inFlight == true)}) as $s
	| ($s | .log = hl_append_event(.log; {kind:"epoch", roundId:("epoch:" + ($s.epoch.wanEpoch | tostring) + ":" + ($s.epoch.runEpoch | tostring)), reason:(($kind | ascii_upcase) + "_RESET"), status:"completed", wanEpoch:$s.epoch.wanEpoch, runEpoch:$s.epoch.runEpoch})) as $ns
	| {state:$ns, applied:true, kind:$kind, reason:"EPOCH_RESET"};

def hl_apply_epoch_event($state; $ev):
	($state | .) as $st0
	| ($ev.type // $ev.kind // "") as $t
	| (if $t == "wan" or $t == "wan_change" then "wan" elif $t == "core" or $t == "core_restart" then "core" else $t end) as $kind
	| if $kind == "wan" then
		(($ev.wanEpoch // $ev.epoch.wanEpoch) | hl_numval) as $nw
		| if $nw == null or ($nw == $st0.epoch.wanEpoch and $ev.force != true) then {state:$st0, applied:false, kind:$kind, reason:(if $nw == $st0.epoch.wanEpoch then "SAME_WAN" else "BAD_WAN" end)}
		  elif $nw < $st0.epoch.wanEpoch then {state:$st0, applied:false, kind:$kind, reason:"STALE_WAN_CALLBACK"}
		  else
			((hl_reset_win($st0)) | .epoch.wanEpoch = $nw | (if ($ev.runEpoch | hl_is_uint) then .epoch.runEpoch = $ev.runEpoch else . end)) as $st1
			| hl_epoch_finish($st1; $kind)
		  end
	  elif $kind == "core" then
		((hl_reset_win($st0)) | .epoch.runEpoch = (if ($ev.runEpoch | hl_is_uint) then $ev.runEpoch else $st0.epoch.runEpoch + 1 end) | (if ($ev.bootId // "") != "" then .epoch.bootId = $ev.bootId else . end)) as $st1
		| hl_epoch_finish($st1; $kind)
	  else
		hl_epoch_finish((hl_reset_win($st0)); $kind)
	  end;
def hl_arbitrate_events($state; $events):
	def ep($e): ($e.type // $e.kind // "") as $t | if $t == "wan" or $t == "wan_change" then 0 elif $t == "core" or $t == "core_restart" then 1 elif $t == "sample" then 3 else 2 end;
	(reduce range(0; ($events // [] | length)) as $i ([]; . + [{e:$events[$i], i:$i, p:ep($events[$i])}])) as $mapped
	| ($mapped | sort_by([.p, .i]) | map(.e)) as $list
	| (if ($list | length) > 0 then
		($list[0].type // $list[0].kind // "") as $ft
		| (if $ft == "wan" or $ft == "wan_change" then "wan" elif $ft == "core" or $ft == "core_restart" then "core" else $ft end)
	  else null end) as $firstLabel
	| (reduce $list[] as $e ({st:$state, accepted:0, failures:0};
		($e.type // $e.kind // "") as $t
		| if $t == "sample" then
			hl_ingest(.st; $e.sample; ($e.prior // {})) as $r
			| .st = $r.state | (if ($r.accepted and ($r.warmup | not)) then .accepted += 1 | .failures += $r.failures else . end)
		  else .st = hl_apply_epoch_event(.st; $e).state end)) as $r
	| {state:$r.st, first:$firstLabel, window:($r.st.window | length), switches:0, accepted:$r.accepted, failures:$r.failures};

def hl_step_health($state; $sample; $opts):
	(if ($opts | type) == "object" then $opts else {} end) as $o
	| hl_ingest($state; $sample; ($o.prior // {})) as $r
	| ($r.state) as $st
	| (if $r.warmup then ($st.warmupRemaining + 1) else 0 end) as $evalWarm
	| ($st.lastEvalSampleId) as $prevEvalId
	| ($st.lastEvalSeq) as $prevEvalSeq
	| ($st.lastEvalMonoMs) as $prevEvalMono
	| hl_alt($o.eventId; ("EV_" + ($sample.seq | tostring))) as $evId
	| def pack2($s; $dec; $accepted; $warm):
		{state:$s, accepted:$accepted, warmup:$warm, decision:$dec,
		 triggers:(if (($dec.hits | length) > 0 and hl_in(["notify","verify_candidate","request_action"]; $dec.decision)) then 1 else 0 end),
		 actionRequests:(if $dec.decision == "request_action" then 1 else 0 end),
		 verifyRequests:(if $dec.decision == "verify_candidate" then 1 else 0 end), cls:$r.cls};
	if ($r.accepted | not) then
		pack2($st; {eventId:$evId, decision:"ignore", hits:[], candidate:null, reason:$r.reason, rejected:[],
			cooldownUntilMs:$st.cooldownUntilMs, requestId:null, successStreak:$st.successStreak, attempts:$st.attempts, warmupRemaining:$st.warmupRemaining}; false; false)
	else
		((($o.ctx // {}) + {systemUid:$st.systemUid, currentSample:$sample})
		 + (if $prevEvalId != null then {lastSampleId:$prevEvalId} else {} end)
		 + (if $prevEvalSeq != null then {lastSeq:$prevEvalSeq} else {} end)
		 + (if $prevEvalMono != null then {lastSampleMonoMs:$prevEvalMono} else {} end)
		 + (if ($st.lastActionEndMs != null and (($o.ctx // {}).lastActionEndMs == null)) then {lastActionEndMs:$st.lastActionEndMs} else {} end)) as $ctx
		| (hl_evaluate_health({req:{epoch:$st.epoch, policy:$o.policy, window:$st.window, candidates:($o.candidates // []),
			nowMs:(if ($o.nowMs | hl_is_uint) then $o.nowMs else $sample.monoMs end),
			order:hl_alt($o.order; [$st.systemUid]), system:$st.systemUid, cooldownUntilMs:$st.cooldownUntilMs, attempts:$st.attempts,
			successStreak:$st.successStreak, warmupRemaining:$evalWarm, eventId:$evId}, ctx:$ctx})) as $rw
		| if $rw.fault != null then
			pack2($st; {eventId:$evId, decision:"ignore", hits:[], candidate:null, reason:$rw.fault.code, rejected:[],
				cooldownUntilMs:$st.cooldownUntilMs, requestId:null, successStreak:$st.successStreak, attempts:$st.attempts, warmupRemaining:(if $r.warmup then $evalWarm else $st.warmupRemaining end)}; true; $r.warmup)
		  else
			$rw.out as $dec
			| ($st | .successStreak = $dec.successStreak | .attempts = $dec.attempts | .cooldownUntilMs = $dec.cooldownUntilMs
			   | .warmupRemaining = $dec.warmupRemaining | .lastEvalSampleId = $sample.sampleId
			   | .lastEvalSeq = $sample.seq | .lastEvalMonoMs = $sample.monoMs
			   | (if .successStreak >= 3 then .restartLocked = false else . end)) as $stx
			| ($stx | .log = hl_append_event(.log; {kind:"decision", eventId:$dec.eventId, roundId:$sample.sampleId, reason:$dec.reason,
				decision:$dec.decision, hits:$dec.hits, candidate:$dec.candidate, seq:$sample.seq, monoMs:$sample.monoMs, status:"completed"})) as $stf
			| pack2($stf; $dec; true; $r.warmup)
		  end
	end;

def hl_action_cooldown_sec($a):
	($a | hl_numval) as $n | if $n == null or $n <= 1 then 60 elif $n == 2 then 180 else 300 end;
def hl_check_cooldown($i):
	(if ($i.cooldownUntilMs | hl_is_uint) then $i.cooldownUntilMs else 0 end) as $cd
	| (if ($i.nowMs | hl_is_uint) then $i.nowMs else 0 end) as $now
	| (if ($i.lastActionEndMs | hl_is_uint) then (($i.lastMonoMs | hl_is_uint) and $i.lastMonoMs > $i.lastActionEndMs) else true end) as $okSample
	| (($now >= $cd) and $okSample and ($i.fullWindow != false)) as $ok
	| {eligible:$ok, remainingMs:([0, ($cd - $now)] | max)};
def hl_action_outcome($state; $outcome):
	($state | .) as $st | ($outcome // {}) as $o
	| if $o.accepted == false or $o.status == "not_accepted" or $o.status == "rejected" then
		($st + {pendingAction:false}) as $ns | {state:$ns, accepted:false, busy:false, counted:false, queued:0, reason:"ACTION_NOT_ACCEPTED"}
	  elif $o.busy == true or $o.status == "busy" then
		($st + {pendingAction:false}) as $ns | {state:$ns, accepted:false, busy:true, counted:false, queued:0, reason:"BUSY"}
	  else
		($o.status == "finished" or $o.status == "completed" or $o.status == "ok" or $o.status == "failed" or $o.finished == true or $o.executed == true or ($o.endMonoMs | hl_is_uint) or ($o.endedAtMs | hl_is_uint)) as $ended
		| if ($ended | not) then
			($st + {pendingAction:true, inFlight:true}) as $ns | {state:$ns, accepted:true, busy:false, counted:false, queued:0, reason:"STARTED"}
		  else
			(if ($o.endMonoMs | hl_is_uint) then $o.endMonoMs elif ($o.endedAtMs | hl_is_uint) then $o.endedAtMs elif ($o.nowMs | hl_is_uint) then $o.nowMs else 0 end) as $end
			| ((if ($st.attempts | hl_is_uint) then $st.attempts else 0 end) + 1) as $na
			| hl_action_cooldown_sec($na) as $delay
			| (if $o.unit == "s" then 1 else 1000 end) as $mult
			| ($st + {attempts:$na, cooldownUntilMs:($end + $delay * $mult), lastActionEndMs:$end, successStreak:0, window:[], warmupRemaining:2, pendingAction:false, inFlight:false}) as $st2
			| (if ($o.action // $st.action) == "restart" then ($st2 + {restartLocked:($st2.restartLocked == true or $na >= 3)}) else $st2 end) as $st3
			| {state:$st3, accepted:true, busy:false, counted:true, executed:1, attempts:$na, delaySec:$delay,
			   cooldownUntilMs:$st3.cooldownUntilMs, restartLocked:($st3.restartLocked == true), reason:"EXECUTED"}
		  end
	  end;

def hl_interval_range($cls):
	($cls | hl_numval) as $n | if $n == 1 then {minSec:2, maxSec:3} elif $n == 2 then {minSec:4, maxSec:7} elif $n == 3 then {minSec:8, maxSec:15} elif $n == 4 then {minSec:16, maxSec:31} elif $n == 5 then {minSec:32, maxSec:63} else null end;

def hl_read_backup($kv; $schema):
	(if ($schema | tonumber?) == 2 then 2 else 1 end) as $sc
	| (if $sc == 2 then "fss_node_failover_backup" else "ss_failover_s4_3" end) as $k
	| ($kv[$k] // null) as $v
	| if $v == null or $v == "" then null
	  elif ($v | type) == "number" then $v
	  elif ($v | type) == "string" and ($v | test("^[0-9]+$")) then ($v | tonumber)
	  else ($v | tostring) end;
def hl_read_backup_id($kv; $schema):
	(if ($schema | tonumber?) == 2 then 2 else 1 end) as $sc
	| (if $sc == 2 then ["fss_node_failover_identity","fss_failover_node_identity"] else ["fss_failover_node_identity","ss_failover_node_identity"] end) as $keys
	| (reduce $keys[] as $k ({v:null}; if .v != null then . elif ($kv[$k] // "") != "" then .v = ($kv[$k] | tostring) else . end) | .v);

def hl_preview_clear_backup($input):
	(if ($input | type) == "object" then $input else {} end) as $i
	| (if ($i.kv | type) == "object" then $i.kv else {} end) as $kv0
	| (if (hl_alt($i.schema; $kv0.fss_data_schema) | tonumber?) == 2 then 2 else 1 end) as $sc
	| (if $sc == 2 then "fss_node_failover_backup" else "ss_failover_s4_3" end) as $bkKey
	| (if $sc == 2 then ["fss_node_failover_identity","fss_failover_node_identity"] else ["fss_failover_node_identity","ss_failover_node_identity"] end) as $idKeys
	| (if ($kv0[$bkKey] // null) != null then ($kv0[$bkKey] | tostring) else "" end) as $bkBefore
	| (reduce range(0; ($idKeys | length)) as $ki ({kv:($kv0 + {($bkKey):""}), changes:[{field:$bkKey, before:$bkBefore, after:""}]};
		($idKeys[$ki]) as $ik
		| (if ($kv0[$ik] // null) != null then ($kv0[$ik] | tostring) else "" end) as $bv
		| if $ki == 0 or $bv != "" then
			.kv[$ik] = "" | .changes += [{field:$ik, before:$bv, after:""}]
		  else . end)) as $acc
	| (if ($i.policy | type) == "object" then $i.policy else null end) as $pol
	| ($pol != null and $pol.mode == "auto" and hl_norm_strategy($pol.strategy) == "backup") as $downgraded
	| (if $pol != null then ($pol + {backup:null} + (if $downgraded then {mode:"notify"} else {} end)) else null end) as $nextPol
	| {schema:$sc, changes:$acc.changes, nextKv:$acc.kv, policy:$nextPol,
	   modeBefore:(if $pol != null then $pol.mode else null end),
	   modeAfter:(if $nextPol != null then $nextPol.mode else null end),
	   strategyPreserved:(if $pol != null then ($nextPol.strategy == $pol.strategy) else true end),
	   downgradedToNotify:$downgraded, requiresConfirm:true,
	   staleId:(hl_read_backup_id($acc.kv; $sc) != null)};

def hl_migrate_policy($input):
	(if ($input | type) == "object" then $input else {} end) as $i
	| (if ($i.kv | type) == "object" then $i.kv else $i end) as $kv
	| (reduce ["ss_failover_enable","ss_failover_s4_1","ss_failover_s4_2","ss_failover_s4_3",
		"ss_failover_c1","ss_failover_s1","ss_failover_c2","ss_failover_s2_1","ss_failover_s2_2",
		"ss_failover_c3","ss_failover_s3_1","ss_failover_s3_2","ss_basic_interval","ss_failover_s5",
		"ss_basic_mode","fss_data_schema","fss_node_failover_backup","fss_node_failover_identity",
		"fss_failover_node_identity","testPeriodSec"][] as $k ({}; if ($kv | has($k)) then .[$k] = $kv[$k] else . end)) as $raw
	| ($kv.ss_failover_enable | hl_numval) as $en
	| (($kv | has("ss_failover_enable")) and $kv.ss_failover_enable != null and ($kv.ss_failover_enable | tostring) != "") as $hasEnable
	| (if $hasEnable then $en else null end) as $enable
	| ($i.isUpgrade == true or ($i.newInstall != true and $hasEnable)) as $isUpgrade
	| (($kv | has("ss_failover_s4_1")) and $kv.ss_failover_s4_1 != null and ($kv.ss_failover_s4_1 | tostring) != "") as $hasS41
	| (if $hasS41 then $kv.ss_failover_s4_1 else null end) as $rawS41
	| (if ($hasS41 | not) then ($isUpgrade | not) else hl_in([0,1,2,"0","1","2","close","stop","restart","switch"]; $rawS41) end) as $s41Valid
	| (if $hasS41 then (if $s41Valid then hl_norm_action($rawS41) else ($rawS41 | tostring) end) else "switch" end) as $action
	| ($i.shunt == true or (($kv.ss_basic_mode // "") | tostring) == "7") as $shunt
	| (if ($kv | has("ss_failover_c1")) and $kv.ss_failover_c1 != null then ($kv.ss_failover_c1 | tostring) else "0" end) as $c1raw
	| (if ($kv | has("ss_failover_c2")) and $kv.ss_failover_c2 != null then ($kv.ss_failover_c2 | tostring) else "0" end) as $c2raw
	| (if ($kv | has("ss_failover_c3")) and $kv.ss_failover_c3 != null then ($kv.ss_failover_c3 | tostring) else "0" end) as $c3raw
	| (if $c1raw == "1" then ($kv.ss_failover_s1 | hl_numval) else null end) as $consec
	| (if $c2raw == "1" then {cw:($kv.ss_failover_s2_1 | hl_numval), mf:($kv.ss_failover_s2_2 | hl_numval)} else {cw:null, mf:null} end) as $c2
	| (if $c3raw == "1" then {mw:($kv.ss_failover_s3_1 | hl_numval), mm:($kv.ss_failover_s3_2 | hl_numval)} else {mw:null, mm:null} end) as $c3
	| (($c1raw == "1" and $consec == null) or ($c2raw == "1" and ($c2.cw == null or $c2.mf == null)) or ($c3raw == "1" and ($c3.mw == null or $c3.mm == null))) as $condIncomplete
	| (($kv | has("ss_failover_s4_2")) and $kv.ss_failover_s4_2 != null and ($kv.ss_failover_s4_2 | tostring) != "") as $hasS42
	| (if $hasS42 then $kv.ss_failover_s4_2 else null end) as $rawS42
	| (($hasS42 | not) or hl_in([1,2,3,"1","2","3","backup","next","best_latency","latency","min_latency"]; $rawS42)) as $s42Valid
	| (if $hasS42 then (if $s42Valid then hl_norm_strategy($rawS42) else ($rawS42 | tostring) end) else "backup" end) as $strategy
	| (hl_alt(($kv.fss_data_schema | hl_numval); hl_alt(($i.schema | hl_numval); 1))) as $sc
	| (if $sc == 2 then ($kv.fss_node_failover_backup // null) else ($kv.ss_failover_s4_3 // null) end) as $rawBk0
	| (if ($rawBk0 | type) == "string" then $rawBk0 elif $rawBk0 != null then ($rawBk0 | tostring) else "" end) as $rawBk
	| (if ($i.backupUid // null) != null and $i.backupUid != "" then $i.backupUid
	  elif $rawBk != "" then
		(if ($i.uidByLocator | type) == "object" and ($i.uidByLocator[$rawBk] // "") != "" then $i.uidByLocator[$rawBk]
		 elif ($i.nodes | type) == "array" then ([$i.nodes[] | select((.locator | tostring) == $rawBk) | .uid][0] // $rawBk)
		 else $rawBk end)
	  else null end) as $backup
	| (($kv | has("ss_basic_interval")) and $kv.ss_basic_interval != null and ($kv.ss_basic_interval | tostring) != "") as $hasIc
	| (if $hasIc then ($kv.ss_basic_interval | hl_numval) else null end) as $ic
	| (if ($hasIc | not) then 2 elif $ic != null then $ic else $kv.ss_basic_interval end) as $intervalClass
	| (($kv | has("ss_failover_s5")) and $kv.ss_failover_s5 != null and ($kv.ss_failover_s5 | tostring) != "") as $hasHl
	| (if $hasHl then ($kv.ss_failover_s5 | hl_numval) else null end) as $hl
	| (if ($hasHl | not) then 2000 elif $hl != null then $hl else $kv.ss_failover_s5 end) as $historyLines
	| (($kv | has("testPeriodSec")) and $kv.testPeriodSec != null and ($kv.testPeriodSec | tostring) != "") as $hasKvTp
	| (($i | has("testPeriodSec")) and $i.testPeriodSec != null and ($i.testPeriodSec | tostring) != "") as $hasInTp
	| ($hasKvTp or $hasInTp) as $hasTp
	| (if $hasKvTp then $kv.testPeriodSec elif $hasInTp then $i.testPeriodSec else null end) as $tpRaw
	| (if $hasTp then ($tpRaw | hl_numval) else null end) as $tp0
	| (if ($hasTp | not) then null elif $tp0 != null then $tp0 else $tpRaw end) as $testPeriodSec
	| hl_alt(($i.grantId // null); ($kv.fss4_failover_grant_id // null)) as $grantId0
	| (if $hasEnable and ($enable == 0 or $kv.ss_failover_enable == false) then {mode:"off", autoAllowed:false, reason:"LEGACY_OFF"}
	  elif ($isUpgrade | not) then {mode:"notify", autoAllowed:false, reason:"NEW_INSTALL_NOTIFY"}
	  else
		{mode:"auto", grantId:hl_alt($grantId0; "G_LEGACY"), action:$action, strategy:$strategy, backup:$backup,
		 consecutive:$consec, countWindow:$c2.cw, maxFailures:$c2.mf, meanWindow:$c3.mw, maxMeanMs:$c3.mm,
		 testPeriodSec:$testPeriodSec, intervalClass:$intervalClass, historyLines:$historyLines} as $draft
		| if ($s41Valid | not) then {mode:"notify", autoAllowed:false, reason:"ACTION_UNKNOWN"}
		  elif ($s42Valid | not) then {mode:"notify", autoAllowed:false, reason:"STRATEGY_UNKNOWN"}
		  elif $shunt and $action == "close" then {mode:"notify", autoAllowed:false, reason:"MULTI_CLOSE_TO_NOTIFY"}
		  elif $shunt and $action == "restart" then {mode:"notify", autoAllowed:false, reason:"MULTI_RESTART_TO_NOTIFY"}
		  elif $action == "close" and $i.closeConfirmed != true and $i.restoreDirectConfirmed != true then {mode:"notify", autoAllowed:false, reason:"SINGLE_CLOSE_UNCONFIRMED"}
		  elif ($i.scopeMatch != true or $i.grantVerified == false) then {mode:"notify", autoAllowed:false, reason:"SCOPE_UNPROVEN"}
		  elif ($condIncomplete or (hl_policy_thresholds_valid($draft) | not)) then {mode:"notify", autoAllowed:false, reason:"THRESHOLD_INVALID"}
		  elif $action == "switch" and $strategy == "backup" and ($backup == null or $backup == "") then {mode:"notify", autoAllowed:false, reason:"BACKUP_MISSING"}
		  else {mode:"auto", autoAllowed:true, reason:"SCOPE_VERIFIED"} end
	  end) as $res
	| ($res.mode) as $mode
	| {mode:$mode, autoAllowed:$res.autoAllowed,
	   policy:{mode:$mode, grantId:(if $mode == "auto" then hl_alt($grantId0; "G_LEGACY") else $grantId0 end), action:$action, strategy:$strategy, backup:$backup,
	   	consecutive:$consec, countWindow:$c2.cw, maxFailures:$c2.mf, meanWindow:$c3.mw, maxMeanMs:$c3.mm,
	   	testPeriodSec:$testPeriodSec, intervalClass:$intervalClass, historyLines:$historyLines},
	   raw:$raw,
	   reason:$res.reason, requiresConfirm:($isUpgrade and $mode == "notify" and ($hasEnable | not or $enable != 0))};

def compute_health_evaluate: hl_evaluate_health(.);
def compute_health_handoff: hl_handoff(.);
def compute_classify_sample: hl_classify(.sample; (.prior // {}));
def compute_ingest_sample: hl_ingest(.state; .sample; (.prior // {}));
def compute_thresholds: hl_evaluate_thresholds(.window; .policy);
def compute_select_candidate: hl_select_candidate(.);
def compute_migrate_policy: hl_migrate_policy(.);
def compute_backup_read: hl_read_backup(.kv; .schema);
def compute_clear_backup_preview: hl_preview_clear_backup(.);
def compute_event_append: hl_append_event(.log; .event);
def compute_action_outcome: hl_action_outcome(.state; .outcome);
def compute_epoch_event: hl_apply_epoch_event(.state; .ev);'

FSS4_HEALTH_VALIDATE_JQ='
def vpath($code; $p; $retry): {__fault:{code:$code, path:$p, retry:$retry}};
if $dupKeys then vpath("INVALID_REQUEST"; "request"; "preview")
elif (type != "array" or length != 1 or (.[0] | type) != "object") then vpath("INVALID_REQUEST"; "request"; "preview")
else
	(.[0]) as $r
	| if (hl_exact($r; ["v","method","kind","data"]) | not) then vpath("INVALID_REQUEST"; "request"; "preview")
	  elif ($r.v != 1 or $r.kind != "request") then vpath("INVALID_REQUEST"; "request"; "preview")
	  elif ($r.method != $method) then vpath("INVALID_REQUEST"; "method"; "preview")
	  elif ($method == "health.evaluate") then
		($r.data) as $d
		| if (hl_exact($d; hl_eval_data_keys) | not) then vpath("INVALID_REQUEST"; "data"; "preview")
		  elif ($d.epoch | hl_valid_epoch | not) then vpath("INVALID_REQUEST"; "epoch"; "preview")
		  elif ($d.policy | hl_valid_policy | not) then vpath("INVALID_REQUEST"; "policy"; "preview")
		  elif (($d.window | type) != "array") then vpath("INVALID_REQUEST"; "window"; "preview")
		  else
			(reduce range(0; ($d.window | length)) as $i (null; if . != null then . elif ($d.window[$i] | hl_valid_window_sample | not) then $i else null end)) as $wi
			| if $wi != null then vpath("SAMPLE_INVALID"; ("window." + ($wi | tostring)); "later")
			  elif (($d.candidates | type) != "array") then vpath("INVALID_REQUEST"; "candidates"; "preview")
			  else
				(reduce range(0; ($d.candidates | length)) as $i (null; if . != null then . elif ($d.candidates[$i] | hl_valid_candidate_entry | not) then $i else null end)) as $ci
				| if $ci != null then vpath("SAMPLE_INVALID"; ("candidates." + ($ci | tostring)); "later")
				  elif ($d | hl_check_eval_data | not) then vpath("INVALID_REQUEST"; "data"; "preview")
				  else {data:$d} end
			  end
		  end
	  elif ($method == "health.handoff") then
		if ($r.data | hl_check_handoff_data) then {data:$r.data} else vpath("INVALID_REQUEST"; "data"; "preview") end
	  else vpath("INVALID_REQUEST"; "method"; "preview")
	  end
end
'

fss4_health_pick_jq() {
	if fss4_has_fn fss4_pick_jq; then
		fss4_pick_jq
		return $?
	fi
	if [ -n "${FSS4_JQ_BIN:-}" ] && [ -x "${FSS4_JQ_BIN}" ]; then
		printf '%s\n' "${FSS4_JQ_BIN}"
		return 0
	fi
	fss4_which jq 2>/dev/null
}

fss4_health_safe_method() {
	case "${1:-}" in
	health.evaluate|health.handoff) printf '%s' "$1" ;;
	"") printf '%s' "health.evaluate" ;;
	*[!A-Za-z0-9._-]*) printf '%s' "health.evaluate" ;;
	*) printf '%s' "$1" ;;
	esac
}

fss4_health_fault_envelope() {
	local jq_bin="$1" method="$2" code="$3" path="$4" retry="$5" safe_m
	if [ -n "${jq_bin}" ] && [ -x "${jq_bin}" ]; then
		"${jq_bin}" -cn --arg m "${method}" --arg code "${code}" --arg path "${path}" --arg retry "${retry}" \
			'{v:1, method:$m, kind:"error", data:{code:$code, path:$path, retry:$retry, writes:0, requestId:null, expected:null, observed:null}}' && return 0
	fi
	safe_m="$(fss4_health_safe_method "${method}")"
	printf '{"v":1,"method":"%s","kind":"error","data":{"code":"%s","path":"%s","retry":"%s","writes":0,"requestId":null,"expected":null,"observed":null}}\n' \
		"${safe_m}" "${code}" "${path}" "${retry}"
}

fss4_health_write_test_model() {
	local src="$1" out="$2"
	if fss4_has_fn fss4_write_test_model; then
		fss4_write_test_model "${src}" "${out}"
		return $?
	fi
	return 0
}

fss4_health_persist_state() {
	local jq_bin="$1" src_model="$2" dst="$3" parent="" base="" tmp=""
	[ -n "${dst}" ] || return 0
	case "${dst}" in /*) ;; *) return 1 ;; esac
	if fss4_has_fn fss4_path_has_symlink && fss4_path_has_symlink "${dst}"; then
		return 1
	fi
	[ ! -L "${dst}" ] || return 1
	parent="${dst%/*}"
	base="${dst##*/}"
	[ -n "${parent}" ] && [ -n "${base}" ] && [ "${base}" != "." ] && [ "${base}" != ".." ] || return 1
	[ -d "${parent}" ] && [ ! -L "${parent}" ] && [ -w "${parent}" ] || return 1
	tmp="$(fss4_mktemp_file "${parent}" ".fss4-hl-state")" || return 1
	if ! "${jq_bin}" -c '.nextCtx' "${src_model}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	chmod 600 "${tmp}" 2>/dev/null || true
	if ! mv -f "${tmp}" "${dst}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	chmod 600 "${dst}" 2>/dev/null || true
	return 0
}

fss4_health_read_json_file() {
	local jq_bin="$1" src="$2" dst="$3" dup_json
	[ -f "${src}" ] && [ ! -L "${src}" ] || return 1
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${src}" 2>/dev/null) || return 1
	[ "${dup_json}" = "false" ] || return 1
	"${jq_bin}" -e -s 'if length == 1 and (.[0] | type) == "object" then .[0] else empty end' "${src}" > "${dst}" 2>/dev/null
}

fss4_health_load_ctx() {
	local jq_bin="$1" dst="$2" src
	src="${FSS4_HEALTH_CTX_FILE:-${FSS4_HEALTH_STATE_FILE:-}}"
	if [ -z "${src}" ]; then
		printf '{}\n' > "${dst}" 2>/dev/null
		return $?
	fi
	fss4_health_read_json_file "${jq_bin}" "${src}" "${dst}"
}

fss4_health_pure() (
	local filter="$1" input="${2:-}" jq_bin pf
	jq_bin="$(fss4_health_pick_jq)" || return 1
	pf="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-hlp")" || return 1
	chmod 600 "${pf}" 2>/dev/null || true
	trap 'rm -f "${pf}"' EXIT
	printf '%s\n%s\n' "${FSS4_HEALTH_PURE_JQ}" "${filter}" > "${pf}" 2>/dev/null || return 1
	if [ -n "${input}" ]; then
		"${jq_bin}" -c -f "${pf}" "${input}"
	else
		"${jq_bin}" -c -f "${pf}"
	fi
)

fss4_health_run_method() (
	umask 077
	local method="$1" jq_bin work dup_json
	jq_bin="$(fss4_health_pick_jq)" || {
		fss4_health_fault_envelope "" "${method}" "TOOL_UNAVAILABLE" "jq" "repair"
		return 0
	}
	work="$(fss4_mktemp_dir "fss4-hl" "${TMPDIR:-/tmp}")" || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "storage" "preview"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cat > "${work}/req.raw" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	}
	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null) || dup_json="true"
	case "${dup_json}" in true|false) ;; *) dup_json="true" ;; esac
	printf '%s\n%s\n' "${FSS4_HEALTH_PURE_JQ}" "${FSS4_HEALTH_VALIDATE_JQ}" > "${work}/validate.jq" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "temp" "preview"
		return 0
	}
	"${jq_bin}" -s --argjson dupKeys "${dup_json}" --arg method "${method}" -f "${work}/validate.jq" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	}
	if "${jq_bin}" -e 'has("__fault")' "${work}/valid.json" >/dev/null 2>&1; then
		"${jq_bin}" -c --arg m "${method}" '
			.__fault as $f
			| {v:1, method:$m, kind:"error", data:{code:$f.code, path:$f.path, retry:$f.retry, writes:0, requestId:null, expected:null, observed:null}}
		' "${work}/valid.json" 2>/dev/null || fss4_health_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "request" "preview"
		return 0
	fi
	if ! fss4_health_load_ctx "${jq_bin}" "${work}/ctx.json"; then
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "ctx" "repair"
		return 0
	fi
	"${jq_bin}" -c -n --slurpfile data "${work}/valid.json" --slurpfile ctx "${work}/ctx.json" \
		'{req:$data[0].data, ctx:$ctx[0]}' > "${work}/model_in.json" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelInput" "preview"
		return 0
	}
	printf '%s\n%s\n' "${FSS4_HEALTH_PURE_JQ}" \
		'if $method == "health.evaluate" then hl_evaluate_health(.) else hl_handoff(.) end' > "${work}/model.jq" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "temp" "preview"
		return 0
	}
	"${jq_bin}" -c --arg method "${method}" -f "${work}/model.jq" "${work}/model_in.json" > "${work}/model_out.json" 2>/dev/null || {
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelExec" "preview"
		return 0
	}
	if [ "${FSS4_TEST_MODE:-}" = "1" ] && [ -n "${FSS4_HEALTH_DETAIL_OUT:-}" ]; then
		fss4_health_write_test_model "${work}/model_out.json" "${FSS4_HEALTH_DETAIL_OUT}"
	fi
	if "${jq_bin}" -e 'has("fault")' "${work}/model_out.json" >/dev/null 2>&1; then
		"${jq_bin}" -c --arg m "${method}" '
			.fault as $f
			| ($f.code | tostring) as $c0 | (if ($c0 | test("^[A-Z0-9_]{1,64}$")) then $c0 else "INVALID_REQUEST" end) as $c
			| ($f.path | tostring | gsub("[^A-Za-z0-9_.:-]"; "_")) as $p0
			| (if ($p0 | length) > 0 and ($p0 | length) <= 128 then $p0 else "data" end) as $p
			| ($f.retry | tostring) as $r0
			| {v:1, method:$m, kind:"error", data:{code:$c, path:$p,
			   retry:(if ($r0 | length) > 0 and ($r0 | length) <= 32 then $r0 else "preview" end),
			   writes:0, requestId:null,
			   expected:(if ($f.expected == null or ($f.expected | type) == "number" or ($f.expected | type) == "boolean" or ($f.expected | type) == "string") then ($f.expected | if type == "string" then .[0:64] else . end) else null end),
			   observed:(if ($f.observed == null or ($f.observed | type) == "number" or ($f.observed | type) == "boolean" or ($f.observed | type) == "string") then ($f.observed | if type == "string" then .[0:64] else . end) else null end)}}
		' "${work}/model_out.json" 2>/dev/null || fss4_health_fault_envelope "${jq_bin}" "${method}" "INVALID_REQUEST" "data" "preview"
		return 0
	fi
	if [ "${method}" = "health.handoff" ] && [ -n "${FSS4_HEALTH_STATE_FILE:-}" ]; then
		if ! fss4_health_persist_state "${jq_bin}" "${work}/model_out.json" "${FSS4_HEALTH_STATE_FILE}"; then
			fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_WRITE_ERROR" "stateFile" "later"
			return 0
		fi
	fi
	"${jq_bin}" -c --arg m "${method}" '{v:1, method:$m, kind:"response", data:.out}' "${work}/model_out.json" 2>/dev/null || \
		fss4_health_fault_envelope "${jq_bin}" "${method}" "STORAGE_READ_ERROR" "modelOut" "preview"
	return 0
)

fss4_health_evaluate() (
	fss4_health_run_method "health.evaluate"
)

fss4_health_handoff() (
	fss4_health_run_method "health.handoff"
)

# Bind a real status-tool snapshot to a trusted collector observation. The
# public status file alone cannot select the policy, identity or generation.
# Run with #107 fd 9 held. No URL, raw result or credentials go to the worker.
fss4_health_status_tick() (
	umask 077
	local state="$1" context="$2" jq_bin work status digest lock
	lock="$(fss4_pick_flock)" && "$lock" -n 9 || return 1
	jq_bin="$(fss4_health_pick_jq)" || return 1
	work="$(fss4_mktemp_dir fss4-collector)" || return 1
	trap 'rm -rf "$work"' EXIT
	status=/tmp/upload/ss_status_daemon.json
	if [ "${FSS4_TEST_MODE:-0}" = 1 ]; then status="$3"; fi
	fss4_health_read_json_file "$jq_bin" "$context" "$work/context" || return 1
	digest=
	if [ "${FSS4_TEST_MODE:-0}" != 1 ] || [ -n "${FSS4_TEST_ROOT:-}" ]; then
		local dir="${FSS4_COMMON_SH%/*}"
		[ -n "$dir" ] || dir="$FSS4_HEALTH_SCRIPT_DIR"
		. "$dir/ss_fss4_runtime.sh" || return 1
		. "$dir/ss_fss4_status_read.sh" || return 1
		if fss4_status_capture "$work/input" >/dev/null &&
			fss4_health_read_json_file "$jq_bin" "$work/input" "$work/result"; then
			digest="$(fss4_sha256_stdin < "$work/input")" || return 1
		else
			printf '{}\n' > "$work/result"
		fi
	elif [ -f "$status" ] && [ ! -L "$status" ] && [ "$(stat -c %s "$status")" -le 131072 ] &&
		cp "$status" "$work/input" && fss4_health_read_json_file "$jq_bin" "$work/input" "$work/result"; then
		digest="$(fss4_sha256_stdin < "$work/input")" || return 1
	else
		printf '{}\n' > "$work/result"
	fi
	"$jq_bin" -ce --arg digest "$digest" --slurpfile snapshot "$work/result" '
		. as $ctx | .statusBinding as $b | .meta[.system] as $m |
		[$snapshot[0].results[]? | objects | select(.name=="foreign4")] as $rows |
		$rows[0] as $r |
		.currentSample = (if ($digest|length)!=64 or $digest!=$b.sha256 or
			$b.epoch!=$ctx.currentEpoch or $b.uid!=$ctx.system or
			$b.processVerified!=true or $b.listenerVerified!=true or $b.method!="http204" or
			$b.connectionDigest!=$m.connectionDigest or $b.chainDigest!=$m.chainDigest or
			($b.target|type)!="string" or ($b.target|test("^[A-Za-z0-9_-]{1,64}$")|not) or
			($b.monoMs|type)!="number" or $b.monoMs>$ctx.nowMs or $ctx.nowMs-$b.monoMs>=10000 or
			($rows|length)!=1 or
			((($r.ok==true and ($r.status_code==200 or $r.status_code==204) and
				($r.elapsed_ms|type)=="number" and $r.elapsed_ms>=0) or
				($r.ok==false and $r.status_code==0 and $b.failure=="timeout"))|not)
			then null
			else {sampleId:$b.sampleId,seq:$b.seq,epoch:$b.epoch,source:"system",family:"4",batchId:null,
				uid:$b.uid,target:$b.target,method:$b.method,protocol:$m.protocol,
				connectionDigest:$m.connectionDigest,chainDigest:$m.chainDigest,
				sampledAt:$b.sampledAt,monoMs:$b.monoMs,layer:"transport",
				result:(if $r.ok then "ok" else "timeout" end),
				latencyMs:(if $r.ok then ($r.elapsed_ms|round) else null end)} end)
		| del(.statusBinding)' "$work/context" > "$work/tick" || return 1
	fss4_health_worker_tick "$state" "$work/tick"
)

# Private #107 driver. This module and the executor are deliberately absent
# from the device packages until the real write scope is separately accepted.
# A durable claim precedes confirm. A replay can only query the original ID.
fss4_health_dispatch_pending() (
	umask 077
	local state="$1" context="$2" jq_bin lock work txn
	[ "${FSS4_TEST_MODE:-0}" = 1 ] && [ -n "${FSS4_MOCK_STORE_FILE:-}" ] || return 1
	txn="${FSS4_TXN_SH:-}"
	[ -f "$txn" ] && [ "${txn##*/}" = ss_fss4_txn.sh ] || return 1
	jq_bin="$(fss4_health_pick_jq)" && lock="$(fss4_pick_flock)" || return 1
	work="$(fss4_mktemp_dir fss4-dispatch)" || return 1
	trap 'rm -rf "$work"' EXIT
	fss4_health_read_json_file "$jq_bin" "$state" "$work/state" || return 1
	"$jq_bin" -ce 'select(.format==1 and (.pending.requestId|type)=="string") |
		{v:1,kind:"request",method:"change.query",data:{requestId:.pending.requestId}}' "$work/state" > "$work/query" || return 1
	if ! "$jq_bin" -e '.dispatch != null' "$work/state" >/dev/null; then
		fss4_health_read_json_file "$jq_bin" "$context" "$work/context" || return 1
		printf '%s\n' "$FSS4_HEALTH_PURE_JQ" > "$work/recheck.jq" || return 1
		cat >> "$work/recheck.jq" <<'JQ'
.[0] as $st | .[1] as $c | $st.pending as $p |
select($c.policyConfirmed==true and $c.policy==$st.policy and $c.policyVersion==$st.policyVersion and
       $c.policy.mode=="auto" and $c.policy.action=="switch" and $c.policy.grantId==$c.grant.grantId and
       $c.schema==$st.schema and $c.currentEpoch==$p.epoch and $c.nowMs >= $st.startedAtMs and
       $c.nowMs-$st.startedAtMs < 10000 and $c.requestId==$p.requestId and ($c.round.eventId|hl_is_id) and $c.round.sampleId==$p.sampleId) |
hl_handoff({ctx:$c,req:{eventId:$c.round.eventId,sampleId:$p.sampleId,epoch:$p.epoch,
   grantId:$c.policy.grantId,candidate:$p.candidate,verifiedPathDigest:$p.verifiedPathDigest,
   followOwners:$p.followOwners,proofId:$p.proofId}}) |
select(.out.decision=="submitted" and .plan==$p and .previewRequest.data.scope==["shunt.apply"]) | .previewRequest
JQ
		"$jq_bin" -ces -f "$work/recheck.jq" "$work/state" "$work/context" > "$work/request" || return 1
		sh "$txn" change.preview < "$work/request" > "$work/plan" || return 1
		"$jq_bin" -ce --slurpfile s "$work/state" '
			select(.kind=="response" and .method=="change.preview" and
			   (.data.planId|type)=="string" and (.data.inputDigest|type)=="string") |
			{v:1,kind:"request",method:"change.confirm",data:{planId:.data.planId,
			 inputDigest:.data.inputDigest,requestId:$s[0].pending.requestId}}' "$work/plan" > "$work/confirm" || return 1
		[ -n "$FSS4_LOCK_FILE" ] && [ ! -L "$FSS4_LOCK_FILE" ] || return 1
		(
			"$lock" -n 9 || exit 1
			fss4_health_read_json_file "$jq_bin" "$state" "$work/locked" &&
			fss4_health_read_json_file "$jq_bin" "$context" "$work/bound" &&
			"$jq_bin" -es '.[0]==.[1] and .[2]==.[3]' "$work/state" "$work/locked" "$work/context" "$work/bound" >/dev/null &&
			"$jq_bin" -ce --slurpfile claim "$work/confirm" '{nextCtx:(. + {dispatch:$claim[0].data})}' "$work/state" > "$work/next" &&
			fss4_health_persist_state "$jq_bin" "$work/next" "$state"
		) 9>>"$FSS4_LOCK_FILE" || return 1
		# Let the transaction executor acquire the unified lock itself.
		sh "$txn" change.confirm < "$work/confirm" > "$work/receipt" || :
	fi
	sh "$txn" change.query < "$work/query"
)

# Query the durable transaction before accepting branch readback. A missing
# reply, changed generation or partial observation cannot retire the claim.
fss4_health_reconcile_pending() (
	umask 077
	local state="$1" context="$2" work lock txn jq_bin
	[ "${FSS4_TEST_MODE:-0}" = 1 ] && [ -n "${FSS4_MOCK_STORE_FILE:-}" ] || return 1
	txn="${FSS4_TXN_SH:-}"
	[ -f "$txn" ] && [ "${txn##*/}" = ss_fss4_txn.sh ] || return 1
	jq_bin="$(fss4_health_pick_jq)" && lock="$(fss4_pick_flock)" || return 1
	work="$(fss4_mktemp_dir fss4-reconcile)" || return 1
	trap 'rm -rf "$work"' EXIT
	fss4_health_read_json_file "$jq_bin" "$state" "$work/state" || return 1
	"$jq_bin" -ce 'select(.dispatch.requestId!=null and .pending.requestId==.dispatch.requestId) |
		{v:1,kind:"request",method:"change.query",data:{requestId:.dispatch.requestId}}' "$work/state" > "$work/query" || return 1
	sh "$txn" change.query < "$work/query" > "$work/reply" || return 1
	[ -n "$FSS4_LOCK_FILE" ] && [ ! -L "$FSS4_LOCK_FILE" ] || return 1
	(
		"$lock" -n 9 || exit 1
		fss4_health_read_json_file "$jq_bin" "$state" "$work/locked" &&
		"$jq_bin" -es '.[0]==.[1]' "$work/state" "$work/locked" >/dev/null &&
		fss4_health_worker_tick "$state" "$context" "$work/reply"
	) 9>>"$FSS4_LOCK_FILE"
)

# One tick per completed server-side sample. This is a sourced helper for
# the private #109 collector, never a browser RPC or a cron registration.
# The collector holds #107 fd 9 while refreshing its trusted snapshot,
# consuming this tick and handing a submitted plan to the executor.
# A crash after journaling requires a query of the same request, not replay.
fss4_health_worker_tick() (
	umask 077
	local jq_bin work state="$1" context="$2" lock_bin
	[ -n "$state" ] && [ -n "$context" ] && [ "$state" != "$context" ] || return 1
	lock_bin="$(fss4_pick_flock)" && "$lock_bin" -n 9 || return 1
	jq_bin="$(fss4_health_pick_jq)" || return 1
	work="$(fss4_mktemp_dir "fss4-tick" "${TMPDIR:-/tmp}")" || return 1
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	fss4_health_read_json_file "$jq_bin" "$context" "$work/context" || return 1
	if [ -e "$state" ] || [ -L "$state" ]; then
		fss4_health_read_json_file "$jq_bin" "$state" "$work/state" || return 1
	else
		printf 'null\n' > "$work/state"
	fi
	if [ -n "${3:-}" ]; then
		fss4_health_read_json_file "$jq_bin" "$3" "$work/reply" || return 1
	else
		printf 'null\n' > "$work/reply"
	fi
	printf '%s\n' "$FSS4_HEALTH_PURE_JQ" > "$work/tick.jq" || return 1
	cat >> "$work/tick.jq" <<'JQ'
def tick_result($next; $decision; $reason):
    {nextCtx:$next, result:{decision:$decision, reason:$reason,
        requestId:$next.pending.requestId, cooldownUntilMs:$next.health.cooldownUntilMs}};
def tick_handoff($c; $s; $next; $d):
    {eventId:$d.eventId, sampleId:$s.sampleId, epoch:$s.epoch, grantId:$c.policy.grantId,
     candidate:$d.candidate, verifiedPathDigest:$c.verification.verifiedPathDigest,
     followOwners:$c.grant.followOwners, proofId:$c.proofId} as $req
    | hl_handoff({req:$req,ctx:$c}) as $h
    | if $h.out.decision == "submitted" and $h.plan != null and
         $c.verification.ok == true and $c.verification.epoch == $s.epoch and
         $c.round.sampleId == $s.sampleId and $c.round.seq == $s.seq and
         $c.grant.action == "switch" and $c.grant.strategy == $c.policy.strategy and
         ($c.policy.strategy != "backup" or $c.grant.backup == $d.candidate) and
         ($c.refs | type) == "array" and
         any($c.refs[]; .role == "system" and .uid == $c.system and .active == true)
      then tick_result(($next | .pending = $h.plan | .startedAtMs = $c.nowMs); "submitted"; "QUERY_OR_EXECUTE")
      else tick_result($next; "hold"; ($h.fault.code // "PROOF_REQUIRED")) end;
def tick_reconcile($old; $c; $reply):
    $c.receipt as $r | $old.pending as $p
    | $reply.data as $q
  | if ($old.dispatch==null or
         ($old.dispatch.requestId==$p.requestId and $reply.kind=="response" and $reply.method=="change.query" and
          $q.requestId==$p.requestId and ($q.guardState=="unchanged" or $q.guardState=="restored") and
          (($q.state=="loaded" and $r.status=="loaded") or
           ($q.state=="old_running" and $q.rollback=="restored" and $r.status=="restored")) and
          $q.bootId==$r.epoch.bootId and $q.wanEpoch==$r.epoch.wanEpoch and $q.runEpoch==$r.epoch.runEpoch and
          $q.savedRevision==$r.epoch.savedRevision and $q.loadedRevision==$r.epoch.loadedRevision)) and
       $r.requestId == $p.requestId and $r.planId == ($old.dispatch.planId // $p.planId) and
         $r.inputDigest == ($old.dispatch.inputDigest // $p.inputDigest) and $r.verified == true and
         $r.followPathDigests == $p.followPathDigests and $r.fixedUnchanged == true and
         $r.epoch == $c.currentEpoch and $r.epoch.bootId == $p.epoch.bootId and
         ($r.endMonoMs | hl_is_uint) and $r.endMonoMs >= $old.startedAtMs and $r.endMonoMs <= $c.nowMs and
         $c.system == $r.system and $c.policy.backup == $r.backup and
         (($r.status == "loaded" and $r.system == $p.newSystem and $r.backup == $p.newBackup and
           $r.epoch.loadedRevision == $r.epoch.savedRevision and $r.epoch.loadedRevision > $p.epoch.loadedRevision)
          or ($r.status == "restored" and $r.system == $p.oldSystem and $r.backup == $p.oldBackup))
      then hl_action_outcome($old.health; {endMonoMs:$r.endMonoMs}) as $out
      | tick_result(($old | .health = $out.state | .lastRequestId = $p.requestId |
          .pending = null | del(.startedAtMs,.dispatch)); "hold"; "COOLDOWN")
      else tick_result($old; "hold"; "QUERY_ORIGINAL") end;
.[0] as $old | .[1] as $c | $c.policy as $p | $c.currentEpoch as $ep | $c.currentSample as $s
| if ($old != null and ($old.format != 1 or ($old.health | type) != "object" or
     ($old.health.epoch | hl_valid_epoch | not) or ($old.policyVersion | hl_is_uint | not))) or
     ($ep | hl_valid_epoch | not) or ($c.nowMs | hl_is_uint | not) or
     ($c.schema != 1 and $c.schema != 2) or ($c.system | hl_is_id | not) or
     ($p | hl_valid_policy | not) or hl_policy_error($p) != null or
     ($p.mode != "off" and (hl_policy_thresholds_valid($p) | not)) or
     ($c.policyVersion | hl_is_uint | not) or $c.policyConfirmed != true
  then error("invalid worker state")
  elif $old.pending != null then tick_reconcile($old; $c; .[2])
  elif $old != null and ($old.policyVersion > $c.policyVersion or
       ($old.policyVersion == $c.policyVersion and $old.policy != $p))
  then error("stale policy")
  else
    ($c.meta[$c.system]) as $identity
    | (if $old != null and $old.health.epoch == $ep and $old.health.systemUid == $c.system and
          $old.policyVersion == $c.policyVersion and $old.schema == $c.schema
       then $old.health
       else hl_initial_state($ep; {systemUid:$c.system,connectionDigest:$identity.connectionDigest,
                 chainDigest:$identity.chainDigest})
         | if $old.health.epoch.bootId == $ep.bootId then
             .cooldownUntilMs = $old.health.cooldownUntilMs | .attempts = $old.health.attempts |
             .lastActionEndMs = $old.health.lastActionEndMs else . end
       end) as $st
    | {format:1, schema:$c.schema, policyVersion:$c.policyVersion, policy:$p, health:$st,
       pending:null, lastRequestId:$old.lastRequestId} as $base
    | if $p.mode == "off" then tick_result($base; "ignore"; "OFF")
      elif ($s | hl_valid_sample | not) or $s.epoch != $ep or $ep.savedRevision != $ep.loadedRevision or
           $c.wanPending == true or $c.wanRecovering == true or
           $identity.connectionDigest == null or $identity.chainDigest == null or
           $s.uid != $c.system or $s.connectionDigest != $identity.connectionDigest or
           $s.chainDigest != $identity.chainDigest or $s.source != "system" or $s.family != "4"
      then tick_result(($base | .health = hl_reset_win($st)); "hold"; "SAMPLE_OR_CONTEXT_CHANGED")
      else hl_step_health($st; $s; {policy:$p,candidates:($c.candidates // []),nowMs:$c.nowMs,
               order:$c.order,eventId:$c.round.eventId,ctx:$c}) as $step
      | ($base | .health = $step.state | .health.window |= .[-20:] |
          .health.seenSampleIds |= .[-256:] | .health.seenSeqKeys |= .[-256:]) as $next
      | if $step.decision.decision != "request_action" then
          tick_result($next; $step.decision.decision; $step.decision.reason)
        elif $p.mode != "auto" or $p.action != "switch" or $c.grant.grantId != $p.grantId or
             $c.grant.policyVersion != $c.policyVersion or $c.requestId == null or
             $c.requestId == $old.lastRequestId
        then tick_result($next; "hold"; "GRANT_OR_TASK_REQUIRED")
        else tick_handoff($c; $s; $next; $step.decision) end
      end
  end
JQ
	"$jq_bin" -ces -f "$work/tick.jq" "$work/state" "$work/context" "$work/reply" > "$work/next" 2>/dev/null || return 1
	if ! "$jq_bin" -e --slurpfile old "$work/state" '.nextCtx == $old[0]' "$work/next" >/dev/null; then
		fss4_health_persist_state "$jq_bin" "$work/next" "$state" || return 1
	fi
	"$jq_bin" -c '.result' "$work/next"
)

if [ "${0##*/}" = "ss_fss4_health.sh" ]; then
	fss4_hl_jq="$(fss4_health_pick_jq 2>/dev/null || true)"
	if [ "$#" -gt 1 ]; then
		fss4_health_fault_envelope "${fss4_hl_jq}" "${1:-health.evaluate}" "INVALID_REQUEST" "request" "preview"
		exit 0
	fi
	case "${1:-}" in
	health.evaluate) fss4_health_evaluate ;;
	health.handoff) fss4_health_handoff ;;
	*)
		fss4_health_fault_envelope "${fss4_hl_jq}" "${1:-}" "INVALID_REQUEST" "method" "preview"
		;;
	esac
fi
