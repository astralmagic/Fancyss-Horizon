#!/bin/sh
# #107 S107-10. Registered only by the offline harness. No production transport.
profile_matches(){
	[ "${FSS4_TEST_MODE:-}" = 1 ] && [ -n "${FSS4_MOCK_STORE_FILE:-}" ] || return 1
	jq -e --slurpfile store "$FSS4_MOCK_STORE_FILE" --slurpfile state "$FSS4_MOCK_SCOPE_STATE_FILE" '
		$store[0] as $s | .scope==["profile:A"] and .epoch==$s.epoch and
		.baseRevision==$s.savedRevision and
		($s.kv["profile:A.weekday"]|type=="string" and test("^[0-6]$")) and
		(if .op=="save" then
			(.changes|type=="array" and length==1) and
			(.changes[0]|keys==["after","before","field"] and .field=="profile:A.weekday" and
			 .before==$s.kv["profile:A.weekday"] and .before!=.after and
			 (.after|type=="string" and test("^[0-6]$") and length==1))
		 elif .op=="sync" then .changes==[] and ($state[0].profileJobs|type=="array")
		 else false end)' >/dev/null
}

profile_preview(){
	local raw="$1" hash now
	hash="$(fss4_exec_canon_json_hash "$raw")" || return 1
	if ! jq -e '.data|keys==["baseRevision","changes","epoch","grantId","inputHandle","op","scope"]
		and .inputHandle==null and .grantId==null' "$raw" >/dev/null ||
		! jq -c '.data' "$raw" | profile_matches; then
		fss4_exec_emit_fault change.preview SCOPE_DENIED changes preview 0 "" "" ""
		return 0
	fi
	now="$(fss4_exec_now_epoch)" || return 1
	jq -c --arg hash "$hash" --argjson now "$now" '
		.data as $d | {v:1,method:"change.preview",kind:"response",data:(
		($d|{baseRevision,epoch,scope,op,changes}) +
		{planId:("P"+$hash),inputDigest:$hash,snapshotId:("R"+($d.baseRevision|tostring)),
		 effects:[(if $d.op=="save" then "profile_save" else "profile_sync_job" end)],
		 untouched:["profile:B","ipv6","routing"],expiresAt:($now+300|todateiso8601),ttlSec:300})}' "$raw"
}

profile_precheck(){
	profile_matches < "$1" && return 0
	jq -cn '{code:"CONFLICT",path:"scope.0",retry:"preview",writes:0,requestId:null,expected:null,observed:null}' > "$5"
	return 1
}

profile_exec(){
	local plan="$1" task="$2" out="$6" hash
	hash="$(fss4_exec_current_store_hash)" || return 1
	profile_matches < "$plan" || return 1
	if jq -e '.op=="save"' "$plan" >/dev/null; then
		jq --slurpfile p "$plan" '
			.kv["profile:A.weekday"]=$p[0].changes[0].after |
			.savedRevision+=1 | .epoch.savedRevision=.savedRevision
		' "$FSS4_MOCK_STORE_FILE" > "$out/store.json" || return 1
		fss4_exec_store_write_doc "$hash" "$out/store.json" || return 1
	else
		jq --slurpfile t "$task" '
			.profileJobs += [{scope:"profile:A",requestId:$t[0].requestId,state:"queued"}]
		' "$3" > "$out/job.json" || return 1
		fss4_txn_atomic_copy_json "$FSS4_MOCK_SCOPE_STATE_FILE" "$out/job.json" || return 1
		[ "$(fss4_exec_current_scope_state_hash)" = "$(fss4_exec_canon_json_hash "$out/job.json")" ] || return 1
	fi
	# A verified enqueue is not a completed download or a loaded configuration.
	jq -c --slurpfile t "$task" --slurpfile p "$plan" '
		{requestId:$t[0].requestId,state:"saved_only",savedRevision,loadedRevision,
		 bootId:.epoch.bootId,wanEpoch:.epoch.wanEpoch,runEpoch:.epoch.runEpoch,
		 components:(if $p[0].op=="sync" then {syncJob:"verified",download:"pending"}
		 else {profile:"verified",download:"skipped"} end),
		 guardState:"unchanged",rollback:"not_required",nextAction:"none",failure:null}
	' "$FSS4_MOCK_STORE_FILE" > "$out/receipt.json" || return 1
	jq -c '[{stage:.effects[0],outcome:"readback"}]' "$plan" > "$out/stages.json" || return 1
	fss4_exec_write_evidence "$out"
}
