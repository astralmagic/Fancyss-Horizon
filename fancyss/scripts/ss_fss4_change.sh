#!/bin/sh

# Fancyss Horizon 4.0 read-only change.preview adapter on mock storage (Issue #107 PR 1).
# Preview only: no real DBus, no write lock, no plan/receipt persistence, no reload/restart, no dummy_script.
# Sourced entry: . ss_fss4_change.sh && fss4_change_preview < request.json
# CLI entry:      sh ss_fss4_change.sh change.preview < request.json
# Mock storage:   FSS4_MOCK_STORE_FILE=/restricted/mock-store.json (required; includes kv, loadedKv and revisions)
# Optional clock fixture: FSS4_PREVIEW_NOW_EPOCH=<unix seconds> (without it expiresAt is null)

FSS4_CHANGE_SCRIPT_DIR=""
case "$0" in
	*/*) FSS4_CHANGE_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_CHANGE_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

FSS4_EPOCH_VALID_JQ='
def is_uint: if (type == "number") then ((floor == .) and (. >= 0) and (. <= 9007199254740991)) else false end;
def valid_epoch:
	if (type != "object") then false
	else
		((keys | sort) == (["bootId","capabilityDigest","loadedRevision","resourceDigest","runEpoch","savedRevision","wanEpoch"] | sort)) and
		(.bootId | type == "string") and
		(.resourceDigest | type == "string") and
		(.capabilityDigest | type == "string") and
		(.wanEpoch | is_uint) and
		(.runEpoch | is_uint) and
		(.savedRevision | is_uint) and
		((.loadedRevision == null) or (.loadedRevision | is_uint))
	end;
'

FSS4_VALIDATE_JQ='
def is_uint: if (type == "number") then ((floor == .) and (. >= 0) and (. <= 9007199254740991)) else false end;
def is_id: if (type == "string") then ((length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0)) else false end;
def valid_change_item:
	if type != "object" then false
	else
		((keys | sort) == (["after","before","field"] | sort)) and
		(.field | type == "string") and
		(.before | type == "string")
	end;
def fault($code; $p; $retry):
	{code:$code, path:$p, retry:$retry, expected:null, observed:null};

if $dupKeys then fault("INVALID_REQUEST"; "request"; "preview")
elif (length != 1 or (.[0] | type) != "object") then fault("INVALID_REQUEST"; "request"; "preview")
else
	(.[0]) as $r
	| if (($r | keys | sort) != (["data","kind","method","v"] | sort)) then fault("INVALID_REQUEST"; "request"; "preview")
	elif (($r.v | type) != "number" or $r.v != 1) then fault("INVALID_REQUEST"; "v"; "preview")
	elif (($r.method | type) != "string" or $r.method != "change.preview") then fault("INVALID_REQUEST"; "method"; "preview")
	elif (($r.kind | type) != "string" or $r.kind != "request") then fault("INVALID_REQUEST"; "kind"; "preview")
	elif (($r.data | type) != "object") then fault("INVALID_REQUEST"; "data"; "preview")
	else
		($r.data) as $d
		| if (($d | keys | sort) != (["baseRevision","changes","epoch","grantId","inputHandle","op","scope"] | sort)) then fault("INVALID_REQUEST"; "data"; "preview")
		elif (($d.baseRevision | is_uint) | not) then fault("INVALID_REQUEST"; "baseRevision"; "preview")
		elif (($d.epoch | valid_epoch) | not) then fault("INVALID_REQUEST"; "epoch"; "preview")
		elif ($d.op != "save" and $d.op != "apply") then fault("INVALID_REQUEST"; "op"; "preview")
		elif (($d.inputHandle != null) and (($d.inputHandle | is_id) | not)) then fault("INVALID_REQUEST"; "inputHandle"; "preview")
		elif (($d.grantId != null) and (($d.grantId | is_id) | not)) then fault("INVALID_REQUEST"; "grantId"; "preview")
		elif (($d.scope | type) != "array") or ([ $d.scope[]? | type == "string" ] | all(. == true) | not) then fault("INVALID_REQUEST"; "scope"; "preview")
		elif ($d.scope != ["dns.plan"]) then
			([ range(0; ($d.scope | length)) as $i | select($d.scope[$i] != "dns.plan") | $i ][0]) as $badScope
			| fault("SCOPE_DENIED"; (if $badScope != null then "scope.\($badScope)" else "scope" end); "preview")
		elif (($d.changes | type) != "array") then fault("INVALID_REQUEST"; "changes"; "preview")
		elif ([ $d.changes[]? | valid_change_item ] | all(. == true) | not) then fault("INVALID_REQUEST"; "changes"; "preview")
		else
			(reduce range(0; ($d.changes | length)) as $i ({seen:{}, dup:null};
				($d.changes[$i].field) as $f
				| if (.seen | has($f)) then (if .dup == null then .dup = $i else . end) else .seen[$f] = true end)) as $dupInfo
			| if $dupInfo.dup != null then fault("INVALID_REQUEST"; "changes.\($dupInfo.dup).field"; "preview")
			else
				([ range(0; ($d.changes | length)) as $i | select($d.changes[$i].field != "ss_basic_dns_plan") | $i ][0]) as $badField
				| if $badField != null then fault("SCOPE_DENIED"; "changes.\($badField).field"; "preview")
				elif ($d.changes | length) > 1 then fault("INVALID_REQUEST"; "changes"; "preview")
				elif (($d.changes | length) == 1) and ($d.changes[0].after != "1" and $d.changes[0].after != "2") then fault("INVALID_INPUT"; "changes.0.after"; "preview")
				else
					{__ok: {
						baseRevision: $d.baseRevision,
						epoch: {
							bootId: $d.epoch.bootId,
							wanEpoch: $d.epoch.wanEpoch,
							runEpoch: $d.epoch.runEpoch,
							savedRevision: $d.epoch.savedRevision,
							loadedRevision: $d.epoch.loadedRevision,
							resourceDigest: $d.epoch.resourceDigest,
							capabilityDigest: $d.epoch.capabilityDigest
						},
						op: $d.op,
						scope: ["dns.plan"],
						changes: [ $d.changes[] | {field: .field, before: .before, after: .after} ],
						inputHandle: $d.inputHandle,
						grantId: $d.grantId
					}}
				end
			end
		end
	end
end
'

FSS4_STORE_JQ='
def is_uint: if (type == "number") then ((floor == .) and (. >= 0) and (. <= 9007199254740991)) else false end;
def is_id: if (type == "string") then ((length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0)) else false end;
. as $s
| select($s | type == "object")
| select(($s | keys | sort) == (["epoch","kv","loadedKv","loadedRevision","savedRevision","schema","snapshotId"] | sort))
| select($s.schema == 1 or $s.schema == 2)
| select(($s.savedRevision | is_uint) and ($s.epoch.savedRevision == $s.savedRevision))
| select(($s.loadedRevision == null) or ($s.loadedRevision | is_uint))
| select(($s.loadedRevision == null) or ($s.epoch.loadedRevision == null) or ($s.loadedRevision == $s.epoch.loadedRevision))
| select($s.epoch | valid_epoch)
| select($s.snapshotId | is_id)
| select($s.kv | type == "object")
| select([ $s.kv[] | type == "string" ] | all(. == true))
| select($s.loadedKv | type == "object")
| select([ $s.loadedKv[] | type == "string" ] | all(. == true))
| select($s.loadedKv | has("ss_basic_dns_plan"))
| ((if ($s.kv | has("ss_basic_dns_plan")) then $s.kv.ss_basic_dns_plan else "1" end)) as $dns
| ($s.loadedKv.ss_basic_dns_plan) as $loadedDns
| select($dns == "1" or $dns == "2")
| select($loadedDns == "1" or $loadedDns == "2")
| (if ($s.loadedRevision != null) then $s.loadedRevision else $s.epoch.loadedRevision end) as $lrev
| select(($lrev == null) or ($lrev <= $s.savedRevision))
| select(if ($lrev != null and $lrev == $s.savedRevision) then ($dns == $loadedDns) else true end)
| {
	savedRevision: $s.savedRevision,
	loadedRevision: (if $lrev == null then null else $lrev end),
	epoch: $s.epoch,
	kv: $s.kv,
	loadedKv: $s.loadedKv,
	snapshotId: $s.snapshotId,
	dnsBefore: $dns,
	loadedDns: $loadedDns
}
'

fss4_static_fault() {
	printf '{"v":1,"method":"change.preview","kind":"error","data":{"code":"%s","path":"%s","retry":"%s","writes":0,"requestId":null,"expected":null,"observed":null}}\n' "$1" "$2" "$3"
}

fss4_emit_fault_file() {
	local jq_bin="$1" fault_file="$2"
	"${jq_bin}" -cn --slurpfile f "${fault_file}" '
		($f[0]) as $e
		| {v:1, method:"change.preview", kind:"error",
		   data:{code:$e.code, path:$e.path, retry:$e.retry, writes:0, requestId:null,
		         expected:$e.expected, observed:$e.observed}}'
}

fss4_epoch_plus_300_iso() {
	local epoch="$1"
	case "${epoch}" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#epoch}" -le 10 ] || return 1
	awk -v t="${epoch}" 'BEGIN {
		t = t + 300;
		if (t < 0) exit 1;
		days = int(t / 86400);
		rem = t % 86400;
		z = days + 719468;
		era = int((z >= 0 ? z : z - 146096) / 146097);
		doe = z - era * 146097;
		yoe = int((doe - int(doe/1460) + int(doe/36524) - int(doe/146096)) / 365);
		y = yoe + era * 400;
		doy = doe - (365*yoe + int(yoe/4) - int(yoe/100));
		mp = int((5*doy + 2)/153);
		d = doy - int((153*mp+2)/5) + 1;
		m = mp + (mp < 10 ? 3 : -9);
		if (m <= 2) y = y + 1;
		h = int(rem/3600); mi = int((rem%3600)/60); s = rem%60;
		printf "%04d-%02d-%02dT%02d:%02d:%02dZ\n", y, m, d, h, mi, s;
	}'
}

fss4_change_preview() (
	umask 077
	local jq_bin sha_bin dup_json store_dup fault_file work store_path hash1 hash2 input_digest plan_id expires_at plan_core_file
	if ! jq_bin="$(fss4_pick_jq)" || [ -z "${jq_bin}" ]; then
		fss4_static_fault "TOOL_UNAVAILABLE" "jq" "repair"
		return 0
	fi
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	fi
	if ! sha_bin="$(fss4_pick_sha256)" || [ -z "${sha_bin}" ]; then
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	fi

	work="$(fss4_mktemp_dir "fss4-change")" || {
		fss4_static_fault "STORAGE_READ_ERROR" "temp" "repair"
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || {
		fss4_static_fault "INVALID_REQUEST" "request" "preview"
		return 0
	}
	fault_file="${work}/fault.json"

	dup_json=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null) || {
		fss4_static_fault "INVALID_REQUEST" "request" "preview"
		return 0
	}
	case "${dup_json}" in
	true|false) ;;
	*)
		fss4_static_fault "INVALID_REQUEST" "request" "preview"
		return 0
		;;
	esac

	"${jq_bin}" -s --argjson dupKeys "${dup_json}" "${FSS4_EPOCH_VALID_JQ}${FSS4_VALIDATE_JQ}" "${work}/req.raw" > "${work}/validated.json" 2>/dev/null || {
		fss4_static_fault "INVALID_REQUEST" "request" "preview"
		return 0
	}
	if "${jq_bin}" -e 'has("__ok")' "${work}/validated.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.__ok' "${work}/validated.json" > "${work}/req_data.json"
	else
		"${jq_bin}" -c '.' "${work}/validated.json" > "${fault_file}"
		fss4_emit_fault_file "${jq_bin}" "${fault_file}"
		return 0
	fi

	store_path="${FSS4_MOCK_STORE_FILE:-}"
	if [ -z "${store_path}" ] || [ ! -f "${store_path}" ] || [ ! -r "${store_path}" ]; then
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	fi
	cat "${store_path}" > "${work}/store1.raw" 2>/dev/null || {
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	}
	store_dup=$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/store1.raw" 2>/dev/null) || {
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	}
	if [ "${store_dup}" != "false" ]; then
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	fi
	if ! "${jq_bin}" -e -s 'length == 1 and (.[0] | type == "object")' "${work}/store1.raw" >/dev/null 2>&1; then
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	fi
	if ! "${jq_bin}" -e "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" "${work}/store1.raw" > "${work}/store.json" 2>/dev/null; then
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	fi

	"${jq_bin}" -cn \
		--slurpfile req "${work}/req_data.json" \
		--slurpfile store "${work}/store.json" '
		($req[0]) as $d | ($store[0]) as $s
		| if ($d.baseRevision != $s.savedRevision) or ($d.baseRevision != $s.epoch.savedRevision) then
			{code:"CONFLICT", path:"baseRevision", retry:"preview", expected:($s.savedRevision|tostring), observed:($d.baseRevision|tostring)}
		  else
			( [ "bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest" ]
			  | map(select(. as $k | $d.epoch[$k] != $s.epoch[$k])) ) as $diffKeys
			| if ($diffKeys | length) > 0 then
				($diffKeys[0]) as $k
				| {code:"CONFLICT", path:"epoch", retry:"preview",
				   expected:(if $s.epoch[$k] == null then null else ($s.epoch[$k]|tostring) end),
				   observed:(if $d.epoch[$k] == null then null else ($d.epoch[$k]|tostring) end)}
			  elif ($d.changes | length) == 0 then
				if ($d.op == "apply" and ($s.dnsBefore != $s.loadedDns)) then {ok:true}
				else {code:"NO_CHANGE", path:"changes", retry:"preview", expected:null, observed:null} end
			  elif ($d.changes[0].before != $s.dnsBefore) then
				{code:"CONFLICT", path:"changes.0.before", retry:"preview", expected:$s.dnsBefore,
				 observed:(if ($d.changes[0].before == "1" or $d.changes[0].before == "2") then $d.changes[0].before else "redacted" end)}
			  elif ($d.changes[0].after == $s.dnsBefore) then
				if ($d.op == "apply" and ($s.dnsBefore != $s.loadedDns)) then {ok:true}
				else {code:"NO_CHANGE", path:"changes.0.after", retry:"preview", expected:null, observed:null} end
			  else {ok:true} end
		  end
	' > "${work}/check.json" 2>/dev/null || {
		fss4_static_fault "STORAGE_READ_ERROR" "store" "repair"
		return 0
	}

	if "${jq_bin}" -e 'has("ok") | not' "${work}/check.json" >/dev/null 2>&1; then
		fss4_emit_fault_file "${jq_bin}" "${work}/check.json"
		return 0
	fi

	cat "${store_path}" > "${work}/store2.raw" 2>/dev/null || {
		fss4_static_fault "STORAGE_READ_ERROR" "mockStore" "repair"
		return 0
	}
	hash1="$(fss4_sha256_stdin "${sha_bin}" < "${work}/store1.raw")" || {
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	hash2="$(fss4_sha256_stdin "${sha_bin}" < "${work}/store2.raw")" || {
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	if [ "${hash1}" != "${hash2}" ]; then
		"${jq_bin}" -cn '{code:"CONFLICT", path:"mockStore", retry:"preview", expected:null, observed:null}' > "${fault_file}"
		fss4_emit_fault_file "${jq_bin}" "${fault_file}"
		return 0
	fi

	plan_core_file="${work}/plan_core.json"
	"${jq_bin}" -cn \
		--slurpfile req "${work}/req_data.json" \
		--slurpfile store "${work}/store.json" '
		($req[0]) as $d | ($store[0]) as $s
		| (if $d.op == "apply" then ["reload_dns","verify_udp_tcp","verify_query"] else [] end) as $effects
		| {
			core: {
				baseRevision: $d.baseRevision,
				epoch: $d.epoch,
				op: $d.op,
				scope: ["dns.plan"],
				changes: $d.changes,
				effects: $effects,
				untouched: ["nodes","fallback","profiles","businessIPv6"],
				snapshotId: $s.snapshotId
			},
			canonical: {
				baseRevision: $d.baseRevision,
				epoch: $d.epoch,
				op: $d.op,
				scope: ["dns.plan"],
				changes: $d.changes,
				inputHandle: $d.inputHandle,
				grantId: $d.grantId,
				effects: $effects,
				snapshotId: $s.snapshotId
			}
		}
	' > "${plan_core_file}" 2>/dev/null || {
		fss4_static_fault "STORAGE_READ_ERROR" "store" "repair"
		return 0
	}

	"${jq_bin}" -jcS '.canonical' "${plan_core_file}" > "${work}/canonical.json" || {
		fss4_static_fault "STORAGE_READ_ERROR" "canonical" "repair"
		return 0
	}
	input_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/canonical.json")" || {
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"
		return 0
	}
	plan_id="P${input_digest}"

	expires_at=""
	if [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ] && [ -n "${FSS4_PREVIEW_NOW_EPOCH:-}" ]; then
		expires_at="$(fss4_epoch_plus_300_iso "${FSS4_PREVIEW_NOW_EPOCH}")" || expires_at=""
	fi

	"${jq_bin}" -cn \
		--slurpfile p "${plan_core_file}" \
		--arg inputDigest "${input_digest}" \
		--arg planId "${plan_id}" \
		--arg expiresAt "${expires_at}" '
		{ v: 1,
		  method: "change.preview",
		  kind: "response",
		  data: ($p[0].core + {
		    planId: $planId,
		    inputDigest: $inputDigest,
		    expiresAt: (if $expiresAt == "" then null else $expiresAt end),
		    ttlSec: 300
		  }) }
	' 2>/dev/null || {
		fss4_static_fault "STORAGE_READ_ERROR" "response" "repair"
		return 0
	}
	return 0
)

if [ "${0##*/}" = "ss_fss4_change.sh" ]; then
	case "${1:-change.preview}" in
	change.preview)
		fss4_change_preview
		;;
	*)
		fss4_static_fault "INVALID_REQUEST" "method" "preview"
		;;
	esac
fi
