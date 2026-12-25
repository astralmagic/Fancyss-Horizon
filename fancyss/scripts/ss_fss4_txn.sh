#!/bin/sh

# Fancyss Horizon 4.0 transaction adapter on mock storage (Issue #107 PR 2).
# Wraps PR1 change.preview; persists plans only when FSS4_TXN_DIR is explicitly set.
# confirm/query touch FSS4_MOCK_STORE_FILE only: no real DBus, dummy_script,
# service calls, reload/restart commands, or firmware writes.
# Fault injection and hold hooks require explicit FSS4_TEST_MODE=1.
#
# Sourced entries:
#   fss4_txn_preview / fss4_txn_confirm / fss4_txn_query < request.json
#   fss4_txn_handle <method> < request.json
# CLI:
#   sh ss_fss4_txn.sh change.preview|change.confirm|change.query < request.json

FSS4_TXN_SCRIPT_DIR=""
case "$0" in
	*/*) FSS4_TXN_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_TXN_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview; then
	for fss4_txn_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_TXN_SCRIPT_DIR}/ss_fss4_change.sh" \
		"./ss_fss4_change.sh" "fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_txn_cand}" ] && [ -f "${fss4_txn_cand}" ] && [ "${fss4_txn_cand##*/}" != "ss_fss4_txn.sh" ]; then
			. "${fss4_txn_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_exec_handle; then
	for fss4_txn_exec_cand in "${FSS4_EXEC_SH:-}" "${FSS4_TXN_SCRIPT_DIR}/ss_fss4_exec.sh" \
		"./ss_fss4_exec.sh" "fancyss/scripts/ss_fss4_exec.sh" "/koolshare/scripts/ss_fss4_exec.sh"; do
		if [ -n "${fss4_txn_exec_cand}" ] && [ -f "${fss4_txn_exec_cand}" ] && [ "${fss4_txn_exec_cand##*/}" != "ss_fss4_txn.sh" ]; then
			. "${fss4_txn_exec_cand}"
			break
		fi
	done
fi

fss4_txn_emit_fault() {
	local method="$1" code="$2" path="$3" retry="$4" writes="$5" rid="$6" exp="$7" obs="$8" jq_bin
	jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}"
	if [ -z "${jq_bin}" ] || [ ! -x "${jq_bin}" ]; then
		printf '%s\n' '{"v":1,"method":"change.confirm","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	fi
	"${jq_bin}" -cn \
		--arg m "${method}" --arg code "${code}" --arg p "${path}" --arg retry "${retry}" \
		--arg w "${writes}" --arg rid "${rid}" --arg exp "${exp}" --arg obs "${obs}" '
		def sornull: if . == "" then null else . end;
		{ v: 1, method: $m, kind: "error",
		  data: { code: $code, path: $p, retry: $retry,
		          writes: (if $w == "null" then null else ($w | tonumber) end),
		          requestId: ($rid | sornull),
		          expected: ($exp | sornull),
		          observed: ($obs | sornull) } }
	' 2>/dev/null
}

fss4_txn_emit_fault_file() {
	local method="$1" fault_file="$2" jq_bin="$3"
	"${jq_bin}" -cn --arg m "${method}" --slurpfile f "${fault_file}" '
		($f[0]) as $e
		| { v: 1, method: $m, kind: "error",
		    data: { code: $e.code, path: $e.path, retry: $e.retry, writes: $e.writes,
		            requestId: $e.requestId, expected: $e.expected, observed: $e.observed } }
	' 2>/dev/null
}

fss4_txn_emit_receipt_file() {
	local method="$1" rec_file="$2"
	"${FSS4_TXN_JQ}" -cn --arg m "${method}" --slurpfile r "${rec_file}" \
		'{v:1, method:$m, kind:"response", data:$r[0]}' 2>/dev/null
}

fss4_txn_is_uint_str() {
	case "$1" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_txn_now_epoch() {
	if [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ] && fss4_txn_is_uint_str "${FSS4_PREVIEW_NOW_EPOCH:-}"; then
		printf '%s\n' "${FSS4_PREVIEW_NOW_EPOCH}"
	else
		printf '\n'
	fi
}

fss4_txn_stat_mode() {
	fss4_stat_mode "$1"
}

# Reject any symlink in every ancestor or in d itself (pure lexical walk, no realpath dependency).
fss4_txn_path_has_symlink() {
	local d="$1" rest seg prefix=""
	case "${d}" in /*) ;; *) return 0 ;; esac
	rest="${d#/}"
	while [ -n "${rest}" ]; do
		case "${rest}" in
		*/*) seg="${rest%%/*}"; rest="${rest#*/}" ;;
		*) seg="${rest}"; rest="" ;;
		esac
		[ -n "${seg}" ] || continue
		case "${seg}" in .|..) return 0 ;; esac
		prefix="${prefix}/${seg}"
		[ -L "${prefix}" ] && return 0
	done
	return 1
}

# Validate txn root path. $2 = "0" read-only, "1" confirm/preview (create if missing; never chmod existing).
fss4_txn_check_dir_path() {
	local d="$1" create="${2:-1}" u mode
	[ -n "${d}" ] || return 1
	case "${d}" in
	/*) ;;
	*) return 1 ;;
	esac
	u="${d%/}"
	while [ "${u}" != "/" ] && [ "${u%/}" != "${u}" ]; do u="${u%/}"; done
	[ "${u}" != "/" ] || return 1
	case "/${u#/}/" in
	*/../*|*/./*) return 1 ;;
	esac
	case "${u}" in
	/www|/uploads|/upload|/webs|*/www|*/uploads|*/upload|*/webs|*/www/*|*/uploads/*|*/upload/*|*/webs/*) return 1 ;;
	esac
	if [ -n "${FSS4_PUBLIC_UPLOAD:-}" ]; then
		local pub="${FSS4_PUBLIC_UPLOAD%/}"
		if [ -n "${pub}" ]; then
			[ "${u}" != "${pub}" ] || return 1
			case "${u}/" in "${pub}/"*) return 1 ;; esac
		fi
	fi
	if [ -n "${UPLOAD_DIR:-}" ]; then
		local udir="${UPLOAD_DIR%/}"
		if [ -n "${udir}" ]; then
			[ "${u}" != "${udir}" ] || return 1
			case "${u}/" in "${udir}/"*) return 1 ;; esac
		fi
	fi
	if fss4_txn_path_has_symlink "${u}"; then return 1; fi
	if [ "${create}" = "0" ]; then
		[ -d "${u}" ] || return 1
		mode="$(fss4_txn_stat_mode "${u}")" || return 1
		[ "${mode}" = "700" ] || return 1
		return 0
	fi
	if [ "${create}" = "2" ]; then
		if [ -e "${u}" ]; then
			[ -d "${u}" ] || return 1
			mode="$(fss4_txn_stat_mode "${u}")" || return 1
			[ "${mode}" = "700" ] || return 1
			local sub p
			for sub in plans requests tasks recovery plans-used; do
				p="${u}/${sub}"
				if [ -L "${p}" ]; then return 1; fi
				if [ -e "${p}" ]; then
					[ -d "${p}" ] || return 1
					mode="$(fss4_txn_stat_mode "${p}")" || return 1
					[ "${mode}" = "700" ] || return 1
				fi
			done
		fi
		return 0
	fi
	if [ -e "${u}" ]; then
		[ -d "${u}" ] || return 1
		mode="$(fss4_txn_stat_mode "${u}")" || return 1
		[ "${mode}" = "700" ] || return 1
		return 0
	fi
	mkdir -p "${u}" 2>/dev/null || return 1
	chmod 700 "${u}" 2>/dev/null || return 1
	mode="$(fss4_txn_stat_mode "${u}")" || return 1
	[ "${mode}" = "700" ]
}

fss4_txn_init_dirs() {
	local d="$1" sub p mode
	for sub in plans requests tasks recovery plans-used; do
		p="${d}/${sub}"
		if [ -L "${p}" ] || [ -f "${p}" ]; then return 1; fi
		if [ -e "${p}" ]; then
			[ -d "${p}" ] || return 1
			mode="$(fss4_txn_stat_mode "${p}")" || return 1
			[ "${mode}" = "700" ] || return 1
		else
			mkdir "${p}" 2>/dev/null || return 1
			chmod 700 "${p}" 2>/dev/null || return 1
			mode="$(fss4_txn_stat_mode "${p}")" || return 1
			[ "${mode}" = "700" ] || return 1
		fi
	done
	return 0
}

# Strict atomic JSON replacement: temp in target dir, chmod 600, write, sync file, mv, sync dir.
# Any failure returns 1 and removes its temp file (never masks sync/mv/chmod failures).
fss4_txn_atomic_copy_json() {
	local target="$1" src="$2" dir tmp
	dir="${target%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	tmp="$(fss4_mktemp_file "${dir}" ".tmp")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! "${FSS4_TXN_JQ}" -c '.' "${src}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${tmp}" >/dev/null 2>&1; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! mv -f "${tmp}" "${target}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${dir}" >/dev/null 2>&1; then
		return 1
	fi
	return 0
}

# Read store once into RAM; persist ONLY a non-KV evidence projection on disk (no store.full/norm KV files).
# Sets globals FSS4_STORE_HASH (canonical full STORE_JQ projection sha256) and FSS4_STORE_RAW (in-memory raw).
fss4_txn_load_evidence() {
	local out_dir="$1" store_path="${FSS4_MOCK_STORE_FILE:-}" raw norm dup ok
	[ -n "${store_path}" ] && [ -f "${store_path}" ] && [ -r "${store_path}" ] && [ ! -L "${store_path}" ] || return 1
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	chmod 700 "${out_dir}" 2>/dev/null || true
	raw="$(cat "${store_path}" 2>/dev/null)" || return 1
	[ -n "${raw}" ] || return 1
	dup="$(printf '%s' "${raw}" | "${FSS4_TXN_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" 2>/dev/null)" || return 1
	[ "${dup}" = "false" ] || return 1
	ok="$(printf '%s' "${raw}" | "${FSS4_TXN_JQ}" -s 'length == 1 and (.[0] | type == "object")' 2>/dev/null)" || return 1
	[ "${ok}" = "true" ] || return 1
	norm="$(printf '%s' "${raw}" | "${FSS4_TXN_JQ}" -cS "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	FSS4_STORE_HASH="$(printf '%s' "${norm}" | fss4_sha256_stdin "${FSS4_TXN_SHA}")" || return 1
	[ "${#FSS4_STORE_HASH}" -eq 64 ] || return 1
	FSS4_STORE_RAW="${raw}"
	printf '%s' "${norm}" | "${FSS4_TXN_JQ}" -c '{savedRevision, loadedRevision, epoch, snapshotId, dnsBefore, loadedDns}' \
		> "${out_dir}/evidence.json" 2>/dev/null || return 1
	[ -s "${out_dir}/evidence.json" ]
}

fss4_txn_id_key() {
	printf '%s' "$1" | fss4_sha256_stdin "${FSS4_TXN_SHA}"
}

fss4_txn_get_operator() {
	local f="${FSS4_OPERATOR_FILE:-}" op mode
	if [ -n "${f}" ]; then
		[ -f "${f}" ] && [ ! -L "${f}" ] || return 1
		mode="$(fss4_txn_stat_mode "${f}")" || return 1
		case "${mode}" in
		600|400|200|100) ;;
		*) return 1 ;;
		esac
		op="$("${FSS4_TXN_JQ}" -er 'if (type == "object") and ((keys | sort) == ["operatorId"]) then .operatorId else empty end' "${f}" 2>/dev/null)" || {
			op="$(IFS= read -r line < "${f}" && printf '%s' "${line}")" || return 1
		}
	else
		op="${FSS4_OPERATOR_ID:-}"
	fi
	[ "${#op}" -ge 1 ] && [ "${#op}" -le 128 ] || return 1
	case "${op}" in
	.|..|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	printf '%s\n' "${op}"
}

fss4_txn_request_validate() {
	local method="$1" work="$2" jq_bin="$FSS4_TXN_JQ"
	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup=""
	if [ "${dup}" != "false" ]; then
		printf '%s\n' '{"code":"INVALID_REQUEST","path":"request","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}' > "${work}/fault.json"
		return 1
	fi
	"${jq_bin}" -s --arg method "${method}" '
		def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
		def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
		def f($code; $p; $retry; $writes; $rid):
			{code:$code, path:$p, retry:$retry, writes:$writes, requestId:$rid, expected:null, observed:null};
		if (length != 1 or (.[0] | type) != "object") then f("INVALID_REQUEST"; "request"; "repair"; 0; null)
		else
			.[0] as $r
			| if (($r | keys | sort) != ["data","kind","method","v"]) then f("INVALID_REQUEST"; "request"; "repair"; 0; null)
			elif (($r.v | is_uint) | not) or ($r.v != 1) then f("INVALID_REQUEST"; "v"; "repair"; 0; null)
			elif ($r.method != $method) then f("INVALID_REQUEST"; "method"; "repair"; 0; null)
			elif ($r.kind != "request") then f("INVALID_REQUEST"; "kind"; "repair"; 0; null)
			elif (($r.data | type) != "object") then f("INVALID_REQUEST"; "data"; "repair"; 0; null)
			else
				$r.data as $d
				| if $method == "change.confirm" then
					if (($d | keys | sort) != ["inputDigest","planId","requestId"]) then f("INVALID_REQUEST"; "data"; "repair"; 0; null)
					elif (($d.planId | is_id) | not) or ($d.planId | startswith("P") | not) then f("INVALID_REQUEST"; "planId"; "repair"; 0; null)
					elif ($d.requestId | is_id | not) then f("INVALID_REQUEST"; "requestId"; "repair"; 0; null)
					elif ($d.inputDigest | is_id | not) then f("INVALID_REQUEST"; "inputDigest"; "repair"; 0; null)
					else {__ok: {planId:$d.planId, requestId:$d.requestId, inputDigest:$d.inputDigest}}
					end
				  else
					if (($d | keys | sort) != ["requestId"]) then f("INVALID_REQUEST"; "data"; "repair"; 0; null)
					elif ($d.requestId | is_id | not) then f("INVALID_REQUEST"; "requestId"; "repair"; 0; null)
					else {__ok: {requestId:$d.requestId}}
					end
				  end
			end
		end
	' "${work}/req.raw" > "${work}/validated.json" 2>/dev/null || return 1
	if "${jq_bin}" -e 'has("__ok")' "${work}/validated.json" >/dev/null 2>&1; then
		"${jq_bin}" -c '.__ok' "${work}/validated.json" > "${work}/data.json" 2>/dev/null
		return 0
	fi
	"${jq_bin}" -c '.' "${work}/validated.json" > "${work}/fault.json" 2>/dev/null
	return 1
}

FSS4_TXN_RECEIPT_VALID_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def valid_failure:
	(. == null) or
	((type == "object") and ((keys | sort) == ["code","path"]) and (.code | type == "string") and (.path | type == "string"));
(type == "object")
and ((keys | sort) == (["bootId","components","failure","guardState","loadedRevision","nextAction","requestId","rollback","runEpoch","savedRevision","state","wanEpoch"] | sort))
and (.requestId | is_id)
and (.state | IN("accepted","saved","loading","loaded","saved_only","old_running","failed","protected","unknown"))
and (.savedRevision | is_uint)
and ((.loadedRevision == null) or (.loadedRevision | is_uint))
and (.bootId | type == "string")
and (.wanEpoch | is_uint)
and (.runEpoch | is_uint)
and ((.components | type) == "object")
and ((.components | length) >= 1)
and ([.components[] | IN("pending","unchanged","verified","restored","failed","unknown","skipped")] | all(. == true))
and (.guardState | IN("unchanged","active","restored","unknown"))
and (.rollback | IN("not_required","verified","restored","unavailable","failed","not_attempted"))
and (.nextAction | IN("none","apply","query","reconcile","preview","repair"))
and (.failure | valid_failure)
and (if (.state == "loaded") then ((.loadedRevision != null) and (.loadedRevision == .savedRevision) and (.nextAction == "none") and ([.components[] | IN("verified","unchanged","skipped")] | all(. == true))) else true end)
'

# Args: out rid state saved loaded(null or uint string) runEpoch compDns guard rollback nextAction failCode failPath bootId wanEpoch [compMode]
fss4_txn_build_receipt() {
	local out="$1" rid="$2" state="$3" saved="$4" loaded="$5" run="$6" comp="$7" guard="$8" rb="$9"
	local next="${10}" fcode="${11}" fpath="${12}" boot="${13}" wan="${14}" cmode="${15:-0}"
	fss4_txn_is_uint_str "${saved}" || return 1
	case "${loaded}" in
	null) ;;
	*) fss4_txn_is_uint_str "${loaded}" || return 1 ;;
	esac
	fss4_txn_is_uint_str "${run}" || return 1
	fss4_txn_is_uint_str "${wan}" || return 1
	"${FSS4_TXN_JQ}" -cn \
		--arg rid "${rid}" --arg state "${state}" \
		--argjson saved "${saved}" --argjson loaded "${loaded}" --argjson run "${run}" \
		--arg comp "${comp}" --arg guard "${guard}" --arg rb "${rb}" --arg next "${next}" \
		--arg fcode "${fcode}" --arg fpath "${fpath}" --arg cmode "${cmode}" \
		--arg boot "${boot}" --argjson wan "${wan}" '
		{ requestId: $rid, state: $state, savedRevision: $saved, loadedRevision: $loaded,
		  bootId: $boot, wanEpoch: $wan, runEpoch: $run,
		  components: ({dns: $comp} + (
		    if $cmode == "1" or $cmode == "hot_fallback" then {udp:"verified",tcp:"verified",query:"verified"}
		    elif $cmode == "udp_fail" then {udp:"failed",tcp:"skipped",query:"skipped"}
		    elif $cmode == "tcp_fail" then {udp:"verified",tcp:"failed",query:"skipped"}
		    elif $cmode == "query_fail" then {udp:"verified",tcp:"verified",query:"failed"}
		    elif $cmode == "verify_fail" then {udp:"unknown",tcp:"unknown",query:"unknown"}
		    else {} end
		  )),
		  guardState: $guard, rollback: $rb,
		  nextAction: $next,
		  failure: (if $fcode == "" then null else {code: $fcode, path: $fpath} end) }
	' > "${out}" 2>/dev/null || return 1
	"${FSS4_TXN_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

# Mock-only DNS runtime evidence (simulates reload_dns -> verify_udp_tcp -> verify_query).
# Stored separately from store.json so store schema stays exact and saved/loaded evidence stay distinct.
FSS4_DNS_RUNTIME_VALID_JQ='
(type == "object") and .schema == 1 and .kind == "fss4-mock-dns-runtime" and .source == "mock_dns_executor"
and ((.dnsPlan == "1") or (.dnsPlan == "2"))
and (.udp == "verified") and (.tcp == "verified") and (.query == "verified") and (.verified == true)
and ((.runEpoch | type) == "number") and ((.savedRevision | type) == "number")
and ((.loadedRevision == null) or ((.loadedRevision | type) == "number"))
and (.bootId | type == "string") and ((.wanEpoch | type) == "number")
and (.lastRequestId | type == "string")
'

fss4_txn_dns_runtime_file() {
	local txn="${1:-${FSS4_TXN_ROOT:-${FSS4_TXN_DIR:-}}}"
	[ -n "${txn}" ] || return 1
	printf '%s/dns-runtime.json\n' "${txn}"
}

fss4_txn_write_dns_runtime() {
	local dns="$1" sr="$2" lr="$3" run="$4" boot="$5" wan="$6" rid="$7" rt tmp
	rt="$(fss4_txn_dns_runtime_file)" || return 1
	[ ! -L "${rt}" ] || return 1
	fss4_txn_is_uint_str "${sr}" && fss4_txn_is_uint_str "${lr}" && fss4_txn_is_uint_str "${run}" || return 1
	[ "${dns}" = "1" ] || [ "${dns}" = "2" ] || return 1
	tmp="${FSS4_TXN_WORK}/dns-runtime.load.json"
	"${FSS4_TXN_JQ}" -cn --arg dns "${dns}" --argjson sr "${sr}" --argjson lr "${lr}" --argjson run "${run}" \
		--arg boot "${boot}" --argjson wan "${wan}" --arg rid "${rid}" '
		{schema:1, kind:"fss4-mock-dns-runtime", source:"mock_dns_executor",
		 dnsPlan:$dns, savedRevision:$sr, loadedRevision:$lr, runEpoch:$run,
		 bootId:$boot, wanEpoch:$wan, lastRequestId:$rid,
		 actions:["reload_dns","verify_udp_tcp","verify_query"],
		 udp:"verified", tcp:"verified", query:"verified", verified:true}
	' > "${tmp}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${rt}" "${tmp}"
}

fss4_txn_verify_dns_runtime() {
	local dns="$1" lr="$2" run="$3" boot="$4" wan="$5" rid="$6" txn_override="${7:-}" rt
	rt="$(fss4_txn_dns_runtime_file "${txn_override}")" || return 1
	[ -f "${rt}" ] && [ ! -L "${rt}" ] || return 1
	"${FSS4_TXN_JQ}" -e \
		--arg dns "${dns}" --arg lr "${lr}" --arg run "${run}" --arg boot "${boot}" --arg wan "${wan}" --arg rid "${rid}" \
		"${FSS4_DNS_RUNTIME_VALID_JQ} and (.dnsPlan == \$dns) and ((.loadedRevision|tostring) == \$lr) and ((.runEpoch|tostring) == \$run) and (.bootId == \$boot) and ((.wanEpoch|tostring) == \$wan) and (\$rid == \"\" or .lastRequestId == \$rid)" \
		"${rt}" >/dev/null 2>&1
}

fss4_txn_read_task_receipt() {
	local task_file="$1" req_id="$2" out_file="$3"
	[ -f "${task_file}" ] && [ ! -L "${task_file}" ] || return 1
	[ "$("${FSS4_TXN_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${task_file}" 2>/dev/null)" = "false" ] || return 1
	"${FSS4_TXN_JQ}" -e -c --arg rid "${req_id}" "
		select(type == \"object\" and .requestId == \$rid and (.receipt | ${FSS4_TXN_RECEIPT_VALID_JQ}))
		| .receipt
	" "${task_file}" > "${out_file}" 2>/dev/null || return 1
	[ -s "${out_file}" ]
}

# unknown + reconcile receipt; uses loaded evidence file when provided, otherwise explicit task/index fallbacks.
# Args: out rid evidence_json_or_empty fb_saved fb_run fb_boot fb_wan guard_state failure_code
fss4_txn_unknown_receipt() {
	local out="$1" rid="$2" ev_file="$3" fb_saved="$4" fb_run="$5" fb_boot="$6" fb_wan="$7" guard="$8" fcode="$9"
	local saved="${fb_saved}" run="${fb_run}" boot="${fb_boot}" wan="${fb_wan}"
	case "${guard}" in active|unknown) ;; *) guard="unknown" ;; esac
	[ -n "${fcode}" ] || fcode="RECONCILE_REQUIRED"
	if [ -n "${ev_file}" ] && [ -f "${ev_file}" ]; then
		saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev_file}" 2>/dev/null)"
		boot="$("${FSS4_TXN_JQ}" -r '.epoch.bootId' "${ev_file}" 2>/dev/null)"
		wan="$("${FSS4_TXN_JQ}" -r '.epoch.wanEpoch' "${ev_file}" 2>/dev/null)"
		run="$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${ev_file}" 2>/dev/null)"
	fi
	fss4_txn_build_receipt "${out}" "${rid}" "unknown" "${saved}" "null" "${run}" "unknown" "${guard}" "unavailable" "reconcile" "${fcode}" "task" "${boot}" "${wan}"
}

# Strict store update. Args: pre_hash newSaved newLoadedJson targetDns writeKv updateLoaded loadedDns newRun
# Sets FSS4_EXPECT_STORE_HASH to expected canonical STORE_JQ normalized sha256 on success.
fss4_txn_write_mock_store() {
	local pre_hash="$1" ns="$2" nl="$3" dns="$4" wk="$5" ul="$6" ldns="$7" nrun="$8"
	local store_path="${FSS4_MOCK_STORE_FILE:-}" sdir tmp next_full exp_norm exp_hash
	sdir="${store_path%/*}"
	[ "${FSS4_STORE_HASH:-}" = "${pre_hash}" ] || return 1
	next_full="$(printf '%s' "${FSS4_STORE_RAW}" | "${FSS4_TXN_JQ}" -c \
		--argjson ns "${ns}" --argjson nl "${nl}" --arg dns "${dns}" \
		--argjson wk "${wk}" --argjson ul "${ul}" --arg ldns "${ldns}" --argjson nrun "${nrun}" '
		(if $wk == 1 then .kv.ss_basic_dns_plan = $dns else . end)
		| .savedRevision = $ns
		| .epoch.savedRevision = $ns
		| (if $ul == 1 then
			.loadedRevision = $nl | .epoch.loadedRevision = $nl
		   else . end)
		| .epoch.runEpoch = $nrun
		| (if $ul == 1 then .loadedKv.ss_basic_dns_plan = $ldns else . end)
	' 2>/dev/null)" || return 1
	[ -n "${next_full}" ] || return 1
	exp_norm="$(printf '%s' "${next_full}" | "${FSS4_TXN_JQ}" -cS "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" 2>/dev/null)" || return 1
	[ -n "${exp_norm}" ] || return 1
	exp_hash="$(printf '%s' "${exp_norm}" | fss4_sha256_stdin "${FSS4_TXN_SHA}")" || return 1
	[ "${#exp_hash}" -eq 64 ] || return 1

	tmp="$(fss4_mktemp_file "${sdir}" ".fss4-store")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! printf '%s\n' "${next_full}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${tmp}" >/dev/null 2>&1; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! mv -f "${tmp}" "${store_path}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${sdir}" >/dev/null 2>&1; then
		return 1
	fi
	FSS4_EXPECT_STORE_HASH="${exp_hash}"
	return 0
}

# Persist task stage atomically, sourcing from current on-disk task file when present.
# Args: task_file stage_name terminal_bool receipt_file businessWrites verified runStarted(""=keep/true/false)
fss4_txn_persist_stage() {
	local task_file="$1" stage_name="$2" terminal="$3" rec_file="$4" bwrites="$5" verified="$6" run_started="${7:-}"
	local src next
	if [ -f "${task_file}" ] && [ ! -L "${task_file}" ]; then
		src="${task_file}"
	else
		src="${FSS4_TXN_WORK}/task.base.json"
	fi
	next="${FSS4_TXN_WORK}/task.next.json"
	"${FSS4_TXN_JQ}" -c \
		--slurpfile r "${rec_file}" \
		--arg st "${stage_name}" --argjson term "${terminal}" \
		--argjson bw "${bwrites}" --argjson ver "${verified}" --arg rs "${run_started}" '
		.receipt = $r[0]
		| .stage = $st
		| .terminal = $term
		| .businessWrites = $bw
		| .verified = $ver
		| .runStarted = (if $rs == "" then (.runStarted // false) else ($rs == "true") end)
		| .stages = ((.stages // []) + [{seq: (((.stages // []) | length) + 1), stage: $st, receipt: $r[0]}])
	' "${src}" > "${next}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${task_file}" "${next}"
}

fss4_txn_mark_run_started() {
	local task_file="$1" src next
	if [ -f "${task_file}" ] && [ ! -L "${task_file}" ]; then src="${task_file}"; else src="${FSS4_TXN_WORK}/task.base.json"; fi
	next="${FSS4_TXN_WORK}/task.runstarted.json"
	"${FSS4_TXN_JQ}" -c '.runStarted = true' "${src}" > "${next}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${task_file}" "${next}"
}

# Write guard then read back; writes verified guard state ("active"/"unknown") to $5.
fss4_txn_set_guard_and_verify() {
	local state="$1" rid="$2" reason="$3" out_flag="$4" txn="${FSS4_TXN_ROOT}"
	local built="${FSS4_TXN_WORK}/guard.build.json"
	"${FSS4_TXN_JQ}" -cn --arg st "${state}" --arg rid "${rid}" --arg rs "${reason}" \
		'{schema:1, state:$st, requestId:$rid, reason:$rs}' > "${built}" 2>/dev/null || {
		printf 'unknown\n' > "${out_flag}"
		return 0
	}
	if fss4_txn_atomic_copy_json "${txn}/guard.json" "${built}" && \
	   [ -f "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ] && \
	   "${FSS4_TXN_JQ}" -e --arg st "${state}" --arg rid "${rid}" \
		'.state == $st and .requestId == $rid' "${txn}/guard.json" >/dev/null 2>&1; then
		printf '%s\n' "${state}" > "${out_flag}"
	else
		printf 'unknown\n' > "${out_flag}"
	fi
	return 0
}

fss4_txn_guard_blocks() {
	local txn="$1"
	[ -e "${txn}/guard.json" ] || [ -L "${txn}/guard.json" ] || return 1
	return 0
}

fss4_txn_guard_report_state() {
	local txn="$1"
	if [ ! -e "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ]; then
		printf 'unchanged\n'
		return 0
	fi
	if [ -f "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ]; then
		local st
		st="$("${FSS4_TXN_JQ}" -r '.state // ""' "${txn}/guard.json" 2>/dev/null)"
		case "${st}" in
		active|unknown) printf '%s\n' "${st}"; return 0 ;;
		esac
	fi
	printf 'unknown\n'
}

# Check whether a newer legitimate terminal task in txn/tasks cleanly supersedes an earlier loaded task.
# Returns 0 when superseded by a consistent current-state task, 1 otherwise.
fss4_txn_has_consistent_superseder() {
	local orig_tf="$1" ev_file="$2" cur_store_hash="$3" r_saved="$4"
	local txn="${FSS4_TXN_ROOT:-}" jq_bin="${FSS4_TXN_JQ}"
	[ -n "${txn}" ] && [ -d "${txn}/tasks" ] || return 1
	local ev_saved ev_loaded ev_boot ev_wan ev_run ev_dns ev_ldns
	ev_saved="$("${jq_bin}" -r '.savedRevision' "${ev_file}" 2>/dev/null)" || return 1
	ev_loaded="$("${jq_bin}" -r '.loadedRevision | tostring' "${ev_file}" 2>/dev/null)" || return 1
	ev_boot="$("${jq_bin}" -r '.epoch.bootId' "${ev_file}" 2>/dev/null)" || return 1
	ev_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${ev_file}" 2>/dev/null)" || return 1
	ev_run="$("${jq_bin}" -r '.epoch.runEpoch' "${ev_file}" 2>/dev/null)" || return 1
	ev_dns="$("${jq_bin}" -r '.dnsBefore' "${ev_file}" 2>/dev/null)" || return 1
	ev_ldns="$("${jq_bin}" -r '.loadedDns' "${ev_file}" 2>/dev/null)" || return 1
	fss4_txn_is_uint_str "${ev_saved}" && fss4_txn_is_uint_str "${r_saved}" || return 1
	[ "${ev_saved}" -gt "${r_saved}" ] || return 1
	local f st t_saved t_loaded t_boot t_wan t_run t_esh t_ss t_tdns cur_ss
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] && [ ! -L "${f}" ] || continue
		[ "${f}" = "${orig_tf}" ] && continue
		"${jq_bin}" -e 'type == "object" and .terminal == true and ((.receipt.state // "") | IN("loaded","saved_only","old_running"))' "${f}" >/dev/null 2>&1 || continue
		st="$("${jq_bin}" -r '.receipt.state' "${f}" 2>/dev/null)"
		t_saved="$("${jq_bin}" -r '.receipt.savedRevision' "${f}" 2>/dev/null)"
		t_loaded="$("${jq_bin}" -r '.receipt.loadedRevision | tostring' "${f}" 2>/dev/null)"
		t_boot="$("${jq_bin}" -r '.receipt.bootId' "${f}" 2>/dev/null)"
		t_wan="$("${jq_bin}" -r '.receipt.wanEpoch' "${f}" 2>/dev/null)"
		t_run="$("${jq_bin}" -r '.receipt.runEpoch' "${f}" 2>/dev/null)"
		[ "${t_saved}" = "${ev_saved}" ] || continue
		[ "${t_loaded}" = "${ev_loaded}" ] || continue
		[ "${t_boot}" = "${ev_boot}" ] || continue
		[ "${t_wan}" = "${ev_wan}" ] || continue
		[ "${t_run}" = "${ev_run}" ] || continue
		if [ "${st}" = "loaded" ]; then
			t_esh="$("${jq_bin}" -r '.expectedStoreHash // ""' "${f}" 2>/dev/null)"
			t_ss="$("${jq_bin}" -r '.expectedScopeStateHash // ""' "${f}" 2>/dev/null)"
			t_tdns="$("${jq_bin}" -r '.targetDns // ""' "${f}" 2>/dev/null)"
			if [ -n "${t_esh}" ] && [ "${cur_store_hash}" != "${t_esh}" ]; then continue; fi
			if [ -n "${t_ss}" ]; then
				cur_ss="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || continue
				[ "${cur_ss}" = "${t_ss}" ] || continue
			fi
			if [ -z "${t_esh}" ] && [ -n "${t_tdns}" ]; then
				[ "${ev_dns}" = "${t_tdns}" ] && [ "${ev_ldns}" = "${t_tdns}" ] || continue
			fi
		fi
		return 0
	done
	return 1
}

# Terminal loaded receipt consistency: versions, DNS AND bootId/wanEpoch/runEpoch must match store evidence,
# unless cleanly superseded by a later legitimate committed transaction matching current store evidence.
# Returns 0 when contradicted/unverifiable, 1 when consistent.
fss4_txn_loaded_contradicts() {
	local task_file="$1" work="$2" sub
	if [ -f "${task_file}" ] && [ "$("${FSS4_TXN_JQ}" -r '.execAdapter // ""' "${task_file}" 2>/dev/null)" = "plugin" ]; then
		fss4_exec_plugin_loaded_contradicts "${task_file}" "${work}"
		return $?
	fi
	sub="${work}/lad_chk"
	local r_saved r_loaded r_ldns_target r_boot r_wan r_run r_rid
	r_saved="$("${FSS4_TXN_JQ}" -r '.receipt.savedRevision' "${task_file}" 2>/dev/null)"
	r_loaded="$("${FSS4_TXN_JQ}" -r '.receipt.loadedRevision | tostring' "${task_file}" 2>/dev/null)"
	r_ldns_target="$("${FSS4_TXN_JQ}" -r '.targetDns // ""' "${task_file}" 2>/dev/null)"
	r_rid="$("${FSS4_TXN_JQ}" -r '.receipt.requestId // ""' "${task_file}" 2>/dev/null)"
	r_boot="$("${FSS4_TXN_JQ}" -r '.receipt.bootId' "${task_file}" 2>/dev/null)"
	r_wan="$("${FSS4_TXN_JQ}" -r '.receipt.wanEpoch' "${task_file}" 2>/dev/null)"
	r_run="$("${FSS4_TXN_JQ}" -r '.receipt.runEpoch' "${task_file}" 2>/dev/null)"
	if ! fss4_txn_load_evidence "${sub}"; then
		return 0
	fi
	local ev ev_saved
	ev="${sub}/evidence.json"
	ev_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev}")"
	fss4_txn_is_uint_str "${ev_saved}" && fss4_txn_is_uint_str "${r_saved}" || return 0
	if [ "${ev_saved}" -lt "${r_saved}" ]; then
		return 0
	fi
	if [ "${ev_saved}" -gt "${r_saved}" ]; then
		if fss4_txn_has_consistent_superseder "${task_file}" "${ev}" "${FSS4_STORE_HASH}" "${r_saved}"; then
			return 1
		fi
		return 0
	fi
	[ "$("${FSS4_TXN_JQ}" -r '.loadedRevision | tostring' "${ev}")" = "${r_loaded}" ] || return 0
	[ "$("${FSS4_TXN_JQ}" -r '.loadedDns' "${ev}")" = "${r_ldns_target}" ] || return 0
	[ "$("${FSS4_TXN_JQ}" -r '.dnsBefore' "${ev}")" = "${r_ldns_target}" ] || return 0
	[ "$("${FSS4_TXN_JQ}" -r '.epoch.bootId' "${ev}")" = "${r_boot}" ] || return 0
	[ "$("${FSS4_TXN_JQ}" -r '.epoch.wanEpoch' "${ev}")" = "${r_wan}" ] || return 0
	[ "$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${ev}")" = "${r_run}" ] || return 0
	# Every native dns.plan loaded task requires simulated runtime evidence on disk; preview/save never seeds it.
	[ -n "${r_rid}" ] || return 0
	fss4_txn_verify_dns_runtime "${r_ldns_target}" "${r_loaded}" "${r_run}" "${r_boot}" "${r_wan}" "${r_rid}" "${task_file%/tasks/*}" || return 0
	return 1
}

# Reconcile a non-terminal task when no live executor owns it (lock free or caller holds lock). Read-only on txn/store.
fss4_txn_reconcile_stopped_task() {
	local task_file="$1" rid="$2" work="$3" out="$4" sub
	sub="${work}/rec_ev"
	mkdir -p "${sub}" 2>/dev/null || return 1
	local meta="${sub}/meta.json"
	"${FSS4_TXN_JQ}" -c '{
		stage:(.stage // ""), businessWrites:(.businessWrites // 0), runStarted:(.runStarted // false),
		savedBefore, loadedBeforeJson:(.loadedBefore | tostring),
		targetDns, beforeDns, loadedDnsBefore,
		bootId, wanEpoch, runEpoch, runStartedStr:((.runStarted // false) | tostring),
		recSaved:(.receipt.savedRevision // .savedBefore)
	}' "${task_file}" > "${meta}" 2>/dev/null || return 1
	local stage bwrites saved_before loaded_before_json target_dns before_dns loaded_dns_before boot wan run rec_saved guard_cur run_started
	stage="$("${FSS4_TXN_JQ}" -r '.stage' "${meta}")"
	run_started="$("${FSS4_TXN_JQ}" -r '.runStartedStr' "${meta}")"
	saved_before="$("${FSS4_TXN_JQ}" -r '.savedBefore' "${meta}")"
	loaded_before_json="$("${FSS4_TXN_JQ}" -r '.loadedBeforeJson' "${meta}")"
	boot="$("${FSS4_TXN_JQ}" -r '.bootId' "${meta}")"
	wan="$("${FSS4_TXN_JQ}" -r '.wanEpoch' "${meta}")"
	run="$("${FSS4_TXN_JQ}" -r '.runEpoch' "${meta}")"

	# Pure task-field determination for zero-write accepted/prepared: never reads store/guard, never writes task.
	if { [ "${stage}" = "accepted" ] || [ "${stage}" = "prepared" ]; } && [ "${run_started}" = "false" ]; then
		fss4_txn_build_receipt "${out}" "${rid}" "failed" "${saved_before}" "${loaded_before_json}" "${run}" "unchanged" \
			"unchanged" "not_required" "preview" "ABORTED_BEFORE_WRITE" "${stage}" "${boot}" "${wan}"
		return $?
	fi

	if [ "$("${FSS4_TXN_JQ}" -r '.execAdapter // ""' "${task_file}" 2>/dev/null)" = "plugin" ]; then
		if fss4_has_fn fss4_exec_plugin_reconcile_stopped; then
			fss4_exec_plugin_reconcile_stopped "${task_file}" "${rid}" "${work}" "${out}"
			return $?
		fi
	fi

	bwrites="$("${FSS4_TXN_JQ}" -r '.businessWrites' "${meta}")"
	target_dns="$("${FSS4_TXN_JQ}" -r '.targetDns' "${meta}")"
	before_dns="$("${FSS4_TXN_JQ}" -r '.beforeDns' "${meta}")"
	loaded_dns_before="$("${FSS4_TXN_JQ}" -r '.loadedDnsBefore' "${meta}")"
	rec_saved="$("${FSS4_TXN_JQ}" -r '.recSaved' "${meta}")"
	guard_cur="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}")"

	local ev_file="${sub}/evidence.json"
	if fss4_txn_load_evidence "${sub}"; then
		local ev_saved ev_loaded ev_ldns ev_dns ev_boot ev_wan ev_run
		ev_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev_file}")"
		ev_loaded="$("${FSS4_TXN_JQ}" -r '.loadedRevision | tostring' "${ev_file}")"
		ev_ldns="$("${FSS4_TXN_JQ}" -r '.loadedDns' "${ev_file}")"
		ev_dns="$("${FSS4_TXN_JQ}" -r '.dnsBefore' "${ev_file}")"
		ev_boot="$("${FSS4_TXN_JQ}" -r '.epoch.bootId' "${ev_file}")"
		ev_wan="$("${FSS4_TXN_JQ}" -r '.epoch.wanEpoch' "${ev_file}")"
		ev_run="$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${ev_file}")"
		if [ "${stage}" = "loading" ] && { [ "${guard_cur}" = "active" ] || [ "${guard_cur}" = "unknown" ]; }; then
			if [ "${guard_cur}" = "active" ]; then
				fss4_txn_build_receipt "${out}" "${rid}" "protected" "${ev_saved}" "null" "${ev_run}" "unknown" \
					"active" "unavailable" "reconcile" "LOAD_INTERRUPTED_GUARDED" "${stage}" "${ev_boot}" "${ev_wan}"
			else
				fss4_txn_unknown_receipt "${out}" "${rid}" "${ev_file}" "${ev_saved}" "${ev_run}" "${ev_boot}" "${ev_wan}" "unknown" "LOAD_INTERRUPTED_GUARDED"
			fi
			return $?
		fi
		if [ "${ev_dns}" = "${target_dns}" ] && [ "${ev_ldns}" = "${loaded_dns_before}" ] && \
		   [ "${ev_loaded}" = "${loaded_before_json}" ] && { [ "${stage}" = "saved" ] || [ "${stage}" = "loading" ] || [ "${bwrites}" != "0" ] || [ "${ev_dns}" != "${before_dns}" ]; }; then
			fss4_txn_build_receipt "${out}" "${rid}" "old_running" "${ev_saved}" "${ev_loaded}" "${ev_run}" "pending" \
				"${guard_cur}" "not_required" "apply" "LOAD_NOT_COMPLETED" "${stage}" "${ev_boot}" "${ev_wan}"
			return $?
		fi
		local ug="${guard_cur}"
		case "${ug}" in active|unknown) ;; *) ug="unknown" ;; esac
		fss4_txn_unknown_receipt "${out}" "${rid}" "${ev_file}" "${rec_saved}" "${run}" "${boot}" "${wan}" "${ug}" "RECONCILE_REQUIRED"
		return $?
	fi
	local ug2="${guard_cur}"
	case "${ug2}" in active) ;; *) ug2="unknown" ;; esac
	fss4_txn_unknown_receipt "${out}" "${rid}" "" "${rec_saved}" "${run}" "${boot}" "${wan}" "${ug2}" "STORE_UNREADABLE"
	return $?
}

# Evict detail of old completed terminal tasks (loaded/saved_only/old_running/failed) beyond cap by atomically
# replacing task file with tombstone. Preserves unknown/protected tasks and all indexes/plan-used/recovery records.
fss4_txn_compact_completed() {
	local txn="$1" max_keep="${FSS4_TXN_MAX_COMPLETED:-64}" jq_bin="$FSS4_TXN_JQ"
	fss4_txn_is_uint_str "${max_keep}" || max_keep=64
	[ "${max_keep}" -ge 1 ] || max_keep=1
	local list_file work_tmp rid rh tf f
	list_file="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-comp")" || return 0
	work_tmp="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-tomb")" || { rm -f "${list_file}"; return 0; }
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] || continue
		"${jq_bin}" -r 'select(type == "object" and .terminal == true and (.tombstone // false) == false and ((.receipt.state? // "") | IN("loaded","saved_only","old_running","failed"))) | (.createdAtEpoch // 0 | tostring) + " " + .requestId' "${f}" 2>/dev/null
	done > "${list_file}" 2>/dev/null
	awk -v max="${max_keep}" '
		{ lines[NR] = $0 }
		END {
			n = NR
			for (i = 1; i <= n; i++) {
				for (j = i + 1; j <= n; j++) {
					s1 = lines[i]; s2 = lines[j]
					sub(/ .*/, "", s1); sub(/ .*/, "", s2)
					if ((s2 + 0) < (s1 + 0)) { t = lines[i]; lines[i] = lines[j]; lines[j] = t }
				}
			}
			n_trim = n - max
			for (i = 1; i <= n_trim; i++) {
				s = lines[i]; sub(/^[^ ]* /, "", s); print s
			}
		}
	' "${list_file}" > "${list_file}.keep" 2>/dev/null || { rm -f "${list_file}" "${list_file}.keep" "${work_tmp}"; return 0; }
	while IFS= read -r rid; do
		[ -n "${rid}" ] || continue
		case "${rid}" in *[!A-Za-z0-9._:-]*) continue ;; esac
		rh="$(fss4_txn_id_key "${rid}")" || continue
		tf="${txn}/tasks/${rh}.json"
		[ -f "${tf}" ] || continue
		"${jq_bin}" -c '{
			schema:1, tombstone:true, terminal:true,
			requestId:.requestId, operatorId:.operatorId, planId:.planId, inputDigest:.inputDigest,
			createdAtEpoch:(.createdAtEpoch // 0), businessWrites:(.businessWrites // 0), receipt:.receipt
		}' "${tf}" > "${work_tmp}" 2>/dev/null && fss4_txn_atomic_copy_json "${tf}" "${work_tmp}"
	done < "${list_file}.keep"
	rm -f "${list_file}" "${list_file}.keep" "${work_tmp}" 2>/dev/null || true
	return 0
}

fss4_txn_preview() (
	umask 077
	FSS4_TXN_JQ="$(fss4_pick_jq 2>/dev/null)" || { fss4_static_fault "TOOL_UNAVAILABLE" "jq" "preview"; return 0; }
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "preview"
		return 0
	fi
	FSS4_TXN_SHA="$(fss4_pick_sha256 2>/dev/null)" || { fss4_static_fault "TOOL_UNAVAILABLE" "sha256sum" "preview"; return 0; }
	export FSS4_TXN_JQ FSS4_TXN_SHA
	local work txn store_hash created_at plan_id
	work="$(fss4_mktemp_dir "fss4-txn-p")" || { fss4_static_fault "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || { fss4_static_fault "INVALID_REQUEST" "request" "preview"; return 0; }
	local scope_is_dns=0
	if "${FSS4_TXN_JQ}" -e '.method == "change.preview" and .kind == "request" and (.data.scope == ["dns.plan"])' "${work}/req.raw" >/dev/null 2>&1; then
		scope_is_dns=1
		fss4_change_preview < "${work}/req.raw" > "${work}/pr1.out" 2>/dev/null || true
	elif fss4_has_fn fss4_exec_preview; then
		FSS4_EXEC_PERSIST_META_OUT="${work}/pr3_meta.json"
		export FSS4_EXEC_PERSIST_META_OUT
		fss4_exec_preview < "${work}/req.raw" > "${work}/pr1.out" 2>/dev/null || true
		unset FSS4_EXEC_PERSIST_META_OUT
	else
		fss4_change_preview < "${work}/req.raw" > "${work}/pr1.out" 2>/dev/null || true
	fi
	if ! "${FSS4_TXN_JQ}" -e '.kind == "response" and .method == "change.preview"' "${work}/pr1.out" >/dev/null 2>&1; then
		cat "${work}/pr1.out"
		return 0
	fi

	txn="${FSS4_TXN_DIR:-}"
	if [ -z "${txn}" ]; then
		cat "${work}/pr1.out"
		return 0
	fi
	if ! fss4_txn_check_dir_path "${txn}" "1" || ! fss4_txn_init_dirs "${txn}"; then
		fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_txn_emit_fault "change.preview" "STORAGE_READ_ERROR" "mockStore" "repair" "0" "" "" ""
		return 0
	fi
	plan_id="$("${FSS4_TXN_JQ}" -r '.data.planId' "${work}/pr1.out" 2>/dev/null)"
	case "${plan_id}" in
	P[A-Za-z0-9._:-]*) ;;
	*) fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "planId" "repair" "0" "" "" ""; return 0 ;;
	esac
	store_hash="${FSS4_STORE_HASH}"
	created_at="$(fss4_txn_now_epoch)"

	if [ "${scope_is_dns}" = "0" ]; then
		FSS4_TXN_WORK="${work}"
		export FSS4_TXN_WORK
		if ! fss4_exec_persist_preview_artifacts "${txn}" "${work}/pr1.out" "${work}/pr3_meta.json"; then
			fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "plans" "repair" "0" "" "" ""
			return 0
		fi
		cat "${work}/pr1.out"
		return 0
	fi

	# Bind staged input record digest when inputHandle references a staged F<64hex> record (never persist raw inputHandle).
	local req_ih="" staged_hk="" staged_fd=""
	req_ih="$("${FSS4_TXN_JQ}" -r '.data.inputHandle // ""' "${work}/req.raw" 2>/dev/null)"
	case "${req_ih}" in
	F*)
		local cand_hk="${req_ih#F}"
		case "${cand_hk}" in
		*[!0-9a-f]*) cand_hk="" ;;
		*) [ "${#cand_hk}" -eq 64 ] || cand_hk="" ;;
		esac
		if [ -n "${cand_hk}" ] && [ -f "${txn}/inputs/${cand_hk}.json" ] && [ ! -L "${txn}/inputs/${cand_hk}.json" ] && \
		   [ -f "${txn}/inputs/${cand_hk}.data" ] && [ ! -L "${txn}/inputs/${cand_hk}.data" ]; then
			staged_fd="$("${FSS4_TXN_JQ}" -r '.fileDigest // ""' "${txn}/inputs/${cand_hk}.json" 2>/dev/null)"
			case "${staged_fd}" in
			*[!0-9a-f]*) staged_fd="" ;;
			*) [ "${#staged_fd}" -eq 64 ] || staged_fd="" ;;
			esac
			if [ -n "${staged_fd}" ]; then
				local live_fd
				live_fd="$(fss4_sha256_stdin "${FSS4_TXN_SHA}" < "${txn}/inputs/${cand_hk}.data" 2>/dev/null || true)"
				if [ "${live_fd}" != "${staged_fd}" ]; then
					fss4_txn_emit_fault "change.preview" "INPUT_CHANGED" "inputHandle" "preview" "0" "" "" ""
					return 0
				fi
				staged_hk="${cand_hk}"
			fi
		fi
		;;
	esac

	# Always refresh plan record + pre-image so createdAt/expiresAt/plan stay one coherent generation.
	"${FSS4_TXN_JQ}" -cn \
		--slurpfile p "${work}/pr1.out" \
		--arg storeDigest "${store_hash}" \
		--arg irk "${staged_hk}" \
		--arg ifd "${staged_fd}" \
		--argjson createdAtEpoch "${created_at:-null}" '
		{ schema: 1, kind: "fss4-plan", planId: $p[0].data.planId, inputDigest: $p[0].data.inputDigest,
		  storeDigest: $storeDigest, createdAtEpoch: $createdAtEpoch, plan: $p[0].data }
		+ (if ($irk != "" and $ifd != "") then {inputRecordKey: $irk, inputFileDigest: $ifd} else {} end)
	' > "${work}/plan_rec.json" 2>/dev/null || return 0
	"${FSS4_TXN_JQ}" -cn \
		--slurpfile norm "${work}/ev/evidence.json" \
		--arg planId "${plan_id}" \
		--arg storeDigest "${store_hash}" \
		--argjson createdAtEpoch "${created_at:-null}" '
		($norm[0]) as $s | {
			schema: 1, kind: "fss4-preimage-recovery", verified: true,
			planId: $planId, snapshotId: $s.snapshotId, storeDigest: $storeDigest,
			savedRevision: $s.savedRevision, loadedRevision: $s.loadedRevision,
			dnsBefore: $s.dnsBefore, loadedDnsBefore: $s.loadedDns,
			bootId: $s.epoch.bootId, wanEpoch: $s.epoch.wanEpoch, runEpoch: $s.epoch.runEpoch,
			resourceDigest: $s.epoch.resourceDigest, capabilityDigest: $s.epoch.capabilityDigest,
			createdAtEpoch: $createdAtEpoch
		}
	' > "${work}/recovery.json" 2>/dev/null || return 0
	"${FSS4_TXN_JQ}" -cn --arg planId "${plan_id}" --arg file "${plan_id}.json" \
		--argjson savedRevision "$("${FSS4_TXN_JQ}" -r '.savedRevision' "${work}/ev/evidence.json")" \
		--argjson createdAtEpoch "${created_at:-null}" \
		'{schema:1, planId:$planId, file:$file, savedRevision:$savedRevision, verified:true, createdAtEpoch:$createdAtEpoch}' \
		> "${work}/latest.json" 2>/dev/null || return 0

	if ! fss4_txn_atomic_copy_json "${txn}/plans/${plan_id}.json" "${work}/plan_rec.json"; then
		fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "plans" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_txn_atomic_copy_json "${txn}/recovery/${plan_id}.json" "${work}/recovery.json"; then
		fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_txn_atomic_copy_json "${txn}/recovery/latest.json" "${work}/latest.json"; then
		fss4_txn_emit_fault "change.preview" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "" "" ""
		return 0
	fi
	# Preview never creates dns-runtime.json or any runtime evidence; only explicit apply execution writes and reads it back.
	cat "${work}/pr1.out"
	return 0
)

fss4_txn_probe_lock_free() {
	local lock_file="$1"
	[ -f "${lock_file}" ] && [ ! -L "${lock_file}" ] || return 0
	( exec 9>>"${lock_file}" 2>/dev/null && "${FSS4_TXN_FLOCK}" -n 9 >/dev/null 2>&1 && "${FSS4_TXN_FLOCK}" -u 9 >/dev/null 2>&1 )
}

fss4_txn_hold_if_requested() {
	[ "${FSS4_TEST_MODE:-0}" = "1" ] || return 0
	local stage="$1" token="${FSS4_HOLD_TOKEN:-}" want="${FSS4_HOLD_STAGE:-accepted}"
	[ -n "${token}" ] || return 0
	[ "${stage}" = "${want}" ] || return 0
	case "${token}" in /*) ;; *) return 0 ;; esac
	[ ! -L "${token}" ] || return 0
	printf 'ready\n' > "${token}.ready" 2>/dev/null || return 0
	chmod 600 "${token}.ready" 2>/dev/null || true
	local i=0
	while [ "${i}" -lt 200 ]; do
		[ -f "${token}" ] && return 0
		fss4_sleep_short 9>&-
		i=$((i + 1))
	done
	return 0
}

fss4_txn_task_is_nonterminal() {
	local tf="$1"
	"${FSS4_TXN_JQ}" -e '
		((.terminal // false) != true) or
		((.stage // "") | IN("accepted","prepared","saved","loading")) or
		((.receipt.state // "") | IN("accepted","prepared","saved","loading"))
	' "${tf}" >/dev/null 2>&1
}

# Build unknown receipt using task/index fallbacks (never B0/0 fabricated) and optional store evidence.
fss4_txn_unknown_for_record() {
	local out="$1" rid="$2" tf="$3" idx="$4" work="$5" code="$6"
	local src fb_saved fb_run fb_boot fb_wan guard ev_file=""
	if [ -f "${tf}" ] && [ ! -L "${tf}" ]; then src="${tf}"; else src="${idx}"; fi
	local meta="${work}/fb_meta.json"
	"${FSS4_TXN_JQ}" -c '{
		saved:(.receipt.savedRevision // .savedBefore // 0),
		run:(.runEpoch // .receipt.runEpoch // .epoch.runEpoch // 0),
		boot:(.bootId // .receipt.bootId // .epoch.bootId // "unknown"),
		wan:(.wanEpoch // .receipt.wanEpoch // .epoch.wanEpoch // 0)
	}' "${src}" > "${meta}" 2>/dev/null || return 1
	fb_saved="$("${FSS4_TXN_JQ}" -r '.saved' "${meta}")"
	fb_run="$("${FSS4_TXN_JQ}" -r '.run' "${meta}")"
	fb_boot="$("${FSS4_TXN_JQ}" -r '.boot' "${meta}")"
	fb_wan="$("${FSS4_TXN_JQ}" -r '.wan' "${meta}")"
	fss4_txn_is_uint_str "${fb_saved}" || fb_saved=0
	fss4_txn_is_uint_str "${fb_run}" || fb_run=0
	fss4_txn_is_uint_str "${fb_wan}" || fb_wan=0
	if fss4_txn_load_evidence "${work}/fb_ev"; then
		ev_file="${work}/fb_ev/evidence.json"
	fi
	guard="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}")"
	case "${guard}" in active|unknown) ;; *) guard="unknown" ;; esac
	fss4_txn_unknown_receipt "${out}" "${rid}" "${ev_file}" "${fb_saved}" "${fb_run}" "${fb_boot}" "${fb_wan}" "${guard}" "${code}"
}

# Resolve an existing verified request record to a receipt file (stdout). Caller handles operator/content pre-checks.
fss4_txn_resolve_existing_record() {
	local work="$1" rid="$2" tf="$3" idx="$4" in_lock="${5:-0}"
	local out="${work}/resolved_receipt.json"
	if [ -f "${tf}" ] && [ ! -L "${tf}" ] && "${FSS4_TXN_JQ}" -e '(.tombstone // false) == true' "${tf}" >/dev/null 2>&1; then
		if fss4_txn_read_task_receipt "${tf}" "${rid}" "${out}"; then
			printf '%s\n' "${out}"
			return 0
		fi
		fss4_txn_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "${work}" "RECONCILE_REQUIRED" && { printf '%s\n' "${out}"; return 0; }
		return 1
	fi

	if [ -f "${tf}" ] && [ ! -L "${tf}" ] && "${FSS4_TXN_JQ}" -e --arg rid "${rid}" '.requestId == $rid' "${tf}" >/dev/null 2>&1; then
		if fss4_txn_task_is_nonterminal "${tf}"; then
			if [ "${in_lock}" = "1" ]; then
				if fss4_txn_reconcile_stopped_task "${tf}" "${rid}" "${work}" "${out}"; then
					printf '%s\n' "${out}"
					return 0
				fi
			fi
			local lock_file="${FSS4_LOCK_FILE:-${FSS4_TXN_ROOT}/writer.lock}"
			if [ -n "${FSS4_TXN_FLOCK:-}" ] && ! fss4_txn_probe_lock_free "${lock_file}"; then
				local i=0
				while [ "${i}" -lt 100 ]; do
					fss4_sleep_short 9>&-
					fss4_txn_task_is_nonterminal "${tf}" || break
					i=$((i + 1))
				done
			fi
			if fss4_txn_task_is_nonterminal "${tf}"; then
				if [ -n "${FSS4_TXN_FLOCK:-}" ] && ! fss4_txn_probe_lock_free "${lock_file}"; then
					if fss4_txn_read_task_receipt "${tf}" "${rid}" "${out}"; then
						printf '%s\n' "${out}"
						return 0
					fi
				fi
				if fss4_txn_reconcile_stopped_task "${tf}" "${rid}" "${work}" "${out}"; then
					printf '%s\n' "${out}"
					return 0
				fi
			fi
		fi
		if fss4_txn_read_task_receipt "${tf}" "${rid}" "${out}"; then
			if "${FSS4_TXN_JQ}" -e '.state == "loaded"' "${out}" >/dev/null 2>&1 && fss4_txn_loaded_contradicts "${tf}" "${work}"; then
				fss4_txn_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "${work}" "LOADED_EPOCH_MISMATCH" || return 1
			fi
			printf '%s\n' "${out}"
			return 0
		fi
	fi
	fss4_txn_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "${work}" "RECONCILE_REQUIRED" || return 1
	printf '%s\n' "${out}"
	return 0
}

# Codes: 0 handled with receipt path on stdout; 1 no record; 2 ID_REUSED; 3 FORBIDDEN(operator); 4 storage/corrupt.
fss4_txn_lookup_existing() {
	local work="$1" rid="$2" planId="${3:-}" digest="${4:-}" operator="${5:-}" in_lock="${6:-0}"
	local rh idx tf owner
	rh="$(fss4_txn_id_key "${rid}")" || return 4
	idx="${FSS4_TXN_ROOT}/requests/${rh}.json"
	tf="${FSS4_TXN_ROOT}/tasks/${rh}.json"
	if [ -L "${idx}" ] || [ -L "${tf}" ]; then return 4; fi
	if [ ! -f "${idx}" ] && [ ! -f "${tf}" ]; then return 1; fi
	if [ -f "${idx}" ] && [ ! -f "${tf}" ] && [ ! -r "${idx}" ]; then return 4; fi

	owner=""
	if [ -f "${tf}" ]; then
		owner="$("${FSS4_TXN_JQ}" -r 'select(type == "object") | .operatorId // ""' "${tf}" 2>/dev/null)"
	elif [ -f "${idx}" ]; then
		owner="$("${FSS4_TXN_JQ}" -r 'select(type == "object") | .operatorId // ""' "${idx}" 2>/dev/null)"
	fi
	if [ -n "${operator}" ] && [ "${owner}" != "${operator}" ]; then
		return 3
	fi
	if [ -n "${planId}" ]; then
		if [ -f "${idx}" ] && ! "${FSS4_TXN_JQ}" -e --arg rid "${rid}" --arg p "${planId}" --arg d "${digest}" \
			'.requestId == $rid and .planId == $p and .inputDigest == $d' "${idx}" >/dev/null 2>&1; then
			return 2
		fi
		if [ -f "${tf}" ] && ! "${FSS4_TXN_JQ}" -e --arg rid "${rid}" --arg p "${planId}" --arg d "${digest}" \
			'.requestId == $rid and .planId == $p and .inputDigest == $d' "${tf}" >/dev/null 2>&1; then
			return 2
		fi
	fi
	local rec
	rec="$(fss4_txn_resolve_existing_record "${work}" "${rid}" "${tf}" "${idx}" "${in_lock}")" || return 4
	[ -n "${rec}" ] || return 4
	printf '%s\n' "${rec}"
	return 0
}

# Returns 0 (and prints envelope) when lookup result handles the request; returns 1 when no existing record.
fss4_txn_handle_lookup_result() {
	local method="$1" rc="$2" rec="$3" rid="$4"
	case "${rc}" in
	0)
		[ -n "${rec}" ] && fss4_txn_emit_receipt_file "${method}" "${rec}"
		return 0 ;;
	2)
		fss4_txn_emit_fault "${method}" "ID_REUSED" "requestId" "query" "0" "${rid}" "" ""
		return 0 ;;
	3)
		fss4_txn_emit_fault "${method}" "FORBIDDEN" "requestId" "query" "0" "${rid}" "" ""
		return 0 ;;
	4)
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "record" "repair" "0" "${rid}" "" ""
		return 0 ;;
	esac
	return 1
}

# Returns 0 if a verified saved_only/loaded update.registrationRepair task has already repaired $2.
fss4_txn_task_repaired_by_loaded() {
	local txn="$1" target_rid="$2" f
	[ -n "${target_rid}" ] || return 1
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] && [ ! -L "${f}" ] || continue
		if "${FSS4_TXN_JQ}" -e --arg tr "${target_rid}" '
			type == "object" and .terminal == true and .scope == "update.registrationRepair" and
			((.receipt.state // "") | IN("loaded","saved_only")) and (.repairedRequestId // "") == $tr
		' "${f}" >/dev/null 2>&1; then
			return 0
		fi
	done
	return 1
}

# Print blocking requestId (or "inflight") and return 0 when another unfinished/unknown task blocks new writes.
fss4_txn_find_blocker() {
	local txn="$1" ex_rid="$2" work="$3"
	local tf
	for tf in "${txn}"/tasks/*.json; do
		[ -e "${tf}" ] || continue
		if [ ! -f "${tf}" ] || [ -L "${tf}" ]; then
			printf 'corrupt\n'
			return 0
		fi
		local one
		one="$("${FSS4_TXN_JQ}" -r --arg ex "${ex_rid}" '
			(.terminal // false) as $term | (.stage // "") as $st | (.receipt.state // "") as $rst |
			((.runStarted // false) | tostring) as $rs |
			select(.requestId != $ex and (
				($rst | IN("unknown","protected")) or
				( (($term != true) or ($st | IN("accepted","prepared","saved","loading")) or ($rst | IN("accepted","prepared","saved","loading")))
				  and ((($st | IN("accepted","prepared")) and ($rs == "false")) | not) )
			)) | .requestId // empty
		' "${tf}" 2>/dev/null)" || { printf 'corrupt\n'; return 0; }
		if [ -n "${one}" ]; then
			if "${FSS4_TXN_JQ}" -e '(.receipt.failure.code // "") == "REGISTRATION_UNRECOVERED"' "${tf}" >/dev/null 2>&1 && \
			   fss4_txn_task_repaired_by_loaded "${txn}" "${one}"; then
				continue
			fi
			printf '%s\n' "${one}"
			return 0
		fi
	done

	if [ -L "${txn}/inflight.json" ]; then
		printf 'inflight\n'
		return 0
	fi
	if [ -f "${txn}/inflight.json" ]; then
		# We hold the write lock: no other live executor exists; any inflight left belongs to non-blocking tasks (or corrupt).
		if "${FSS4_TXN_JQ}" -e 'type == "object" and (.requestId | type == "string")' "${txn}/inflight.json" >/dev/null 2>&1; then
			if ! rm -f "${txn}/inflight.json" 2>/dev/null || [ -e "${txn}/inflight.json" ] || ! sync "${txn}" >/dev/null 2>&1; then
				printf 'inflight\n'
				return 0
			fi
		else
			printf 'inflight\n'
			return 0
		fi
	fi
	return 1
}

# Returns 0 if prior request consumed plan (must PLAN_USED), 1 if it never did business write (failed zero-write).
fss4_txn_plan_consumed_by() {
	local prior_rid="$1" txn="$2"
	local prh ptf bw st rs
	prh="$(fss4_txn_id_key "${prior_rid}")" || return 0
	ptf="${txn}/tasks/${prh}.json"
	if [ -f "${ptf}" ] && [ ! -L "${ptf}" ]; then
		bw="$("${FSS4_TXN_JQ}" -r '.businessWrites // 0' "${ptf}" 2>/dev/null)"
		st="$("${FSS4_TXN_JQ}" -r '.receipt.state // .stage // ""' "${ptf}" 2>/dev/null)"
		rs="$("${FSS4_TXN_JQ}" -r '(.runStarted // false) | tostring' "${ptf}" 2>/dev/null)"
		if [ "${bw}" = "0" ] && { [ "${st}" = "failed" ] || { [ "${st}" = "accepted" ] && [ "${rs}" = "false" ]; }; }; then
			return 1
		fi
	fi
	return 0
}

# Clean partial pre-business files. Restores prior plan-used marker if replaced; verifies removal; syncs dirs.
fss4_txn_cleanup_prebusiness() {
	local txn="$1" rid="$2" req_hash="$3" plan_hash="$4" work="$5" used_had_prev="$6"
	local bad=0 used_file="${txn}/plans-used/${plan_hash}.json"
	for f in "${txn}/inflight.json" "${txn}/requests/${req_hash}.json" "${txn}/tasks/${req_hash}.json"; do
		if [ -e "${f}" ] || [ -L "${f}" ]; then
			rm -f "${f}" 2>/dev/null || bad=1
			[ ! -e "${f}" ] || bad=1
		fi
	done
	if [ "${used_had_prev}" = "1" ] && [ -f "${work}/prev_used.json" ]; then
		fss4_txn_atomic_copy_json "${used_file}" "${work}/prev_used.json" || bad=1
	elif [ -e "${used_file}" ]; then
		rm -f "${used_file}" 2>/dev/null || bad=1
		[ ! -e "${used_file}" ] || bad=1
	fi
	for d in "${txn}" "${txn}/tasks" "${txn}/requests" "${txn}/plans-used"; do
		sync "${d}" >/dev/null 2>&1 || bad=1
	done
	[ "${bad}" = "0" ]
}

fss4_txn_fail_prebusiness() {
	local method="$1" fail_path="$2" txn="$3" rid="$4" req_hash="$5" plan_hash="$6" work="$7" used_had_prev="$8"
	local fb_saved="$9" fb_run="${11}" boot="${12}" wan="${13}"
	if fss4_txn_cleanup_prebusiness "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "${fail_path}" "repair" "0" "${rid}" "" ""
	else
		local out="${work}/pb_unknown.json"
		if fss4_txn_unknown_receipt "${out}" "${rid}" "" "${fb_saved}" "${fb_run}" "${boot}" "${wan}" "unknown" "CLEANUP_FAILED"; then
			fss4_txn_emit_receipt_file "${method}" "${out}"
		else
			fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "${fail_path}" "repair" "0" "${rid}" "" ""
		fi
	fi
	return 0
}

# Post-business durability/evidence failure: emit unknown+reconcile (never loaded/success), persist best-effort.
fss4_txn_fail_postbusiness() {
	local method="$1" rid="$2" work="$3" task_file="$4" fb_saved="$5" fb_run="$6" boot="$7" wan="$8" fcode="$9"
	local out="${work}/post_unknown.json" ev_file="" guard="unknown" run_tmp
	if fss4_txn_load_evidence "${work}/pbu_ev"; then
		ev_file="${work}/pbu_ev/evidence.json"
		fb_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev_file}")"
		run_tmp="$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${ev_file}")"
		fss4_txn_is_uint_str "${run_tmp}" && fb_run="${run_tmp}"
	fi
	local gs="${FSS4_POST_UNKNOWN_GUARD:-unknown}"
	case "${gs}" in active|unknown) guard="${gs}" ;; *) guard="unknown" ;; esac
	if ! fss4_txn_unknown_receipt "${out}" "${rid}" "${ev_file}" "${fb_saved}" "${fb_run}" "${boot}" "${wan}" "${guard}" "${fcode}"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "postRecord" "query" "null" "${rid}" "" ""
		return 0
	fi
	if [ -n "${task_file}" ] && [ -d "${FSS4_TXN_ROOT}/tasks" ] && [ ! -L "${task_file}" ] && [ -f "${task_file}" ]; then
		local prev_bw=0
		prev_bw="$("${FSS4_TXN_JQ}" -r '(.businessWrites // 0)' "${task_file}" 2>/dev/null || printf '0')"
		fss4_txn_is_uint_str "${prev_bw}" || prev_bw=0
		fss4_txn_persist_stage "${task_file}" "unknown" "true" "${out}" "${prev_bw}" "false" "" >/dev/null 2>&1 || true
	fi
	rm -f "${FSS4_TXN_ROOT}/inflight.json" 2>/dev/null || true
	fss4_txn_emit_receipt_file "${method}" "${out}"
	return 0
}

# Returns 0 ONLY when planId is a valid update.registrationRepair targeting the sole REGISTRATION_UNRECOVERED blocker/guard.
fss4_txn_is_targeted_reg_repair() {
	local txn="$1" planId="$2" digest="$3" rid="$4" blocker="$5"
	local pr="${txn}/plans/${planId}.json" target_rid="" tf other_b=""
	[ -f "${pr}" ] && [ ! -L "${pr}" ] || return 1
	target_rid="$("${FSS4_TXN_JQ}" -r --arg p "${planId}" --arg d "${digest}" '
		select(.schema == 1 and .planId == $p and .inputDigest == $d and .plan.scope == ["update.registrationRepair"])
		| ([.plan.changes[]? | select(.field == "update.repairForRequestId" or .field == "update.originalRequestId") | .after][0] // "")
	' "${pr}" 2>/dev/null)" || return 1
	[ -n "${target_rid}" ] || return 1
	case "${target_rid}" in .|..|*[!A-Za-z0-9._:-]*) return 1 ;; esac
	if [ -n "${blocker}" ] && [ "${blocker}" != "${target_rid}" ]; then return 1; fi
	# Ensure NO other blocking task exists besides target_rid, and target_rid is REGISTRATION_UNRECOVERED.
	local tr_rh tr_tf
	tr_rh="$(fss4_txn_id_key "${target_rid}")" || return 1
	tr_tf="${txn}/tasks/${tr_rh}.json"
	[ -f "${tr_tf}" ] && [ ! -L "${tr_tf}" ] || return 1
	"${FSS4_TXN_JQ}" -e '(.receipt.state | IN("protected","unknown")) and (.receipt.failure.code // "") == "REGISTRATION_UNRECOVERED"' "${tr_tf}" >/dev/null 2>&1 || return 1
	for tf in "${txn}"/tasks/*.json; do
		[ -e "${tf}" ] || continue
		[ -f "${tf}" ] && [ ! -L "${tf}" ] || return 1
		other_b="$("${FSS4_TXN_JQ}" -r --arg ex "${rid}" --arg tr "${target_rid}" '
			(.terminal // false) as $term | (.stage // "") as $st | (.receipt.state // "") as $rst |
			((.runStarted // false) | tostring) as $rs |
			select(.requestId != $ex and .requestId != $tr and (
				($rst | IN("unknown","protected")) or
				( (($term != true) or ($st | IN("accepted","prepared","saved","loading")) or ($rst | IN("accepted","prepared","saved","loading")))
				  and ((($st | IN("accepted","prepared")) and ($rs == "false")) | not) )
			)) | .requestId // empty
		' "${tf}" 2>/dev/null)" || return 1
		if [ -n "${other_b}" ]; then
			if ! { "${FSS4_TXN_JQ}" -e '(.receipt.failure.code // "") == "REGISTRATION_UNRECOVERED"' "${tf}" >/dev/null 2>&1 && fss4_txn_task_repaired_by_loaded "${txn}" "${other_b}"; }; then
				return 1
			fi
		fi
	done
	if [ -e "${txn}/guard.json" ] || [ -L "${txn}/guard.json" ]; then
		[ -f "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ] || return 1
		"${FSS4_TXN_JQ}" -e --arg tr "${target_rid}" '
			type == "object" and .requestId == $tr and (.reason // "") == "REGISTRATION_UNRECOVERED"
		' "${txn}/guard.json" >/dev/null 2>&1 || return 1
	fi
	return 0
}

fss4_txn_confirm() (
	umask 077
	local method="change.confirm"
	FSS4_TXN_JQ="$(fss4_pick_jq 2>/dev/null)" || { printf '%s\n' '{"v":1,"method":"change.confirm","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'; return 0; }
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""
		return 0
	fi
	FSS4_TXN_SHA="$(fss4_pick_sha256 2>/dev/null)" || { fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_TXN_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_TXN_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	if [ -z "${FSS4_TXN_FLOCK}" ] || [ ! -x "${FSS4_TXN_FLOCK}" ]; then
		fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "flock" "repair" "0" "" "" ""
		return 0
	fi
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local work txn
	work="$(fss4_mktemp_dir "fss4-txn-c")" || {
		fss4_txn_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true

	local locked=0
	fss4_txn_cleanup() {
		local rc=$?
		if [ "${locked}" = "1" ]; then
			"${FSS4_TXN_FLOCK}" -u 9 >/dev/null 2>&1 || true
			locked=0
		fi
		{ exec 9>&-; } 2>/dev/null || true
		rm -rf "${work}" 2>/dev/null || true
		exit "${rc}"
	}
	trap fss4_txn_cleanup EXIT
	trap 'exit 1' HUP INT TERM
	FSS4_TXN_WORK="${work}"
	export FSS4_TXN_WORK

	cat > "${work}/req.raw" 2>/dev/null || { fss4_txn_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	if ! fss4_txn_request_validate "${method}" "${work}"; then
		fss4_txn_emit_fault_file "${method}" "${work}/fault.json" "${FSS4_TXN_JQ}"
		return 0
	fi

	txn="${FSS4_TXN_DIR:-}"
	if [ -z "${txn}" ] || ! fss4_txn_check_dir_path "${txn}" "1" || ! fss4_txn_init_dirs "${txn}"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	FSS4_TXN_ROOT="${txn}"
	export FSS4_TXN_ROOT

	local rid planId digest req_hash operator
	rid="$("${FSS4_TXN_JQ}" -r '.requestId' "${work}/data.json")"
	planId="$("${FSS4_TXN_JQ}" -r '.planId' "${work}/data.json")"
	digest="$("${FSS4_TXN_JQ}" -r '.inputDigest' "${work}/data.json")"
	req_hash="$(fss4_txn_id_key "${rid}")" || { fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "${rid}" "" ""; return 0; }

	if ! operator="$(fss4_txn_get_operator)"; then
		fss4_txn_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "" "" ""
		return 0
	fi

	local fault=""
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		case "${FSS4_FAULT:-}" in
		prepared|cut_prepared|fail_prepared) fault="prepared" ;;
		saved|cut_saved) fault="saved" ;;
		loading|cut_loading|loading_lost) fault="loading" ;;
		reply|lost_reply|reply_lost) fault="reply" ;;
		inconsistent|storage_mismatch|mismatch) fault="inconsistent" ;;
		verify_fail) fault="verify_fail" ;;
		udp_fail|dns_udp_fail) fault="dns_udp_fail" ;;
		tcp_fail|dns_tcp_fail) fault="dns_tcp_fail" ;;
		query_fail|dns_query_fail) fault="dns_query_fail" ;;
		runtime_lost|dns_runtime_lost) fault="dns_runtime_lost" ;;
		hot_reload_fallback|hot_fallback) fault="hot_reload_fallback" ;;
		readback_timeout|query_timeout) fault="readback_timeout" ;;
		esac
	fi

	# Fast replay path (read-only; checks operatorId, planId/inputDigest, content and durable state).
	local existing lookup_rc
	existing="$(fss4_txn_lookup_existing "${work}" "${rid}" "${planId}" "${digest}" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
	if fss4_txn_handle_lookup_result "${method}" "${lookup_rc}" "${existing}" "${rid}"; then return 0; fi

	lock_file="${FSS4_LOCK_FILE:-${txn}/writer.lock}"
	case "${lock_file}" in /*) ;; *)
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0 ;;
	esac
	if [ -L "${lock_file}" ] || fss4_txn_path_has_symlink "${lock_file}"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	mkdir -p "${lock_file%/*}" 2>/dev/null || true
	if ! { exec 9>>"${lock_file}"; } 2>/dev/null; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if ! chmod 600 "${lock_file}" 2>/dev/null; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	local lock_wait_i=0 inflight_obs
	while true; do
		if "${FSS4_TXN_FLOCK}" -n 9 >/dev/null 2>&1; then
			locked=1
			break
		fi
		existing="$(fss4_txn_lookup_existing "${work}" "${rid}" "${planId}" "${digest}" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
		if fss4_txn_handle_lookup_result "${method}" "${lookup_rc}" "${existing}" "${rid}"; then return 0; fi
		inflight_obs="$(fss4_txn_read_inflight_request "${txn}")"
		if [ -n "${inflight_obs}" ] && [ "${inflight_obs}" != "${rid}" ]; then
			fss4_txn_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		lock_wait_i=$((lock_wait_i + 1))
		if [ "${lock_wait_i}" -ge 60 ]; then
			fss4_txn_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		fss4_sleep_short 9>&-
	done

	# Inside unified write lock.
	existing="$(fss4_txn_lookup_existing "${work}" "${rid}" "${planId}" "${digest}" "${operator}" "1")" && lookup_rc=0 || lookup_rc=$?
	if fss4_txn_handle_lookup_result "${method}" "${lookup_rc}" "${existing}" "${rid}"; then return 0; fi

	# Unfinished / unknown / inflight tasks block other new writes (same rid already handled by dedup above).
	local blocker guard_blk=0
	blocker="$(fss4_txn_find_blocker "${txn}" "${rid}" "${work}")" || blocker=""
	fss4_txn_guard_blocks "${txn}" && guard_blk=1 || guard_blk=0
	if [ -n "${blocker}" ] || [ "${guard_blk}" = "1" ]; then
		if ! fss4_txn_is_targeted_reg_repair "${txn}" "${planId}" "${digest}" "${rid}" "${blocker}"; then
			if [ -n "${blocker}" ]; then
				fss4_txn_emit_fault "${method}" "CONFLICT" "task" "reconcile" "0" "${rid}" "" "${blocker}"
			else
				fss4_txn_emit_fault "${method}" "CONFLICT" "guardState" "reconcile" "0" "${rid}" "" "guard"
			fi
			return 0
		fi
	fi

	if fss4_txn_legacy_busy; then
		fss4_txn_emit_fault "${method}" "BUSY" "legacyWriter" "query" "0" "${rid}" "" "legacy-writer"
		return 0
	fi

	# Plan record integrity.
	local plan_rec="${txn}/plans/${planId}.json" plan_file="${work}/plan_only.json"
	if [ ! -f "${plan_rec}" ] || [ -L "${plan_rec}" ]; then
		fss4_txn_emit_fault "${method}" "REPLAN" "planId" "preview" "0" "${rid}" "${planId}" ""
		return 0
	fi
	if ! "${FSS4_TXN_JQ}" -e --arg p "${planId}" --arg d "${digest}" \
		'.schema == 1 and .planId == $p and .inputDigest == $d and .plan.planId == $p and .plan.inputDigest == $d and (.storeDigest | length == 64)' \
		"${plan_rec}" >/dev/null 2>&1; then
		fss4_txn_emit_fault "${method}" "REPLAN" "inputDigest" "preview" "0" "${rid}" "" ""
		return 0
	fi
	"${FSS4_TXN_JQ}" -c '.plan' "${plan_rec}" > "${plan_file}" 2>/dev/null || {
		fss4_txn_emit_fault "${method}" "REPLAN" "planId" "preview" "0" "${rid}" "" ""
		return 0
	}
	local plan_scope
	plan_scope="$("${FSS4_TXN_JQ}" -r '.scope | if type == "array" and length == 1 then .[0] else "" end' "${plan_file}")"
	if [ "${plan_scope}" != "dns.plan" ]; then
		if ! fss4_has_fn fss4_exec_is_plugin_registered || ! fss4_exec_is_plugin_registered "${plan_scope}"; then
			fss4_txn_emit_fault "${method}" "SCOPE_DENIED" "scope.0" "preview" "0" "${rid}" "" ""
			return 0
		fi
	fi

	# PLAN_USED: markers + task records, ignoring prior businessWrites=0 failed attempts.
	local plan_hash used_file prior_rid other_rid
	plan_hash="$(fss4_txn_id_key "${planId}")"
	used_file="${txn}/plans-used/${plan_hash}.json"
	used_had_prev=0
	if [ -e "${used_file}" ] || [ -L "${used_file}" ]; then
		if [ -L "${used_file}" ] || [ ! -f "${used_file}" ]; then
			fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plansUsed" "repair" "0" "${rid}" "" ""
			return 0
		fi
		prior_rid="$("${FSS4_TXN_JQ}" -r '.requestId // ""' "${used_file}" 2>/dev/null)"
		if [ -n "${prior_rid}" ] && [ "${prior_rid}" != "${rid}" ]; then
			if fss4_txn_plan_consumed_by "${prior_rid}" "${txn}"; then
				fss4_txn_emit_fault "${method}" "PLAN_USED" "planId" "preview" "0" "${rid}" "${prior_rid}" ""
				return 0
			fi
		fi
		if ! cp "${used_file}" "${work}/prev_used.json" 2>/dev/null; then
			fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plansUsed" "repair" "0" "${rid}" "" ""
			return 0
		fi
		used_had_prev=1
	fi
	for prior_rid in $( "${FSS4_TXN_JQ}" -r --arg p "${planId}" --arg r "${rid}" 'select(.planId == $p and .requestId != $r) | .requestId // empty' "${txn}"/tasks/*.json 2>/dev/null ); do
		case "${prior_rid}" in *[!A-Za-z0-9._:-]*) continue ;; esac
		if fss4_txn_plan_consumed_by "${prior_rid}" "${txn}"; then
			fss4_txn_emit_fault "${method}" "PLAN_USED" "planId" "preview" "0" "${rid}" "${prior_rid}" ""
			return 0
		fi
	done

	# TTL check inside lock.
	local created_at expires_at now_ep age
	created_at="$("${FSS4_TXN_JQ}" -r '.createdAtEpoch // empty' "${plan_rec}" 2>/dev/null)"
	expires_at="$("${FSS4_TXN_JQ}" -r '.expiresAt // empty' "${plan_file}" 2>/dev/null)"
	if [ "${plan_scope}" = "dns.plan" ]; then
		now_ep="$(fss4_txn_now_epoch)"
	elif [ "${FSS4_TEST_MODE:-0}" != "1" ]; then
		created_at="$("${FSS4_TXN_JQ}" -r '.wallCreatedAtEpoch // .createdAtEpoch // empty' "${plan_rec}" 2>/dev/null)"
		if fss4_has_fn fss4_exec_now_epoch; then now_ep="$(fss4_exec_now_epoch)"; else now_ep=""; fi
	elif fss4_has_fn fss4_exec_now_epoch; then
		now_ep="$(fss4_exec_now_epoch)"
	else
		now_ep=""
	fi
	if [ -z "${now_ep}" ] || [ -z "${created_at}" ] || [ -z "${expires_at}" ]; then
		fss4_txn_emit_fault "${method}" "EXPIRED" "planId" "preview" "0" "${rid}" "" ""
		return 0
	fi
	age=$((now_ep - created_at))
	if [ "${age}" -lt 0 ] || [ "${age}" -ge 300 ]; then
		fss4_txn_emit_fault "${method}" "EXPIRED" "planId" "preview" "0" "${rid}" "" ""
		return 0
	fi

	# Store re-read + full canonical storeDigest + revision/epoch match inside lock.
	if ! fss4_txn_load_evidence "${work}/init_ev"; then
		fss4_txn_emit_fault "${method}" "STORAGE_READ_ERROR" "mockStore" "repair" "0" "${rid}" "" ""
		return 0
	fi
	local ev_file="${work}/init_ev/evidence.json" live_store_hash live_saved plan_saved
	live_store_hash="${FSS4_STORE_HASH}"
	live_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev_file}")"
	plan_saved="$("${FSS4_TXN_JQ}" -r '.baseRevision' "${plan_file}")"
	if [ "${live_saved}" != "${plan_saved}" ]; then
		fss4_txn_emit_fault "${method}" "CONFLICT" "baseRevision" "preview" "0" "${rid}" "${live_saved}" "${plan_saved}"
		return 0
	fi
	if [ "${live_store_hash}" != "$("${FSS4_TXN_JQ}" -r '.storeDigest' "${plan_rec}")" ]; then
		fss4_txn_emit_fault "${method}" "CONFLICT" "mockStore" "preview" "0" "${rid}" "${live_store_hash}" ""
		return 0
	fi

	# Pre-image recovery point verification.
	local rec_file="${txn}/recovery/${planId}.json"
	if [ ! -f "${rec_file}" ] || [ -L "${rec_file}" ] || ! "${FSS4_TXN_JQ}" -e \
		--arg p "${planId}" --arg sd "$("${FSS4_TXN_JQ}" -r '.storeDigest' "${plan_rec}")" \
		--argjson sr "${plan_saved}" \
		'.kind == "fss4-preimage-recovery" and .verified == true and .planId == $p and .storeDigest == $sd and .savedRevision == $sr' \
		"${rec_file}" >/dev/null 2>&1; then
		fss4_txn_emit_fault "${method}" "CONFLICT" "recovery" "preview" "0" "${rid}" "${plan_saved}" ""
		return 0
	fi

	# Refresh latest recovery pointer atomically before execution (required persistence).
	local latest_ptr="${work}/latest_ptr.json"
	"${FSS4_TXN_JQ}" -c --arg planId "${planId}" --arg file "${planId}.json" \
		'{schema:1, planId:$planId, file:$file, savedRevision:.savedRevision, verified:true, createdAtEpoch:.createdAtEpoch}' \
		"${rec_file}" > "${latest_ptr}" 2>/dev/null
	if ! fss4_txn_atomic_copy_json "${txn}/recovery/latest.json" "${latest_ptr}"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	fi

	if [ "${plan_scope}" = "dns.plan" ]; then
		if ! "${FSS4_TXN_JQ}" -e '
			if .op == "apply" then
				(.effects | type == "array") and
				(["reload_dns","verify_udp_tcp","verify_query"] - .effects | length == 0)
			else
				(.effects | type == "array")
			end
		' "${plan_file}" >/dev/null 2>&1; then
			fss4_txn_emit_fault "${method}" "REPLAN" "effects" "preview" "0" "${rid}" "" ""
			return 0
		fi
		# Re-verify bound staged input digest inside lock before any task or store write (S107-19).
		local dns_irk dns_ifd
		dns_irk="$("${FSS4_TXN_JQ}" -r '.inputRecordKey // ""' "${plan_rec}" 2>/dev/null)"
		dns_ifd="$("${FSS4_TXN_JQ}" -r '.inputFileDigest // ""' "${plan_rec}" 2>/dev/null)"
		if [ -n "${dns_irk}" ] || [ -n "${dns_ifd}" ]; then
			local dns_irec="${txn}/inputs/${dns_irk}.json" dns_idata="${txn}/inputs/${dns_irk}.data" dns_live_fd=""
			case "${dns_irk}" in *[!0-9a-f]*|"") dns_irk="" ;; esac
			case "${dns_ifd}" in *[!0-9a-f]*|"") dns_ifd="" ;; esac
			if [ "${#dns_irk}" -ne 64 ] || [ "${#dns_ifd}" -ne 64 ] || \
			   [ ! -f "${dns_irec}" ] || [ -L "${dns_irec}" ] || \
			   [ ! -f "${dns_idata}" ] || [ -L "${dns_idata}" ] || \
			   ! "${FSS4_TXN_JQ}" -e --arg opid "${operator}" --arg fd "${dns_ifd}" \
				'.kind == "fss4-input-record" and .operatorId == $opid and .fileDigest == $fd and .consumedBy == null' \
				"${dns_irec}" >/dev/null 2>&1; then
				fss4_txn_emit_fault "${method}" "INPUT_CHANGED" "inputHandle" "preview" "0" "${rid}" "" ""
				return 0
			fi
			dns_live_fd="$(fss4_sha256_stdin "${FSS4_TXN_SHA}" < "${dns_idata}" 2>/dev/null || true)"
			if [ "${dns_live_fd}" != "${dns_ifd}" ]; then
				fss4_txn_emit_fault "${method}" "INPUT_CHANGED" "inputHandle" "preview" "0" "${rid}" "" ""
				return 0
			fi
		fi
	else
		local pre_work="${work}/precheck" pre_fault="${work}/precheck.fault.json" ss_fault="${work}/precheck.ss.fault.json" pre_ok=1 ss_ok=1
		mkdir -p "${pre_work}" 2>/dev/null && chmod 700 "${pre_work}" 2>/dev/null || pre_ok=0
		rm -f "${pre_fault}" "${ss_fault}" 2>/dev/null || true
		# Shared scopeState input digest + scope-preimage verification for every plugin scope.
		if [ "${pre_ok}" = "1" ] && fss4_has_fn fss4_exec_precheck_scope_state; then
			fss4_exec_precheck_scope_state "${plan_rec}" "${rec_file}" "${pre_work}" "${ss_fault}" >/dev/null 2>&1 || ss_ok=0
		fi
		# Run plugin precheck (read-only) so REPLAN on expanded effects takes precedence over generic scopeState CONFLICT.
		if [ "${pre_ok}" = "1" ]; then
			if [ "${plan_scope}" = "backup.restore" ] || [ "${plan_scope}" = "backup.clear" ]; then
				fss4_exec_ensure_backup >/dev/null 2>&1 && fss4_backup_precheck "${plan_file}" "${plan_rec}" "${rec_file}" "${pre_work}" "${pre_fault}" >/dev/null 2>&1 || pre_ok=0
			else
				local reg_pj="${pre_work}/reg.json" sp_p pfunc_p
				fss4_exec_resolve_registration "${plan_scope}" > "${reg_pj}" 2>/dev/null || pre_ok=0
				if [ "${pre_ok}" = "1" ]; then
					sp_p="$("${FSS4_TXN_JQ}" -r '.script // ""' "${reg_pj}")"
					pfunc_p="$("${FSS4_TXN_JQ}" -r '.precheckFunc // ""' "${reg_pj}")"
					if [ -n "${pfunc_p}" ] && [ -f "${sp_p}" ] && [ ! -L "${sp_p}" ] && ! fss4_txn_path_has_symlink "${sp_p}"; then
						( . "${sp_p}" 2>/dev/null && fss4_has_fn "${pfunc_p}" && "${pfunc_p}" "${plan_file}" "${plan_rec}" "${rec_file}" "${pre_work}" "${pre_fault}" ) 9>&- >/dev/null 2>&1 || pre_ok=0
					fi
				fi
			fi
		fi
		if [ "${pre_ok}" != "1" ] || [ "${ss_ok}" != "1" ]; then
			local emit_fault="${pre_fault}"
			if [ "${ss_ok}" != "1" ]; then
				if [ "${pre_ok}" != "1" ] && [ -f "${pre_fault}" ] && "${FSS4_TXN_JQ}" -e '.code == "REPLAN"' "${pre_fault}" >/dev/null 2>&1; then
					emit_fault="${pre_fault}"
				else
					emit_fault="${ss_fault}"
				fi
			fi
			# Strict fault_out validation; invalid/missing file emits guaranteed CONFLICT (never empty/writes=7).
			if fss4_has_fn fss4_exec_emit_precheck_fault; then
				fss4_exec_emit_precheck_fault "${method}" "${emit_fault}" "${rid}"
			else
				fss4_txn_emit_fault "${method}" "CONFLICT" "plan" "preview" "0" "${rid}" "" ""
			fi
			return 0
		fi
		rm -f "${pre_fault}" "${ss_fault}" 2>/dev/null || true
	fi

	# Capture evidence values (loadedRevision=null stays null, never filled with savedRevision).
	local op target_dns cur_dns old_saved old_loaded_json old_run boot wan changes_len cur_ldns
	op="$("${FSS4_TXN_JQ}" -r '.op' "${plan_file}")"
	old_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${ev_file}")"
	old_loaded_json="$("${FSS4_TXN_JQ}" -r '.loadedRevision | tostring' "${ev_file}")"
	old_run="$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${ev_file}")"
	cur_dns="$("${FSS4_TXN_JQ}" -r '.dnsBefore' "${ev_file}")"
	cur_ldns="$("${FSS4_TXN_JQ}" -r '.loadedDns' "${ev_file}")"
	boot="$("${FSS4_TXN_JQ}" -r '.epoch.bootId' "${ev_file}")"
	wan="$("${FSS4_TXN_JQ}" -r '.epoch.wanEpoch' "${ev_file}")"
	changes_len="$("${FSS4_TXN_JQ}" -r '.changes | length' "${plan_file}")"
	if [ "${changes_len}" = "1" ] && [ "${plan_scope}" = "dns.plan" ]; then
		target_dns="$("${FSS4_TXN_JQ}" -r '.changes[0].after' "${plan_file}")"
	else
		target_dns="${cur_dns}"
	fi

	local task_file="${txn}/tasks/${req_hash}.json"
	local now_or_zero="${now_ep:-0}"
	"${FSS4_TXN_JQ}" -cn \
		--arg rid "${rid}" --arg opid "${operator}" --arg pid "${planId}" --arg dig "${digest}" \
		--arg op "${op}" --arg tdns "${target_dns}" --arg odns "${cur_dns}" --arg ldns "${cur_ldns}" \
		--arg boot "${boot}" --argjson wan "${wan}" --argjson runEp "${old_run}" \
		--argjson savedBefore "${old_saved}" --argjson loadedBefore "${old_loaded_json}" \
		--argjson created "${now_or_zero}" '
		{ schema: 1, requestId: $rid, operatorId: $opid, planId: $pid, inputDigest: $dig,
		  op: $op, targetDns: $tdns, beforeDns: $odns, loadedDnsBefore: $ldns,
		  bootId: $boot, wanEpoch: $wan, runEpoch: $runEp,
		  savedBefore: $savedBefore, loadedBefore: $loadedBefore,
		  createdAtEpoch: $created, stage: "accepted", terminal: false, runStarted: false,
		  businessWrites: 0, verified: false, autoApply: false, autoRetry: false,
		  stages: [] }
			| if $pscope == "dns.plan" then . else . + {scope: $pscope, execAdapter: "plugin", clearedInactiveRefs: ($prec[0].clearedInactiveRefs // [])} end
			| .dnsRuntimeTracked = ($pscope == "dns.plan")
	' --arg pscope "${plan_scope}" --slurpfile prec "${plan_rec}" > "${work}/task.base.json" 2>/dev/null || {
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "taskBuild" "repair" "0" "${rid}" "" ""
		return 0
	}

	local acc_rec="${work}/rec.accepted.json" task_path="${task_file}"
	if ! fss4_txn_build_receipt "${acc_rec}" "${rid}" "accepted" "${old_saved}" "${old_loaded_json}" "${old_run}" "pending" "unchanged" "not_required" "query" "" "" "${boot}" "${wan}" || \
	   ! fss4_txn_persist_stage "${task_path}" "accepted" "false" "${acc_rec}" 0 "false" "false"; then
		fss4_txn_fail_prebusiness "${method}" "tasks" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	fi

	"${FSS4_TXN_JQ}" -cn --arg rid "${rid}" --arg opid "${operator}" --arg pid "${planId}" --arg dig "${digest}" \
		--argjson savedBefore "${old_saved}" --arg boot "${boot}" --argjson wan "${wan}" --argjson runEp "${old_run}" --argjson created "${now_or_zero}" \
		'{schema:1, requestId:$rid, operatorId:$opid, planId:$pid, inputDigest:$dig, savedBefore:$savedBefore, bootId:$boot, wanEpoch:$wan, runEpoch:$runEp, createdAtEpoch:$created}' \
		> "${work}/req_idx.json" 2>/dev/null || {
		fss4_txn_fail_prebusiness "${method}" "requests" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	}
	"${FSS4_TXN_JQ}" -cn --arg rid "${rid}" --arg pid "${planId}" --argjson created "${now_or_zero}" \
		'{schema:1, requestId:$rid, planId:$pid, createdAtEpoch:$created}' > "${work}/plan_used.json" 2>/dev/null || {
		fss4_txn_fail_prebusiness "${method}" "plansUsed" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	}
	if ! fss4_txn_atomic_copy_json "${used_file}" "${work}/plan_used.json"; then
		fss4_txn_fail_prebusiness "${method}" "plansUsed" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	fi
	if ! fss4_txn_atomic_copy_json "${txn}/requests/${req_hash}.json" "${work}/req_idx.json"; then
		fss4_txn_fail_prebusiness "${method}" "requests" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	fi
	"${FSS4_TXN_JQ}" -cn --arg rid "${rid}" '{schema:1, requestId:$rid}' > "${work}/inflight.json" 2>/dev/null
	if ! fss4_txn_atomic_copy_json "${txn}/inflight.json" "${work}/inflight.json"; then
		fss4_txn_fail_prebusiness "${method}" "inflight" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	fi

	fss4_txn_hold_if_requested "accepted"

	local fault_out="${work}/fault_stage"
	if [ "${fault}" = "prepared" ]; then
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "failed" "${old_saved}" "${old_loaded_json}" "${old_run}" "unchanged" "unchanged" "not_required" "preview" "PREPARED_ABORT" "prepared" "${boot}" "${wan}" || \
		   ! fss4_txn_persist_stage "${task_path}" "prepared_failed" "true" "${fault_out}" 0 "true" "false"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${old_saved}" "${old_run}" "${boot}" "${wan}" "DURABILITY_FAILED"
			return 0
		fi
		if ! rm -f "${txn}/inflight.json" 2>/dev/null || ! sync "${txn}" >/dev/null 2>&1; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${old_saved}" "${old_run}" "${boot}" "${wan}" "DURABILITY_FAILED"
			return 0
		fi
		fss4_txn_compact_completed "${txn}" || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
	fi

	# Persist runStarted=true BEFORE any store write (strict); if fails clean partial pre-business (zero store write).
	if ! fss4_txn_mark_run_started "${task_path}"; then
		fss4_txn_fail_prebusiness "${method}" "tasks" "${txn}" "${rid}" "${req_hash}" "${plan_hash}" "${work}" "${used_had_prev}" "${old_saved}" "${old_loaded_json}" "${old_run}" "${boot}" "${wan}"
		return 0
	fi

	if [ "${plan_scope}" != "dns.plan" ]; then
		fss4_exec_run_confirmed "${plan_file}" "${plan_rec}" "${task_path}"
		return 0
	fi

	local need_save=0 new_saved="${old_saved}"
	[ "${cur_dns}" != "${target_dns}" ] && need_save=1
	[ "${op}" = "save" ] && need_save=1

	local exec_rec="${txn}/executor.json" prev_runs=0 prev_biz=0
	if [ -f "${exec_rec}" ] && [ ! -L "${exec_rec}" ]; then
		prev_runs="$("${FSS4_TXN_JQ}" -r '(.runs // 0)' "${exec_rec}" 2>/dev/null)"
		prev_biz="$("${FSS4_TXN_JQ}" -r '(.businessWrites // 0)' "${exec_rec}" 2>/dev/null)"
		case "${prev_runs}" in ""|*[!0-9]*) prev_runs=0 ;; esac
		case "${prev_biz}" in ""|*[!0-9]*) prev_biz=0 ;; esac
	fi
	local new_runs=$((prev_runs + 1)) new_biz=$((prev_biz + need_save))

	local pre_save_hash="${FSS4_STORE_HASH}"
	if [ "${need_save}" -eq 1 ]; then
		new_saved=$((old_saved + 1))
		if ! fss4_txn_write_mock_store "${pre_save_hash}" "${new_saved}" "${old_loaded_json}" "${target_dns}" 1 0 "${cur_dns}" "${old_run}"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${old_saved}" "${old_run}" "${boot}" "${wan}" "STORE_WRITE_FAILED"
			return 0
		fi
		# Read back from disk and compare full expected storeDigest.
		if ! fss4_txn_load_evidence "${work}/save_rb_ev" || [ "${FSS4_STORE_HASH}" != "${FSS4_EXPECT_STORE_HASH}" ]; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "STORE_READBACK_MISMATCH"
			return 0
		fi
	else
		if ! fss4_txn_load_evidence "${work}/save_rb_ev" || [ "${FSS4_STORE_HASH}" != "${pre_save_hash}" ]; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${old_saved}" "${old_run}" "${boot}" "${wan}" "STORE_CHANGED_BEFORE_LOAD"
			return 0
		fi
	fi
	local expected_preload_hash="${FSS4_STORE_HASH}"

	# Persist executor run counter strictly (never || true on persistence).
	"${FSS4_TXN_JQ}" -cn --argjson runs "${new_runs}" --argjson bw "${new_biz}" --arg rid "${rid}" \
		'{schema:1, runs:$runs, businessWrites:$bw, lastRequestId:$rid}' > "${work}/exec.json" 2>/dev/null
	if ! fss4_txn_atomic_copy_json "${exec_rec}" "${work}/exec.json"; then
		fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "EXEC_RECORD_FAILED"
		return 0
	fi

	if [ "${need_save}" -eq 1 ]; then
		local saved_rec="${work}/rec.saved.json"
		if ! fss4_txn_build_receipt "${saved_rec}" "${rid}" "saved" "${new_saved}" "${old_loaded_json}" "${old_run}" "pending" "unchanged" "not_required" "query" "" "" "${boot}" "${wan}" || \
		   ! fss4_txn_persist_stage "${task_path}" "saved" "false" "${saved_rec}" "${need_save}" "true" "true"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "SAVED_STAGE_PERSIST_FAILED"
			return 0
		fi
	fi

	if [ "${fault}" = "saved" ]; then
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "old_running" "${new_saved}" "${old_loaded_json}" "${old_run}" "pending" "unchanged" "not_required" "apply" "LOAD_INTERRUPTED" "saved" "${boot}" "${wan}" || \
		   ! fss4_txn_persist_stage "${task_path}" "old_running" "true" "${fault_out}" "${need_save}" "true" "true"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "OLD_RUNNING_PERSIST_FAILED"
			return 0
		fi
		if ! rm -f "${txn}/inflight.json" 2>/dev/null || ! sync "${txn}" >/dev/null 2>&1; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "INFLIGHT_CLEAR_FAILED"
			return 0
		fi
		fss4_txn_compact_completed "${txn}" || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
	fi

	if [ "${op}" = "save" ]; then
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "saved_only" "${new_saved}" "${old_loaded_json}" "${old_run}" "pending" "unchanged" "not_required" "apply" "" "" "${boot}" "${wan}" || \
		   ! fss4_txn_persist_stage "${task_path}" "saved_only" "true" "${fault_out}" "${need_save}" "true" "true"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "SAVED_ONLY_PERSIST_FAILED"
			return 0
		fi
		if ! rm -f "${txn}/inflight.json" 2>/dev/null || ! sync "${txn}" >/dev/null 2>&1; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "INFLIGHT_CLEAR_FAILED"
			return 0
		fi
		fss4_txn_compact_completed "${txn}" || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
	fi

	# apply path: persist loading stage strictly before any load runtime write.
	local load_stage_rec="${work}/rec.loading.json"
	if ! fss4_txn_build_receipt "${load_stage_rec}" "${rid}" "loading" "${new_saved}" "${old_loaded_json}" "${old_run}" "pending" "unchanged" "not_required" "query" "" "" "${boot}" "${wan}" || \
	   ! fss4_txn_persist_stage "${task_path}" "loading" "false" "${load_stage_rec}" "${need_save}" "false" "true"; then
		fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "LOADING_STAGE_PERSIST_FAILED"
		return 0
	fi
	fss4_txn_hold_if_requested "loading"

	case "${fault}" in
	loading)
		fss4_txn_set_guard_and_verify "active" "${rid}" "RUNTIME_PROOF_LOST" "${work}/guard_state.txt"
		local gstate
		gstate="$(cat "${work}/guard_state.txt")"
		if [ "${gstate}" != "active" ]; then gstate="unknown"; fi
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "protected" "${new_saved}" "null" "${old_run}" "unknown" "${gstate}" "unavailable" "reconcile" "RUNTIME_PROOF_LOST" "loading" "${boot}" "${wan}" || \
		   ! fss4_txn_persist_stage "${task_path}" "protected" "true" "${fault_out}" "${need_save}" "false" "true"; then
			FSS4_POST_UNKNOWN_GUARD="${gstate}" fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "PROTECTED_PERSIST_FAILED"
			return 0
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
		;;
	inconsistent)
		local clash_rev=$((new_saved + 1))
		fss4_txn_write_mock_store "${FSS4_STORE_HASH}" "${clash_rev}" "${old_loaded_json}" "${cur_dns}" 1 0 "${cur_dns}" "${old_run}" || true
		local out_u="${work}/inc_unknown.json"
		fss4_txn_load_evidence "${work}/inc_ev" || true
		local inc_ev=""
		[ -f "${work}/inc_ev/evidence.json" ] && inc_ev="${work}/inc_ev/evidence.json"
		fss4_txn_unknown_receipt "${out_u}" "${rid}" "${inc_ev}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "unknown" "STORE_RECORD_MISMATCH"
		fss4_txn_persist_stage "${task_path}" "unknown" "true" "${out_u}" "${need_save}" "false" "true" || true
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${out_u}"
		return 0
		;;
	esac

	# Pre-load storeDigest re-verification: reject stale snapshot overwrite if background changed store during loading.
	if ! fss4_txn_load_evidence "${work}/preload_ev" || [ "${FSS4_STORE_HASH}" != "${expected_preload_hash}" ]; then
		fss4_txn_set_guard_and_verify "unknown" "${rid}" "BACKGROUND_STORE_CHANGED" "${work}/guard_pre.txt"
		local bg_g
		bg_g="$(cat "${work}/guard_pre.txt")"
		case "${bg_g}" in active) ;; *) bg_g="unknown" ;; esac
		local out_bg="${work}/bg_unknown.json" bg_ev=""
		[ -f "${work}/preload_ev/evidence.json" ] && bg_ev="${work}/preload_ev/evidence.json"
		fss4_txn_unknown_receipt "${out_bg}" "${rid}" "${bg_ev}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "${bg_g}" "STORE_CHANGED_DURING_LOAD"
		fss4_txn_persist_stage "${task_path}" "unknown" "true" "${out_bg}" "${need_save}" "false" "true" || true
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${out_bg}"
		return 0
	fi

	local new_run=$((old_run + 1)) new_loaded="${new_saved}" load_pre_hash="${FSS4_STORE_HASH}"

	# Simulated DNS executor reload + UDP/TCP/query verification and dns-runtime.json write+readback
	# MUST complete BEFORE advancing loadedRevision / loadedKv / runEpoch in store.json.
	case "${fault}" in
	hot_reload_fallback)
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "old_running" "${new_saved}" "${old_loaded_json}" "${old_run}" "restored" "unchanged" "restored" "apply" "HOT_RELOAD_FALLBACK" "reload" "${boot}" "${wan}" "hot_fallback" || \
		   ! fss4_txn_persist_stage "${task_path}" "old_running" "true" "${fault_out}" "${need_save}" "true" "true"; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "OLD_RUNNING_PERSIST_FAILED"
			return 0
		fi
		if ! rm -f "${txn}/inflight.json" 2>/dev/null || ! sync "${txn}" >/dev/null 2>&1; then
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "INFLIGHT_CLEAR_FAILED"
			return 0
		fi
		fss4_txn_compact_completed "${txn}" || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
		;;
	dns_udp_fail|dns_tcp_fail|dns_query_fail)
		local dns_fcode="DNS_UDP_VERIFY_FAILED" dns_cmode="udp_fail"
		if [ "${fault}" = "dns_tcp_fail" ]; then
			dns_fcode="DNS_TCP_VERIFY_FAILED"
			dns_cmode="tcp_fail"
		elif [ "${fault}" = "dns_query_fail" ]; then
			dns_fcode="DNS_QUERY_VERIFY_FAILED"
			dns_cmode="query_fail"
		fi
		fss4_txn_set_guard_and_verify "active" "${rid}" "${dns_fcode}" "${work}/guard_dns.txt"
		local dg
		dg="$(cat "${work}/guard_dns.txt")"
		[ "${dg}" = "active" ] || dg="unknown"
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "protected" "${new_saved}" "null" "${old_run}" "failed" "${dg}" "failed" "reconcile" "${dns_fcode}" "verify" "${boot}" "${wan}" "${dns_cmode}" || \
		   ! fss4_txn_persist_stage "${task_path}" "protected" "true" "${fault_out}" "${need_save}" "false" "true"; then
			FSS4_POST_UNKNOWN_GUARD="${dg}" fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "PROTECTED_PERSIST_FAILED"
			return 0
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
		;;
	verify_fail)
		fss4_txn_set_guard_and_verify "active" "${rid}" "LOAD_VERIFY_FAILED" "${work}/guard_v.txt"
		local gv
		gv="$(cat "${work}/guard_v.txt")"
		[ "${gv}" = "active" ] || gv="unknown"
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "protected" "${new_saved}" "null" "${old_run}" "unknown" "${gv}" "failed" "reconcile" "LOAD_VERIFY_FAILED" "verify" "${boot}" "${wan}" "verify_fail" || \
		   ! fss4_txn_persist_stage "${task_path}" "protected" "true" "${fault_out}" "${need_save}" "false" "true"; then
			FSS4_POST_UNKNOWN_GUARD="${gv}" fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "PROTECTED_PERSIST_FAILED"
			return 0
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
		;;
	dns_runtime_lost|readback_timeout)
		local u_code="DNS_RUNTIME_PROOF_MISSING"
		if [ "${fault}" = "readback_timeout" ]; then
			u_code="READBACK_TIMEOUT"
		else
			# Runtime proof file deliberately absent/unverified -> unknown + reconcile, store.json loadedRevision NOT advanced.
			rm -f "$(fss4_txn_dns_runtime_file)" 2>/dev/null || true
		fi
		fss4_txn_set_guard_and_verify "unknown" "${rid}" "${u_code}" "${work}/guard_rl.txt"
		local rl_ev=""
		[ -f "${work}/preload_ev/evidence.json" ] && rl_ev="${work}/preload_ev/evidence.json"
		fss4_txn_unknown_receipt "${fault_out}" "${rid}" "${rl_ev}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "unknown" "${u_code}" || true
		fss4_txn_persist_stage "${task_path}" "unknown" "true" "${fault_out}" "${need_save}" "false" "true" || true
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
		;;
	*)
		if ! fss4_txn_write_dns_runtime "${target_dns}" "${new_saved}" "${new_loaded}" "${new_run}" "${boot}" "${wan}" "${rid}" || \
		   ! fss4_txn_verify_dns_runtime "${target_dns}" "${new_loaded}" "${new_run}" "${boot}" "${wan}" "${rid}"; then
			fss4_txn_set_guard_and_verify "unknown" "${rid}" "DNS_RUNTIME_READBACK_FAILED" "${work}/guard_rr.txt"
			local rr_ev=""
			[ -f "${work}/preload_ev/evidence.json" ] && rr_ev="${work}/preload_ev/evidence.json"
			fss4_txn_unknown_receipt "${fault_out}" "${rid}" "${rr_ev}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "unknown" "DNS_RUNTIME_READBACK_FAILED" || true
			fss4_txn_persist_stage "${task_path}" "unknown" "true" "${fault_out}" "${need_save}" "false" "true" || true
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_txn_emit_receipt_file "${method}" "${fault_out}"
			return 0
		fi
		;;
	esac

	# Advance loadedRevision / loadedKv / runEpoch in store.json ONLY after all DNS verification and runtime readback succeed.
	if ! fss4_txn_write_mock_store "${load_pre_hash}" "${new_saved}" "${new_loaded}" "${target_dns}" 0 1 "${target_dns}" "${new_run}"; then
		fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${old_run}" "${boot}" "${wan}" "LOAD_STORE_WRITE_FAILED"
		return 0
	fi
	local expected_load_hash="${FSS4_EXPECT_STORE_HASH}"

	fss4_txn_hold_if_requested "load_written"

	# Post-write full normalized storeDigest readback comparison (catches non-DNS kv changes like ss_basic_mode).
	local rb_ok=1 rb_saved="${new_saved}" rb_run="${new_run}" rb_ev_file="${work}/final_rb_ev/evidence.json"
	if fss4_txn_load_evidence "${work}/final_rb_ev"; then
		if [ "${FSS4_STORE_HASH}" != "${expected_load_hash}" ]; then rb_ok=0; fi
		rb_saved="$("${FSS4_TXN_JQ}" -r '.savedRevision' "${rb_ev_file}")"
		rb_run="$("${FSS4_TXN_JQ}" -r '.epoch.runEpoch' "${rb_ev_file}")"
	else
		rb_ok=0
	fi

	if [ "${rb_ok}" = "1" ] && [ "${rb_saved}" = "${new_saved}" ] && \
	   fss4_txn_verify_dns_runtime "${target_dns}" "${new_loaded}" "${new_run}" "${boot}" "${wan}" "${rid}"; then
		if ! fss4_txn_build_receipt "${fault_out}" "${rid}" "loaded" "${new_saved}" "${new_loaded}" "${new_run}" "verified" "unchanged" "not_required" "none" "" "" "${boot}" "${wan}" "1" || \
		   ! fss4_txn_persist_stage "${task_path}" "loaded" "true" "${fault_out}" "${need_save}" "true" "true"; then
			# loaded task receipt NOT durably persisted: never report loaded and never exit 75 for reply fault.
			fss4_txn_set_guard_and_verify "unknown" "${rid}" "LOADED_RECORD_PERSIST_FAILED" "${work}/guard_lpf.txt"
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${new_run}" "${boot}" "${wan}" "LOADED_RECORD_PERSIST_FAILED"
			return 0
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_txn_compact_completed "${txn}" || true

		if [ "${fault}" = "reply" ]; then
			# Prove loaded receipt is durable on disk in a fresh read before simulating lost reply.
			local disk_rec="${work}/disk_loaded_check.json"
			if fss4_txn_read_task_receipt "${task_path}" "${rid}" "${disk_rec}" && \
			   "${FSS4_TXN_JQ}" -e '.state == "loaded" and .loadedRevision != null' "${disk_rec}" >/dev/null 2>&1; then
				exit 75
			fi
			fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${new_saved}" "${new_run}" "${boot}" "${wan}" "LOADED_PERSIST_VERIFY_FAILED"
			return 0
		fi
		fss4_txn_emit_receipt_file "${method}" "${fault_out}"
		return 0
	fi

	# Post-write readback mismatch or runtime proof contradiction: emit unknown + reconcile, never loaded.
	local post_code="LOAD_READBACK_DIGEST_MISMATCH"
	if [ "${rb_ok}" = "1" ]; then post_code="DNS_RUNTIME_READBACK_FAILED"; fi
	fss4_txn_set_guard_and_verify "active" "${rid}" "${post_code}" "${work}/guard_v.txt"
	local gv2
	gv2="$(cat "${work}/guard_v.txt")"
	[ "${gv2}" = "active" ] || gv2="unknown"
	local out_pv="${work}/pv_unknown.json"
	fss4_txn_unknown_receipt "${out_pv}" "${rid}" "${rb_ev_file}" "${rb_saved}" "${rb_run}" "${boot}" "${wan}" "${gv2}" "${post_code}" || return 1
	if ! fss4_txn_persist_stage "${task_path}" "unknown" "true" "${out_pv}" "${need_save}" "false" "true"; then
		FSS4_POST_UNKNOWN_GUARD="${gv2}" fss4_txn_fail_postbusiness "${method}" "${rid}" "${work}" "${task_path}" "${rb_saved}" "${rb_run}" "${boot}" "${wan}" "UNKNOWN_PERSIST_FAILED"
		return 0
	fi
	rm -f "${txn}/inflight.json" 2>/dev/null || true
	fss4_txn_emit_receipt_file "${method}" "${out_pv}"
	return 0
)

fss4_txn_read_inflight_request() {
	local txn="$1" v f
	if [ -f "${txn}/inflight.json" ] && [ ! -L "${txn}/inflight.json" ]; then
		v="$("${FSS4_TXN_JQ}" -r 'select(.requestId | type == "string") | .requestId' "${txn}/inflight.json" 2>/dev/null)"
		case "${v}" in
		""|*[!A-Za-z0-9._:-]*) ;;
		*) printf '%s\n' "${v}"; return 0 ;;
		esac
	fi
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] || continue
		v="$("${FSS4_TXN_JQ}" -r 'select((.terminal // false) != true and ((.receipt.state // "") | IN("accepted","prepared","saved","loading"))) | .requestId // empty' "${f}" 2>/dev/null | head -n 1)"
		case "${v}" in
		""|*[!A-Za-z0-9._:-]*) ;;
		*) printf '%s\n' "${v}"; return 0 ;;
		esac
	done
	printf '\n'
}

# Effective legacy lock file list (env FSS4_LEGACY_LOCK_FILES overrides; unset -> 3 default /var/lock files).
fss4_txn_legacy_lock_list() {
	if [ "${FSS4_LEGACY_LOCK_FILES+x}" = "x" ]; then
		printf '%s\n' "${FSS4_LEGACY_LOCK_FILES}"
	else
		printf '%s\n' "/var/lock/fancyss.lock /var/lock/koolss.lock /var/lock/node_subscribe.lock"
	fi
}

fss4_txn_legacy_busy() {
	local lf list
	[ "${FSS4_UNMANAGED_WRITER:-0}" = "1" ] && return 0
	list="$(fss4_txn_legacy_lock_list)"
	for lf in ${list}; do
		case "${lf}" in /*) ;; *) continue ;; esac
		[ -f "${lf}" ] && [ ! -L "${lf}" ] || continue
		if ( exec 8>>"${lf}" 2>/dev/null && ! "${FSS4_TXN_FLOCK}" -n 8 >/dev/null 2>&1 ); then
			return 0
		fi
	done
	return 1
}

fss4_txn_query() (
	umask 077
	local method="change.query"
	FSS4_TXN_JQ="$(fss4_pick_jq 2>/dev/null)" || { printf '%s\n' '{"v":1,"method":"change.query","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'; return 0; }
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""
		return 0
	fi
	FSS4_TXN_SHA="$(fss4_pick_sha256 2>/dev/null)" || { fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_TXN_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_TXN_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local work
	work="$(fss4_mktemp_dir "fss4-txn-q")" || {
		fss4_txn_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""
		return 0
	}
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	FSS4_TXN_WORK="${work}"
	export FSS4_TXN_WORK

	cat > "${work}/req.raw" 2>/dev/null || { fss4_txn_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	if ! fss4_txn_request_validate "${method}" "${work}"; then
		fss4_txn_emit_fault_file "${method}" "${work}/fault.json" "${FSS4_TXN_JQ}"
		return 0
	fi

	local rid txn req_hash idx tf
	rid="$("${FSS4_TXN_JQ}" -r '.requestId' "${work}/data.json")"
	txn="${FSS4_TXN_DIR:-}"
	if [ -z "${txn}" ]; then
		fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
		return 0
	fi
	if [ ! -e "${txn}" ]; then
		fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
		return 0
	fi
	if ! fss4_txn_check_dir_path "${txn}" "0"; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
		return 0
	fi
	for sub in requests tasks; do
		if [ -L "${txn}/${sub}" ] || [ -f "${txn}/${sub}" ]; then
			fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "${sub}" "repair" "0" "${rid}" "" ""
			return 0
		fi
		if [ ! -d "${txn}/${sub}" ]; then
			fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
			return 0
		fi
	done
	FSS4_TXN_ROOT="${txn}"
	export FSS4_TXN_ROOT

	local operator
	if ! operator="$(fss4_txn_get_operator)"; then
		fss4_txn_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "" "" ""
		return 0
	fi
	req_hash="$(fss4_txn_id_key "${rid}")"
	idx="${txn}/requests/${req_hash}.json"
	tf="${txn}/tasks/${req_hash}.json"

	if [ -L "${idx}" ] || [ -L "${tf}" ]; then
		fss4_txn_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "record" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if [ ! -f "${idx}" ] && [ ! -f "${tf}" ]; then
		fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
		return 0
	fi

	# Evicted task detail keeps only tombstone: explicit RECEIPT_UNAVAILABLE for query (after operator check).
	local owner=""
	if [ -f "${tf}" ] && [ ! -L "${tf}" ]; then
		owner="$("${FSS4_TXN_JQ}" -r '.operatorId // ""' "${tf}" 2>/dev/null)"
	elif [ -f "${idx}" ] && [ ! -L "${idx}" ]; then
		owner="$("${FSS4_TXN_JQ}" -r '.operatorId // ""' "${idx}" 2>/dev/null)"
	fi
	if [ "${owner}" != "${operator}" ]; then
		fss4_txn_emit_fault "${method}" "FORBIDDEN" "requestId" "query" "0" "${rid}" "" ""
		return 0
	fi
	if [ -f "${tf}" ] && [ ! -L "${tf}" ] && "${FSS4_TXN_JQ}" -e '(.tombstone // false) == true' "${tf}" >/dev/null 2>&1; then
		fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
		return 0
	fi

	local rec lookup_rc
	rec="$(fss4_txn_lookup_existing "${work}" "${rid}" "" "" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
	if fss4_txn_handle_lookup_result "${method}" "${lookup_rc}" "${rec}" "${rid}"; then
		return 0
	fi
	fss4_txn_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "null" "${rid}" "" ""
	return 0
)

fss4_txn_handle() {
	local method="${1:-change.preview}"
	case "${method}" in
	change.preview) fss4_txn_preview ;;
	change.confirm) fss4_txn_confirm ;;
	change.query) fss4_txn_query ;;
	input.stage|input.preflight|backup.preflight)
		if fss4_has_fn fss4_exec_handle; then
			fss4_exec_handle "${method}"
		else
			fss4_txn_emit_fault "${method}" "TOOL_UNAVAILABLE" "executor" "repair" "0" "" "" ""
		fi ;;
	*)
		printf '%s\n' '{"v":1,"method":"change.preview","kind":"error","data":{"code":"INVALID_REQUEST","path":"method","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}}'
		;;
	esac
}

if [ "${0##*/}" = "ss_fss4_txn.sh" ]; then
	fss4_txn_handle "${1:-change.preview}"
fi
