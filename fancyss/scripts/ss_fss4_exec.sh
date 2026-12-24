#!/bin/sh

# Fancyss Horizon 4.0 pluggable scope executor router and registry (Issue #107 PR 3).
# Router responsibilities: scope registration/dispatch, executor context assembly,
# post-execution storeDigest/revision/guard evidence cross-check and task stage persistence.
# Unified write lock, dedup, TTL, operator, plan storage and query live in ss_fss4_txn.sh.
# Executors operate ONLY on mock store / mock scope state files; real DBus/iptables/DNS/service/install disabled.
#
# Scope registration (administrative / setup-time, not a wire method):
#   . ss_fss4_exec.sh
#   fss4_exec_register <scope> <abs_module_script> <exec_func> [preview_func] [precheck_func]
#   CLI: sh ss_fss4_exec.sh register <scope> <abs_module_script> <exec_func> [preview_func] [precheck_func]
#
# Executor entry signature (run inside a child subshell with FSS4_EXEC_CTX_DIR set):
#   <exec_func> <plan_file> <task_file> <scope_state_file> <recovery_file> <fault_file> <out_dir>
#     Writes <out_dir>/receipt.json (exact 12-field Receipt) and <out_dir>/stages.json
#     (array of {"stage":"<step>","outcome":"intent|ok|readback|failed|compensated|unverified"}).
#     Must mutate mock store ONLY via fss4_exec_store_write_doc <expected_pre_store_hash> <new_store_json_file>
#     (atomic temp+0600+sync+rename+dir sync, pre-hash check, full storeDigest readback).
#     Writes no secrets to receipt/stages/stdout/stderr; credentials stay in 0600 restricted files.
#
# Preview hook signature (pure / read-only wrt business state):
#   <preview_func> <raw_request_file>        -> stdout v1 change.preview response or error envelope.
#   Optional non-secret sidecar JSON at $FSS4_PREVIEW_META_OUT for plan_rec binding fields.
# Precheck hook signature (inside write lock, before accepted task record; read-only on business store):
#   <precheck_func> <plan_file> <plan_rec_file> <recovery_file> <work_dir> <fault_out_file>
#     Returns 0 if allowed; returns 1 with fault data object written to <fault_out_file> (zero business writes).

FSS4_EXEC_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_EXEC_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_EXEC_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview || [ -z "${FSS4_EPOCH_VALID_JQ:-}" ]; then
	for fss4_exec_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_EXEC_SCRIPT_DIR}/ss_fss4_change.sh" \
		"./ss_fss4_change.sh" "fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_exec_cand}" ] && [ -f "${fss4_exec_cand}" ] && [ "${fss4_exec_cand##*/}" != "ss_fss4_exec.sh" ]; then
			. "${fss4_exec_cand}"
			break
		fi
	done
fi

fss4_exec_emit_fault() {
	local method="$1" code="$2" path="$3" retry="$4" writes="$5" rid="$6" exp="$7" obs="$8" jq_bin
	jq_bin="${FSS4_EXEC_JQ:-${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
	[ -n "${jq_bin}" ] && [ -x "${jq_bin}" ] || {
		printf '%s\n' '{"v":1,"method":"change.preview","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'
		return 0
	}
	"${jq_bin}" -cn --arg m "${method}" --arg code "${code}" --arg p "${path}" --arg retry "${retry}" \
		--arg w "${writes}" --arg rid "${rid}" --arg exp "${exp}" --arg obs "${obs}" '
		def sornull: if . == "" then null else . end;
		{v:1, method:$m, kind:"error",
		 data:{code:$code, path:$p, retry:$retry,
		       writes:(if $w == "null" then null else ($w | tonumber) end),
		       requestId:($rid | sornull), expected:($exp | sornull), observed:($obs | sornull)}}
	' 2>/dev/null
}

fss4_exec_emit_fault_file() {
	local method="$1" fault_file="$2" jq_bin="${FSS4_EXEC_JQ:-${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
	"${jq_bin}" -cn --arg m "${method}" --slurpfile f "${fault_file}" '
		($f[0]) as $e | {v:1, method:$m, kind:"error",
			data:{code:$e.code, path:$e.path, retry:$e.retry, writes:$e.writes,
			      requestId:$e.requestId, expected:$e.expected, observed:$e.observed}}
	' 2>/dev/null
}

fss4_exec_is_uint() {
	case "$1" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_exec_valid_scope_name() {
	local s="${1:-}"
	[ "${#s}" -ge 1 ] && [ "${#s}" -le 128 ] || return 1
	case "${s}" in
	.|..|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	return 0
}

fss4_exec_valid_func_name() {
	case "${1:-}" in
	"") return 1 ;;
	[A-Za-z_]*) ;;
	*) return 1 ;;
	esac
	case "$1" in
	*[!A-Za-z0-9_]*) return 1 ;;
	esac
	return 0
}

fss4_exec_backup_script_path() {
	local c
	for c in "${FSS4_BACKUP_SH:-}" "${FSS4_EXEC_SCRIPT_DIR}/ss_fss4_backup.sh" \
		"./ss_fss4_backup.sh" "fancyss/scripts/ss_fss4_backup.sh" "/koolshare/scripts/ss_fss4_backup.sh"; do
		if [ -n "${c}" ] && [ -f "${c}" ] && [ "${c##*/}" = "ss_fss4_backup.sh" ]; then
			printf '%s\n' "${c}"
			return 0
		fi
	done
	return 1
}

fss4_exec_ensure_backup() {
	if ! fss4_has_fn fss4_backup_inspect; then
		local bscript
		bscript="$(fss4_exec_backup_script_path)" || return 1
		. "${bscript}" || return 1
	fi
	fss4_has_fn fss4_backup_inspect
}

fss4_exec_ensure_subdir() {
	local d="$1" mode
	case "${d}" in /*) ;; *) return 1 ;; esac
	case "${d}" in *..*|*/./*) return 1 ;; esac
	if [ -L "${d}" ]; then return 1; fi
	if [ -e "${d}" ]; then
		[ -d "${d}" ] || return 1
		mode="$(fss4_stat_mode "${d}")" || return 1
		[ "${mode}" = "700" ] || return 1
		return 0
	fi
	# Parent must already exist and be a non-symlink directory (never mkdir -p over symlinks).
	local parent="${d%/*}"
	[ -d "${parent}" ] && [ ! -L "${parent}" ] || return 1
	mkdir "${d}" 2>/dev/null || return 1
	chmod 700 "${d}" 2>/dev/null || return 1
	mode="$(fss4_stat_mode "${d}")" || return 1
	[ "${mode}" = "700" ]
}

fss4_exec_registry_dir() {
	if [ -n "${FSS4_EXEC_REGISTRY_DIR:-}" ]; then
		printf '%s\n' "${FSS4_EXEC_REGISTRY_DIR}"
	elif [ -n "${FSS4_TXN_DIR:-}" ]; then
		printf '%s\n' "${FSS4_TXN_DIR}/executors"
	else
		return 1
	fi
}

fss4_exec_sha256_stdin_str() {
	local sha_bin="${FSS4_EXEC_SHA:-${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}}" out h
	out=$("${sha_bin}" 2>/dev/null) || return 1
	h=${out%%[[:space:]]*}
	[ "${#h}" -eq 64 ] || return 1
	printf '%s\n' "${h}"
}

fss4_exec_ensure_txn_helpers() {
	if fss4_has_fn fss4_txn_atomic_copy_json; then return 0; fi
	local c
	for c in "${FSS4_TXN_SH:-}" "${FSS4_EXEC_SCRIPT_DIR}/ss_fss4_txn.sh" \
		"./ss_fss4_txn.sh" "fancyss/scripts/ss_fss4_txn.sh" "/koolshare/scripts/ss_fss4_txn.sh"; do
		if [ -n "${c}" ] && [ -f "${c}" ] && [ "${c##*/}" = "ss_fss4_txn.sh" ]; then
			. "${c}"
			if fss4_has_fn fss4_txn_atomic_copy_json; then return 0; fi
		fi
	done
	return 1
}

# Register a plugin scope. Fails for dns.plan (native PR2 scope) and invalid paths/identifiers.
fss4_exec_register() {
	local scope="$1" script="$2" func="$3" pfunc="${4:-}" prefunc="${5:-}"
	[ "${scope}" != "dns.plan" ] || return 1
	fss4_exec_valid_scope_name "${scope}" || return 1
	case "${script}" in /*) ;; *) return 1 ;; esac
	case "${script}" in *..*) return 1 ;; esac
	[ -f "${script}" ] && [ ! -L "${script}" ] || return 1
	fss4_exec_ensure_txn_helpers || return 1
	if fss4_path_has_symlink "${script}" || fss4_txn_path_has_symlink "${script}"; then
		return 1
	fi
	fss4_exec_valid_func_name "${func}" || return 1
	if [ -n "${pfunc}" ]; then fss4_exec_valid_func_name "${pfunc}" || return 1; fi
	if [ -n "${prefunc}" ]; then fss4_exec_valid_func_name "${prefunc}" || return 1; fi

	local jq_bin="${FSS4_EXEC_JQ:-${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}}" sha_bin="${FSS4_EXEC_SHA:-${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}}"
	[ -n "${jq_bin}" ] && [ -n "${sha_bin}" ] || return 1
	FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local regdir key file tmp_work
	if [ -z "${FSS4_EXEC_REGISTRY_DIR:-}" ] && [ -n "${FSS4_TXN_DIR:-}" ] && [ ! -d "${FSS4_TXN_DIR}" ]; then
		fss4_txn_check_dir_path "${FSS4_TXN_DIR}" "1" && fss4_txn_init_dirs "${FSS4_TXN_DIR}" || return 1
	fi
	regdir="$(fss4_exec_registry_dir)" || return 1
	if [ -e "${regdir}" ]; then
		fss4_exec_ensure_subdir "${regdir}" || return 1
	else
		local parent="${regdir%/*}"
		[ -d "${parent}" ] && [ ! -L "${parent}" ] || return 1
		fss4_exec_ensure_subdir "${regdir}" || return 1
	fi
	key="$(printf '%s' "${scope}" | fss4_exec_sha256_stdin_str)" || return 1
	file="${regdir}/${key}.json"
	tmp_work="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-reg")" || return 1
	"${jq_bin}" -cn --arg sc "${scope}" --arg sp "${script}" --arg fn "${func}" --arg pf "${pfunc}" --arg prf "${prefunc}" \
		'{schema:1, kind:"fss4-exec-registration", scope:$sc, script:$sp, func:$fn,
		  previewFunc:(if $pf == "" then null else $pf end),
		  precheckFunc:(if $prf == "" then null else $prf end)}' > "${tmp_work}" 2>/dev/null || { rm -f "${tmp_work}"; return 1; }
	fss4_txn_atomic_copy_json "${file}" "${tmp_work}"
	local rc=$?
	rm -f "${tmp_work}" 2>/dev/null || true
	return "${rc}"
}

# Prints validated registry record JSON for plugin scopes (not dns.plan). rc 0 found, 1 not registered.
fss4_exec_resolve_registration() {
	local scope="$1"
	case "${scope}" in
	backup.restore|backup.clear)
		local bpath
		bpath="$(fss4_exec_backup_script_path)" || return 1
		"${FSS4_EXEC_JQ:-${FSS4_TXN_JQ:-$(fss4_pick_jq)}}" -cn --arg sc "${scope}" --arg sp "${bpath}" \
			'{schema:1, kind:"fss4-exec-registration", scope:$sc, script:$sp,
			  func:"fss4_backup_execute", previewFunc:"fss4_backup_preview", precheckFunc:"fss4_backup_precheck", builtin:"backup"}'
		return $?
		;;
	dns.plan) return 1 ;;
	esac
	fss4_exec_valid_scope_name "${scope}" || return 1
	local regdir key file jq_bin dup
	jq_bin="${FSS4_EXEC_JQ:-${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}}" || return 1
	regdir="$(fss4_exec_registry_dir)" || return 1
	key="$(printf '%s' "${scope}" | fss4_exec_sha256_stdin_str)" || return 1
	file="${regdir}/${key}.json"
	[ -f "${file}" ] && [ ! -L "${file}" ] || return 1
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${file}" 2>/dev/null)" || return 1
	[ "${dup}" = "false" ] || return 1
	local out_rec sp_chk
	out_rec="$("${jq_bin}" -c --arg sc "${scope}" '
		def is_fn: . == null or (type == "string" and test("^[A-Za-z_][A-Za-z0-9_]*$"));
		select(type == "object" and .schema == 1 and .scope == $sc and .kind == "fss4-exec-registration")
		| select(.script | type == "string" and startswith("/") and (contains("..") | not))
		| select(.func | type == "string" and test("^[A-Za-z_][A-Za-z0-9_]*$"))
		| select(.previewFunc | is_fn) | select(.precheckFunc | is_fn)
	' "${file}" 2>/dev/null)" || return 1
	[ -n "${out_rec}" ] || return 1
	sp_chk="$(printf '%s' "${out_rec}" | "${jq_bin}" -r '.script // ""' 2>/dev/null)"
	if [ -z "${sp_chk}" ] || fss4_path_has_symlink "${sp_chk}"; then return 1; fi
	printf '%s\n' "${out_rec}"
}

fss4_exec_is_plugin_registered() {
	fss4_exec_resolve_registration "$1" >/dev/null 2>&1
}

fss4_exec_is_registered() {
	[ "$1" = "dns.plan" ] && return 0
	fss4_exec_is_plugin_registered "$1"
}

fss4_exec_current_store_hash() {
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}" norm
	[ -n "${FSS4_MOCK_STORE_FILE:-}" ] && [ -f "${FSS4_MOCK_STORE_FILE}" ] || return 1
	norm="$("${jq_bin}" -cS "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" | fss4_sha256_stdin "${sha_bin}"
}

fss4_exec_hold_hook() {
	if fss4_has_fn fss4_txn_hold_if_requested; then
		fss4_txn_hold_if_requested "$1"
	fi
	return 0
}

# Router-owned atomic mock store write + full canonical storeDigest readback.
# Sets FSS4_EXPECT_STORE_HASH, FSS4_STORE_HASH, FSS4_STORE_RAW on success (NOT a subshell).
# Args: expected_pre_store_hash new_store_json_file
fss4_exec_store_write_doc() {
	local pre_hash="$1" new_file="$2" jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	local store_path="${FSS4_MOCK_STORE_FILE:-}" sdir cur_hash next_norm exp_hash tmp rb_dir rb_hash
	[ -n "${store_path}" ] && [ -f "${store_path}" ] && [ ! -L "${store_path}" ] || return 1
	[ -f "${new_file}" ] && [ ! -L "${new_file}" ] || return 1
	[ -n "${jq_bin}" ] && [ -n "${sha_bin}" ] || return 1

	local cur_norm
	cur_norm="$("${jq_bin}" -cS "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" "${store_path}" 2>/dev/null)" || return 1
	[ -n "${cur_norm}" ] || return 1
	cur_hash="$(printf '%s' "${cur_norm}" | fss4_sha256_stdin "${sha_bin}")" || return 1
	[ "${cur_hash}" = "${pre_hash}" ] || return 1
	next_norm="$("${jq_bin}" -cS "${FSS4_EPOCH_VALID_JQ}${FSS4_STORE_JQ}" "${new_file}" 2>/dev/null)" || return 1
	[ -n "${next_norm}" ] || return 1
	exp_hash="$(printf '%s' "${next_norm}" | fss4_sha256_stdin "${sha_bin}")" || return 1
	[ "${#exp_hash}" -eq 64 ] || return 1

	sdir="${store_path%/*}"
	[ -d "${sdir}" ] && [ ! -L "${sdir}" ] || return 1
	tmp="$(fss4_mktemp_file "${sdir}" ".fss4-store")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null || ! "${jq_bin}" -c '.' "${new_file}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${tmp}" >/dev/null 2>&1 || ! mv -f "${tmp}" "${store_path}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! sync "${sdir}" >/dev/null 2>&1; then
		return 1
	fi

	rb_dir="$(fss4_mktemp_dir "fss4-exrb")" || return 1
	chmod 700 "${rb_dir}" 2>/dev/null || true
	if fss4_txn_load_evidence "${rb_dir}"; then
		rb_hash="${FSS4_STORE_HASH}"
		[ "${rb_hash}" = "${exp_hash}" ] || { rm -rf "${rb_dir}"; return 1; }
		FSS4_EXPECT_STORE_HASH="${exp_hash}"
		FSS4_STORE_HASH="${exp_hash}"
		rm -rf "${rb_dir}" 2>/dev/null || true
		return 0
	fi
	rm -rf "${rb_dir}" 2>/dev/null || true
	return 1
}

fss4_exec_fixture_now_epoch() {
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ] && fss4_exec_is_uint "${FSS4_PREVIEW_NOW_EPOCH:-}"; then
		printf '%s\n' "${FSS4_PREVIEW_NOW_EPOCH}"
	else
		printf '\n'
	fi
}

# PR3 effective clock: fixture clock only under FSS4_TEST_MODE=1; real clock otherwise.
fss4_exec_now_epoch() {
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		fss4_exec_fixture_now_epoch
		return 0
	fi
	if [ "${FSS4_CLOCK_TRUSTED:-1}" = "0" ]; then
		printf '\n'
		return 0
	fi
	local n
	n="$(date +%s 2>/dev/null || true)"
	if fss4_exec_is_uint "${n}"; then printf '%s\n' "${n}"; else printf '\n'; fi
}

# Canonical JSON sha256 of one strict single JSON object file (no dup keys, sorted keys).
fss4_exec_canon_json_hash() {
	local file="$1" jq_bin="${FSS4_TXN_JQ:-${FSS4_EXEC_JQ:-$(fss4_pick_jq 2>/dev/null)}}" sha_bin="${FSS4_TXN_SHA:-${FSS4_EXEC_SHA:-$(fss4_pick_sha256 2>/dev/null)}}" norm dup
	[ -f "${file}" ] && [ ! -L "${file}" ] || return 1
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${file}" 2>/dev/null)" || return 1
	[ "${dup}" = "false" ] || return 1
	norm="$("${jq_bin}" -cS 'if type == "object" then . else empty end' "${file}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" | fss4_sha256_stdin "${sha_bin}"
}

# Extract raw scopeState object into canonical JSON file $1 (never writes wrapper).
# Unset FSS4_MOCK_SCOPE_STATE_FILE -> {}. Set file must be strict single JSON object (no duplicate keys).
fss4_exec_read_raw_scope_state() {
	local out="$1" f="${FSS4_MOCK_SCOPE_STATE_FILE:-}" jq_bin="${FSS4_TXN_JQ:-${FSS4_EXEC_JQ:-$(fss4_pick_jq 2>/dev/null)}}" norm dup
	if [ -z "${f}" ]; then
		printf '{}' > "${out}" 2>/dev/null || return 1
		chmod 600 "${out}" 2>/dev/null || true
		return 0
	fi
	case "${f}" in /*) ;; *) return 1 ;; esac
	case "${f}" in *..*|*//* ) return 1 ;; esac
	[ -f "${f}" ] && [ -r "${f}" ] && [ ! -L "${f}" ] || return 1
	if fss4_path_has_symlink "${f}"; then return 1; fi
	if fss4_has_fn fss4_txn_path_has_symlink && fss4_txn_path_has_symlink "${f}"; then return 1; fi
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${f}" 2>/dev/null)" || return 1
	[ "${dup}" = "false" ] || return 1
	norm="$("${jq_bin}" -s -cS '
		if length == 1 and (.[0] | type == "object") then
			(.[0] | if type == "object" and (.scopeState | type) == "object" and (
				((keys | index("store")) != null) or
				(((keys | index("schema")) != null) and ((keys | length) <= 3)) or
				((keys | length) == 1)
			) then .scopeState else . end) as $raw
			| select($raw | type == "object") | $raw
		else empty end
	' "${f}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" > "${out}" 2>/dev/null || return 1
	chmod 600 "${out}" 2>/dev/null || true
	[ -s "${out}" ]
}

# Canonical raw scopeState sha256 of any JSON file (strict single object; unwraps known wrapper for read only).
fss4_exec_scope_state_hash() {
	local file="$1" tmp d rc
	d="$(fss4_mktemp_dir "fss4-ssh")" || return 1
	chmod 700 "${d}" 2>/dev/null || true
	tmp="${d}/raw.json"
	if FSS4_MOCK_SCOPE_STATE_FILE="${file}" fss4_exec_read_raw_scope_state "${tmp}"; then
		fss4_exec_canon_json_hash "${tmp}"
		rc=$?
	else
		rc=1
	fi
	rm -rf "${d}" 2>/dev/null || true
	return "${rc}"
}

# Canonical raw scopeState sha256 of current FSS4_MOCK_SCOPE_STATE_FILE (or {} when unset).
fss4_exec_current_scope_state_hash() {
	local d tmp h rc
	if [ -z "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ] && [ -n "${FSS4_EXEC_CTX_DIR:-}" ]; then
		if [ -f "${FSS4_EXEC_CTX_DIR}/mock_scope_state.runtime.json" ] && [ ! -L "${FSS4_EXEC_CTX_DIR}/mock_scope_state.runtime.json" ]; then
			fss4_exec_canon_json_hash "${FSS4_EXEC_CTX_DIR}/mock_scope_state.runtime.json"
			return $?
		fi
		if [ -f "${FSS4_EXEC_CTX_DIR}/scope_state.json" ] && [ ! -L "${FSS4_EXEC_CTX_DIR}/scope_state.json" ]; then
			fss4_exec_canon_json_hash "${FSS4_EXEC_CTX_DIR}/scope_state.json"
			return $?
		fi
	fi
	d="$(fss4_mktemp_dir "fss4-csh")" || return 1
	chmod 700 "${d}" 2>/dev/null || true
	tmp="${d}/raw.json"
	if fss4_exec_read_raw_scope_state "${tmp}"; then
		h="$(fss4_exec_canon_json_hash "${tmp}")"
		rc=$?
	else
		h=""
		rc=1
	fi
	rm -rf "${d}" 2>/dev/null || true
	[ "${rc}" = "0" ] || return 1
	printf '%s\n' "${h}"
}

# Helper for plugins to write out_dir/evidence.json with canonical scopeStateDigest and storeDigest.
fss4_exec_write_evidence() {
	local out_dir="$1" ssh sth jq_bin tmp
	ssh="$(fss4_exec_current_scope_state_hash)" || return 1
	sth="$(fss4_exec_current_store_hash)" || return 1
	jq_bin="${FSS4_TXN_JQ:-${FSS4_EXEC_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
	[ -d "${out_dir}" ] && [ ! -L "${out_dir}" ] || return 1
	tmp="${out_dir}/evidence.next.json"
	"${jq_bin}" -cn --arg ss "${ssh}" --arg st "${sth}" \
		'{schema:1, scopeStateDigest:$ss, storeDigest:$st}' > "${tmp}" 2>/dev/null || return 1
	chmod 600 "${tmp}" 2>/dev/null || true
	mv -f "${tmp}" "${out_dir}/evidence.json" 2>/dev/null || return 1
	chmod 600 "${out_dir}/evidence.json" 2>/dev/null || true
	return 0
}

fss4_exec_store_diff_count() {
	local pre_full="$1" cur_full="$2" jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}"
	"${jq_bin}" -n --slurpfile a "${pre_full}" --slurpfile b "${cur_full}" '
		def nd($x; $y): (($x | keys) + ($y | keys) | unique) as $ks | [$ks[] | select($x[.] != $y[.])] | length;
		nd($a[0].kv // {}; $b[0].kv // {}) + nd($a[0].loadedKv // {}; $b[0].loadedKv // {})
	' 2>/dev/null
}

fss4_exec_bump_exec_counter() {
	local rid="$1" bw="$2" jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" exec_rec="${FSS4_TXN_ROOT}/executor.json"
	local prev_runs=0 prev_bw=0 next_f="${FSS4_TXN_WORK:-/tmp}/exec.plugin.next.json"
	if [ -e "${exec_rec}" ] || [ -L "${exec_rec}" ]; then
		[ -f "${exec_rec}" ] && [ ! -L "${exec_rec}" ] || return 1
		prev_runs="$("${jq_bin}" -r '(.runs // 0)' "${exec_rec}" 2>/dev/null)" || return 1
		prev_bw="$("${jq_bin}" -r '(.businessWrites // 0)' "${exec_rec}" 2>/dev/null)" || return 1
	fi
	fss4_exec_is_uint "${prev_runs}" && fss4_exec_is_uint "${prev_bw}" && fss4_exec_is_uint "${bw}" || return 1
	"${jq_bin}" -cn --arg rid "${rid}" --argjson r "$((prev_runs + 1))" --argjson b "$((prev_bw + bw))" \
		'{schema:1, runs:$r, businessWrites:$b, lastRequestId:$rid}' > "${next_f}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${exec_rec}" "${next_f}"
}

# Persist terminal plugin task state + redacted stepLog atomically.
# Args: task_file receipt_file stages_clean_file scope business_writes expected_store_hash
# Persist a non-terminal plugin checkpoint onto the REAL task journal (router-owned path).
# Args: stage_name receipt_file verified(0|1) expected_saved_store_hash(optional)
fss4_exec_checkpoint() {
	fss4_exec_ensure_txn_helpers >/dev/null 2>&1 || return 1
	local st="$1" rec="$2" ver="$3" esh="${4:-}" essh="${5:-}"
	local tf="${FSS4_EXEC_REAL_TASK_FILE:-}" jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	case "${st}" in ""|*[!A-Za-z0-9_.:-]*) return 1 ;; esac
	[ "${#st}" -le 64 ] || return 1
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	case "${ver}" in 1|true) ver=true ;; 0|false) ver=false ;; *) return 1 ;; esac
	case "${esh}" in *[!0-9a-f]*) return 1 ;; esac
	if [ -n "${esh}" ] && [ "${#esh}" -ne 64 ]; then return 1; fi
	case "${essh}" in *[!0-9a-f]*) return 1 ;; esac
	if [ -z "${essh}" ] && [ -n "${FSS4_EXPECT_SCOPE_STATE_HASH:-}" ]; then
		essh="${FSS4_EXPECT_SCOPE_STATE_HASH}"
	fi
	if [ -z "${essh}" ] && [ -n "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ]; then
		essh="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || essh=""
	fi
	if [ -n "${essh}" ] && [ "${#essh}" -ne 64 ]; then return 1; fi

	# Strict lexical path check: exactly <txn>/tasks/<64 lowercase hex>.json, no ../, no extra segments.
	[ -n "${tf}" ] && [ -n "${FSS4_TXN_ROOT}" ] || return 1
	case "${tf}" in *..*|*//*) return 1 ;; esac
	[ "${tf%/*}" = "${FSS4_TXN_ROOT}/tasks" ] || return 1
	local base="${tf##*/}" rh
	case "${base}" in *.json) ;; *) return 1 ;; esac
	rh="${base%.json}"
	if [ "${#rh}" -ne 64 ]; then return 1; fi
	case "${rh}" in *[!0-9a-f]*) return 1 ;; esac
	[ -f "${tf}" ] && [ ! -L "${tf}" ] || return 1
	[ -d "${FSS4_TXN_ROOT}/tasks" ] && [ ! -L "${FSS4_TXN_ROOT}/tasks" ] || return 1
	if fss4_path_has_symlink "${tf}"; then return 1; fi
	if fss4_has_fn fss4_txn_path_has_symlink && fss4_txn_path_has_symlink "${tf}"; then return 1; fi
	[ -f "${rec}" ] && [ ! -L "${rec}" ] || return 1

	# Cross-request binding: task on disk, context snapshot, and router current requestId must all match,
	# and task filename must equal sha256(requestId).json.
	local ctx_rid="" env_rid="${FSS4_EXEC_CURRENT_RID:-}" task_rid exp_rh
	if [ -n "${FSS4_EXEC_CTX_DIR:-}" ] && [ -f "${FSS4_EXEC_CTX_DIR}/task.json" ] && [ ! -L "${FSS4_EXEC_CTX_DIR}/task.json" ]; then
		ctx_rid="$("${jq_bin}" -r '.requestId // empty' "${FSS4_EXEC_CTX_DIR}/task.json" 2>/dev/null)" || ctx_rid=""
	fi
	task_rid="$("${jq_bin}" -r 'select(type == "object") | .requestId // empty' "${tf}" 2>/dev/null)" || return 1
	if [ -n "${ctx_rid}" ] && [ "${task_rid}" != "${ctx_rid}" ]; then return 1; fi
	if [ -n "${env_rid}" ] && [ "${task_rid}" != "${env_rid}" ]; then return 1; fi
	[ -n "${task_rid}" ] || return 1
	exp_rh="$(printf '%s' "${task_rid}" | fss4_sha256_stdin "${sha_bin}")" || return 1
	[ "${exp_rh}" = "${rh}" ] || return 1
	[ "$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${rec}" 2>/dev/null)" = "false" ] || return 1
	"${jq_bin}" -e --arg rid "${task_rid}" 'type == "object" and .requestId == $rid' "${rec}" >/dev/null 2>&1 || return 1

	# ONE atomic task file replacement writes stage and expected hashes together. Never touches store or guard.
	local next_dir="${FSS4_TXN_WORK:-${FSS4_TXN_ROOT}}" next
	[ -d "${next_dir}" ] || next_dir="${FSS4_TXN_ROOT}"
	next="${next_dir}/ckp.next.$$.json"
	"${jq_bin}" -c --slurpfile r "${rec}" --arg st "${st}" --argjson vb "${ver}" --arg esh "${esh}" --arg essh "${essh}" '
		.receipt = $r[0] | .stage = $st | .terminal = false | .verified = $vb | .runStarted = true
		| (if $esh != "" then .expectedSavedHash = $esh else . end)
		| (if $essh != "" then .expectedScopeStateHash = $essh else . end)
		| .stages = ((.stages // []) + [{seq: (((.stages // []) | length) + 1), stage: $st, receipt: $r[0]}])
	' "${tf}" > "${next}" 2>/dev/null || { rm -f "${next}" 2>/dev/null; return 1; }
	fss4_txn_atomic_copy_json "${tf}" "${next}"
	local rc=$?
	rm -f "${next}" 2>/dev/null || true
	return "${rc}"
}

fss4_exec_persist_plugin_final() {
	local task_file="$1" rec_file="$2" stages_file="$3" scope="$4" bw="$5" esh="$6" ssh="${7:-}" rep_rid="${8:-}"
	local next="${FSS4_TXN_WORK}/task.plugin.final.json"
	"${FSS4_TXN_JQ}" -c \
		--slurpfile r "${rec_file}" --slurpfile s "${stages_file}" \
		--arg sc "${scope}" --argjson bw "${bw}" --arg esh "${esh}" --arg ssh "${ssh}" --arg rrid "${rep_rid}" '
		.receipt = $r[0]
		| .stage = $r[0].state
		| .terminal = true
		| .businessWrites = $bw
		| .verified = ($r[0].state == "loaded")
		| .runStarted = true
		| .scope = $sc
		| .execAdapter = "plugin"
		| .retainSnapshot = (if ($r[0].state | IN("protected", "unknown")) then true else (.retainSnapshot // false) end)
		| (if $esh != "" then .expectedStoreHash = $esh else . end)
		| (if $ssh != "" then .expectedScopeStateHash = $ssh else . end)
		| (if $rrid != "" then .repairedRequestId = $rrid else . end)
		| .stepLog = ((.stepLog // []) + ($s[0] | map({stage: .stage, outcome: .outcome})))
		| .stages = ((.stages // []) + [{seq: (((.stages // []) | length) + 1), stage: $r[0].state, receipt: $r[0]}])
	' "${task_file}" > "${next}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${task_file}" "${next}"
}

# Query-time consistency check for terminal loaded plugin task. Returns 0 when contradicted, 1 when consistent.
fss4_exec_plugin_loaded_contradicts() {
	local task_file="$1" work="$2" sub="${work}/pl_contra_ev" jq_bin="${FSS4_TXN_JQ}"
	[ -f "${task_file}" ] || return 0
	# Loaded receipts must have only verified/unchanged/skipped component states and no active/unknown guard claim.
	"${jq_bin}" -e '[.receipt.components[]? | IN("verified","unchanged","skipped")] | all' "${task_file}" >/dev/null 2>&1 || return 0
	case "$("${jq_bin}" -r '.receipt.guardState // ""' "${task_file}" 2>/dev/null)" in unchanged|restored) ;; *) return 0 ;; esac
	if [ -f "${FSS4_TXN_ROOT}/guard.json" ] && [ ! -L "${FSS4_TXN_ROOT}/guard.json" ]; then
		local t_rid t_gst
		t_rid="$("${jq_bin}" -r '.requestId // ""' "${task_file}" 2>/dev/null)"
		t_gst="$("${jq_bin}" -r --arg rid "${t_rid}" 'select(type == "object" and .requestId == $rid) | .state // ""' "${FSS4_TXN_ROOT}/guard.json" 2>/dev/null)"
		case "${t_gst}" in active|unknown) return 0 ;; esac
	fi
	local r_saved r_loaded r_run r_boot r_wan r_esh r_ss
	r_saved="$("${jq_bin}" -r '.receipt.savedRevision' "${task_file}" 2>/dev/null)"
	r_loaded="$("${jq_bin}" -r '.receipt.loadedRevision | tostring' "${task_file}" 2>/dev/null)"
	r_run="$("${jq_bin}" -r '.receipt.runEpoch' "${task_file}" 2>/dev/null)"
	r_boot="$("${jq_bin}" -r '.receipt.bootId' "${task_file}" 2>/dev/null)"
	r_wan="$("${jq_bin}" -r '.receipt.wanEpoch' "${task_file}" 2>/dev/null)"
	r_esh="$("${jq_bin}" -r '.expectedStoreHash // ""' "${task_file}" 2>/dev/null)"
	r_ss="$("${jq_bin}" -r '.expectedScopeStateHash // ""' "${task_file}" 2>/dev/null)"
	if ! fss4_txn_load_evidence "${sub}"; then return 0; fi
	local ev="${sub}/evidence.json" ev_saved
	ev_saved="$("${jq_bin}" -r '.savedRevision' "${ev}")"
	fss4_txn_is_uint_str "${ev_saved}" && fss4_txn_is_uint_str "${r_saved}" || return 0
	if [ "${ev_saved}" -lt "${r_saved}" ]; then
		return 0
	fi
	if [ "${ev_saved}" -gt "${r_saved}" ]; then
		if fss4_has_fn fss4_txn_has_consistent_superseder && fss4_txn_has_consistent_superseder "${task_file}" "${ev}" "${FSS4_STORE_HASH}" "${r_saved}"; then
			return 1
		fi
		return 0
	fi
	[ "$("${jq_bin}" -r '.loadedRevision | tostring' "${ev}")" = "${r_loaded}" ] || return 0
	[ "${r_loaded}" != "null" ] || return 0
	[ "$("${jq_bin}" -r '.epoch.bootId' "${ev}")" = "${r_boot}" ] || return 0
	[ "$("${jq_bin}" -r '.epoch.wanEpoch' "${ev}")" = "${r_wan}" ] || return 0
	[ "$("${jq_bin}" -r '.epoch.runEpoch' "${ev}")" = "${r_run}" ] || return 0
	if [ -n "${r_esh}" ] && [ "${FSS4_STORE_HASH}" != "${r_esh}" ]; then return 0; fi
	if [ -n "${r_ss}" ]; then
		local cur_ss
		cur_ss="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || return 0
		[ "${cur_ss}" = "${r_ss}" ] || return 0
	fi
	return 1
}

# Read-only reconcile of stopped plugin task -> writes receipt file to $4.
# Args: task_file rid work out_receipt_file
fss4_exec_plugin_reconcile_stopped() {
	local task_file="$1" rid="$2" work="$3" out="$4" jq_bin="${FSS4_TXN_JQ}" sha_bin="${FSS4_TXN_SHA}"
	local sub="${work}/pl_rec_ev" stage saved_before loaded_before boot wan run guard_cur
	mkdir -p "${sub}" 2>/dev/null || return 1
	stage="$("${jq_bin}" -r '.stage // ""' "${task_file}" 2>/dev/null)"
	saved_before="$("${jq_bin}" -r '.savedBefore // .receipt.savedRevision' "${task_file}" 2>/dev/null)"
	loaded_before="$("${jq_bin}" -r '.loadedBefore | tostring' "${task_file}" 2>/dev/null)"
	boot="$("${jq_bin}" -r '.bootId // .receipt.bootId' "${task_file}" 2>/dev/null)"
	wan="$("${jq_bin}" -r '.wanEpoch // .receipt.wanEpoch' "${task_file}" 2>/dev/null)"
	run="$("${jq_bin}" -r '.runEpoch // .receipt.runEpoch' "${task_file}" 2>/dev/null)"
	guard_cur="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}")"
	case "${guard_cur}" in active|unknown) ;; *) guard_cur="unchanged" ;; esac

	local ev_file="" ev_saved="${saved_before}" ev_loaded="${loaded_before}" ev_run="${run}" ev_boot="${boot}" ev_wan="${wan}" esh
	if fss4_txn_load_evidence "${sub}"; then
		ev_file="${sub}/evidence.json"
		ev_saved="$("${jq_bin}" -r '.savedRevision' "${ev_file}")"
		ev_loaded="$("${jq_bin}" -r '.loadedRevision | tostring' "${ev_file}")"
		ev_run="$("${jq_bin}" -r '.epoch.runEpoch' "${ev_file}")"
		ev_boot="$("${jq_bin}" -r '.epoch.bootId' "${ev_file}")"
		ev_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${ev_file}")"
		esh="$("${jq_bin}" -r '.expectedSavedHash // ""' "${task_file}")"
		local essh="${essh:-}" essh_cur_ok=1 essh_now
		essh="$("${jq_bin}" -r '.expectedScopeStateHash // ""' "${task_file}")"
		if [ -n "${essh}" ]; then
			essh_now="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || essh_cur_ok=0
			[ "${essh_cur_ok}" = "1" ] && [ "${essh_now}" = "${essh}" ] || essh_cur_ok=0
		fi
		if [ "${stage}" = "loading" ] && { [ "${guard_cur}" = "active" ] || [ "${guard_cur}" = "unknown" ]; }; then
			local rec_st="unknown"
			[ "${guard_cur}" = "active" ] && rec_st="protected"
			"${jq_bin}" -cn --arg rid "${rid}" --arg st "${rec_st}" --argjson sv "${ev_saved}" --argjson rn "${ev_run}" \
				--arg g "${guard_cur}" --arg b "${ev_boot}" --argjson w "${ev_wan}" '
				{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:null, bootId:$b, wanEpoch:$w, runEpoch:$rn,
				 components:{config:"unknown"}, guardState:$g, rollback:"unavailable", nextAction:"reconcile",
				 failure:{code:"LOAD_INTERRUPTED_GUARDED", path:"loading"}}
			' > "${out}" 2>/dev/null
			return $?
		fi
		if { [ "${stage}" = "saved" ] || [ "${stage}" = "loading" ]; } && [ -n "${esh}" ] && [ "${FSS4_STORE_HASH}" = "${esh}" ] && [ "${ev_loaded}" = "${loaded_before}" ] && [ "${essh_cur_ok}" = "1" ]; then
			"${jq_bin}" -cn --arg rid "${rid}" --argjson sv "${ev_saved}" --argjson ld "${ev_loaded}" --argjson rn "${ev_run}" \
				--arg g "${guard_cur}" --arg b "${ev_boot}" --argjson w "${ev_wan}" '
				{requestId:$rid, state:"old_running", savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
				 components:{config:"pending", runtime:"unchanged"}, guardState:$g, rollback:"not_required", nextAction:"apply",
				 failure:{code:"LOAD_NOT_COMPLETED", path:"loading"}}
			' > "${out}" 2>/dev/null
			return $?
		fi
	fi

	local ug="${guard_cur}"
	case "${ug}" in active) ;; *) ug="unknown" ;; esac
	local code="RECONCILE_REQUIRED"
	[ -z "${ev_file}" ] && code="STORE_UNREADABLE"
	"${jq_bin}" -cn --arg rid "${rid}" --argjson sv "${ev_saved}" --argjson rn "${ev_run}" --arg b "${ev_boot}" --argjson w "${ev_wan}" \
		--arg g "${ug}" --arg fc "${code}" '
		{requestId:$rid, state:"unknown", savedRevision:$sv, loadedRevision:null, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		 components:{config:"unknown"}, guardState:$g, rollback:"unavailable", nextAction:"reconcile",
		 failure:{code:$fc, path:"task"}}
	' > "${out}" 2>/dev/null
}

# Persist verified PR3 preview artifacts. Order: preimage data -> recovery record -> latest ptr -> plan record last.
# Args: txn pr_out_file meta_file_or_empty
fss4_exec_persist_preview_artifacts() {
	local txn="$1" pr_out="$2" meta_file="${3:-}"
	local jq_bin="${FSS4_TXN_JQ}" sha_bin="${FSS4_TXN_SHA}" work="${FSS4_TXN_WORK}"
	local plan_id store_hash created_at wall_created saved_rev ss_digest spd_name spd_full
	plan_id="$("${jq_bin}" -r '.data.planId' "${pr_out}")"
	store_hash="${FSS4_STORE_HASH}"
	created_at="$(fss4_exec_now_epoch)"
	if [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ]; then
		wall_created="$(date +%s 2>/dev/null || true)"
		fss4_exec_is_uint "${wall_created}" || wall_created=""
	else
		wall_created=""
	fi
	[ -n "${meta_file}" ] && [ -f "${meta_file}" ] || { meta_file="${work}/empty_meta.json"; printf '{}\n' > "${meta_file}"; chmod 600 "${meta_file}" 2>/dev/null || true; }

	# Raw scopeState snapshot (strict single object, dup keys rejected, canonical raw JSON only).
	fss4_exec_read_raw_scope_state "${work}/scope_raw.json" || return 1
	ss_digest="$(fss4_exec_canon_json_hash "${work}/scope_raw.json")" || return 1
	spd_name="scope-preimage-${ss_digest}.json"
	spd_full="${txn}/recovery/${spd_name}"

	local store_sz budget
	store_sz="$(fss4_stat_size "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)" || store_sz=0
	fss4_exec_is_uint "${store_sz}" || store_sz=0
	budget="$("${jq_bin}" -r '.budgetBytes // 0' "${meta_file}" 2>/dev/null)"
	if ! fss4_exec_is_uint "${budget}" || [ "${budget}" = "0" ]; then
		budget=$((store_sz * 6 + 65536))
	fi

	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/preimage.full.json" 2>/dev/null || return 1
	pd_name="preimage-${store_hash}.json"
	pd_full="${txn}/recovery/${pd_name}"
	if ! fss4_txn_atomic_copy_json "${pd_full}" "${work}/preimage.full.json"; then
		return 1
	fi
	pd_digest="$(fss4_sha256_stdin "${sha_bin}" < "${pd_full}")" || return 1
	if ! fss4_txn_atomic_copy_json "${spd_full}" "${work}/scope_raw.json"; then
		return 1
	fi
	[ "$(fss4_exec_canon_json_hash "${spd_full}")" = "${ss_digest}" ] || return 1

	"${jq_bin}" -cn \
		--slurpfile p "${pr_out}" --slurpfile m "${meta_file}" \
		--arg sd "${store_hash}" --argjson created "${created_at:-null}" --argjson wall_created "${wall_created:-null}" --arg pd "${pd_name}" --arg pdig "${pd_digest}" \
		--arg ssd "${ss_digest}" --argjson bb "${budget}" --arg scope "$("${jq_bin}" -r '.data.scope[0]' "${pr_out}")" '
		($p[0].data) as $pl |
		{ schema:1, kind:"fss4-plan", planId:$pl.planId, inputDigest:$pl.inputDigest, storeDigest:$sd,
		  scopeStateDigest:$ssd, createdAtEpoch:$created, wallCreatedAtEpoch:$wall_created, scope:$scope, plan:$pl }
		+ ( $m[0] | {inputRecordKey, inputFileDigest, inputHandleHash, grantHash, clearMode, clearedInactiveRefs} | with_entries(select(.value != null)) )
	' > "${work}/pr3.plan_rec.json" 2>/dev/null || return 1

	"${jq_bin}" -cn \
		--slurpfile p "${pr_out}" --slurpfile ev "${work}/ev/evidence.json" \
		--arg sd "${store_hash}" --argjson created "${created_at:-null}" --arg pd "${pd_name}" --arg pdig "${pd_digest}" \
		--arg ssd "${ss_digest}" --arg spd "${spd_name}" --argjson bb "${budget}" '
		($p[0].data) as $pl | ($ev[0]) as $e |
		{
		  schema:1, kind:"fss4-preimage-recovery", verified:true,
		  planId:$pl.planId, snapshotId:$e.snapshotId, storeDigest:$sd,
		  savedRevision:$e.savedRevision, loadedRevision:$e.loadedRevision,
		  dnsBefore:$e.dnsBefore, loadedDnsBefore:$e.loadedDns,
		  bootId:$e.epoch.bootId, wanEpoch:$e.epoch.wanEpoch, runEpoch:$e.epoch.runEpoch,
		  resourceDigest:$e.epoch.resourceDigest, capabilityDigest:$e.epoch.capabilityDigest,
		  createdAtEpoch:$created, preimageDataFile:$pd, preimageDigest:$pdig, budgetBytes:$bb,
		  scopeStateDigest:$ssd, scopePreimageFile:$spd, scopePreimageDigest:$ssd,
		  scope:$pl.scope[0]
		}
	' > "${work}/pr3.recovery.json" 2>/dev/null || return 1

	saved_rev="$("${jq_bin}" -r '.savedRevision' "${work}/ev/evidence.json")"
	"${jq_bin}" -cn --arg pid "${plan_id}" --arg file "${plan_id}.json" --argjson sr "${saved_rev}" --argjson created "${created_at:-null}" \
		'{schema:1, planId:$pid, file:$file, savedRevision:$sr, verified:true, createdAtEpoch:$created}' \
		> "${work}/pr3.latest.json" 2>/dev/null || return 1

	fss4_txn_atomic_copy_json "${txn}/recovery/${plan_id}.json" "${work}/pr3.recovery.json" || return 1
	fss4_txn_atomic_copy_json "${txn}/recovery/latest.json" "${work}/pr3.latest.json" || return 1
	fss4_txn_atomic_copy_json "${txn}/plans/${plan_id}.json" "${work}/pr3.plan_rec.json" || return 1
	return 0
}

# change.preview routing for non-dns scopes (and direct dns.plan delegation when called standalone).
fss4_exec_preview() (
	umask 077
	local method="change.preview"
	local jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""
		return 0
	fi
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_EXEC_JQ="${jq_bin}"; FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"
	FSS4_EXEC_SHA="${sha_bin}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local work
	work="$(fss4_mktemp_dir "fss4-exec-p")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "preview" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM

	cat > "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }
	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="error"
	if [ "${dup}" != "false" ] || ! "${jq_bin}" -e -s 'length == 1 and (.[0] | type == "object")' "${work}/req.raw" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""
		return 0
	fi
	local env_err
	env_err="$("${jq_bin}" -r '
		if ((keys | sort) != ["data","kind","method","v"]) then "request"
		elif ((.v | type) != "number" or .v != 1) then "v"
		elif ((.method | type) != "string" or .method != "change.preview") then "method"
		elif ((.kind | type) != "string" or .kind != "request") then "kind"
		elif ((.data | type) != "object") then "data"
		else "ok" end
	' "${work}/req.raw" 2>/dev/null)" || env_err="request"
	if [ "${env_err}" != "ok" ]; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "${env_err}" "preview" "0" "" "" ""
		return 0
	fi

	if "${jq_bin}" -e '.data.scope == ["dns.plan"]' "${work}/req.raw" >/dev/null 2>&1; then
		fss4_change_preview < "${work}/req.raw"
		return 0
	fi

	local scope_type scope_len i
	scope_type="$("${jq_bin}" -r '.data.scope | type' "${work}/req.raw" 2>/dev/null)"
	if [ "${scope_type}" != "array" ]; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "scope" "preview" "0" "" "" ""
		return 0
	fi
	scope_len="$("${jq_bin}" -r '.data.scope | length' "${work}/req.raw")"
	if [ "${scope_len}" = "0" ]; then
		fss4_exec_emit_fault "${method}" "SCOPE_DENIED" "scope" "preview" "0" "" "" ""
		return 0
	fi
	i=0
	while [ "${i}" -lt "${scope_len}" ]; do
		local sc_i
		sc_i="$("${jq_bin}" -r --argjson idx "${i}" '.data.scope[$idx] | if type == "string" then . else "" end' "${work}/req.raw")"
		if ! fss4_exec_is_registered "${sc_i}"; then
			fss4_exec_emit_fault "${method}" "SCOPE_DENIED" "scope.${i}" "preview" "0" "" "" ""
			return 0
		fi
		i=$((i + 1))
	done
	if [ "${scope_len}" != "1" ]; then
		fss4_exec_emit_fault "${method}" "SCOPE_DENIED" "scope.1" "preview" "0" "" "" ""
		return 0
	fi

	local scope pfunc script
	scope="$("${jq_bin}" -r '.data.scope[0]' "${work}/req.raw")"
	if [ "${scope}" = "dns.plan" ]; then
		fss4_change_preview < "${work}/req.raw"
		return 0
	fi
	if ! fss4_exec_is_plugin_registered "${scope}"; then
		fss4_exec_emit_fault "${method}" "SCOPE_DENIED" "scope.0" "preview" "0" "" "" ""
		return 0
	fi

	local reg_file="${work}/reg.json"
	fss4_exec_resolve_registration "${scope}" > "${reg_file}" || { fss4_exec_emit_fault "${method}" "SCOPE_DENIED" "scope.0" "preview" "0" "" "" ""; return 0; }
	pfunc="$("${jq_bin}" -r '.previewFunc // ""' "${reg_file}")"
	script="$("${jq_bin}" -r '.script' "${reg_file}")"
	if [ -z "${pfunc}" ] || [ ! -f "${script}" ] || [ -L "${script}" ] || fss4_path_has_symlink "${script}"; then
		fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "previewFunc" "repair" "0" "" "" ""
		return 0
	fi

	if ! fss4_exec_read_raw_scope_state "${work}/scope_raw.check.json"; then
		fss4_exec_emit_fault "${method}" "CONFLICT" "scopeState" "preview" "0" "" "" ""
		return 0
	fi
	local meta_out="${FSS4_EXEC_PERSIST_META_OUT:-${work}/plugin_meta.json}"
	export FSS4_PREVIEW_META_OUT="${meta_out}"
	(
		. "${script}" 2>/dev/null || exit 1
		"${pfunc}" "${work}/req.raw"
	) > "${work}/pr.out" 2>/dev/null
	if ! "${jq_bin}" -e -s '
		length == 1 and (.[0] | type == "object") and .[0].v == 1 and .[0].method == "change.preview" and
		(.[0].kind == "response" or .[0].kind == "error")
	' "${work}/pr.out" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "previewOutput" "repair" "0" "" "" ""
		return 0
	fi
	if "${jq_bin}" -e '.kind == "response"' "${work}/pr.out" >/dev/null 2>&1; then
		local plan_keys_ok
		plan_keys_ok="$("${jq_bin}" -r --arg sc "${scope}" '
			def pk: ["baseRevision","epoch","op","scope","changes","planId","inputDigest","effects","untouched","snapshotId","expiresAt","ttlSec"];
			(.data | type == "object") and ((.data | keys | sort) == (pk | sort)) and
			(.data.scope == [$sc]) and (.data.planId | type == "string" and startswith("P") and length <= 128) and
			(.data.inputDigest | type == "string" and test("^[0-9a-f]{64}$"))
		' "${work}/pr.out")"
		if [ "${plan_keys_ok}" != "true" ]; then
			fss4_exec_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plan" "preview" "0" "" "" ""
			return 0
		fi
	fi
	cat "${work}/pr.out"
	return 0
)

# Synthesized unknown receipt for plugin failures (always valid against FSS4_TXN_RECEIPT_VALID_JQ).
fss4_exec_write_unknown_receipt() {
	local out="$1" rid="$2" saved="$3" run="$4" boot="$5" wan="$6" guard="$7" fcode="$8"
	case "${guard}" in active|unknown) ;; *) guard="unknown" ;; esac
	fss4_txn_is_uint_str "${saved}" || saved=0
	fss4_txn_is_uint_str "${run}" || run=0
	fss4_txn_is_uint_str "${wan}" || wan=0
	"${FSS4_TXN_JQ}" -cn --arg rid "${rid}" --argjson sv "${saved}" --argjson rn "${run}" --arg b "${boot}" \
		--argjson w "${wan}" --arg g "${guard}" --arg fc "${fcode}" '
		{requestId:$rid, state:"unknown", savedRevision:$sv, loadedRevision:null, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		 components:{config:"unknown"}, guardState:$g, rollback:"unavailable", nextAction:"reconcile",
		 failure:{code:$fc, path:"task"}}
	' > "${out}" 2>/dev/null && "${FSS4_TXN_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

# Run a verified PR3 plugin scope inside confirm's write lock.
# Args: plan_file plan_rec_file task_file
# Emits change.confirm response envelope (or exits whole outer confirm subshell with 75 on verified reply loss).
fss4_exec_run_confirmed() {
	local outer_rc=0 outer_rid
	outer_rid="$("${FSS4_TXN_JQ}" -r '.requestId // ""' "$3" 2>/dev/null)"
	(
		umask 077
		local plan_file="$1" plan_rec_file="$2" task_file="$3" jq_bin="${FSS4_TXN_JQ}" sha_bin="${FSS4_TXN_SHA}"
		local work_outer="${FSS4_TXN_WORK}"
		local rid="" scope="" planId="" ctx_dir="" out_dir=""
		local pre_store_hash="" pre_saved="" old_loaded_json="null" old_run="0" pre_boot="unknown" pre_wan="0" pre_scope_hash=""
		local committed=0 reply_lost=0
		local final_out="${work_outer}/plugin_final_receipt.json"
		local stages_clean="${work_outer}/plugin_stages_clean.json"

		if [ -f "${task_file}" ] && [ ! -L "${task_file}" ]; then
			rid="$("${jq_bin}" -r '.requestId // ""' "${task_file}" 2>/dev/null)"
			planId="$("${jq_bin}" -r '.planId // ""' "${task_file}" 2>/dev/null)"
			pre_saved="$("${jq_bin}" -r '.savedBefore // .receipt.savedRevision // 0' "${task_file}" 2>/dev/null)"
			old_loaded_json="$("${jq_bin}" -r '.loadedBefore | tostring' "${task_file}" 2>/dev/null)"
			old_run="$("${jq_bin}" -r '.runEpoch // .epoch.runEpoch // 0' "${task_file}" 2>/dev/null)"
			pre_boot="$("${jq_bin}" -r '.bootId // .epoch.bootId // "unknown"' "${task_file}" 2>/dev/null)"
			pre_wan="$("${jq_bin}" -r '.wanEpoch // .epoch.wanEpoch // 0' "${task_file}" 2>/dev/null)"
		fi
		fss4_txn_is_uint_str "${pre_saved}" || pre_saved=0
		fss4_txn_is_uint_str "${old_run}" || old_run=0
		case "${old_loaded_json}" in null) ;; *) fss4_txn_is_uint_str "${old_loaded_json}" || old_loaded_json="null" ;; esac
		fss4_txn_is_uint_str "${pre_wan}" || pre_wan=0

		# Build a valid 12-field receipt into $1. Never touches store or guard.
		exec_build_simple_receipt() {
			local out="$1" st="$2" sv="$3" ld="$4" rn="$5" comp="$6" guard="$7" rb="$8" nx="$9" fc="${10}" fp="${11}"
			fss4_txn_is_uint_str "${sv}" || sv=0
			fss4_txn_is_uint_str "${rn}" || rn=0
			fss4_txn_is_uint_str "${pre_wan}" || pre_wan=0
			case "${ld}" in null) ;; *) fss4_txn_is_uint_str "${ld}" || ld=null ;; esac
			case "${fc}" in *[!A-Z0-9_]*) fc="EXECUTOR_ABORTED" ;; esac
			[ -n "${fc}" ] || fc="EXECUTOR_ABORTED"
			case "${fp}" in *[!A-Za-z0-9_.:-]*|"") fp="executor" ;; esac
			"${jq_bin}" -cn --arg rid "${rid}" --arg st "${st}" --argjson sv "${sv}" --argjson ld "${ld}" --argjson rn "${rn}" \
				--arg comp "${comp}" --arg g "${guard}" --arg rb "${rb}" --arg nx "${nx}" --arg fc "${fc}" --arg fp "${fp}" \
				--arg b "${pre_boot}" --argjson w "${pre_wan}" '
				{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
				 components:($comp | fromjson), guardState:$g, rollback:$rb, nextAction:$nx,
				 failure:(if $fc == "NONE" then null else {code:$fc, path:$fp} end)}
			' > "${out}" 2>/dev/null || return 1
			"${jq_bin}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
		}

		# Clean any staged input payload after side effects (consumes handle once). Never touches store/guard.
		consume_staged_input() {
			local input_rec_key input_payload_path rec_in cons_tmp
			input_rec_key="$("${jq_bin}" -r '.inputRecordKey // ""' "${plan_rec_file}" 2>/dev/null)"
			case "${input_rec_key}" in ""|*[!0-9a-f]*) return 0 ;; esac
			[ "${#input_rec_key}" -eq 64 ] || return 1
			input_payload_path="${FSS4_TXN_ROOT}/inputs/${input_rec_key}.data"
			rec_in="${FSS4_TXN_ROOT}/inputs/${input_rec_key}.json"
			if [ -f "${rec_in}" ] && [ ! -L "${rec_in}" ]; then
				cons_tmp="${work_outer}/input.consumed.json"
				if "${jq_bin}" -c --arg rid "${rid}" '.consumedBy = $rid' "${rec_in}" > "${cons_tmp}" 2>/dev/null && \
				   fss4_txn_atomic_copy_json "${rec_in}" "${cons_tmp}" >/dev/null 2>&1; then
					rm -f "${input_payload_path}" >/dev/null 2>&1 || return 1
					sync "${FSS4_TXN_ROOT}/inputs" >/dev/null 2>&1 || true
					[ ! -e "${input_payload_path}" ] || return 1
					return 0
				fi
			fi
			return 1
		}

		# Commit terminal task record and clear inflight. Writes final receipt to ${final_out}; never emits stdout.
		# Args: final_state_hint bw_record esh_for_loaded ssh_for_loaded repaired_rid(optional)
		commit_terminal() {
			local want_state="$1" bw="$2" esh="$3" ssh="$4" rep_rid="${5:-}"
			local persist_ok=1 final_st gs_tmp
			# stages_clean already prepared by caller or reset to [] if missing
			[ -f "${stages_clean}" ] || printf '[]\n' > "${stages_clean}"
			# Copy desired receipt to stable outer work file
			cp "${final_out}" "${work_outer}/final_copy.json" >/dev/null 2>&1 || true
			fss4_exec_persist_plugin_final "${task_file}" "${final_out}" "${stages_clean}" "${scope}" "${bw}" "${esh}" "${ssh}" "${rep_rid}" >/dev/null 2>&1 || persist_ok=0
			if [ "${persist_ok}" != "1" ]; then
				# Never persist loaded claim when task journal write failed.
				fss4_txn_set_guard_and_verify "unknown" "${rid}" "FINAL_TASK_PERSIST_FAILED" "${work_outer}/gs_fp.txt" >/dev/null 2>&1 || true
				fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${pre_saved}" "${old_run}" "${pre_boot}" "${pre_wan}" "unknown" "FINAL_TASK_PERSIST_FAILED" >/dev/null 2>&1 || true
				fss4_exec_persist_plugin_final "${task_file}" "${final_out}" "${stages_clean}" "${scope}" "${bw}" "" "" "" >/dev/null 2>&1 || true
			fi
			rm -f "${FSS4_TXN_ROOT}/inflight.json" >/dev/null 2>&1 || true
			sync "${FSS4_TXN_ROOT}" >/dev/null 2>&1 || true
			committed=1
			final_st="$("${jq_bin}" -r '.state // "unknown"' "${final_out}" 2>/dev/null)" || final_st="unknown"
			case "${final_st}" in
			loaded|saved_only|old_running|failed)
				fss4_txn_compact_completed "${FSS4_TXN_ROOT}" >/dev/null 2>&1 || true
				;;
			esac
			if [ "${final_st}" = "loaded" ]; then
				if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_FAULT:-}" = "reply" ]; then
					local disk_check="${work_outer}/disk_loaded_check.json"
					if fss4_txn_read_task_receipt "${task_file}" "${rid}" "${disk_check}" >/dev/null 2>&1 && \
					   "${jq_bin}" -e '.state == "loaded" and .loadedRevision != null' "${disk_check}" >/dev/null 2>&1; then
						reply_lost=1
					fi
				fi
			fi
			return 0
		}

		# Emergency fallback for any uncommitted early exit (including unexpected subshell exit codes).
		# Writes ${final_out}, persists failed (zero write) or unknown (side effect/unreadable), clears inflight.
		emergency_fallback() {
			local code="$1" path="$2" evd="${work_outer}/ab_ev" ev_ok=0 sv_now="${pre_saved}" rn_now="${old_run}" st_hash="" bw_cur=0
			if fss4_txn_load_evidence "${evd}" >/dev/null 2>&1; then
				ev_ok=1
				sv_now="$("${jq_bin}" -r '.savedRevision' "${evd}/evidence.json" 2>/dev/null)" || sv_now="${pre_saved}"
				rn_now="$("${jq_bin}" -r '.epoch.runEpoch' "${evd}/evidence.json" 2>/dev/null)" || rn_now="${old_run}"
				st_hash="${FSS4_STORE_HASH}"
			fi
			local ss_now="" ss_same=1
			if [ -n "${pre_scope_hash}" ]; then
				ss_now="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || ss_now=""
				[ -n "${ss_now}" ] && [ "${ss_now}" = "${pre_scope_hash}" ] || ss_same=0
			fi
			local store_same=0
			if [ "${ev_ok}" = "1" ] && [ "${sv_now}" = "${pre_saved}" ]; then
				if [ -z "${pre_store_hash}" ] || [ "${st_hash}" = "${pre_store_hash}" ]; then store_same=1; fi
			fi
			printf '[]\n' > "${stages_clean}" 2>/dev/null || true
			scope="${scope:-executor}"
			local dg_ab
			dg_ab="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}" 2>/dev/null || printf 'unknown')"
			if [ "${store_same}" = "1" ] && [ "${ss_same}" = "1" ] && [ "${dg_ab}" = "unchanged" ]; then
				# Zero tracked write: terminal failed with businessWrites=0 (does not consume plan or block writes).
				exec_build_simple_receipt "${final_out}" "failed" "${pre_saved}" "${old_loaded_json}" "${old_run}" \
					'{"config":"unchanged"}' "unchanged" "not_required" "preview" "${code}" "${path}" >/dev/null 2>&1 || \
				fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${pre_saved}" "${old_run}" "${pre_boot}" "${pre_wan}" "unknown" "EXECUTOR_ABORTED" >/dev/null 2>&1 || true
				if ! fss4_exec_persist_plugin_final "${task_file}" "${final_out}" "${stages_clean}" "${scope}" 0 "" "" >/dev/null 2>&1; then
					fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${pre_saved}" "${old_run}" "${pre_boot}" "${pre_wan}" "unknown" "DURABILITY_FAILED" >/dev/null 2>&1 || true
					fss4_exec_persist_plugin_final "${task_file}" "${final_out}" "${stages_clean}" "${scope}" 0 "" "" >/dev/null 2>&1 || true
				fi
			else
				fss4_txn_set_guard_and_verify "active" "${rid}" "${code}" "${work_outer}/ab_guard.flag" >/dev/null 2>&1 || true
				local gs="unknown"
				gs="$(cat "${work_outer}/ab_guard.flag" 2>/dev/null)" || gs="unknown"
				case "${gs}" in active) ;; *) gs="unknown" ;; esac
				fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${sv_now}" "${rn_now}" "${pre_boot}" "${pre_wan}" "${gs}" "EXECUTOR_ABORTED" >/dev/null 2>&1 || true
				consume_staged_input >/dev/null 2>&1 || true
				fss4_exec_bump_exec_counter "${rid}" 1 >/dev/null 2>&1 || true
				fss4_exec_persist_plugin_final "${task_file}" "${final_out}" "${stages_clean}" "${scope}" 1 "" "" >/dev/null 2>&1 || true
			fi
			rm -f "${FSS4_TXN_ROOT}/inflight.json" >/dev/null 2>&1 || true
			sync "${FSS4_TXN_ROOT}" >/dev/null 2>&1 || true
			committed=1
			return 0
		}

		inner_exit_trap() {
			local rc=$?
			trap - EXIT HUP INT TERM
			if [ "${committed}" != "1" ]; then
				emergency_fallback "EXECUTOR_ABORTED" "executor" >/dev/null 2>&1 || true
			fi
			[ -n "${ctx_dir}" ] && rm -rf "${ctx_dir}" >/dev/null 2>&1 || true
			if [ "${reply_lost}" = "1" ]; then
				exit 75
			fi
			if [ -f "${final_out}" ] && [ -s "${final_out}" ]; then
				fss4_txn_emit_receipt_file "change.confirm" "${final_out}" 2>/dev/null || fss4_txn_emit_fault "change.confirm" "DURABILITY_UNAVAILABLE" "executor" "repair" "0" "${rid}" "" "" || true
			else
				fss4_txn_emit_fault "change.confirm" "DURABILITY_UNAVAILABLE" "executor" "repair" "0" "${rid}" "" "" || true
			fi
			exit 0
		}
		trap inner_exit_trap EXIT
		trap 'exit 1' HUP INT TERM

		# Early store evidence capture (before any context dir requirement).
		if fss4_txn_load_evidence "${work_outer}/pre_ev" >/dev/null 2>&1; then
			pre_store_hash="${FSS4_STORE_HASH}"
			pre_saved="$("${jq_bin}" -r '.savedRevision' "${work_outer}/pre_ev/evidence.json")"
			old_loaded_json="$("${jq_bin}" -r '.loadedRevision | tostring' "${work_outer}/pre_ev/evidence.json")"
			old_run="$("${jq_bin}" -r '.epoch.runEpoch' "${work_outer}/pre_ev/evidence.json")"
			pre_boot="$("${jq_bin}" -r '.epoch.bootId' "${work_outer}/pre_ev/evidence.json")"
			pre_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${work_outer}/pre_ev/evidence.json")"
		fi

		scope="$("${jq_bin}" -r '.scope[0] // ""' "${plan_file}" 2>/dev/null)" || scope=""
		if [ -z "${rid}" ] || [ -z "${scope}" ]; then
			emergency_fallback "INVALID_TASK_CONTEXT" "task" >/dev/null 2>&1
			exit 0
		fi

		local exec_root="${FSS4_TXN_ROOT}/exec-work"
		if ! fss4_exec_ensure_subdir "${exec_root}"; then
			emergency_fallback "EXECUTOR_SETUP_FAILED" "execWork" >/dev/null 2>&1
			exit 0
		fi
		ctx_dir="$(fss4_mktemp_dir "ctx" "${exec_root}")" || ctx_dir=""
		if [ -z "${ctx_dir}" ]; then
			emergency_fallback "EXECUTOR_SETUP_FAILED" "execWork" >/dev/null 2>&1
			exit 0
		fi
		chmod 700 "${ctx_dir}" 2>/dev/null || true
		out_dir="${ctx_dir}/out"
		if ! { mkdir "${out_dir}" 2>/dev/null && chmod 700 "${out_dir}" 2>/dev/null; }; then
			emergency_fallback "EXECUTOR_SETUP_FAILED" "outDir" >/dev/null 2>&1
			exit 0
		fi

		# Context snapshots (all private 0600 files in 0700 ctx).
		local ctx_ok=1
		cp "${plan_file}" "${ctx_dir}/plan.json" 2>/dev/null || ctx_ok=0
		cp "${task_file}" "${ctx_dir}/task.json" 2>/dev/null || ctx_ok=0
		cp "${FSS4_TXN_ROOT}/recovery/${planId}.json" "${ctx_dir}/recovery.json" 2>/dev/null || ctx_ok=0
		[ -n "${pre_store_hash}" ] || ctx_ok=0
		if [ "${ctx_ok}" = "1" ]; then
			"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${ctx_dir}/pre_store_full.json" 2>/dev/null || ctx_ok=0
		fi
		if [ "${ctx_ok}" = "0" ] || ! fss4_exec_read_raw_scope_state "${ctx_dir}/scope_state.json"; then
			emergency_fallback "CONTEXT_INVALID" "context" >/dev/null 2>&1
			exit 0
		fi
		chmod 600 "${ctx_dir}/plan.json" "${ctx_dir}/task.json" "${ctx_dir}/recovery.json" "${ctx_dir}/pre_store_full.json" "${ctx_dir}/scope_state.json" 2>/dev/null || true
		pre_scope_hash="$( ( export FSS4_EXEC_CTX_DIR="${ctx_dir}"; fss4_exec_current_scope_state_hash ) )" 2>/dev/null || pre_scope_hash=""

		local input_rec_key input_payload_path="" pd_name preimage_abs="" input_file_digest cur_ss_digest_for_ctx ctx_ih_hash="" ctx_gh_hash=""
		input_rec_key="$("${jq_bin}" -r '.inputRecordKey // ""' "${plan_rec_file}")"
		ctx_ih_hash="$("${jq_bin}" -r '.inputHandleHash // ""' "${plan_rec_file}")"
		ctx_gh_hash="$("${jq_bin}" -r '.grantHash // ""' "${plan_rec_file}")"
		case "${input_rec_key}" in
		"") input_payload_path="" ;;
		*[!0-9a-f]*) input_payload_path="" ;;
		*) [ "${#input_rec_key}" -eq 64 ] && input_payload_path="${FSS4_TXN_ROOT}/inputs/${input_rec_key}.data" ;;
		esac
		pd_name="$("${jq_bin}" -r '.preimageDataFile // ""' "${ctx_dir}/recovery.json")"
		case "${pd_name}" in preimage-*.json) case "${pd_name}" in */*|*..*) ;; *) preimage_abs="${FSS4_TXN_ROOT}/recovery/${pd_name}" ;; esac ;; esac
		input_file_digest="$("${jq_bin}" -r '.inputFileDigest // ""' "${plan_rec_file}")"
		cur_ss_digest_for_ctx="${pre_scope_hash}"

		if ! "${jq_bin}" -cn --arg hk "${input_rec_key}" --arg fd "${input_file_digest}" --arg ip "${input_payload_path}" \
			--arg pf "${preimage_abs}" --arg sc "${scope}" --arg rid "${rid}" --arg ssd "${cur_ss_digest_for_ctx}" \
			--arg ihh "${ctx_ih_hash}" --arg ghh "${ctx_gh_hash}" \
			'{schema:1, requestId:$rid, scope:$sc, inputRecordKey:(if $hk == "" then null else $hk end),
			  inputFileDigest:(if $fd == "" then null else $fd end),
			  inputHandleHash:(if $ihh == "" then null else $ihh end),
			  grantHash:(if $ghh == "" then null else $ghh end),
			  inputPayloadFile:(if $ip == "" then null else $ip end),
			  preimageFile:(if $pf == "" then null else $pf end), scopeStateDigest:$ssd}' > "${ctx_dir}/context.json" 2>/dev/null; then
			emergency_fallback "CONTEXT_INVALID" "context" >/dev/null 2>&1
			exit 0
		fi
		chmod 600 "${ctx_dir}/context.json"

		# Controlled fault fixture (test mode only).
		if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
			"${jq_bin}" -cn --arg f "${FSS4_FAULT:-}" '{fault:$f}' > "${ctx_dir}/fault.base.json" 2>/dev/null
			if [ -n "${FSS4_FAULT_SPEC:-}" ] && printf '%s' "${FSS4_FAULT_SPEC}" | "${jq_bin}" -e 'type == "object"' >/dev/null 2>&1; then
				printf '%s' "${FSS4_FAULT_SPEC}" | "${jq_bin}" -c --slurpfile b "${ctx_dir}/fault.base.json" '($b[0] + .)' > "${ctx_dir}/faults.json" 2>/dev/null || printf '{"fault":""}\n' > "${ctx_dir}/faults.json"
			else
				cp "${ctx_dir}/fault.base.json" "${ctx_dir}/faults.json" 2>/dev/null
			fi
		else
			printf '{}\n' > "${ctx_dir}/faults.json"
		fi
		chmod 600 "${ctx_dir}/faults.json" 2>/dev/null || true

		# Load plugin registration and script; all failures go through emergency_fallback (never leave task/inflight).
		local reg_json="${ctx_dir}/reg.json" script="" exec_fn=""
		if ! fss4_exec_resolve_registration "${scope}" > "${reg_json}" 2>/dev/null; then
			emergency_fallback "SCOPE_DENIED" "scope" >/dev/null 2>&1
			exit 0
		fi
		script="$("${jq_bin}" -r '.script // ""' "${reg_json}")"
		exec_fn="$("${jq_bin}" -r '.func // ""' "${reg_json}")"
		if [ -z "${script}" ] || ! [ -f "${script}" ] || [ -L "${script}" ] || fss4_path_has_symlink "${script}"; then
			emergency_fallback "EXECUTOR_UNAVAILABLE" "script" >/dev/null 2>&1
			exit 0
		fi

		local child_rc=0
		(
			. "${script}" 2>/dev/null || exit 90
			fss4_has_fn "${exec_fn}" || exit 90
			export FSS4_EXEC_CTX_DIR="${ctx_dir}"
			export FSS4_EXEC_REAL_TASK_FILE="${task_file}"
			export FSS4_EXEC_CURRENT_RID="${rid}"
			"${exec_fn}" "${ctx_dir}/plan.json" "${ctx_dir}/task.json" "${ctx_dir}/scope_state.json" \
				"${ctx_dir}/recovery.json" "${ctx_dir}/faults.json" "${out_dir}"
		) 9>&- >/dev/null 2>"${ctx_dir}/executor.stderr" || child_rc=$?

		# Post-run store and raw scopeState disk readback.
		local rec_file="${out_dir}/receipt.json" stages_file="${out_dir}/stages.json" ev_file_post="${ctx_dir}/ev_post/evidence.json"
		local post_ok=1 post_saved="${pre_saved}" post_loaded="${old_loaded_json}" post_run="${old_run}" post_hash="" post_scope_hash=""
		if fss4_txn_load_evidence "${ctx_dir}/ev_post" >/dev/null 2>&1; then
			post_hash="${FSS4_STORE_HASH}"
			post_saved="$("${jq_bin}" -r '.savedRevision' "${ev_file_post}")"
			post_loaded="$("${jq_bin}" -r '.loadedRevision | tostring' "${ev_file_post}")"
			post_run="$("${jq_bin}" -r '.epoch.runEpoch' "${ev_file_post}")"
		else
			post_ok=0
		fi
		post_scope_hash="$( ( export FSS4_EXEC_CTX_DIR="${ctx_dir}"; fss4_exec_current_scope_state_hash ) )" 2>/dev/null || post_scope_hash=""

		local cur_full="${ctx_dir}/cur_store_full.json" bw=0 bw_record=0
		if [ "${post_ok}" = "1" ]; then
			"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${cur_full}" 2>/dev/null || true
			bw="$(fss4_exec_store_diff_count "${ctx_dir}/pre_store_full.json" "${cur_full}" 2>/dev/null)" || bw=0
		fi
		fss4_exec_is_uint "${bw}" || bw=0
		if [ "${bw}" = "0" ] && [ "${post_saved}" != "${pre_saved}" ]; then bw_record=1; else bw_record="${bw}"; fi

		# evidence.json: required, single JSON object without duplicate keys, scopeStateDigest matches live readback.
		local ev_file_out="${out_dir}/evidence.json" ev_ok=0 ev_ssd="" ev_std=""
		if [ -f "${ev_file_out}" ] && [ ! -L "${ev_file_out}" ] && \
		   [ "$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${ev_file_out}" 2>/dev/null)" = "false" ] && \
		   "${jq_bin}" -s -e 'length == 1 and (.[0] | type == "object") and (.[0].scopeStateDigest | type == "string" and test("^[0-9a-f]{64}$"))' "${ev_file_out}" >/dev/null 2>&1; then
			ev_ssd="$("${jq_bin}" -r '.scopeStateDigest' "${ev_file_out}" 2>/dev/null)"
			ev_std="$("${jq_bin}" -r 'if (.storeDigest | type) == "string" then .storeDigest else "" end' "${ev_file_out}" 2>/dev/null)"
			if [ -n "${post_scope_hash}" ] && [ "${ev_ssd}" = "${post_scope_hash}" ] && \
			   { [ -z "${ev_std}" ] || { [ "${post_ok}" = "1" ] && [ "${ev_std}" = "${post_hash}" ]; }; }; then
				ev_ok=1
			fi
		fi

		local rec_valid=0
		if [ -f "${rec_file}" ] && [ ! -L "${rec_file}" ] && \
		   [ "$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${rec_file}" 2>/dev/null)" = "false" ] && \
		   "${jq_bin}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${rec_file}" >/dev/null 2>&1 && \
		   [ "$("${jq_bin}" -r '.requestId' "${rec_file}")" = "${rid}" ] && \
		   [ -f "${stages_file}" ] && [ ! -L "${stages_file}" ] && \
		   "${jq_bin}" -e 'type == "array" and (length <= 200) and ([ .[] | type == "object" and ((keys | sort) == ["outcome","stage"]) and (.stage | type == "string" and test("^[A-Za-z0-9_.:-]{1,64}$")) and (.outcome | IN("intent","ok","readback","failed","compensated","unverified")) ] | all)' "${stages_file}" >/dev/null 2>&1; then
			rec_valid=1
		fi
		if [ "${rec_valid}" = "1" ]; then
			"${jq_bin}" -c 'map({stage: .stage, outcome: .outcome})' "${stages_file}" > "${stages_clean}" 2>/dev/null || rec_valid=0
		fi
		[ "${rec_valid}" = "0" ] && printf '[]\n' > "${stages_clean}"

		local d_guard
		d_guard="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}" 2>/dev/null || printf 'unknown')"
		case "${d_guard}" in active|unknown|unchanged) ;; *) d_guard="unknown" ;; esac
		local need_synth=0 reason="EXECUTOR_UNVERIFIED" guard_force_gs=""
		if [ "${rec_valid}" = "0" ] || [ "${child_rc}" != "0" ] || [ "${post_ok}" != "1" ] || [ "${ev_ok}" != "1" ]; then
			need_synth=1
			[ "${ev_ok}" != "1" ] && reason="SCOPE_STATE_EVIDENCE_MISMATCH"
		fi
		if [ "${need_synth}" = "0" ]; then
			local r_state r_sv r_ld r_rn r_guard r_boot r_wan store_boot store_wan
			r_state="$("${jq_bin}" -r '.state' "${rec_file}")"
			r_sv="$("${jq_bin}" -r '.savedRevision' "${rec_file}")"
			r_ld="$("${jq_bin}" -r '.loadedRevision | tostring' "${rec_file}")"
			r_rn="$("${jq_bin}" -r '.runEpoch' "${rec_file}")"
			r_guard="$("${jq_bin}" -r '.guardState' "${rec_file}")"
			r_boot="$("${jq_bin}" -r '.bootId' "${rec_file}")"
			r_wan="$("${jq_bin}" -r '.wanEpoch' "${rec_file}")"
			store_boot="$("${jq_bin}" -r '.epoch.bootId' "${ev_file_post}")"
			store_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${ev_file_post}")"
			if [ "${r_boot}" != "${store_boot}" ] || [ "${r_wan}" != "${store_wan}" ]; then need_synth=1; reason="EPOCH_EVIDENCE_MISMATCH"; fi
			if [ "${r_state}" = "loaded" ]; then
				# Only verified/unchanged/skipped components, matching store + scopeState readback evidence required.
				if ! "${jq_bin}" -e '([.components[]? | IN("verified","unchanged","skipped")] | all)' "${rec_file}" >/dev/null 2>&1; then
					need_synth=1; reason="LOADED_COMPONENTS_UNVERIFIED"
				elif [ "${r_sv}" != "${post_saved}" ] || [ "${r_ld}" != "${post_loaded}" ] || [ "${r_ld}" = "null" ] || [ "${r_rn}" != "${post_run}" ] || [ "${r_sv}" -lt "${pre_saved}" ] || [ "${post_saved}" != "${post_loaded}" ]; then
					need_synth=1; reason="LOADED_EVIDENCE_MISMATCH"
				fi
			fi
			# Always reconcile against actual disk guard state, never trust receipt guardState alone.
			case "${d_guard}" in
				active)
					if [ "${scope}" = "update.registrationRepair" ] && [ "${r_state}" = "failed" ] && [ "${bw_record}" = "0" ] && [ "${r_guard}" = "active" ]; then
						:
					elif [ "${r_guard}" != "active" ] || [ "${r_state}" = "loaded" ] || [ "${r_state}" = "failed" ]; then
						guard_force_gs="active"
					fi
					;;
				unknown)
					if [ "${r_guard}" != "unknown" ] || [ "${r_state}" = "loaded" ] || [ "${r_state}" = "failed" ]; then
						guard_force_gs="unknown"
					fi
					;;
				unchanged)
					if [ "${r_guard}" = "active" ]; then
						guard_force_gs="unknown"
					elif [ "${r_state}" = "loaded" ] && [ "${r_guard}" != "unchanged" ] && [ "${r_guard}" != "restored" ]; then
						guard_force_gs="unknown"
					fi
					;;
			esac
		fi

		if [ "${need_synth}" = "1" ]; then
			# Zero tracked side effect -> failed (businessWrites=0, non-blocking); any side effect -> unknown + guard.
			local zero_side_effect=0
			if [ "${post_ok}" = "1" ] && [ "${post_hash}" = "${pre_store_hash}" ] && [ "${bw_record}" = "0" ] && \
			   [ -n "${pre_scope_hash}" ] && [ -n "${post_scope_hash}" ] && [ "${pre_scope_hash}" = "${post_scope_hash}" ]; then
				case "${reason}" in LOADED_*) zero_side_effect=0 ;; *) zero_side_effect=1 ;; esac
			fi
			local r_guard_claim=""
			if [ -f "${rec_file}" ] && [ ! -L "${rec_file}" ]; then r_guard_claim="$("${jq_bin}" -r '.guardState // ""' "${rec_file}" 2>/dev/null || true)"; fi
			if [ "${d_guard}" != "unchanged" ] || [ "${r_guard_claim}" = "active" ]; then zero_side_effect=0; fi
			if [ "${zero_side_effect}" = "1" ]; then
				local zcode="EXECUTOR_ABORTED"
				case "${reason}" in SCOPE_STATE_EVIDENCE_MISMATCH) zcode="EVIDENCE_UNAVAILABLE" ;; esac
				exec_build_simple_receipt "${final_out}" "failed" "${pre_saved}" "${old_loaded_json}" "${old_run}" \
					'{"config":"unchanged"}' "unchanged" "not_required" "preview" "${zcode}" "executor" >/dev/null 2>&1
				commit_terminal "failed" 0 "" ""
			else
				fss4_txn_set_guard_and_verify "active" "${rid}" "EXECUTOR_UNVERIFIED" "${work_outer}/gs_synth.txt" >/dev/null 2>&1 || true
				local gs="unknown"
				gs="$(cat "${work_outer}/gs_synth.txt" 2>/dev/null)" || gs="unknown"
				case "${gs}" in active) ;; *) gs="unknown" ;; esac
				local b_code="EXECUTOR_UNVERIFIED"
				case "${reason}" in LOADED_*|EPOCH_*) b_code="LOADED_EVIDENCE_MISMATCH" ;; esac
				fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${post_saved}" "${post_run}" "${store_boot:-${pre_boot}}" "${store_wan:-${pre_wan}}" "${gs}" "${b_code}" >/dev/null 2>&1 || true
				consume_staged_input >/dev/null 2>&1 || true
				fss4_exec_bump_exec_counter "${rid}" "${bw_record:-1}" >/dev/null 2>&1 || true
				commit_terminal "unknown" "${bw_record}" "" ""
			fi
			exit 0
		fi

		if [ -n "${guard_force_gs}" ]; then
			fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${post_saved}" "${post_run}" \
				"${store_boot:-${pre_boot}}" "${store_wan:-${pre_wan}}" "${guard_force_gs}" "GUARD_EVIDENCE_MISMATCH" >/dev/null 2>&1 || true
			consume_staged_input >/dev/null 2>&1 || true
			fss4_exec_bump_exec_counter "${rid}" "${bw_record:-1}" >/dev/null 2>&1 || true
			commit_terminal "unknown" "${bw_record}" "" ""
			exit 0
		fi

		# Verified plugin receipt path: apply input consumption and counter persistence rules, then commit.
		cp "${rec_file}" "${final_out}" 2>/dev/null || true
		chmod 600 "${final_out}" "${stages_clean}" 2>/dev/null || true
		local final_state esh="" ssh=""
		final_state="$("${jq_bin}" -r '.state' "${final_out}")"

		if ! { [ "${final_state}" = "failed" ] && [ "${bw_record}" = "0" ]; }; then
			if [ -n "${input_rec_key}" ] && ! consume_staged_input >/dev/null 2>&1 && [ "${final_state}" = "loaded" ]; then
				fss4_txn_set_guard_and_verify "unknown" "${rid}" "INPUT_CONSUME_PERSIST_FAILED" "${ctx_dir}/gs_cp.txt" >/dev/null 2>&1 || true
				exec_build_simple_receipt "${final_out}" "unknown" "${post_saved}" "null" "${post_run}" '{"config":"unknown"}' "unknown" "unavailable" "reconcile" "INPUT_CONSUME_PERSIST_FAILED" "inputHandle" >/dev/null 2>&1 || true
				final_state="unknown"
				esh=""; ssh=""
			fi
		fi

		if [ "${bw_record}" != "0" ] || [ "${final_state}" = "loaded" ]; then
			if ! fss4_exec_bump_exec_counter "${rid}" "${bw_record}" >/dev/null 2>&1; then
				fss4_txn_set_guard_and_verify "unknown" "${rid}" "EXEC_RECORD_FAILED" "${ctx_dir}/gs_er.txt" >/dev/null 2>&1 || true
				fss4_exec_write_unknown_receipt "${final_out}" "${rid}" "${post_saved}" "${post_run}" "${pre_boot}" "${pre_wan}" "unknown" "EXEC_RECORD_FAILED" >/dev/null 2>&1 || true
				final_state="unknown"
			fi
		fi

		local rep_rid=""
		if [ "${final_state}" = "loaded" ]; then
			esh="${post_hash}"; ssh="${post_scope_hash}"
		fi
		if [ "${scope}" = "update.registrationRepair" ] && { [ "${final_state}" = "saved_only" ] || [ "${final_state}" = "loaded" ]; }; then
			rep_rid="$("${jq_bin}" -r '([.changes[]? | select(.field == "update.repairForRequestId" or .field == "update.originalRequestId") | .after][0] // "")' "${plan_file}" 2>/dev/null || true)"
		fi
		commit_terminal "${final_state}" "${bw_record}" "${esh}" "${ssh}" "${rep_rid}"
		exit 0
	) || outer_rc=$?

	if [ "${outer_rc}" -eq 75 ]; then
		exit 75
	fi
	if [ "${outer_rc}" -ne 0 ]; then
		fss4_txn_emit_fault "change.confirm" "DURABILITY_UNAVAILABLE" "executor" "query" "null" "${outer_rid}" "" ""
	fi
	return 0
}

fss4_exec_handle() {
	local method="${1:-change.preview}"
	fss4_exec_ensure_txn_helpers || true
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}"; export FSS4_TXN_JQ
	FSS4_TXN_SHA="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"; export FSS4_TXN_SHA
	case "${method}" in
	input.stage)
		fss4_exec_ensure_backup && fss4_backup_input_stage ;;
	input.preflight|backup.preflight)
		fss4_exec_ensure_backup && fss4_backup_preflight "${method}" ;;
	change.preview)
		fss4_exec_preview ;;
	*)
		fss4_exec_emit_fault "change.preview" "INVALID_REQUEST" "method" "preview" "0" "" "" "" ;;
	esac
}

fss4_exec_fault_data_file() {
	local out="$1" code="$2" path="$3" retry="$4"
	local jq_bin="${FSS4_TXN_JQ:-${FSS4_EXEC_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
	mkdir -p "${out%/*}" 2>/dev/null || return 1
	"${jq_bin}" -cn --arg c "${code}" --arg p "${path}" --arg r "${retry}" \
		'{code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:null, observed:null}' > "${out}" 2>/dev/null
}

fss4_exec_precheck_scope_state() {
	local plan_rec="$1" rec_file="$2" work="$3" fo="$4" jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}"
	local exp_ss live_ss rec_ss spf spd sp_full live_sp_hash
	mkdir -p "${work}" 2>/dev/null || true
	exp_ss="$("${jq_bin}" -r '.scopeStateDigest // ""' "${plan_rec}" 2>/dev/null)"
	live_ss="$(fss4_exec_current_scope_state_hash 2>/dev/null)" || live_ss=""
	if [ -z "${exp_ss}" ] || [ "${#exp_ss}" -ne 64 ] || [ -z "${live_ss}" ] || [ "${live_ss}" != "${exp_ss}" ]; then
		fss4_exec_fault_data_file "${fo}" "CONFLICT" "scopeState" "preview"
		return 1
	fi
	rec_ss="$("${jq_bin}" -r '.scopeStateDigest // ""' "${rec_file}" 2>/dev/null)"
	spf="$("${jq_bin}" -r '.scopePreimageFile // ""' "${rec_file}" 2>/dev/null)"
	spd="$("${jq_bin}" -r '.scopePreimageDigest // ""' "${rec_file}" 2>/dev/null)"
	case "${spf}" in scope-preimage-*.json) ;; *) fss4_exec_fault_data_file "${fo}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	case "${spf}" in */*|*..*) fss4_exec_fault_data_file "${fo}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	sp_full="${FSS4_TXN_DIR}/recovery/${spf}"
	if [ "${rec_ss}" != "${exp_ss}" ] || [ ! -f "${sp_full}" ] || [ -L "${sp_full}" ]; then
		fss4_exec_fault_data_file "${fo}" "CONFLICT" "recovery" "preview"
		return 1
	fi
	live_sp_hash="$(fss4_exec_canon_json_hash "${sp_full}" 2>/dev/null)" || live_sp_hash=""
	if [ -z "${spd}" ] || [ "${live_sp_hash}" != "${spd}" ] || [ "${live_sp_hash}" != "${exp_ss}" ]; then
		fss4_exec_fault_data_file "${fo}" "CONFLICT" "recovery" "preview"
		return 1
	fi
	return 0
}

fss4_exec_emit_precheck_fault() {
	local method="$1" fault_file="$2" rid="$3" jq_bin="${FSS4_TXN_JQ:-${FSS4_EXEC_JQ:-$(fss4_pick_jq 2>/dev/null)}}"
	local ok=0
	if [ -n "${fault_file}" ] && [ -f "${fault_file}" ] && [ ! -L "${fault_file}" ] && [ -s "${fault_file}" ]; then
		if [ "$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${fault_file}" 2>/dev/null)" = "false" ] && \
		   "${jq_bin}" -s -e --arg rid "${rid}" '
			def is_id: (type == "string") and (length >= 1) and (length <= 128) and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
			def prim_or_null: (. == null) or (type == "string" or type == "number" or type == "boolean");
			length == 1 and (.[0] | type == "object") and
			((.[0] | keys | sort) == ["code","expected","observed","path","requestId","retry","writes"]) and
			(.[0].code | type == "string" and test("^[A-Z0-9_]{1,64}$")) and
			(.[0].path | type == "string" and length >= 1 and length <= 128 and ((test("[[:cntrl:]]")) | not)) and
			((.[0].retry == "preview") or (.[0].retry == "repair")) and
			((.[0].writes | type) == "number" and .[0].writes == 0) and
			((.[0].requestId == null) or ((.[0].requestId | is_id) and (.[0].requestId == $rid))) and
			(.[0].expected | prim_or_null) and (.[0].observed | prim_or_null)
		   ' "${fault_file}" >/dev/null 2>&1; then
			ok=1
		fi
	fi
	if [ "${ok}" = "1" ]; then
		"${jq_bin}" -cn --arg m "${method}" --slurpfile f "${fault_file}" '
			($f[0]) as $e | {v:1, method:$m, kind:"error",
				data:{code:$e.code, path:$e.path, retry:$e.retry, writes:0,
				      requestId:$e.requestId, expected:$e.expected, observed:$e.observed}}
		' 2>/dev/null && return 0
	fi
	fss4_exec_emit_fault "${method}" "CONFLICT" "plan" "preview" "0" "${rid}" "" ""
	return 0
}

# Standalone CLI bootstrap: source txn helpers (txn skips re-sourcing exec because fss4_exec_handle exists).
if [ "${0##*/}" = "ss_fss4_exec.sh" ]; then
	fss4_exec_ensure_txn_helpers || true
	if [ "${1:-}" = "register" ]; then
		shift
		if fss4_exec_register "${1:-}" "${2:-}" "${3:-}" "${4:-}" "${5:-}"; then
			printf '{"ok":true}\n'
			exit 0
		fi
		printf '{"ok":false,"code":"SCOPE_DENIED"}\n'
		exit 1
	fi
	umask 077
	fss4_exec_handle "${1:-change.preview}"
fi
