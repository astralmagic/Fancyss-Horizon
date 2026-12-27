#!/bin/sh

# Fancyss Horizon 4.0 #126 simulated package/core update adapter (on #107 PR 3 exec router).
# Scopes: update.package (full / incremental / rules), update.core (Xray binary replacement),
# and update.registrationRepair (registration-only repair bound to an original REGISTRATION_UNRECOVERED task).
# Original start/stop authority is runtime scopeState.service.running; kv.ss_basic_enable is config evidence only.
# Every scopeState write is CAS (pre-hash check + atomic write + canonical readback) and exec emits
# <out_dir>/evidence.json {scopeStateDigest} for router evidence verification. Rollbacks write a new
# compensation savedRevision so actual replace/rollback actions always record businessWrites >= 1.
# Fault fixtures apply ONLY when FSS4_TEST_MODE=1 (exec also gates fault_file by FSS4_TEST_MODE).
# Guard/blocker cooperation: repairable registration failure returns terminal non-protected `failed`
# with guardState="unchanged" and NO guard.json, so router guard_blocks/find_blocker never block the
# subsequent normal update.registrationRepair preview -> confirm flow (fresh requestId bound to the
# original failed task). No guard-release backdoor or shared-file change is needed.
# SIMULATION ONLY: never calls dbus, service, kill/ps, package installers, tar, network tools or
# touches /koolshare, /jffs, /data or /tmp system paths. Files, symlinks, processes, ports and
# websocketd state are modeled inside the restricted scope-state JSON fixture and persisted
# atomically (0600) via router helpers. Store writes go only through fss4_exec_store_write_doc.

FSS4_UPD_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_UPD_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_UPD_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview || [ -z "${FSS4_EPOCH_VALID_JQ:-}" ]; then
	for fss4_upd_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_UPD_SCRIPT_DIR}/ss_fss4_change.sh" \
		"./ss_fss4_change.sh" "fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_upd_cand}" ] && [ -f "${fss4_upd_cand}" ] && [ "${fss4_upd_cand##*/}" != "ss_fss4_update.sh" ]; then
			. "${fss4_upd_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_exec_store_write_doc || ! fss4_has_fn fss4_txn_atomic_copy_json; then
	for fss4_upd_txn_cand in "${FSS4_TXN_SH:-}" "${FSS4_UPD_SCRIPT_DIR}/ss_fss4_txn.sh" \
		"./ss_fss4_txn.sh" "fancyss/scripts/ss_fss4_txn.sh" "/koolshare/scripts/ss_fss4_txn.sh"; do
		if [ -n "${fss4_upd_txn_cand}" ] && [ -f "${fss4_upd_txn_cand}" ] && [ "${fss4_upd_txn_cand##*/}" != "ss_fss4_update.sh" ]; then
			. "${fss4_upd_txn_cand}"
			break
		fi
	done
fi

fss4_update_is_uint() {
	case "$1" in
	""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_update_is_hex64() {
	case "$1" in
	*[!0-9a-f]*|"") return 1 ;;
	esac
	[ "${#1}" -eq 64 ]
}

fss4_update_is_safe_id() {
	local s="${1:-}"
	[ "${#s}" -ge 1 ] && [ "${#s}" -le 128 ] || return 1
	case "${s}" in
	.|..|*..*|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	return 0
}

fss4_update_sha_file() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	fss4_sha256_stdin "$2" < "$1"
}

# Raw scope-state fixture path (never hardcoded system paths).
fss4_update_scope_state_path() {
	if [ -n "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ]; then
		printf '%s\n' "${FSS4_MOCK_SCOPE_STATE_FILE}"
	elif [ -n "${FSS4_TXN_DIR:-}" ]; then
		printf '%s\n' "${FSS4_TXN_DIR}/update-machine.json"
	else
		return 1
	fi
}

fss4_update_load_scope_state() {
	local out="$1" p
	p="$(fss4_update_scope_state_path)" || return 1
	if [ -e "${p}" ] || [ -L "${p}" ]; then
		[ -f "${p}" ] && [ ! -L "${p}" ] || return 1
		"${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" -e -c '.' "${p}" > "${out}" 2>/dev/null || return 1
		"${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" -e 'type == "object"' "${out}" >/dev/null 2>&1 || return 1
	else
		printf '{}\n' > "${out}"
		chmod 600 "${out}" 2>/dev/null || true
	fi
	return 0
}

fss4_update_save_scope_state() {
	local src="$1" p dir
	p="$(fss4_update_scope_state_path)" || return 1
	case "${p}" in /*) ;; *) return 1 ;; esac
	[ ! -L "${p}" ] || return 1
	dir="${p%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	fss4_txn_atomic_copy_json "${p}" "${src}"
}

# Canonical sorted compact JSON sha256 (no trailing newline, matching router store hash convention).
fss4_update_canonical_hash() {
	local norm jq_bin="${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" sha_bin="${FSS4_UPD_SHA:-${FSS4_TXN_SHA}}"
	if fss4_has_fn fss4_exec_canon_json_hash; then
		fss4_exec_canon_json_hash "$1"
		return $?
	fi
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	norm="$("${jq_bin}" -cS '.' "$1" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" | fss4_sha256_stdin "${sha_bin}"
}

fss4_update_scope_state_disk_hash() {
	# Canonical scopeState digest matching router post-run readback (fss4_exec_scope_state_hash when available).
	if fss4_has_fn fss4_exec_scope_state_hash; then
		fss4_exec_scope_state_hash "$1"
		return $?
	fi
	fss4_update_canonical_hash "$1"
}

# Compare-and-swap write of scopeState JSON: verify on-disk pre-hash, atomic 0600 write, verify readback hash.
# Args: expected_pre_hash new_doc_file. Returns 0 on committed+verified write, 1 on mismatch/failure (never overwrites mismatch).
fss4_update_scope_state_write_cas() {
	local expected="$1" src="$2" p dir cur_hash src_hash rb_hash
	fss4_update_is_hex64 "${expected}" || return 1
	[ -f "${src}" ] && [ ! -L "${src}" ] || return 1
	p="$(fss4_update_scope_state_path)" || return 1
	case "${p}" in /*) ;; *) return 1 ;; esac
	[ ! -L "${p}" ] || return 1
	dir="${p%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	if [ -e "${p}" ] || [ -L "${p}" ]; then
		[ -f "${p}" ] && [ ! -L "${p}" ] || return 1
		cur_hash="$(fss4_update_scope_state_disk_hash "${p}")" || return 1
	else
		[ -z "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ] && [ -n "${FSS4_UPD_INIT_SS:-}" ] || return 1
		cur_hash="$(fss4_update_scope_state_disk_hash "${FSS4_UPD_INIT_SS}")" || return 1
	fi
	[ "${cur_hash}" = "${expected}" ] || return 1
	src_hash="$(fss4_update_scope_state_disk_hash "${src}")" || return 1
	fss4_txn_atomic_copy_json "${p}" "${src}" || return 1
	[ -f "${p}" ] && [ ! -L "${p}" ] || return 1
	rb_hash="$(fss4_update_scope_state_disk_hash "${p}")" || return 1
	[ "${rb_hash}" = "${src_hash}" ] || return 1
	return 0
}

fss4_update_fault_data() {
	local out="$1" code="$2" path="$3" retry="$4" exp="${5:-}" obs="${6:-}" jq_bin="${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}"
	"${jq_bin}" -cn --arg c "${code}" --arg p "${path}" --arg r "${retry}" --arg e "${exp}" --arg o "${obs}" \
		'{code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:(if $e == "" then null else $e end), observed:(if $o == "" then null else $o end)}' \
		> "${out}" 2>/dev/null
}

# Hash/size normalization of a file map in JSON. Preserves {"link": target} symlink entries.
# Args: in_json_map_file out_norm_map_file work fault_out. Sets FSS4_UPD_NORM_ERR on failure.
fss4_update_normalize_files() {
	local in_f="$1" out_f="$2" work="$3" fault_out="$4" jq_bin="$FSS4_UPD_JQ" sha_bin="$FSS4_UPD_SHA"
	FSS4_UPD_NORM_ERR=""
	[ -f "${in_f}" ] || { printf '{}\n' > "${out_f}"; return 0; }
	"${jq_bin}" -e 'type == "object"' "${in_f}" >/dev/null 2>&1 || {
		FSS4_UPD_NORM_ERR="not_object"
		return 1
	}
	"${jq_bin}" -c '[keys[] as $k | .[$k]]' "${in_f}" > "${work}/fn_vals.json" 2>/dev/null || return 1
	"${jq_bin}" -c '[keys[]]' "${in_f}" > "${work}/fn_keys.json" 2>/dev/null || return 1
	local n i kind content_present declared_sha declared_size calc_sha calc_size line
	n="$("${jq_bin}" 'length' "${work}/fn_vals.json" 2>/dev/null)" || return 1
	: > "${work}/fn_hashes.tsv"
	i=0
	while [ "${i}" -lt "${n}" ]; do
		line="$("${jq_bin}" -r --argjson i "${i}" '.[$i] | if (.link | type) == "string" then "link" elif (type == "object") then (if (.content | type) == "string" then "content" else "meta" end) else "bad" end' "${work}/fn_vals.json" 2>/dev/null)" || return 1
		case "${line}" in
		link)
			printf '%s\tlink\t0\n' "${i}" >> "${work}/fn_hashes.tsv"
			;;
		content|meta)
			if [ "${line}" = "content" ]; then
				calc_sha="$("${jq_bin}" -rj --argjson i "${i}" '.[$i].content' "${work}/fn_vals.json" 2>/dev/null | fss4_sha256_stdin "${sha_bin}")" || return 1
				calc_size="$("${jq_bin}" -rj --argjson i "${i}" '.[$i].content' "${work}/fn_vals.json" 2>/dev/null | wc -c)" || return 1
				while [ "${calc_size# }" != "${calc_size}" ]; do calc_size="${calc_size# }"; done
			else
				calc_sha=""
				calc_size=""
			fi
			declared_sha="$("${jq_bin}" -r --argjson i "${i}" '.[$i].sha256 // ""' "${work}/fn_vals.json")"
			declared_size="$("${jq_bin}" -r --argjson i "${i}" '.[$i].sizeBytes // ""' "${work}/fn_vals.json")"
			if [ -n "${declared_sha}" ]; then fss4_update_is_hex64 "${declared_sha}" || { FSS4_UPD_NORM_ERR="bad_sha"; return 1; }; fi
			if [ -n "${calc_sha}" ]; then
				[ -z "${declared_sha}" ] || [ "${declared_sha}" = "${calc_sha}" ] || { FSS4_UPD_NORM_ERR="sha_mismatch"; return 1; }
			else
				[ -n "${declared_sha}" ] || { FSS4_UPD_NORM_ERR="no_digest"; return 1; }
				calc_sha="${declared_sha}"
			fi
			if [ -n "${calc_size}" ]; then
				if [ -n "${declared_size}" ]; then
					fss4_update_is_uint "${declared_size}" && [ "${declared_size}" = "${calc_size}" ] || { FSS4_UPD_NORM_ERR="size_mismatch"; return 1; }
				fi
			else
				calc_size="${declared_size}"
			fi
			fss4_update_is_uint "${calc_size}" || { FSS4_UPD_NORM_ERR="bad_size"; return 1; }
			printf '%s\t%s\t%s\n' "${i}" "${calc_sha}" "${calc_size}" >> "${work}/fn_hashes.tsv"
			;;
		*)
			FSS4_UPD_NORM_ERR="bad_entry"
			return 1
			;;
		esac
		i=$((i + 1))
	done
	"${jq_bin}" -cn --rawfile tsv "${work}/fn_hashes.tsv" --slurpfile keys "${work}/fn_keys.json" --slurpfile vals "${work}/fn_vals.json" '
		reduce ($tsv | split("\n") | map(select(. != "")) | .[]) as $l ({};
			($l | split("\t")) as $p |
			. + { ($keys[0][($p[0] | tonumber)]): (
				if $p[1] == "link" then $vals[0][($p[0] | tonumber)]
				else ($vals[0][($p[0] | tonumber)] + {sha256: $p[1], sizeBytes: ($p[2] | tonumber)}) | del(.link)
				end
			) }
		)
	' < "${work}/fn_hashes.tsv" > "${out_f}" 2>/dev/null
}

# Shared read-only candidate/machine verifier and ledger builder.
# Args: scope mode plan_base_file work fault_out out_core_file
# plan_base_file: {baseRevision, epoch, op, reqTaskId (string|null), snapshotId (string, optional), fromPlan (0|1)}
fss4_update_verify_core() {
	local scope="$1" mode="$2" pb_file="$3" work="$4" fault_out="$5" out_core="$6"
	local jq_bin="${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" sha_bin="${FSS4_UPD_SHA:-${FSS4_TXN_SHA}}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_FAULT:-}" = "low_space" ]; then
		fss4_update_fault_data "${fault_out}" "NO_SPACE" "space" "repair"
		return 1
	fi

	if ! fss4_update_load_scope_state "${work}/ss.raw.json"; then
		fss4_update_fault_data "${fault_out}" "STATE_UNREADABLE" "scopeState" "repair"
		return 1
	fi
	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"
		return 1
	fi
	local store_path="${FSS4_MOCK_STORE_FILE:-}"
	if ! "${jq_bin}" -c '.' "${store_path}" > "${work}/store.copy.json" 2>/dev/null; then
		fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"
		return 1
	fi
	local env_pkg="full"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		env_pkg="${FSS4_PKG_TYPE:-full}"
	fi
	case "${env_pkg}" in full|lite) ;; *) env_pkg="full" ;; esac

	local env_jq='
	def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
	def safe_path: (type == "string") and (startswith("/")) and (test("(^|/)\\.\\.(/|$)") | not) and (test("[[:cntrl:]]") | not);
	def err($c; $p; $r; $e): {ok:false, code:$c, path:$p, retry:$r, expected:(if ($e // "") == "" then null else $e end), observed:null};
	'

	"${jq_bin}" -n --slurpfile ss "${work}/ss.raw.json" --slurpfile st "${work}/store.copy.json" \
		--slurpfile ev "${work}/ev/evidence.json" --slurpfile pb "${pb_file}" \
		--arg scope "${scope}" --arg mode "${mode}" --arg envPkg "${env_pkg}" \
		"${FSS4_EPOCH_VALID_JQ}${env_jq}"'
		($ss[0] // {}) as $s | ($st[0]) as $store | ($ev[0]) as $e | ($pb[0]) as $pb0 |
		($store.kv // {}) as $kv |
		($s.pkgType // $envPkg) as $mpkg |
		($s.arch // "hnd") as $march |
		($s.installRoot // "/koolshare") as $iroot |
		(if ($kv | has("ss_basic_enable")) then $kv.ss_basic_enable else (if ($s.service.enabled | type) == "boolean" then (if $s.service.enabled then "1" else "0" end) else "0" end) end) as $enRaw |
		(if (($s.version // "") != "" and ($kv.ss_basic_version_local // "") != "" and $s.version != $kv.ss_basic_version_local) then "conflict"
		 elif (($kv.ss_basic_version_local // "") | type == "string" and . != "") then $kv.ss_basic_version_local
		 elif (($s.version // "") | type == "string") then $s.version else "" end) as $cver0 |
		(if ($cver0 == "conflict") then "" else $cver0 end) as $cver |
		if ($scope != "update.package" and $scope != "update.core") then err("SCOPE_DENIED"; "scope.0"; "preview"; $scope)
		elif (($pb0.baseRevision | is_uint) | not) or $pb0.baseRevision != $e.savedRevision then err("CONFLICT"; "baseRevision"; "preview"; ($e.savedRevision | tostring))
		elif ([ "bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest" ] | map(select($pb0.epoch[.] != $e.epoch[.])) | length) > 0 then err("CONFLICT"; "epoch"; "preview"; "")
		elif ($pb0.fromPlan == 1 and ($pb0.snapshotId | type) == "string" and $pb0.snapshotId != "" and $pb0.snapshotId != $e.snapshotId) then err("CONFLICT"; "snapshotId"; "preview"; $e.snapshotId)
		elif $pb0.op != "apply" then err("INVALID_INPUT"; "op"; "preview"; "apply")
		elif ($scope == "update.package" and (["full","incremental","rules"] | index($mode)) == null) then err("INVALID_INPUT"; "mode"; "preview"; "full")
		elif ($scope == "update.core" and $mode != "core") then err("INVALID_INPUT"; "mode"; "preview"; "core")
		elif ($s | type) != "object" or (($s | has("dataAvailable")) and (($s.dataAvailable | type) != "boolean")) then err("STATE_UNVERIFIABLE"; "dataAvailable"; "preview"; "boolean")
		elif (($s.service | type) != "object") or (($s.service.running | type) != "boolean") then err("STATE_UNVERIFIABLE"; "service"; "preview"; "object")
		elif (($s.comm | type) != "object") or (($s.comm.running | type) != "boolean") then err("STATE_UNVERIFIABLE"; "comm"; "preview"; "object")
		elif (($s.comm | has("port")) and (($s.comm.port | is_uint) | not or ($s.comm.port < 1 or $s.comm.port > 65535))) then err("COMM_UNVERIFIABLE"; "comm.port"; "preview"; "1..65535")
		elif (($s.files | type) != "object") then err("STATE_UNVERIFIABLE"; "files"; "preview"; "object")
		elif (($mpkg != "full" and $mpkg != "lite")) then err("STATE_UNVERIFIABLE"; "pkgType"; "preview"; "full|lite")
		elif (($march | type) != "string" or ($march | test("^[A-Za-z0-9_]{1,32}$") | not)) then err("STATE_UNVERIFIABLE"; "arch"; "preview"; "arch")
		elif (($iroot | safe_path) | not) or $iroot == "/" then err("STATE_UNVERIFIABLE"; "installRoot"; "preview"; "installRoot")
		elif ($enRaw != "0" and $enRaw != "1") then err("CONFIG_UNVERIFIABLE"; "ss_basic_enable"; "preview"; "0|1")
		elif ($cver == "" or ($cver | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-+._A-Za-z0-9]*)?$") | not)) then err("VERSION_UNVERIFIABLE"; "version"; "preview"; "semver")
		elif ($s.expectedPort != null and (($s.expectedPort | is_uint) | not or $s.expectedPort < 1 or $s.expectedPort > 65535)) then err("INVALID_INPUT"; "expectedPort"; "preview"; "1..65535")
		elif (($s.candidate | type) != "object") then err("CANDIDATE_MISSING"; "candidate"; "preview"; "object")
		else
			($s.candidate) as $c |
			($c.pkgType // "") as $cpkg |
			($c.arch // "") as $carch |
			($c.version // "") as $cv |
			($c.taskId // "") as $tid |
			if ($cpkg != "full" and $cpkg != "lite") or $cpkg != $mpkg then err("PKG_TYPE_MISMATCH"; "candidate.pkgType"; "preview"; $mpkg)
			elif ($carch | type) != "string" or $carch != $march then err("ARCH_MISMATCH"; "candidate.arch"; "preview"; $march)
			elif ($cv | type) != "string" or ($cv | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-+._A-Za-z0-9]*)?$") | not) then err("INVALID_VERSION"; "candidate.version"; "preview"; "semver")
			elif ($tid | type) != "string" or ($tid | test("^[A-Za-z0-9._:-]{1,64}$") | not) or ($tid | contains("..")) or $tid == "." then err("TASK_INVALID"; "candidate.taskId"; "preview"; "id")
			elif ($pb0.reqTaskId != null) and (($pb0.reqTaskId | type) != "string" or $pb0.reqTaskId != $tid) then err("TASK_MISMATCH"; "taskId"; "preview"; $tid)
			elif (($c.installRoot != null) and (($c.installRoot | type) != "string" or $c.installRoot != $iroot)) then err("INSTALL_ROOT_MISMATCH"; "candidate.installRoot"; "preview"; $iroot)
			elif (($c.files | type) != "object") or (($c.files | length) == 0) then err("CANDIDATE_FILE_MISSING"; "candidate.files"; "preview"; "non-empty object")
			elif ([ $c.files | keys[] ] as $ks | [
				$ks[] |
				. as $k |
				(if $k == "xray" then ($iroot + "/bin/xray")
				 elif ($k | startswith("/")) then $k
				 else ($iroot + "/" + ($k | sub("^\\./"; ""))) end) as $t |
				{orig: $k, target: $t, entry: $c.files[$k]}
			]) as $elist | ([ $elist[].target ] | unique | length) != ($elist | length) then err("INVALID_PACKAGE_PATH"; "candidate.files"; "preview"; "unique target paths")
			else
				[ $c.files | keys[] | . as $k |
					(if $k == "xray" then ($iroot + "/bin/xray")
					 elif ($k | startswith("/")) then $k
					 else ($iroot + "/" + ($k | sub("^\\./"; ""))) end) as $t |
					{orig: $k, target: $t, entry: $c.files[$k]}
				] as $els
				| if ([ $els[] | . as $el | ($el.target) as $t | select(($t | safe_path | not) or ($t | endswith("/")) or ((($t | startswith($iroot + "/")) or ($t | startswith("/data/"))) | not) or (($el.entry | type) != "object") or (($el.entry | has("link"))) or ($t | test("(^|/)\\.\\.(/|$)"))) ] | length) > 0
				  then err("INVALID_PACKAGE_PATH"; "candidate.files"; "preview"; "installRoot or /data")
				  else
					{ ok: true, pkgType: $mpkg, arch: $march, installRoot: $iroot, currentVersion: $cver,
					  origEnabled: ($s.service.running == true),
					  dataOk: ((if ($s.dataAvailable | type) == "boolean" then $s.dataAvailable else true end) and (if ($s.dataWritable | type) == "boolean" then $s.dataWritable else true end)),
					  expectedPort: ($s.expectedPort // 1080), expectedOwner: ($s.expectedOwner // "xray"),
					  commPort: ($s.comm.port // 803), commPath: ($s.comm.path // ($iroot + "/bin/websocketd")),
					  entries: $els }
				  end
			end
		end
	' > "${work}/check1.json" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "INVALID_REQUEST" "candidate" "preview"
		return 1
	}
	if ! "${jq_bin}" -e '.ok == true' "${work}/check1.json" >/dev/null 2>&1; then
		local fc fp fr fe
		fc="$("${jq_bin}" -r '.code // "INVALID_INPUT"' "${work}/check1.json")"
		fp="$("${jq_bin}" -r '.path // "candidate"' "${work}/check1.json")"
		fr="$("${jq_bin}" -r '.retry // "preview"' "${work}/check1.json")"
		fe="$("${jq_bin}" -r 'if .expected == null then "" else (.expected | tostring) end' "${work}/check1.json")"
		fss4_update_fault_data "${fault_out}" "${fc}" "${fp}" "${fr}" "${fe}"
		return 1
	fi

	# Normalize candidate entries and installed files with real sha256/byte size checks.
	"${jq_bin}" -c 'reduce (.entries[]) as $e ({}; .[$e.target] = $e.entry)' "${work}/check1.json" > "${work}/cand_raw_map.json" 2>/dev/null || return 1
	if ! fss4_update_normalize_files "${work}/cand_raw_map.json" "${work}/cand.norm.json" "${work}" "${fault_out}"; then
		local nc="FILE_DIGEST_MISMATCH"
		case "${FSS4_UPD_NORM_ERR}" in
		no_digest|bad_sha|bad_size|bad_entry) nc="INVALID_PACKAGE_FILE" ;;
		esac
		fss4_update_fault_data "${fault_out}" "${nc}" "candidate.files" "preview"
		return 1
	fi
	"${jq_bin}" -c '.files // {}' "${work}/ss.raw.json" > "${work}/ss_raw_map.json" 2>/dev/null || return 1
	if ! fss4_update_normalize_files "${work}/ss_raw_map.json" "${work}/ss_files.norm.json" "${work}" "${fault_out}"; then
		fss4_update_fault_data "${fault_out}" "INSTALLED_FILE_INVALID" "files" "repair"
		return 1
	fi


	# Pass 2: required files, package digest, incremental manifest, recovery copy, placement and space ledger.
	"${jq_bin}" -n --slurpfile ss "${work}/ss.raw.json" --slurpfile c1 "${work}/check1.json" \
		--slurpfile cf "${work}/cand.norm.json" --slurpfile sf "${work}/ss_files.norm.json" \
		--arg scope "${scope}" --arg mode "${mode}" '
		def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
		($ss[0]) as $s | ($c1[0]) as $c | ($cf[0]) as $cand | ($sf[0]) as $sf |
		$c.installRoot as $iroot |
		($iroot + "/bin/xray") as $linkPath |
		($iroot + "/install.sh") as $installKey |
		(if ($sf[$linkPath].link | type) == "string" then $sf[$linkPath].link else $linkPath end) as $origXrayResolved |
		($sf[$origXrayResolved]) as $oldXrayEntry |
		($s.oldDependencies // []) as $deps |
		($c.dataOk) as $dataOk |
		(if $mode == "rules" then $origXrayResolved
		 elif $dataOk and (($origXrayResolved | startswith("/data/")) or (($s.xrayLocation // "") == "/data")) then "/data/xray"
		 else $linkPath end) as $xrayBinTarget |
		($mode != "rules") as $xrayReplaced |
		($cand[$linkPath]) as $xrayCand |
		(if ($mode == "core") then {}
		 elif ($mode == "rules") then ($cand | with_entries(select(.key | startswith($iroot + "/rules/"))))
		 else ($cand | del(.[$linkPath]) | del(.["/data/xray"])) end) as $nonXrayCand0 |
		(if (($nonXrayCand0 | has($c.commPath)) and (($sf[$c.commPath].link | type) != "string") and ($sf[$c.commPath].sha256 != null) and ($sf[$c.commPath].sha256 == $nonXrayCand0[$c.commPath].sha256)) then ($nonXrayCand0 | del(.[$c.commPath])) else $nonXrayCand0 end) as $nonXrayCand |
		(reduce ($nonXrayCand | to_entries[]) as $kv ({}; .[$kv.key] = $kv.value.sha256)) as $nonXraySha |
		(if $xrayReplaced then ($nonXraySha + {($xrayBinTarget): ($xrayCand.sha256 // "")}) else $nonXraySha end) as $placeMap |
		(if $mode == "rules" then [ $placeMap | keys[] ] else ([ ($placeMap | keys[]), $origXrayResolved, $linkPath ] | unique) end) as $touchedKeys |
		(reduce $touchedKeys[] as $k (0; . + ($sf[$k].sizeBytes // 0))) as $rbReserve |
		([ $nonXrayCand | to_entries[] | select(.key | startswith("/data/") | not) | .value.sizeBytes ] | add // 0) as $jffsCandBytes |
		([ $nonXrayCand | to_entries[] | select(.key | startswith("/data/")) | .value.sizeBytes ] | add // 0) as $dataOtherBytes |
		(if $xrayReplaced and (($xrayBinTarget | startswith("/data/")) | not) then ($xrayCand.sizeBytes // 0) else 0 end) as $xrayJffsBytes |
		(if $xrayReplaced and ($xrayBinTarget | startswith("/data/")) then ($xrayCand.sizeBytes // 0) else 0 end) as $xrayDataBytes |
		($jffsCandBytes + $xrayJffsBytes) as $jffsBase |
		(if $jffsBase > 0 then ([262144, ($jffsBase / 10 | floor)] | max) else 0 end) as $margin |
		($jffsBase + $margin + $rbReserve) as $jffsPeak |
		(if ($xrayDataBytes + $dataOtherBytes) > 0 then ($xrayDataBytes + $dataOtherBytes + 262144) else 0 end) as $dataPeak |
		([ $cand[] | .sizeBytes ] | add // 0) as $candTotal |
		(($s.candidate.archiveSizeBytes // 0)) as $archField |
		(if ($archField | is_uint) then $archField else (($candTotal / 2 | floor) + 4096) end) as $archBytes |
		($archBytes + $candTotal) as $tmpPeak |
		($s.space // {}) as $sp |
		($sp.jffsFreeBytes // 67108864) as $jf |
		($sp.dataFreeBytes // 268435456) as $df |
		($sp.tmpFreeBytes // 134217728) as $tf |
		([ $cand | to_entries[] | .key ] | unique) as $candTargetKeys |
		([ $cand | to_entries[] | {path: .key, sha256: .value.sha256, size: .value.sizeBytes} ] | sort_by(.path)) as $manifestItems |
		{
			scope: $scope, mode: $mode, candTargetKeys: $candTargetKeys,
			taskId: ($s.candidate.taskId), targetVersion: ($s.candidate.version), curVersion: $c.currentVersion,
			pkgType: $c.pkgType, arch: $c.arch, installRoot: $iroot,
			origEnabled: $c.origEnabled, dataOk: $dataOk,
			expectedPort: $c.expectedPort, expectedOwner: $c.expectedOwner,
			commPort: $c.commPort, commPath: $c.commPath,
			oldCommPid: ($s.comm.pid // 8031), oldCommRunning: $s.comm.running,
			oldWsSha: ($sf[$c.commPath].sha256 // ""),
			origXrayResolved: $origXrayResolved, xrayBinTarget: $xrayBinTarget, xrayReplaced: $xrayReplaced,
			xrayLinkTarget: (if ($xrayReplaced and ($xrayBinTarget | startswith("/data/"))) then $xrayBinTarget else "" end),
			xrayLinkPath: $linkPath, oldXraySha: ($oldXrayEntry.sha256 // ""), oldXraySize: ($oldXrayEntry.sizeBytes // 0),
			xraySha: ($xrayCand.sha256 // ""), placeNonXrayEntries: $nonXrayCand, placeMap: $placeMap,
			touchedKeys: $touchedKeys, deps: $deps, manifestItems: $manifestItems,
			space: {
				jffsFreeBytes: $jf, dataFreeBytes: $df, tmpFreeBytes: $tf,
				jffsCandBytes: $jffsCandBytes, xrayJffsBytes: $xrayJffsBytes, xrayDataBytes: $xrayDataBytes,
				marginBytes: $margin, jffsPeakBytes: $jffsPeak, dataPeakBytes: $dataPeak,
				tmpPeakBytes: $tmpPeak, archiveSizeBytes: $archBytes, rollbackReserveBytes: $rbReserve
			}
		}
	' > "${work}/pass2.base.json" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "INVALID_INPUT" "candidate" "preview"
		return 1
	}

	local manifest_digest
	"${jq_bin}" -jcS '.manifestItems' "${work}/pass2.base.json" > "${work}/manifest.canon.json" 2>/dev/null || return 1
	manifest_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/manifest.canon.json")" || return 1
	"${jq_bin}" -c --arg md "${manifest_digest}" '. + {packageDigest: $md}' "${work}/pass2.base.json" > "${work}/pass2.base2.json" 2>/dev/null && 		mv -f "${work}/pass2.base2.json" "${work}/pass2.base.json" || return 1

	"${jq_bin}" -n --slurpfile b "${work}/pass2.base.json" --slurpfile ss "${work}/ss.raw.json" \
		--slurpfile sf "${work}/ss_files.norm.json" --slurpfile cf "${work}/cand.norm.json" --arg md "${manifest_digest}" \
		'def is_uint: (type == "number") and (floor == .) and (. >= 0);
		def ferr($code; $path; $retry; $exp): {code:$code, path:$path, retry:$retry, expected:(if ($exp // "") == "" then null else ($exp | tostring) end)};
		($b[0]) as $x | ($ss[0]) as $s | ($sf[0]) as $sf | ($cf[0]) as $cand |
		($s.candidate) as $cs | ($cs.incrementalManifest) as $im |
		($x.installRoot + "/bin/xray") as $linkPath |
		($x.installRoot + "/install.sh") as $ik |
		(if ($im | type) == "object" and ($im.files | type) == "object" then
			reduce ($im.files | to_entries[]) as $m ({}; .[(if $m.key == "xray" then $linkPath elif ($m.key | startswith("/")) then $m.key else ($x.installRoot + "/" + ($m.key | sub("^\\./"; ""))) end)] = $m.value)
		 else {} end) as $imNorm
		| ($x.mode == "incremental") as $isInc
		| ($isInc and ($im.packageDigest != null and $im.packageDigest != $md)) as $imPkgBad
		| ($isInc and (($im.files | type) != "object" or ([ $im.files[]? | select((type != "string") or (test("^[0-9a-f]{64}$") | not)) ] | length) > 0)) as $imShapeBad
		| ($isInc and ([ $x.placeMap | to_entries[] | select(($sf[.key].sha256 // "") != .value) | select($imNorm[.key] != .value) ] | length) > 0) as $imHashBad
		| (if ([ $x.manifestItems[] | select(.size <= 0) ] | length) > 0 then ferr("INVALID_PACKAGE_FILE"; "candidate.files"; "preview"; "sizeBytes > 0")
		 elif (($x.mode == "core" or $x.mode == "full" or $x.mode == "incremental") and ([ $x.candTargetKeys[] | select(. == $linkPath) ] | length) == 0) then ferr("CANDIDATE_FILE_MISSING"; "candidate.files"; "preview"; "bin/xray")
		 elif (($x.mode == "full" or $x.mode == "incremental") and ([ $x.candTargetKeys[] | select(. == $ik) ] | length) == 0) then ferr("CANDIDATE_FILE_MISSING"; "candidate.files"; "preview"; "install.sh")
		 elif ($x.mode == "rules" and ([ $x.candTargetKeys[] | select(startswith($x.installRoot + "/rules/")) ] | length) == 0) then ferr("CANDIDATE_FILE_MISSING"; "candidate.files"; "preview"; "rules/")
		 elif (($cs.packageDigest != null) and (($cs.packageDigest | type) != "string" or $cs.packageDigest != $md)) then ferr("PACKAGE_DIGEST_MISMATCH"; "packageDigest"; "preview"; $md)
		 elif ($x.mode == "incremental" and ($im | type) != "object") then ferr("INCREMENTAL_MANIFEST_REQUIRED"; "incrementalManifest"; "repair"; "incrementalManifest")
		 elif ($x.mode == "incremental" and (($im.baseVersion | type) != "string" or $im.baseVersion != $x.curVersion)) then ferr("INCREMENTAL_BASE_MISMATCH"; "incrementalManifest.baseVersion"; "repair"; $x.curVersion)
		 elif ($imPkgBad or $imShapeBad) then ferr("INCREMENTAL_MANIFEST_INVALID"; "incrementalManifest"; "repair"; "manifest")
		 elif ($imHashBad) then ferr("INCREMENTAL_MANIFEST_INVALID"; "incrementalManifest.files"; "repair"; "changed file sha256")
		 elif ($x.oldXraySize <= 0 or $x.oldXraySha == "" or $s.oldBinaryRecoverable == false or $s.rollbackCopyAvailable == false) then ferr("NO_RECOVERY_COPY"; "recovery"; "preview"; $x.origXrayResolved)
		 elif ($s.oldDependencies != null and ($s.oldDependencies | type) != "array") then ferr("NO_RECOVERY_COPY"; "dependencies"; "preview"; "array")
		 elif ([ $x.deps[] | . as $dp | select(($sf[$dp] == null) or (($sf[$dp].sizeBytes // 0) <= 0) or ($sf[$dp].link != null)) ] | length) > 0 then ferr("NO_RECOVERY_COPY"; "dependencies"; "preview"; "old dependencies")
		 elif ($x.oldWsSha == "" or $sf[$x.commPath] == null) then ferr("COMM_UNVERIFIABLE"; "comm.path"; "preview"; $x.commPath)
		 elif ($x.space.jffsFreeBytes <= $x.space.jffsPeakBytes) then ferr("NO_SPACE"; "space.jffs"; "repair"; ($x.space.jffsPeakBytes | tostring))
		 elif ($x.space.dataPeakBytes > 0 and $x.space.dataFreeBytes <= $x.space.dataPeakBytes) then ferr("NO_SPACE"; "space.data"; "repair"; ($x.space.dataPeakBytes | tostring))
		 elif ($x.space.tmpFreeBytes <= $x.space.tmpPeakBytes) then ferr("NO_SPACE"; "space.tmp"; "repair"; ($x.space.tmpPeakBytes | tostring))
		 else null end)
	' > "${work}/pass2.err.json" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "INVALID_INPUT" "candidate" "preview"
		return 1
	}
	if [ -s "${work}/pass2.err.json" ] && [ "$(cat "${work}/pass2.err.json")" != "null" ]; then
		local ec ep er ee
		ec="$("${jq_bin}" -r '.code' "${work}/pass2.err.json")"
		ep="$("${jq_bin}" -r '.path' "${work}/pass2.err.json")"
		er="$("${jq_bin}" -r '.retry' "${work}/pass2.err.json")"
		ee="$("${jq_bin}" -r 'if .expected == null then "" else (.expected | tostring) end' "${work}/pass2.err.json")"
		fss4_update_fault_data "${fault_out}" "${ec}" "${ep}" "${er}" "${ee}"
		return 1
	fi

	# Compose Plan core and canonical binding (inputDigest covers all binding fields, including grantHash/inputHandleHash).
	"${jq_bin}" -n --slurpfile b "${work}/pass2.base.json" --slurpfile pb "${pb_file}" --slurpfile ev "${work}/ev/evidence.json" \
		--slurpfile st "${work}/store.copy.json" --arg scope "${scope}" '
		($b[0]) as $x | ($ev[0]) as $e | ($pb[0]) as $pb0 |
		($x.placeMap) as $pm |
		([ $pm | keys[] ] | map(select(startswith("/data/") | not))) as $jkeys |
		{
			baseRevision: $e.savedRevision, epoch: $e.epoch, op: "apply", scope: [$scope],
			changes: [
				{field:"update.mode", before:"none", after:$x.mode},
				{field:"update.targetVersion", before:$x.curVersion, after:$x.targetVersion},
				{field:"update.packageDigest", before:"none", after:$x.packageDigest},
				{field:"update.pkgType", before:$x.pkgType, after:$x.pkgType},
				{field:"update.arch", before:$x.arch, after:$x.arch},
				{field:"update.taskId", before:"none", after:$x.taskId},
				{field:"update.installRoot", before:$x.installRoot, after:$x.installRoot},
				{field:"update.xrayTarget", before:$x.origXrayResolved, after:$x.xrayBinTarget},
				{field:"update.space.jffsPeakBytes", before:($x.space.jffsFreeBytes | tostring), after:($x.space.jffsPeakBytes | tostring)},
				{field:"update.space.dataPeakBytes", before:($x.space.dataFreeBytes | tostring), after:($x.space.dataPeakBytes | tostring)},
				{field:"update.space.tmpPeakBytes", before:($x.space.tmpFreeBytes | tostring), after:($x.space.tmpPeakBytes | tostring)},
				{field:"update.space.rollbackReserveBytes", before:"0", after:($x.space.rollbackReserveBytes | tostring)}
			],
			effects: (if $x.mode == "rules" then ["persist_recovery","stop_service","replace_rules","register_package","verify_comm","verify_service"]
			          elif $scope == "update.core" then ["persist_recovery","stop_service","replace_core","register_version","verify_comm","verify_core_runtime"]
			          else ["persist_recovery","ws_handoff","stop_service","replace_files","register_package","write_plugin_version","restore_comm","verify_runtime"] end),
			untouched: ["nodes","mode","acl","dnsPlan","ss_basic_enable","otherStaging"],
			snapshotId: $e.snapshotId
		} as $core
		| ($core + {
			taskId: $x.taskId, packageDigest: $x.packageDigest, placeMap: $pm, xrayBinTarget: $x.xrayBinTarget,
			space: $x.space,
			inputHandleHash: ($pb0.inputHandleHash // null),
			grantHash: ($pb0.grantHash // null)
		  }) as $binding
		| ($x + {core: $core, canonicalBinding: $binding, snapshotId: $e.snapshotId, oldSavedRevision: $e.savedRevision,
		         oldLoadedRevision: $e.loadedRevision, oldRunEpoch: $e.epoch.runEpoch}) | del(.manifestItems)
	' > "${out_core}" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "plan" "preview"
		return 1
	}

	"${jq_bin}" -jcS '.canonicalBinding' "${out_core}" > "${work}/binding.canon.json" 2>/dev/null || return 1
	local input_digest
	input_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/binding.canon.json")" || return 1
	fss4_update_is_hex64 "${input_digest}" || return 1
	"${jq_bin}" -c --arg idg "${input_digest}" '. + {inputDigest: $idg}' "${out_core}" > "${work}/core.withid.json" 2>/dev/null && \
		mv -f "${work}/core.withid.json" "${out_core}" || return 1
	return 0
}

# Effective expiresAt ISO via shared router clock fss4_exec_now_epoch: fixture clock only in FSS4_TEST_MODE=1,
# real date +%s otherwise; CLOCK_TRUSTED=0 or missing fixture clock yields empty (Plan expiresAt = null).
fss4_update_expires_iso() {
	local now_ep="" iso=""
	if fss4_has_fn fss4_exec_now_epoch; then
		now_ep="$(fss4_exec_now_epoch 2>/dev/null)" || now_ep=""
	else
		if [ "${FSS4_CLOCK_TRUSTED:-1}" = "0" ]; then
			now_ep=""
		elif [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
			now_ep="${FSS4_PREVIEW_NOW_EPOCH:-}"
		else
			now_ep="$(date +%s 2>/dev/null || true)"
		fi
	fi
	fss4_update_is_uint "${now_ep}" || { printf '\n'; return 0; }
	iso="$(fss4_epoch_plus_300_iso "${now_ep}" 2>/dev/null)" || iso=""
	printf '%s\n' "${iso}"
}

fss4_update_preview() (
	umask 077
	local req_file="$1" method="change.preview" jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local work
	work="$(fss4_mktemp_dir "fss4-upd-p")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${req_file}" "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }

	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	if [ "${dup}" != "false" ]; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""
		return 0
	fi
	"${jq_bin}" -s "${FSS4_EPOCH_VALID_JQ}"'
	def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
	def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0) and (contains("..") | not);
	def okerr($c; $p; $r): {code:$c, path:$p, retry:$r};
	def req_keys: ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"];
	if (length != 1 or (.[0] | type) != "object") then okerr("INVALID_REQUEST"; "request"; "preview")
	elif ((.[0] | keys | sort) != ["data","kind","method","v"]) then okerr("INVALID_REQUEST"; "request"; "preview")
	elif (.[0].v != 1 or .[0].method != "change.preview" or .[0].kind != "request") then okerr("INVALID_REQUEST"; "request"; "preview")
	elif ((.[0].data | type) != "object") then okerr("INVALID_REQUEST"; "data"; "preview")
	else
		.[0].data as $d |
		($d | keys) as $ks |
		([ $ks[] | select(. as $k | (req_keys | index($k)) == null) ]) as $extra |
		if ($extra | length) > 0 then okerr("INVALID_REQUEST"; ("data." + $extra[0]); "preview")
		elif (($ks | sort) != req_keys) then okerr("INVALID_REQUEST"; "data"; "preview")
		elif (($d.baseRevision | is_uint) | not) then okerr("INVALID_REQUEST"; "baseRevision"; "preview")
		elif (($d.epoch | valid_epoch) | not) then okerr("INVALID_REQUEST"; "epoch"; "preview")
		elif ($d.op != "apply") then okerr("INVALID_INPUT"; "op"; "preview")
		elif (($d.scope | type) != "array") or ($d.scope | length) != 1 or (($d.scope[0] | type) != "string") then okerr("INVALID_REQUEST"; "scope"; "preview")
		elif ($d.scope[0] != "update.package" and $d.scope[0] != "update.core") then okerr("SCOPE_DENIED"; "scope.0"; "preview")
		elif (($d.changes | type) != "array") then okerr("INVALID_REQUEST"; "changes"; "preview")
		elif ([ $d.changes[]? | type == "object" and ((keys | sort) == ["after","before","field"]) and (.field | type == "string") and (.before | type == "string") and (.after | type == "string") ] | all(. == true) | not) then okerr("INVALID_REQUEST"; "changes"; "preview")
		elif ($d.inputHandle != null and (($d.inputHandle | is_id) | not)) then okerr("INVALID_INPUT"; "inputHandle"; "preview")
		elif ($d.grantId != null and (($d.grantId | is_id) | not)) then okerr("INVALID_INPUT"; "grantId"; "preview")
		else
			(reduce range(0; ($d.changes | length)) as $i ({seen:{}, dup:-1, bad:-1, badTask:false, mode:null, taskId:null};
				($d.changes[$i]) as $c | ($c.field) as $f |
				if (.seen | has($f)) then (if .dup < 0 then .dup = $i else . end)
				elif ($f != "update.mode" and $f != "update.taskId") then (if .bad < 0 then .bad = $i else . end)
				else
					.seen[$f] = true
					| if $f == "update.mode" then .mode = $c.after
					  elif $f == "update.taskId" then (if ($c.after | is_id) then .taskId = $c.after else .badTask = true end)
					  else . end
				end
			)) as $ck |
			if $ck.dup >= 0 then okerr("INVALID_REQUEST"; ("changes." + ($ck.dup | tostring) + ".field"); "preview")
			elif $ck.bad >= 0 then okerr("SCOPE_DENIED"; ("changes." + ($ck.bad | tostring) + ".field"); "preview")
			elif $ck.badTask then okerr("TASK_INVALID"; "taskId"; "preview")
			else
				{ __ok: {
					baseRevision: $d.baseRevision, epoch: $d.epoch, op: $d.op, scope: [$d.scope[0]], changes: [],
					taskId: $ck.taskId, inputHandle: $d.inputHandle, grantId: $d.grantId,
					hintMode: $ck.mode
				  } }
			end
		end
	end
	' "${work}/req.raw" > "${work}/validated.json" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }

	if ! "${jq_bin}" -e 'has("__ok")' "${work}/validated.json" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/validated.json")" "$("${jq_bin}" -r '.path' "${work}/validated.json")" "$("${jq_bin}" -r '.retry' "${work}/validated.json")" "0" "" "" ""
		return 0
	fi
	"${jq_bin}" -c '.__ok | {baseRevision, epoch, op, scope, changes}' "${work}/validated.json" > "${work}/d.json" 2>/dev/null

	local scope mode hint_mode raw_ih raw_gid ih_hash="" gh_hash=""
	scope="$("${jq_bin}" -r '.scope[0]' "${work}/d.json")"
	hint_mode="$("${jq_bin}" -r '.__ok.hintMode // ""' "${work}/validated.json")"
	raw_ih="$("${jq_bin}" -r '.__ok.inputHandle // ""' "${work}/validated.json")"
	raw_gid="$("${jq_bin}" -r '.__ok.grantId // ""' "${work}/validated.json")"
	[ -n "${raw_ih}" ] && ih_hash="$(printf '%s' "${raw_ih}" | fss4_sha256_stdin "${sha_bin}")"
	[ -n "${raw_gid}" ] && gh_hash="$(printf '%s' "${raw_gid}" | fss4_sha256_stdin "${sha_bin}")"
	if [ -n "${hint_mode}" ]; then
		mode="${hint_mode}"
	else
		if [ "${scope}" = "update.core" ]; then
			mode="core"
		else
			fss4_update_load_scope_state "${work}/ss.mode.json" >/dev/null 2>&1 || true
			local inc_flag="false"
			[ -f "${work}/ss.mode.json" ] && inc_flag="$("${jq_bin}" -r 'if (.candidate.incrementalInstall // false) == true then "true" else "false" end' "${work}/ss.mode.json" 2>/dev/null)"
			[ "${inc_flag}" = "true" ] && mode="incremental" || mode="full"
		fi
	fi

	local req_task_id
	req_task_id="$("${jq_bin}" -r '.__ok.taskId // ""' "${work}/validated.json")"
	"${jq_bin}" -cn --slurpfile d "${work}/d.json" --arg rt "${req_task_id}" --arg ihh "${ih_hash}" --arg ghh "${gh_hash}" \
		'($d[0]) as $x | {baseRevision: $x.baseRevision, epoch: $x.epoch, op: $x.op, reqTaskId: (if $rt == "" then null else $rt end),
		  inputHandleHash: (if $ihh == "" then null else $ihh end), grantHash: (if $ghh == "" then null else $ghh end),
		  snapshotId: "", fromPlan: 0}' \
		> "${work}/plan_base.json" 2>/dev/null || return 0

	if ! fss4_update_verify_core "${scope}" "${mode}" "${work}/plan_base.json" "${work}" "${work}/fault.json" "${work}/core.json"; then
		if [ -s "${work}/fault.json" ]; then
			local fc fp fr fe fo
			fc="$("${jq_bin}" -r '.code' "${work}/fault.json")"
			fp="$("${jq_bin}" -r '.path' "${work}/fault.json")"
			fr="$("${jq_bin}" -r '.retry' "${work}/fault.json")"
			fe="$("${jq_bin}" -r '.expected // ""' "${work}/fault.json")"
			fo="$("${jq_bin}" -r '.observed // ""' "${work}/fault.json")"
			fss4_exec_emit_fault "${method}" "${fc}" "${fp}" "${fr}" "0" "" "${fe}" "${fo}"
		else
			fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "candidate" "repair" "0" "" "" ""
		fi
		return 0
	fi

	local input_digest plan_id expires_at="" budget_bytes
	input_digest="$("${jq_bin}" -r '.inputDigest' "${work}/core.json")"
	plan_id="P${input_digest}"
	expires_at="$(fss4_update_expires_iso)"
	"${jq_bin}" -cn --slurpfile c "${work}/core.json" --arg idg "${input_digest}" --arg pid "${plan_id}" --arg ex "${expires_at}" \
		'{v:1, method:"change.preview", kind:"response",
		  data: ($c[0].core + {planId:$pid, inputDigest:$idg, expiresAt:(if $ex == "" then null else $ex end), ttlSec:300})}' 2>/dev/null

	if [ -n "${FSS4_PREVIEW_META_OUT:-}" ]; then
		budget_bytes="$("${jq_bin}" -r '.space.tmpPeakBytes + .space.rollbackReserveBytes' "${work}/core.json")"
		fss4_update_is_uint "${budget_bytes}" || budget_bytes=0
		"${jq_bin}" -cn --argjson bb "${budget_bytes}" --arg ihh "${ih_hash}" --arg ghh "${gh_hash}" '
			{budgetBytes:$bb}
			+ (if $ihh != "" then {inputHandleHash:$ihh} else {} end)
			+ (if $ghh != "" then {grantHash:$ghh} else {} end)
		' > "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
	fi
	return 0
)

fss4_update_precheck() {
	umask 077
	local plan_file="$1" plan_rec_file="$2" rec_file="$3" work="$4" fault_out="$5"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	mkdir -p "${work}" 2>/dev/null && chmod 700 "${work}" 2>/dev/null || return 1

	local scope mode pr_ihh="" pr_ghh=""
	scope="$("${jq_bin}" -r '.scope[0] // ""' "${plan_file}" 2>/dev/null)"
	case "${scope}" in update.package|update.core) ;; *)
		fss4_update_fault_data "${fault_out}" "SCOPE_DENIED" "scope.0" "preview"; return 1 ;;
	esac
	mode="$("${jq_bin}" -r '[.changes[]? | select(.field == "update.mode") | .after][0] // ""' "${plan_file}" 2>/dev/null)"
	pr_ihh="$("${jq_bin}" -r '.inputHandleHash // ""' "${plan_rec_file}" 2>/dev/null || true)"
	pr_ghh="$("${jq_bin}" -r '.grantHash // ""' "${plan_rec_file}" 2>/dev/null || true)"
	"${jq_bin}" -c --arg ihh "${pr_ihh}" --arg ghh "${pr_ghh}" \
		'{baseRevision, epoch, op, snapshotId, fromPlan:1, reqTaskId:null,
		  inputHandleHash:(if $ihh == "" then null else $ihh end),
		  grantHash:(if $ghh == "" then null else $ghh end)}' "${plan_file}" > "${work}/plan_base.json" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "INVALID_REQUEST" "plan" "preview"; return 1;
	}

	if ! fss4_update_verify_core "${scope}" "${mode}" "${work}/plan_base.json" "${work}" "${fault_out}" "${work}/core.json"; then
		[ -s "${fault_out}" ] || fss4_update_fault_data "${fault_out}" "CONFLICT" "plan" "preview"
		return 1
	fi

	if ! "${jq_bin}" -e --slurpfile c "${work}/core.json" --arg sc "${scope}" '
		(.inputDigest == $c[0].inputDigest) and (.changes == $c[0].core.changes) and (.scope == [$sc]) and (.op == "apply")
	' "${plan_file}" >/dev/null 2>&1; then
		fss4_update_fault_data "${fault_out}" "CONFLICT" "inputDigest" "preview"
		return 1
	fi

	local pd_file pd_digest rec_preimage
	pd_file="$("${jq_bin}" -r '.preimageDataFile // ""' "${rec_file}" 2>/dev/null)"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${rec_file}" 2>/dev/null)"
	case "${pd_file}" in preimage-*.json) ;; *)
		fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;;
	esac
	case "${pd_file}" in */*|*..*) fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	rec_preimage="${FSS4_TXN_DIR}/recovery/${pd_file}"
	if [ ! -f "${rec_preimage}" ] || [ -L "${rec_preimage}" ] || ! fss4_update_is_hex64 "${pd_digest}" || \
	   [ "$("${jq_bin}" -r '.verified // false' "${rec_file}")" != "true" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${rec_preimage}" 2>/dev/null)" != "${pd_digest}" ]; then
		fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"
		return 1
	fi
	return 0
}

# ---- exec-internal helpers (only called inside fss4_update_exec subshell) ----

fss4_upd_step() {
	local st="$1" oc="$2" sf="${FSS4_UPD_OUT}/stages.json" next="${FSS4_UPD_WORK}/stages.next.json"
	"${FSS4_UPD_JQ}" -cn --arg s "${st}" --arg o "${oc}" --slurpfile old "${sf}" \
		'($old[0] // []) + [{stage:$s, outcome:$o}]' > "${next}" 2>/dev/null && mv -f "${next}" "${sf}" 2>/dev/null
}

# Args: out state saved loaded_json run comp_json guard rollback next fcode fpath [boot wan]
fss4_upd_receipt() {
	local out="$1" st="$2" sv="$3" ld="$4" rn="$5" comp="$6" g="$7" rb="$8" nx="$9" fc="${10}" fp="${11}"
	local boot="${12:-${FSS4_UPD_BOOT}}" wan="${13:-${FSS4_UPD_WAN}}"
	[ "${ld}" != "" ] || ld="null"
	fss4_update_is_uint "${sv}" || return 1
	fss4_update_is_uint "${rn}" || return 1
	fss4_update_is_uint "${wan}" || return 1
	"${FSS4_UPD_JQ}" -cn --arg rid "${FSS4_UPD_RID}" --arg st "${st}" \
		--argjson sv "${sv}" --argjson ld "${ld}" --argjson rn "${rn}" \
		--arg comp "${comp}" --arg g "${g}" --arg rb "${rb}" --arg nx "${nx}" \
		--arg fc "${fc}" --arg fp "${fp}" --arg b "${boot}" --argjson w "${wan}" \
		'{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		  components:($comp | fromjson), guardState:$g, rollback:$rb, nextAction:$nx,
		  failure:(if $fc == "" then null else {code:$fc, path:$fp} end)}' > "${out}" 2>/dev/null || return 1
	"${FSS4_UPD_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

fss4_upd_m_load() {
	local out="$1" target
	target="$(fss4_update_scope_state_path)" || return 1
	if [ -f "${target}" ] && [ ! -L "${target}" ]; then
		"${FSS4_UPD_JQ}" -e -c '.' "${target}" > "${out}" 2>/dev/null
	else
		cp "${FSS4_UPD_INIT_SS}" "${out}" 2>/dev/null
	fi
}

fss4_upd_m_save() {
	# CAS write of simulated scopeState against tracked FSS4_UPD_SS_HASH; updates FSS4_UPD_SS_HASH on success.
	FSS4_UPD_CAS_CONFLICT=0
	local target cur_disk
	target="$(fss4_update_scope_state_path)" || { FSS4_UPD_SS_WRITE_ERROR=1; return 1; }
	if fss4_update_scope_state_write_cas "${FSS4_UPD_SS_HASH:-}" "$1"; then
		cur_disk="$(fss4_update_scope_state_disk_hash "${target}" 2>/dev/null)" || { FSS4_UPD_SS_WRITE_ERROR=1; return 1; }
		FSS4_UPD_SS_HASH="${cur_disk}"
		return 0
	fi
	cur_disk=""
	if [ -f "${target}" ] && [ ! -L "${target}" ]; then
		cur_disk="$(fss4_update_scope_state_disk_hash "${target}" 2>/dev/null)"
	elif [ -z "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ] && [ -n "${FSS4_UPD_INIT_SS:-}" ]; then
		cur_disk="$(fss4_update_scope_state_disk_hash "${FSS4_UPD_INIT_SS}" 2>/dev/null)"
	fi
	FSS4_UPD_SS_WRITE_ERROR=1
	if [ -n "${cur_disk}" ] && [ "${cur_disk}" != "${FSS4_UPD_SS_HASH:-}" ]; then
		FSS4_UPD_CAS_CONFLICT=1
		FSS4_UPD_SS_CAS_FAILED=1
	fi
	return 1
}

fss4_upd_journal_patch() {
	# $1 = jq filter program fragment modifying journal, extra jq args in remaining params handled by caller wrapper
	local filter="$1" next="${FSS4_UPD_WORK}/j.next.json"
	shift
	"${FSS4_UPD_JQ}" -c "$@" "${filter}" "${FSS4_UPD_JFILE}" > "${next}" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${FSS4_UPD_JFILE}" "${next}"
}

fss4_upd_set_guard() {
	local reason="$1"
	if [ "${FSS4_UPD_F_GUARD_FAIL:-0}" = "1" ]; then
		FSS4_UPD_GSTATE="unknown"
		return 0
	fi
	export FSS4_TXN_ROOT="${FSS4_TXN_ROOT:-${FSS4_TXN_DIR}}"
	fss4_txn_set_guard_and_verify "active" "${FSS4_UPD_RID}" "${reason}" "${FSS4_UPD_WORK}/guard.flag"
	FSS4_UPD_GSTATE="$(cat "${FSS4_UPD_WORK}/guard.flag" 2>/dev/null)"
	case "${FSS4_UPD_GSTATE}" in active|unknown) ;; *) FSS4_UPD_GSTATE="unknown" ;; esac
}

# Args: code path rollback_state comp_json next_action
fss4_upd_emit_protected() {
	local code="$1" fpath="$2" rb_state="$3" comp="$4" next="${5:-reconcile}"
	local sv="${FSS4_UPD_OLD_SAVED}" rn="${FSS4_UPD_OLD_RUN}" boot="${FSS4_UPD_BOOT}" wan="${FSS4_UPD_WAN}"
	fss4_upd_set_guard "${code}"
	if fss4_txn_load_evidence "${FSS4_UPD_WORK}/prot_ev" >/dev/null 2>&1; then
		sv="$("${FSS4_UPD_JQ}" -r '.savedRevision' "${FSS4_UPD_WORK}/prot_ev/evidence.json")"
		rn="$("${FSS4_UPD_JQ}" -r '.epoch.runEpoch' "${FSS4_UPD_WORK}/prot_ev/evidence.json")"
		boot="$("${FSS4_UPD_JQ}" -r '.epoch.bootId' "${FSS4_UPD_WORK}/prot_ev/evidence.json")"
		wan="$("${FSS4_UPD_JQ}" -r '.epoch.wanEpoch' "${FSS4_UPD_WORK}/prot_ev/evidence.json")"
	fi
	fss4_upd_journal_patch '.phase = "protected" | .lastFailure = $fc' --arg fc "${code}" >/dev/null 2>&1 || true
	fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "protected" "${sv}" "null" "${rn}" "${comp}" "${FSS4_UPD_GSTATE}" "${rb_state}" "${next}" "${code}" "${fpath}" "${boot}" "${wan}"
}

# Unrecovered registration failure after files replaced: write guard.json, keep snapshot retained, emit protected + reconcile.
fss4_upd_emit_reg_repairable() {
	local comp="$1" sv="${FSS4_UPD_OLD_SAVED}" rn="${FSS4_UPD_OLD_RUN}" boot="${FSS4_UPD_BOOT}" wan="${FSS4_UPD_WAN}"
	fss4_upd_set_guard "REGISTRATION_UNRECOVERED"
	fss4_upd_journal_patch '.phase = "registration_failed" | .lastFailure = "REGISTRATION_UNRECOVERED"' >/dev/null 2>&1 || true
	if fss4_txn_load_evidence "${FSS4_UPD_WORK}/regfail_ev" >/dev/null 2>&1; then
		sv="$("${FSS4_UPD_JQ}" -r '.savedRevision' "${FSS4_UPD_WORK}/regfail_ev/evidence.json")"
		rn="$("${FSS4_UPD_JQ}" -r '.epoch.runEpoch' "${FSS4_UPD_WORK}/regfail_ev/evidence.json")"
		boot="$("${FSS4_UPD_JQ}" -r '.epoch.bootId' "${FSS4_UPD_WORK}/regfail_ev/evidence.json")"
		wan="$("${FSS4_UPD_JQ}" -r '.epoch.wanEpoch' "${FSS4_UPD_WORK}/regfail_ev/evidence.json")"
	fi
	fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "protected" "${sv}" "null" "${rn}" "${comp}" \
		"${FSS4_UPD_GSTATE}" "not_attempted" "reconcile" "REGISTRATION_UNRECOVERED" "registration" "${boot}" "${wan}"
}

# Segment readbacks: each reloads from disk independently. Return 0 pass / 1 fail and set global result.
fss4_upd_rb_files() {
	local cf="${FSS4_UPD_WORK}/rb_files.ss.json"
	fss4_upd_m_load "${cf}" || return 1
	"${FSS4_UPD_JQ}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '
		. as $m | ($c[0]) as $x |
		([ $x.placeMap | to_entries[] | select(.value != ($m.files[.key].sha256 // "")) ] | length) == 0 and
		(if $x.xrayLinkTarget != "" then ($m.files[$x.xrayLinkPath].link // "") == $x.xrayLinkTarget else true end)
	' "${cf}" >/dev/null 2>&1
}

fss4_upd_rb_registration() {
	local cf="${FSS4_UPD_WORK}/rb_reg.ss.json"
	fss4_upd_m_load "${cf}" || return 1
	"${FSS4_UPD_JQ}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '
		(.registration.version == $c[0].targetVersion) and (.registration.install == "4") and (.registration.module == "shadowsocks")
	' "${cf}" >/dev/null 2>&1
}

# Sets FSS4_UPD_RB_SAVED, FSS4_UPD_RB_LOADED, FSS4_UPD_RB_RUN, FSS4_UPD_RB_STORE_HASH from disk evidence.
fss4_upd_rb_version() {
	local outdir="${FSS4_UPD_WORK}/rb_ver_ev" jq_bin="$FSS4_UPD_JQ"
	rm -rf "${outdir}" 2>/dev/null || true
	fss4_txn_load_evidence "${outdir}" >/dev/null 2>&1 || return 1
	FSS4_UPD_RB_STORE_HASH="${FSS4_STORE_HASH}"
	FSS4_UPD_RB_SAVED="$("${jq_bin}" -r '.savedRevision' "${outdir}/evidence.json")"
	FSS4_UPD_RB_LOADED="$("${jq_bin}" -r '.loadedRevision | tostring' "${outdir}/evidence.json")"
	FSS4_UPD_RB_RUN="$("${jq_bin}" -r '.epoch.runEpoch' "${outdir}/evidence.json")"
	"${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '.kv.ss_basic_version_local == $c[0].targetVersion' \
		"${FSS4_MOCK_STORE_FILE}" >/dev/null 2>&1
}

fss4_upd_rb_comm() {
	local cf="${FSS4_UPD_WORK}/rb_comm.ss.json"
	fss4_upd_m_load "${cf}" || return 1
	"${FSS4_UPD_JQ}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '
		. as $m | ($c[0]) as $x |
		($x.placeNonXrayEntries[$x.commPath].sha256 // $x.oldWsSha) as $expWsSha |
		($m.comm.path // $x.commPath) as $cp |
		($m.files[$cp] | if (.link | type) == "string" then $m.files[.link] else . end) as $wsFile |
		($m.comm.running == true) and ($m.comm.port == $x.commPort) and ($m.comm.port > 0) and
		($wsFile != null) and (($wsFile.sha256 // "") == $expWsSha)
	' "${cf}" >/dev/null 2>&1
}

# Args: expected_xray_sha min_stable_ticks expected_binary_path. Checks ownership, port exclusivity, liveness and path.
fss4_upd_rb_runtime() {
	local exp_sha="$1" min_st="$2" bin_path="$3" cf="${FSS4_UPD_WORK}/rb_rt.ss.json"
	fss4_upd_m_load "${cf}" || return 1
	"${FSS4_UPD_JQ}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" --arg es "${exp_sha}" --arg xp "${bin_path}" --argjson ms "${min_st}" '
		. as $m | ($c[0]) as $x |
		if $x.origEnabled then
			($m.service.pid) as $spid |
			([ $m.processes[]? | select(.pid == $spid and .alive == true) ]) as $own |
			($m.service.running == true) and
			($own | length) == 1 and
			([ $m.processes[]? | select(.alive == true and .port == $x.expectedPort) ] | length) == 1 and
			($own[0] | .name == "xray" and .owner == $x.expectedOwner and .port == $x.expectedPort and .path == $xp and (.stableTicks // 0) >= $ms) and
			(($m.files[$xp].sha256 // "") == $es) and (($m.files[$xp].sizeBytes // 0) > 0)
		else
			($m.service.running == false) and
			([ $m.processes[]? | select(.alive == true and (.name == "xray" or .owner == $x.expectedOwner)) ] | length) == 0 and
			(($m.counters.startCalls // 0) == $x.initStartCalls)
		end
	' "${cf}" >/dev/null 2>&1
}

# Config (excluding version key) preserved check between two full store JSON files.
fss4_upd_cfg_same() {
	local a="$1" b="$2" ha hb
	ha="$("${FSS4_UPD_JQ}" -cS '.kv | del(.ss_basic_version_local)' "${a}" | fss4_sha256_stdin "${FSS4_UPD_SHA}")" || return 1
	hb="$("${FSS4_UPD_JQ}" -cS '.kv | del(.ss_basic_version_local)' "${b}" | fss4_sha256_stdin "${FSS4_UPD_SHA}")" || return 1
	[ -n "${ha}" ] && [ "${ha}" = "${hb}" ]
}


# Simulated liveness stability probe across 3 persisted ticks. $1 = "1" allow core_exit fault on candidate.
fss4_upd_stability() {
	local allow_faults="$1" jq_bin="$FSS4_UPD_JQ" rh="$FSS4_UPD_RHASH" t=1 mcur mnext spid
	mcur="${FSS4_UPD_WORK}/stab.cur.json"; mnext="${FSS4_UPD_WORK}/stab.next.json"
	while [ "${t}" -le 3 ]; do
		fss4_upd_m_load "${mcur}" || return 1
		if [ "${allow_faults}" = "1" ] && [ "${FSS4_UPD_F_CORE_EXIT:-0}" = "1" ] && [ "${t}" -eq 2 ]; then
			"${jq_bin}" -c --arg rh "${rh}" '
				.service.running = false |
				.processes = ((.processes // []) | map(if ((.runTag // "") == $rh and .name == "xray") then (.alive = false | .exitCode = 1) else . end))
			' "${mcur}" > "${mnext}" 2>/dev/null && fss4_upd_m_save "${mnext}" || return 1
			cp "${mnext}" "${mcur}" 2>/dev/null || true
		fi
		"${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '
			. as $m | ($c[0]) as $x |
			if $x.origEnabled then
				$m.service.running == true and ([ $m.processes[]? | select(.pid == $m.service.pid and .alive == true) ] | length) == 1
			else true end
		' "${mcur}" >/dev/null 2>&1 || return 1
		"${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" '
			. as $m | ($c[0]) as $x |
			if $x.origEnabled then
				$m.service.pid as $sp |
				.processes = ((.processes // []) | map(if .pid == $sp then (.stableTicks = ((.stableTicks // 0) + 1)) else . end))
			else . end
		' "${mcur}" > "${mnext}" 2>/dev/null || return 1
		fss4_upd_m_save "${mnext}" || return 1
		t=$((t + 1))
	done
	return 0
}

# Compatible rollback of files, dependencies, registration, comm, service and store version.
# $1 cause_code, $2 cause_path. Always writes receipt.json and returns 0 (or 1 only if receipt build fails).
# Materialize the complete private preimage, including non-text dependencies.
# Only scopeState (pinned by #107) selects this mode. No client path, archive
# extraction or execution. The result is an isolated tree, never a live mount.
# Internal recovery step under #107. Never activate the sandbox image on an
# installed system. The original candidate is retained across both renames.
fss4_upd_activate_tree() (
	[ "${FSS4_TEST_MODE:-0}" = 1 ] && [ -n "${FSS4_MOCK_STORE_FILE:-}" ] || return 1
	local base active saved next path expected
	fss4_update_is_hex64 "$FSS4_UPD_RHASH" || return 1
	base="$FSS4_TXN_DIR/update-images/$FSS4_UPD_RHASH"
	active="$base/active"; saved="$base/displaced"; next="$base/restored"
	[ "$(readlink -f "$base")" = "$base" ] && [ "$(stat -c %a "$base")" = 700 ] || return 1
	for path in "$active" "$saved" "$next"; do
		[ ! -L "$path" ] || return 1
		[ ! -e "$path" ] || { [ -d "$path" ] && [ "$(stat -c %u "$path")" = "$(id -u)" ] &&
			[ "$(stat -c %a "$path")" = 700 ]; } || return 1
	done
	expected="$("$FSS4_UPD_JQ" -er --arg id "$FSS4_UPD_RID" 'select(.requestId==$id) | .binaryBackupDigest' "$FSS4_UPD_JFILE")" || return 1
	[ "$(fss4_update_sha_file "$FSS4_UPD_BFILE" "$FSS4_UPD_SHA")" = "$expected" ] || return 1
	if [ -d "$next" ]; then
		fss4_upd_recovery_image staged || return 1
		if [ ! -d "$saved" ]; then
			[ -d "$active" ] && mv "$active" "$saved" && sync || return 1
		fi
		[ ! -e "$active" ] && mv "$next" "$active" && sync || return 1
	fi
	[ -d "$saved" ] && [ -d "$active" ] && fss4_upd_recovery_image active
)

fss4_upd_recovery_image() (
	umask 077
	local mode="$1" base src tmp dest list file path sum size bits from to count
	fss4_update_is_hex64 "$FSS4_UPD_RHASH" || return 1
	base="$FSS4_TXN_DIR/update-images/$FSS4_UPD_RHASH"
	src="$base/before"
	dest="$base/restored"
	list="$FSS4_UPD_WORK/image.tsv"
	if [ "$mode" = restore ] && [ "${FSS4_UPD_ACTIVATE:-false}" = true ] &&
		{ [ -d "$dest" ] || [ -d "$base/displaced" ]; }; then
		fss4_upd_activate_tree
		return $?
	fi
	for path in "$base" "$src"; do
		[ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] &&
			[ "$(stat -c %a "$path")" = 700 ] && [ "$(stat -c %u "$path")" = "$(id -u)" ] || return 1
	done
	case "$mode" in
		staged) src="$dest" ;;
		active) src="$base/active" ;;
		check|restore) [ ! -e "$dest" ] && [ ! -L "$dest" ] || return 1 ;;
		*) return 1 ;;
	esac
	[ "$(readlink -f "$src")" = "$src" ] || return 1
	"$FSS4_UPD_JQ" -er '
	  . as $b | .files as $f |
	  select(.kind == "fss4-update-binbackup" and ($f|length)>0 and
	    ($f[$b.xrayResolved] != null) and $f["/koolshare/bin/websocketd"] != null and
	    $f["/koolshare/ss/ssconfig.sh"] != null and $f["/koolshare/ss/version"] != null and
	    all(.deps[]; . as $d | $f[$d] != null) and
	    all($f | to_entries[];
	      (.key | test("^(/koolshare/([A-Za-z0-9_-][A-Za-z0-9._+-]*/)*[A-Za-z0-9_-][A-Za-z0-9._+-]*|/data/xray)$")) and
	      (if .value.link != null then .key=="/koolshare/bin/xray" and .value.link=="/data/xray" and $b.xrayResolved=="/data/xray"
	       else (.value.sha256|test("^[a-f0-9]{64}$")) and (.value.sizeBytes|type=="number" and .>0 and floor==.) end))) |
	  $f | to_entries[] | [.key, (if .value.link then "link" else .value.sha256 end), (.value.sizeBytes // 0)] | @tsv
	' "$FSS4_UPD_BFILE" > "$list" || return 1
	if [ "$mode" = restore ]; then
		tmp="$(fss4_mktemp_dir recovery "$base")" || return 1
		trap 'rm -rf "$tmp"' EXIT
	fi
	if [ "$mode" = staged ] || [ "$mode" = active ]; then
		# Recheck the complete file set, including unexpected links and FIFOs.
		find "$src" ! -type d -print > "$FSS4_UPD_WORK/image.entries" || return 1
		[ "$(wc -l < "$FSS4_UPD_WORK/image.entries")" -eq "$(wc -l < "$list")" ] || return 1
	fi
	count=0
	while IFS="$(printf '\t')" read -r path sum size; do
		from="$src$path"
		[ "$(readlink -f "${from%/*}")" = "${from%/*}" ] || return 1
		if [ "$sum" = link ]; then
			[ "$(readlink "$from")" = ../../data/xray ] || return 1
			continue
		fi
		[ "$(stat -c '%s:%h' "$from")" = "$size:1" ] &&
			[ "$(fss4_update_sha_file "$from" "$FSS4_UPD_SHA")" = "$sum" ] || return 1
		bits="$(stat -c %a "$from")" || return 1
		if [ "$mode" = staged ] || [ "$mode" = active ]; then
			[ "$(stat -c %a "$base/before$path")" = "$bits" ] || return 1
		fi
		case "$bits" in 600|644|700|755) ;; *) return 1 ;; esac
		case "$path" in /data/xray|*/bin/xray|*/bin/websocketd|*/ssconfig.sh) [ -x "$from" ] || return 1 ;; esac
		count=$((count + 1))
		if [ "$mode" = restore ]; then
			to="$tmp$path"
			mkdir -p "${to%/*}" && cp "$from" "$to" && chmod "$bits" "$to" &&
				[ "$(fss4_update_sha_file "$to" "$FSS4_UPD_SHA")" = "$sum" ] &&
				[ "$(stat -c '%s:%a' "$to")" = "$size:$bits" ] || return 1
		fi
	done < "$list"
	[ "$count" -gt 0 ] && [ "$(cat "$src/koolshare/ss/version")" = "$("$FSS4_UPD_JQ" -r .version "$FSS4_UPD_BFILE")" ] || return 1
	if [ "$mode" = restore ]; then
		if [ "$("$FSS4_UPD_JQ" -r .xrayResolved "$FSS4_UPD_BFILE")" = /data/xray ]; then
			ln -s ../../data/xray "$tmp/koolshare/bin/xray" &&
				[ "$(readlink -f "$tmp/koolshare/bin/xray")" = "$tmp/data/xray" ] || return 1
		fi
		mv "$tmp" "$dest" || return 1
		trap - EXIT
		if [ "${FSS4_UPD_ACTIVATE:-false}" = true ]; then fss4_upd_activate_tree || return 1; fi
	fi
)

fss4_upd_rollback() {
	local cause_code="$1" cause_path="$2" jq_bin="$FSS4_UPD_JQ" sha_bin="$FSS4_UPD_SHA"
	local work="$FSS4_UPD_WORK" rb_ok=1 b_sha cur_h
	local pre_code="OLD_BINARY_UNRECOVERABLE" pre_rb="failed"
	if [ "${FSS4_UPD_F_RB_COMPAT}" != "1" ]; then
		pre_code="ROLLBACK_INCOMPATIBLE"; pre_rb="unavailable"
	elif [ "${FSS4_UPD_F_UNDO}" != "1" ] || [ "${FSS4_UPD_F_RB_FAIL}" != "0" ]; then
		pre_code="ROLLBACK_UNVERIFIED"; pre_rb="failed"
	fi
	if [ "${FSS4_UPD_CAS_CONFLICT:-0}" = "1" ] || [ "${FSS4_UPD_SS_CAS_FAILED:-0}" = "1" ]; then
		fss4_upd_emit_protected "CAS_CONFLICT" "scopeState" "not_attempted" \
			'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unknown"}' "reconcile"
		return $?
	fi
	fss4_upd_step "rollback" "intent" || true

	b_sha="$(fss4_sha256_stdin "${sha_bin}" < "${FSS4_UPD_BFILE}" 2>/dev/null)" || b_sha=""
	"${jq_bin}" -c '.' "${FSS4_UPD_BFILE}" > "${work}/bk.json" 2>/dev/null || rb_ok=0
	local j_bd=""
	j_bd="$("${jq_bin}" -r '.binaryBackupDigest // ""' "${FSS4_UPD_JFILE}" 2>/dev/null)"
	if [ -z "${b_sha}" ] || [ "${b_sha}" != "${j_bd}" ]; then
		rb_ok=0; pre_code="OLD_BINARY_UNRECOVERABLE"; pre_rb="failed"
	fi
	if [ "${FSS4_UPD_F_OLD_UNREC}" != "0" ]; then
		rb_ok=0; pre_code="OLD_BINARY_UNRECOVERABLE"; pre_rb="failed"
	fi
	if [ "${FSS4_UPD_F_UNDO}" != "1" ] || [ "${FSS4_UPD_F_RB_COMPAT}" != "1" ] || [ "${FSS4_UPD_F_RB_FAIL}" != "0" ]; then
		rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ] && [ -f "${work}/bk.json" ]; then
		# Verify old binary content/digest and dependencies exist in the verified binary backup (config snapshot is not enough).
		local bk_old_sha="bk_ok"
		bk_old_sha="$("${jq_bin}" -r --slurpfile c "${FSS4_UPD_CORE_JSON}" '
			. as $b | ($c[0]) as $x |
			if ($b.arch != $x.arch) or ($b.pkgType != $x.pkgType) then "arch_pkg"
			elif (($b.files[$b.xrayResolved].sizeBytes // 0) <= 0) or ($b.files[$b.xrayResolved].sha256 // "") != $x.oldXraySha then "old_missing"
			elif ([ ($b.deps // [])[] | . as $dp | select(($b.files[$dp] == null) or (($b.files[$dp].sizeBytes // 0) <= 0)) ] | length) > 0 then "deps"
			else "ok" end
		' "${work}/bk.json" 2>/dev/null)"
		if [ "${bk_old_sha}" != "ok" ]; then rb_ok=0; fi
		# Recompute sha256 of backup old binary bytes when content is stored.
		local has_content calc_bk_sha
		has_content="$("${jq_bin}" -r '(.files[.xrayResolved].content | type) == "string"' "${work}/bk.json")"
		if [ "${has_content}" = "true" ]; then
			calc_bk_sha="$("${jq_bin}" -rj '.files[.xrayResolved].content' "${work}/bk.json" | fss4_sha256_stdin "${sha_bin}")"
			local want_bk_sha
			want_bk_sha="$("${jq_bin}" -r '.files[.xrayResolved].sha256 // ""' "${work}/bk.json")"
			[ "${calc_bk_sha}" = "${want_bk_sha}" ] || rb_ok=0
		fi
	fi

	if [ "$rb_ok" = 1 ] && [ "${FSS4_UPD_HAS_IMAGE:-false}" = true ] &&
		! fss4_upd_recovery_image restore; then
		rb_ok=0
		pre_code=ROLLBACK_UNVERIFIED
	fi
	if [ "${rb_ok}" != "1" ]; then
		fss4_upd_step "rollback_files" "failed"
		fss4_upd_step "rollback_readback" "unverified"
		fss4_upd_emit_protected "${pre_code}" "rollback" "${pre_rb}" \
			'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"failed"}' "reconcile"
		return $?
	fi

	# 1. Restore files, registration, comm and process/service state from binary backup.
	fss4_upd_m_load "${work}/rb_m.cur.json" || { fss4_upd_emit_protected "ROLLBACK_UNVERIFIED" "rollback" "failed" '{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unknown"}'; return $?; }
	"${jq_bin}" -cn --slurpfile cur "${work}/rb_m.cur.json" --slurpfile b "${work}/bk.json" --slurpfile c "${FSS4_UPD_CORE_JSON}" --arg rh "${FSS4_UPD_RHASH}" '
		($cur[0]) as $m | ($b[0]) as $bk | ($c[0]) as $x |
		($m.files + ($bk.files // {})) as $f1 |
		(reduce (($x.touchedKeys - ($bk.files | keys))[]) as $k ($f1; del(.[$k]))) as $f2 |
		($bk.service.pid // 4100) as $opid |
		($x.expectedOwner) as $owner |
		($x.origXrayResolved) as $opath |
		($m + {
			files: $f2,
			registration: $bk.registration,
			comm: (($bk.comm // {}) + {handoffPhase: "restored", wsConnected: (if (($bk.comm | type) == "object" and ($bk.comm | has("wsConnected"))) then $bk.comm.wsConnected else true end)}),
			processes: (if $x.origEnabled then
				([ ($bk.processes // [])[] | select(.pid != $opid and (.port != $x.expectedPort or (.alive // false) != true)) ] +
				 [{pid:$opid, name:"xray", owner:$owner, path:$opath, port:$x.expectedPort, alive:true, stableTicks:0}])
				else ($bk.processes // []) end),
			service: (($bk.service // {}) + {running: $x.origEnabled, pid: (if $x.origEnabled then $opid else ($bk.service.pid // null) end)}),
			version: $x.curVersion
		}) |
		(if $x.origEnabled then .counters.startCalls = ((.counters.startCalls // 0) + 1) else . end) |
		.staging = ((.staging // {}) | del(.[$rh]))
	' > "${work}/rb_m.next.json" 2>/dev/null || rb_ok=0
	if [ "${rb_ok}" = "1" ]; then fss4_upd_m_save "${work}/rb_m.next.json" || rb_ok=0; fi

	# 2. Restore preimage kv/loadedKv/loadedRevision values with a NEW compensation savedRevision
	# so actual rollback actions always record businessWrites >= 1 (never net-diff 0).
	local rb_ns="" rb_pre_h="" cur_sv_now=""
	if [ "${rb_ok}" = "1" ]; then
		fss4_txn_load_evidence "${work}/rb_pre_store_ev" >/dev/null 2>&1 || rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ]; then
		rb_pre_h="${FSS4_STORE_HASH}"
		cur_sv_now="$("${jq_bin}" -r '.savedRevision' "${work}/rb_pre_store_ev/evidence.json")"
		rb_ns=$((cur_sv_now + 1))
		"${jq_bin}" -cn --slurpfile p "${FSS4_UPD_PREIMAGE_FULL}" --slurpfile c "${FSS4_UPD_CORE_JSON}" --argjson ns "${rb_ns}" '
			$p[0] | .savedRevision = $ns | .epoch.savedRevision = $ns |
			.epoch.runEpoch = (if $c[0].origEnabled then ($p[0].epoch.runEpoch + 1) else $p[0].epoch.runEpoch end)
		' > "${work}/rb_store.json" 2>/dev/null || rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ]; then
		cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || rb_ok=0
		[ "${cur_h}" = "${rb_pre_h}" ] || rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ]; then
		fss4_exec_store_write_doc "${rb_pre_h}" "${work}/rb_store.json" || rb_ok=0
	fi
	if [ "${rb_ok}" = "1" ]; then
		fss4_txn_load_evidence "${work}/rb_post_store_ev" >/dev/null 2>&1 || rb_ok=0
		[ "${FSS4_STORE_HASH}" = "${FSS4_EXPECT_STORE_HASH}" ] || rb_ok=0
	fi
	fss4_upd_step "rollback_store" "$( [ "${rb_ok}" = "1" ] && printf 'ok' || printf 'failed' )"

	# 3. Run stability probe on restored old service (without candidate faults) then 5 independent readbacks.
	if [ "${rb_ok}" = "1" ]; then
		fss4_upd_stability "0" || rb_ok=0
	fi
	fss4_upd_step "rollback_files" "$( [ "${rb_ok}" = "1" ] && printf 'ok' || printf 'failed' )"

	local r_f=0 r_r=0 st_rb_v=0 r_c=0 r_s=0 old_xsha old_xpath want_cv cur_kv_ver
	old_xsha="$("${jq_bin}" -r '.oldXraySha' "${FSS4_UPD_CORE_JSON}")"
	old_xpath="$("${jq_bin}" -r '.origXrayResolved' "${FSS4_UPD_CORE_JSON}")"
	want_cv="$("${jq_bin}" -r '.curVersion' "${FSS4_UPD_CORE_JSON}")"

	if fss4_upd_m_load "${work}/rb_old_files.ss.json" && "${jq_bin}" -e --slurpfile b "${work}/bk.json" \
		'. as $m | ($b[0].files // {}) as $bf | ([ $bf | to_entries[] | select((($m.files[.key].sha256 // null) != (.value.sha256 // null)) or (($m.files[.key].link // null) != (.value.link // null))) ] | length) == 0' \
		"${work}/rb_old_files.ss.json" >/dev/null 2>&1; then r_f=1; fi
	if fss4_upd_m_load "${work}/rb_old_reg.ss.json" && "${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" \
		'.registration.version == $c[0].curVersion and .registration.install == "4"' \
		"${work}/rb_old_reg.ss.json" >/dev/null 2>&1; then r_r=1; fi
	if fss4_txn_load_evidence "${work}/rb_st_ev2" >/dev/null 2>&1 && "${jq_bin}" -e -n \
		--slurpfile st "${FSS4_MOCK_STORE_FILE}" --slurpfile p "${FSS4_UPD_PREIMAGE_FULL}" --argjson ns "${rb_ns:-0}" \
		'($st[0]) as $s | ($p[0]) as $pre | $s.kv == $pre.kv and $s.loadedKv == $pre.loadedKv and ($s.loadedRevision == $pre.loadedRevision) and ($s.epoch.loadedRevision == $pre.epoch.loadedRevision) and ($s.savedRevision == $ns) and ($s.epoch.savedRevision == $ns) and ($s.savedRevision > $pre.savedRevision)' \
		>/dev/null 2>&1; then st_rb_v=1; fi
	if fss4_upd_m_load "${work}/rb_old_comm.ss.json" && "${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" \
		'. as $m | ($c[0]) as $x | ($m.comm.path // $x.commPath) as $cp | $m.comm.running == true and ($m.comm.port == $x.commPort) and (($m.files[$cp].sha256 // "") == $x.oldWsSha)' \
		"${work}/rb_old_comm.ss.json" >/dev/null 2>&1; then r_c=1; fi
	if fss4_upd_rb_runtime "${old_xsha}" 2 "${old_xpath}"; then r_s=1; fi
	[ "${FSS4_UPD_F_READBACK}" = "1" ] || { r_f=0; r_r=0; st_rb_v=0; r_c=0; r_s=0; }

	fss4_upd_step "rollback_files_readback" "$( [ "${r_f}" = "1" ] && printf 'readback' || printf 'failed' )"
	fss4_upd_step "rollback_reg_readback" "$( [ "${r_r}" = "1" ] && printf 'readback' || printf 'failed' )"
	fss4_upd_step "rollback_version_readback" "$( [ "${st_rb_v}" = "1" ] && printf 'readback' || printf 'failed' )"
	fss4_upd_step "rollback_comm_readback" "$( [ "${r_c}" = "1" ] && printf 'readback' || printf 'failed' )"
	fss4_upd_step "rollback_service_readback" "$( [ "${r_s}" = "1" ] && printf 'readback' || printf 'failed' )"

	local rb_s="${FSS4_UPD_OLD_SAVED}" rb_l="${FSS4_UPD_OLD_LOADED}" rb_rn="${FSS4_UPD_OLD_RUN}"
	if fss4_txn_load_evidence "${work}/rb_final_ev" >/dev/null 2>&1; then
		rb_s="$("${jq_bin}" -r '.savedRevision' "${work}/rb_final_ev/evidence.json")"
		rb_l="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/rb_final_ev/evidence.json")"
		rb_rn="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/rb_final_ev/evidence.json")"
	fi

	if [ "${r_f}" = "1" ] && [ "${r_r}" = "1" ] && [ "${st_rb_v}" = "1" ] && [ "${r_c}" = "1" ] && [ "${r_s}" = "1" ] && [ "${rb_ok}" = "1" ] && [ "${FSS4_UPD_SS_CAS_FAILED:-0}" != "1" ]; then
		fss4_upd_journal_patch '.phase = "rolled_back" | .rollbackVerified = true | .cleanupDone = true' || true
		fss4_upd_step "compensated" "compensated"
		fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "old_running" "${rb_s}" "${rb_l}" "${rb_rn}" \
			'{"config":"unchanged","files":"restored","registration":"restored","version":"restored","comm":"restored","service":"restored"}' \
			"restored" "restored" "apply" "${cause_code}" "${cause_path}"
		return $?
	fi

	fss4_upd_step "rollback_readback" "unverified"
	fss4_upd_emit_protected "ROLLBACK_UNVERIFIED" "rollback" "failed" \
		'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"failed"}' "reconcile"
	return $?
}

fss4_update_exec_inner() (
	umask 077
	local plan_file="$1" task_file="$2" scope_state_file="$3" recovery_file="$4" fault_file="$5" out_dir="$6"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	chmod 700 "${out_dir}" 2>/dev/null || true
	printf '[]\n' > "${out_dir}/stages.json"
	chmod 600 "${out_dir}/stages.json" 2>/dev/null || true
	FSS4_UPD_OUT="${out_dir}"; FSS4_UPD_WORK="${out_dir}/work"
	mkdir "${FSS4_UPD_WORK}" 2>/dev/null || true
	chmod 700 "${FSS4_UPD_WORK}" 2>/dev/null || true
	export FSS4_TXN_WORK="${FSS4_TXN_WORK:-${FSS4_UPD_WORK}}"
	export FSS4_TXN_ROOT="${FSS4_TXN_ROOT:-${FSS4_TXN_DIR}}"
	local work="$FSS4_UPD_WORK"
	if [ "${FSS4_TEST_MODE:-0}" != "1" ]; then
		printf '{}\n' > "${work}/fault.gated.json"
		chmod 600 "${work}/fault.gated.json" 2>/dev/null || true
		fault_file="${work}/fault.gated.json"
	fi

	local fault fch
	fault="$("${jq_bin}" -r '.fault // ""' "${fault_file}" 2>/dev/null)"
	case "${fault}" in
	prewrite|before_write|prepared) fault="pre_write" ;;
	write_fail|write_mid) fault="mid_write" ;;
	load|loading) fault="load_fail" ;;
	undo_ok|rollback_success) fault="rollback_ok" ;;
	undo_fail|rollback_failed) fault="rollback_fail" ;;
	wrong_pid_port) fault="port_occupied" ;;
	wrong_path) fault="core_path_invalid" ;;
	esac

	fss4_f_flag() { "${jq_bin}" -r --arg k "$2" 'if (.[$k] == true) then "1" else "0" end' "$1" 2>/dev/null; }
	local f_spec_reg f_spec_core_exit f_spec_port f_spec_path f_spec_old f_spec_late f_spec_comm
	f_spec_reg="$(fss4_f_flag "${fault_file}" registrationFail)"
	f_spec_core_exit="$(fss4_f_flag "${fault_file}" coreExit)"
	f_spec_port="$(fss4_f_flag "${fault_file}" portOccupied)"
	f_spec_path="$(fss4_f_flag "${fault_file}" corePathInvalid)"
	f_spec_old="$(fss4_f_flag "${fault_file}" oldUnrecoverable)"
	f_spec_late="$(fss4_f_flag "${fault_file}" lateRebootMarker)"
	f_spec_comm="$(fss4_f_flag "${fault_file}" commFail)"
	local cas_conflict_flag=0
	[ "${fault}" = "cas_conflict" ] || [ "$("${jq_bin}" -r 'if (.casConflict // false) == true then "1" else "0" end' "${fault_file}")" = "1" ] && cas_conflict_flag=1

	FSS4_UPD_F_CORE_EXIT=0; [ "${fault}" = "core_exit" ] || [ "${f_spec_core_exit}" = "1" ] && FSS4_UPD_F_CORE_EXIT=1
	FSS4_UPD_F_PORT_OCC=0; [ "${fault}" = "port_occupied" ] || [ "${f_spec_port}" = "1" ] && FSS4_UPD_F_PORT_OCC=1
	FSS4_UPD_F_PATH_BAD=0; [ "${fault}" = "core_path_invalid" ] || [ "${f_spec_path}" = "1" ] && FSS4_UPD_F_PATH_BAD=1
	FSS4_UPD_F_OLD_UNREC=0; [ "${fault}" = "old_unrecoverable" ] || [ "${f_spec_old}" = "1" ] && FSS4_UPD_F_OLD_UNREC=1
	[ "${fault}" != "old_unrecoverable" ] || FSS4_UPD_F_CORE_EXIT=1
	FSS4_UPD_F_UNDO=1; [ "${fault}" = "rollback_fail" ] && FSS4_UPD_F_UNDO=0
	[ "$("${jq_bin}" -r 'if has("undo") then (.undo | tostring) else "true" end' "${fault_file}")" = "false" ] && FSS4_UPD_F_UNDO=0
	FSS4_UPD_F_READBACK=1
	[ "$("${jq_bin}" -r 'if has("readback") then (.readback | tostring) else "true" end' "${fault_file}")" = "false" ] && FSS4_UPD_F_READBACK=0
	FSS4_UPD_F_RB_COMPAT=1
	[ "$("${jq_bin}" -r 'if has("rollbackCompatible") then (.rollbackCompatible | tostring) else "true" end' "${fault_file}")" = "false" ] && FSS4_UPD_F_RB_COMPAT=0
	FSS4_UPD_F_RB_FAIL=0; [ "${fault}" = "rollback_fail" ] && FSS4_UPD_F_RB_FAIL=1
	FSS4_UPD_F_GUARD_FAIL=0; [ "${fault}" = "guard_fail" ] && FSS4_UPD_F_GUARD_FAIL=1
	[ "$("${jq_bin}" -r 'if (.guardWriteFail // false) == true then "1" else "0" end' "${fault_file}")" = "1" ] && FSS4_UPD_F_GUARD_FAIL=1
	FSS4_UPD_F_LATE_MARKER=0; [ "${fault}" = "late_reboot_marker" ] || [ "${f_spec_late}" = "1" ] && FSS4_UPD_F_LATE_MARKER=1
	local fault_reg=0 reg_repairable=1 comm_fail_flag=0 comm_handoff_fail_flag=0 fail_after_replace=0
	[ "${f_spec_reg}" = "1" ] && fault_reg=1
	case "${fault}" in registration_fail|registration_unrepairable) fault_reg=1 ;; esac
	if [ "${fault}" = "registration_unrepairable" ] || [ "$("${jq_bin}" -r 'if has("registrationRepairable") then (.registrationRepairable | tostring) else "true" end' "${fault_file}")" = "false" ]; then
		reg_repairable=0
	fi
	[ "${f_spec_comm}" = "1" ] || [ "${fault}" = "comm_fail" ] && comm_fail_flag=1
	[ "${fault}" = "comm_handoff_fail" ] || [ "$("${jq_bin}" -r 'if (.commFailAtHandoff // false) == true then "1" else "0" end' "${fault_file}")" = "1" ] && comm_handoff_fail_flag=1
	[ "$("${jq_bin}" -r 'if (.failAfterReplace // false) == true then "1" else "0" end' "${fault_file}")" = "1" ] && fail_after_replace=1
	[ "${fault}" = "load_fail" ] || [ "${fault}" = "verify_fail" ] && fail_after_replace=1

	FSS4_UPD_RID="$("${jq_bin}" -r '.requestId' "${task_file}")"
	FSS4_UPD_RHASH="$(printf '%s' "${FSS4_UPD_RID}" | fss4_sha256_stdin "${sha_bin}")"
	FSS4_UPD_PLAN_ID="$("${jq_bin}" -r '.planId' "${task_file}")"
	FSS4_UPD_SCOPE="$("${jq_bin}" -r '.scope[0]' "${plan_file}")"
	FSS4_UPD_BOOT="$("${jq_bin}" -r '.bootId' "${task_file}")"
	FSS4_UPD_WAN="$("${jq_bin}" -r '.wanEpoch' "${task_file}")"
	local scope="$FSS4_UPD_SCOPE" mode
	case "${scope}" in update.package|update.core) ;; *) return 1 ;; esac
	mode="$("${jq_bin}" -r '[.changes[]? | select(.field == "update.mode") | .after][0] // ""' "${plan_file}")"
	[ -n "${mode}" ] || mode="$([ "${scope}" = "update.core" ] && printf 'core' || printf 'full')"

	local orig_en_hint=0
	# Initial evidence and pre-store snapshot.
	fss4_txn_load_evidence "${work}/ev0" || return 1
	local pre_store_hash old_saved old_loaded old_run pd_name pd_digest preimage_full
	pre_store_hash="${FSS4_STORE_HASH}"
	old_saved="$("${jq_bin}" -r '.savedRevision' "${work}/ev0/evidence.json")"
	old_loaded="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/ev0/evidence.json")"
	old_run="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/ev0/evidence.json")"
	FSS4_UPD_OLD_SAVED="${old_saved}"; FSS4_UPD_OLD_LOADED="${old_loaded}"; FSS4_UPD_OLD_RUN="${old_run}"; FSS4_UPD_PRE_STORE_HASH="${pre_store_hash}"
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/pre_store_copy.json" 2>/dev/null
	cp "${scope_state_file}" "${work}/scope_state_arg.json" 2>/dev/null || true
	"${jq_bin}" -c 'if (type == "object" and ((.scopeState | type) == "object") and ((has("store")) or ((has("schema")) and ((keys | length) <= 3)) or ((keys | length) == 1))) then .scopeState else . end' "${scope_state_file}" > "${work}/init_ss_raw.json" 2>/dev/null || printf '{}\n' > "${work}/init_ss_raw.json"
	"${jq_bin}" -e 'type == "object"' "${work}/init_ss_raw.json" >/dev/null 2>&1 || printf '{}\n' > "${work}/init_ss_raw.json"

	fss4_upd_fail_simple() {
		# $1 code, $2 path, $3 nextAction
		fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "failed" "${FSS4_UPD_OLD_SAVED}" "${FSS4_UPD_OLD_LOADED}" "${FSS4_UPD_OLD_RUN}" \
			'{"config":"unchanged","files":"unchanged","registration":"unchanged","version":"unchanged","comm":"unchanged","service":"unchanged"}' \
			"unchanged" "not_required" "$3" "$1" "$2"
	}

	pd_name="$("${jq_bin}" -r '.preimageDataFile // ""' "${recovery_file}")"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${recovery_file}")"
	fss4_upd_step "verify_recovery" "intent"
	case "${pd_name}" in preimage-*.json) ;; *)
		fss4_upd_step "verify_recovery" "failed"; fss4_upd_fail_simple "RECOVERY_INVALID" "recovery" "preview"; return $? ;;
	esac
	case "${pd_name}" in */*|*..*)
		fss4_upd_step "verify_recovery" "failed"; fss4_upd_fail_simple "RECOVERY_INVALID" "recovery" "preview"; return $? ;;
	esac
	preimage_full="${FSS4_TXN_DIR}/recovery/${pd_name}"
	FSS4_UPD_PREIMAGE_FULL="${preimage_full}"
	if [ ! -f "${preimage_full}" ] || [ -L "${preimage_full}" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${preimage_full}" 2>/dev/null)" != "${pd_digest}" ] || \
	   [ "$("${jq_bin}" -r '.verified // false' "${recovery_file}")" != "true" ] || \
	   [ "$("${jq_bin}" -r '.storeDigest // ""' "${recovery_file}")" != "${pre_store_hash}" ]; then
		fss4_upd_step "verify_recovery" "failed"
		fss4_upd_fail_simple "RECOVERY_INVALID" "recovery" "preview"
		return $?
	fi
	fss4_upd_step "verify_recovery" "ok"

	if [ "${fault}" = "low_space" ]; then
		fss4_upd_step "verify_budget" "failed"
		fss4_upd_fail_simple "NO_SPACE" "space" "repair"
		return $?
	fi

	local mode_from_plan ctx_ihh="" ctx_ghh=""
	mode_from_plan="${mode}"
	if [ -n "${FSS4_EXEC_CTX_DIR:-}" ] && [ -f "${FSS4_EXEC_CTX_DIR}/context.json" ]; then
		ctx_ihh="$("${jq_bin}" -r '.inputHandleHash // ""' "${FSS4_EXEC_CTX_DIR}/context.json" 2>/dev/null || true)"
		ctx_ghh="$("${jq_bin}" -r '.grantHash // ""' "${FSS4_EXEC_CTX_DIR}/context.json" 2>/dev/null || true)"
	fi
	"${jq_bin}" -n --slurpfile pl "${plan_file}" --slurpfile ev "${work}/ev0/evidence.json" --arg ihh "${ctx_ihh}" --arg ghh "${ctx_ghh}" \
		'{baseRevision: $ev[0].savedRevision, epoch: $ev[0].epoch, op: $pl[0].op, snapshotId: $ev[0].snapshotId, reqTaskId: null, fromPlan: 1,
		  inputHandleHash:(if $ihh == "" then null else $ihh end),
		  grantHash:(if $ghh == "" then null else $ghh end)}' \
		> "${work}/plan_base.json" 2>/dev/null || return 1
	if ! fss4_update_verify_core "${scope}" "${mode_from_plan}" "${work}/plan_base.json" "${work}" "${work}/exec_fault.json" "${work}/core.json"; then
		local ec ep er
		ec="$("${jq_bin}" -r '.code // "INVALID_INPUT"' "${work}/exec_fault.json" 2>/dev/null)"
		ep="$("${jq_bin}" -r '.path // "candidate"' "${work}/exec_fault.json" 2>/dev/null)"
		er="$("${jq_bin}" -r '.retry // "preview"' "${work}/exec_fault.json" 2>/dev/null)"
		case "${er}" in preview|repair|reconcile|apply|query) ;; *) er="preview" ;; esac
		fss4_upd_fail_simple "${ec}" "${ep}" "${er}"
		return $?
	fi
	if ! "${jq_bin}" -e --slurpfile c "${work}/core.json" '.inputDigest == $c[0].inputDigest and .changes == $c[0].core.changes' "${plan_file}" >/dev/null 2>&1; then
		fss4_upd_fail_simple "PLAN_DIGEST_MISMATCH" "inputDigest" "preview"
		return $?
	fi

	# Normalize initial machine snapshot used for m_load fallback and binary backup.
	"${jq_bin}" -n --slurpfile s "${work}/init_ss_raw.json" --slurpfile sf "${work}/ss_files.norm.json" '
		($s[0] // {}) + {
			files: ($sf[0] // {}), processes: (($s[0].processes // [])), staging: (($s[0].staging // {})),
			counters: (((($s[0].counters // {}) + {stopCalls:0, startCalls:0, deletes:0, registrationWrites:0, replacements:0})))
		}
	' > "${work}/init_ss_norm.json" 2>/dev/null || return 1
	FSS4_UPD_INIT_SS="${work}/init_ss_norm.json"
	FSS4_UPD_SS_CAS_FAILED=0; FSS4_UPD_CAS_CONFLICT=0; FSS4_UPD_SS_WRITE_ERROR=0
	local ss_t_init
	ss_t_init="$(fss4_update_scope_state_path)" || return 1
	if [ -f "${ss_t_init}" ] && [ ! -L "${ss_t_init}" ]; then
		if fss4_has_fn fss4_exec_current_scope_state_hash; then
			FSS4_UPD_SS_HASH="$(fss4_exec_current_scope_state_hash)" || return 1
		else
			FSS4_UPD_SS_HASH="$(fss4_update_scope_state_disk_hash "${ss_t_init}")" || return 1
		fi
	else
		FSS4_UPD_SS_HASH="$(fss4_update_scope_state_disk_hash "${FSS4_UPD_INIT_SS}")" || return 1
	fi

	local init_start_calls
	init_start_calls="$("${jq_bin}" -r '.counters.startCalls // 0' "${work}/init_ss_norm.json")"
	"${jq_bin}" -c --argjson isc "${init_start_calls}" '. + {initStartCalls: $isc}' "${work}/core.json" > "${work}/core2.json" && mv -f "${work}/core2.json" "${work}/core.json"
	FSS4_UPD_CORE_JSON="${work}/core.json"

	local target_version task_id orig_enabled_bool target_pkg
	target_version="$("${jq_bin}" -r '.targetVersion' "${FSS4_UPD_CORE_JSON}")"
	task_id="$("${jq_bin}" -r '.taskId' "${FSS4_UPD_CORE_JSON}")"
	target_pkg="$("${jq_bin}" -r '.pkgType' "${FSS4_UPD_CORE_JSON}")"
	orig_enabled_bool="$("${jq_bin}" -r '.origEnabled' "${FSS4_UPD_CORE_JSON}")"

	# Persist binary backup and recovery journal BEFORE any service stop / handoff / file replacement.
	local JDIR JFILE BFILE
	JDIR="${FSS4_TXN_DIR}/update-journal"
	FSS4_UPD_JFILE="${JDIR}/${FSS4_UPD_RHASH}.json"
	FSS4_UPD_BFILE="${JDIR}/binbackup-${FSS4_UPD_RHASH}.json"
	JFILE="${FSS4_UPD_JFILE}"; BFILE="${FSS4_UPD_BFILE}"
	fss4_upd_step "persist_recovery" "intent"
	if ! fss4_exec_ensure_subdir "${JDIR}"; then
		fss4_upd_step "persist_recovery" "failed"; fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "journal" "repair"; return $?
	fi
	"${jq_bin}" -n --slurpfile m "${work}/init_ss_norm.json" --slurpfile sf "${work}/ss_files.norm.json" \
		--slurpfile c "${FSS4_UPD_CORE_JSON}" --arg rid "${FSS4_UPD_RID}" '
		($m[0]) as $mm | ($c[0]) as $x |
		{schema:1, kind:"fss4-update-binbackup", requestId:$rid, arch:$x.arch, pkgType:$x.pkgType,
		 xrayResolved:$x.origXrayResolved, version:$x.curVersion, deps:$x.deps, files:$sf[0],
		 registration:($mm.registration // {module:"shadowsocks", name:"shadowsocks", version:$x.curVersion, install:"4"}),
		 service:$mm.service, comm:$mm.comm, processes:$mm.processes}
	' > "${work}/binbackup.json" 2>/dev/null || return 1
	if ! fss4_txn_atomic_copy_json "${BFILE}" "${work}/binbackup.json"; then
		fss4_upd_step "persist_recovery" "failed"; fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "binbackup" "repair"; return $?
	fi
	local b_sha
	b_sha="$(fss4_sha256_stdin "${sha_bin}" < "${BFILE}")" || return 1
	"${jq_bin}" -cn --slurpfile c "${FSS4_UPD_CORE_JSON}" --arg rid "${FSS4_UPD_RID}" --arg pid "${FSS4_UPD_PLAN_ID}" --arg sc "${scope}" \
		--arg tid "${task_id}" --arg tv "${target_version}" --arg mode "${mode}" --arg bfile "${BFILE}" \
		--arg bsha "${b_sha}" --arg pd "${pd_name}" --argjson en "${orig_enabled_bool}" \
		'{schema:1, kind:"fss4-update-journal", requestId:$rid, planId:$pid, scope:$sc, taskId:$tid,
		  targetVersion:$tv, mode:$mode, phase:"prepared", recoveryPath:$bfile, binaryBackupDigest:$bsha,
		  preimageDataFile:$pd, origEnabled:$en, placeMap:$c[0].placeMap, xrayLinkTarget:$c[0].xrayLinkTarget,
		  xrayLinkPath:$c[0].xrayLinkPath, replaced:false, replaceCount:0, cleanupDone:false}' \
		> "${work}/journal.init.json" 2>/dev/null || return 1
	if ! fss4_txn_atomic_copy_json "${JFILE}" "${work}/journal.init.json"; then
		fss4_upd_step "persist_recovery" "failed"; fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "journal" "repair"; return $?
	fi
	if ! "${jq_bin}" -e --arg b "${b_sha}" --arg bfile "${BFILE}" \
		'.verified != false and .phase == "prepared" and .binaryBackupDigest == $b and .recoveryPath == $bfile' "${JFILE}" >/dev/null 2>&1 || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${BFILE}")" != "${b_sha}" ]; then
		fss4_upd_step "persist_recovery" "failed"
		fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "journalReadback" "repair"
		return $?
	fi

	local FSS4_UPD_HAS_IMAGE FSS4_UPD_ACTIVATE
	FSS4_UPD_ACTIVATE="$("$jq_bin" -r '.recoveryActivation==true' "$FSS4_UPD_INIT_SS")" || return 1
	FSS4_UPD_HAS_IMAGE="$("$jq_bin" -r 'if has("recoveryImage") then (.recoveryImage|if type=="boolean" then tostring else "invalid" end) else "false" end' "$FSS4_UPD_INIT_SS")" || return 1
	if [ "$FSS4_UPD_ACTIVATE" = true ]; then
		local image_dir="$FSS4_TXN_DIR/update-images/$FSS4_UPD_RHASH"
		if [ "$FSS4_UPD_HAS_IMAGE" != true ] || [ "${FSS4_TEST_MODE:-0}" != 1 ] ||
			[ ! -d "$image_dir/active" ] || [ -L "$image_dir/active" ] ||
			[ "$(stat -c %a "$image_dir/active")" != 700 ] ||
			[ -e "$image_dir/displaced" ] || [ -L "$image_dir/displaced" ]; then
			fss4_upd_step "persist_recovery" "failed"
			fss4_upd_fail_simple "OLD_BINARY_UNRECOVERABLE" "recoveryImage" "repair"
			return $?
		fi
	fi
	if [ "$FSS4_UPD_HAS_IMAGE" != false ] && {
		[ "$FSS4_UPD_HAS_IMAGE" != true ] || ! fss4_upd_recovery_image check
	}; then
		fss4_upd_step "persist_recovery" "failed"
		fss4_upd_fail_simple "OLD_BINARY_UNRECOVERABLE" "recoveryImage" "repair"
		return $?
	fi
	local rec_prep="${work}/rec.prepared.json"
	if ! fss4_upd_receipt "${rec_prep}" "accepted" "${old_saved}" "${old_loaded}" "${old_run}" \
		'{"config":"unchanged","files":"pending","registration":"pending","version":"pending","comm":"pending","service":"unchanged"}' \
		"unchanged" "not_required" "query" "" "" || ! fss4_exec_checkpoint "prepared" "${rec_prep}" "false"; then
		fss4_upd_step "persist_recovery" "failed"
		fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "taskCheckpoint" "repair"
		return $?
	fi
	fss4_upd_step "persist_recovery" "ok"
	fss4_upd_step "persist_recovery" "readback"

	if [ "${fault}" = "pre_write" ]; then
		fss4_upd_step "replace_files" "failed"
		fss4_upd_fail_simple "PRE_WRITE_ABORT" "candidate" "preview"
		return $?
	fi

	fss4_upd_hold() { fss4_exec_hold_hook "$1" >/dev/null 2>&1 || true; }

	# websocketd handoff (package full/incremental path; communication preserved for core/rules).
	if [ "${scope}" = "update.package" ] && [ "${mode}" != "rules" ]; then
		if ! fss4_upd_journal_patch '.phase = "ws_handoff_intent"' || \
		   ! fss4_exec_checkpoint "ws_handoff" "${rec_prep}" "false" >/dev/null 2>&1; then
			fss4_upd_fail_simple "DURABILITY_UNAVAILABLE" "updateJournal" "repair"
			return $?
		fi
		fss4_upd_step "ws_handoff" "intent"
		fss4_upd_hold "ws_handoff_before"

		if [ "${comm_handoff_fail_flag}" = "1" ]; then
			fss4_upd_m_load "${work}/hc.cur.json" || return 1
			"${jq_bin}" -c --slurpfile b "${work}/binbackup.json" '.comm = $b[0].comm | .comm.handoffPhase = "restored"' "${work}/hc.cur.json" > "${work}/hc.next.json" 2>/dev/null && \
				fss4_upd_m_save "${work}/hc.next.json" || true
			fss4_upd_step "ws_handoff" "failed"
			fss4_upd_journal_patch '.phase = "handoff_failed"' || true
			fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "failed" "${old_saved}" "${old_loaded}" "${old_run}" \
				'{"config":"unchanged","files":"unchanged","registration":"unchanged","version":"unchanged","comm":"restored","service":"unchanged"}' \
				"unchanged" "restored" "preview" "COMM_HANDOFF_FAILED" "comm"
			return $?
		fi

		fss4_upd_m_load "${work}/hc.cur.json" || return 1
		"${jq_bin}" -c --arg tid "${task_id}" '
			.comm = ((.comm // {}) + {running:true, pid:((.comm.pid // 8030) + 1), handoffCount:((.comm.handoffCount // 0) + 1),
				handoffPhase:"handed_off", lastTaskId:$tid, wsConnected:true, rebootMarkerReady:false})
		' "${work}/hc.cur.json" > "${work}/hc.next.json" 2>/dev/null || return 1
		if ! fss4_upd_m_save "${work}/hc.next.json"; then
			fss4_upd_step "ws_handoff" "failed"; fss4_upd_fail_simple "COMM_HANDOFF_FAILED" "comm" "preview"; return $?
		fi
		if ! fss4_upd_journal_patch '.phase = "handoff_done"' || \
		   ! fss4_exec_checkpoint "ws_handoff_done" "${rec_prep}" "false" >/dev/null 2>&1; then
			fss4_upd_rollback "DURABILITY_UNAVAILABLE" "updateJournal"
			return $?
		fi
		fss4_upd_step "ws_handoff" "ok"
		fss4_upd_hold "ws_handoff_after"

		# Reboot/handoff marker (handles late marker without falsely failing first probe).
		fss4_upd_step "reboot_marker" "intent"
		local mtry=0 marker_ok=0
		while [ "${mtry}" -lt 3 ]; do
			fss4_upd_m_load "${work}/mk.cur.json" || break
			if [ "$("${jq_bin}" -r '(.comm.rebootMarkerReady // false)' "${work}/mk.cur.json")" = "true" ]; then
				marker_ok=1
				break
			fi
			if [ "${FSS4_UPD_F_LATE_MARKER}" != "1" ] || [ "${mtry}" -ge 1 ]; then
				if "${jq_bin}" -c '.comm.rebootMarkerReady = true' "${work}/mk.cur.json" > "${work}/mk.next.json" 2>/dev/null && \
				   fss4_upd_m_save "${work}/mk.next.json" && \
				   fss4_upd_m_load "${work}/mk.rb.json" && \
				   [ "$("${jq_bin}" -r '.comm.rebootMarkerReady // false' "${work}/mk.rb.json")" = "true" ]; then
					marker_ok=1
					break
				fi
			fi
			mtry=$((mtry + 1))
		done
		if [ "${marker_ok}" != "1" ]; then
			fss4_upd_step "reboot_marker" "failed"
			fss4_upd_fail_simple "REBOOT_MARKER_TIMEOUT" "comm" "preview"
			return $?
		fi
		fss4_upd_step "reboot_marker" "ok"
	fi

	# Service stop only when originally enabled (and not pure rules update).
	if [ "${orig_enabled_bool}" = "true" ] && [ "${mode}" != "rules" ]; then
		fss4_upd_step "stop_service" "intent"
		fss4_upd_m_load "${work}/st.cur.json" || return 1
		"${jq_bin}" -c '.service.running = false | .counters.stopCalls = ((.counters.stopCalls // 0) + 1) | .processes = ((.processes // []) | map(select(.name != "xray")))' \
			"${work}/st.cur.json" > "${work}/st.next.json" 2>/dev/null || return 1
		if ! fss4_upd_m_save "${work}/st.next.json" || ! fss4_upd_m_load "${work}/st.rb.json" || \
		   [ "$("${jq_bin}" -r '.service.running' "${work}/st.rb.json")" != "false" ]; then
			fss4_upd_step "stop_service" "failed"
			fss4_upd_fail_simple "SERVICE_STOP_UNVERIFIED" "service" "query"
			return $?
		fi
		fss4_upd_step "stop_service" "ok"
	elif [ "${orig_enabled_bool}" != "true" ]; then
		fss4_upd_m_load "${work}/st.cur.json" || return 1
		"${jq_bin}" -c '.service.running = false | .processes = ((.processes // []) | map(select(.name != "xray")))' \
			"${work}/st.cur.json" > "${work}/st.next.json" 2>/dev/null || return 1
		fss4_upd_m_save "${work}/st.next.json" || true
		fss4_upd_step "service_keep_stopped" "ok"
	else
		fss4_upd_step "service_state_check" "ok"
	fi

	# Replace files at most once (journal guard + replacements counter).
	fss4_upd_step "replace_files" "intent"
	local already_rep="false"
	already_rep="$("${jq_bin}" -r 'if .replaced == true then "true" else "false" end' "${JFILE}" 2>/dev/null)"
	if [ "${already_rep}" = "true" ]; then
		fss4_upd_step "replace_files" "failed"
		fss4_upd_emit_protected "DUPLICATE_REPLACE_GUARD" "replace" "not_attempted" \
			'{"config":"unchanged","files":"unknown","registration":"pending","version":"pending","comm":"unknown","service":"unknown"}' "reconcile"
		return $?
	fi
	if ! fss4_upd_journal_patch 'if .replaced == false then . else error("missing replace guard") end | .phase = "replace_intent"'; then
		fss4_upd_rollback "DURABILITY_UNAVAILABLE" "updateJournal"
		return $?
	fi
	fss4_upd_hold "before_replace"
	fss4_upd_m_load "${work}/rp.cur.json" || return 1
	"${jq_bin}" -cn --slurpfile m "${work}/rp.cur.json" --slurpfile c "${FSS4_UPD_CORE_JSON}" \
		--slurpfile cf "${work}/cand.norm.json" --arg rh "${FSS4_UPD_RHASH}" '
		($m[0]) as $m | ($c[0]) as $x |
		($cf[0][($x.installRoot + "/bin/xray")]) as $xe |
		($m.files + ($x.placeNonXrayEntries)) as $f1 |
		(if $x.xrayReplaced then
			if ($x.xrayBinTarget | startswith("/data/")) then ($f1 + {($x.xrayBinTarget): $xe, ($x.xrayLinkPath): {link:$x.xrayBinTarget}})
			else ($f1 + {($x.xrayBinTarget): $xe}) end
		 else $f1 end) as $f2 |
		$m | .files = $f2 |
		.counters.replacements = ((.counters.replacements // 0) + 1) |
		.staging = ((.staging // {}) + {($rh): {owner:$rh, taskId:$x.taskId, paths:$x.touchedKeys}})
	' > "${work}/rp.next.json" 2>/dev/null || return 1
	if [ "${cas_conflict_flag}" = "1" ] && [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		# Simulated concurrent external writer: modifies scopeState on disk without updating our CAS hash.
		fss4_upd_m_load "${work}/ext.cur.json" || return 1
		"${jq_bin}" -c '.externalWriterMarker = "external-concurrent-write"' "${work}/ext.cur.json" > "${work}/ext.next.json" 2>/dev/null || return 1
		fss4_update_save_scope_state "${work}/ext.next.json" || return 1
	fi
	if ! fss4_upd_m_save "${work}/rp.next.json"; then
		fss4_upd_step "replace_files" "failed"
		if [ "${FSS4_UPD_SS_CAS_FAILED:-0}" = "1" ]; then
			fss4_upd_emit_protected "CAS_CONFLICT" "scopeState" "not_attempted" \
				'{"config":"unknown","files":"unknown","registration":"pending","version":"pending","comm":"unknown","service":"unknown"}' "reconcile"
			return $?
		fi
		fss4_upd_rollback "REPLACE_WRITE_FAILED" "files"
		return $?
	fi
	if ! fss4_upd_journal_patch '.phase = "files_replaced" | .replaced = true | .replaceCount = ((.replaceCount // 0) + 1)' || \
	   ! fss4_exec_checkpoint "files_replaced" "${rec_prep}" "false" >/dev/null 2>&1; then
		fss4_upd_rollback "DURABILITY_UNAVAILABLE" "updateJournal"
		return $?
	fi
	fss4_upd_step "replace_files" "ok"
	fss4_upd_hold "after_replace"

	if [ "${fault}" = "mid_write" ] || [ "${fault}" = "rollback_ok" ] || [ "${fault}" = "rollback_fail" ] || [ "${fail_after_replace}" = "1" ]; then
		local mid_code="MID_WRITE_ABORT" mid_path="files"
		[ "${fault}" = "rollback_ok" ] && mid_code="INJECTED_WRITE_FAIL"
		[ "${fault}" = "rollback_fail" ] && mid_code="ROLLBACK_FAIL_INJECTED"
		[ "${fault}" = "load_fail" ] && { mid_code="LOAD_FAIL_INJECTED"; mid_path="service"; }
		[ "${fault}" = "verify_fail" ] && { mid_code="LOAD_VERIFY_FAILED"; mid_path="service"; }
		fss4_upd_rollback "${mid_code}" "${mid_path}"
		return $?
	fi

	# Software center registration write (+ prioritized repair on failure).
	fss4_upd_step "register_package" "intent"
	local reg_ok=0
	if [ "${fault_reg}" = "1" ]; then
		fss4_upd_m_load "${work}/rg.cur.json" || return 1
		"${jq_bin}" -c '.counters.registrationWrites = ((.counters.registrationWrites // 0) + 1) | .registrationFailed = true' \
			"${work}/rg.cur.json" > "${work}/rg.next.json" 2>/dev/null && fss4_upd_m_save "${work}/rg.next.json" || true
		fss4_upd_step "register_package" "failed"
		fss4_upd_step "registration_repair" "intent"
		if [ "${reg_repairable}" = "1" ]; then
			fss4_upd_m_load "${work}/rg2.cur.json" || return 1
			"${jq_bin}" -c --arg tv "${target_version}" '
				.registration = (((.registration // {module:"shadowsocks", name:"shadowsocks"}) + {module:"shadowsocks", version:$tv, install:"4"}) ) |
				.counters.registrationWrites = ((.counters.registrationWrites // 0) + 1) | .registrationFailed = false
			' "${work}/rg2.cur.json" > "${work}/rg2.next.json" 2>/dev/null && fss4_upd_m_save "${work}/rg2.next.json" || true
			if fss4_upd_rb_registration; then reg_ok=1; fss4_upd_step "registration_repair" "ok"; else fss4_upd_step "registration_repair" "failed"; fi
		else
			fss4_upd_m_load "${work}/rg2.cur.json" || return 1
			"${jq_bin}" -c '.counters.registrationWrites = ((.counters.registrationWrites // 0) + 1) | .registrationFailed = true' \
				"${work}/rg2.cur.json" > "${work}/rg2.next.json" 2>/dev/null && fss4_upd_m_save "${work}/rg2.next.json" || true
			fss4_upd_step "registration_repair" "failed"
		fi
	else
		fss4_upd_m_load "${work}/rg.cur.json" || return 1
		"${jq_bin}" -c --arg tv "${target_version}" '
			.registration = ((.registration // {module:"shadowsocks", name:"shadowsocks"}) + {module:"shadowsocks", version:$tv, install:"4"}) |
			.counters.registrationWrites = ((.counters.registrationWrites // 0) + 1) | .registrationFailed = false
		' "${work}/rg.cur.json" > "${work}/rg.next.json" 2>/dev/null && fss4_upd_m_save "${work}/rg.next.json" && reg_ok=1 || reg_ok=0
		if [ "${reg_ok}" = "1" ]; then
			fss4_upd_step "register_package" "ok"
		else
			fss4_upd_step "register_package" "failed"
		fi
	fi

	if [ "${reg_ok}" != "1" ]; then
		if [ "${FSS4_UPD_SS_CAS_FAILED:-0}" = "1" ]; then
			fss4_upd_emit_protected "CAS_CONFLICT" "scopeState" "not_attempted" \
				'{"config":"unknown","files":"unknown","registration":"unknown","version":"pending","comm":"unknown","service":"unknown"}' "reconcile"
			return $?
		fi
		# Registration unrecoverable: files updated, registration failed -> non-protected repairable failed task.
		local rrf=0
		fss4_upd_rb_files && rrf=1 || rrf=0
		fss4_upd_step "files_readback" "$( [ "${rrf}" = "1" ] && printf 'readback' || printf 'failed' )"
		fss4_upd_step "registration_readback" "failed"
		fss4_upd_step "version_readback" "unverified"
		local rrc=0; fss4_upd_rb_comm && rrc=1 || rrc=0
		fss4_upd_step "comm_readback" "$( [ "${rrc}" = "1" ] && printf 'readback' || printf 'failed' )"
		fss4_upd_step "service_readback" "unverified"
		local svc_c="pending"; [ "${orig_enabled_bool}" = "true" ] || svc_c="unchanged"
		local comp_reg
		comp_reg="$("${jq_bin}" -cn --arg f "$([ "${rrf}" = "1" ] && printf verified || printf failed)" --arg c "$([ "${rrc}" = "1" ] && printf verified || printf failed)" --arg s "${svc_c}" '{config:"unchanged", files:$f, registration:"failed", version:"pending", comm:$c, service:$s}')"
		fss4_upd_emit_reg_repairable "${comp_reg}"
		return $?
	fi

	# Store saved phase: plugin version persisted, loadedRevision stays oldLoaded until load verified.
	fss4_upd_step "write_plugin_version" "intent"
	local new_saved=$((old_saved + 1)) cur_h saved_hash
	cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
	if [ -z "${cur_h}" ] || [ "${cur_h}" != "${pre_store_hash}" ]; then
		fss4_upd_step "write_plugin_version" "failed"
		fss4_upd_emit_protected "STORE_CHANGED_BEFORE_WRITE" "mockStore" "unavailable" \
			'{"config":"unknown","files":"verified","registration":"verified","version":"unknown","comm":"unknown","service":"unknown"}' "reconcile"
		return $?
	fi
	"${jq_bin}" -c --arg tv "${target_version}" --argjson ns "${new_saved}" \
		'.kv.ss_basic_version_local = $tv | .savedRevision = $ns | .epoch.savedRevision = $ns' \
		"${FSS4_MOCK_STORE_FILE}" > "${work}/store.saved.json" 2>/dev/null || return 1
	if ! fss4_exec_store_write_doc "${cur_h}" "${work}/store.saved.json"; then
		fss4_upd_step "write_plugin_version" "failed"
		cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
		if [ "${cur_h}" = "${pre_store_hash}" ]; then
			fss4_upd_rollback "STORE_WRITE_FAILED" "version"
		else
			fss4_upd_emit_protected "STORE_WRITE_UNVERIFIED" "mockStore" "unavailable" \
				'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unknown"}' "reconcile"
		fi
		return $?
	fi
	saved_hash="${FSS4_EXPECT_STORE_HASH}"
	if ! fss4_upd_rb_version; then
		fss4_upd_step "write_plugin_version" "failed"
		fss4_upd_rollback "VERSION_READBACK_MISMATCH" "version"
		return $?
	fi
	fss4_upd_step "write_plugin_version" "ok"
	if ! fss4_upd_journal_patch '.phase = "saved" | .savedStoreHash = $h' --arg h "${saved_hash}"; then
		fss4_upd_rollback "DURABILITY_UNAVAILABLE" "updateJournal"
		return $?
	fi

	local rec_saved="${work}/rec.saved.json"
	if ! fss4_upd_receipt "${rec_saved}" "saved" "${new_saved}" "${old_loaded}" "${old_run}" \
		'{"config":"unchanged","files":"verified","registration":"verified","version":"verified","comm":"pending","service":"pending"}' \
		"unchanged" "not_required" "query" "" "" || \
	   ! fss4_exec_checkpoint "saved" "${rec_saved}" "true" "${saved_hash}" >/dev/null 2>&1; then
		fss4_upd_rollback "DURABILITY_UNAVAILABLE" "taskCheckpoint"
		return $?
	fi
	fss4_upd_hold "saved"

	# Communication (websocketd) recovery attempt.
	fss4_upd_step "restore_comm" "intent"
	fss4_upd_m_load "${work}/cm.cur.json" || return 1
	if [ "${comm_fail_flag}" = "1" ]; then
		"${jq_bin}" -c '.comm.running = false | .comm.handoffPhase = "failed"' "${work}/cm.cur.json" > "${work}/cm.next.json" 2>/dev/null && \
			fss4_upd_m_save "${work}/cm.next.json" || true
		fss4_upd_step "restore_comm" "failed"
	else
		"${jq_bin}" -c '.comm = ((.comm // {}) + {running:true, handoffPhase:"recovered", wsConnected:true, rebootMarkerReady:true})' \
			"${work}/cm.cur.json" > "${work}/cm.next.json" 2>/dev/null && fss4_upd_m_save "${work}/cm.next.json" || true
		fss4_upd_step "restore_comm" "ok"
	fi

	# Candidate service/core start attempt (only if originally enabled and not rules-only).
	local start_ok=1 new_run="${old_run}"
	if [ "${orig_enabled_bool}" = "true" ] && [ "${mode}" != "rules" ]; then
		new_run=$((old_run + 1))
		fss4_upd_step "start_service" "intent"
		fss4_upd_m_load "${work}/ss_start.cur.json" || return 1
		"${jq_bin}" -cn --slurpfile m "${work}/ss_start.cur.json" --slurpfile c "${FSS4_UPD_CORE_JSON}" \
			--arg rh "${FSS4_UPD_RHASH}" --argjson occ "${FSS4_UPD_F_PORT_OCC}" --argjson badp "${FSS4_UPD_F_PATH_BAD}" '
			($m[0]) as $m | ($c[0]) as $x |
			((($m.service.pid // 4100) + 100)) as $npid |
			(if $badp == 1 then "/tmp/stale-xray-path" else $x.xrayBinTarget end) as $ppath |
			({pid:$npid, name:"xray", owner:$x.expectedOwner, path:$ppath, port:$x.expectedPort, alive:true, stableTicks:0, runTag:$rh}) as $p0 |
			(if $occ == 1 then [$p0, {pid:99991, name:"foreign-daemon", owner:"nobody", path:"/tmp/foreign-daemon", port:$x.expectedPort, alive:true, stableTicks:9, runTag:$rh}]
			 else [$p0] end) as $procs |
			$m | .service.running = true | .service.pid = $npid |
			.counters.startCalls = ((.counters.startCalls // 0) + 1) |
			.processes = ((($m.processes // []) | map(select((.runTag // "") != $rh))) + $procs)
		' > "${work}/ss_start.next.json" 2>/dev/null || return 1
		if fss4_upd_m_save "${work}/ss_start.next.json"; then
			fss4_upd_step "start_service" "ok"
		else
			fss4_upd_step "start_service" "failed"
			start_ok=0
		fi
		if [ "${start_ok}" = "1" ]; then
			if fss4_upd_stability "1"; then
				fss4_upd_step "service_stability" "ok"
			else
				start_ok=0
				fss4_upd_step "service_stability" "failed"
			fi
		fi
	elif [ "${orig_enabled_bool}" = "true" ] && [ "${mode}" = "rules" ]; then
		fss4_upd_stability "0" || start_ok=0
	fi

	local rec_loading="${work}/rec.loading.json"
	if ! fss4_upd_receipt "${rec_loading}" "loading" "${new_saved}" "${old_loaded}" "${old_run}" \
		'{"config":"unchanged","files":"verified","registration":"verified","version":"verified","comm":"pending","service":"pending"}' \
		"unchanged" "not_required" "query" "" "" || \
	   ! fss4_exec_checkpoint "loading" "${rec_loading}" "false" >/dev/null 2>&1; then
		fss4_upd_rollback "DURABILITY_UNAVAILABLE" "taskCheckpoint"
		return $?
	fi
	fss4_upd_hold "loading"

	# Five independent segment readbacks (files, registration, version, comm, service).
	local r_files=0 r_reg=0 r_ver=0 r_comm=0 r_svc=0 store_ok=0
	fss4_upd_rb_files && r_files=1 || r_files=0
	fss4_upd_step "files_readback" "$([ "${r_files}" = "1" ] && printf 'readback' || printf 'failed')"

	fss4_upd_rb_registration && r_reg=1 || r_reg=0
	if [ "${r_reg}" != "1" ]; then
		fss4_upd_step "registration_repair" "intent"
		if [ "${reg_repairable}" = "1" ]; then
			fss4_upd_m_load "${work}/rg3.cur.json" && "${jq_bin}" -c --arg tv "${target_version}" \
				'.registration = ((.registration // {module:"shadowsocks", name:"shadowsocks"}) + {version:$tv, install:"4"})' \
				"${work}/rg3.cur.json" > "${work}/rg3.next.json" 2>/dev/null && fss4_upd_m_save "${work}/rg3.next.json" || true
			if fss4_upd_rb_registration; then r_reg=1; fss4_upd_step "registration_repair" "ok"; else fss4_upd_step "registration_repair" "failed"; fi
		else
			fss4_upd_step "registration_repair" "failed"
		fi
	fi
	fss4_upd_step "registration_readback" "$([ "${r_reg}" = "1" ] && printf 'readback' || printf 'failed')"

	fss4_upd_rb_version && r_ver=1 || r_ver=0
	fss4_upd_step "version_readback" "$([ "${r_ver}" = "1" ] && printf 'readback' || printf 'failed')"
	fss4_upd_rb_comm && r_comm=1 || r_comm=0
	fss4_upd_step "comm_readback" "$([ "${r_comm}" = "1" ] && printf 'readback' || printf 'failed')"

	local exp_xsha
	if [ "$("${jq_bin}" -r '.xrayReplaced' "${FSS4_UPD_CORE_JSON}")" = "true" ]; then
		exp_xsha="$("${jq_bin}" -r '.xraySha' "${FSS4_UPD_CORE_JSON}")"
	else
		exp_xsha="$("${jq_bin}" -r '.oldXraySha' "${FSS4_UPD_CORE_JSON}")"
	fi
	if [ "${start_ok}" = "1" ] && fss4_upd_rb_runtime "${exp_xsha}" 2 "$("${jq_bin}" -r '.xrayBinTarget' "${FSS4_UPD_CORE_JSON}")"; then
		r_svc=1
	fi
	fss4_upd_step "service_readback" "$([ "${r_svc}" = "1" ] && printf 'readback' || printf 'failed')"

	cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
	[ "${cur_h}" = "${saved_hash}" ] && store_ok=1

	# Registration failure still prioritizes repair registration (never blindly roll back binaries first).
	if [ "${r_reg}" != "1" ]; then
		local rrfc=0
		fss4_upd_rb_files && rrfc=1 || rrfc=0
		local comp_reg2
		comp_reg2="$("${jq_bin}" -cn --arg f "$([ "${rrfc}" = "1" ] && printf verified || printf failed)" --arg v "$([ "${r_ver}" = "1" ] && printf verified || printf pending)" \
			--arg c "$([ "${r_comm}" = "1" ] && printf verified || printf failed)" --arg s "$([ "${r_svc}" = "1" ] && printf verified || printf pending)" \
			'{config:"unchanged", files:$f, registration:"failed", version:$v, comm:$c, service:$s}')"
		if [ "${FSS4_UPD_SS_CAS_FAILED:-0}" = "1" ]; then
			fss4_upd_emit_protected "CAS_CONFLICT" "scopeState" "not_attempted" \
				'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unknown"}' "reconcile"
			return $?
		fi
		fss4_upd_emit_reg_repairable "${comp_reg2}"
		return $?
	fi

	if [ "${FSS4_UPD_SS_CAS_FAILED:-0}" = "1" ]; then
		fss4_upd_rollback "CAS_CONFLICT" "scopeState"
		return $?
	fi
	if [ "${r_files}" = "1" ] && [ "${r_ver}" = "1" ] && [ "${r_comm}" = "1" ] && [ "${r_svc}" = "1" ] && [ "${store_ok}" = "1" ]; then
		# All segment readbacks verified: advance loadedRevision and full loadedKv, then verify storeDigest.
		"${jq_bin}" -c --arg tv "${target_version}" --argjson ns "${new_saved}" --argjson nr "${new_run}" '
			.kv.ss_basic_version_local = $tv |
			.savedRevision = $ns | .epoch.savedRevision = $ns |
			.loadedRevision = $ns | .epoch.loadedRevision = $ns |
			.loadedKv = .kv | .epoch.runEpoch = $nr
		' "${FSS4_MOCK_STORE_FILE}" > "${work}/store.loaded.json" 2>/dev/null || return 1
		if ! fss4_exec_store_write_doc "${saved_hash}" "${work}/store.loaded.json"; then
			fss4_upd_emit_protected "LOAD_WRITE_FAILED" "load" "unavailable" \
				'{"config":"unknown","files":"verified","registration":"verified","version":"unknown","comm":"verified","service":"unknown"}' "reconcile"
			return $?
		fi
		local load_hash="${FSS4_EXPECT_STORE_HASH}" fin_ok=0
		if fss4_txn_load_evidence "${work}/final_ev" && [ "${FSS4_STORE_HASH}" = "${load_hash}" ] && \
		   "${jq_bin}" -e --argjson ns "${new_saved}" '.savedRevision == $ns and .loadedRevision == $ns and .epoch.loadedRevision == $ns' \
		   "${FSS4_MOCK_STORE_FILE}" >/dev/null 2>&1; then
			"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/post_store_copy.json" 2>/dev/null
			if fss4_upd_cfg_same "${work}/pre_store_copy.json" "${work}/post_store_copy.json"; then fin_ok=1; fi
		fi
		if [ "${fin_ok}" != "1" ]; then
			fss4_upd_emit_protected "LOAD_VERIFY_FAILED" "load" "unavailable" \
				'{"config":"unknown","files":"verified","registration":"verified","version":"unknown","comm":"verified","service":"unknown"}' "reconcile"
			return $?
		fi

		# Cleanup limited to THIS run's staging entry (never other tasks' staging, files or recovery preimages).
		local cleanup_done=false
		fss4_upd_m_load "${work}/cl.cur.json" || return 1
		if "${jq_bin}" -c --arg rh "${FSS4_UPD_RHASH}" '.staging = ((.staging // {}) | del(.[$rh]))' "${work}/cl.cur.json" > "${work}/cl.next.json" 2>/dev/null && \
		   fss4_upd_m_save "${work}/cl.next.json"; then
			cleanup_done=true
			fss4_upd_step "cleanup_staging" "ok"
		else
			fss4_upd_step "cleanup_staging" "unverified"
		fi
		fss4_upd_journal_patch '.phase = "completed" | .cleanupDone = $done' --argjson done "${cleanup_done}" >/dev/null 2>&1 || fss4_upd_step "completion_journal" "unverified"

		local f_sv f_lv f_rn f_boot f_wan
		f_sv="$("${jq_bin}" -r '.savedRevision' "${work}/final_ev/evidence.json")"
		f_lv="$("${jq_bin}" -r '.loadedRevision' "${work}/final_ev/evidence.json")"
		f_rn="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/final_ev/evidence.json")"
		f_boot="$("${jq_bin}" -r '.epoch.bootId' "${work}/final_ev/evidence.json")"
		f_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${work}/final_ev/evidence.json")"
		fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "loaded" "${f_sv}" "${f_lv}" "${f_rn}" \
			'{"config":"unchanged","files":"verified","registration":"verified","version":"verified","comm":"verified","service":"verified"}' \
			"unchanged" "not_required" "none" "" "" "${f_boot}" "${f_wan}"
		return $?
	fi

	# Non-registration segment failure -> compatible rollback first (service failure, file/comm/version failure).
	local rb_cause="CORE_VERIFY_FAILED" rb_path="service"
	if [ "${FSS4_UPD_F_PORT_OCC}" = "1" ] && [ "${r_svc}" != "1" ]; then rb_cause="CORE_PORT_CONFLICT"
	elif [ "${FSS4_UPD_F_CORE_EXIT}" = "1" ] && [ "${r_svc}" != "1" ]; then rb_cause="CORE_EXIT_AFTER_START"
	elif [ "${FSS4_UPD_F_PATH_BAD}" = "1" ] && [ "${r_svc}" != "1" ]; then rb_cause="CORE_PATH_INVALID"
	elif [ "${r_files}" != "1" ]; then rb_cause="FILE_VERIFY_FAILED"; rb_path="files"
	elif [ "${r_comm}" != "1" ]; then rb_cause="COMM_RESTORE_FAILED"; rb_path="comm"
	elif [ "${r_ver}" != "1" ]; then rb_cause="VERSION_READBACK_MISMATCH"; rb_path="version"
	elif [ "${store_ok}" != "1" ]; then rb_cause="STORE_CHANGED_BEFORE_LOAD"; rb_path="mockStore"
	fi
	fss4_upd_rollback "${rb_cause}" "${rb_path}"
	return $?
)

# Write final scopeStateDigest evidence to <out_dir>/evidence.json and a 0600 audit copy in update-journal.
# Args: out_dir task_file fault_file scope_state_snapshot_file
fss4_update_write_exec_evidence() (
	umask 077
	local out_dir="$1" task_file="$2" fault_file="$3" ss_snap="$4"
	local jq_bin="${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" sha_bin="${FSS4_UPD_SHA:-${FSS4_TXN_SHA}}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"
	export FSS4_TXN_JQ
	local work="${out_dir}/work" p sd rhash jdir
	mkdir "${work}" 2>/dev/null || true
	chmod 700 "${work}" 2>/dev/null || true
	if fss4_has_fn fss4_exec_write_evidence; then
		if ! fss4_exec_write_evidence "${out_dir}"; then
			return 1
		fi
		sd="$("${jq_bin}" -r '.scopeStateDigest' "${out_dir}/evidence.json")" || return 1
	else
		p="$(fss4_update_scope_state_path)" || return 1
		if [ -f "${p}" ] && [ ! -L "${p}" ]; then
			sd="$(fss4_update_scope_state_disk_hash "${p}")" || return 1
		else
			"${jq_bin}" -c 'if (type == "object" and ((.scopeState | type) == "object") and ((has("store")) or ((has("schema")) and ((keys | length) <= 3)) or ((keys | length) == 1))) then .scopeState else . end' "${ss_snap}" > "${work}/ss.final.fallback.json" 2>/dev/null || return 1
			sd="$(fss4_update_scope_state_disk_hash "${work}/ss.final.fallback.json")" || return 1
		fi
		fss4_update_is_hex64 "${sd}" || return 1
		"${jq_bin}" -cn --arg sd "${sd}" --arg st "$(fss4_exec_current_store_hash 2>/dev/null)" '{schema:1, scopeStateDigest:$sd, storeDigest:$st}' > "${out_dir}/evidence.json" 2>/dev/null || return 1
		chmod 600 "${out_dir}/evidence.json" 2>/dev/null || true
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -f "${fault_file}" ] && [ ! -L "${fault_file}" ]; then
		if [ "$("${jq_bin}" -r 'if (.corruptScopeStateEvidence == true or .fault == "evidence_digest_mismatch") then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ]; then
			sd="0000000000000000000000000000000000000000000000000000000000000000"
		fi
	fi
	if [ ! -f "${out_dir}/evidence.json" ] || [ "$("${jq_bin}" -r '.scopeStateDigest' "${out_dir}/evidence.json" 2>/dev/null)" != "${sd}" ]; then
		"${jq_bin}" -cn --arg sd "${sd}" '{schema:1, scopeStateDigest:$sd}' > "${out_dir}/evidence.json" 2>/dev/null || return 1
		chmod 600 "${out_dir}/evidence.json" 2>/dev/null || true
	fi
	rhash="$(printf '%s' "$("${jq_bin}" -r '.requestId' "${task_file}" 2>/dev/null)" | fss4_sha256_stdin "${sha_bin}")" || return 1
	jdir="${FSS4_TXN_DIR}/update-journal"
	if fss4_exec_ensure_subdir "${jdir}"; then
		fss4_txn_atomic_copy_json "${jdir}/evidence-${rhash}.json" "${out_dir}/evidence.json" || return 1
	fi
	return 0
)

# Public main exec entry: inner executor + uniform final scopeStateDigest evidence emission on every path.
fss4_update_exec() (
	umask 077
	local inner_rc=0
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}" FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	fss4_update_exec_inner "$@" || inner_rc=$?
	fss4_update_write_exec_evidence "$6" "$2" "$5" "$3" || true
	return "${inner_rc}"
)

# ---- update.registrationRepair scope ----
# Bound to an original REGISTRATION_UNRECOVERED task via originalRequestId. Uses standard router preview -> confirm
# with a NEW requestId. Only repairs registration + plugin version metadata: never replaces files, never starts service.

fss4_update_verify_repair() {
	local pb_file="$1" work="$2" fault_out="$3" out_core="$4"
	local jq_bin="${FSS4_UPD_JQ:-${FSS4_TXN_JQ}}" sha_bin="${FSS4_UPD_SHA:-${FSS4_TXN_SHA}}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	if ! fss4_update_load_scope_state "${work}/ss.raw.json"; then
		fss4_update_fault_data "${fault_out}" "STATE_UNREADABLE" "scopeState" "repair"; return 1
	fi
	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"; return 1
	fi
	if ! "${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/store.copy.json" 2>/dev/null; then
		fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "mockStore" "repair"; return 1
	fi

	local orid orh ot_file oj_file ob_file bsha j_bsha operator
	orid="$("${jq_bin}" -r '.originalRequestId // ""' "${pb_file}")"
	fss4_update_is_safe_id "${orid}" || { fss4_update_fault_data "${fault_out}" "INVALID_REQUEST" "originalRequestId" "preview"; return 1; }
	orh="$(printf '%s' "${orid}" | fss4_sha256_stdin "${sha_bin}")" || return 1
	ot_file="${FSS4_TXN_DIR}/tasks/${orh}.json"
	oj_file="${FSS4_TXN_DIR}/update-journal/${orh}.json"
	ob_file="${FSS4_TXN_DIR}/update-journal/binbackup-${orh}.json"
	if [ ! -f "${ot_file}" ] || [ -L "${ot_file}" ]; then
		fss4_update_fault_data "${fault_out}" "ORIGINAL_TASK_UNAVAILABLE" "originalRequestId" "preview"; return 1
	fi
	if [ ! -f "${oj_file}" ] || [ -L "${oj_file}" ] || [ ! -f "${ob_file}" ] || [ -L "${ob_file}" ]; then
		fss4_update_fault_data "${fault_out}" "RECOVERY_INVALID" "recovery" "repair"; return 1
	fi
	j_bsha="$("${jq_bin}" -r '.binaryBackupDigest // ""' "${oj_file}" 2>/dev/null)"
	bsha="$(fss4_sha256_stdin "${sha_bin}" < "${ob_file}" 2>/dev/null)"
	if ! fss4_update_is_hex64 "${j_bsha}" || [ "${bsha}" != "${j_bsha}" ]; then
		fss4_update_fault_data "${fault_out}" "RECOVERY_INVALID" "recovery" "repair"; return 1
	fi

	"${jq_bin}" -c '.files // {}' "${work}/ss.raw.json" > "${work}/rp_ss_raw_files.json" 2>/dev/null || return 1
	if ! fss4_update_normalize_files "${work}/rp_ss_raw_files.json" "${work}/rp_ss_files.norm.json" "${work}" "${work}/norm.fault.json"; then
		fss4_update_fault_data "${fault_out}" "INSTALLED_FILE_INVALID" "files" "repair"; return 1
	fi
	operator="$(fss4_txn_get_operator 2>/dev/null)" || operator=""

	"${jq_bin}" -n --slurpfile ss "${work}/ss.raw.json" --slurpfile sf "${work}/rp_ss_files.norm.json" \
		--slurpfile st "${work}/store.copy.json" --slurpfile ev "${work}/ev/evidence.json" --slurpfile pb "${pb_file}" \
		--slurpfile ot "${ot_file}" --slurpfile oj "${oj_file}" --arg orid "${orid}" --arg orh "${orh}" --arg opid "${operator}" \
		"${FSS4_EPOCH_VALID_JQ}"'
		def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
		def rerr($c; $p; $r): {ok:false, code:$c, path:$p, retry:$r};
		($ss[0]) as $s | ($sf[0]) as $sf | ($st[0]) as $st | ($ev[0]) as $e | ($pb[0]) as $pb0 |
		($ot[0]) as $ot | ($oj[0]) as $oj |
		($s.service // {}) as $svc |
		($ot.receipt // {}) as $or |
		($oj.placeMap // {}) as $pm |
		(($st.kv // {}).ss_basic_enable // "0") as $en |
		(if ($s.registration | type) == "object" then $s.registration else {module:"shadowsocks", name:"shadowsocks"} end) as $rbase |
		if ($s | type) != "object" or ($svc.running | type) != "boolean" or ($en != "0" and $en != "1") then rerr("CONFIG_UNVERIFIABLE"; "ss_basic_enable"; "preview")
		elif (($pb0.baseRevision | is_uint) | not) or $pb0.baseRevision != $e.savedRevision then rerr("CONFLICT"; "baseRevision"; "preview")
		elif ([ "bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest" ] | map(select($pb0.epoch[.] != $e.epoch[.])) | length) > 0 then rerr("CONFLICT"; "epoch"; "preview")
		elif ($pb0.fromPlan == 1 and ($pb0.snapshotId // "") != "" and $pb0.snapshotId != $e.snapshotId) then rerr("CONFLICT"; "snapshotId"; "preview")
		elif $pb0.op != "apply" then rerr("INVALID_INPUT"; "op"; "preview")
		elif ($opid != "" and ($ot.operatorId // "") != $opid) then rerr("FORBIDDEN"; "originalRequestId"; "repair")
		elif (($ot.requestId // "") != $orid) or ($ot.terminal // false) != true or (((($or.state // "") | IN("protected", "unknown", "failed")) | not)) then rerr("ORIGINAL_TASK_NOT_REPAIRABLE"; "originalRequestId"; "preview")
		elif (($or.failure // {}).code // "") != "REGISTRATION_UNRECOVERED" then rerr("ORIGINAL_TASK_NOT_REPAIRABLE"; "originalRequestId"; "preview")
		elif ((($ot.scope | if type == "array" then (.[0] // "") else (. // "") end) as $otsc | ($otsc != "update.package" and $otsc != "update.core"))) then rerr("ORIGINAL_TASK_NOT_REPAIRABLE"; "originalRequestId"; "preview")
		elif ($oj.kind // "") != "fss4-update-journal" or ($oj.requestId // "") != $orid or ($oj.planId // "") != ($ot.planId // "none") or ($oj.replaced // false) != true then rerr("CONFLICT"; "journal"; "repair")
		elif ((($oj.phase // "") | IN("registration_failed", "registration_repaired")) | not) then rerr("ORIGINAL_TASK_NOT_REPAIRABLE"; "originalRequestId"; "preview")
		elif (($pm | length) == 0) then rerr("CONFLICT"; "files"; "preview")
		elif ([ $pm | to_entries[] | select(($sf[.key].sha256 // "") != .value) ] | length) > 0 then rerr("CONFLICT"; "files"; "preview")
		elif (($oj.xrayLinkTarget // "") != "") and (($sf[$oj.xrayLinkPath].link // "") != $oj.xrayLinkTarget) then rerr("CONFLICT"; "files"; "preview")
		elif (($oj.targetVersion // "") | type) != "string" or ($oj.targetVersion | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-+._A-Za-z0-9]*)?$") | not) then rerr("CONFLICT"; "journalVersion"; "repair")
		else
			{ ok: true, originalRequestId: $orid, origRHash: $orh, targetVersion: $oj.targetVersion,
			  curStoreVersion: (($st.kv.ss_basic_version_local // "") | tostring),
			  targetRegistration: ($rbase + {module:"shadowsocks", version:$oj.targetVersion, install:"4"}),
			  placeMap: $pm }
		end
	' > "${work}/rv.res.json" 2>/dev/null || {
		fss4_update_fault_data "${fault_out}" "INVALID_REQUEST" "originalRequestId" "preview"; return 1
	}
	if ! "${jq_bin}" -e '.ok == true' "${work}/rv.res.json" >/dev/null 2>&1; then
		local fc fp fr
		fc="$("${jq_bin}" -r '.code // "CONFLICT"' "${work}/rv.res.json")"
		fp="$("${jq_bin}" -r '.path // "originalRequestId"' "${work}/rv.res.json")"
		fr="$("${jq_bin}" -r '.retry // "preview"' "${work}/rv.res.json")"
		fss4_update_fault_data "${fault_out}" "${fc}" "${fp}" "${fr}"
		return 1
	fi

	"${jq_bin}" -n --slurpfile r "${work}/rv.res.json" --slurpfile ev "${work}/ev/evidence.json" --slurpfile pb "${pb_file}" '
		($r[0]) as $x | ($ev[0]) as $e | ($pb[0]) as $pb0 |
		{
			originalRequestId: $x.originalRequestId, origRHash: $x.origRHash, targetVersion: $x.targetVersion,
			curStoreVersion: $x.curStoreVersion, targetRegistration: $x.targetRegistration, placeMap: $x.placeMap,
			core: {
				baseRevision: $e.savedRevision, epoch: $e.epoch, op: "apply", scope: ["update.registrationRepair"],
				changes: [
					{field:"update.repairForRequestId", before:"none", after:$x.originalRequestId},
					{field:"update.repairTargetVersion", before:$x.curStoreVersion, after:$x.targetVersion}
				],
				effects: ["verify_original_task","verify_placed_files","repair_registration","write_plugin_version","readback_segments"],
				untouched: ["files","serviceRunningState","processes","otherStaging","nodes"],
				snapshotId: $e.snapshotId
			}
		} as $all
		| ($all + {canonicalBinding: {
			scope: ["update.registrationRepair"], baseRevision: $e.savedRevision, epoch: $e.epoch,
			snapshotId: $e.snapshotId, originalRequestId: $x.originalRequestId, targetVersion: $x.targetVersion,
			targetRegistration: $x.targetRegistration, placeMap: $x.placeMap,
			inputHandleHash: ($pb0.inputHandleHash // null),
			grantHash: ($pb0.grantHash // null)
		  }})
	' > "${out_core}" 2>/dev/null || { fss4_update_fault_data "${fault_out}" "STORAGE_READ_ERROR" "plan" "preview"; return 1; }

	"${jq_bin}" -jcS '.canonicalBinding' "${out_core}" > "${work}/rbinding.canon.json" 2>/dev/null || return 1
	local input_digest
	input_digest="$(fss4_sha256_stdin "${sha_bin}" < "${work}/rbinding.canon.json")" || return 1
	fss4_update_is_hex64 "${input_digest}" || return 1
	"${jq_bin}" -c --arg idg "${input_digest}" '. + {inputDigest: $idg}' "${out_core}" > "${work}/rcore.withid.json" 2>/dev/null && \
		mv -f "${work}/rcore.withid.json" "${out_core}" || return 1
	return 0
}

fss4_update_repair_preview() (
	umask 077
	local req_file="$1" method="change.preview" jq_bin sha_bin
	jq_bin="$(fss4_pick_jq 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair" "0" "" "" ""; return 0; }
	sha_bin="$(fss4_pick_sha256 2>/dev/null)" || { fss4_exec_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA

	local work
	work="$(fss4_mktemp_dir "fss4-upd-rp")" || { fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${req_file}" "${work}/req.raw" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }

	local dup
	dup="$("${jq_bin}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	if [ "${dup}" != "false" ]; then
		fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""
		return 0
	fi

	"${jq_bin}" -s "${FSS4_EPOCH_VALID_JQ}"'
		def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
		def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0) and (contains("..") | not);
		def okerr($c; $p; $r): {code:$c, path:$p, retry:$r};
		def req_keys: ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"];
		if (length != 1 or (.[0] | type) != "object") then okerr("INVALID_REQUEST"; "request"; "preview")
		elif ((.[0] | keys | sort) != ["data","kind","method","v"]) then okerr("INVALID_REQUEST"; "request"; "preview")
		elif (.[0].v != 1 or .[0].method != "change.preview" or .[0].kind != "request") then okerr("INVALID_REQUEST"; "request"; "preview")
		elif ((.[0].data | type) != "object") then okerr("INVALID_REQUEST"; "data"; "preview")
		else
			.[0].data as $d | ($d | keys) as $ks |
			([ $ks[] | select(. as $k | (req_keys | index($k)) == null) ]) as $extra |
			if ($extra | length) > 0 then okerr("INVALID_REQUEST"; ("data." + $extra[0]); "preview")
			elif (($ks | sort) != req_keys) then okerr("INVALID_REQUEST"; "data"; "preview")
			elif (($d.baseRevision | is_uint) | not) then okerr("INVALID_REQUEST"; "baseRevision"; "preview")
			elif (($d.epoch | valid_epoch) | not) then okerr("INVALID_REQUEST"; "epoch"; "preview")
			elif $d.op != "apply" then okerr("INVALID_INPUT"; "op"; "preview")
			elif $d.scope != ["update.registrationRepair"] then okerr("SCOPE_DENIED"; "scope.0"; "preview")
			elif (($d.changes | type) != "array") or (($d.changes | length) != 1) then okerr("INVALID_REQUEST"; "changes"; "preview")
			elif (($d.changes[0] | type) != "object") or (($d.changes[0] | keys | sort) != ["after","before","field"]) or (($d.changes[0].field | type) != "string") or (($d.changes[0].before | type) != "string") or (($d.changes[0].after | type) != "string") then okerr("INVALID_REQUEST"; "changes"; "preview")
			elif (($d.changes[0].field != "update.repairForRequestId") and ($d.changes[0].field != "update.originalRequestId")) then okerr("SCOPE_DENIED"; "changes.0.field"; "preview")
			else
				($d.changes[0].after) as $orid |
				if (($orid | is_id) | not) then okerr("INVALID_REQUEST"; "originalRequestId"; "preview")
				elif ($d.inputHandle != null and (($d.inputHandle | is_id) | not)) then okerr("INVALID_INPUT"; "inputHandle"; "preview")
				elif ($d.grantId != null and (($d.grantId | is_id) | not)) then okerr("INVALID_INPUT"; "grantId"; "preview")
				else {__ok: {baseRevision:$d.baseRevision, epoch:$d.epoch, op:"apply", originalRequestId:$orid, inputHandle:$d.inputHandle, grantId:$d.grantId}} end
			end
		end
	' "${work}/req.raw" > "${work}/validated.json" 2>/dev/null || { fss4_exec_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }

	if ! "${jq_bin}" -e 'has("__ok")' "${work}/validated.json" >/dev/null 2>&1; then
		fss4_exec_emit_fault "${method}" "$("${jq_bin}" -r '.code' "${work}/validated.json")" "$("${jq_bin}" -r '.path' "${work}/validated.json")" "$("${jq_bin}" -r '.retry' "${work}/validated.json")" "0" "" "" ""
		return 0
	fi

	local r_ih r_gid r_ihh="" r_ghh=""
	r_ih="$("${jq_bin}" -r '.__ok.inputHandle // ""' "${work}/validated.json")"
	r_gid="$("${jq_bin}" -r '.__ok.grantId // ""' "${work}/validated.json")"
	[ -n "${r_ih}" ] && r_ihh="$(printf '%s' "${r_ih}" | fss4_sha256_stdin "${sha_bin}")"
	[ -n "${r_gid}" ] && r_ghh="$(printf '%s' "${r_gid}" | fss4_sha256_stdin "${sha_bin}")"

	"${jq_bin}" -cn --slurpfile v "${work}/validated.json" --arg ihh "${r_ihh}" --arg ghh "${r_ghh}" '
		($v[0].__ok) as $d | {baseRevision:$d.baseRevision, epoch:$d.epoch, op:$d.op, snapshotId:"", fromPlan:0, originalRequestId:$d.originalRequestId,
		  inputHandleHash:(if $ihh == "" then null else $ihh end), grantHash:(if $ghh == "" then null else $ghh end)}
	' > "${work}/plan_base.json" 2>/dev/null || return 0

	if ! fss4_update_verify_repair "${work}/plan_base.json" "${work}" "${work}/fault.json" "${work}/core.json"; then
		if [ -s "${work}/fault.json" ]; then
			local fc fp fr
			fc="$("${jq_bin}" -r '.code' "${work}/fault.json")"
			fp="$("${jq_bin}" -r '.path' "${work}/fault.json")"
			fr="$("${jq_bin}" -r '.retry' "${work}/fault.json")"
			fss4_exec_emit_fault "${method}" "${fc}" "${fp}" "${fr}" "0" "" "" ""
		else
			fss4_exec_emit_fault "${method}" "STORAGE_READ_ERROR" "repair" "repair" "0" "" "" ""
		fi
		return 0
	fi

	local input_digest plan_id expires_at=""
	input_digest="$("${jq_bin}" -r '.inputDigest' "${work}/core.json")"
	plan_id="P${input_digest}"
	expires_at="$(fss4_update_expires_iso)"
	"${jq_bin}" -cn --slurpfile c "${work}/core.json" --arg idg "${input_digest}" --arg pid "${plan_id}" --arg ex "${expires_at}" \
		'{v:1, method:"change.preview", kind:"response",
		  data: ($c[0].core + {planId:$pid, inputDigest:$idg, expiresAt:(if $ex == "" then null else $ex end), ttlSec:300})}' 2>/dev/null
	if [ -n "${FSS4_PREVIEW_META_OUT:-}" ]; then
		"${jq_bin}" -cn --arg ihh "${r_ihh}" --arg ghh "${r_ghh}" '
			{budgetBytes:65536}
			+ (if $ihh != "" then {inputHandleHash:$ihh} else {} end)
			+ (if $ghh != "" then {grantHash:$ghh} else {} end)
		' > "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
		chmod 600 "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
	fi
	return 0
)

fss4_update_repair_precheck() {
	umask 077
	local plan_file="$1" plan_rec_file="$2" rec_file="$3" work="$4" fault_out="$5"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	mkdir -p "${work}" 2>/dev/null && chmod 700 "${work}" 2>/dev/null || return 1

	local scope orid pr_ihh="" pr_ghh=""
	scope="$("${jq_bin}" -r '.scope[0] // ""' "${plan_file}" 2>/dev/null)"
	if [ "${scope}" != "update.registrationRepair" ]; then
		fss4_update_fault_data "${fault_out}" "SCOPE_DENIED" "scope.0" "preview"; return 1
	fi
	orid="$("${jq_bin}" -r '[.changes[]? | select(.field == "update.repairForRequestId") | .after][0] // ""' "${plan_file}" 2>/dev/null)"
	pr_ihh="$("${jq_bin}" -r '.inputHandleHash // ""' "${plan_rec_file}" 2>/dev/null || true)"
	pr_ghh="$("${jq_bin}" -r '.grantHash // ""' "${plan_rec_file}" 2>/dev/null || true)"
	"${jq_bin}" -cn --slurpfile pl "${plan_file}" --arg orid "${orid}" --arg ihh "${pr_ihh}" --arg ghh "${pr_ghh}" \
		'($pl[0]) as $p | {baseRevision:$p.baseRevision, epoch:$p.epoch, op:$p.op, snapshotId:$p.snapshotId, fromPlan:1, originalRequestId:$orid,
		  inputHandleHash:(if $ihh == "" then null else $ihh end), grantHash:(if $ghh == "" then null else $ghh end)}' \
		> "${work}/plan_base.json" 2>/dev/null || { fss4_update_fault_data "${fault_out}" "INVALID_REQUEST" "plan" "preview"; return 1; }

	if ! fss4_update_verify_repair "${work}/plan_base.json" "${work}" "${fault_out}" "${work}/core.json"; then
		[ -s "${fault_out}" ] || fss4_update_fault_data "${fault_out}" "CONFLICT" "plan" "preview"
		return 1
	fi
	if ! "${jq_bin}" -e --slurpfile c "${work}/core.json" '
		(.inputDigest == $c[0].inputDigest) and (.changes == $c[0].core.changes) and (.scope == ["update.registrationRepair"]) and (.op == "apply")
	' "${plan_file}" >/dev/null 2>&1; then
		fss4_update_fault_data "${fault_out}" "CONFLICT" "inputDigest" "preview"; return 1
	fi

	local pd_file pd_digest rec_preimage
	pd_file="$("${jq_bin}" -r '.preimageDataFile // ""' "${rec_file}" 2>/dev/null)"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${rec_file}" 2>/dev/null)"
	case "${pd_file}" in preimage-*.json) ;; *)
		fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;;
	esac
	case "${pd_file}" in */*|*..*) fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1 ;; esac
	rec_preimage="${FSS4_TXN_DIR}/recovery/${pd_file}"
	if [ ! -f "${rec_preimage}" ] || [ -L "${rec_preimage}" ] || ! fss4_update_is_hex64 "${pd_digest}" || \
	   [ "$("${jq_bin}" -r '.verified // false' "${rec_file}")" != "true" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${rec_preimage}" 2>/dev/null)" != "${pd_digest}" ]; then
		fss4_update_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1
	fi
	return 0
}

fss4_update_repair_exec_inner() (
	umask 077
	local plan_file="$1" task_file="$2" scope_state_file="$3" recovery_file="$4" fault_file="$5" out_dir="$6"
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${jq_bin}"; FSS4_TXN_SHA="${sha_bin}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	chmod 700 "${out_dir}" 2>/dev/null || true
	printf '[]\n' > "${out_dir}/stages.json"
	chmod 600 "${out_dir}/stages.json" 2>/dev/null || true
	FSS4_UPD_OUT="${out_dir}"; FSS4_UPD_WORK="${out_dir}/work"
	mkdir "${FSS4_UPD_WORK}" 2>/dev/null || true
	chmod 700 "${FSS4_UPD_WORK}" 2>/dev/null || true
	export FSS4_TXN_WORK="${FSS4_TXN_WORK:-${FSS4_UPD_WORK}}"
	export FSS4_TXN_ROOT="${FSS4_TXN_ROOT:-${FSS4_TXN_DIR}}"
	local work="$FSS4_UPD_WORK"
	if [ "${FSS4_TEST_MODE:-0}" != "1" ]; then
		printf '{}\n' > "${work}/fault.gated.json"
		chmod 600 "${work}/fault.gated.json" 2>/dev/null || true
		fault_file="${work}/fault.gated.json"
	fi

	local fault force_reg_fail=0
	fault="$("${jq_bin}" -r '.fault // ""' "${fault_file}" 2>/dev/null)"
	case "${fault}" in
	prewrite|before_write|prepared) fault="pre_write" ;;
	esac
	[ "${fault}" = "repair_fail" ] && force_reg_fail=1
	[ "$("${jq_bin}" -r 'if (.repairFail // false) == true then "1" else "0" end' "${fault_file}" 2>/dev/null)" = "1" ] && force_reg_fail=1
	FSS4_UPD_F_GUARD_FAIL=0
	[ "${fault}" = "guard_fail" ] && FSS4_UPD_F_GUARD_FAIL=1

	FSS4_UPD_RID="$("${jq_bin}" -r '.requestId' "${task_file}")"
	FSS4_UPD_RHASH="$(printf '%s' "${FSS4_UPD_RID}" | fss4_sha256_stdin "${sha_bin}")"
	FSS4_UPD_PLAN_ID="$("${jq_bin}" -r '.planId' "${task_file}")"
	FSS4_UPD_SCOPE="update.registrationRepair"
	FSS4_UPD_BOOT="$("${jq_bin}" -r '.bootId' "${task_file}")"
	FSS4_UPD_WAN="$("${jq_bin}" -r '.wanEpoch' "${task_file}")"

	fss4_txn_load_evidence "${work}/ev0" || return 1
	local pre_store_hash old_saved old_loaded old_run
	pre_store_hash="${FSS4_STORE_HASH}"
	old_saved="$("${jq_bin}" -r '.savedRevision' "${work}/ev0/evidence.json")"
	old_loaded="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/ev0/evidence.json")"
	old_run="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/ev0/evidence.json")"
	FSS4_UPD_OLD_SAVED="${old_saved}"; FSS4_UPD_OLD_LOADED="${old_loaded}"; FSS4_UPD_OLD_RUN="${old_run}"

	local JDIR JFILE
	JDIR="${FSS4_TXN_DIR}/update-journal"
	fss4_exec_ensure_subdir "${JDIR}" || return 1
	FSS4_UPD_JFILE="${JDIR}/repair-${FSS4_UPD_RHASH}.json"; JFILE="${FSS4_UPD_JFILE}"
	local orig_for_id
	orig_for_id="$("${jq_bin}" -r '[.changes[]? | select(.field == "update.repairForRequestId") | .after][0] // ""' "${plan_file}")"
	"${jq_bin}" -cn --arg rid "${FSS4_UPD_RID}" --arg pid "${FSS4_UPD_PLAN_ID}" --arg orid "${orig_for_id}" \
		'{schema:1, kind:"fss4-update-repair-journal", requestId:$rid, planId:$pid, originalRequestId:$orid, phase:"prepared", replacements:0}' \
		> "${work}/rj.init.json" 2>/dev/null || return 1
	fss4_txn_atomic_copy_json "${JFILE}" "${work}/rj.init.json" || return 1

	fss4_upd_rep_fail_simple() {
		# $1 code, $2 path, $3 nextAction
		local sv="${old_saved}" rn="${old_run}" dg="unchanged"
		if fss4_txn_load_evidence "${work}/repf.ev" >/dev/null 2>&1; then
			sv="$("${jq_bin}" -r '.savedRevision' "${work}/repf.ev/evidence.json")"
			rn="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/repf.ev/evidence.json")"
		fi
		dg="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}" 2>/dev/null || printf 'unchanged')"
		case "${dg}" in active|unknown|unchanged) ;; *) dg="unchanged" ;; esac
		fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "failed" "${sv}" "${old_loaded}" "${rn}" \
			'{"config":"unchanged","files":"unchanged","registration":"failed","version":"unchanged","comm":"unchanged","service":"unchanged"}' \
			"${dg}" "not_required" "$3" "$1" "$2"
	}

	fss4_upd_step "verify_original_task" "intent"
	local pd_name pd_digest preimage_full
	pd_name="$("${jq_bin}" -r '.preimageDataFile // ""' "${recovery_file}")"
	pd_digest="$("${jq_bin}" -r '.preimageDigest // ""' "${recovery_file}")"
	case "${pd_name}" in preimage-*.json) ;; *) fss4_upd_step "verify_original_task" "failed"; fss4_upd_rep_fail_simple "RECOVERY_INVALID" "recovery" "preview"; return $? ;; esac
	case "${pd_name}" in */*|*..*) fss4_upd_step "verify_original_task" "failed"; fss4_upd_rep_fail_simple "RECOVERY_INVALID" "recovery" "preview"; return $? ;; esac
	preimage_full="${FSS4_TXN_DIR}/recovery/${pd_name}"
	if [ ! -f "${preimage_full}" ] || [ -L "${preimage_full}" ] || \
	   [ "$(fss4_sha256_stdin "${sha_bin}" < "${preimage_full}" 2>/dev/null)" != "${pd_digest}" ]; then
		fss4_upd_step "verify_original_task" "failed"; fss4_upd_rep_fail_simple "RECOVERY_INVALID" "recovery" "preview"; return $?
	fi

	local r_ctx_ihh="" r_ctx_ghh=""
	if [ -n "${FSS4_EXEC_CTX_DIR:-}" ] && [ -f "${FSS4_EXEC_CTX_DIR}/context.json" ]; then
		r_ctx_ihh="$("${jq_bin}" -r '.inputHandleHash // ""' "${FSS4_EXEC_CTX_DIR}/context.json" 2>/dev/null || true)"
		r_ctx_ghh="$("${jq_bin}" -r '.grantHash // ""' "${FSS4_EXEC_CTX_DIR}/context.json" 2>/dev/null || true)"
	fi
	"${jq_bin}" -n --slurpfile pl "${plan_file}" --slurpfile ev "${work}/ev0/evidence.json" --arg orid "${orig_for_id}" --arg ihh "${r_ctx_ihh}" --arg ghh "${r_ctx_ghh}" \
		'($pl[0]) as $p | {baseRevision:$ev[0].savedRevision, epoch:$ev[0].epoch, op:$p.op, snapshotId:$ev[0].snapshotId, fromPlan:1, originalRequestId:$orid,
		  inputHandleHash:(if $ihh == "" then null else $ihh end), grantHash:(if $ghh == "" then null else $ghh end)}' \
		> "${work}/plan_base.json" 2>/dev/null || return 1
	if ! fss4_update_verify_repair "${work}/plan_base.json" "${work}" "${work}/exec_fault.json" "${work}/core.json"; then
		local ec ep er
		ec="$("${jq_bin}" -r '.code // "CONFLICT"' "${work}/exec_fault.json" 2>/dev/null)"
		ep="$("${jq_bin}" -r '.path // "originalRequestId"' "${work}/exec_fault.json" 2>/dev/null)"
		er="$("${jq_bin}" -r '.retry // "preview"' "${work}/exec_fault.json" 2>/dev/null)"
		case "${er}" in preview|repair|reconcile|apply|query) ;; *) er="preview" ;; esac
		fss4_upd_step "verify_original_task" "failed"
		fss4_upd_rep_fail_simple "${ec}" "${ep}" "${er}"
		return $?
	fi
	if ! "${jq_bin}" -e --slurpfile c "${work}/core.json" '.inputDigest == $c[0].inputDigest and .changes == $c[0].core.changes' "${plan_file}" >/dev/null 2>&1; then
		fss4_upd_step "verify_original_task" "failed"
		fss4_upd_rep_fail_simple "PLAN_DIGEST_MISMATCH" "inputDigest" "preview"
		return $?
	fi
	FSS4_UPD_CORE_JSON="${work}/core.json"
	fss4_upd_step "verify_original_task" "ok"

	if [ "${fault}" = "pre_write" ]; then
		fss4_upd_rep_fail_simple "PRE_WRITE_ABORT" "registration" "preview"
		return $?
	fi

	# Initial CAS tracking hash from current scopeState on disk.
	FSS4_UPD_INIT_SS="${work}/init_ss.json"
	fss4_upd_m_load "${FSS4_UPD_INIT_SS}" || return 1
	FSS4_UPD_SS_CAS_FAILED=0; FSS4_UPD_CAS_CONFLICT=0; FSS4_UPD_SS_WRITE_ERROR=0
	local ss_t_init
	ss_t_init="$(fss4_update_scope_state_path)" || return 1
	if [ -f "${ss_t_init}" ] && [ ! -L "${ss_t_init}" ]; then
		if fss4_has_fn fss4_exec_current_scope_state_hash; then
			FSS4_UPD_SS_HASH="$(fss4_exec_current_scope_state_hash)" || return 1
		else
			FSS4_UPD_SS_HASH="$(fss4_update_scope_state_disk_hash "${ss_t_init}")" || return 1
		fi
	else
		FSS4_UPD_SS_HASH="$(fss4_update_scope_state_disk_hash "${FSS4_UPD_INIT_SS}")" || return 1
	fi

	# Pre-repair snapshot hashes for unchanged verification (files, service, processes, comm).
	fss4_upd_m_load "${work}/rp_pre_ss.json" || return 1
	"${jq_bin}" -c '.' "${FSS4_MOCK_STORE_FILE}" > "${work}/pre_store_full.json" 2>/dev/null || return 1
	local hmap
	hmap() { "${jq_bin}" -c "$2" "$1" > "${work}/hobj.json" 2>/dev/null && fss4_update_canonical_hash "${work}/hobj.json"; }
	local pre_files_h pre_service_h pre_procs_h pre_comm_h
	pre_files_h="$(hmap "${work}/rp_pre_ss.json" '{v:.files}')" || return 1
	pre_service_h="$(hmap "${work}/rp_pre_ss.json" '{v:.service}')" || return 1
	pre_procs_h="$(hmap "${work}/rp_pre_ss.json" '{v:(.processes // [])}')" || return 1
	pre_comm_h="$(hmap "${work}/rp_pre_ss.json" '{v:.comm}')" || return 1
	local target_version
	target_version="$("${jq_bin}" -r '.targetVersion' "${FSS4_UPD_CORE_JSON}")"

	# 1. CAS update registration only.
	if ! fss4_upd_journal_patch '.phase = "registration_repairing"'; then
		fss4_upd_rep_fail_simple "DURABILITY_UNAVAILABLE" "updateJournal" "repair"
		return $?
	fi
	fss4_upd_step "repair_registration" "intent"
	fss4_upd_m_load "${work}/reg.cur.json" || return 1
	"${jq_bin}" -cn --slurpfile m "${work}/reg.cur.json" --slurpfile c "${FSS4_UPD_CORE_JSON}" '
		($m[0]) | .registration = $c[0].targetRegistration | .registrationFailed = false |
		.counters.registrationWrites = ((.counters.registrationWrites // 0) + 1)
	' > "${work}/reg.next.json" 2>/dev/null || return 1
	if ! fss4_upd_m_save "${work}/reg.next.json"; then
		fss4_upd_step "repair_registration" "failed"
		if [ "${FSS4_UPD_SS_CAS_FAILED}" = "1" ]; then
			fss4_upd_emit_protected "CAS_CONFLICT" "scopeState" "not_attempted" \
				'{"config":"unchanged","files":"unknown","registration":"unknown","version":"unchanged","comm":"unchanged","service":"unchanged"}' "reconcile"
			return $?
		fi
		fss4_upd_rep_fail_simple "REGISTRATION_WRITE_FAILED" "registration" "preview"
		return $?
	fi
	fss4_upd_step "repair_registration" "ok"

	# 2. Persist plugin version metadata + new savedRevision (loadedRevision unchanged; service not restarted).
	fss4_upd_step "write_plugin_version" "intent"
	local new_saved=$((old_saved + 1)) cur_h saved_hash
	cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
	if [ -z "${cur_h}" ] || [ "${cur_h}" != "${pre_store_hash}" ]; then
		fss4_upd_step "write_plugin_version" "failed"
		fss4_upd_emit_protected "STORE_CHANGED_BEFORE_WRITE" "mockStore" "unavailable" \
			'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unchanged"}' "reconcile"
		return $?
	fi
	"${jq_bin}" -c --arg tv "${target_version}" --argjson ns "${new_saved}" \
		'.kv.ss_basic_version_local = $tv | .savedRevision = $ns | .epoch.savedRevision = $ns' \
		"${FSS4_MOCK_STORE_FILE}" > "${work}/store.rep.json" 2>/dev/null || return 1
	if ! fss4_exec_store_write_doc "${cur_h}" "${work}/store.rep.json"; then
		fss4_upd_step "write_plugin_version" "failed"
		cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
		if [ "${cur_h}" = "${pre_store_hash}" ]; then
			fss4_upd_rep_fail_simple "STORE_WRITE_FAILED" "version" "preview"
		else
			fss4_upd_emit_protected "STORE_WRITE_UNVERIFIED" "mockStore" "unavailable" \
				'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unchanged"}' "reconcile"
		fi
		return $?
	fi
	saved_hash="${FSS4_EXPECT_STORE_HASH}"
	fss4_upd_step "write_plugin_version" "ok"

	local rec_saved="${work}/rec.saved.json"
	if fss4_upd_receipt "${rec_saved}" "saved" "${new_saved}" "${old_loaded}" "${old_run}" \
		'{"config":"unchanged","files":"verified","registration":"pending","version":"verified","comm":"pending","service":"unchanged"}' \
		"unchanged" "not_required" "query" "" ""; then
		fss4_exec_checkpoint "saved" "${rec_saved}" "true" "${saved_hash}" >/dev/null 2>&1 || true
	fi
	fss4_exec_hold_hook "loading" >/dev/null 2>&1 || true

	# 3. Five independent readbacks on repair (files & service & processes MUST be unchanged; registration/version target).
	local r_files=0 r_reg=0 r_ver=0 r_comm=0 r_svc=0 store_ok=0
	fss4_upd_m_load "${work}/rb.ss.json" || true
	if fss4_upd_m_load "${work}/rb.f.ss.json" && [ "$(hmap "${work}/rb.f.ss.json" '{v:.files}')" = "${pre_files_h}" ] && \
	   "${jq_bin}" -e --slurpfile c "${FSS4_UPD_CORE_JSON}" \
		'. as $m | ([ $c[0].placeMap | to_entries[] | select(.value != ($m.files[.key].sha256 // "")) ] | length) == 0' \
		"${work}/rb.f.ss.json" >/dev/null 2>&1; then r_files=1; else r_files=0; fi
	fss4_upd_step "files_readback" "$([ "${r_files}" = "1" ] && printf 'readback' || printf 'failed')"

	if [ "${force_reg_fail}" = "1" ]; then r_reg=0
	elif fss4_upd_m_load "${work}/rb.r.ss.json" && "${jq_bin}" -e --arg tv "${target_version}" \
		'.registration.version == $tv and .registration.install == "4"' "${work}/rb.r.ss.json" >/dev/null 2>&1; then r_reg=1; else r_reg=0; fi
	fss4_upd_step "registration_readback" "$([ "${r_reg}" = "1" ] && printf 'readback' || printf 'failed')"

	if "${jq_bin}" -e --arg tv "${target_version}" '.kv.ss_basic_version_local == $tv' "${FSS4_MOCK_STORE_FILE}" >/dev/null 2>&1; then r_ver=1; fi
	fss4_upd_step "version_readback" "$([ "${r_ver}" = "1" ] && printf 'readback' || printf 'failed')"

	if fss4_upd_m_load "${work}/rb.c.ss.json" && [ "$(hmap "${work}/rb.c.ss.json" '{v:.comm}')" = "${pre_comm_h}" ] && \
	   [ "$("${jq_bin}" -r '.comm.running // false' "${work}/rb.c.ss.json")" = "true" ]; then r_comm=1; fi
	fss4_upd_step "comm_readback" "$([ "${r_comm}" = "1" ] && printf 'readback' || printf 'failed')"

	if fss4_upd_m_load "${work}/rb.s.ss.json" && [ "$(hmap "${work}/rb.s.ss.json" '{v:.service}')" = "${pre_service_h}" ] && \
	   [ "$(hmap "${work}/rb.s.ss.json" '{v:(.processes // [])}')" = "${pre_procs_h}" ]; then r_svc=1; fi
	fss4_upd_step "service_readback" "$([ "${r_svc}" = "1" ] && printf 'readback' || printf 'failed')"

	cur_h="$(fss4_exec_current_store_hash 2>/dev/null)" || cur_h=""
	[ "${cur_h}" = "${saved_hash}" ] && store_ok=1

	if [ "${r_files}" != "1" ] || [ "${r_reg}" != "1" ] || [ "${r_ver}" != "1" ] || [ "${r_comm}" != "1" ] || [ "${r_svc}" != "1" ] || [ "${store_ok}" != "1" ] || [ "${FSS4_UPD_SS_CAS_FAILED}" = "1" ]; then
		# Roll back only metadata repair (registration + version) with compensation savedRevision; files/service untouched.
		fss4_upd_step "repair_rollback" "intent"
		local rb_meta_ok=1 rb_store_ok=1 comp_saved comp_h_pre
		fss4_upd_m_load "${work}/urb.cur.json" || rb_meta_ok=0
		if [ "${rb_meta_ok}" = "1" ]; then
			"${jq_bin}" -cn --slurpfile m "${work}/urb.cur.json" --slurpfile pre "${work}/rp_pre_ss.json" \
				'($m[0]) | .registration = $pre[0].registration | .registrationFailed = ($pre[0].registrationFailed // false)' \
				> "${work}/urb.next.json" 2>/dev/null || rb_meta_ok=0
		fi
		if [ "${rb_meta_ok}" = "1" ]; then fss4_upd_m_save "${work}/urb.next.json" || rb_meta_ok=0; fi

		comp_h_pre="$(fss4_exec_current_store_hash 2>/dev/null)" || rb_store_ok=0
		local comp_sv_now
		comp_sv_now="$("${jq_bin}" -r '.savedRevision' "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)"
		fss4_update_is_uint "${comp_sv_now}" || comp_sv_now="${old_saved}"
		comp_saved=$((comp_sv_now + 1))
		if [ "${rb_store_ok}" = "1" ]; then
			"${jq_bin}" -cn --slurpfile pre "${work}/pre_store_full.json" --argjson ns "${comp_saved}" \
				'$pre[0] | .savedRevision = $ns | .epoch.savedRevision = $ns' > "${work}/urb_store.json" 2>/dev/null || rb_store_ok=0
			fss4_exec_store_write_doc "${comp_h_pre}" "${work}/urb_store.json" || rb_store_ok=0
		fi

		local rb_r_reg=0 rb_r_st=0 rb_s=0 rb_l="${old_loaded}" rb_rn="${old_run}" rb_b="${FSS4_UPD_BOOT}" rb_w="${FSS4_UPD_WAN}"
		if fss4_upd_m_load "${work}/urb.rb.ss.json" && "${jq_bin}" -e --slurpfile pre "${work}/rp_pre_ss.json" \
			'.registration == $pre[0].registration' "${work}/urb.rb.ss.json" >/dev/null 2>&1; then rb_r_reg=1; fi
		if fss4_txn_load_evidence "${work}/urb.final_ev" >/dev/null 2>&1 && \
		   "${jq_bin}" -e --slurpfile pre "${work}/pre_store_full.json" --argjson ns "${comp_saved}" \
			'.kv == $pre[0].kv and .loadedKv == $pre[0].loadedKv and (.loadedRevision == $pre[0].loadedRevision) and .savedRevision == $ns' \
			"${FSS4_MOCK_STORE_FILE}" >/dev/null 2>&1; then
			rb_r_st=1
			rb_s="$("${jq_bin}" -r '.savedRevision' "${work}/urb.final_ev/evidence.json")"
			rb_l="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/urb.final_ev/evidence.json")"
			rb_rn="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/urb.final_ev/evidence.json")"
			rb_b="$("${jq_bin}" -r '.epoch.bootId' "${work}/urb.final_ev/evidence.json")"
			rb_w="$("${jq_bin}" -r '.epoch.wanEpoch' "${work}/urb.final_ev/evidence.json")"
		fi
		if [ "${rb_meta_ok}" = "1" ] && [ "${rb_store_ok}" = "1" ] && [ "${rb_r_reg}" = "1" ] && [ "${rb_r_st}" = "1" ] && [ "${FSS4_UPD_SS_CAS_FAILED}" != "1" ]; then
			fss4_upd_journal_patch '.phase = "repair_rolled_back" | .rollbackVerified = true' >/dev/null 2>&1 || true
			fss4_upd_step "repair_rollback" "compensated"
			local rb_dg
			rb_dg="$(fss4_txn_guard_report_state "${FSS4_TXN_ROOT}" 2>/dev/null || printf 'restored')"
			[ "${rb_dg}" = "unchanged" ] && rb_dg="restored"
			fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "old_running" "${rb_s}" "${rb_l}" "${rb_rn}" \
				'{"config":"restored","files":"unchanged","registration":"restored","version":"restored","comm":"unchanged","service":"unchanged"}' \
				"${rb_dg}" "restored" "preview" "REPAIR_ROLLBACK_VERIFIED" "registration" "${rb_b}" "${rb_w}"
			return $?
		fi
		fss4_upd_emit_protected "REPAIR_ROLLBACK_UNVERIFIED" "registration" "failed" \
			'{"config":"unknown","files":"unknown","registration":"unknown","version":"unknown","comm":"unknown","service":"unknown"}' "reconcile"
		return $?
	fi

	# Verified repair: clear matching REGISTRATION_UNRECOVERED guard if present, state saved_only (metadata verified; service not restarted).
	local fin_guard="unchanged"
	if [ -f "${FSS4_TXN_ROOT}/guard.json" ] && [ ! -L "${FSS4_TXN_ROOT}/guard.json" ] && \
	   "${jq_bin}" -e --arg orid "${orig_for_id}" 'type == "object" and .requestId == $orid and (.reason // "") == "REGISTRATION_UNRECOVERED"' "${FSS4_TXN_ROOT}/guard.json" >/dev/null 2>&1; then
		if rm -f "${FSS4_TXN_ROOT}/guard.json" 2>/dev/null && sync "${FSS4_TXN_ROOT}" >/dev/null 2>&1; then
			fin_guard="restored"
		else
			fin_guard="active"
		fi
	fi
	fss4_upd_journal_patch '.phase = "completed" | .repairVerified = true' >/dev/null 2>&1 || true
	local f_sv f_lv f_rn f_boot f_wan
	if fss4_txn_load_evidence "${work}/rep_final_ev" >/dev/null 2>&1; then
		f_sv="$("${jq_bin}" -r '.savedRevision' "${work}/rep_final_ev/evidence.json")"
		f_lv="$("${jq_bin}" -r '.loadedRevision | tostring' "${work}/rep_final_ev/evidence.json")"
		f_rn="$("${jq_bin}" -r '.epoch.runEpoch' "${work}/rep_final_ev/evidence.json")"
		f_boot="$("${jq_bin}" -r '.epoch.bootId' "${work}/rep_final_ev/evidence.json")"
		f_wan="$("${jq_bin}" -r '.epoch.wanEpoch' "${work}/rep_final_ev/evidence.json")"
	else
		f_sv="${new_saved}"; f_lv="${old_loaded}"; f_rn="${old_run}"; f_boot="${FSS4_UPD_BOOT}"; f_wan="${FSS4_UPD_WAN}"
	fi
	fss4_upd_receipt "${FSS4_UPD_OUT}/receipt.json" "saved_only" "${f_sv}" "${f_lv}" "${f_rn}" \
		'{"config":"unchanged","files":"verified","registration":"verified","version":"verified","comm":"verified","service":"unchanged"}' \
		"${fin_guard}" "not_required" "none" "" "" "${f_boot}" "${f_wan}"
	return $?
)

fss4_update_repair_exec() (
	umask 077
	local inner_rc=0
	local jq_bin="${FSS4_TXN_JQ:-$(fss4_pick_jq 2>/dev/null)}" sha_bin="${FSS4_TXN_SHA:-$(fss4_pick_sha256 2>/dev/null)}"
	FSS4_UPD_JQ="${jq_bin}"; FSS4_UPD_SHA="${sha_bin}"; FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}" FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	export FSS4_TXN_JQ FSS4_TXN_SHA
	fss4_update_repair_exec_inner "$@" || inner_rc=$?
	fss4_update_write_exec_evidence "$6" "$2" "$5" "$3" || true
	return "${inner_rc}"
)

# Register update.package, update.core and update.registrationRepair through router registry.
fss4_update_register_scopes() {
	local script_abs="${1:-}" exec_sh="${2:-}"
	if [ -z "${script_abs}" ]; then
		case "${FSS4_UPD_SCRIPT_DIR}" in
		/*) script_abs="${FSS4_UPD_SCRIPT_DIR}/ss_fss4_update.sh" ;;
		*) return 1 ;;
		esac
	fi
	if ! fss4_has_fn fss4_exec_register; then
		local cand
		for cand in "${exec_sh}" "${FSS4_EXEC_SH:-}" "${FSS4_UPD_SCRIPT_DIR}/ss_fss4_exec.sh" "fancyss/scripts/ss_fss4_exec.sh"; do
			if [ -n "${cand}" ] && [ -f "${cand}" ]; then . "${cand}"; break; fi
		done
	fi
	fss4_has_fn fss4_exec_register || return 1
	fss4_exec_register "update.package" "${script_abs}" "fss4_update_exec" "fss4_update_preview" "fss4_update_precheck" || return 1
	fss4_exec_register "update.core" "${script_abs}" "fss4_update_exec" "fss4_update_preview" "fss4_update_precheck" || return 1
	fss4_exec_register "update.registrationRepair" "${script_abs}" "fss4_update_repair_exec" "fss4_update_repair_preview" "fss4_update_repair_precheck" || return 1
	return 0
}

if [ "${0##*/}" = "ss_fss4_update.sh" ]; then
	case "${1:-}" in
	register)
		shift
		if fss4_update_register_scopes "${1:-}" "${2:-}"; then
			printf '{"ok":true}\n'
			exit 0
		fi
		printf '{"ok":false,"code":"SCOPE_DENIED"}\n'
		exit 1
		;;
	*)
		printf 'usage: sh %s register [abs_script_path] [abs_exec_router_sh]\n' "${0}" >&2
		exit 2
		;;
	esac
fi
