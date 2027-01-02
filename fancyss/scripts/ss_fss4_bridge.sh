#!/bin/sh

# Fancyss Horizon 4.0 controlled internal router transport bridge and real
# dns.plan -> ss_basic_dns_plan transaction executor (Wave 2A, Issue #82 / #107),
# plus guard/blocker reconciliation (change.reconcile) and allowlisted failover
# settings save (failover.save).
#
# Modes:
#   HTTP /_api/ (Koolshare httpdb, zero fields pre-write):
#     ss_fss4_bridge.sh <http_id> probe
#     ss_fss4_bridge.sh <http_id> query <requestId>
#     ss_fss4_bridge.sh <http_id> install-query <taskId>
#     ss_fss4_bridge.sh <http_id> runtime-read|router-control|connectivity-probe
#     ss_fss4_bridge.sh <http_id> dig-sample <preset> <A|AAAA>
#   WS stdin RPC (via fancyss/ss/websocket, bounded single-line JSON frame):
#     ss_fss4_bridge.sh rpc change.preview|change.confirm|change.query|dns.sample|change.reconcile|failover.save
#   CLI (raw compact JSON on stdout):
#     ss_fss4_bridge.sh probe
#     ss_fss4_bridge.sh query <requestId>
#
# Strict invariants:
# - Sources common helpers and read-only observers, never mock executors.
# - Never invokes legacy dummy script, never writes /tmp/upload/, never puts
#   business payloads or session tokens in argv, params, jq --arg, or logs.
# - Controlled write surfaces: change.preview/confirm strictly enforce
#   dns.plan -> ss_basic_dns_plan (transport.probe keeps allowedScopes=["dns.plan"]);
#   change.reconcile verifies live 3-stage DNS before clearing guard/blockers;
#   failover.save atomically writes only allowlisted failover DBus keys with
#   schema isolation, recovery snapshot, exact readback, and reverse compensation.
# - BusyBox ash / dash / POSIX sh compatible.

if [ "${FSS4_SKIP_BASE_SH:-0}" != "1" ]; then
	if [ -n "${FSS4_BASE_SH:-}" ] && [ -f "${FSS4_BASE_SH}" ]; then
		. "${FSS4_BASE_SH}"
	elif [ -f "/koolshare/scripts/base.sh" ]; then
		. "/koolshare/scripts/base.sh"
	fi
fi

FSS4_BR_SCRIPT_DIR=""
case "$0" in
	*/*) FSS4_BR_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_br_common in "${FSS4_COMMON_SH:-}" \
		"${FSS4_BR_SCRIPT_DIR:+${FSS4_BR_SCRIPT_DIR}/ss_fss4_common.sh}" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_br_common}" ] && [ -f "${fss4_br_common}" ] && [ "${fss4_br_common##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_br_common}"
			break
		fi
	done
	unset fss4_br_common
fi

FSS4_BR_TTL_SEC=300
FSS4_BR_MAX_FRAME_BYTES=65536
FSS4_BR_DEFAULT_MIN_FREE_BYTES=524288
FSS4_BR_RPC_BEGIN="__FSS4_RPC_BEGIN__"
FSS4_BR_RPC_END="__FSS4_RPC_END__"

FSS4_BR_EPOCH_VALID_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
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

FSS4_BR_PREVIEW_VALIDATE_JQ='
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def valid_change_item:
	if type != "object" then false
	else
		((keys | sort) == (["after","before","field"] | sort)) and
		(.field | type == "string") and
		(.before | type == "string") and
		(.after | type == "string")
	end;
def fault($code; $p; $retry):
	{code:$code, path:$p, retry:$retry, writes:0, requestId:null, expected:null, observed:null};

if $dupKeys then fault("INVALID_REQUEST"; "request"; "preview")
elif (length != 1 or (.[0] | type) != "object") then fault("INVALID_REQUEST"; "request"; "preview")
else
	(.[0]) as $r
	| if (($r | keys | sort) != ["data","kind","method","v"]) then fault("INVALID_REQUEST"; "request"; "preview")
	elif (($r.v | is_uint) | not) or ($r.v != 1) then fault("INVALID_REQUEST"; "v"; "preview")
	elif ($r.method != "change.preview") then fault("INVALID_REQUEST"; "method"; "preview")
	elif ($r.kind != "request") then fault("INVALID_REQUEST"; "kind"; "preview")
	elif (($r.data | type) != "object") then fault("INVALID_REQUEST"; "data"; "preview")
	else
		($r.data) as $d
		| if (($d | keys | sort) != ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"]) then fault("INVALID_REQUEST"; "data"; "preview")
		elif (($d.baseRevision | is_uint) | not) then fault("INVALID_REQUEST"; "baseRevision"; "preview")
		elif (($d.epoch | valid_epoch) | not) then fault("INVALID_REQUEST"; "epoch"; "preview")
		elif ($d.op != "save" and $d.op != "apply") then fault("INVALID_REQUEST"; "op"; "preview")
		elif ($d.inputHandle != null) then fault("INVALID_REQUEST"; "inputHandle"; "preview")
		elif (($d.grantId != null) and (($d.grantId | is_id) | not)) then fault("INVALID_REQUEST"; "grantId"; "preview")
		elif (($d.scope | type) != "array") or ([ $d.scope[]? | type == "string" ] | all(. == true) | not) then fault("INVALID_REQUEST"; "scope"; "preview")
		elif ($d.scope != ["dns.plan"] and $d.scope != ["node.ipv4Only"]) then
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
				([ range(0; ($d.changes | length)) as $i | select($d.changes[$i].field == "ss_basic_node_ipv4_only" or $d.changes[$i].field == "node.ipv4Only") | $i ][0]) as $v4Field
				| ([ range(0; ($d.changes | length)) as $i | select($d.changes[$i].field != "ss_basic_dns_plan") | $i ][0]) as $badField
				| if $v4Field != null then fault("REPLAN"; "changes.\($v4Field).field"; "preview")
				elif ($d.scope != ["dns.plan"]) then fault("SCOPE_DENIED"; "scope.0"; "preview")
				elif $badField != null then fault("SCOPE_DENIED"; "changes.\($badField).field"; "preview")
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
						inputHandle: null,
						grantId: $d.grantId
					}}
				end
			end
		end
	end
end
'

FSS4_BR_RECEIPT_VALID_JQ='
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

FSS4_BR_RUNTIME_VALID_JQ='
(type == "object") and .schema == 1 and .kind == "fss4-real-dns-runtime" and .source == "real_dns_executor"
and ((.dnsPlan == "1") or (.dnsPlan == "2"))
and ((.daemon == "chinadns-ng") or (.daemon == "smartdns"))
and (.listenPort == 53 or .listenPort == 7913)
and (.dnsPlan != "2" or .daemon == "smartdns")
and (.udp == "verified") and (.tcp == "verified") and (.query == "verified")
and (.udpVerified == true) and (.tcpVerified == true) and (.queryVerified == true) and (.verified == true)
and (.savedRevision == .loadedRevision)
and ([.loadedRevision,.runEpoch,.wanEpoch] | all(type == "number" and . >= 0 and . <= 9007199254740991 and floor == .))
and (.bootId | type == "string")
and (.lastRequestId | type == "string") and ((.lastRequestId | length) >= 1)
'

FSS4_BR_RECONCILE_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def is_reason: (type == "string") and (length >= 1) and (length <= 128) and ((gsub("[A-Za-z0-9._: -]"; "") | length) == 0) and ((gsub(" "; "") | length) >= 1);
def fault($code; $p; $retry; $rid):
	{code:$code, path:$p, retry:$retry, writes:0, requestId:$rid, expected:null, observed:null};

if $dupKeys then fault("INVALID_REQUEST"; "request"; "repair"; null)
elif (length != 1 or (.[0] | type) != "object") then fault("INVALID_REQUEST"; "request"; "repair"; null)
else
	(.[0]) as $r
	| if (($r | keys | sort) != ["data","kind","method","v"]) then fault("INVALID_REQUEST"; "request"; "repair"; null)
	elif (($r.v | is_uint) | not) or ($r.v != 1) then fault("INVALID_REQUEST"; "v"; "repair"; null)
	elif ($r.method != "change.reconcile") then fault("INVALID_REQUEST"; "method"; "repair"; null)
	elif ($r.kind != "request") then fault("INVALID_REQUEST"; "kind"; "repair"; null)
	elif (($r.data | type) != "object") then fault("INVALID_REQUEST"; "data"; "repair"; null)
	else
		($r.data) as $d
		| if (($d | keys | sort) != ["reason","requestId"]) then fault("INVALID_REQUEST"; "data"; "repair"; null)
		elif (($d.requestId | is_id) | not) then fault("INVALID_REQUEST"; "requestId"; "repair"; null)
		elif (($d.reason | is_reason) | not) then fault("INVALID_INPUT"; "reason"; "repair"; $d.requestId)
		else {__ok: {requestId: $d.requestId, reason: $d.reason}}
		end
	end
end
'

FSS4_BR_FAILOVER_VALIDATE_JQ='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def is_pos_int($min; $max):
	(type == "string") and test("^[1-9][0-9]*$") and (length <= 9) and ((tonumber) as $n | $n >= $min and $n <= $max);
def is_allowed_fo_key:
	IN(
		"ss_failover_enable","ss_failover_c1","ss_failover_c2","ss_failover_c3",
		"ss_failover_s1","ss_failover_s2_1","ss_failover_s2_2","ss_failover_s3_1","ss_failover_s3_2",
		"ss_failover_s4_1","ss_failover_s4_2","ss_failover_s4_3","ss_failover_s5",
		"ss_basic_interval",
		"fss_node_failover_backup","fss_node_failover_identity",
		"fss_failover_node_identity","ss_failover_node_identity"
	);
def is_schema_allowed_fo_key($sc):
	if $sc == 2 then
		((. == "ss_failover_s4_3" or . == "ss_failover_node_identity") | not)
	else
		((. == "fss_node_failover_backup" or . == "fss_node_failover_identity") | not)
	end;
def valid_fo_val($sc; $k; $v):
	if ($v | type) != "string" then false
	elif ($sc == 2 and $k == "fss_failover_node_identity") then ($v == "")
	elif ($sc == 1 and $k == "ss_failover_node_identity") then ($v == "")
	elif ($k | IN("ss_failover_enable","ss_failover_c1","ss_failover_c2","ss_failover_c3")) then ($v == "0" or $v == "1")
	elif ($k | IN("ss_failover_s1","ss_failover_s2_1","ss_failover_s2_2","ss_failover_s3_1")) then ($v | is_pos_int(1; 60))
	elif ($k == "ss_failover_s3_2") then ($v | is_pos_int(100; 10000))
	elif ($k == "ss_failover_s4_1") then ($v | IN("0","1","2"))
	elif ($k == "ss_failover_s4_2") then ($v | IN("1","2","3"))
	elif ($k == "ss_failover_s5") then ($v | IN("1000","2000","3000","4000"))
	elif ($k == "ss_basic_interval") then ($v | IN("1","2","3","4","5"))
	elif ($k | IN("fss_node_failover_backup","ss_failover_s4_3")) then ($v == "" or (($v | test("^[1-9][0-9]*$")) and (($v | length) <= 9)))
	elif ($k | IN("fss_node_failover_identity","fss_failover_node_identity","ss_failover_node_identity")) then ($v == "" or ($v | is_id))
	else false end;
def fault($code; $p; $retry; $rid):
	{code:$code, path:$p, retry:$retry, writes:0, requestId:$rid, expected:null, observed:null};

if $dupKeys then fault("INVALID_REQUEST"; "request"; "repair"; null)
elif (length != 1 or (.[0] | type) != "object") then fault("INVALID_REQUEST"; "request"; "repair"; null)
else
	(.[0]) as $r
	| if (($r | keys | sort) != ["data","kind","method","v"]) then fault("INVALID_REQUEST"; "request"; "repair"; null)
	elif (($r.v | is_uint) | not) or ($r.v != 1) then fault("INVALID_REQUEST"; "v"; "repair"; null)
	elif ($r.method != "failover.save") then fault("INVALID_REQUEST"; "method"; "repair"; null)
	elif ($r.kind != "request") then fault("INVALID_REQUEST"; "kind"; "repair"; null)
	elif (($r.data | type) != "object") then fault("INVALID_REQUEST"; "data"; "repair"; null)
	else
		($r.data) as $d
		| if (($d | keys | sort) != ["backupUid","fields","requestId","schema"]) then fault("INVALID_REQUEST"; "data"; "repair"; null)
		elif (($d.requestId | is_id) | not) then fault("INVALID_REQUEST"; "requestId"; "repair"; null)
		elif (($d.schema | type) != "number") or ($d.schema != 1 and $d.schema != 2) then fault("INVALID_INPUT"; "schema"; "repair"; $d.requestId)
		elif ($d.backupUid != null and (($d.backupUid | is_id) | not)) then fault("INVALID_INPUT"; "backupUid"; "repair"; $d.requestId)
		elif (($d.fields | type) != "object") or (($d.fields | length) < 1) or (($d.fields | length) > 18) then fault("INVALID_INPUT"; "fields"; "repair"; $d.requestId)
		else
			($d.fields | keys | sort) as $ks
			| ([ $ks[] | select((is_allowed_fo_key | not) or (is_schema_allowed_fo_key($d.schema) | not)) ][0]) as $badKey
			| if $badKey != null then fault("SCOPE_DENIED"; "fields.\($badKey)"; "repair"; $d.requestId)
			else
				([ $ks[] | select(. as $k | valid_fo_val($d.schema; $k; $d.fields[$k]) | not) ][0]) as $badValKey
				| if $badValKey != null then fault("INVALID_INPUT"; "fields.\($badValKey)"; "repair"; $d.requestId)
				else
					(if $d.schema == 2 then "fss_node_failover_backup" else "ss_failover_s4_3" end) as $bkKey
					| (if $d.schema == 2 then "fss_node_failover_identity" else "fss_failover_node_identity" end) as $idKey
					| if ($d.fields | has($bkKey)) and ($d.fields[$bkKey] == "") then
						if $d.backupUid != null then fault("INVALID_INPUT"; "backupUid"; "repair"; $d.requestId)
						elif ($d.fields | has($idKey)) and ($d.fields[$idKey] != "") then fault("INVALID_INPUT"; "fields.\($idKey)"; "repair"; $d.requestId)
						else {__ok: {requestId: $d.requestId, schema: $d.schema, backupUid: $d.backupUid, fields: $d.fields, keys: $ks}}
						end
					  elif ($d.fields | has($bkKey)) and ($d.fields[$bkKey] != "") then
						if $d.backupUid == null then fault("INVALID_INPUT"; "backupUid"; "repair"; $d.requestId)
						elif ($d.fields | has($idKey)) and ($d.fields[$idKey] != $d.backupUid) then fault("INVALID_INPUT"; "fields.\($idKey)"; "repair"; $d.requestId)
						else {__ok: {requestId: $d.requestId, schema: $d.schema, backupUid: $d.backupUid, fields: $d.fields, keys: $ks}}
						end
					  elif ($d.fields | has($idKey)) then
						fault("INVALID_INPUT"; "fields.\($idKey)"; "repair"; $d.requestId)
					  elif ($d.backupUid != null) then
						fault("INVALID_INPUT"; "backupUid"; "repair"; $d.requestId)
					  else
						{__ok: {requestId: $d.requestId, schema: $d.schema, backupUid: $d.backupUid, fields: $d.fields, keys: $ks}}
					  end
				end
			end
		end
	end
end
'

fss4_br_is_uint() {
	case "${1:-}" in
		""|*[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

fss4_br_is_id() {
	case "${1:-}" in
		""|.|..|*[!A-Za-z0-9._:-]*) return 1 ;;
	esac
	[ "${#1}" -ge 1 ] && [ "${#1}" -le 128 ]
}

fss4_br_txn_dir() {
	if [ -n "${FSS4_TXN_DIR:-}" ]; then
		printf '%s\n' "${FSS4_TXN_DIR}"
	elif [ -d "/jffs/.koolshare" ] && [ ! -L "/jffs/.koolshare" ]; then
		printf '/jffs/.koolshare/configs/fancyss/txn-v1\n'
	else
		printf '/koolshare/configs/fancyss/txn-v1\n'
	fi
}

fss4_br_writer_lock() {
	if [ -n "${FSS4_WRITER_LOCK:-}" ]; then
		printf '%s\n' "${FSS4_WRITER_LOCK}"
	elif [ -d "/tmp/var" ] && [ ! -L "/tmp/var" ]; then
		printf '/tmp/var/lock/fss4.writer\n'
	else
		printf '/var/lock/fss4.writer\n'
	fi
}

fss4_br_ssconfig_path() {
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_SSCONFIG_SH:-}" ]; then
		printf '%s\n' "${FSS4_SSCONFIG_SH}"
		return 0
	fi
	printf '/koolshare/ss/ssconfig.sh\n'
}

fss4_br_is_forbidden_path() {
	local u="$1" pub="" udir=""
	[ -n "${u}" ] && [ "${u}" != "/" ] || return 0
	case "${u}" in
		/www|/uploads|/upload|/webs|/tmp/upload|*/www|*/uploads|*/upload|*/webs|*/www/*|*/uploads/*|*/upload/*|*/webs/*|/tmp/upload/*)
			return 0
			;;
	esac
	if [ -n "${FSS4_PUBLIC_UPLOAD:-}" ]; then
		pub="${FSS4_PUBLIC_UPLOAD%/}"
		if [ -n "${pub}" ]; then
			[ "${u}" = "${pub}" ] && return 0
			case "${u}/" in "${pub}/"*) return 0 ;; esac
		fi
	fi
	if [ -n "${UPLOAD_DIR:-}" ]; then
		udir="${UPLOAD_DIR%/}"
		if [ -n "${udir}" ]; then
			[ "${u}" = "${udir}" ] && return 0
			case "${u}/" in "${udir}/"*) return 0 ;; esac
		fi
	fi
	return 1
}

# Resolve trusted top-level firmware mount symlinks (/koolshare -> /jffs/.koolshare,
# /var -> /tmp/var, /var/lock -> /tmp/var/lock or /run/lock; plus KSROOT/FSS4_VAR_PREFIX
# in FSS4_TEST_MODE=1), then verify ZERO symlinks exist in the managed subtree and that
# both raw and canonical paths stay strictly outside public upload/web directories.
fss4_br_resolve_safe_path() {
	local d="$1" u="" tp="" real_tp="" rel="" cur="" rest="" seg=""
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
	if fss4_br_is_forbidden_path "${u}"; then return 1; fi

	local t1="/var/lock" t2="/var" t3="/koolshare" t4="" t5=""
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		case "${KSROOT:-}" in /*) t4="${KSROOT%/}" ;; esac
		case "${FSS4_VAR_PREFIX:-}" in /*) t5="${FSS4_VAR_PREFIX%/}" ;; esac
	fi

	for tp in "${t4}" "${t5}" "${t1}" "${t2}" "${t3}"; do
		[ -n "${tp}" ] && [ "${tp}" != "/" ] || continue
		case "${u}" in
			"${tp}")
				return 1
				;;
			"${tp}/"*)
				rel="${u#${tp}/}"
				[ -d "${tp}" ] || return 1
				real_tp="$(cd "${tp}" 2>/dev/null && pwd -P)" || return 1
				[ -n "${real_tp}" ] && [ "${real_tp}" != "/" ] || return 1
				if fss4_br_is_forbidden_path "${real_tp}"; then return 1; fi
				cur="${real_tp}"
				rest="${rel}"
				while [ -n "${rest}" ]; do
					case "${rest}" in
						*/*) seg="${rest%%/*}"; rest="${rest#*/}" ;;
						*) seg="${rest}"; rest="" ;;
					esac
					[ -n "${seg}" ] || continue
					if [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then return 1; fi
					cur="${cur}/${seg}"
					if [ -L "${cur}" ]; then return 1; fi
				done
				if fss4_br_is_forbidden_path "${cur}"; then return 1; fi
				printf '%s\n' "${cur}"
				return 0
				;;
		esac
	done

	if fss4_path_has_symlink "${u}"; then return 1; fi
	printf '%s\n' "${u}"
	return 0
}

fss4_br_static_fault() {
	local method="$1" code="$2" path="$3" retry="$4"
	printf '{"v":1,"method":"%s","kind":"error","data":{"code":"%s","path":"%s","retry":"%s","writes":0,"requestId":null,"expected":null,"observed":null}}\n' \
		"${method}" "${code}" "${path}" "${retry}"
}

fss4_br_emit_fault() {
	local method="$1" code="$2" path="$3" retry="$4" writes="$5" rid="$6" exp="$7" obs="$8" jq_bin="${FSS4_BR_JQ:-}"
	if [ -z "${jq_bin}" ] || [ ! -x "${jq_bin}" ]; then
		fss4_br_static_fault "${method}" "${code}" "${path}" "${retry}"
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
	' 2>/dev/null || fss4_br_static_fault "${method}" "${code}" "${path}" "${retry}"
}

fss4_br_emit_probe_durability_fault() {
	local path="$1"
	fss4_br_emit_fault "transport.probe" "DURABILITY_UNAVAILABLE" "${path}" "repair" "0" "" "" ""
}

fss4_br_emit_fault_file() {
	local method="$1" fault_file="$2"
	"${FSS4_BR_JQ}" -cn --arg m "${method}" --slurpfile f "${fault_file}" '
		($f[0]) as $e
		| { v: 1, method: $m, kind: "error",
		    data: { code: $e.code, path: $e.path, retry: $e.retry, writes: $e.writes,
		            requestId: $e.requestId, expected: $e.expected, observed: $e.observed } }
	' 2>/dev/null
}

fss4_br_emit_receipt_file() {
	local method="$1" rec_file="$2"
	"${FSS4_BR_JQ}" -cn --arg m "${method}" --slurpfile r "${rec_file}" \
		'{v:1, method:$m, kind:"response", data:$r[0]}' 2>/dev/null
}

fss4_br_sync_path() {
	local target="$1" err=""
	if sync "${target}" >/dev/null 2>&1; then
		return 0
	fi
	err="$(sync "${target}" 2>&1 || true)"
	case "${err}" in
		*[Uu]sage*|*unrecognized*|*invalid\ option*)
			sync >/dev/null 2>&1
			return $?
			;;
	esac
	return 1
}

fss4_br_atomic_copy_json() {
	local target="$1" src="$2" dir="" tmp=""
	dir="${target%/*}"
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	[ ! -d "${target}" ] && [ ! -L "${target}" ] || return 1
	tmp="$(fss4_mktemp_file "${dir}" ".tmp")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! "${FSS4_BR_JQ}" -c '.' "${src}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! fss4_br_sync_path "${tmp}"; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if ! mv -f "${tmp}" "${target}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	[ -f "${target}" ] && [ ! -L "${target}" ] || return 1
	if ! fss4_br_sync_path "${dir}"; then
		return 1
	fi
	return 0
}

fss4_br_id_key() {
	printf '%s' "$1" | fss4_sha256_stdin "${FSS4_BR_SHA}"
}

fss4_br_boot_id() {
	local b=""
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_BOOT_ID:-}" ]; then
		b="${FSS4_BOOT_ID}"
	elif [ -r "/proc/sys/kernel/random/boot_id" ]; then
		IFS= read -r b < "/proc/sys/kernel/random/boot_id" || b=""
	fi
	b="$(printf '%s' "${b}" | tr -dc 'A-Za-z0-9._:-')"
	[ -n "${b}" ] || b="boot-unknown"
	printf '%s\n' "${b}"
}

fss4_br_now_epoch() {
	if [ "${FSS4_CLOCK_TRUSTED:-1}" = "0" ]; then
		printf '\n'
		return 1
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_NOW_EPOCH:-}" ]; then
		fss4_br_is_uint "${FSS4_NOW_EPOCH}" || { printf '\n'; return 1; }
		printf '%s\n' "${FSS4_NOW_EPOCH}"
		return 0
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_PREVIEW_NOW_EPOCH:-}" ]; then
		fss4_br_is_uint "${FSS4_PREVIEW_NOW_EPOCH}" || { printf '\n'; return 1; }
		printf '%s\n' "${FSS4_PREVIEW_NOW_EPOCH}"
		return 0
	fi
	local now=""
	now="$(date +%s 2>/dev/null || true)"
	fss4_br_is_uint "${now}" || { printf '\n'; return 1; }
	printf '%s\n' "${now}"
	return 0
}

fss4_br_epoch_plus_300_iso() {
	local epoch="$1"
	fss4_br_is_uint "${epoch}" || return 1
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

fss4_br_get_operator() {
	local f="${FSS4_OPERATOR_FILE:-}" op="" mode="" line=""
	if [ -n "${f}" ]; then
		[ -f "${f}" ] && [ ! -L "${f}" ] || return 1
		mode="$(fss4_stat_mode "${f}")" || return 1
		case "${mode}" in
			600|400|200|100) ;;
			*) return 1 ;;
		esac
		op="$("${FSS4_BR_JQ}" -er 'if (type == "object") and ((keys | sort) == ["operatorId"]) then .operatorId else empty end' "${f}" 2>/dev/null || true)"
		if [ -z "${op}" ]; then
			IFS= read -r line < "${f}" || return 1
			op="${line}"
		fi
	elif [ "${FSS4_OPERATOR_ID+x}" = "x" ]; then
		op="${FSS4_OPERATOR_ID}"
	else
		op="router-admin"
	fi
	fss4_br_is_id "${op}" || return 1
	printf '%s\n' "${op}"
}

fss4_br_check_dir_path() {
	local d="$1" create="${2:-1}" u="" mode=""
	u="$(fss4_br_resolve_safe_path "${d}" 2>/dev/null)" || return 1
	if fss4_path_has_symlink "${u}"; then return 1; fi
	if fss4_br_is_forbidden_path "${u}"; then return 1; fi
	if [ "${create}" = "0" ]; then
		[ -d "${u}" ] || return 1
		mode="$(fss4_stat_mode "${u}")" || return 1
		[ "${mode}" = "700" ] || return 1
		return 0
	fi
	if [ -e "${u}" ]; then
		[ -d "${u}" ] || return 1
		mode="$(fss4_stat_mode "${u}")" || return 1
		[ "${mode}" = "700" ] || return 1
		return 0
	fi
	mkdir -p "${u}" 2>/dev/null || return 1
	chmod 700 "${u}" 2>/dev/null || return 1
	mode="$(fss4_stat_mode "${u}")" || return 1
	[ "${mode}" = "700" ]
}

fss4_br_init_dirs() {
	local d="$1" sub="" p="" mode=""
	for sub in plans plans-used requests tasks recovery sessions; do
		p="${d}/${sub}"
		if [ -L "${p}" ] || [ -f "${p}" ]; then return 1; fi
		if [ -e "${p}" ]; then
			[ -d "${p}" ] || return 1
			mode="$(fss4_stat_mode "${p}")" || return 1
			[ "${mode}" = "700" ] || return 1
		else
			mkdir "${p}" 2>/dev/null || return 1
			chmod 700 "${p}" 2>/dev/null || return 1
			mode="$(fss4_stat_mode "${p}")" || return 1
			[ "${mode}" = "700" ] || return 1
		fi
	done
	return 0
}

fss4_br_check_free_space() {
	local target_dir="$1" min_free="${FSS4_MIN_FREE_BYTES:-${FSS4_BR_DEFAULT_MIN_FREE_BYTES}}" avail=""
	fss4_br_is_uint "${min_free}" || min_free="${FSS4_BR_DEFAULT_MIN_FREE_BYTES}"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_FREE_BYTES:-}" ]; then
		fss4_br_is_uint "${FSS4_FREE_BYTES}" || return 1
		[ "${FSS4_FREE_BYTES}" -ge "${min_free}" ]
		return $?
	fi
	local check_dir="${target_dir}"
	while [ -n "${check_dir}" ] && [ ! -d "${check_dir}" ]; do
		check_dir="${check_dir%/*}"
		[ -n "${check_dir}" ] || check_dir="/"
	done
	[ -d "${check_dir}" ] || return 1
	avail="$(df -Pk "${check_dir}" 2>/dev/null | awk 'NR>1 && NF>=4 { a = $(NF-2) } END { if (a ~ /^[0-9]+$/) printf "%.0f\n", a * 1024 }')"
	fss4_br_is_uint "${avail}" || return 1
	[ "${avail}" -ge "${min_free}" ]
}

fss4_br_legacy_lock_list() {
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_LEGACY_LOCK_FILES+x}" = "x" ]; then
		printf '%s\n' "${FSS4_LEGACY_LOCK_FILES}"
	else
		local ldir=""
		if [ -n "${FSS4_LEGACY_LOCK_DIR:-}" ]; then
			ldir="${FSS4_LEGACY_LOCK_DIR}"
		elif [ -d "/tmp/var/lock" ] && [ ! -L "/tmp/var/lock" ]; then
			ldir="/tmp/var/lock"
		else
			ldir="/var/lock"
		fi
		ldir="${ldir%/}"
		printf '%s/fancyss.lock %s/koolss.lock %s/node_subscribe.lock\n' "${ldir}" "${ldir}" "${ldir}"
	fi
}

# Non-destructive shared flock -s -n probe on legacy lock files (opens read-only, never creates missing files).
fss4_br_legacy_busy() {
	local lf="" resolved_lf="" list="" flock_bin="${FSS4_BR_FLOCK:-}"
	[ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_UNMANAGED_WRITER:-0}" = "1" ] && return 0
	[ -n "${flock_bin}" ] && [ -x "${flock_bin}" ] || return 1
	list="$(fss4_br_legacy_lock_list)"
	set -f
	for lf in ${list}; do
		set +f
		case "${lf}" in /*) ;; *) set -f; continue ;; esac
		resolved_lf="$(fss4_br_resolve_safe_path "${lf}" 2>/dev/null || true)"
		if [ -z "${resolved_lf}" ] || [ ! -f "${resolved_lf}" ] || [ -L "${resolved_lf}" ]; then
			set -f
			continue
		fi
		if ! (
			if ! exec 8<"${resolved_lf}" 2>/dev/null; then
				[ ! -f "${resolved_lf}" ] && exit 0
				exit 1
			fi
			"${flock_bin}" -s -n 8 >/dev/null 2>&1 || exit 1
			"${flock_bin}" -u 8 >/dev/null 2>&1 || true
			exit 0
		); then
			return 0
		fi
		set -f
	done
	set +f
	return 1
}

fss4_br_probe_lock_free() {
	local lock_file="$1" flock_bin="${FSS4_BR_FLOCK:-}"
	[ -f "${lock_file}" ] && [ ! -L "${lock_file}" ] || return 0
	[ -n "${flock_bin}" ] && [ -x "${flock_bin}" ] || return 0
	(
		if ! exec 8<"${lock_file}" 2>/dev/null; then
			[ ! -f "${lock_file}" ] && exit 0
			exit 1
		fi
		"${flock_bin}" -s -n 8 >/dev/null 2>&1 || exit 1
		"${flock_bin}" -u 8 >/dev/null 2>&1 || true
		exit 0
	)
}

fss4_br_ws_available() {
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ "${FSS4_WS_AVAILABLE+x}" = "x" ]; then
		case "${FSS4_WS_AVAILABLE}" in
			1|true|yes) return 0 ;;
			*) return 1 ;;
		esac
	fi
	if fss4_which pidof >/dev/null 2>&1; then
		pidof websocketd >/dev/null 2>&1 && return 0
		return 1
	fi
	( ps w 2>/dev/null || ps 2>/dev/null ) | grep -E '(^|[ /])websocketd([ ]|$)' | grep -v grep >/dev/null 2>&1
}

fss4_br_dbus_get() {
	local key="$1"
	dbus get "${key}" 2>/dev/null | sed -n '1p' | tr -d '\r'
}

fss4_br_dbus_key_exists() {
	local key="$1"
	dbus list "${key}" 2>/dev/null | tr -d '\r' | awk -v k="${key}=" 'index($0, k) == 1 { found = 1; exit 0 } END { exit (found ? 0 : 1) }'
}

fss4_br_dbus_set_dns_plan() {
	local val="$1" rb=""
	case "${val}" in
		1|2) ;;
		*) return 1 ;;
	esac
	dbus set ss_basic_dns_plan="${val}" >/dev/null 2>&1 || return 1
	rb="$(fss4_br_dbus_get ss_basic_dns_plan)"
	[ "${rb}" = "${val}" ]
}

fss4_br_guard_state() {
	[ ! -e "$1/workspace.active" ] && [ ! -L "$1/workspace.active" ] || { echo unknown; return 0; }
	[ ! -e "$1/restore.active" ] && [ ! -L "$1/restore.active" ] || { echo unknown; return 0; }
	[ ! -e "$1/core-update.active" ] && [ ! -L "$1/core-update.active" ] || { echo unknown; return 0; }
	[ ! -e "$1/rule-update.active" ] && [ ! -L "$1/rule-update.active" ] || { echo unknown; return 0; }
	[ ! -e "$1/retarget.active" ] && [ ! -L "$1/retarget.active" ] || { echo unknown; return 0; }
	local txn="$1" st=""
	if [ ! -e "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ]; then
		printf 'unchanged\n'
		return 0
	fi
	if [ -f "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ]; then
		st="$("${FSS4_BR_JQ}" -r 'if type == "object" then (.state // "") else "" end' "${txn}/guard.json" 2>/dev/null || true)"
		case "${st}" in
			active|unknown) printf '%s\n' "${st}"; return 0 ;;
		esac
	fi
	printf 'unknown\n'
}

fss4_br_guard_blocks() {
	[ ! -e "$1/workspace.active" ] && [ ! -L "$1/workspace.active" ] || return 0
	[ ! -e "$1/restore.active" ] && [ ! -L "$1/restore.active" ] || return 0
	[ ! -e "$1/core-update.active" ] && [ ! -L "$1/core-update.active" ] || return 0
	[ ! -e "$1/rule-update.active" ] && [ ! -L "$1/rule-update.active" ] || return 0
	[ ! -e "$1/retarget.active" ] && [ ! -L "$1/retarget.active" ] || return 0
	local txn="$1"
	[ -e "${txn}/guard.json" ] || [ -L "${txn}/guard.json" ]
}

fss4_br_find_blocker() {
	local txn="$1" ex_rid="$2" tf="" one=""
	for tf in "${txn}"/tasks/*.json; do
		[ -e "${tf}" ] || [ -L "${tf}" ] || continue
		if [ ! -f "${tf}" ] || [ -L "${tf}" ]; then
			printf 'corrupt\n'
			return 0
		fi
		one="$("${FSS4_BR_JQ}" -r --arg ex "${ex_rid}" '
			(.terminal // false) as $term | (.stage // "") as $st | (.receipt.state // "") as $rst |
			((.runStarted // false) | tostring) as $rs |
			select(.requestId != $ex and (($term == true and $st == "reconciled" and ((.reconciledBy // "") | length > 0)) | not) and (
				($rst | IN("unknown","protected")) or
				( (($term != true) or ($st | IN("accepted","saved","loading")) or ($rst | IN("accepted","saved","loading")))
				  and ((($st == "accepted") and ($rs == "false")) | not) )
			)) | .requestId // empty
		' "${tf}" 2>/dev/null)" || { printf 'corrupt\n'; return 0; }
		if [ -n "${one}" ]; then
			printf '%s\n' "${one}"
			return 0
		fi
	done
	if [ -L "${txn}/inflight.json" ]; then
		printf 'inflight\n'
		return 0
	fi
	if [ -f "${txn}/inflight.json" ]; then
		if "${FSS4_BR_JQ}" -e 'type == "object" and (.requestId | type == "string")' "${txn}/inflight.json" >/dev/null 2>&1; then
			rm -f "${txn}/inflight.json" 2>/dev/null || { printf 'inflight\n'; return 0; }
			fss4_br_sync_path "${txn}" || { printf 'inflight\n'; return 0; }
		else
			printf 'inflight\n'
			return 0
		fi
	fi
	return 1
}

fss4_br_set_guard_and_verify() {
	local state="$1" rid="$2" reason="$3" out_flag="$4" txn="${FSS4_BR_TXN_ROOT}"
	local built="${FSS4_BR_WORK}/guard.build.json"
	"${FSS4_BR_JQ}" -cn --arg st "${state}" --arg rid "${rid}" --arg rs "${reason}" \
		'{schema:1, state:$st, requestId:$rid, reason:$rs}' > "${built}" 2>/dev/null || {
		printf 'unknown\n' > "${out_flag}"
		return 0
	}
	if fss4_br_atomic_copy_json "${txn}/guard.json" "${built}" && \
	   [ -f "${txn}/guard.json" ] && [ ! -L "${txn}/guard.json" ] && \
	   "${FSS4_BR_JQ}" -e --arg st "${state}" --arg rid "${rid}" \
		'.state == $st and .requestId == $rid' "${txn}/guard.json" >/dev/null 2>&1; then
		printf '%s\n' "${state}" > "${out_flag}"
	else
		printf 'unknown\n' > "${out_flag}"
	fi
	return 0
}

# Read live router + real-state.json + dns-runtime.json strictly read-only.
# Writes normalized JSON to $1. Returns 1 on unreadable/corrupt DBus or real-state.
fss4_br_read_live_state() {
	local out="$1" txn="${2:-}"
	local live_dns="" live_enable="" live_status="" service_en="false" boot_id="" wan_ep="" run_ep="0"
	local saved_rev="0" loaded_rev="null" loaded_dns="null" res_dig="dns-v1" cap_dig="dns.plan-v1" guard_st="unchanged"
	local ext_drift="false" rt_file="" st_file="" rt_valid_file="${FSS4_BR_WORK}/rt_valid.json"
	local have_rt=0

	if [ -z "${txn}" ]; then
		txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	fi
	[ -n "${txn}" ] || return 1
	rt_file="${txn}/dns-runtime.json"
	st_file="${txn}/real-state.json"

	if ! fss4_which dbus >/dev/null 2>&1 && ! fss4_has_fn dbus; then
		return 1
	fi
	live_dns="$(fss4_br_dbus_get ss_basic_dns_plan)"
	[ -n "${live_dns}" ] || live_dns="1"
	case "${live_dns}" in
		1|2) ;;
		*) return 1 ;;
	esac
	live_enable="$(fss4_br_dbus_get ss_basic_enable)"
	live_status="$(fss4_br_dbus_get ss_basic_status)"
	if [ "${live_enable}" = "1" ] && [ "${live_status}" = "1" ]; then
		service_en="true"
	fi

	boot_id="$(fss4_br_boot_id)"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_WAN_EPOCH:-}" ] && fss4_br_is_uint "${FSS4_WAN_EPOCH}"; then
		wan_ep="${FSS4_WAN_EPOCH}"
	else
		wan_ep="$(fss4_br_dbus_get fss4_wan_epoch)"
		fss4_br_is_uint "${wan_ep}" || wan_ep="0"
	fi

	if [ -d "${txn}" ] && [ ! -L "${txn}" ]; then
		guard_st="$(fss4_br_guard_state "${txn}")"
	fi

	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		[ -n "${FSS4_RESOURCE_DIGEST:-}" ] && res_dig="${FSS4_RESOURCE_DIGEST}"
		[ -n "${FSS4_CAPABILITY_DIGEST:-}" ] && cap_dig="${FSS4_CAPABILITY_DIGEST}"
	fi

	if [ -f "${st_file}" ] && [ ! -L "${st_file}" ]; then
		# Reuse one snapshot across all jq reads even if the writer renames the next state.
		cp "${st_file}" "${FSS4_BR_WORK}/live-state-input.json" || return 1
		st_file="${FSS4_BR_WORK}/live-state-input.json"
		[ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${st_file}" 2>/dev/null || true)" = "false" ] || return 1
		if ! "${FSS4_BR_JQ}" -es '
			select(length == 1) | .[0] |
			type == "object" and .schema == 1 and
			(.savedRevision | type == "number") and
			(.loadedRevision == null or (.loadedRevision | type == "number")) and
			(.bootId | type == "string") and
			(.wanEpoch | type == "number") and
			(.runEpoch | type == "number")
		' "${st_file}" >/dev/null 2>&1; then
			return 1
		fi
		saved_rev="$("${FSS4_BR_JQ}" -r '.savedRevision' "${st_file}")"
		local st_boot="" st_loaded="" st_ldns="" st_obs_dns="" st_run="" st_res="" st_cap=""
		st_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${st_file}")"
		st_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${st_file}")"
		st_ldns="$("${FSS4_BR_JQ}" -r '.loadedDns // ""' "${st_file}")"
		st_obs_dns="$("${FSS4_BR_JQ}" -r '.lastObservedDns // ""' "${st_file}")"
		st_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${st_file}")"
		st_res="$("${FSS4_BR_JQ}" -r '.resourceDigest // ""' "${st_file}")"
		st_cap="$("${FSS4_BR_JQ}" -r '.capabilityDigest // ""' "${st_file}")"
		[ -n "${st_res}" ] && res_dig="${st_res}"
		[ -n "${st_cap}" ] && cap_dig="${st_cap}"
		if [ "${st_boot}" = "${boot_id}" ]; then
			run_ep="${st_run}"
			# A save can advance the saved revision and request ID while the old
			# verified DNS generation remains loaded. A lone file proves neither.
			if [ "${st_loaded}" != "null" ] && [ "${guard_st}" = "unchanged" ] &&
			   [ -f "${rt_file}" ] && [ ! -L "${rt_file}" ] &&
			   cp "${rt_file}" "${FSS4_BR_WORK}/live-runtime-input.json" &&
			   rt_file="${FSS4_BR_WORK}/live-runtime-input.json" &&
			   [ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${rt_file}" 2>/dev/null || true)" = "false" ] &&
			   "${FSS4_BR_JQ}" -esc --slurpfile state "${st_file}" --argjson wan "${wan_ep}" "
				select(length == 1 and (\$state | length) == 1) | .[0] |
				\$state[0] as \$s | select(${FSS4_BR_RUNTIME_VALID_JQ}
					and .bootId == \$s.bootId and .wanEpoch == \$wan and .wanEpoch == \$s.wanEpoch
					and .runEpoch == \$s.runEpoch and .dnsPlan == \$s.loadedDns
					and .loadedRevision == \$s.loadedRevision and .loadedRevision <= \$s.savedRevision
					and (.loadedRevision < \$s.savedRevision or .lastRequestId == \$s.lastRequestId))
			   " "${rt_file}" > "${rt_valid_file}" 2>/dev/null && [ -s "${rt_valid_file}" ]; then
				have_rt=1
				loaded_rev="${st_loaded}"
				loaded_dns="\"${st_ldns}\""
			fi
			if [ -n "${st_obs_dns}" ] && [ "${live_dns}" != "${st_obs_dns}" ]; then
				ext_drift="true"
			fi
			if [ "${st_loaded}" = "${saved_rev}" ] && [ -n "${st_ldns}" ] && [ "${live_dns}" != "${st_ldns}" ]; then
				ext_drift="true"
				loaded_rev="null"
				have_rt=0
			fi
		fi
	else
		local db_rev=""
		db_rev="$(fss4_br_dbus_get fss4_saved_revision)"
		fss4_br_is_uint "${db_rev}" && saved_rev="${db_rev}" || saved_rev="0"
		if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_RUN_EPOCH:-}" ] && fss4_br_is_uint "${FSS4_RUN_EPOCH}"; then
			run_ep="${FSS4_RUN_EPOCH}"
		else
			run_ep="0"
		fi
	fi

	local rt_arg_file="${FSS4_BR_WORK}/rt_or_null.json"
	if [ "${have_rt}" = "1" ]; then
		rt_arg_file="${rt_valid_file}"
	else
		printf 'null\n' > "${rt_arg_file}"
	fi

	"${FSS4_BR_JQ}" -cn \
		--argjson sr "${saved_rev}" \
		--argjson lr "${loaded_rev}" \
		--arg dns "${live_dns}" \
		--argjson ldns "${loaded_dns}" \
		--argjson extDrift "${ext_drift}" \
		--argjson sen "${service_en}" \
		--arg boot "${boot_id}" \
		--argjson wan "${wan_ep}" \
		--argjson run "${run_ep}" \
		--arg rdig "${res_dig}" \
		--arg cdig "${cap_dig}" \
		--arg guard "${guard_st}" \
		--slurpfile rt "${rt_arg_file}" '
		{
			savedRevision: $sr,
			loadedRevision: $lr,
			dnsBefore: $dns,
			loadedDns: $ldns,
			externalDrift: $extDrift,
			serviceEnabled: $sen,
			bootId: $boot,
			wanEpoch: $wan,
			runEpoch: $run,
			resourceDigest: $rdig,
			capabilityDigest: $cdig,
			guardState: $guard,
			snapshotId: ("R" + ($sr | tostring)),
			epoch: {
				bootId: $boot,
				wanEpoch: $wan,
				runEpoch: $run,
				savedRevision: $sr,
				loadedRevision: $lr,
				resourceDigest: $rdig,
				capabilityDigest: $cdig
			},
			runtimeEvidence: $rt[0]
		}
	' > "${out}" 2>/dev/null
}

fss4_br_write_real_state() {
	local txn="$1" sr="$2" lr_json="$3" ldns="$4" boot="$5" wan="$6" run="$7" rdig="$8" cdig="$9" rid="${10:-}" obs_dns="${11:-}"
	local tmp="${FSS4_BR_WORK}/real-state.build.json"
	"${FSS4_BR_JQ}" -cn \
		--argjson sr "${sr}" --argjson lr "${lr_json}" --arg ldns "${ldns}" \
		--arg boot "${boot}" --argjson wan "${wan}" --argjson run "${run}" \
		--arg rdig "${rdig}" --arg cdig "${cdig}" --arg rid "${rid}" --arg obs "${obs_dns}" '
		{
			schema: 1,
			savedRevision: $sr,
			loadedRevision: $lr,
			loadedDns: (if $ldns == "" or $ldns == "null" then null else $ldns end),
			lastObservedDns: (if $obs == "" or $obs == "null" then null else $obs end),
			bootId: $boot,
			wanEpoch: $wan,
			runEpoch: $run,
			resourceDigest: $rdig,
			capabilityDigest: $cdig,
			lastRequestId: (if $rid == "" then null else $rid end)
		}
	' > "${tmp}" 2>/dev/null || return 1
	fss4_br_atomic_copy_json "${txn}/real-state.json" "${tmp}"
}

fss4_br_write_dns_runtime() {
	local txn="$1" plan="$2" daemon="$3" port="$4" sr="$5" lr="$6" run="$7" boot="$8" wan="$9" rid="${10}"
	local rt="${txn}/dns-runtime.json" tmp="${FSS4_BR_WORK}/dns-runtime.build.json"
	[ ! -L "${rt}" ] || return 1
	"${FSS4_BR_JQ}" -cn \
		--arg plan "${plan}" --arg daemon "${daemon}" --argjson port "${port}" \
		--argjson sr "${sr}" --argjson lr "${lr}" --argjson run "${run}" \
		--arg boot "${boot}" --argjson wan "${wan}" --arg rid "${rid}" '
		{
			schema: 1,
			kind: "fss4-real-dns-runtime",
			source: "real_dns_executor",
			dnsPlan: $plan,
			daemon: $daemon,
			listenPort: $port,
			udp: "verified",
			tcp: "verified",
			query: "verified",
			udpVerified: true,
			tcpVerified: true,
			queryVerified: true,
			verified: true,
			lastRequestId: $rid,
			savedRevision: $sr,
			loadedRevision: $lr,
			bootId: $boot,
			wanEpoch: $wan,
			runEpoch: $run
		}
	' > "${tmp}" 2>/dev/null || return 1
	fss4_br_atomic_copy_json "${rt}" "${tmp}"
}

fss4_br_verify_dns_runtime() {
	local txn="$1" plan="$2" lr="$3" run="$4" boot="$5" wan="$6" rid="$7"
	local rt="${txn}/dns-runtime.json"
	[ -f "${rt}" ] && [ ! -L "${rt}" ] || return 1
	[ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${rt}" 2>/dev/null || true)" = "false" ] || return 1
	"${FSS4_BR_JQ}" -e \
		--arg plan "${plan}" --arg lr "${lr}" --arg run "${run}" \
		--arg boot "${boot}" --arg wan "${wan}" --arg rid "${rid}" \
		"${FSS4_BR_RUNTIME_VALID_JQ} and (.dnsPlan == \$plan) and ((.loadedRevision | tostring) == \$lr) and ((.runEpoch | tostring) == \$run) and (.bootId == \$boot) and ((.wanEpoch | tostring) == \$wan) and (\$rid == \"\" or .lastRequestId == \$rid)" \
		"${rt}" >/dev/null 2>&1
}

fss4_br_verify_real_state() {
	local txn="$1" sr="$2" lr="$3" ldns="$4" run="$5" boot="$6" wan="$7"
	local st="${txn}/real-state.json"
	[ -f "${st}" ] && [ ! -L "${st}" ] || return 1
	[ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${st}" 2>/dev/null || true)" = "false" ] || return 1
	"${FSS4_BR_JQ}" -e \
		--arg sr "${sr}" --arg lr "${lr}" --arg ldns "${ldns}" \
		--arg run "${run}" --arg boot "${boot}" --arg wan "${wan}" \
		'type == "object" and .schema == 1 and ((.savedRevision|tostring) == $sr) and ((.loadedRevision|tostring) == $lr) and (.loadedDns == $ldns) and ((.runEpoch|tostring) == $run) and (.bootId == $boot) and ((.wanEpoch|tostring) == $wan)' \
		"${st}" >/dev/null 2>&1
}

# Real 3-stage DNS verification helpers (close fd 9 on all child invocations).
fss4_br_dns_daemon_for_plan() {
	local plan="$1" reload_log="${FSS4_BR_WORK:-}/reload.log" air_dns=""
	case "${plan}" in
		1)
			if [ -n "${FSS4_BR_WORK:-}" ] && [ -f "${reload_log}" ] && \
			   grep -Eq '临时切换为smartdns|强制使用smartdns' "${reload_log}" 2>/dev/null; then
				printf 'smartdns\n'
				return 0
			fi
			air_dns="$(fss4_br_dbus_get ss_basic_airport_dns_active)"
			if [ "${air_dns}" = "1" ]; then
				printf 'smartdns\n'
				return 0
			fi
			printf 'chinadns-ng\n'
			;;
		2) printf 'smartdns\n' ;;
		*) return 1 ;;
	esac
}

fss4_br_dns_port() {
	local sx=""
	sx="$(fss4_br_dbus_get ss_basic_dns_serverx)"
	if [ "${sx}" = "1" ]; then
		printf '53\n'
	else
		printf '7913\n'
	fi
}

fss4_br_check_daemon_running() {
	local daemon="$1"
	if fss4_which pidof >/dev/null 2>&1; then
		pidof "${daemon}" >/dev/null 2>&1 9>&-
		return $?
	fi
	( ps w 2>/dev/null || ps 2>/dev/null ) 9>&- | grep -E "(^|[ /])${daemon}([ ]|\$)" | grep -v grep >/dev/null 2>&1
}

fss4_br_check_port_listening() {
	local proto="$1" port="$2"
	if fss4_which netstat >/dev/null 2>&1; then
		if [ "${proto}" = "udp" ]; then
			netstat -uln 2>/dev/null 9>&- | awk -v p=":${port}" '
				($1 ~ /^udp/) {
					n = length(p)
					if (length($4) >= n && substr($4, length($4) - n + 1) == p) { ok = 1; exit 0 }
				}
				END { exit (ok ? 0 : 1) }
			'
			return $?
		else
			netstat -tln 2>/dev/null 9>&- | awk -v p=":${port}" '
				($1 ~ /^tcp/ && $0 ~ /LISTEN/) {
					n = length(p)
					if (length($4) >= n && substr($4, length($4) - n + 1) == p) { ok = 1; exit 0 }
				}
				END { exit (ok ? 0 : 1) }
			'
			return $?
		fi
	fi
	if fss4_which ss >/dev/null 2>&1; then
		if [ "${proto}" = "udp" ]; then
			ss -uln 2>/dev/null 9>&- | awk -v p=":${port}" '
				NR > 1 {
					for (i = 1; i <= NF; i++) {
						n = length(p)
						if (length($i) >= n && substr($i, length($i) - n + 1) == p) { ok = 1; exit 0 }
					}
				}
				END { exit (ok ? 0 : 1) }
			'
			return $?
		else
			ss -tln 2>/dev/null 9>&- | awk -v p=":${port}" '
				NR > 1 && $1 ~ /LISTEN/ {
					for (i = 1; i <= NF; i++) {
						n = length(p)
						if (length($i) >= n && substr($i, length($i) - n + 1) == p) { ok = 1; exit 0 }
					}
				}
				END { exit (ok ? 0 : 1) }
			'
			return $?
		fi
	fi
	local hex_port="" pf=""
	hex_port="$(awk -v p="${port}" 'BEGIN { printf "%04X", p + 0 }')"
	if [ "${proto}" = "udp" ]; then
		for pf in /proc/net/udp /proc/net/udp6; do
			[ -r "${pf}" ] || continue
			if awk -v h=":${hex_port}" 'NR>1 { n=length(h); if (length($2)>=n && substr($2, length($2)-n+1)==h) { ok=1; exit 0 } } END { exit (ok ? 0 : 1) }' "${pf}" 2>/dev/null; then
				return 0
			fi
		done
	else
		for pf in /proc/net/tcp /proc/net/tcp6; do
			[ -r "${pf}" ] || continue
			if awk -v h=":${hex_port}" 'NR>1 && $4=="0A" { n=length(h); if (length($2)>=n && substr($2, length($2)-n+1)==h) { ok=1; exit 0 } } END { exit (ok ? 0 : 1) }' "${pf}" 2>/dev/null; then
				return 0
			fi
		done
	fi
	return 1
}

fss4_br_validate_ip_answer() {
	local mode="$1"
	awk -v mode="${mode}" '
	function is_real_v4(s,    a, n, i, v) {
		n = split(s, a, "[.]")
		if (n != 4) return 0
		for (i = 1; i <= 4; i++) {
			if (a[i] !~ /^[0-9]+$/ || length(a[i]) > 3 || a[i] ~ /^0[0-9]/) return 0
			v = a[i] + 0
			if (v > 255) return 0
		}
		if ((a[1] + 0) == 0 || (a[1] + 0) == 127) return 0
		return 1
	}
	function is_real_v6(s,    a, n, i, count, compressed) {
		if (s !~ /^[0-9A-Fa-f:]+$/ || s ~ /:::/) return 0
		if (s ~ /^:[^:]/ || s ~ /[^:]:$/ || s ~ /::.*::/) return 0
		if (s ~ /^[0:]+$/ || s ~ /^[0:]+1$/) return 0
		compressed = index(s, "::") > 0
		n = split(s, a, ":")
		count = 0
		for (i = 1; i <= n; i++) {
			if (length(a[i]) > 4) return 0
			if (a[i] != "") count++
		}
		return compressed ? (count < 8) : (count == 8)
	}
	BEGIN { in_answer = 0; ok = 0 }
	{
		gsub(/\r/, "", $0)
		if (mode == "nslookup") {
			if ($1 == "Name:") { in_answer = 1; next }
			if (!in_answer) next
			# BusyBox prints Address 1: IP. The numeric index is not an address.
			if ($1 == "Address:") tok = $2
			else if ($1 == "Address" && $2 ~ /^[0-9]+:$/) tok = $3
			else next
			sub(/#.*$/, "", tok)
			if (is_real_v4(tok) || is_real_v6(tok)) ok = 1
		} else if (mode == "raw" && NF == 1 && is_real_v4($1)) {
			# dnsclient -4 -q and dig +short A each emit one IPv4 answer per line.
			ok = 1
		}
	}
	END { exit (ok ? 0 : 1) }
	'
}

# POSIX pipelines only report the last command status. Reject failed clients
# even when they printed a partial answer before exiting.
fss4_br_run_dns_query() {
	local mode="$1" answer=""
	shift
	answer="$("$@" 2>/dev/null 9>&-)" || return 1
	printf '%s\n' "${answer}" | fss4_br_validate_ip_answer "${mode}"
}

fss4_br_check_dns_query() {
	local port="$1" domain="${FSS4_DNS_VERIFY_DOMAIN:-www.baidu.com}" ksroot="${KSROOT:-/koolshare}"
	case "${domain}" in
		""|*[!A-Za-z0-9.-]*) domain="www.baidu.com" ;;
	esac
	local dc_bin="" dig_bin="" ns_bin="" ns_help=""
	if [ -x "${ksroot}/bin/dnsclient" ]; then
		dc_bin="${ksroot}/bin/dnsclient"
	else
		dc_bin="$(fss4_which dnsclient 2>/dev/null || true)"
	fi
	if [ -n "${dc_bin}" ] && [ -x "${dc_bin}" ]; then
		fss4_br_run_dns_query raw "${dc_bin}" -4 -q -p "${port}" -t 2 -i 1 "@127.0.0.1" "${domain}"
		return $?
	fi
	dig_bin="$(fss4_which dig 2>/dev/null || true)"
	if [ -n "${dig_bin}" ] && [ -x "${dig_bin}" ]; then
		fss4_br_run_dns_query raw "${dig_bin}" +short +time=2 +tries=1 -p "${port}" "@127.0.0.1" "${domain}" A
		return $?
	fi
	ns_bin="$(fss4_which nslookup 2>/dev/null || true)"
	if [ -n "${ns_bin}" ] && [ -x "${ns_bin}" ]; then
		if [ "${port}" = "53" ]; then
			fss4_br_run_dns_query nslookup "${ns_bin}" "${domain}" 127.0.0.1
			return $?
		fi
		ns_help="$("${ns_bin}" -h 2>&1 9>&- || true)"
		if printf '%s' "${ns_help}" | grep -qi 'BusyBox' && ! printf '%s' "${ns_help}" | grep -qi 'port'; then
			return 1
		fi
		fss4_br_run_dns_query nslookup "${ns_bin}" "-port=${port}" "${domain}" 127.0.0.1
		return $?
	fi
	return 1
}

# Run all 3 verification stages for a DNS plan.
# Sets FSS4_BR_V_UDP, FSS4_BR_V_TCP, FSS4_BR_V_QUERY, FSS4_BR_V_FAIL_CODE, FSS4_BR_V_FAIL_PATH.
fss4_br_verify_dns_3stage() {
	local plan="$1" daemon="" port="" domain="${FSS4_DNS_VERIFY_DOMAIN:-www.baidu.com}"
	FSS4_BR_V_UDP="skipped"
	FSS4_BR_V_TCP="skipped"
	FSS4_BR_V_QUERY="skipped"
	FSS4_BR_V_FAIL_CODE=""
	FSS4_BR_V_FAIL_PATH=""
	daemon="$(fss4_br_dns_daemon_for_plan "${plan}")" || {
		FSS4_BR_V_UDP="failed"
		FSS4_BR_V_FAIL_CODE="DNS_UDP_FAILED"
		FSS4_BR_V_FAIL_PATH="udp"
		return 1
	}
	port="$(fss4_br_dns_port)"

	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_DNS_VERIFY_CMD:-}" ] && [ ! -L "${FSS4_DNS_VERIFY_CMD}" ] && [ -x "${FSS4_DNS_VERIFY_CMD}" ]; then
		if ! "${FSS4_DNS_VERIFY_CMD}" udp "${plan}" "${daemon}" "${port}" "${domain}" >/dev/null 2>&1 9>&-; then
			FSS4_BR_V_UDP="failed"
			FSS4_BR_V_FAIL_CODE="DNS_UDP_FAILED"
			FSS4_BR_V_FAIL_PATH="udp"
			return 1
		fi
		FSS4_BR_V_UDP="verified"
		if ! "${FSS4_DNS_VERIFY_CMD}" tcp "${plan}" "${daemon}" "${port}" "${domain}" >/dev/null 2>&1 9>&-; then
			FSS4_BR_V_TCP="failed"
			FSS4_BR_V_FAIL_CODE="DNS_TCP_FAILED"
			FSS4_BR_V_FAIL_PATH="tcp"
			return 1
		fi
		FSS4_BR_V_TCP="verified"
		if ! "${FSS4_DNS_VERIFY_CMD}" query "${plan}" "${daemon}" "${port}" "${domain}" >/dev/null 2>&1 9>&-; then
			FSS4_BR_V_QUERY="failed"
			FSS4_BR_V_FAIL_CODE="DNS_QUERY_FAILED"
			FSS4_BR_V_FAIL_PATH="query"
			return 1
		fi
		FSS4_BR_V_QUERY="verified"
		return 0
	fi

	# Stage 1: daemon running + UDP listener
	if ! fss4_br_check_daemon_running "${daemon}" || ! fss4_br_check_port_listening "udp" "${port}"; then
		FSS4_BR_V_UDP="failed"
		FSS4_BR_V_FAIL_CODE="DNS_UDP_FAILED"
		FSS4_BR_V_FAIL_PATH="udp"
		return 1
	fi
	FSS4_BR_V_UDP="verified"

	# Stage 2: TCP listener
	if ! fss4_br_check_port_listening "tcp" "${port}"; then
		FSS4_BR_V_TCP="failed"
		FSS4_BR_V_FAIL_CODE="DNS_TCP_FAILED"
		FSS4_BR_V_FAIL_PATH="tcp"
		return 1
	fi
	FSS4_BR_V_TCP="verified"

	# Stage 3: controlled actual DNS query
	if ! fss4_br_check_dns_query "${port}"; then
		FSS4_BR_V_QUERY="failed"
		FSS4_BR_V_FAIL_CODE="DNS_QUERY_FAILED"
		FSS4_BR_V_FAIL_PATH="query"
		return 1
	fi
	FSS4_BR_V_QUERY="verified"
	return 0
}

fss4_br_reload_dns_process() {
	local ssconfig="" log_out="${FSS4_BR_WORK}/reload.log"
	ssconfig="$(fss4_br_ssconfig_path)"
	[ -f "${ssconfig}" ] && [ ! -L "${ssconfig}" ] || return 1
	: > "${log_out}" 2>/dev/null || true
	chmod 600 "${log_out}" 2>/dev/null || true
	/bin/sh "${ssconfig}" reload_dns_process > "${log_out}" 2>&1 9>&-
}

# Build and validate a strict 12-key v1 Receipt.
# Args: out rid state saved loadedJson run compDns compUdp compTcp compQuery guard rb next fcode fpath boot wan
fss4_br_build_receipt() {
	local out="$1" rid="$2" state="$3" saved="$4" loaded="$5" run="$6"
	local cdns="$7" cudp="$8" ctcp="$9" cqry="${10}"
	local guard="${11}" rb="${12}" next="${13}" fcode="${14}" fpath="${15}" boot="${16}" wan="${17}"
	fss4_br_is_uint "${saved}" || return 1
	case "${loaded}" in
		null) ;;
		*) fss4_br_is_uint "${loaded}" || return 1 ;;
	esac
	fss4_br_is_uint "${run}" || return 1
	fss4_br_is_uint "${wan}" || return 1
	"${FSS4_BR_JQ}" -cn \
		--arg rid "${rid}" --arg state "${state}" \
		--argjson saved "${saved}" --argjson loaded "${loaded}" --argjson run "${run}" \
		--arg cdns "${cdns}" --arg cudp "${cudp}" --arg ctcp "${ctcp}" --arg cqry "${cqry}" \
		--arg guard "${guard}" --arg rb "${rb}" --arg next "${next}" \
		--arg fcode "${fcode}" --arg fpath "${fpath}" \
		--arg boot "${boot}" --argjson wan "${wan}" '
		{
			requestId: $rid,
			state: $state,
			savedRevision: $saved,
			loadedRevision: $loaded,
			bootId: $boot,
			wanEpoch: $wan,
			runEpoch: $run,
			components: {dns: $cdns, udp: $cudp, tcp: $ctcp, query: $cqry},
			guardState: $guard,
			rollback: $rb,
			nextAction: $next,
			failure: (if $fcode == "" then null else {code: $fcode, path: $fpath} end)
		}
	' > "${out}" 2>/dev/null || return 1
	"${FSS4_BR_JQ}" -e "${FSS4_BR_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

fss4_br_unknown_receipt() {
	local out="$1" rid="$2" saved="$3" run="$4" boot="$5" wan="$6" guard="$7" fcode="$8" fpath="${9:-task}" rb="${10:-unavailable}"
	case "${guard}" in active|unknown) ;; *) guard="unknown" ;; esac
	[ -n "${fcode}" ] || fcode="RECONCILE_REQUIRED"
	fss4_br_build_receipt "${out}" "${rid}" "unknown" "${saved}" "null" "${run}" \
		"unknown" "unknown" "unknown" "unknown" "${guard}" "${rb}" "reconcile" "${fcode}" "${fpath}" "${boot}" "${wan}"
}

fss4_br_persist_stage() {
	local task_file="$1" stage_name="$2" terminal="$3" rec_file="$4" bwrites="$5" verified="$6" run_started="${7:-}"
	local src="" next="${FSS4_BR_WORK}/task.next.json"
	if [ -f "${task_file}" ] && [ ! -L "${task_file}" ]; then
		src="${task_file}"
	else
		src="${FSS4_BR_WORK}/task.base.json"
	fi
	"${FSS4_BR_JQ}" -c \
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
	fss4_br_atomic_copy_json "${task_file}" "${next}"
}

fss4_br_mark_run_started() {
	local task_file="$1" src="" next="${FSS4_BR_WORK}/task.runstarted.json"
	if [ -f "${task_file}" ] && [ ! -L "${task_file}" ]; then
		src="${task_file}"
	else
		src="${FSS4_BR_WORK}/task.base.json"
	fi
	"${FSS4_BR_JQ}" -c '.runStarted = true' "${src}" > "${next}" 2>/dev/null || return 1
	fss4_br_atomic_copy_json "${task_file}" "${next}"
}

fss4_br_hold_if_requested() {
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

fss4_br_read_inflight_request() {
	local txn="$1" v="" f=""
	if [ -f "${txn}/inflight.json" ] && [ ! -L "${txn}/inflight.json" ]; then
		v="$("${FSS4_BR_JQ}" -r 'select(type == "object" and (.requestId | type == "string")) | .requestId' "${txn}/inflight.json" 2>/dev/null || true)"
		if fss4_br_is_id "${v}"; then
			printf '%s\n' "${v}"
			return 0
		fi
	fi
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] && [ ! -L "${f}" ] || continue
		v="$("${FSS4_BR_JQ}" -r 'select((.terminal // false) != true and ((.receipt.state // "") | IN("accepted","saved","loading"))) | .requestId // empty' "${f}" 2>/dev/null | sed -n '1p')"
		if fss4_br_is_id "${v}"; then
			printf '%s\n' "${v}"
			return 0
		fi
	done
	printf '\n'
}

# Shared oldest-first eviction sort helper (reads "<epoch> <value>" lines, prints excess values to trim).
fss4_br_trim_oldest() {
	local max_keep="$1" list_file="$2"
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
	' "${list_file}"
}

fss4_br_prune_sessions() {
	local txn="$1" now_ep="$2" boot_id="$3" sdir="${txn}/sessions"
	local f="" c_at="" s_boot="" age=0 list_file="${FSS4_BR_WORK}/sess.list"
	[ -d "${sdir}" ] && [ ! -L "${sdir}" ] || return 0
	: > "${list_file}" 2>/dev/null || true
	for f in "${sdir}"/*.json; do
		[ -e "${f}" ] || continue
		if [ -L "${f}" ] || [ ! -f "${f}" ]; then
			rm -f "${f}" 2>/dev/null || true
			continue
		fi
		s_boot="$("${FSS4_BR_JQ}" -r '.bootId // ""' "${f}" 2>/dev/null || true)"
		c_at="$("${FSS4_BR_JQ}" -r '.createdAtEpoch // ""' "${f}" 2>/dev/null || true)"
		if [ "${s_boot}" != "${boot_id}" ] || ! fss4_br_is_uint "${c_at}" || ! fss4_br_is_uint "${now_ep}"; then
			rm -f "${f}" 2>/dev/null || true
			continue
		fi
		age=$((now_ep - c_at))
		if [ "${age}" -lt 0 ] || [ "${age}" -ge "${FSS4_BR_TTL_SEC}" ]; then
			rm -f "${f}" 2>/dev/null || true
			continue
		fi
		printf '%s %s\n' "${c_at}" "${f}" >> "${list_file}"
	done
	# Cap retained active sessions to 63 so minting 1 more stays <= 64.
	fss4_br_trim_oldest 63 "${list_file}" > "${list_file}.rm" 2>/dev/null || true
	while IFS= read -r f; do
		[ -n "${f}" ] && rm -f "${f}" 2>/dev/null || true
	done < "${list_file}.rm"
	rm -f "${list_file}" "${list_file}.rm" 2>/dev/null || true
}

fss4_br_mint_session() {
	local txn="$1" boot_id="$2" operator="$3" now_ep="$4" tok_json_out="$5"
	local rand_bin="${FSS4_BR_WORK}/rand.bin" tok_txt="${FSS4_BR_WORK}/tok.txt" sess_tmp="${FSS4_BR_WORK}/sess.json"
	local raw_hex="" sz="" tok_hash=""
	[ -r "/dev/urandom" ] || return 1
	dd if=/dev/urandom of="${rand_bin}" bs=32 count=1 >/dev/null 2>&1 || return 1
	chmod 600 "${rand_bin}" 2>/dev/null || return 1
	sz="$(fss4_stat_size "${rand_bin}")" || return 1
	[ "${sz}" -eq 32 ] || return 1
	raw_hex="$(fss4_sha256_stdin "${FSS4_BR_SHA}" < "${rand_bin}")" || return 1
	rm -f "${rand_bin}" 2>/dev/null || true
	[ "${#raw_hex}" -eq 64 ] || return 1
	# Keep raw session token ONLY in 0600 private files inside work dir; never pass on argv.
	printf 'S%s' "${raw_hex}" > "${tok_txt}" 2>/dev/null || return 1
	chmod 600 "${tok_txt}" 2>/dev/null || return 1
	printf '{"t":"S%s"}\n' "${raw_hex}" > "${tok_json_out}" 2>/dev/null || return 1
	chmod 600 "${tok_json_out}" 2>/dev/null || return 1
	unset raw_hex
	tok_hash="$(fss4_sha256_stdin "${FSS4_BR_SHA}" < "${tok_txt}")" || return 1
	rm -f "${tok_txt}" 2>/dev/null || true
	[ "${#tok_hash}" -eq 64 ] || return 1
	"${FSS4_BR_JQ}" -cn \
		--arg th "${tok_hash}" --arg boot "${boot_id}" --arg op "${operator}" \
		--argjson created "${now_ep}" --argjson ttl "${FSS4_BR_TTL_SEC}" '
		{schema:1, tokenHash:$th, bootId:$boot, operatorId:$op, createdAtEpoch:$created, ttlSec:$ttl}
	' > "${sess_tmp}" 2>/dev/null || return 1
	fss4_br_atomic_copy_json "${txn}/sessions/${tok_hash}.json" "${sess_tmp}" || return 1
	local mode=""
	mode="$(fss4_stat_mode "${txn}/sessions/${tok_hash}.json")" || return 1
	[ "${mode}" = "600" ]
}

fss4_br_compact_completed() {
	local txn="$1" max_keep="64"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ] && [ -n "${FSS4_TXN_MAX_COMPLETED:-}" ]; then
		max_keep="${FSS4_TXN_MAX_COMPLETED}"
	fi
	fss4_br_is_uint "${max_keep}" || max_keep=64
	[ "${max_keep}" -ge 1 ] || max_keep=1
	local list_file="${FSS4_BR_WORK}/comp.list" work_tmp="${FSS4_BR_WORK}/comp.tomb.json"
	local f="" rid="" rh="" tf=""
	: > "${list_file}" 2>/dev/null || return 0
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] && [ ! -L "${f}" ] || continue
		"${FSS4_BR_JQ}" -r 'select(type == "object" and .terminal == true and (.tombstone // false) == false and ((.receipt.state? // "") | IN("loaded","saved_only","old_running","failed"))) | (.createdAtEpoch // 0 | tostring) + " " + .requestId' "${f}" 2>/dev/null
	done > "${list_file}" 2>/dev/null
	fss4_br_trim_oldest "${max_keep}" "${list_file}" > "${list_file}.evict" 2>/dev/null || return 0
	while IFS= read -r rid; do
		fss4_br_is_id "${rid}" || continue
		rh="$(fss4_br_id_key "${rid}")" || continue
		tf="${txn}/tasks/${rh}.json"
		[ -f "${tf}" ] && [ ! -L "${tf}" ] || continue
		"${FSS4_BR_JQ}" -c '{
			schema:1, tombstone:true, terminal:true,
			requestId:.requestId, operatorId:.operatorId, planId:.planId, inputDigest:.inputDigest,
			targetDns:(.targetDns // null),
			createdAtEpoch:(.createdAtEpoch // 0), businessWrites:(.businessWrites // 0), receipt:.receipt
		}' "${tf}" > "${work_tmp}" 2>/dev/null && fss4_br_atomic_copy_json "${tf}" "${work_tmp}"
	done < "${list_file}.evict"
	rm -f "${list_file}" "${list_file}.evict" "${work_tmp}" 2>/dev/null || true
	return 0
}

fss4_br_task_is_nonterminal() {
	local tf="$1"
	"${FSS4_BR_JQ}" -e '
		((.terminal // false) != true) or
		((.stage // "") | IN("accepted","saved","loading")) or
		((.receipt.state // "") | IN("accepted","saved","loading"))
	' "${tf}" >/dev/null 2>&1
}

fss4_br_read_task_receipt() {
	local tf="$1" rid="$2" out="$3"
	[ -f "${tf}" ] && [ ! -L "${tf}" ] || return 1
	[ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${tf}" 2>/dev/null || true)" = "false" ] || return 1
	"${FSS4_BR_JQ}" -e -c --arg rid "${rid}" "
		select(type == \"object\" and .requestId == \$rid and (.receipt | ${FSS4_BR_RECEIPT_VALID_JQ}))
		| .receipt
	" "${tf}" > "${out}" 2>/dev/null || return 1
	[ -s "${out}" ]
}

# Check whether a newer verified terminal task cleanly supersedes an earlier loaded task in the same bootId.
fss4_br_has_consistent_superseder() {
	local orig_tf="$1" live_file="$2" r_saved="$3" txn="${FSS4_BR_TXN_ROOT}"
	local ev_saved="" ev_loaded="" ev_boot="" ev_wan="" ev_run="" ev_dns="" ev_ldns=""
	ev_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
	ev_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${live_file}")"
	ev_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
	ev_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
	ev_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
	ev_dns="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${live_file}")"
	ev_ldns="$("${FSS4_BR_JQ}" -r '.loadedDns // ""' "${live_file}")"
	fss4_br_is_uint "${ev_saved}" && fss4_br_is_uint "${r_saved}" || return 1
	[ "${ev_saved}" -gt "${r_saved}" ] || return 1
	local f="" st="" t_saved="" t_loaded="" t_boot="" t_wan="" t_run="" t_tdns="" t_rid=""
	for f in "${txn}"/tasks/*.json; do
		[ -f "${f}" ] && [ ! -L "${f}" ] || continue
		[ "${f}" = "${orig_tf}" ] && continue
		"${FSS4_BR_JQ}" -e 'type == "object" and .terminal == true and ((.receipt.state // "") | IN("loaded","saved_only","old_running"))' "${f}" >/dev/null 2>&1 || continue
		st="$("${FSS4_BR_JQ}" -r '.receipt.state' "${f}")"
		t_saved="$("${FSS4_BR_JQ}" -r '.receipt.savedRevision' "${f}")"
		t_loaded="$("${FSS4_BR_JQ}" -r '.receipt.loadedRevision | tostring' "${f}")"
		t_boot="$("${FSS4_BR_JQ}" -r '.receipt.bootId' "${f}")"
		t_wan="$("${FSS4_BR_JQ}" -r '.receipt.wanEpoch' "${f}")"
		t_run="$("${FSS4_BR_JQ}" -r '.receipt.runEpoch' "${f}")"
		t_rid="$("${FSS4_BR_JQ}" -r '.receipt.requestId // ""' "${f}")"
		[ "${t_saved}" = "${ev_saved}" ] || continue
		[ "${t_loaded}" = "${ev_loaded}" ] || continue
		[ "${t_boot}" = "${ev_boot}" ] || continue
		[ "${t_wan}" = "${ev_wan}" ] || continue
		[ "${t_run}" = "${ev_run}" ] || continue
		if [ "${st}" = "loaded" ]; then
			t_tdns="$("${FSS4_BR_JQ}" -r '.targetDns // ""' "${f}")"
			[ "${ev_dns}" = "${t_tdns}" ] && [ "${ev_ldns}" = "${t_tdns}" ] || continue
			fss4_br_verify_dns_runtime "${txn}" "${t_tdns}" "${t_loaded}" "${t_run}" "${t_boot}" "${t_wan}" "${t_rid}" || continue
		fi
		return 0
	done
	return 1
}

# Returns 0 if loaded task receipt is contradicted/unverifiable on disk, 1 if verified consistent.
fss4_br_loaded_contradicts() {
	local tf="$1" txn="${FSS4_BR_TXN_ROOT}" live_file="${FSS4_BR_WORK}/q_live.json"
	local r_saved="" r_loaded="" r_tdns="" r_boot="" r_wan="" r_run="" r_rid=""
	r_saved="$("${FSS4_BR_JQ}" -r '.receipt.savedRevision' "${tf}" 2>/dev/null)"
	r_loaded="$("${FSS4_BR_JQ}" -r '.receipt.loadedRevision | tostring' "${tf}" 2>/dev/null)"
	r_tdns="$("${FSS4_BR_JQ}" -r '.targetDns // ""' "${tf}" 2>/dev/null)"
	r_rid="$("${FSS4_BR_JQ}" -r '.receipt.requestId // ""' "${tf}" 2>/dev/null)"
	r_boot="$("${FSS4_BR_JQ}" -r '.receipt.bootId' "${tf}" 2>/dev/null)"
	r_wan="$("${FSS4_BR_JQ}" -r '.receipt.wanEpoch' "${tf}" 2>/dev/null)"
	r_run="$("${FSS4_BR_JQ}" -r '.receipt.runEpoch' "${tf}" 2>/dev/null)"
	if ! fss4_br_read_live_state "${live_file}" "${txn}"; then
		return 0
	fi
	local ev_boot="" ev_saved="" ev_loaded="" ev_wan="" ev_run="" ev_dns="" ev_ldns=""
	ev_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
	ev_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
	ev_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${live_file}")"
	ev_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
	ev_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
	ev_dns="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${live_file}")"
	ev_ldns="$("${FSS4_BR_JQ}" -r '.loadedDns // ""' "${live_file}")"
	[ "${ev_boot}" = "${r_boot}" ] || return 0
	fss4_br_is_uint "${ev_saved}" && fss4_br_is_uint "${r_saved}" || return 0
	if [ "${ev_saved}" -lt "${r_saved}" ]; then
		return 0
	fi
	if [ "${ev_saved}" -gt "${r_saved}" ]; then
		if fss4_br_has_consistent_superseder "${tf}" "${live_file}" "${r_saved}"; then
			return 1
		fi
		return 0
	fi
	[ "${ev_loaded}" = "${r_loaded}" ] || return 0
	[ "${ev_ldns}" = "${r_tdns}" ] || return 0
	[ "${ev_dns}" = "${r_tdns}" ] || return 0
	[ "${ev_wan}" = "${r_wan}" ] || return 0
	[ "${ev_run}" = "${r_run}" ] || return 0
	fss4_br_verify_real_state "${txn}" "${r_saved}" "${r_loaded}" "${r_tdns}" "${r_run}" "${r_boot}" "${r_wan}" || return 0
	fss4_br_verify_dns_runtime "${txn}" "${r_tdns}" "${r_loaded}" "${r_run}" "${r_boot}" "${r_wan}" "${r_rid}" || return 0
	return 1
}

# Reconcile a non-terminal crashed task strictly read-only.
fss4_br_reconcile_stopped_task() {
	local tf="$1" rid="$2" out="$3" txn="${FSS4_BR_TXN_ROOT}"
	local meta="${FSS4_BR_WORK}/rec_meta.json"
	"${FSS4_BR_JQ}" -c '{
		stage:(.stage // ""), businessWrites:(.businessWrites // 0),
		runStartedStr:((.runStarted // false) | tostring),
		savedBefore:(.savedBefore // 0), loadedBeforeJson:(.loadedBefore | tostring),
		targetDns:(.targetDns // ""), beforeDns:(.beforeDns // ""), loadedDnsBefore:(.loadedDnsBefore // ""),
		bootId:(.bootId // "boot-unknown"), wanEpoch:(.wanEpoch // 0), runEpoch:(.runEpoch // 0),
		recSaved:(.receipt.savedRevision // .savedBefore // 0)
	}' "${tf}" > "${meta}" 2>/dev/null || return 1
	local stage="" run_started="" saved_before="" loaded_before="" boot="" wan="" run="" target_dns="" loaded_dns_before="" rec_saved=""
	stage="$("${FSS4_BR_JQ}" -r '.stage' "${meta}")"
	run_started="$("${FSS4_BR_JQ}" -r '.runStartedStr' "${meta}")"
	saved_before="$("${FSS4_BR_JQ}" -r '.savedBefore' "${meta}")"
	loaded_before="$("${FSS4_BR_JQ}" -r '.loadedBeforeJson' "${meta}")"
	boot="$("${FSS4_BR_JQ}" -r '.bootId' "${meta}")"
	wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${meta}")"
	run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${meta}")"
	target_dns="$("${FSS4_BR_JQ}" -r '.targetDns' "${meta}")"
	loaded_dns_before="$("${FSS4_BR_JQ}" -r '.loadedDnsBefore' "${meta}")"
	rec_saved="$("${FSS4_BR_JQ}" -r '.recSaved' "${meta}")"

	if [ "${stage}" = "accepted" ] && [ "${run_started}" = "false" ]; then
		fss4_br_build_receipt "${out}" "${rid}" "failed" "${saved_before}" "${loaded_before}" "${run}" \
			"unchanged" "skipped" "skipped" "skipped" "unchanged" "not_required" "preview" \
			"ABORTED_BEFORE_WRITE" "accepted" "${boot}" "${wan}"
		return $?
	fi

	local guard_cur="" live_file="${FSS4_BR_WORK}/rec_live.json"
	guard_cur="$(fss4_br_guard_state "${txn}")"
	if fss4_br_read_live_state "${live_file}" "${txn}"; then
		local ev_saved="" ev_loaded="" ev_dns="" ev_ldns="" ev_boot="" ev_wan="" ev_run=""
		ev_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
		ev_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${live_file}")"
		ev_dns="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${live_file}")"
		ev_ldns="$("${FSS4_BR_JQ}" -r '.loadedDns // ""' "${live_file}")"
		ev_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
		ev_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
		ev_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
		if [ "${stage}" = "loading" ]; then
			if [ "${guard_cur}" = "active" ]; then
				fss4_br_build_receipt "${out}" "${rid}" "protected" "${ev_saved}" "null" "${ev_run}" \
					"unknown" "unknown" "unknown" "unknown" "active" "unavailable" "reconcile" \
					"LOAD_INTERRUPTED_GUARDED" "loading" "${ev_boot}" "${ev_wan}"
				return $?
			fi
			fss4_br_unknown_receipt "${out}" "${rid}" "${ev_saved}" "${ev_run}" "${ev_boot}" "${ev_wan}" "unknown" "LOAD_INTERRUPTED" "loading"
			return $?
		fi
		if [ "${stage}" = "saved" ] && [ "${guard_cur}" = "unchanged" ] && \
		   [ "${ev_boot}" = "${boot}" ] && [ "${ev_dns}" = "${target_dns}" ] && \
		   [ "${ev_ldns}" = "${loaded_dns_before}" ] && [ "${ev_loaded}" = "${loaded_before}" ]; then
			fss4_br_build_receipt "${out}" "${rid}" "old_running" "${ev_saved}" "${ev_loaded}" "${ev_run}" \
				"pending" "skipped" "skipped" "skipped" "unchanged" "not_required" "apply" \
				"LOAD_NOT_COMPLETED" "saved" "${ev_boot}" "${ev_wan}"
			return $?
		fi
		fss4_br_unknown_receipt "${out}" "${rid}" "${ev_saved}" "${ev_run}" "${ev_boot}" "${ev_wan}" "${guard_cur}" "RECONCILE_REQUIRED" "${stage}"
		return $?
	fi
	fss4_br_unknown_receipt "${out}" "${rid}" "${rec_saved}" "${run}" "${boot}" "${wan}" "${guard_cur}" "STORAGE_READ_ERROR" "${stage}"
}

fss4_br_unknown_for_record() {
	local out="$1" rid="$2" tf="$3" idx="$4" code="$5" txn="${FSS4_BR_TXN_ROOT}"
	local src="" meta="${FSS4_BR_WORK}/fb_meta.json"
	if [ -f "${tf}" ] && [ ! -L "${tf}" ]; then src="${tf}"; else src="${idx}"; fi
	"${FSS4_BR_JQ}" -c '{
		saved:(.receipt.savedRevision // .savedBefore // 0),
		run:(.runEpoch // .receipt.runEpoch // 0),
		boot:(.bootId // .receipt.bootId // "boot-unknown"),
		wan:(.wanEpoch // .receipt.wanEpoch // 0)
	}' "${src}" > "${meta}" 2>/dev/null || return 1
	local fb_saved="" fb_run="" fb_boot="" fb_wan="" guard=""
	fb_saved="$("${FSS4_BR_JQ}" -r '.saved' "${meta}")"
	fb_run="$("${FSS4_BR_JQ}" -r '.run' "${meta}")"
	fb_boot="$("${FSS4_BR_JQ}" -r '.boot' "${meta}")"
	fb_wan="$("${FSS4_BR_JQ}" -r '.wan' "${meta}")"
	fss4_br_is_uint "${fb_saved}" || fb_saved=0
	fss4_br_is_uint "${fb_run}" || fb_run=0
	fss4_br_is_uint "${fb_wan}" || fb_wan=0
	guard="$(fss4_br_guard_state "${txn}")"
	local live_file="${FSS4_BR_WORK}/fb_live.json"
	if fss4_br_read_live_state "${live_file}" "${txn}"; then
		fb_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
		fb_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
		fb_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
		fb_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
	fi
	fss4_br_unknown_receipt "${out}" "${rid}" "${fb_saved}" "${fb_run}" "${fb_boot}" "${fb_wan}" "${guard}" "${code}" "runtime"
}

# Codes: 0 resolved receipt path on stdout; 1 no record; 2 ID_REUSED; 3 FORBIDDEN; 4 corrupt/durability.
fss4_br_lookup_existing() {
	local rid="$1" planId="${2:-}" digest="${3:-}" operator="${4:-}" in_lock="${5:-0}"
	local txn="${FSS4_BR_TXN_ROOT}" rh="" idx="" tf="" owner="" out="${FSS4_BR_WORK}/resolved_rec.json"
	rh="$(fss4_br_id_key "${rid}")" || return 4
	idx="${txn}/requests/${rh}.json"
	tf="${txn}/tasks/${rh}.json"
	if [ -L "${idx}" ] || [ -L "${tf}" ]; then return 4; fi
	if [ ! -f "${idx}" ] && [ ! -f "${tf}" ]; then return 1; fi
	if [ -f "${tf}" ]; then
		owner="$("${FSS4_BR_JQ}" -r 'select(type == "object") | .operatorId // ""' "${tf}" 2>/dev/null || true)"
	elif [ -f "${idx}" ]; then
		owner="$("${FSS4_BR_JQ}" -r 'select(type == "object") | .operatorId // ""' "${idx}" 2>/dev/null || true)"
	fi
	if [ -n "${operator}" ] && [ "${owner}" != "${operator}" ]; then
		return 3
	fi
	if [ -n "${planId}" ]; then
		if [ -f "${idx}" ] && ! "${FSS4_BR_JQ}" -e --arg rid "${rid}" --arg p "${planId}" --arg d "${digest}" \
			'.requestId == $rid and .planId == $p and .inputDigest == $d' "${idx}" >/dev/null 2>&1; then
			return 2
		fi
		if [ -f "${tf}" ] && ! "${FSS4_BR_JQ}" -e --arg rid "${rid}" --arg p "${planId}" --arg d "${digest}" \
			'.requestId == $rid and .planId == $p and .inputDigest == $d' "${tf}" >/dev/null 2>&1; then
			return 2
		fi
	fi
	if [ -f "${tf}" ] && "${FSS4_BR_JQ}" -e '(.tombstone // false) == true' "${tf}" >/dev/null 2>&1; then
		if [ -n "${planId}" ]; then
			if fss4_br_read_task_receipt "${tf}" "${rid}" "${out}"; then
				if "${FSS4_BR_JQ}" -e '.state == "loaded"' "${out}" >/dev/null 2>&1 && fss4_br_loaded_contradicts "${tf}"; then
					fss4_br_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "RUNTIME_PROOF_MISMATCH" || return 4
				fi
				printf '%s\n' "${out}"
				return 0
			fi
		fi
		return 1
	fi
	if [ -f "${tf}" ] && "${FSS4_BR_JQ}" -e --arg rid "${rid}" '.requestId == $rid' "${tf}" >/dev/null 2>&1; then
		if fss4_br_task_is_nonterminal "${tf}"; then
			if [ "${in_lock}" = "1" ]; then
				fss4_br_reconcile_stopped_task "${tf}" "${rid}" "${out}" && { printf '%s\n' "${out}"; return 0; }
			else
				local lfile=""
				lfile="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)" 2>/dev/null || fss4_br_writer_lock)"
				if ! fss4_br_probe_lock_free "${lfile}"; then
					if fss4_br_read_task_receipt "${tf}" "${rid}" "${out}"; then
						printf '%s\n' "${out}"
						return 0
					fi
				fi
				fss4_br_reconcile_stopped_task "${tf}" "${rid}" "${out}" && { printf '%s\n' "${out}"; return 0; }
			fi
		fi
		if fss4_br_read_task_receipt "${tf}" "${rid}" "${out}"; then
			if "${FSS4_BR_JQ}" -e '.state == "loaded"' "${out}" >/dev/null 2>&1 && fss4_br_loaded_contradicts "${tf}"; then
				fss4_br_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "RUNTIME_PROOF_MISMATCH" || return 4
			fi
			printf '%s\n' "${out}"
			return 0
		fi
	fi
	fss4_br_unknown_for_record "${out}" "${rid}" "${tf}" "${idx}" "RECONCILE_REQUIRED" || return 4
	printf '%s\n' "${out}"
	return 0
}

fss4_br_handle_lookup() {
	local method="$1" rc="$2" rec="$3" rid="$4"
	case "${rc}" in
		0) [ -n "${rec}" ] && fss4_br_emit_receipt_file "${method}" "${rec}"; return 0 ;;
		2) fss4_br_emit_fault "${method}" "ID_REUSED" "requestId" "query" "0" "${rid}" "" ""; return 0 ;;
		3) fss4_br_emit_fault "${method}" "FORBIDDEN" "requestId" "query" "0" "${rid}" "" ""; return 0 ;;
		4) fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "record" "repair" "0" "${rid}" "" ""; return 0 ;;
	esac
	return 1
}

fss4_br_plan_consumed_by() {
	local prior_rid="$1" txn="$2" prh="" ptf="" bw="" st="" rs=""
	prh="$(fss4_br_id_key "${prior_rid}")" || return 0
	ptf="${txn}/tasks/${prh}.json"
	if [ -f "${ptf}" ] && [ ! -L "${ptf}" ]; then
		bw="$("${FSS4_BR_JQ}" -r '.businessWrites // 0' "${ptf}" 2>/dev/null || printf '0')"
		st="$("${FSS4_BR_JQ}" -r '.receipt.state // .stage // ""' "${ptf}" 2>/dev/null || true)"
		rs="$("${FSS4_BR_JQ}" -r '(.runStarted // false) | tostring' "${ptf}" 2>/dev/null || printf 'false')"
		if [ "${bw}" = "0" ] && { [ "${st}" = "failed" ] || { [ "${st}" = "accepted" ] && [ "${rs}" = "false" ]; }; }; then
			return 1
		fi
	fi
	return 0
}

fss4_br_cleanup_prebusiness() {
	local txn="$1" req_hash="$2" plan_hash="$3" used_had_prev="$4"
	local bad=0 used_file="${txn}/plans-used/${plan_hash}.json" f="" d=""
	for f in "${txn}/inflight.json" "${txn}/requests/${req_hash}.json" "${txn}/tasks/${req_hash}.json"; do
		if [ -e "${f}" ] || [ -L "${f}" ]; then
			rm -f "${f}" 2>/dev/null || bad=1
			[ ! -e "${f}" ] || bad=1
		fi
	done
	if [ "${used_had_prev}" = "1" ] && [ -f "${FSS4_BR_WORK}/prev_used.json" ]; then
		fss4_br_atomic_copy_json "${used_file}" "${FSS4_BR_WORK}/prev_used.json" || bad=1
	elif [ -e "${used_file}" ]; then
		rm -f "${used_file}" 2>/dev/null || bad=1
		[ ! -e "${used_file}" ] || bad=1
	fi
	for d in "${txn}" "${txn}/tasks" "${txn}/requests" "${txn}/plans-used"; do
		fss4_br_sync_path "${d}" || bad=1
	done
	[ "${bad}" = "0" ]
}

# --- Endpoint 1: probe ---
fss4_br_probe() (
	umask 077
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	if [ -z "${FSS4_BR_JQ}" ] || [ ! -x "${FSS4_BR_JQ}" ]; then
		fss4_br_emit_probe_durability_fault "jq"
		return 0
	fi
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ ! -x "${FSS4_SHA256SUM_BIN}" ]; then
		fss4_br_emit_probe_durability_fault "sha256sum"
		return 0
	fi
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	if [ -z "${FSS4_BR_SHA}" ]; then
		fss4_br_emit_probe_durability_fault "sha256sum"
		return 0
	fi
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_BR_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_BR_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	if [ -z "${FSS4_BR_FLOCK}" ] || [ ! -x "${FSS4_BR_FLOCK}" ]; then
		fss4_br_emit_probe_durability_fault "flock"
		return 0
	fi
	if ! fss4_which chmod >/dev/null 2>&1; then
		fss4_br_emit_probe_durability_fault "chmod"
		return 0
	fi
	if ! fss4_which sync >/dev/null 2>&1; then
		fss4_br_emit_probe_durability_fault "sync"
		return 0
	fi

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-probe")" || {
		fss4_br_emit_probe_durability_fault "temp"
		return 0
	}
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true
	trap 'rm -rf "${FSS4_BR_WORK}"' EXIT
	trap 'exit 1' HUP INT TERM

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "1" || ! fss4_br_init_dirs "${txn}"; then
		fss4_br_emit_probe_durability_fault "txnDir"
		return 0
	fi
	if ! fss4_br_check_free_space "${txn}"; then
		fss4_br_emit_probe_durability_fault "space"
		return 0
	fi

	local operator=""
	if ! operator="$(fss4_br_get_operator)"; then
		fss4_br_emit_probe_durability_fault "operator"
		return 0
	fi

	local now_ep=""
	if ! now_ep="$(fss4_br_now_epoch)" || [ -z "${now_ep}" ]; then
		fss4_br_emit_probe_durability_fault "clock"
		return 0
	fi

	local live_file="${FSS4_BR_WORK}/live.json"
	if ! fss4_br_read_live_state "${live_file}" "${txn}"; then
		fss4_br_emit_probe_durability_fault "storage"
		return 0
	fi

	local boot_id=""
	boot_id="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
	fss4_br_prune_sessions "${txn}" "${now_ep}" "${boot_id}"

	local tok_json="${FSS4_BR_WORK}/tok.json"
	if ! fss4_br_mint_session "${txn}" "${boot_id}" "${operator}" "${now_ep}" "${tok_json}"; then
		fss4_br_emit_probe_durability_fault "sessions"
		return 0
	fi

	local ws_ok="false" legacy_busy="false" opaque_ok="false" transport="http"
	if fss4_br_ws_available; then
		ws_ok="true"
	fi
	if fss4_br_legacy_busy; then
		legacy_busy="true"
	fi
	if [ "${ws_ok}" = "true" ] && [ "${legacy_busy}" = "false" ]; then
		opaque_ok="true"
		transport="ws"
	fi

	local has_ssconfig="false" has_dnsclient="false" has_nslookup="false" has_listener="false"
	local has_dig=false
	if fss4_which dig >/dev/null 2>&1; then has_dig=true; fi
	local ksroot="${KSROOT:-/koolshare}" ssconfig_path=""
	ssconfig_path="$(fss4_br_ssconfig_path)"
	[ -f "${ssconfig_path}" ] && [ ! -L "${ssconfig_path}" ] && has_ssconfig="true"
	if [ -x "${ksroot}/bin/dnsclient" ] || fss4_which dnsclient >/dev/null 2>&1; then has_dnsclient="true"; fi
	if fss4_which nslookup >/dev/null 2>&1; then has_nslookup="true"; fi
	if fss4_which netstat >/dev/null 2>&1 || fss4_which ss >/dev/null 2>&1 || [ -r "/proc/net/udp" ]; then has_listener="true"; fi

	"${FSS4_BR_JQ}" -cn \
		--slurpfile live "${live_file}" \
		--slurpfile tok "${tok_json}" \
		--arg transport "${transport}" \
		--argjson wsOk "${ws_ok}" \
		--argjson legBusy "${legacy_busy}" \
		--argjson opaqueOk "${opaque_ok}" \
		--argjson ttl "${FSS4_BR_TTL_SEC}" \
		--argjson hasSs "${has_ssconfig}" \
		--argjson hasDc "${has_dnsclient}" \
		--argjson hasDig "${has_dig}" \
		--argjson hasNs "${has_nslookup}" \
		--argjson hasLs "${has_listener}" '
		($live[0]) as $s | {
			v: 1,
			method: "transport.probe",
			kind: "response",
			data: {
				transport: $transport,
				fallbackQueryTransport: "http",
				wsAvailable: $wsOk,
				durabilityOk: true,
				legacyLockBusy: $legBusy,
				capabilities: {
					authenticated: true,
					sameOrigin: true,
					opaqueHandle: $opaqueOk,
					queryableResponse: true,
					prewriteIsolated: true
				},
				sessionToken: $tok[0].t,
				sessionTtlSec: $ttl,
				allowedScopes: ["dns.plan"],
				realWriteScope: "dns.plan",
				field: "ss_basic_dns_plan",
				savedRevision: $s.savedRevision,
				loadedRevision: $s.loadedRevision,
				dnsBefore: $s.dnsBefore,
				loadedDns: $s.loadedDns,
				externalDrift: $s.externalDrift,
				serviceEnabled: $s.serviceEnabled,
				bootId: $s.bootId,
				wanEpoch: $s.wanEpoch,
				runEpoch: $s.runEpoch,
				resourceDigest: $s.resourceDigest,
				capabilityDigest: $s.capabilityDigest,
				guardState: $s.guardState,
				snapshotId: $s.snapshotId,
				epoch: $s.epoch,
				runtimeEvidence: $s.runtimeEvidence,
				tools: {
					ssconfig: $hasSs,
					dnsclient: $hasDc,
					dig: $hasDig,
					nslookup: $hasNs,
					listenerCheck: $hasLs
				}
			}
		}
	' 2>/dev/null || fss4_br_emit_probe_durability_fault "response"
	rm -f "${tok_json}" 2>/dev/null || true
	return 0
)

# --- Endpoint 2: change.preview ---
fss4_br_change_preview() (
	umask 077
	local method="change.preview"
	local req_in="${1:-}"
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	[ -n "${FSS4_BR_JQ}" ] && [ -x "${FSS4_BR_JQ}" ] || { fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 0; }
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	[ -n "${FSS4_BR_SHA}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-prev")" || { fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true
	trap 'rm -rf "${FSS4_BR_WORK}"' EXIT
	trap 'exit 1' HUP INT TERM

	if [ -n "${req_in}" ] && [ -f "${req_in}" ]; then
		cp "${req_in}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }
	else
		cat > "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0; }
	fi

	local dup_json=""
	dup_json="$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || true)"
	case "${dup_json}" in
		true|false) ;;
		*) fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""; return 0 ;;
	esac

	"${FSS4_BR_JQ}" -s --argjson dupKeys "${dup_json}" "${FSS4_BR_EPOCH_VALID_JQ}${FSS4_BR_PREVIEW_VALIDATE_JQ}" \
		"${FSS4_BR_WORK}/req.raw" > "${FSS4_BR_WORK}/validated.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "preview" "0" "" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e 'has("__ok")' "${FSS4_BR_WORK}/validated.json" >/dev/null 2>&1; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/validated.json"
		return 0
	fi
	"${FSS4_BR_JQ}" -c '.__ok' "${FSS4_BR_WORK}/validated.json" > "${FSS4_BR_WORK}/req_data.json"

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "1" || ! fss4_br_init_dirs "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_br_check_free_space "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "space" "repair" "0" "" "" ""
		return 0
	fi

	local live_file="${FSS4_BR_WORK}/live.json"
	if ! fss4_br_read_live_state "${live_file}" "${txn}"; then
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "dbus" "repair" "0" "" "" ""
		return 0
	fi

	"${FSS4_BR_JQ}" -cn \
		--slurpfile req "${FSS4_BR_WORK}/req_data.json" \
		--slurpfile live "${live_file}" '
		($req[0]) as $d | ($live[0]) as $s
		| if ($d.baseRevision != $s.savedRevision) or ($d.baseRevision != $s.epoch.savedRevision) then
			{code:"CONFLICT", path:"baseRevision", retry:"preview", writes:0, requestId:null,
			 expected:($s.savedRevision|tostring), observed:($d.baseRevision|tostring)}
		  elif ($d.epoch.bootId != $s.bootId) then
			{code:"CONFLICT", path:"bootId", retry:"preview", writes:0, requestId:null,
			 expected:$s.bootId, observed:$d.epoch.bootId}
		  else
			( [ "bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest" ]
			  | map(select(. as $k | $d.epoch[$k] != $s.epoch[$k])) ) as $diffKeys
			| if ($diffKeys | length) > 0 then
				($diffKeys[0]) as $k
				| {code:"CONFLICT", path:"epoch", retry:"preview", writes:0, requestId:null,
				   expected:(if $s.epoch[$k] == null then null else ($s.epoch[$k]|tostring) end),
				   observed:(if $d.epoch[$k] == null then null else ($d.epoch[$k]|tostring) end)}
			  elif ($d.changes | length) == 0 then
				if ($d.op == "apply" and (($s.loadedDns == null) or ($s.dnsBefore != $s.loadedDns))) then {ok:true}
				else {code:"NO_CHANGE", path:"changes", retry:"preview", writes:0, requestId:null, expected:null, observed:null} end
			  elif ($d.changes[0].before != $s.dnsBefore) then
				{code:"CONFLICT", path:"changes.0.before", retry:"preview", writes:0, requestId:null,
				 expected:$s.dnsBefore,
				 observed:(if ($d.changes[0].before == "1" or $d.changes[0].before == "2") then $d.changes[0].before else "redacted" end)}
			  elif ($d.changes[0].after == $s.dnsBefore) then
				{code:"NO_CHANGE", path:"changes.0.after", retry:"preview", writes:0, requestId:null, expected:null, observed:null}
			  else {ok:true} end
		  end
	' > "${FSS4_BR_WORK}/check.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "store" "repair" "0" "" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e 'has("ok")' "${FSS4_BR_WORK}/check.json" >/dev/null 2>&1; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/check.json"
		return 0
	fi

	"${FSS4_BR_JQ}" -cn \
		--slurpfile req "${FSS4_BR_WORK}/req_data.json" \
		--slurpfile live "${live_file}" '
		($req[0]) as $d | ($live[0]) as $s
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
				inputHandle: null,
				grantId: $d.grantId,
				effects: $effects,
				snapshotId: $s.snapshotId
			}
		}
	' > "${FSS4_BR_WORK}/plan_core.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "plan" "repair" "0" "" "" ""
		return 0
	}

	"${FSS4_BR_JQ}" -jcS '.canonical' "${FSS4_BR_WORK}/plan_core.json" > "${FSS4_BR_WORK}/canonical.json" || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "canonical" "repair" "0" "" "" ""
		return 0
	}
	local input_digest="" plan_id="" now_ep="" expires_at=""
	input_digest="$(fss4_sha256_stdin "${FSS4_BR_SHA}" < "${FSS4_BR_WORK}/canonical.json")" || {
		fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""
		return 0
	}
	plan_id="P${input_digest}"
	now_ep="$(fss4_br_now_epoch || true)"
	if [ -n "${now_ep}" ]; then
		expires_at="$(fss4_br_epoch_plus_300_iso "${now_ep}" || true)"
	fi

	"${FSS4_BR_JQ}" -cn \
		--slurpfile p "${FSS4_BR_WORK}/plan_core.json" \
		--arg inputDigest "${input_digest}" \
		--arg planId "${plan_id}" \
		--arg expiresAt "${expires_at}" \
		--argjson ttl "${FSS4_BR_TTL_SEC}" '
		{ v: 1,
		  method: "change.preview",
		  kind: "response",
		  data: ($p[0].core + {
		    planId: $planId,
		    inputDigest: $inputDigest,
		    expiresAt: (if $expiresAt == "" then null else $expiresAt end),
		    ttlSec: $ttl
		  }) }
	' > "${FSS4_BR_WORK}/resp.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "response" "repair" "0" "" "" ""
		return 0
	}

	"${FSS4_BR_JQ}" -cn \
		--slurpfile resp "${FSS4_BR_WORK}/resp.json" \
		--slurpfile live "${live_file}" \
		--argjson created "${now_ep:-null}" '
		{
			schema: 1,
			kind: "fss4-real-plan",
			planId: $resp[0].data.planId,
			inputDigest: $resp[0].data.inputDigest,
			dnsBefore: $live[0].dnsBefore,
			loadedDnsBefore: $live[0].loadedDns,
			savedBefore: $live[0].savedRevision,
			loadedBefore: $live[0].loadedRevision,
			bootId: $live[0].bootId,
			wanEpoch: $live[0].wanEpoch,
			runEpoch: $live[0].runEpoch,
			createdAtEpoch: $created,
			plan: $resp[0].data
		}
	' > "${FSS4_BR_WORK}/plan_rec.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plans" "repair" "0" "" "" ""
		return 0
	}

	if ! fss4_br_atomic_copy_json "${txn}/plans/${plan_id}.json" "${FSS4_BR_WORK}/plan_rec.json"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plans" "repair" "0" "" "" ""
		return 0
	fi
	cat "${FSS4_BR_WORK}/resp.json"
	return 0
)

# --- Validate confirm / query request envelope ---
fss4_br_validate_txn_req() {
	local method="$1" req_file="$2"
	local dup=""
	dup="$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${req_file}" 2>/dev/null || true)"
	if [ "${dup}" != "false" ]; then
		printf '%s\n' '{"code":"INVALID_REQUEST","path":"request","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}' > "${FSS4_BR_WORK}/fault.json"
		return 1
	fi
	"${FSS4_BR_JQ}" -s --arg method "${method}" '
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
	' "${req_file}" > "${FSS4_BR_WORK}/validated.json" 2>/dev/null || return 1
	if "${FSS4_BR_JQ}" -e 'has("__ok")' "${FSS4_BR_WORK}/validated.json" >/dev/null 2>&1; then
		"${FSS4_BR_JQ}" -c '.__ok' "${FSS4_BR_WORK}/validated.json" > "${FSS4_BR_WORK}/data.json" 2>/dev/null
		return 0
	fi
	"${FSS4_BR_JQ}" -c '.' "${FSS4_BR_WORK}/validated.json" > "${FSS4_BR_WORK}/fault.json" 2>/dev/null
	return 1
}

# --- Endpoint 3: change.confirm (real dns.plan -> ss_basic_dns_plan) ---
fss4_br_change_confirm() (
	umask 077
	local method="change.confirm"
	local req_in="${1:-}" op_override="${2:-}"
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	[ -n "${FSS4_BR_JQ}" ] && [ -x "${FSS4_BR_JQ}" ] || { fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 0; }
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	[ -n "${FSS4_BR_SHA}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_BR_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_BR_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	[ -n "${FSS4_BR_FLOCK}" ] && [ -x "${FSS4_BR_FLOCK}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "flock" "repair" "0" "" "" ""; return 0; }

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-conf")" || { fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true

	local locked=0
	fss4_br_confirm_cleanup() {
		local rc=$?
		if [ "${locked}" = "1" ]; then
			"${FSS4_BR_FLOCK}" -u 9 >/dev/null 2>&1 || true
			locked=0
		fi
		{ exec 9>&-; } 2>/dev/null || true
		rm -rf "${FSS4_BR_WORK}" 2>/dev/null || true
		exit "${rc}"
	}
	trap fss4_br_confirm_cleanup EXIT
	trap 'exit 1' HUP INT TERM

	if [ -n "${req_in}" ] && [ -f "${req_in}" ]; then
		cp "${req_in}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	else
		cat > "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	fi

	if ! fss4_br_validate_txn_req "${method}" "${FSS4_BR_WORK}/req.raw"; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/fault.json"
		return 0
	fi

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "1" || ! fss4_br_init_dirs "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "" "" ""
		return 0
	fi
	if ! fss4_br_check_free_space "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "space" "repair" "0" "" "" ""
		return 0
	fi
	FSS4_BR_TXN_ROOT="${txn}"

	local rid="" planId="" digest="" req_hash="" operator=""
	rid="$("${FSS4_BR_JQ}" -r '.requestId' "${FSS4_BR_WORK}/data.json")"
	planId="$("${FSS4_BR_JQ}" -r '.planId' "${FSS4_BR_WORK}/data.json")"
	digest="$("${FSS4_BR_JQ}" -r '.inputDigest' "${FSS4_BR_WORK}/data.json")"
	req_hash="$(fss4_br_id_key "${rid}")" || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "${rid}" "" ""; return 0; }

	if [ -n "${op_override}" ]; then
		operator="${op_override}"
	elif ! operator="$(fss4_br_get_operator)"; then
		fss4_br_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "" "" ""
		return 0
	fi

	# Fast idempotent replay check before taking lock (even if plan expired!).
	local existing="" lookup_rc=0
	existing="$(fss4_br_lookup_existing "${rid}" "${planId}" "${digest}" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
	if fss4_br_handle_lookup "${method}" "${lookup_rc}" "${existing}" "${rid}"; then
		return 0
	fi

	# Acquire unified writer lock (/var/lock/fss4.writer or /tmp/var/lock/fss4.writer, fd 9, retained, non-blocking).
	local lock_file=""
	lock_file="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)" 2>/dev/null || true)"
	if [ -z "${lock_file}" ] || [ -L "${lock_file}" ] || fss4_path_has_symlink "${lock_file}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	mkdir -p "${lock_file%/*}" 2>/dev/null || true
	if ! { exec 9>>"${lock_file}"; } 2>/dev/null; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	chmod 600 "${lock_file}" 2>/dev/null || true

	local wait_i=0 inflight_obs=""
	while true; do
		if "${FSS4_BR_FLOCK}" -n 9 >/dev/null 2>&1; then
			locked=1
			break
		fi
		existing="$(fss4_br_lookup_existing "${rid}" "${planId}" "${digest}" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
		if fss4_br_handle_lookup "${method}" "${lookup_rc}" "${existing}" "${rid}"; then
			return 0
		fi
		inflight_obs="$(fss4_br_read_inflight_request "${txn}")"
		if [ -n "${inflight_obs}" ] && [ "${inflight_obs}" != "${rid}" ]; then
			fss4_br_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		wait_i=$((wait_i + 1))
		if [ "${wait_i}" -ge 8 ]; then
			fss4_br_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		fss4_sleep_short 9>&-
	done

	# Inside unified writer lock: 1) requestId dedup FIRST.
	existing="$(fss4_br_lookup_existing "${rid}" "${planId}" "${digest}" "${operator}" "1")" && lookup_rc=0 || lookup_rc=$?
	if fss4_br_handle_lookup "${method}" "${lookup_rc}" "${existing}" "${rid}"; then
		return 0
	fi

	# 2) Non-destructive legacy lock probe.
	if fss4_br_legacy_busy; then
		fss4_br_emit_fault "${method}" "BUSY" "legacy_lock" "query" "0" "${rid}" "" "legacy_lock"
		return 0
	fi

	# 3) Plan exists & matches inputDigest & scope strictly dns.plan.
	local plan_rec="${txn}/plans/${planId}.json" plan_file="${FSS4_BR_WORK}/plan_only.json"
	if [ ! -f "${plan_rec}" ] || [ -L "${plan_rec}" ]; then
		fss4_br_emit_fault "${method}" "REPLAN" "planId" "preview" "0" "${rid}" "${planId}" ""
		return 0
	fi
	if ! "${FSS4_BR_JQ}" -e --arg p "${planId}" --arg d "${digest}" \
		'.schema == 1 and .kind == "fss4-real-plan" and .planId == $p and .inputDigest == $d and .plan.planId == $p and .plan.inputDigest == $d' \
		"${plan_rec}" >/dev/null 2>&1; then
		fss4_br_emit_fault "${method}" "REPLAN" "inputDigest" "preview" "0" "${rid}" "" ""
		return 0
	fi
	"${FSS4_BR_JQ}" -c '.plan' "${plan_rec}" > "${plan_file}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "REPLAN" "planId" "preview" "0" "${rid}" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e '.scope == ["dns.plan"]' "${plan_file}" >/dev/null 2>&1; then
		fss4_br_emit_fault "${method}" "SCOPE_DENIED" "scope" "preview" "0" "${rid}" "" ""
		return 0
	fi

	# 4) PLAN_USED check.
	local plan_hash="" used_file="" used_had_prev=0 prior_rid=""
	plan_hash="$(fss4_br_id_key "${planId}")"
	used_file="${txn}/plans-used/${plan_hash}.json"
	if [ -e "${used_file}" ] || [ -L "${used_file}" ]; then
		if [ -L "${used_file}" ] || [ ! -f "${used_file}" ]; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plansUsed" "repair" "0" "${rid}" "" ""
			return 0
		fi
		prior_rid="$("${FSS4_BR_JQ}" -r '.requestId // ""' "${used_file}" 2>/dev/null || true)"
		if [ -n "${prior_rid}" ] && [ "${prior_rid}" != "${rid}" ]; then
			if fss4_br_plan_consumed_by "${prior_rid}" "${txn}"; then
				fss4_br_emit_fault "${method}" "PLAN_USED" "planId" "preview" "0" "${rid}" "${prior_rid}" ""
				return 0
			fi
		fi
		cp "${used_file}" "${FSS4_BR_WORK}/prev_used.json" 2>/dev/null || {
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "plansUsed" "repair" "0" "${rid}" "" ""
			return 0
		}
		used_had_prev=1
	fi

	# 5) Guard and unfinished/unknown blocker check (blocks conflicting writes until manual reconcile).
	if fss4_br_guard_blocks "${txn}"; then
		local g_st=""
		g_st="$(fss4_br_guard_state "${txn}")"
		fss4_br_emit_fault "${method}" "CONFLICT" "guard" "reconcile" "0" "${rid}" "unchanged" "${g_st}"
		return 0
	fi
	local blocker=""
	blocker="$(fss4_br_find_blocker "${txn}" "${rid}")" || blocker=""
	if [ -n "${blocker}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "guard" "reconcile" "0" "${rid}" "unchanged" "${blocker}"
		return 0
	fi

	# 6) Plan TTL check (300s, clock must be trusted).
	local created_at="" expires_at="" now_ep="" age=0
	created_at="$("${FSS4_BR_JQ}" -r '.createdAtEpoch // empty' "${plan_rec}" 2>/dev/null || true)"
	expires_at="$("${FSS4_BR_JQ}" -r '.expiresAt // empty' "${plan_file}" 2>/dev/null || true)"
	now_ep="$(fss4_br_now_epoch || true)"
	if [ -z "${now_ep}" ] || [ -z "${created_at}" ] || [ -z "${expires_at}" ] || ! fss4_br_is_uint "${created_at}"; then
		fss4_br_emit_fault "${method}" "EXPIRED" "planId" "preview" "0" "${rid}" "" ""
		return 0
	fi
	age=$((now_ep - created_at))
	if [ "${age}" -lt 0 ] || [ "${age}" -ge "${FSS4_BR_TTL_SEC}" ]; then
		fss4_br_emit_fault "${method}" "EXPIRED" "planId" "preview" "0" "${rid}" "" ""
		return 0
	fi

	# 7) Re-read REAL dbus + real-state.json inside lock and verify ALL 7 epoch fields, loadedDnsBefore, and actualDbusDns.
	local live_file="${FSS4_BR_WORK}/live_lock.json"
	if ! fss4_br_read_live_state "${live_file}" "${txn}"; then
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "dbus" "repair" "0" "${rid}" "" ""
		return 0
	fi
	local live_boot="" plan_boot="" live_saved="" plan_saved="" live_dns="" live_ldns="" live_loaded=""
	local live_wan="" live_run="" live_res="" live_cap="" live_enable="" plan_ldns_before=""
	live_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
	plan_boot="$("${FSS4_BR_JQ}" -r '.epoch.bootId' "${plan_file}")"
	if [ "${live_boot}" != "${plan_boot}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "bootId" "preview" "0" "${rid}" "${live_boot}" "${plan_boot}"
		return 0
	fi
	live_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
	plan_saved="$("${FSS4_BR_JQ}" -r '.baseRevision' "${plan_file}")"
	if [ "${live_saved}" != "${plan_saved}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "baseRevision" "preview" "0" "${rid}" "${live_saved}" "${plan_saved}"
		return 0
	fi
	"${FSS4_BR_JQ}" -cn --slurpfile p "${plan_file}" --slurpfile live "${live_file}" --arg rid "${rid}" '
		($p[0].epoch) as $pe | ($live[0].epoch) as $le |
		( [ "bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest" ]
		  | map(select(. as $k | $pe[$k] != $le[$k])) ) as $diffKeys
		| if ($diffKeys | length) > 0 then
			($diffKeys[0]) as $k
			| {code:"CONFLICT", path:"epoch", retry:"preview", writes:0, requestId:$rid,
			   expected:(if $le[$k] == null then null else ($le[$k]|tostring) end),
			   observed:(if $pe[$k] == null then null else ($pe[$k]|tostring) end)}
		  else {ok:true} end
	' > "${FSS4_BR_WORK}/lock_epoch_check.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "epoch" "repair" "0" "${rid}" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e 'has("ok")' "${FSS4_BR_WORK}/lock_epoch_check.json" >/dev/null 2>&1; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/lock_epoch_check.json"
		return 0
	fi

	live_dns="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${live_file}")"
	live_ldns="$("${FSS4_BR_JQ}" -r '.loadedDns // ""' "${live_file}")"
	plan_ldns_before="$("${FSS4_BR_JQ}" -r '.loadedDnsBefore // ""' "${plan_rec}")"
	if [ "${live_ldns}" != "${plan_ldns_before}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "epoch" "preview" "0" "${rid}" "${live_ldns}" "${plan_ldns_before}"
		return 0
	fi
	live_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${live_file}")"
	live_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
	live_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
	live_res="$("${FSS4_BR_JQ}" -r '.resourceDigest' "${live_file}")"
	live_cap="$("${FSS4_BR_JQ}" -r '.capabilityDigest' "${live_file}")"
	live_enable="$("${FSS4_BR_JQ}" -r '.serviceEnabled | tostring' "${live_file}")"

	local op="" changes_len="" expected_before="" target_dns=""
	op="$("${FSS4_BR_JQ}" -r '.op' "${plan_file}")"
	changes_len="$("${FSS4_BR_JQ}" -r '.changes | length' "${plan_file}")"
	if [ "${changes_len}" = "1" ]; then
		expected_before="$("${FSS4_BR_JQ}" -r '.changes[0].before' "${plan_file}")"
		target_dns="$("${FSS4_BR_JQ}" -r '.changes[0].after' "${plan_file}")"
		if [ "${live_dns}" != "${expected_before}" ]; then
			fss4_br_emit_fault "${method}" "CONFLICT" "changes.0.before" "preview" "0" "${rid}" "${live_dns}" "${expected_before}"
			return 0
		fi
		if [ "${target_dns}" = "${live_dns}" ]; then
			fss4_br_emit_fault "${method}" "NO_CHANGE" "changes.0.after" "preview" "0" "${rid}" "" ""
			return 0
		fi
	else
		expected_before="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${plan_rec}")"
		target_dns="${live_dns}"
		if [ "${live_dns}" != "${expected_before}" ]; then
			fss4_br_emit_fault "${method}" "CONFLICT" "changes" "preview" "0" "${rid}" "${live_dns}" "${expected_before}"
			return 0
		fi
		if [ "${op}" != "apply" ] || { [ -n "${live_ldns}" ] && [ "${live_dns}" = "${live_ldns}" ]; }; then
			fss4_br_emit_fault "${method}" "CONFLICT" "changes" "preview" "0" "${rid}" "" ""
			return 0
		fi
	fi

	# 8) Write & read back verified recovery point BEFORE any business write!
	local rec_build="${FSS4_BR_WORK}/recovery.build.json" latest_build="${FSS4_BR_WORK}/latest.build.json"
	local rec_target="${txn}/recovery/${planId}.json"
	"${FSS4_BR_JQ}" -cn \
		--arg planId "${planId}" --arg dnsBefore "${live_dns}" --arg ldns "${live_ldns}" \
		--argjson sb "${live_saved}" --argjson lb "${live_loaded}" \
		--arg boot "${live_boot}" --argjson wan "${live_wan}" --argjson run "${live_run}" \
		--argjson created "${now_ep}" '
		{
			schema: 1,
			kind: "fss4-real-preimage-recovery",
			verified: true,
			planId: $planId,
			dnsBefore: $dnsBefore,
			loadedDnsBefore: (if $ldns == "" then null else $ldns end),
			savedBefore: $sb,
			loadedBefore: $lb,
			bootId: $boot,
			wanEpoch: $wan,
			runEpoch: $run,
			createdAtEpoch: $created
		}
	' > "${rec_build}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	}
	if ! fss4_br_atomic_copy_json "${rec_target}" "${rec_build}" || \
	   ! "${FSS4_BR_JQ}" -e --arg p "${planId}" --arg db "${live_dns}" --argjson sb "${live_saved}" \
		'.verified == true and .planId == $p and .dnsBefore == $db and .savedBefore == $sb' "${rec_target}" >/dev/null 2>&1; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	fi
	"${FSS4_BR_JQ}" -cn --arg p "${planId}" --arg f "${planId}.json" \
		--argjson sb "${live_saved}" --argjson created "${now_ep}" '
		{schema:1, planId:$p, file:$f, savedBefore:$sb, verified:true, createdAtEpoch:$created}
	' > "${latest_build}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	}
	if ! fss4_br_atomic_copy_json "${txn}/recovery/latest.json" "${latest_build}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	fi

	# 9) Persist accepted task + requests index + plans-used + inflight atomically BEFORE business write!
	local task_path="${txn}/tasks/${req_hash}.json"
	"${FSS4_BR_JQ}" -cn \
		--arg rid "${rid}" --arg opid "${operator}" --arg pid "${planId}" --arg dig "${digest}" \
		--arg op "${op}" --arg tdns "${target_dns}" --arg odns "${live_dns}" --arg ldns "${live_ldns}" \
		--arg boot "${live_boot}" --argjson wan "${live_wan}" --argjson runEp "${live_run}" \
		--argjson sb "${live_saved}" --argjson lb "${live_loaded}" --argjson created "${now_ep}" '
		{
			schema: 1, requestId: $rid, operatorId: $opid, planId: $pid, inputDigest: $dig,
			scope: "dns.plan", op: $op, targetDns: $tdns, beforeDns: $odns,
			loadedDnsBefore: (if $ldns == "" then null else $ldns end),
			bootId: $boot, wanEpoch: $wan, runEpoch: $runEp,
			savedBefore: $sb, loadedBefore: $lb, createdAtEpoch: $created,
			stage: "accepted", terminal: false, runStarted: false,
			businessWrites: 0, verified: false, stages: []
		}
	' > "${FSS4_BR_WORK}/task.base.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
		return 0
	}

	local acc_rec="${FSS4_BR_WORK}/rec.accepted.json"
	if ! fss4_br_build_receipt "${acc_rec}" "${rid}" "accepted" "${live_saved}" "${live_loaded}" "${live_run}" \
		"pending" "skipped" "skipped" "skipped" "unchanged" "not_required" "query" "" "" "${live_boot}" "${live_wan}" || \
	   ! fss4_br_persist_stage "${task_path}" "accepted" "false" "${acc_rec}" 0 "false" "false"; then
		fss4_br_cleanup_prebusiness "${txn}" "${req_hash}" "${plan_hash}" "${used_had_prev}" || true
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
		return 0
	fi

	"${FSS4_BR_JQ}" -cn --arg rid "${rid}" --arg opid "${operator}" --arg pid "${planId}" --arg dig "${digest}" \
		--argjson sb "${live_saved}" --arg boot "${live_boot}" --argjson wan "${live_wan}" \
		--argjson runEp "${live_run}" --argjson created "${now_ep}" \
		'{schema:1, requestId:$rid, operatorId:$opid, planId:$pid, inputDigest:$dig, savedBefore:$sb, bootId:$boot, wanEpoch:$wan, runEpoch:$runEp, createdAtEpoch:$created}' \
		> "${FSS4_BR_WORK}/req_idx.json" 2>/dev/null
	"${FSS4_BR_JQ}" -cn --arg rid "${rid}" --arg pid "${planId}" --argjson created "${now_ep}" \
		'{schema:1, requestId:$rid, planId:$pid, createdAtEpoch:$created}' > "${FSS4_BR_WORK}/plan_used.json" 2>/dev/null
	"${FSS4_BR_JQ}" -cn --arg rid "${rid}" '{schema:1, requestId:$rid}' > "${FSS4_BR_WORK}/inflight.json" 2>/dev/null

	if ! fss4_br_atomic_copy_json "${used_file}" "${FSS4_BR_WORK}/plan_used.json" || \
	   ! fss4_br_atomic_copy_json "${txn}/requests/${req_hash}.json" "${FSS4_BR_WORK}/req_idx.json" || \
	   ! fss4_br_atomic_copy_json "${txn}/inflight.json" "${FSS4_BR_WORK}/inflight.json"; then
		fss4_br_cleanup_prebusiness "${txn}" "${req_hash}" "${plan_hash}" "${used_had_prev}" || true
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "requests" "repair" "0" "${rid}" "" ""
		return 0
	fi

	fss4_br_hold_if_requested "accepted"

	if ! fss4_br_mark_run_started "${task_path}"; then
		fss4_br_cleanup_prebusiness "${txn}" "${req_hash}" "${plan_hash}" "${used_had_prev}" || true
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
		return 0
	fi

	# 10) Execute real save (ONLY dbus set ss_basic_dns_plan).
	local need_dbus_write=0 new_saved="${live_saved}"
	if [ "${changes_len}" = "1" ]; then
		need_dbus_write=1
	fi
	if [ "${need_dbus_write}" = "1" ]; then
		new_saved=$((live_saved + 1))
		if ! fss4_br_dbus_set_dns_plan "${target_dns}"; then
			local fail_rec="${FSS4_BR_WORK}/rec.dbus_fail.json"
			fss4_br_unknown_receipt "${fail_rec}" "${rid}" "${live_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "DBUS_WRITE_FAILED" "dbus" || true
			fss4_br_persist_stage "${task_path}" "unknown" "true" "${fail_rec}" 0 "false" "true" || true
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_br_emit_receipt_file "${method}" "${fail_rec}"
			return 0
		fi
		if ! fss4_br_write_real_state "${txn}" "${new_saved}" "${live_loaded}" "${live_ldns}" "${live_boot}" "${live_wan}" "${live_run}" "${live_res}" "${live_cap}" "${rid}" "${target_dns}"; then
			local rs_fail="${FSS4_BR_WORK}/rec.rs_fail.json"
			fss4_br_unknown_receipt "${rs_fail}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "STATE_WRITE_FAILED" "state" || true
			fss4_br_persist_stage "${task_path}" "unknown" "true" "${rs_fail}" 1 "false" "true" || true
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_br_emit_receipt_file "${method}" "${rs_fail}"
			return 0
		fi
		local saved_rec="${FSS4_BR_WORK}/rec.saved.json"
		if ! fss4_br_build_receipt "${saved_rec}" "${rid}" "saved" "${new_saved}" "${live_loaded}" "${live_run}" \
			"pending" "skipped" "skipped" "skipped" "unchanged" "not_required" "query" "" "" "${live_boot}" "${live_wan}" || \
		   ! fss4_br_persist_stage "${task_path}" "saved" "false" "${saved_rec}" 1 "true" "true"; then
			local sp_fail="${FSS4_BR_WORK}/rec.sp_fail.json"
			fss4_br_unknown_receipt "${sp_fail}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "SAVED_STAGE_PERSIST_FAILED" "tasks" || true
			fss4_br_persist_stage "${task_path}" "unknown" "true" "${sp_fail}" 1 "false" "true" || true
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_br_emit_receipt_file "${method}" "${sp_fail}"
			return 0
		fi
	fi

	local out_rec="${FSS4_BR_WORK}/rec.terminal.json"

	# Real op == "save": NEVER reload, NEVER touch loadedRevision/runEpoch/loadedDns.
	if [ "${op}" = "save" ]; then
		if ! fss4_br_build_receipt "${out_rec}" "${rid}" "saved_only" "${new_saved}" "${live_loaded}" "${live_run}" \
			"pending" "skipped" "skipped" "skipped" "unchanged" "not_required" "apply" "" "" "${live_boot}" "${live_wan}" || \
		   ! fss4_br_persist_stage "${task_path}" "saved_only" "true" "${out_rec}" "${need_dbus_write}" "true" "true"; then
			fss4_br_unknown_receipt "${out_rec}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "SAVED_ONLY_PERSIST_FAILED" "tasks" || true
			fss4_br_persist_stage "${task_path}" "unknown" "true" "${out_rec}" "${need_dbus_write}" "false" "true" || true
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_br_sync_path "${txn}" || true
		fss4_br_compact_completed "${txn}" || true
		fss4_br_emit_receipt_file "${method}" "${out_rec}"
		return 0
	fi

	# Real op == "apply": if service disabled (ss_basic_enable != "1"), do NOT fabricate loaded!
	if [ "${live_enable}" != "true" ]; then
		if ! fss4_br_build_receipt "${out_rec}" "${rid}" "saved_only" "${new_saved}" "${live_loaded}" "${live_run}" \
			"skipped" "skipped" "skipped" "skipped" "unchanged" "not_required" "apply" "SERVICE_STOPPED" "service" "${live_boot}" "${live_wan}" || \
		   ! fss4_br_persist_stage "${task_path}" "saved_only" "true" "${out_rec}" "${need_dbus_write}" "true" "true"; then
			fss4_br_unknown_receipt "${out_rec}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "SERVICE_STOPPED_PERSIST_FAILED" "tasks" || true
			fss4_br_persist_stage "${task_path}" "unknown" "true" "${out_rec}" "${need_dbus_write}" "false" "true" || true
		fi
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_br_sync_path "${txn}" || true
		fss4_br_compact_completed "${txn}" || true
		fss4_br_emit_receipt_file "${method}" "${out_rec}"
		return 0
	fi

	# Checkpoint loading BEFORE invoking reload_dns_process.
	local load_rec="${FSS4_BR_WORK}/rec.loading.json"
	if ! fss4_br_build_receipt "${load_rec}" "${rid}" "loading" "${new_saved}" "${live_loaded}" "${live_run}" \
		"pending" "skipped" "skipped" "skipped" "unchanged" "not_required" "query" "" "" "${live_boot}" "${live_wan}" || \
	   ! fss4_br_persist_stage "${task_path}" "loading" "false" "${load_rec}" "${need_dbus_write}" "false" "true"; then
		fss4_br_unknown_receipt "${out_rec}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "LOADING_STAGE_PERSIST_FAILED" "tasks" || true
		fss4_br_persist_stage "${task_path}" "unknown" "true" "${out_rec}" "${need_dbus_write}" "false" "true" || true
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_br_emit_receipt_file "${method}" "${out_rec}"
		return 0
	fi
	fss4_br_hold_if_requested "loading"

	# 11) Invoke real DNS reload + 3-stage verification.
	local apply_ok=1 fail_code="" fail_path="" c_udp="skipped" c_tcp="skipped" c_qry="skipped"
	if ! fss4_br_reload_dns_process; then
		apply_ok=0
		fail_code="DNS_RELOAD_FAILED"
		fail_path="reload"
	else
		if fss4_br_verify_dns_3stage "${target_dns}"; then
			c_udp="${FSS4_BR_V_UDP}"
			c_tcp="${FSS4_BR_V_TCP}"
			c_qry="${FSS4_BR_V_QUERY}"
		else
			apply_ok=0
			c_udp="${FSS4_BR_V_UDP}"
			c_tcp="${FSS4_BR_V_TCP}"
			c_qry="${FSS4_BR_V_QUERY}"
			fail_code="${FSS4_BR_V_FAIL_CODE}"
			fail_path="${FSS4_BR_V_FAIL_PATH}"
		fi
	fi

	if [ "${apply_ok}" = "1" ]; then
		local new_run=$((live_run + 1)) new_loaded="${new_saved}"
		local daemon="" port=""
		daemon="$(fss4_br_dns_daemon_for_plan "${target_dns}")"
		port="$(fss4_br_dns_port)"
		if fss4_br_write_dns_runtime "${txn}" "${target_dns}" "${daemon}" "${port}" "${new_saved}" "${new_loaded}" "${new_run}" "${live_boot}" "${live_wan}" "${rid}" && \
		   fss4_br_write_real_state "${txn}" "${new_saved}" "${new_loaded}" "${target_dns}" "${live_boot}" "${live_wan}" "${new_run}" "${live_res}" "${live_cap}" "${rid}" "${target_dns}" && \
		   fss4_br_verify_real_state "${txn}" "${new_saved}" "${new_loaded}" "${target_dns}" "${new_run}" "${live_boot}" "${live_wan}" && \
		   fss4_br_verify_dns_runtime "${txn}" "${target_dns}" "${new_loaded}" "${new_run}" "${live_boot}" "${live_wan}" "${rid}" && \
		   fss4_br_build_receipt "${out_rec}" "${rid}" "loaded" "${new_saved}" "${new_loaded}" "${new_run}" \
			"verified" "verified" "verified" "verified" "unchanged" "not_required" "none" "" "" "${live_boot}" "${live_wan}" && \
		   fss4_br_persist_stage "${task_path}" "loaded" "true" "${out_rec}" "${need_dbus_write}" "true" "true"; then
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_br_sync_path "${txn}" || true
			fss4_br_compact_completed "${txn}" || true
			fss4_br_emit_receipt_file "${method}" "${out_rec}"
			return 0
		fi
		# Post-verify persistence or readback failed -> Fail-Closed unknown + reconcile.
		fss4_br_set_guard_and_verify "unknown" "${rid}" "RUNTIME_READBACK_FAILED" "${FSS4_BR_WORK}/g_rb.txt"
		fss4_br_unknown_receipt "${out_rec}" "${rid}" "${new_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "RUNTIME_READBACK_FAILED" "runtime" || true
		fss4_br_persist_stage "${task_path}" "unknown" "true" "${out_rec}" "${need_dbus_write}" "false" "true" || true
		rm -f "${txn}/inflight.json" 2>/dev/null || true
		fss4_br_sync_path "${txn}" || true
		fss4_br_emit_receipt_file "${method}" "${out_rec}"
		return 0
	fi

	# 12) Reload or verification stage failed -> Reverse Compensation & Fail-Closed Protection.
	local rb_ok=0 rb_status="unavailable" comp_saved="${new_saved}" rollback_wrote=0 total_bwrites="${need_dbus_write}"
	if [ "${live_ldns}" = "1" ] || [ "${live_ldns}" = "2" ]; then
		rb_status="failed"
		local cur_db="" db_restored=1
		cur_db="$(fss4_br_dbus_get ss_basic_dns_plan)"
		if [ "${cur_db}" != "${live_ldns}" ]; then
			if fss4_br_dbus_set_dns_plan "${live_ldns}"; then
				rollback_wrote=1
				total_bwrites=$((need_dbus_write + rollback_wrote))
				comp_saved=$((new_saved + 1))
				if ! fss4_br_write_real_state "${txn}" "${comp_saved}" "${live_loaded}" "${live_ldns}" "${live_boot}" "${live_wan}" "${live_run}" "${live_res}" "${live_cap}" "${rid}" "${live_ldns}"; then
					db_restored=0
					fail_code="STATE_WRITE_FAILED"
					fail_path="state"
				fi
			else
				db_restored=0
			fi
		fi
		if [ "${db_restored}" = "1" ] && fss4_br_reload_dns_process && fss4_br_verify_dns_3stage "${live_ldns}"; then
			rb_ok=1
			rb_status="restored"
		fi
	fi

	if [ "${rb_ok}" = "1" ]; then
		if fss4_br_build_receipt "${out_rec}" "${rid}" "old_running" "${comp_saved}" "${live_loaded}" "${live_run}" \
			"restored" "${c_udp}" "${c_tcp}" "${c_qry}" "unchanged" "restored" "preview" "${fail_code}" "${fail_path}" "${live_boot}" "${live_wan}" && \
		   fss4_br_persist_stage "${task_path}" "old_running" "true" "${out_rec}" "${total_bwrites}" "true" "true"; then
			rm -f "${txn}/inflight.json" 2>/dev/null || true
			fss4_br_sync_path "${txn}" || true
			fss4_br_compact_completed "${txn}" || true
			fss4_br_emit_receipt_file "${method}" "${out_rec}"
			return 0
		fi
		rb_ok=0
		rb_status="failed"
		fail_code="ROLLBACK_PERSIST_FAILED"
		fail_path="tasks"
	fi

	# Compensation failed or old DNS unverified -> Fail-Closed guard + protected/unknown + loadedRevision: null.
	fss4_br_set_guard_and_verify "active" "${rid}" "${fail_code}" "${FSS4_BR_WORK}/guard_fail.txt"
	local gstate="" final_state="" cur_obs_dns=""
	gstate="$(cat "${FSS4_BR_WORK}/guard_fail.txt" 2>/dev/null || printf 'unknown')"
	[ "${gstate}" = "active" ] || gstate="unknown"
	cur_obs_dns="$(fss4_br_dbus_get ss_basic_dns_plan)"
	case "${cur_obs_dns}" in 1|2) ;; *) cur_obs_dns="${live_dns}" ;; esac
	if ! fss4_br_write_real_state "${txn}" "${comp_saved}" "null" "" "${live_boot}" "${live_wan}" "${live_run}" "${live_res}" "${live_cap}" "${rid}" "${cur_obs_dns}"; then
		gstate="unknown"
		fss4_br_set_guard_and_verify "unknown" "${rid}" "STATE_WRITE_FAILED" "${FSS4_BR_WORK}/guard_fail2.txt"
		fail_code="STATE_WRITE_FAILED"
		fail_path="state"
	fi
	if [ "${gstate}" = "active" ]; then
		if fss4_br_build_receipt "${out_rec}" "${rid}" "protected" "${comp_saved}" "null" "${live_run}" \
			"failed" "${c_udp}" "${c_tcp}" "${c_qry}" "active" "${rb_status}" "reconcile" "${fail_code}" "${fail_path}" "${live_boot}" "${live_wan}"; then
			final_state="protected"
		else
			gstate="unknown"
		fi
	fi
	if [ "${gstate}" != "active" ]; then
		final_state="unknown"
		fss4_br_unknown_receipt "${out_rec}" "${rid}" "${comp_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "${fail_code}" "${fail_path}" "${rb_status}" || true
	fi
	if ! fss4_br_persist_stage "${task_path}" "${final_state}" "true" "${out_rec}" "${total_bwrites}" "false" "true"; then
		fss4_br_unknown_receipt "${out_rec}" "${rid}" "${comp_saved}" "${live_run}" "${live_boot}" "${live_wan}" "unknown" "TASK_PERSIST_FAILED" "tasks" "${rb_status}" || true
	fi
	rm -f "${txn}/inflight.json" 2>/dev/null || true
	fss4_br_sync_path "${txn}" || true
	fss4_br_emit_receipt_file "${method}" "${out_rec}"
	return 0
)

# --- Endpoint 4: change.query (strictly read-only: zero file writes, zero DBus writes) ---
fss4_br_change_query() (
	umask 077
	local method="change.query"
	local req_in="${1:-}" op_override="${2:-}" rid_arg="${3:-}"
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	[ -n "${FSS4_BR_JQ}" ] && [ -x "${FSS4_BR_JQ}" ] || { fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 0; }
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	[ -n "${FSS4_BR_SHA}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_BR_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_BR_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-query")" || { fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true
	trap 'rm -rf "${FSS4_BR_WORK}"' EXIT
	trap 'exit 1' HUP INT TERM

	local rid=""
	if [ -n "${rid_arg}" ]; then
		if ! fss4_br_is_id "${rid_arg}"; then
			fss4_br_emit_fault "${method}" "INVALID_REQUEST" "requestId" "repair" "0" "" "" ""
			return 0
		fi
		rid="${rid_arg}"
	else
		if [ -n "${req_in}" ] && [ -f "${req_in}" ]; then
			cp "${req_in}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
		else
			cat > "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
		fi
		if ! fss4_br_validate_txn_req "${method}" "${FSS4_BR_WORK}/req.raw"; then
			fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/fault.json"
			return 0
		fi
		rid="$("${FSS4_BR_JQ}" -r '.requestId' "${FSS4_BR_WORK}/data.json")"
	fi

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ]; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if [ ! -e "${txn}" ]; then
		fss4_br_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "0" "${rid}" "" ""
		return 0
	fi
	if ! fss4_br_check_dir_path "${txn}" "0"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
		return 0
	fi
	local sub=""
	for sub in requests tasks; do
		if [ -L "${txn}/${sub}" ] || [ -f "${txn}/${sub}" ]; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "${sub}" "repair" "0" "${rid}" "" ""
			return 0
		fi
		if [ ! -d "${txn}/${sub}" ]; then
			fss4_br_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "0" "${rid}" "" ""
			return 0
		fi
	done
	FSS4_BR_TXN_ROOT="${txn}"

	local operator=""
	if [ -n "${op_override}" ]; then
		operator="${op_override}"
	elif ! operator="$(fss4_br_get_operator)"; then
		fss4_br_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "" "" ""
		return 0
	fi

	local rec="" lookup_rc=0
	rec="$(fss4_br_lookup_existing "${rid}" "" "" "${operator}" "0")" && lookup_rc=0 || lookup_rc=$?
	if fss4_br_handle_lookup "${method}" "${lookup_rc}" "${rec}" "${rid}"; then
		return 0
	fi
	fss4_br_emit_fault "${method}" "RECEIPT_UNAVAILABLE" "requestId" "query" "0" "${rid}" "" ""
	return 0
)

# A failed list/get is not evidence of an absent key. Only accept a single
# line and require both DBus views to agree when the key exists.
fss4_br_fo_read() {
	local key="$1" rows="" row="" value=""
	FSS4_FO_EXISTS=0
	FSS4_FO_VALUE=""
	rows="$(dbus list "${key}" 2>/dev/null)" || return 1
	row="$(printf '%s\n' "${rows}" | awk -v k="${key}=" 'index($0,k)==1 {print; n++} END {if(n>1) exit 1}')" || return 1
	[ -n "${row}" ] || return 0
	value="$(dbus get "${key}" 2>/dev/null)" || return 1
	[ "${row}" = "${key}=${value}" ] || return 1
	FSS4_FO_EXISTS=1
	FSS4_FO_VALUE="${value}"
}

fss4_br_fo_matches() {
	fss4_br_fo_read "$1" && [ "${FSS4_FO_EXISTS}" = "$2" ] && [ "${FSS4_FO_VALUE}" = "$3" ]
}

# Only release a failover blocker after the operator has restored the
# complete preimage. DNS health alone cannot prove this. Never replay writes.
fss4_br_fo_restored() {
	local root="$1" task="$2" request="$3" owner="$4" hash="" image="" digest="" key="" prior="" existed="" sc=""
	hash="$(fss4_br_id_key "${request}")" || return 1
	[ "${task}" = "${root}/tasks/${hash}.json" ] || return 1
	image="${root}/recovery/failover-${hash}.json"
	[ -f "${image}" ] && [ ! -L "${image}" ] || return 1
	digest="$(fss4_sha256_stdin "${FSS4_BR_SHA}" < "${image}")" || return 1
	[ "${#digest}" -eq 64 ] || return 1
	fss4_br_fo_read fss_data_schema || return 1
	sc="${FSS4_FO_VALUE:-1}"
	case "${sc}" in 1|2) ;; *) return 1 ;; esac
	"${FSS4_BR_JQ}" -e --arg rid "${request}" --arg op "${owner}" --arg digest "${digest}" \
		--argjson sc "${sc}" --slurpfile img "${image}" '
		.planId == "FO" and .scope == "failover.save" and .operatorId == $op and .recoveryDigest == $digest
		and ($img | length == 1) and ($img[0] | .kind == "fss4-failover-preimage-recovery"
			and .verified == true and .requestId == $rid and .operatorId == $op and .schemaVersion == $sc
			and (.keys | type == "array" and length > 0 and all(.[];
				(.key | type == "string" and test("^[a-z0-9_]+$")) and
				((.existed == false and .priorValue == null) or (.existed == true and (.priorValue | type == "string"))))))
	' "${task}" >/dev/null 2>&1 || return 1
	"${FSS4_BR_JQ}" -r '.keys[].key' "${image}" > "${FSS4_BR_WORK}/restore.keys" || return 1
	while IFS= read -r key; do
		existed="$("${FSS4_BR_JQ}" -r --arg k "${key}" '.keys[] | select(.key==$k) | if .existed then 1 else 0 end' "${image}")" || return 1
		prior="$("${FSS4_BR_JQ}" -r --arg k "${key}" '.keys[] | select(.key==$k) | .priorValue // ""' "${image}")" || return 1
		fss4_br_fo_matches "${key}" "${existed}" "${prior}" || return 1
	done < "${FSS4_BR_WORK}/restore.keys"
}

# --- Endpoint 4b: change.reconcile (live 3-stage verification + guard/blocker reconciliation) ---
fss4_br_change_reconcile() (
	umask 077
	local method="change.reconcile"
	local req_in="${1:-}" op_override="${2:-}"
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	[ -n "${FSS4_BR_JQ}" ] && [ -x "${FSS4_BR_JQ}" ] || { fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 0; }
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	[ -n "${FSS4_BR_SHA}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_BR_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_BR_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	[ -n "${FSS4_BR_FLOCK}" ] && [ -x "${FSS4_BR_FLOCK}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "flock" "repair" "0" "" "" ""; return 0; }

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-reconcile")" || { fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true

	local locked=0
	fss4_br_reconcile_cleanup() {
		local rc=$?
		if [ "${locked}" = "1" ]; then
			"${FSS4_BR_FLOCK}" -u 9 >/dev/null 2>&1 || true
			locked=0
		fi
		{ exec 9>&-; } 2>/dev/null || true
		rm -rf "${FSS4_BR_WORK}" 2>/dev/null || true
		exit "${rc}"
	}
	trap fss4_br_reconcile_cleanup EXIT
	trap 'exit 1' HUP INT TERM

	if [ -n "${req_in}" ] && [ -f "${req_in}" ]; then
		cp "${req_in}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	else
		cat > "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	fi

	local dup_json=""
	dup_json="$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || true)"
	case "${dup_json}" in
		true|false) ;;
		*) fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0 ;;
	esac

	"${FSS4_BR_JQ}" -s --argjson dupKeys "${dup_json}" "${FSS4_BR_RECONCILE_VALIDATE_JQ}" \
		"${FSS4_BR_WORK}/req.raw" > "${FSS4_BR_WORK}/validated.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e 'has("__ok")' "${FSS4_BR_WORK}/validated.json" >/dev/null 2>&1; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/validated.json"
		return 0
	fi
	"${FSS4_BR_JQ}" -c '.__ok' "${FSS4_BR_WORK}/validated.json" > "${FSS4_BR_WORK}/data.json"

	local rid="" reason=""
	rid="$("${FSS4_BR_JQ}" -r '.requestId' "${FSS4_BR_WORK}/data.json")"
	reason="$("${FSS4_BR_JQ}" -r '.reason' "${FSS4_BR_WORK}/data.json")"

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "1" || ! fss4_br_init_dirs "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if ! fss4_br_check_free_space "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "space" "repair" "0" "${rid}" "" ""
		return 0
	fi
	FSS4_BR_TXN_ROOT="${txn}"

	local operator=""
	if [ -n "${op_override}" ]; then
		operator="${op_override}"
	elif ! operator="$(fss4_br_get_operator)"; then
		fss4_br_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "${rid}" "" ""
		return 0
	fi

	local lock_file=""
	lock_file="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)" 2>/dev/null || true)"
	if [ -z "${lock_file}" ] || [ -L "${lock_file}" ] || fss4_path_has_symlink "${lock_file}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	mkdir -p "${lock_file%/*}" 2>/dev/null || true
	if ! { exec 9>>"${lock_file}"; } 2>/dev/null; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	chmod 600 "${lock_file}" 2>/dev/null || true

	local wait_i=0 inflight_obs=""
	while true; do
		if "${FSS4_BR_FLOCK}" -n 9 >/dev/null 2>&1; then
			locked=1
			break
		fi
		inflight_obs="$(fss4_br_read_inflight_request "${txn}")"
		wait_i=$((wait_i + 1))
		if [ "${wait_i}" -ge 8 ]; then
			fss4_br_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		fss4_sleep_short 9>&-
	done

	if fss4_br_legacy_busy; then
		fss4_br_emit_fault "${method}" "BUSY" "legacy_lock" "query" "0" "${rid}" "" "legacy_lock"
		return 0
	fi

	local cf=""
	for cf in "${txn}/guard.json" "${txn}/inflight.json" "${txn}/real-state.json" "${txn}/dns-runtime.json"; do
		if [ -L "${cf}" ] || [ -d "${cf}" ]; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
			return 0
		fi
	done

	local guard_fo="" checked_fo=""
	if [ -e "${txn}/guard.json" ]; then
		if ! guard_fo="$("${FSS4_BR_JQ}" -ers '
			if length != 1 or (.[0].requestId | type) != "string" or (.[0].reason | type) != "string"
			then error("invalid guard")
			elif (.[0].reason | startswith("FAILOVER_")) then .[0].requestId else "" end
		' "${txn}/guard.json" 2>/dev/null)"; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "guard" "repair" "0" "${rid}" "" "corrupt_guard"
			return 0
		fi
	fi
	# Phase A: strictly validate ALL tasks/*.json files BEFORE any disk or state mutations!
	local tf="" dup_t="" t_rid="" blk_n=0
	for tf in "${txn}"/tasks/*.json; do
		[ -e "${tf}" ] || [ -L "${tf}" ] || continue
		if [ -L "${tf}" ] || [ ! -f "${tf}" ] || [ ! -r "${tf}" ]; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "tasks" "repair" "0" "${rid}" "" "corrupt_task"
			return 0
		fi
		if ! dup_t="$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${tf}" 2>/dev/null)" || [ "${dup_t}" != "false" ]; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "tasks" "repair" "0" "${rid}" "" "corrupt_task"
			return 0
		fi
		if ! "${FSS4_BR_JQ}" -es '
			length == 1 and (.[0] | type == "object") and (.[0].requestId | type == "string" and length >= 1 and length <= 128)
		' "${tf}" >/dev/null 2>&1; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "tasks" "repair" "0" "${rid}" "" "corrupt_task"
			return 0
		fi
		if ! t_rid="$("${FSS4_BR_JQ}" -r '
			(.terminal // false) as $term | (.stage // "") as $st | (.receipt.state // "") as $rst |
			((.runStarted // false) | tostring) as $rs |
			if (($term == true and $st == "reconciled" and ((.reconciledBy // "") | length > 0)) | not) and (
				($rst | IN("unknown","protected")) or
				( (($term != true) or ($st | IN("accepted","saved","loading")) or ($rst | IN("accepted","saved","loading")))
				  and ((($st == "accepted") and ($rs == "false")) | not) )
			) then .requestId else "" end
		' "${tf}" 2>/dev/null)"; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "tasks" "repair" "0" "${rid}" "" "corrupt_task"
			return 0
		fi
		if [ -n "${t_rid}" ]; then
			if "${FSS4_BR_JQ}" -e '.planId == "FO" or .scope == "failover.save"' "${tf}" >/dev/null 2>&1; then
				if ! fss4_br_fo_restored "${txn}" "${tf}" "${t_rid}" "${operator}"; then
					fss4_br_emit_fault "${method}" "CONFLICT" "failover" "repair" "0" "${rid}" "" "restore_required"
					return 0
				fi
				[ "${guard_fo}" != "${t_rid}" ] || checked_fo="${t_rid}"
			fi
			blk_n=$((blk_n + 1))
			printf '%s\n' "${tf}" > "${FSS4_BR_WORK}/blk_path_${blk_n}"
			printf '%s\n' "${t_rid}" > "${FSS4_BR_WORK}/blk_rid_${blk_n}"
		fi
	done
	if [ "${guard_fo}" != "${checked_fo}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "failover" "repair" "0" "${rid}" "" "missing_task"
		return 0
	fi

	# Phase B: read live router state & run live 3-stage DNS verification (if running) BEFORE any mutations!
	local live_file="${FSS4_BR_WORK}/live_reconcile.json"
	if ! fss4_br_read_live_state "${live_file}" "${txn}"; then
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "dbus" "repair" "0" "${rid}" "" ""
		return 0
	fi

	local live_dns="" live_saved="" live_run="" live_boot="" live_wan="" live_res="" live_cap="" live_enable=""
	live_dns="$("${FSS4_BR_JQ}" -r '.dnsBefore' "${live_file}")"
	live_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${live_file}")"
	live_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${live_file}")"
	live_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${live_file}")"
	live_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${live_file}")"
	live_res="$("${FSS4_BR_JQ}" -r '.resourceDigest' "${live_file}")"
	live_cap="$("${FSS4_BR_JQ}" -r '.capabilityDigest' "${live_file}")"
	live_enable="$("${FSS4_BR_JQ}" -r '.serviceEnabled | tostring' "${live_file}")"

	local new_run="${live_run}" new_loaded_json="null" daemon="" port=""
	if [ "${live_enable}" = "true" ]; then
		if ! fss4_br_verify_dns_3stage "${live_dns}"; then
			fss4_br_emit_fault "${method}" "RECONCILE_VERIFICATION_FAILED" "${FSS4_BR_V_FAIL_PATH:-dns}" "repair" "0" "${rid}" "" "${FSS4_BR_V_FAIL_CODE:-DNS_VERIFY_FAILED}"
			return 0
		fi
		daemon="$(fss4_br_dns_daemon_for_plan "${live_dns}")" || {
			fss4_br_emit_fault "${method}" "RECONCILE_VERIFICATION_FAILED" "udp" "repair" "0" "${rid}" "" "DNS_UDP_FAILED"
			return 0
		}
		port="$(fss4_br_dns_port)"
		new_run=$((live_run + 1))
		new_loaded_json="${live_saved}"
	fi

	# Phase C: all validations passed -> archive blocking tasks, write runtime/state, verify readback, remove guard!
	local cleared_file="${FSS4_BR_WORK}/cleared_tasks.txt"
	: > "${cleared_file}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
		return 0
	}
	local blk_i=1
	while [ "${blk_i}" -le "${blk_n}" ]; do
		IFS= read -r tf < "${FSS4_BR_WORK}/blk_path_${blk_i}" || tf=""
		IFS= read -r t_rid < "${FSS4_BR_WORK}/blk_rid_${blk_i}" || t_rid=""
		"${FSS4_BR_JQ}" -c --arg rby "${rid}" --arg opid "${operator}" --arg rsn "${reason}" \
			'.terminal = true | .stage = "reconciled" | .reconciledBy = $rby | .reconciledByOperator = $opid | .reconciledReason = $rsn' \
			"${tf}" > "${FSS4_BR_WORK}/task_reconcile.next.json" 2>/dev/null || {
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
			return 0
		}
		if ! fss4_br_atomic_copy_json "${tf}" "${FSS4_BR_WORK}/task_reconcile.next.json"; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "repair" "0" "${rid}" "" ""
			return 0
		fi
		printf '%s\n' "${t_rid}" >> "${cleared_file}"
		blk_i=$((blk_i + 1))
	done

	if [ "${live_enable}" = "true" ]; then
		if ! fss4_br_write_dns_runtime "${txn}" "${live_dns}" "${daemon}" "${port}" "${live_saved}" "${live_saved}" "${new_run}" "${live_boot}" "${live_wan}" "${rid}" || \
		   ! fss4_br_write_real_state "${txn}" "${live_saved}" "${live_saved}" "${live_dns}" "${live_boot}" "${live_wan}" "${new_run}" "${live_res}" "${live_cap}" "${rid}" "${live_dns}" || \
		   ! fss4_br_verify_real_state "${txn}" "${live_saved}" "${live_saved}" "${live_dns}" "${new_run}" "${live_boot}" "${live_wan}" || \
		   ! fss4_br_verify_dns_runtime "${txn}" "${live_dns}" "${live_saved}" "${new_run}" "${live_boot}" "${live_wan}" "${rid}"; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "runtime" "repair" "0" "${rid}" "" ""
			return 0
		fi
	else
		if [ -f "${txn}/dns-runtime.json" ]; then
			rm -f "${txn}/dns-runtime.json" 2>/dev/null || {
				fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "runtime" "repair" "0" "${rid}" "" ""
				return 0
			}
			[ ! -e "${txn}/dns-runtime.json" ] || {
				fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "runtime" "repair" "0" "${rid}" "" ""
				return 0
			}
		fi
		if ! fss4_br_write_real_state "${txn}" "${live_saved}" "null" "" "${live_boot}" "${live_wan}" "${new_run}" "${live_res}" "${live_cap}" "${rid}" "${live_dns}" || \
		   ! "${FSS4_BR_JQ}" -e \
			--arg sr "${live_saved}" --arg obs "${live_dns}" \
			--arg run "${new_run}" --arg boot "${live_boot}" --arg wan "${live_wan}" \
			'type == "object" and .schema == 1 and ((.savedRevision|tostring) == $sr) and (.loadedRevision == null) and (.loadedDns == null) and (.lastObservedDns == $obs) and ((.runEpoch|tostring) == $run) and (.bootId == $boot) and ((.wanEpoch|tostring) == $wan)' \
			"${txn}/real-state.json" >/dev/null 2>&1; then
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "state" "repair" "0" "${rid}" "" ""
			return 0
		fi
	fi

	rm -f "${txn}/inflight.json" "${txn}/guard.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "guard" "repair" "0" "${rid}" "" ""
		return 0
	}
	if [ -e "${txn}/guard.json" ] || [ -L "${txn}/guard.json" ] || [ -e "${txn}/inflight.json" ] || [ -L "${txn}/inflight.json" ]; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "guard" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if ! fss4_br_sync_path "${txn}/tasks" || ! fss4_br_sync_path "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "sync" "repair" "0" "${rid}" "" ""
		return 0
	fi

	local cleared_json="${FSS4_BR_WORK}/cleared_tasks.json"
	"${FSS4_BR_JQ}" -R -s 'split("\n") | map(select(length > 0)) | unique | sort' "${cleared_file}" > "${cleared_json}" 2>/dev/null || {
		printf '[]\n' > "${cleared_json}"
	}

	"${FSS4_BR_JQ}" -cn \
		--arg rid "${rid}" \
		--argjson sr "${live_saved}" \
		--argjson lr "${new_loaded_json}" \
		--argjson run "${new_run}" \
		--arg boot "${live_boot}" \
		--argjson wan "${live_wan}" \
		--arg dns "${live_dns}" \
		--argjson sen "${live_enable}" \
		--slurpfile ct "${cleared_json}" '
		{
			v: 1,
			method: "change.reconcile",
			kind: "response",
			data: {
				requestId: $rid,
				reconciled: true,
				guardState: "unchanged",
				savedRevision: $sr,
				loadedRevision: $lr,
				runEpoch: $run,
				bootId: $boot,
				wanEpoch: $wan,
				dnsPlan: $dns,
				serviceEnabled: $sen,
				clearedTasks: $ct[0],
				writes: 0
			}
		}
	' 2>/dev/null || fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "response" "repair" "0" "${rid}" "" ""
	return 0
)

# --- Endpoint 4c: failover.save (atomic allowlisted DBus write + exact readback + reverse compensation) ---
fss4_br_failover_save() (
	umask 077
	local method="failover.save"
	local req_in="${1:-}" op_override="${2:-}"
	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	[ -n "${FSS4_BR_JQ}" ] && [ -x "${FSS4_BR_JQ}" ] || { fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair"; return 0; }
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	[ -n "${FSS4_BR_SHA}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" ""; return 0; }
	if [ -n "${FSS4_FLOCK_BIN:-}" ]; then
		FSS4_BR_FLOCK="${FSS4_FLOCK_BIN}"
	else
		FSS4_BR_FLOCK="$(fss4_pick_flock 2>/dev/null || true)"
	fi
	[ -n "${FSS4_BR_FLOCK}" ] && [ -x "${FSS4_BR_FLOCK}" ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "flock" "repair" "0" "" "" ""; return 0; }
	if ! fss4_which dbus >/dev/null 2>&1 && ! fss4_has_fn dbus; then
		fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "dbus" "repair" "0" "" "" ""
		return 0
	fi

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-fo")" || { fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" ""; return 0; }
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true

	local locked=0
	fss4_br_fo_cleanup() {
		local rc=$?
		if [ "${locked}" = "1" ]; then
			"${FSS4_BR_FLOCK}" -u 9 >/dev/null 2>&1 || true
			locked=0
		fi
		{ exec 9>&-; } 2>/dev/null || true
		rm -rf "${FSS4_BR_WORK}" 2>/dev/null || true
		exit "${rc}"
	}
	trap fss4_br_fo_cleanup EXIT
	trap 'exit 1' HUP INT TERM

	if [ -n "${req_in}" ] && [ -f "${req_in}" ]; then
		cp "${req_in}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	else
		cat > "${FSS4_BR_WORK}/req.raw" 2>/dev/null || { fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0; }
	fi

	local dup_json=""
	dup_json="$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${FSS4_BR_WORK}/req.raw" 2>/dev/null || true)"
	case "${dup_json}" in
		true|false) ;;
		*) fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""; return 0 ;;
	esac

	"${FSS4_BR_JQ}" -s --argjson dupKeys "${dup_json}" "${FSS4_BR_FAILOVER_VALIDATE_JQ}" \
		"${FSS4_BR_WORK}/req.raw" > "${FSS4_BR_WORK}/validated.json" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "INVALID_REQUEST" "request" "repair" "0" "" "" ""
		return 0
	}
	if ! "${FSS4_BR_JQ}" -e 'has("__ok")' "${FSS4_BR_WORK}/validated.json" >/dev/null 2>&1; then
		fss4_br_emit_fault_file "${method}" "${FSS4_BR_WORK}/validated.json"
		return 0
	fi
	"${FSS4_BR_JQ}" -c '.__ok' "${FSS4_BR_WORK}/validated.json" > "${FSS4_BR_WORK}/fo_data.json"

	local rid="" schema="" backup_uid_json="" req_hash="" fo_digest=""
	rid="$("${FSS4_BR_JQ}" -r '.requestId' "${FSS4_BR_WORK}/fo_data.json")"
	schema="$("${FSS4_BR_JQ}" -r '.schema' "${FSS4_BR_WORK}/fo_data.json")"
	backup_uid_json="$("${FSS4_BR_JQ}" -c '.backupUid' "${FSS4_BR_WORK}/fo_data.json")"
	req_hash="$(fss4_br_id_key "${rid}")" || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "${rid}" "" ""; return 0; }
	fo_digest="$("${FSS4_BR_JQ}" -jcS '{schema:.schema, backupUid:.backupUid, fields:.fields}' "${FSS4_BR_WORK}/fo_data.json" 2>/dev/null | fss4_sha256_stdin "${FSS4_BR_SHA}" 2>/dev/null || true)"
	[ "${#fo_digest}" -eq 64 ] || { fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "${rid}" "" ""; return 0; }

	local txn=""
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "1" || ! fss4_br_init_dirs "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "txnDir" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if ! fss4_br_check_free_space "${txn}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "space" "repair" "0" "${rid}" "" ""
		return 0
	fi
	FSS4_BR_TXN_ROOT="${txn}"

	local operator=""
	if [ -n "${op_override}" ]; then
		operator="${op_override}"
	elif ! operator="$(fss4_br_get_operator)"; then
		fss4_br_emit_fault "${method}" "FORBIDDEN" "operator" "repair" "0" "${rid}" "" ""
		return 0
	fi

	local lock_file=""
	lock_file="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)" 2>/dev/null || true)"
	if [ -z "${lock_file}" ] || [ -L "${lock_file}" ] || fss4_path_has_symlink "${lock_file}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	mkdir -p "${lock_file%/*}" 2>/dev/null || true
	if ! { exec 9>>"${lock_file}"; } 2>/dev/null; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "lockFile" "repair" "0" "${rid}" "" ""
		return 0
	fi
	chmod 600 "${lock_file}" 2>/dev/null || true

	local wait_i=0 inflight_obs=""
	while true; do
		if "${FSS4_BR_FLOCK}" -n 9 >/dev/null 2>&1; then
			locked=1
			break
		fi
		inflight_obs="$(fss4_br_read_inflight_request "${txn}")"
		wait_i=$((wait_i + 1))
		if [ "${wait_i}" -ge 8 ]; then
			fss4_br_emit_fault "${method}" "BUSY" "writer" "query" "0" "${rid}" "" "${inflight_obs}"
			return 0
		fi
		fss4_sleep_short 9>&-
	done

	if fss4_br_guard_blocks "${txn}"; then
		local g_st=""
		g_st="$(fss4_br_guard_state "${txn}")"
		fss4_br_emit_fault "${method}" "CONFLICT" "guard" "reconcile" "0" "${rid}" "unchanged" "${g_st}"
		return 0
	fi
	local blocker=""
	blocker="$(fss4_br_find_blocker "${txn}" "")" || blocker=""
	if [ -n "${blocker}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "guard" "reconcile" "0" "${rid}" "unchanged" "${blocker}"
		return 0
	fi
	if fss4_br_legacy_busy; then
		fss4_br_emit_fault "${method}" "BUSY" "legacy_lock" "query" "0" "${rid}" "" "legacy_lock"
		return 0
	fi

	# Idempotency & requestId collision check inside exclusive writer lock.
	local req_idx_path="${txn}/requests/${req_hash}.json" task_path="${txn}/tasks/${req_hash}.json"
	if [ -L "${req_idx_path}" ] || [ -L "${task_path}" ]; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "record" "repair" "0" "${rid}" "" ""
		return 0
	fi
	if [ -f "${req_idx_path}" ] || [ -f "${task_path}" ]; then
		local ex_owner=""
		if [ -f "${task_path}" ]; then
			ex_owner="$("${FSS4_BR_JQ}" -r 'select(type == "object") | .operatorId // ""' "${task_path}" 2>/dev/null || true)"
		else
			ex_owner="$("${FSS4_BR_JQ}" -r 'select(type == "object") | .operatorId // ""' "${req_idx_path}" 2>/dev/null || true)"
		fi
		if [ "${ex_owner}" != "${operator}" ]; then
			fss4_br_emit_fault "${method}" "FORBIDDEN" "requestId" "query" "0" "${rid}" "" ""
			return 0
		fi
		if [ -f "${task_path}" ] && "${FSS4_BR_JQ}" -e --arg rid "${rid}" --arg d "${fo_digest}" \
			'type == "object" and .requestId == $rid and .planId == "FO" and .inputDigest == $d' "${task_path}" >/dev/null 2>&1; then
			if "${FSS4_BR_JQ}" -e '.failoverResponse | type == "object"' "${task_path}" >/dev/null 2>&1; then
				"${FSS4_BR_JQ}" -c '{v:1, method:"failover.save", kind:"response", data:.failoverResponse}' "${task_path}" 2>/dev/null
				return 0
			fi
			if "${FSS4_BR_JQ}" -e '.failoverFault | type == "object"' "${task_path}" >/dev/null 2>&1; then
				"${FSS4_BR_JQ}" -c '{v:1, method:"failover.save", kind:"error", data:.failoverFault}' "${task_path}" 2>/dev/null
				return 0
			fi
		fi
		fss4_br_emit_fault "${method}" "ID_REUSED" "requestId" "query" "0" "${rid}" "" ""
		return 0
	fi

	# Live DBus schema check (reject Schema 1/2 mismatch with CONFLICT).
	local live_schema=""
	if ! fss4_br_fo_read fss_data_schema; then
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "schema" "repair" "0" "${rid}" "" ""
		return 0
	fi
	live_schema="${FSS4_FO_VALUE:-1}"
	if [ "${schema}" != "${live_schema}" ]; then
		fss4_br_emit_fault "${method}" "CONFLICT" "schema" "repair" "0" "${rid}" "${live_schema}" "${schema}"
		return 0
	fi

	# Live DBus backup node checks when backup locator is non-empty.
	# Legacy getters discard the DBus status. No failed read may be used
	# as a default for self, dual-stack, edition or identity checks.
	fss4_br_fo_check_read() {
		if fss4_br_fo_read "$1"; then return 0; fi
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "backup" "repair" "0" "${rid}" "" ""
		return 1
	}
	local backup_loc="" sys_loc="" current_key=""
	if [ "${schema}" = "2" ]; then
		backup_loc="$("${FSS4_BR_JQ}" -r '.fields.fss_node_failover_backup // ""' "${FSS4_BR_WORK}/fo_data.json")"
		current_key=fss_node_current
	else
		backup_loc="$("${FSS4_BR_JQ}" -r '.fields.ss_failover_s4_3 // ""' "${FSS4_BR_WORK}/fo_data.json")"
		current_key=ssconf_basic_node
	fi

	if [ -n "${backup_loc}" ]; then
		local unified=0 binding="" front_id="" front_binding=""
		fss4_br_fo_check_read ss_basic_mode || return 0
		if [ "$FSS4_FO_VALUE" = 7 ]; then
			fss4_br_fo_check_read ss_basic_shunt_unified || return 0
			if [ "$FSS4_FO_VALUE" = 1 ]; then
				unified=1
				current_key=ss_basic_shunt_default_node
			fi
		fi
		fss4_br_fo_check_read "${current_key}" || return 0
		sys_loc="${FSS4_FO_VALUE}"
		case "${sys_loc}" in
			""|0*|*[!0-9]*)
				fss4_br_emit_fault "${method}" "INVALID_BACKUP" "backup" "repair" "0" "${rid}" "" "invalid_current"
				return 0 ;;
		esac
		if [ "${backup_loc}" = "${sys_loc}" ]; then
			fss4_br_emit_fault "${method}" "INVALID_BACKUP" "backup" "repair" "0" "${rid}" "" "self"
			return 0
		fi
		# On a migrated device the old current locator no longer identifies
		# monitored traffic. Require the same binding as the running route.
		if [ "$unified" = 1 ]; then
			fss4_br_fo_check_read ss_basic_shunt_default_node_identity || return 0
			binding="$FSS4_FO_VALUE"
			fss4_br_fo_check_read ss_basic_shunt_default_dialer_node || return 0
			front_id="$FSS4_FO_VALUE"
			fss4_br_fo_check_read ss_basic_shunt_default_dialer_node_identity || return 0
			front_binding="$FSS4_FO_VALUE"
			# Validate inherited hops too. A backup cannot be any hop of its own monitored chain.
			if ! (
				w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_edit.sh" &&
				ux_rule_chain "$sys_loc" "$binding" "$front_id" "$front_binding" "$backup_loc"
			); then
				fss4_br_emit_fault "$method" INVALID_BACKUP backup repair 0 "$rid" "" "invalid_current"
				return 0
			fi
		fi

		local n_type="" l3_block_v6="false" l3_block_proto=""
		local identity_ok=0
		local proxy_v6="" v6_out=""
		fss4_br_fo_check_read ss_basic_proxy_ipv6 || return 0
		proxy_v6="${FSS4_FO_VALUE}"
		fss4_br_fo_check_read ss_basic_proxy_ipv6_outbound || return 0
		v6_out="${FSS4_FO_VALUE}"
		[ -n "${v6_out}" ] || v6_out="follow"

		if [ "${schema}" = "2" ]; then
			local raw_node_file="${FSS4_BR_WORK}/bk_node.raw" meta_file="${FSS4_BR_WORK}/bk_node.meta.json"
			if ! dbus get "fss_node_${backup_loc}" > "${raw_node_file}" 2>/dev/null; then
				fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "backup" "repair" "0" "${rid}" "" ""
				return 0
			fi
			chmod 600 "${raw_node_file}" 2>/dev/null || true
			"${FSS4_BR_JQ}" -Rs '
				def sstr: if . == null then "" elif type == "string" then . elif type == "number" or type == "boolean" then tostring else "" end;
				def b64d_json:
					(gsub("[ \t\r\n]"; "") | gsub("-"; "+") | gsub("_"; "/")) as $b
					| ($b + (if (($b | length) % 4) == 2 then "==" elif (($b | length) % 4) == 3 then "=" else "" end))
					| @base64d | fromjson;
				def parse_json_any:
					if type == "object" then .
					elif type == "string" then
						(gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "")) as $s
						| if $s == "" then null else (try ($s | fromjson) catch (try ($s | b64d_json) catch null)) end
					else null end;
				def custom_l3_check($raw):
					($raw | parse_json_any) as $j
					| if ($j | type) != "object" then error("invalid custom node") else . end
					| (if ($j | type) == "object" then
						(if ($j.outbound | type) == "object" then $j.outbound
						 elif ($j.outbounds | type) == "array" and (($j.outbounds | length) > 0) then $j.outbounds[0]
						 else null end)
					   else null end) as $ob
					| (if ($ob | type) == "object" then ($ob.protocol | sstr | ascii_downcase) else "" end) as $p
					| if $p == "wireguard" then
						{block: (if ($ob.settings.address | type) == "array" then ([$ob.settings.address[]? | sstr | contains(":")] | any | not) else true end), proto: "wireguard"}
					  elif $p == "masque" then
						($ob.streamSettings.masqueSettings.warp // null) as $warp
						| if ($warp | type) == "object" then
							{block: (if ($warp.address | type) == "array" then ([$warp.address[]? | sstr | contains(":")] | any | not) else true end), proto: "masque"}
						  else {block: false, proto: "masque"} end
					  else {block: false, proto: ""} end;
				(gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "")) as $raw
				| if $raw == "" then {present: false, valid: false}
				  else
					($raw | parse_json_any) as $doc
					| if ($doc | type) != "object" then {present: true, valid: false}
					  else
						($doc.type | sstr) as $t
						| (if $t == "10" then
							($doc.l3_proto | sstr | ascii_downcase | if . == "masque" then "masque" else "wireguard" end) as $lp
							| if $lp == "masque" then
								($doc.masque_mode | sstr | ascii_downcase | if . == "warp" then "warp" else "standard" end) as $mm
								| if $mm == "warp" then {block: (($doc.masque_local_addr | sstr) | contains(":") | not), proto: "masque"}
								  else {block: (($doc.masque_ip_stack | sstr | ascii_downcase) == "v4only"), proto: "masque"} end
							  else {block: (($doc.wg_local_addr | sstr) | contains(":") | not), proto: "wireguard"} end
						   elif $t == "4" and (($doc.xray_use_json | sstr) == "1" or $doc.xray_use_json == true) then
							custom_l3_check($doc.xray_json)
						   elif $t == "3" and (($doc.v2ray_use_json | sstr) == "1" or $doc.v2ray_use_json == true) then
							custom_l3_check($doc.v2ray_json)
						   else {block: false, proto: ""} end) as $l3
						| {
							present: true,
							valid: true,
							type: $t,
							identity: ($doc._identity | sstr),
							source: (($doc._profile_id | sstr) as $p |
								if $p != "" then $p elif $doc._source == "subscribe" then "sub" else "local" end),
							l3BlockV6: $l3.block,
							l3Proto: $l3.proto
						  }
					  end
				  end
			' "${raw_node_file}" > "${meta_file}" 2>/dev/null || printf '{"present":false,"valid":false}\n' > "${meta_file}"
			rm -f "${raw_node_file}" 2>/dev/null || true
			if ! "${FSS4_BR_JQ}" -e '.present == true and .valid == true' "${meta_file}" >/dev/null 2>&1; then
				fss4_br_emit_fault "${method}" "INVALID_BACKUP" "backup" "repair" "0" "${rid}" "" "missing"
				return 0
			fi
			if "${FSS4_BR_JQ}" -en --slurpfile fo "${FSS4_BR_WORK}/fo_data.json" --slurpfile meta "${meta_file}" '
				($meta[0].identity // "") as $si | ($fo[0].backupUid // "") as $bu |
				$meta[0].source as $src |
				($si != "") and
				(if ($si | contains(":")) then $bu == $si
				 else ($bu == ($src + ":" + $si) or ($src == "local" and $bu == $si)) end)
			' >/dev/null 2>&1; then
				identity_ok=1
			fi
			n_type="$("${FSS4_BR_JQ}" -r '.type' "${meta_file}")"
			l3_block_v6="$("${FSS4_BR_JQ}" -r '.l3BlockV6 | tostring' "${meta_file}")"
			l3_block_proto="$("${FSS4_BR_JQ}" -r '.l3Proto' "${meta_file}")"
		else
			local n_name="" s1_ident_file="${FSS4_BR_WORK}/s1_ident.txt"
			fss4_br_fo_check_read "ssconf_basic_type_${backup_loc}" || return 0
			n_type="${FSS4_FO_VALUE}"
			fss4_br_fo_check_read "ssconf_basic_name_${backup_loc}" || return 0
			n_name="${FSS4_FO_VALUE}"
			if [ -z "${n_type}" ] && [ -z "${n_name}" ]; then
				fss4_br_emit_fault "${method}" "INVALID_BACKUP" "backup" "repair" "0" "${rid}" "" "missing"
				return 0
			fi
			fss4_br_fo_check_read "ssconf_basic__identity_${backup_loc}" || return 0
			if [ -z "${FSS4_FO_VALUE}" ]; then
				fss4_br_fo_check_read "ssconf_basic_identity_${backup_loc}" || return 0
			fi
			printf '%s' "${FSS4_FO_VALUE}" > "${s1_ident_file}" || {
				fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "backup" "repair" "0" "${rid}" "" ""
				return 0
			}
			chmod 600 "${s1_ident_file}" 2>/dev/null || true
			if "${FSS4_BR_JQ}" -Rse --slurpfile fo "${FSS4_BR_WORK}/fo_data.json" '
				(gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "")) as $si | ($fo[0].backupUid // "") as $bu |
				($si != "") and ($bu == $si or ((($si | contains(":")) | not) and $bu == ("local:" + $si)))
			' "${s1_ident_file}" >/dev/null 2>&1; then
				identity_ok=1
			fi
			rm -f "${s1_ident_file}" 2>/dev/null || true

			if [ "${n_type}" = "10" ]; then
				local l3_proto="" wg_local_addr="" masque_mode="" masque_local_addr="" masque_ip_stack=""
				fss4_br_fo_check_read "ssconf_basic_l3_proto_${backup_loc}" || return 0
				l3_proto="$(printf '%s' "${FSS4_FO_VALUE}" | tr 'A-Z' 'a-z')"
				fss4_br_fo_check_read "ssconf_basic_wg_local_addr_${backup_loc}" || return 0
				wg_local_addr="${FSS4_FO_VALUE}"
				fss4_br_fo_check_read "ssconf_basic_masque_mode_${backup_loc}" || return 0
				masque_mode="$(printf '%s' "${FSS4_FO_VALUE}" | tr 'A-Z' 'a-z')"
				fss4_br_fo_check_read "ssconf_basic_masque_local_addr_${backup_loc}" || return 0
				masque_local_addr="${FSS4_FO_VALUE}"
				fss4_br_fo_check_read "ssconf_basic_masque_ip_stack_${backup_loc}" || return 0
				masque_ip_stack="$(printf '%s' "${FSS4_FO_VALUE}" | tr 'A-Z' 'a-z')"
				local lp="wireguard" mm="standard"
				[ "${l3_proto}" = "masque" ] && lp="masque"
				l3_block_proto="${lp}"
				if [ "${lp}" = "masque" ]; then
					[ "${masque_mode}" = "warp" ] && mm="warp"
					if [ "${mm}" = "warp" ]; then
						case "${masque_local_addr}" in *:*) ;; *) l3_block_v6="true" ;; esac
					else
						[ "${masque_ip_stack}" = "v4only" ] && l3_block_v6="true"
					fi
				else
					case "${wg_local_addr}" in *:*) ;; *) l3_block_v6="true" ;; esac
				fi
			elif [ "${n_type}" = "3" ] || [ "${n_type}" = "4" ]; then
				local use_j="" raw_j_key=""
				if [ "${n_type}" = "4" ]; then
					fss4_br_fo_check_read "ssconf_basic_xray_use_json_${backup_loc}" || return 0
					use_j="${FSS4_FO_VALUE}"
					raw_j_key="ssconf_basic_xray_json_${backup_loc}"
				else
					fss4_br_fo_check_read "ssconf_basic_v2ray_use_json_${backup_loc}" || return 0
					use_j="${FSS4_FO_VALUE}"
					raw_j_key="ssconf_basic_v2ray_json_${backup_loc}"
				fi
				if [ "${use_j}" = "1" ]; then
					local cj_raw="${FSS4_BR_WORK}/s1_custom_l3.raw" cj_meta="${FSS4_BR_WORK}/s1_custom_l3.meta.json"
					if ! dbus get "${raw_j_key}" > "${cj_raw}" 2>/dev/null; then
						fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "backup" "repair" "0" "${rid}" "" ""
						return 0
					fi
					chmod 600 "${cj_raw}" 2>/dev/null || true
					"${FSS4_BR_JQ}" -Rs '
						def sstr: if . == null then "" elif type == "string" then . elif type == "number" or type == "boolean" then tostring else "" end;
						def b64d_json:
							(gsub("[ \t\r\n]"; "") | gsub("-"; "+") | gsub("_"; "/")) as $b
							| ($b + (if (($b | length) % 4) == 2 then "==" elif (($b | length) % 4) == 3 then "=" else "" end))
							| @base64d | fromjson;
						(gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "")) as $s
						| (if $s == "" then null else (try ($s | fromjson) catch (try ($s | b64d_json) catch null)) end) as $j
						| if ($j | type) != "object" then error("invalid custom node") else . end
						| (if ($j | type) == "object" then
							(if ($j.outbound | type) == "object" then $j.outbound
							 elif ($j.outbounds | type) == "array" and (($j.outbounds | length) > 0) then $j.outbounds[0]
							 else null end)
						   else null end) as $ob
						| (if ($ob | type) == "object" then ($ob.protocol | sstr | ascii_downcase) else "" end) as $p
						| if $p == "wireguard" then
							{block: (if ($ob.settings.address | type) == "array" then ([$ob.settings.address[]? | sstr | contains(":")] | any | not) else true end), proto: "wireguard"}
						  elif $p == "masque" then
							($ob.streamSettings.masqueSettings.warp // null) as $warp
							| if ($warp | type) == "object" then
								{block: (if ($warp.address | type) == "array" then ([$warp.address[]? | sstr | contains(":")] | any | not) else true end), proto: "masque"}
							  else {block: false, proto: "masque"} end
						  else {block: false, proto: ""} end
					' "${cj_raw}" > "${cj_meta}" 2>/dev/null || {
						fss4_br_emit_fault "${method}" "INVALID_BACKUP" "backup" "repair" "0" "${rid}" "" "invalid_custom"
						return 0
					}
					rm -f "${cj_raw}" 2>/dev/null || true
					l3_block_v6="$("${FSS4_BR_JQ}" -r '.block | tostring' "${cj_meta}")"
					l3_block_proto="$("${FSS4_BR_JQ}" -r '.proto' "${cj_meta}")"
				fi
			fi
		fi

		local pkg_type="" fss4_ed=""
		fss4_br_fo_check_read ss_basic_pkg_type || return 0
		pkg_type="$(printf '%s' "${FSS4_FO_VALUE}" | tr 'A-Z' 'a-z')"
		fss4_ed="$(printf '%s' "${FSS4_EDITION:-}" | tr 'A-Z' 'a-z')"
		if [ "${pkg_type}" = "lite" ] || [ "${fss4_ed}" = "lite" ]; then
			case "${n_type}" in
				6|7|9)
					fss4_br_emit_fault "${method}" "INCOMPATIBLE" "backup" "repair" "0" "${rid}" "" "lite_unsupported_type"
					return 0
					;;
			esac
		fi

		if [ "${proxy_v6}" = "1" ] && [ "${v6_out}" = "follow" ] && [ "${l3_block_v6}" = "true" ]; then
			fss4_br_emit_fault "${method}" "L3_NO_V6_LOCAL_ADDR" "backup" "repair" "0" "${rid}" "" "${l3_block_proto:-wireguard}"
			return 0
		fi
		case "${n_type}" in
			0|1|3|4|5|6|7|8|9|10) ;;
			*) fss4_br_emit_fault "${method}" "INCOMPATIBLE" "backup" "repair" "0" "${rid}" "" "unknown_type"; return 0 ;;
		esac
		if [ "${identity_ok}" != 1 ]; then
			fss4_br_emit_fault "${method}" "IDENTITY_MISMATCH" "backupUid" "repair" "0" "${rid}" "" "identity_mismatch"
			return 0
		fi
	fi
	# The locator and stable identity must be set or cleared together.
	if ! "${FSS4_BR_JQ}" -e '
		.fields as $f |
		if .schema == 2 then ($f|has("fss_node_failover_backup")) == ($f|has("fss_node_failover_identity"))
		else ($f|has("ss_failover_s4_3")) == ($f|has("fss_failover_node_identity")) end
	' "${FSS4_BR_WORK}/fo_data.json" >/dev/null 2>&1; then
		fss4_br_emit_fault "${method}" "INVALID_INPUT" "backupUid" "repair" "0" "${rid}" "" "pair_required"
		return 0
	fi

	# Read live state metadata for receipt persistence.
	local fo_live="${FSS4_BR_WORK}/fo_live.json"
	local live_saved="0" live_loaded="null" live_run="0" live_boot="" live_wan="0"
	if fss4_br_read_live_state "${fo_live}" "${txn}"; then
		live_saved="$("${FSS4_BR_JQ}" -r '.savedRevision' "${fo_live}")"
		live_loaded="$("${FSS4_BR_JQ}" -r '.loadedRevision | tostring' "${fo_live}")"
		live_run="$("${FSS4_BR_JQ}" -r '.runEpoch' "${fo_live}")"
		live_boot="$("${FSS4_BR_JQ}" -r '.bootId' "${fo_live}")"
		live_wan="$("${FSS4_BR_JQ}" -r '.wanEpoch' "${fo_live}")"
	else
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "dbus" "repair" "0" "${rid}" "" ""
		return 0
	fi
	local now_ep=""
	now_ep="$(fss4_br_now_epoch || true)"
	[ -n "${now_ep}" ] || now_ep="0"

	# Snapshot prior DBus existence & values for every key to be written.
	local keys_file="${FSS4_BR_WORK}/fo_keys.txt" keys_json="${FSS4_BR_WORK}/fo_keys.json"
	"${FSS4_BR_JQ}" -r '.keys[]' "${FSS4_BR_WORK}/fo_data.json" > "${keys_file}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "fields" "repair" "0" "${rid}" "" ""
		return 0
	}
	"${FSS4_BR_JQ}" -c '.keys' "${FSS4_BR_WORK}/fo_data.json" > "${keys_json}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "fields" "repair" "0" "${rid}" "" ""
		return 0
	}

	local rec_items_ndjson="${FSS4_BR_WORK}/fo_rec_items.ndjson"
	: > "${rec_items_ndjson}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	}
	local total=0 k="" val="" prior="" prior_ex="0"
	while IFS= read -r k; do
		[ -n "${k}" ] || continue
		total=$((total + 1))
		if ! val="$("${FSS4_BR_JQ}" -er --arg k "${k}" '.fields[$k]' "${FSS4_BR_WORK}/fo_data.json")" || ! fss4_br_fo_read "${k}"; then
			fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "fields.${k}" "repair" "0" "${rid}" "" ""
			return 0
		fi
		prior_ex="${FSS4_FO_EXISTS}"
		prior="${FSS4_FO_VALUE}"
		printf '%s\n' "${k}" > "${FSS4_BR_WORK}/k_${total}" &&
		printf '%s\n' "${val}" > "${FSS4_BR_WORK}/v_${total}" &&
		printf '%s\n' "${prior_ex}" > "${FSS4_BR_WORK}/e_${total}" &&
		printf '%s\n' "${prior}" > "${FSS4_BR_WORK}/p_${total}" &&
		"${FSS4_BR_JQ}" -cn --arg k "${k}" --argjson ex "$([ "${prior_ex}" = "1" ] && printf 'true' || printf 'false')" \
			--arg pv "${prior}" --arg tv "${val}" \
			'{key:$k, existed:$ex, priorValue:(if $ex then $pv else null end), targetValue:$tv}' \
			>> "${rec_items_ndjson}" 2>/dev/null || {
			fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
			return 0
		}
	done < "${keys_file}"

	if [ "${total}" -lt 1 ]; then
		fss4_br_emit_fault "${method}" "INVALID_INPUT" "fields" "repair" "0" "${rid}" "" ""
		return 0
	fi

	# Persist durable 0600 synced recovery point BEFORE the first DBus write!
	local fo_rec_build="${FSS4_BR_WORK}/fo_recovery.build.json"
	local fo_rec_target="${txn}/recovery/failover-${req_hash}.json"
	"${FSS4_BR_JQ}" -cs \
		--arg rid "${rid}" --arg opid "${operator}" --argjson sc "${schema}" \
		--argjson buid "${backup_uid_json}" --argjson created "${now_ep}" '
		{
			schema: 1,
			kind: "fss4-failover-preimage-recovery",
			verified: true,
			requestId: $rid,
			operatorId: $opid,
			schemaVersion: $sc,
			backupUid: $buid,
			createdAtEpoch: $created,
			keys: .
		}
	' "${rec_items_ndjson}" > "${fo_rec_build}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	}
	if ! fss4_br_atomic_copy_json "${fo_rec_target}" "${fo_rec_build}" || \
	   ! "${FSS4_BR_JQ}" -e --arg rid "${rid}" '.verified == true and .requestId == $rid and (.keys | length) >= 1' "${fo_rec_target}" >/dev/null 2>&1; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "recovery" "repair" "0" "${rid}" "" ""
		return 0
	fi

	# Reserve the request and publish a blocking, queryable intent BEFORE
	# touching DBus. An interrupted save is never a free request ID.
	local fo_rec_file="${FSS4_BR_WORK}/fo_receipt.json" fo_task_build="${FSS4_BR_WORK}/fo_task.json"
	local fo_req_build="${FSS4_BR_WORK}/fo_req.json" fo_img_hash=""
	fo_img_hash="$(fss4_sha256_stdin "${FSS4_BR_SHA}" < "${fo_rec_target}")" || fo_img_hash=""
	if [ "${#fo_img_hash}" -ne 64 ] ||
	   ! "${FSS4_BR_JQ}" -cn --arg rid "${rid}" --arg opid "${operator}" --arg dig "${fo_digest}" \
		--argjson sb "${live_saved}" --argjson lb "${live_loaded}" --arg boot "${live_boot}" \
		--argjson wan "${live_wan}" --argjson run "${live_run}" --argjson created "${now_ep}" \
		--arg img "${fo_img_hash}" '
		{schema:1, requestId:$rid, operatorId:$opid, planId:"FO", inputDigest:$dig, savedBefore:$sb,
		 loadedBefore:$lb, bootId:$boot, wanEpoch:$wan, runEpoch:$run, createdAtEpoch:$created,
		 scope:"failover.save", op:"save", recoveryDigest:$img}' > "${fo_req_build}" 2>/dev/null ||
	   ! "${FSS4_BR_JQ}" -c '. + {
		stage:"writing", terminal:false, runStarted:true, businessWrites:null, verified:false,
		receipt:{requestId:.requestId,state:"unknown",savedRevision:.savedBefore,loadedRevision:null,
			bootId:.bootId,wanEpoch:.wanEpoch,runEpoch:.runEpoch,components:{failover:"unknown"},
			guardState:"unknown",rollback:"unavailable",nextAction:"reconcile",
			failure:{code:"RECONCILE_REQUIRED",path:"failover"}}}' "${fo_req_build}" > "${fo_task_build}" 2>/dev/null ||
	   ! fss4_br_atomic_copy_json "${req_idx_path}" "${fo_req_build}" ||
	   ! fss4_br_atomic_copy_json "${task_path}" "${fo_task_build}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "query" "0" "${rid}" "" ""
		return 0
	fi

	# Reuse the durable identity/digest, replacing only the terminal outcome.
	fss4_br_fo_finish() {
		local result_key="$1" result_file="$2" writes="$3"
		"${FSS4_BR_JQ}" -e "${FSS4_BR_RECEIPT_VALID_JQ}" "${fo_rec_file}" >/dev/null 2>&1 &&
		"${FSS4_BR_JQ}" -ce --slurpfile rec "${fo_rec_file}" --slurpfile res "${result_file}" \
			--arg rk "${result_key}" --argjson bw "${writes}" '
			select(($res | length) == 1 and $res[0].requestId == .requestId
				and ($rec | length) == 1 and $rec[0].requestId == .requestId) |
			. + {stage:$rec[0].state, terminal:true, runStarted:true, businessWrites:$bw,
				verified:($rk == "failoverResponse"), receipt:$rec[0], ($rk):$res[0]}
		' "${fo_req_build}" > "${fo_task_build}" 2>/dev/null &&
		fss4_br_atomic_copy_json "${task_path}" "${fo_task_build}" &&
		"${FSS4_BR_JQ}" -es --slurpfile want "${fo_task_build}" 'length == 1 and . == $want' "${task_path}" >/dev/null 2>&1
	}

	# Apply DBus writes one by one (empty string -> dbus remove, non-empty -> dbus set).
	local idx=1 applied=0 fail_code="" fail_path="" comp_from=0
	while [ "${idx}" -le "${total}" ]; do
		IFS= read -r k < "${FSS4_BR_WORK}/k_${idx}" || k=""
		IFS= read -r val < "${FSS4_BR_WORK}/v_${idx}" || val=""
		if [ -z "${val}" ]; then
			if ! dbus remove "${k}" >/dev/null 2>&1; then
				fail_code="DBUS_WRITE_FAILED"
				fail_path="fields.${k}"
				comp_from="${idx}"
				break
			fi
		else
			if ! dbus set "${k}=${val}" >/dev/null 2>&1; then
				fail_code="DBUS_WRITE_FAILED"
				fail_path="fields.${k}"
				comp_from="${idx}"
				break
			fi
		fi
		applied=$((applied + 1))
		idx=$((idx + 1))
	done

	# Read back EVERY key via dbus get (and dbus list absence for removals) to verify exact match.
	if [ -z "${fail_code}" ]; then
		local expected_exists=""
		idx=1
		while [ "${idx}" -le "${total}" ]; do
			IFS= read -r k < "${FSS4_BR_WORK}/k_${idx}" || k=""
			IFS= read -r val < "${FSS4_BR_WORK}/v_${idx}" || val=""
			expected_exists=1
			[ -n "${val}" ] || expected_exists=0
			if ! fss4_br_fo_matches "${k}" "${expected_exists}" "${val}"; then
				fail_code="READBACK_MISMATCH"
				fail_path="fields.${k}"
				comp_from="${total}"
				break
			fi
			idx=$((idx + 1))
		done
	fi

	# Reverse-order compensation on write or readback failure.
	if [ -n "${fail_code}" ]; then
		local cidx="${comp_from}" comp_ok=1 ck="" ce="" cp=""
		while [ "${cidx}" -ge 1 ]; do
			if ! IFS= read -r ck < "${FSS4_BR_WORK}/k_${cidx}" ||
			   ! IFS= read -r ce < "${FSS4_BR_WORK}/e_${cidx}" ||
			   ! IFS= read -r cp < "${FSS4_BR_WORK}/p_${cidx}"; then
				comp_ok=0
			elif ! fss4_br_fo_matches "${ck}" "${ce}" "${cp}"; then
				# A failed write can already have changed the current key.
				if [ "${ce}" = "0" ]; then
					dbus remove "${ck}" >/dev/null 2>&1 || comp_ok=0
				else
					dbus set "${ck}=${cp}" >/dev/null 2>&1 || comp_ok=0
				fi
				fss4_br_fo_matches "${ck}" "${ce}" "${cp}" || comp_ok=0
			fi
			cidx=$((cidx - 1))
		done

		local fault_out="${FSS4_BR_WORK}/fo_fault.json"
		if [ "${comp_ok}" = "1" ]; then
			"${FSS4_BR_JQ}" -cn \
				--arg rid "${rid}" --argjson sr "${live_saved}" --argjson lr "${live_loaded}" \
				--arg boot "${live_boot}" --argjson wan "${live_wan}" --argjson run "${live_run}" \
				--arg fc "${fail_code}" --arg fp "${fail_path}" '
				{
					requestId: $rid, state: "failed", savedRevision: $sr, loadedRevision: $lr,
					bootId: $boot, wanEpoch: $wan, runEpoch: $run,
					components: {failover: "restored"}, guardState: "unchanged",
					rollback: "restored", nextAction: "repair",
					failure: {code: $fc, path: $fp}
				}
			' > "${fo_rec_file}" 2>/dev/null || true
			"${FSS4_BR_JQ}" -cn --arg code "${fail_code}" --arg p "${fail_path}" --arg rid "${rid}" \
				'{code:$code, path:$p, retry:"repair", writes:0, requestId:$rid, expected:null, observed:"compensated"}' \
				> "${fault_out}" 2>/dev/null || true
			if ! fss4_br_fo_finish failoverFault "${fault_out}" 0; then
				fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "query" "null" "${rid}" "" ""
				return 0
			fi
			fss4_br_emit_fault "${method}" "${fail_code}" "${fail_path}" "repair" "0" "${rid}" "" "compensated"
		else
			# Compensation failed -> engage Fail-Closed guard so further writes are blocked until reconciled!
			fss4_br_set_guard_and_verify "active" "${rid}" "FAILOVER_COMPENSATION_FAILED" "${FSS4_BR_WORK}/fo_guard.txt"
			local gstate="" rec_st="protected"
			gstate="$(cat "${FSS4_BR_WORK}/fo_guard.txt" 2>/dev/null || printf 'unknown')"
			if [ "${gstate}" != "active" ]; then
				gstate="unknown"
				rec_st="unknown"
			fi
			"${FSS4_BR_JQ}" -cn \
				--arg rid "${rid}" --arg st "${rec_st}" --argjson sr "${live_saved}" \
				--arg boot "${live_boot}" --argjson wan "${live_wan}" --argjson run "${live_run}" \
				--arg gs "${gstate}" --arg fc "${fail_code}" --arg fp "${fail_path}" '
				{
					requestId: $rid, state: $st, savedRevision: $sr, loadedRevision: null,
					bootId: $boot, wanEpoch: $wan, runEpoch: $run,
					components: {failover: "failed"}, guardState: $gs,
					rollback: "failed", nextAction: "reconcile",
					failure: {code: $fc, path: $fp}
				}
			' > "${fo_rec_file}" 2>/dev/null || true
			"${FSS4_BR_JQ}" -cn --arg code "${fail_code}" --arg p "${fail_path}" --arg rid "${rid}" \
				'{code:$code, path:$p, retry:"reconcile", writes:null, requestId:$rid, expected:null, observed:"compensation_failed"}' \
				> "${fault_out}" 2>/dev/null || true
			if ! fss4_br_fo_finish failoverFault "${fault_out}" null; then
				fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "query" "null" "${rid}" "" ""
				return 0
			fi
			fss4_br_emit_fault "${method}" "${fail_code}" "${fail_path}" "reconcile" "null" "${rid}" "" "compensation_failed"
		fi
		return 0
	fi

	# Persist redacted task receipt & request index (enables post-drop change.query and idempotent replay).
	local fo_resp_data="${FSS4_BR_WORK}/fo_resp_data.json"
	"${FSS4_BR_JQ}" -cn \
		--arg rid "${rid}" \
		--argjson sc "${schema}" \
		--slurpfile ak "${keys_json}" \
		--argjson buid "${backup_uid_json}" \
		--argjson w "${total}" '
		{
			requestId: $rid,
			schema: $sc,
			appliedKeys: $ak[0],
			backupUid: $buid,
			readbackVerified: true,
			writes: $w
		}
	' > "${fo_resp_data}" 2>/dev/null || {
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "response" "repair" "null" "${rid}" "" ""
		return 0
	}
	"${FSS4_BR_JQ}" -cn \
		--arg rid "${rid}" --argjson sr "${live_saved}" --argjson lr "${live_loaded}" \
		--arg boot "${live_boot}" --argjson wan "${live_wan}" --argjson run "${live_run}" '
		{
			requestId: $rid, state: "saved_only", savedRevision: $sr, loadedRevision: $lr,
			bootId: $boot, wanEpoch: $wan, runEpoch: $run,
			components: {failover: "verified"}, guardState: "unchanged",
			rollback: "not_required", nextAction: "none", failure: null
		}
	' > "${fo_rec_file}" 2>/dev/null || true
	if ! fss4_br_fo_finish failoverResponse "${fo_resp_data}" "${total}"; then
		fss4_br_emit_fault "${method}" "DURABILITY_UNAVAILABLE" "tasks" "query" "null" "${rid}" "" ""
		return 0
	fi
	fss4_br_compact_completed "${txn}" || true

	"${FSS4_BR_JQ}" -cn --slurpfile d "${fo_resp_data}" \
		'{v:1, method:"failover.save", kind:"response", data:$d[0]}' 2>/dev/null || \
		fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "response" "repair" "null" "${rid}" "" ""
	return 0
)

fss4_br_emit_rpc_frame() {
	printf '%s%s%s\n' "${FSS4_BR_RPC_BEGIN}" "$1" "${FSS4_BR_RPC_END}"
}

# --- Endpoint 5: Controlled WS stdin RPC dispatcher ---
fss4_br_rpc() (
	umask 077
	local method="${1:-}"
	case "${method}" in
		change.preview|change.confirm|change.query|dns.sample|change.reconcile|failover.save|shunt.preview|shunt.confirm|shunt.query|workspace.preview|workspace.confirm|workspace.query|workspace.recover) ;;
		speed.start|speed.query|speed.stop|speed.clear) ;;
		restore.preview|restore.confirm|restore.query|restore.recover) ;;
		coreUpdate.preview|coreUpdate.confirm|coreUpdate.query|coreUpdate.recover) ;;
		checkpoint.preview|checkpoint.confirm|checkpoint.query) ;;
		tunnel.check|ruleUpdate.preview|ruleUpdate.confirm|ruleUpdate.query) ;;
		*)
			fss4_br_emit_rpc_frame "$(fss4_br_static_fault "change.preview" "INVALID_REQUEST" "method" "repair")"
			return 0
			;;
	esac

	FSS4_BR_JQ="$(fss4_pick_jq 2>/dev/null || true)"
	if [ -z "${FSS4_BR_JQ}" ] || [ ! -x "${FSS4_BR_JQ}" ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_static_fault "${method}" "TOOL_UNAVAILABLE" "jq" "repair")"
		return 0
	fi
	FSS4_BR_SHA="$(fss4_pick_sha256 2>/dev/null || true)"
	if [ -z "${FSS4_BR_SHA}" ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "TOOL_UNAVAILABLE" "sha256sum" "repair" "0" "" "" "")"
		return 0
	fi

	FSS4_BR_WORK="$(fss4_mktemp_dir "fss4-br-rpc")" || {
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "STORAGE_READ_ERROR" "temp" "repair" "0" "" "" "")"
		return 0
	}
	chmod 700 "${FSS4_BR_WORK}" 2>/dev/null || true
	trap 'rm -rf "${FSS4_BR_WORK}"' EXIT
	trap 'exit 1' HUP INT TERM

	local line="" sz=""
	if ! IFS= read -r line; then
		line=""
	fi
	line="$(printf '%s' "${line}" | tr -d '\r')"
	printf '%s' "${line}" > "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
	unset line
	chmod 600 "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
	sz="$(fss4_stat_size "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || printf '0')"
	if [ "${sz}" -le 0 ] || [ "${sz}" -gt "${FSS4_BR_MAX_FRAME_BYTES}" ]; then
		rm -f "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "INVALID_REQUEST" "payload" "repair" "0" "" "" "")"
		return 0
	fi

	# Reject duplicate JSON keys on outer RPC frame.
	if [ "$("${FSS4_BR_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true)" != "false" ]; then
		rm -f "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "INVALID_REQUEST" "frame" "repair" "0" "" "" "")"
		return 0
	fi
	if ! "${FSS4_BR_JQ}" -e 'type == "object" and ((keys | sort) == ["envelope","sessionToken"]) and (.envelope | type == "object")' "${FSS4_BR_WORK}/frame.raw" >/dev/null 2>&1; then
		rm -f "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	if ! "${FSS4_BR_JQ}" -e '(.sessionToken | type == "string") and (.sessionToken | test("^S[0-9a-f]{64}$"))' "${FSS4_BR_WORK}/frame.raw" >/dev/null 2>&1; then
		rm -f "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi

	# Hash sessionToken via stdin pipe (NEVER put raw sessionToken in argv!).
	local tok_hash=""
	tok_hash="$("${FSS4_BR_JQ}" -j '.sessionToken' "${FSS4_BR_WORK}/frame.raw" 2>/dev/null | fss4_sha256_stdin "${FSS4_BR_SHA}" 2>/dev/null || true)"
	# Extract envelope and erase raw frame containing sessionToken immediately!
	"${FSS4_BR_JQ}" -c '.envelope' "${FSS4_BR_WORK}/frame.raw" > "${FSS4_BR_WORK}/env.raw" 2>/dev/null || true
	chmod 600 "${FSS4_BR_WORK}/env.raw" 2>/dev/null || true
	rm -f "${FSS4_BR_WORK}/frame.raw" 2>/dev/null || true

	if [ "${#tok_hash}" -ne 64 ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi

	# Verify session record on disk (0600, non-symlink, bootId matches, within 300s TTL).
	local txn="" sess_file="" sess_mode="" boot_id="" now_ep="" sess_boot="" sess_created="" sess_op="" age=0
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)" 2>/dev/null || true)"
	if [ -z "${txn}" ] || ! fss4_br_check_dir_path "${txn}" "0"; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	sess_file="${txn}/sessions/${tok_hash}.json"
	if [ ! -f "${sess_file}" ] || [ -L "${sess_file}" ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	sess_mode="$(fss4_stat_mode "${sess_file}" 2>/dev/null || true)"
	if [ "${sess_mode}" != "600" ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	boot_id="$(fss4_br_boot_id)"
	now_ep="$(fss4_br_now_epoch || true)"
	sess_boot="$("${FSS4_BR_JQ}" -r '.bootId // ""' "${sess_file}" 2>/dev/null || true)"
	sess_created="$("${FSS4_BR_JQ}" -r '.createdAtEpoch // ""' "${sess_file}" 2>/dev/null || true)"
	sess_op="$("${FSS4_BR_JQ}" -r '.operatorId // ""' "${sess_file}" 2>/dev/null || true)"
	if [ "${sess_boot}" != "${boot_id}" ] || [ -z "${now_ep}" ] || ! fss4_br_is_uint "${sess_created}" || ! fss4_br_is_id "${sess_op}"; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	age=$((now_ep - sess_created))
	if [ "${age}" -lt 0 ] || [ "${age}" -ge "${FSS4_BR_TTL_SEC}" ]; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
		return 0
	fi
	# If caller explicitly provided an operator in env, require match with session's operatorId.
	if [ -n "${FSS4_OPERATOR_FILE:-}" ] || [ "${FSS4_OPERATOR_ID+x}" = "x" ]; then
		local env_op=""
		if ! env_op="$(fss4_br_get_operator)" || [ "${env_op}" != "${sess_op}" ]; then
			fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "UNAUTHORIZED" "sessionToken" "preview" "0" "" "" "")"
			return 0
		fi
	fi

	# Verify envelope.method == method.
	if ! "${FSS4_BR_JQ}" -e --arg m "${method}" '.method == $m' "${FSS4_BR_WORK}/env.raw" >/dev/null 2>&1; then
		fss4_br_emit_rpc_frame "$(fss4_br_emit_fault "${method}" "INVALID_REQUEST" "method" "repair" "0" "" "" "")"
		return 0
	fi

	local resp_out="${FSS4_BR_WORK}/rpc_resp.json"
	case "${method}" in
		restore.preview|restore.confirm|restore.query|restore.recover)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_checkpoint.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_restore.sh" && fss4_restore ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN restore query null "" "" "" > "$resp_out"
			fi
			;;
		coreUpdate.preview|coreUpdate.confirm|coreUpdate.query|coreUpdate.recover)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_core_update.sh" && fss4_core_update ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN coreUpdate query null "" "" "" > "$resp_out"
			fi
			;;
		checkpoint.preview|checkpoint.confirm|checkpoint.query)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_checkpoint.sh" && fss4_checkpoint ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN checkpoint query null "" "" "" > "$resp_out"
			fi
			;;
		tunnel.check)
			# HTTP authentication above is still mandatory. Confirm that the
			# forwarded socket ends on this router's loopback, without a write.
			local loopback=false
			case "${REMOTE_ADDR:-}" in
			127.0.0.1|::ffff:127.0.0.1)
				[ "${HTTP_ORIGIN:-}" = http://127.0.0.1:18080 ] && loopback=true ;;
			esac
			"${FSS4_BR_JQ}" -ce --argjson localPeer "$loopback" '
				select(keys==["data","kind","method","v"] and .v==1 and .kind=="request" and
					(.data|keys==["requestId"]) and (.data.requestId|type=="string" and test("^[a-zA-Z0-9_.:-]{1,96}\\z"))) |
				{v:1,method:.method,kind:"response",data:{requestId:.data.requestId,loopback:$localPeer,writes:0}}
			' "${FSS4_BR_WORK}/env.raw" > "$resp_out" 2>/dev/null ||
				fss4_br_static_fault "$method" INVALID_REQUEST tunnel repair > "$resp_out"
			;;
		ruleUpdate.preview|ruleUpdate.confirm|ruleUpdate.query)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" && . "$FSS4_BR_SCRIPT_DIR/ss_fss4_workspace.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_update.sh" && fss4_rule_update ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN ruleUpdate query null "" "" "" > "$resp_out"
			fi
			;;
		dns.sample)
			if ! (
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_dig.sh" && fss4_dig_custom
			) > "$resp_out" 2>/dev/null; then
				fss4_br_static_fault "dns.sample" "UNKNOWN" "sample" "repair" > "$resp_out"
			fi ;;
		change.preview)   fss4_br_change_preview   "${FSS4_BR_WORK}/env.raw" > "${resp_out}" ;;
		change.confirm)   fss4_br_change_confirm   "${FSS4_BR_WORK}/env.raw" "${sess_op}" > "${resp_out}" ;;
		change.query)     fss4_br_change_query     "${FSS4_BR_WORK}/env.raw" "${sess_op}" > "${resp_out}" ;;
		change.reconcile) fss4_br_change_reconcile "${FSS4_BR_WORK}/env.raw" "${sess_op}" > "${resp_out}" ;;
		speed.start|speed.query|speed.stop|speed.clear)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" && . "$FSS4_BR_SCRIPT_DIR/ss_fss4_rule_edit.sh" &&
				. "$FSS4_BR_SCRIPT_DIR/ss_fss4_speed.sh" && fss4_speed ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN speed query null "" "" "" > "$resp_out"
			fi
			;;
		workspace.preview|workspace.confirm|workspace.query|workspace.recover)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" && . "$FSS4_BR_SCRIPT_DIR/ss_fss4_workspace.sh" && fss4_workspace ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN workspace query null "" "" "" > "$resp_out"
			fi
			;;
		shunt.preview|shunt.confirm|shunt.query)
			if ! ( . "$FSS4_BR_SCRIPT_DIR/ss_fss4_retarget.sh" && fss4_retarget ) > "$resp_out" 2>/dev/null || [ ! -s "$resp_out" ]; then
				fss4_br_emit_fault "$method" UNKNOWN retarget query null "" "" "" > "$resp_out"
			fi
			;;
		failover.save)    fss4_br_failover_save    "${FSS4_BR_WORK}/env.raw" "${sess_op}" > "${resp_out}" ;;
	esac
	local compact=""
	compact="$("${FSS4_BR_JQ}" -c '.' "${resp_out}" 2>/dev/null || cat "${resp_out}" 2>/dev/null | tr -d '\r\n')"
	fss4_br_emit_rpc_frame "${compact}"
	return 0
)

# Encode a JSON file to URL-safe single-line base64 and send via Koolshare http_response (zero /tmp/upload/ files).
fss4_br_send_http_b64() {
	local json_file="$1" jq_bin="" b64=""
	jq_bin="$(fss4_pick_jq 2>/dev/null || true)"
	if [ -n "${jq_bin}" ] && [ -x "${jq_bin}" ]; then
		b64="$("${jq_bin}" -r 'tojson | @base64' "${json_file}" 2>/dev/null | tr '+/' '-_' | tr -d '=\r\n' || true)"
	fi
	if [ -z "${b64}" ] && fss4_which base64 >/dev/null 2>&1; then
		b64="$(tr -d '\r\n' < "${json_file}" | base64 2>/dev/null | tr '+/' '-_' | tr -d '=\r\n' || true)"
	fi
	if [ -z "${b64}" ] && fss4_which openssl >/dev/null 2>&1; then
		b64="$(tr -d '\r\n' < "${json_file}" | openssl base64 -A 2>/dev/null | tr '+/' '-_' | tr -d '=\r\n' || true)"
	fi
	if fss4_has_fn http_response || fss4_which http_response >/dev/null 2>&1; then
		http_response "${b64}" >/dev/null 2>&1
	else
		printf '%s\n' "${b64}"
	fi
}

# Project only an existing verified receipt. Unlike transport.probe, a dashboard
# refresh must not initialize the transaction store or issue/prune sessions.
fss4_br_observed_dns() (
	txn="$(fss4_br_resolve_safe_path "$(fss4_br_txn_dir)")" || exit 1
	fss4_br_check_dir_path "$txn" 0 || exit 1
	[ -f "$txn/real-state.json" ] && [ -f "$txn/dns-runtime.json" ] || exit 1
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] || exit 1
	fss4_br_read_live_state "$FSS4_BR_WORK/observed-dns.json" "$txn" || exit 1
	fss4_br_guard_blocks "$txn" && exit 1
	[ ! -e "$txn/inflight.json" ] && [ ! -L "$txn/inflight.json" ] || exit 1
	"$FSS4_BR_JQ" -ce '
		select(.serviceEnabled == true and .guardState == "unchanged" and .externalDrift == false
			and .runtimeEvidence.verified == true and .loadedRevision != null
			and .loadedDns == .runtimeEvidence.dnsPlan and .loadedRevision == .runtimeEvidence.loadedRevision
			and (.savedRevision | type == "number" and floor == . and . <= 9007199254740991)
			and .loadedRevision <= .savedRevision and (.loadedRevision != .savedRevision or .loadedDns == .dnsBefore))
		| {savedRevision,loadedRevision,savedPlan:.dnsBefore,loadedPlan:.loadedDns}
	' "$FSS4_BR_WORK/observed-dns.json"
) 2>/dev/null

# Fixed read-only commands. Never forward free text or a browser-selected URL.
fss4_br_observation() (
	FSS4_BR_WORK="$1"
	shift
	FSS4_BR_JQ="$(fss4_pick_jq)" || exit 1
	FSS4_BR_SHA="$(fss4_pick_sha256)" || exit 1
	[ -n "$FSS4_BR_SCRIPT_DIR" ] || exit 1
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || exit 1
	case "$1" in
		runtime-read)
			[ "$#" = 1 ] || exit 1
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_status_read.sh" || exit 1
			fss4_runtime_read "$FSS4_BR_JQ" "$FSS4_BR_WORK" > "$FSS4_BR_WORK/xray-read.json" || exit 1
			if dns="$(fss4_br_observed_dns)" && [ -n "$dns" ]; then
				"$FSS4_BR_JQ" -c --argjson dns "$dns" '. + {dnsReceipt:$dns}' "$FSS4_BR_WORK/xray-read.json"
			else
				cat "$FSS4_BR_WORK/xray-read.json"
			fi
			;;
		router-control)
			[ "$#" = 1 ] || exit 1
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_control.sh" || exit 1
			fss4_router_control "$FSS4_BR_JQ"
			;;
		dig-sample)
			[ "$#" = 3 ] || exit 1
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_dig.sh" || exit 1
			fss4_dig_sample "$2" "$3"
			;;
		connectivity-probe)
			[ "$#" = 1 ] || exit 1
			. "$FSS4_BR_SCRIPT_DIR/ss_fss4_status_read.sh" || exit 1
			fss4_connectivity_probe "$FSS4_BR_JQ"
			;;
		*) exit 1 ;;
	esac
) 2>/dev/null

fss4_br_web_dispatch() (
	umask 077
	ACTION="$1"
	ID="$1"
	export ACTION ID
	local subcmd="${2:-}" arg1="${3:-}"
	local wdir=""
	wdir="$(fss4_mktemp_dir "fss4-br-web")" || return 1
	chmod 700 "${wdir}" 2>/dev/null || true
	trap 'rm -rf "${wdir}"' EXIT
	trap 'exit 1' HUP INT TERM

	local out="${wdir}/resp.json"
	case "${subcmd}" in
		probe)
			fss4_br_probe > "${out}"
			;;
		runtime-read|router-control|dig-sample|connectivity-probe)
			shift
			local jq_bin
			if ! jq_bin="$(fss4_pick_jq)" ||
				! fss4_br_observation "$wdir" "$@" > "$wdir/read.json" ||
				! "$jq_bin" -ces --arg method "$subcmd" '
					select(length==1 and .[0].schema==1 and .[0].writes==0) |
					{v:1,method:$method,kind:"response",data:.[0]}' "$wdir/read.json" > "$out"; then
				fss4_br_static_fault "$subcmd" "UNKNOWN" "observation" "query" > "$out"
			fi
			;;
		install-query)
			case "$arg1" in
				''|*[!0-9-]*) fss4_br_static_fault "install.query" "INVALID_REQUEST" "requestId" "query" > "$out" ;;
				*) if ! printf '%s\n' "$arg1" | /bin/sh "$FSS4_BR_SCRIPT_DIR/ss_fss4_update_read.sh" install-query > "$out" 2>/dev/null; then
					fss4_br_static_fault "install.query" "UNKNOWN" "requestId" "query" > "$out"
				fi ;;
			esac
			;;
		query)
			fss4_br_change_query "" "" "${arg1}" > "${out}"
			;;
		*)
			fss4_br_static_fault "transport.probe" "INVALID_REQUEST" "params" "repair" > "${out}"
			;;
	esac
	fss4_br_send_http_b64 "${out}"
)

if [ "${0##*/}" = "ss_fss4_bridge.sh" ]; then
	case "${1:-}" in
		[0-9]*)
			if [ -n "${HTTP_UPGRADE:-}" ] || [ -n "${HTTP_SEC_WEBSOCKET_KEY:-}" ]; then
				fss4_br_static_fault "transport.probe" "UNAUTHORIZED" "transport" "repair"
			elif fss4_br_is_uint "${1}" && [ -n "${2:-}" ]; then
				fss4_br_web_dispatch "$@"
			else
				fss4_br_static_fault "transport.probe" "INVALID_REQUEST" "params" "repair"
			fi
			;;
		probe)
			if [ -n "${HTTP_UPGRADE:-}" ] || [ -n "${HTTP_SEC_WEBSOCKET_KEY:-}" ] || { [ -n "${REMOTE_ADDR:-}" ] && [ -z "${ACTION:-}" ]; }; then
				fss4_br_static_fault "transport.probe" "UNAUTHORIZED" "transport" "repair"
			else
				fss4_br_probe
			fi
			;;
		query)
			if [ -n "${HTTP_UPGRADE:-}" ] || [ -n "${HTTP_SEC_WEBSOCKET_KEY:-}" ] || { [ -n "${REMOTE_ADDR:-}" ] && [ -z "${ACTION:-}" ]; }; then
				fss4_br_static_fault "change.query" "UNAUTHORIZED" "transport" "repair"
			else
				fss4_br_change_query "" "" "${2:-}"
			fi
			;;
		rpc)
			fss4_br_rpc "${2:-}"
			;;
		*)
			fss4_br_static_fault "transport.probe" "INVALID_REQUEST" "method" "repair"
			;;
	esac
fi
