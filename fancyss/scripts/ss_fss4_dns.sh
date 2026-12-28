#!/bin/sh

# Fancyss Horizon 4.0 #125 PR 3 simulated DNS executor (scope: dns.apply).
# Runs ONLY on mock store / mock scopeState files via ss_fss4_exec.sh / ss_fss4_txn.sh.
# NEVER calls dbus, service, rc_service, ssconfig.sh, dnsmasq, chinadns-ng, smartdns,
# nslookup, dig, host, ping, curl, netstat, ss, iptables, ip6tables or nft.
# Pure compilation + controlled bootstrap / listener / local-query fixtures only.
#
# Registered functions (contract doc/implementation/fss4-execution-adapters.md):
#   fss4_dns_preview  <raw_request_file>                  (v1 change.preview envelope)
#   fss4_dns_precheck <plan> <plan_rec> <recovery> <work> <fault_out>
#   fss4_dns_exec     <plan> <task> <scope_state> <recovery> <fault> <out_dir>
# Pure helpers / CLI:
#   fss4_dns_compile <store_file> <ss_file> <req_file>    -> canonical compiled JSON
#   sh ss_fss4_dns.sh register [scope]                   -> register dns.apply via fss4_exec_register
#   sh ss_fss4_dns.sh preview                            -> preview on stdin
#   sh ss_fss4_dns.sh compile                            -> {store, scopeState, req} -> compiled JSON
#   sh ss_fss4_dns.sh event                              -> {state, events, context} -> {state, report, dirty}
#   sh ss_fss4_dns.sh node-lookup                        -> pure node A/AAAA & nodeV4Only decision JSON
#
# scopeState fixture keys (FSS4_MOCK_SCOPE_STATE_FILE):
#   sources / domainSources / dedicatedSources: [{id, sourceId, uid, kind|role: node|front|business|bootstrap,
#     domain|host, source|origin, group, upstream, aaaa, enabled, policy:{group,upstream,aaaa,ipset}}]
#   businessDomains: ["video.invalid", ...] or [{domain, aaaa, group}]
#   frontDomains: [...], frontNodes: [locator...], bootstrapTargets: ["dot.example.invalid", ...]
#   activeDomains: [domains that must resolve A under nodeV4Only; default all node/front domains]
#   choiceOrder: [group or policy...] (explicit input order on conflict; otherwise input encounter order)
#   upstreams: [...] or {chn:[...], gfw:[...]}; answers / precheckAnswers: {domain:{A:[],AAAA:[]}}
#   bootstrap: {domain:{A:[...], ok:true|false}}; bootstrapFail / precheckFail: booleans
#   listeners: {udp:true, tcp:true, owner:"chinadns-ng"|"smartdns"}; localQueries: {domain:{udp,tcp,A,AAAA,aaaaRcode}}
#   queryFail: {domain:{A:bool,AAAA:bool}} or {udp:bool,tcp:bool}; verifyDomains: [...]
#   wan6Ready: bool, enabled: bool, userClosed: bool, configVersion: number, nowSec: number, maxAttempts: 1..10
#     (bounded backoff table [60,180,300]s, maxAttempts default 3; event context drainQueue:false skips queue drain)
#   events: [recovery/callback event objects with type, version, wanEpoch, id?, ...]
#   runtime: persisted published config, cache, ready records, queue, backoff, lastFailure, publishCount.
# Successful publish also writes ${FSS4_TXN_DIR}/dns-runtime.json (0600, non-secret projection); failed runs leave
# published runtime / dns-runtime.json / cache / ready untouched (zero-write pre-publish failures leave all of
# scopeState untouched so the same Plan can retry; rolled-back post-load failures merge bookkeeping via CAS only).
# All scopeState writes use optimistic canonical-sha256 CAS; out_dir/evidence.json reports final scopeStateDigest
# and checkpoint/store evidence on every exit. Post-load protocol/query failures restore old state first:
# fully read back verified -> old_running + rollback:restored (no guard, retryable); unverified -> protected + guard.

FSS4_DNS_SCOPE="dns.apply"
FSS4_DNS_SCRIPT_DIR=""
case "$0" in
*/*) FSS4_DNS_SCRIPT_DIR="${0%/*}" ;;
esac

if [ "${FSS4_COMMON_LOADED:-0}" != "1" ]; then
	for fss4_common_cand in "${FSS4_COMMON_SH:-}" "${FSS4_DNS_SCRIPT_DIR}/ss_fss4_common.sh" \
		"./ss_fss4_common.sh" "fancyss/scripts/ss_fss4_common.sh" "/koolshare/scripts/ss_fss4_common.sh"; do
		if [ -n "${fss4_common_cand}" ] && [ -f "${fss4_common_cand}" ] && [ "${fss4_common_cand##*/}" = "ss_fss4_common.sh" ]; then
			. "${fss4_common_cand}"
			break
		fi
	done
fi

if ! fss4_has_fn fss4_change_preview || [ -z "${FSS4_EPOCH_VALID_JQ:-}" ]; then
	for fss4_dns_cand in "${FSS4_CHANGE_SH:-}" "${FSS4_DNS_SCRIPT_DIR}/ss_fss4_change.sh" \
		"./ss_fss4_change.sh" "fancyss/scripts/ss_fss4_change.sh" "/koolshare/scripts/ss_fss4_change.sh"; do
		if [ -n "${fss4_dns_cand}" ] && [ -f "${fss4_dns_cand}" ] && [ "${fss4_dns_cand##*/}" != "ss_fss4_dns.sh" ]; then
			. "${fss4_dns_cand}"
			break
		fi
	done
fi

fss4_dns_ensure_helpers() {
	if ! fss4_has_fn fss4_txn_load_evidence || ! fss4_has_fn fss4_exec_store_write_doc; then
		local c
		for c in "${FSS4_TXN_SH:-}" "${FSS4_DNS_SCRIPT_DIR}/ss_fss4_txn.sh" \
			"${FSS4_EXEC_SCRIPT_DIR:-}/ss_fss4_txn.sh" "./ss_fss4_txn.sh" \
			"fancyss/scripts/ss_fss4_txn.sh" "/koolshare/scripts/ss_fss4_txn.sh"; do
			if [ -n "${c}" ] && [ -f "${c}" ] && [ "${c##*/}" = "ss_fss4_txn.sh" ]; then
				. "${c}"
				if fss4_has_fn fss4_txn_load_evidence; then break; fi
			fi
		done
	fi
	if ! fss4_has_fn fss4_txn_load_evidence; then return 1; fi
	return 0
}

fss4_dns_is_uint() {
	case "$1" in ""|*[!0-9]*) return 1 ;; esac
	[ "${#1}" -le 15 ]
}

fss4_dns_self_path() {
	local p
	local d
	local b
	p="${1:-}"
	if [ -z "${p}" ] || [ "${p##*/}" != "ss_fss4_dns.sh" ]; then
		for b in "${FSS4_DNS_SCRIPT_DIR}/ss_fss4_dns.sh" "./ss_fss4_dns.sh" \
			"fancyss/scripts/ss_fss4_dns.sh" "/koolshare/scripts/ss_fss4_dns.sh"; do
			if [ -f "${b}" ] && [ ! -L "${b}" ]; then p="${b}"; break; fi
		done
	fi
	[ -n "${p}" ] || return 1
	d="${p%/*}"; [ "${d}" != "${p}" ] || d="."
	( cd "${d}" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "ss_fss4_dns.sh" )
}

fss4_dns_register() {
	local scope="${1:-${FSS4_DNS_SCOPE}}"
	local self
	[ "${scope}" = "${FSS4_DNS_SCOPE}" ] || return 1
	self="$(fss4_dns_self_path "${0:-}")" || return 1
	fss4_dns_ensure_helpers || return 1
	if ! fss4_has_fn fss4_exec_register; then
		local ed
		for ed in "${FSS4_EXEC_SH:-}" "${FSS4_DNS_SCRIPT_DIR}/ss_fss4_exec.sh" \
			"${FSS4_TXN_SCRIPT_DIR:-}/ss_fss4_exec.sh" "fancyss/scripts/ss_fss4_exec.sh" "/koolshare/scripts/ss_fss4_exec.sh"; do
			if [ -n "${ed}" ] && [ -f "${ed}" ] && [ "${ed##*/}" = "ss_fss4_exec.sh" ]; then
				. "${ed}"
				if fss4_has_fn fss4_exec_register; then break; fi
			fi
		done
	fi
	[ "${scope}" != "dns.plan" ] || return 1
	fss4_exec_register "${FSS4_DNS_SCOPE}" "${self}" fss4_dns_exec fss4_dns_preview fss4_dns_precheck
}

FSS4_DNS_JQ_VALIDATE_PREVIEW='
def is_uint: (type == "number") and (floor == .) and (. >= 0) and (. <= 9007199254740991);
def is_id: (type == "string") and (length >= 1) and (length <= 128) and (. != ".") and (. != "..") and ((gsub("[A-Za-z0-9._:-]"; "") | length) == 0);
def valid_epoch:
  (type == "object") and
  ((keys | sort) == (["bootId","capabilityDigest","loadedRevision","resourceDigest","runEpoch","savedRevision","wanEpoch"] | sort)) and
  (.bootId | type == "string") and (.resourceDigest | type == "string") and (.capabilityDigest | type == "string") and
  (.wanEpoch | is_uint) and (.runEpoch | is_uint) and (.savedRevision | is_uint) and
  ((.loadedRevision == null) or (.loadedRevision | is_uint));
def fault($code; $p; $retry):
  {code:$code, path:$p, retry:$retry, writes:0, requestId:null, expected:null, observed:null};
def canon_field($f): if $f == "node.ipv4Only" then "ss_basic_node_ipv4_only" else $f end;
def bad_field_idx($chs):
  ([ range(0; ($chs | length)) as $i | select((($chs[$i].field == "ss_basic_dns_plan") or ($chs[$i].field == "ss_basic_node_ipv4_only") or ($chs[$i].field == "node.ipv4Only")) | not) | $i ][0] // -1);
def dup_idx($chs):
  (reduce range(0; ($chs | length)) as $i ({s:{}, dup:-1};
     (canon_field($chs[$i].field)) as $f | if (.s | has($f)) then (if .dup < 0 then .dup = $i else . end) else .s[$f] = true end) | .dup);
def check_changes($chs; $curPlan; $curV4):
  (reduce range(0; ($chs | length)) as $i ({err: null};
     . as $acc | if $acc.err != null then $acc
     else ($chs[$i]) as $c
       | (if $c.field == "ss_basic_dns_plan" then $curPlan else $curV4 end) as $wantB
       | (if $c.field == "ss_basic_dns_plan" then (($c.after == "1") or ($c.after == "2")) else (($c.after == "0") or ($c.after == "1")) end) as $afterOk
       | if ($c.before != $wantB) then {err: fault("CONFLICT"; ("changes." + ($i | tostring) + ".before"); "preview")}
         elif ($afterOk | not) then {err: fault("INVALID_INPUT"; ("changes." + ($i | tostring) + ".after"); "preview")}
         else $acc end
     end) | .err);

($store[0].kv // {}) as $kv
| ($kv.ss_basic_dns_plan // "1") as $curPlan
| ($kv.ss_basic_node_ipv4_only // "0") as $curV4
| if $dupKeys or (length != 1) or (.[0] | type) != "object" then fault("INVALID_REQUEST"; "request"; "preview")
  else .[0] as $r
  | if (($r | keys | sort) != ["data","kind","method","v"]) or ($r.v != 1) or ($r.method != "change.preview") or ($r.kind != "request") then fault("INVALID_REQUEST"; "request"; "preview")
    elif (($r.data | type) != "object") or (($r.data | keys | sort) != ["baseRevision","changes","epoch","grantId","inputHandle","op","scope"]) then fault("INVALID_REQUEST"; "data"; "preview")
    else $r.data as $d
      | ($d.changes // null) as $chs
      | if (($d.scope | type) != "array") or (($d.scope | length) == 0) then fault("SCOPE_DENIED"; "scope"; "preview")
        elif ($d.scope | length) > 1 then fault("SCOPE_DENIED"; "scope.1"; "preview")
        elif $d.scope[0] != "dns.apply" then fault("SCOPE_DENIED"; "scope.0"; "preview")
        elif $d.op != "apply" then fault("INVALID_REQUEST"; "op"; "preview")
        elif ($d.baseRevision | is_uint | not) then fault("INVALID_REQUEST"; "baseRevision"; "preview")
        elif ($d.epoch | valid_epoch | not) then fault("INVALID_REQUEST"; "epoch"; "preview")
        elif $d.inputHandle != null then fault("INVALID_REQUEST"; "inputHandle"; "preview")
        elif ($d.grantId != null) and ($d.grantId | is_id | not) then fault("INVALID_REQUEST"; "grantId"; "preview")
        elif ($chs == null) or (($chs | type) != "array") then fault("INVALID_REQUEST"; "changes"; "preview")
        elif ([ $chs[]? | type == "object" and (.field | type == "string") and (.before | type == "string") and (.after | type == "string") and ((keys | sort) == ["after","before","field"]) ] | all(. == true) | not) then fault("INVALID_REQUEST"; "changes"; "preview")
        elif (dup_idx($chs)) >= 0 then fault("INVALID_REQUEST"; ("changes." + ((dup_idx($chs) | tostring)) + ".field"); "preview")
        elif (bad_field_idx($chs)) >= 0 then fault("SCOPE_DENIED"; ("changes." + ((bad_field_idx($chs) | tostring)) + ".field"); "preview")
        else (check_changes($chs; $curPlan; $curV4) // {__ok: {baseRevision: $d.baseRevision, epoch: $d.epoch, op: $d.op, scope: ["dns.apply"], changes: $chs, inputHandle: null, grantId: $d.grantId}})
        end
      end
    end
'

FSS4_DNS_JQ_ADDRESSES='
def addresses($key):
  (if has($key) then .[$key] else .[$key | ascii_downcase] end)
  | if type != "array" then []
    elif $key == "A" then
      map(select(type == "string") | split(".")
          | select(length == 4 and all(.[]; test("^(0|[1-9][0-9]{0,2})$") and (tonumber <= 255)))
          | join("."))
    else . end;
'

FSS4_DNS_JQ_COMPILE="${FSS4_DNS_JQ_ADDRESSES}"'
def lowdom: (tostring | ascii_downcase | gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "") | sub("\\.$"; ""));
def is_ip4: test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
def is_dom: (type == "string") and ((contains(":") | not) and (is_ip4 | not) and test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"));
def grpname: (tostring | gsub("[^A-Za-z0-9_]"; "_") | .[0:48]);
def safetok: (tostring | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:48]);
def safe_src: (tostring | if . == "" then "local" elif (test("://") or contains("@") or contains("?")) then "subscription_source" else (split("/")[0] | split("?")[0] | split("#")[0] | safetok) end);
def safe_sid: (tostring | if . == "" then "" elif (test("://") or contains("@") or contains("?")) then "subscription_source" else (split("/")[0] | split("?")[0] | split("#")[0] | safetok) end);
def not_removed($rem; $src; $sid): (($rem | length) == 0) or ((($rem | index(($src | tostring))) == null) and (($rem | index(($sid | tostring))) == null) and (($rem | index(($src | safe_src))) == null) and (($rem | index(($sid | safe_sid))) == null));
def ov_dom($ov; $raw; $sid; $src): ($ov[($sid | tostring)] // $ov[($sid | safe_sid)] // $ov[($src | tostring)] // $ov[($src | safe_src)] // $raw);
def boolval($d): if . == null then $d elif (. == true or . == "1" or . == "true") then true else false end;
def enabled_ok: if . == null then true elif (. == false or . == "0" or . == "false") then false else true end;
def normkind:
  (tostring | ascii_downcase) as $k
  | if ($k == "front" or $k == "front_server" or $k == "dialer") then "front"
    elif ($k == "business" or $k == "business_domain") then "business"
    elif ($k == "bootstrap" or $k == "dns" or $k == "dns_bootstrap") then "bootstrap"
    else "node" end;
def cleanhost:
  (tostring | gsub("^[ \t]+|[ \t]+$"; "") | ascii_downcase) as $s
  | if ($s | startswith("[")) then ($s | capture("^\\[(?<h>[^\\]]+)\\]") | .h)
    elif ($s | test("^[^:]+:[0-9]+$")) then ($s | split(":")[0])
    else $s end;
def nfield($kv; $nd; $id; $f): ($nd[$f] // $kv["ssconf_basic_\($f)_\($id)"] // "");
def node_ids($kv):
  ([ ($kv.fss_node_order // "") | split(",")[] | gsub("^[ \t]+|[ \t]+$"; "") | select(test("^[1-9][0-9]*$")) ]) as $o
  | ([ $kv | keys[] | select(test("^fss_node_[0-9]+$")) | sub("^fss_node_"; "") ]) as $k2
  | ([ $kv | keys[] | select(test("^ssconf_basic_server_[0-9]+$")) | sub("^ssconf_basic_server_"; "") ]) as $k1
  | (($o + $k2 + $k1) | unique | sort_by(tonumber));
def first_nonempty_str($arr): ([ $arr[]? | tostring | select(. != "") ][0] // "");
def node_info($kv; $id):
  (if (($kv["fss_node_\($id)"] | type) == "string") and (($kv["fss_node_\($id)"] | length) > 0)
   then (try ($kv["fss_node_\($id)"] | fromjson) catch {}) else {} end) as $nd
  | (first_nonempty_str([nfield($kv; $nd; $id; "server"), nfield($kv; $nd; $id; "hy2_server"), nfield($kv; $nd; $id; "naive_server"), nfield($kv; $nd; $id; "anytls_server")]) | cleanhost) as $host
  | (nfield($kv; $nd; $id; "_airport_identity") | tostring) as $ap
  | (nfield($kv; $nd; $id; "_source") | tostring) as $src0
  | {
      id: $id,
      uid: (nfield($kv; $nd; $id; "_identity") | tostring | if . == "" then ("locator:" + $id) else . end),
      airport: $ap,
      source: (if $ap != "" then $ap elif $src0 != "" then $src0 else "local" end),
      frontRef: (nfield($kv; $nd; $id; "_dialer_proxy") | tostring),
      domain: (if $host | is_dom then $host else "" end)
    };
def dedup_items:
  reduce .[] as $x ([]; if index($x) == null then . + [$x] else . end);
def mk_occ($dom; $kind; $src; $sid; $grp; $up; $aaaa; $nv; $nipset):
  {domain: ($dom | lowdom), kind: $kind, source: ($src | safe_src), sourceId: ($sid | safe_sid),
   policy: {group: ($grp | grpname),
            upstream: ($up | if type == "string" then . else tojson end),
            aaaa: $aaaa,
            ipset: (if $grp == "business" then "business" elif (($kind == "node" or $kind == "front") and $nv) then "ignlist" else $nipset end)}};

def upstream_norm($gdef):
  (if type == "object" then . else {address: .} end) as $u
  | (($u.group // $u.policyGroup // $gdef // "chn") | grpname) as $g
  | (($u.address // $u.addr // $u.server // $u.ip // "") | tostring | gsub("^[ \t]+|[ \t]+$"; "")) as $raw
  | ($raw | contains("@")) as $creds
  | (if ($raw | contains("://")) then ($raw | split("://")) else [null, $raw] end) as $sp
  | (($u.proto // $u.type // $sp[0] // "udp") | tostring | ascii_downcase) as $praw
  | (if ($praw == "dot" or $praw == "tls") then "tls"
      elif ($praw == "https" or $praw == "doh") then "https"
      elif $praw == "tcp" then "tcp" else "udp" end) as $proto
  | (($sp[1] | tostring | split("/")[0] | gsub("^[ \t]+|[ \t]+$"; "")) ) as $rest
  | (if ($rest | startswith("[")) then ($rest | capture("^\\[(?<h>[^\\]]+)\\](?<t>.*)$") | (.h + "|" + .t))
      else ($rest + "|") end) as $hp
  | ($hp | split("|")) as $hpp
  | ($hpp[0] | ascii_downcase) as $addr
  | (($hpp[1] // "") | if test("^:[0-9]+$") then sub("^:"; "") else "" end) as $pstr
  | ($u.port // (if $pstr != "" then ($pstr | tonumber) else (if $proto == "tls" then 853 elif $proto == "https" then 443 else 53 end) end)) as $port
  | ($addr | is_dom) as $addrIsDom
  | {
      group: $g, proto: $proto, address: $addr, port: $port,
      host: (if (($u.host // "") | tostring) != "" then (($u.host // "") | lowdom) elif $addrIsDom then $addr else "" end),
      ok: (((($addr | length) > 0) and ($creds | not) and (($addr | test("^[A-Za-z0-9.:%_-]+$")) or $addrIsDom)) and (($port | type) == "number") and ($port == ($port | floor)) and ($port >= 1) and ($port <= 65535))
    };

($st[0] // {}) as $st0
| ($st0.kv // {}) as $kv
| ($sx[0] // {}) as $sx0
| ($rq[0] // {}) as $rq0
| ($sx0.runtime // {}) as $rt0
| ($rt0.domainOverrides // {}) as $domOv
| (($rt0.removedSources // []) | if type == "array" then map(tostring) else [] end) as $remSrcs
| ([ $rq0.changes[]? | select(.field == "ss_basic_dns_plan") | .after ][0]) as $chPlan
| (($rt0.planSwitch // "") | tostring | ascii_downcase | if (. == "1" or . == "2" or . == "chinadns-ng" or . == "smartdns" or . == "china" or . == "smart") then . else null end) as $rtPlan
| (($chPlan // $sx0.dnsPlan // $rtPlan // $kv.ss_basic_dns_plan // "1") | tostring) as $planRaw
| (if ($planRaw == "2" or $planRaw == "smartdns" or $planRaw == "smart") then "2" else "1" end) as $dnsPlan
| ([ $rq0.changes[]? | select(.field == "ss_basic_node_ipv4_only" or .field == "node.ipv4Only") | .after ][0]) as $chV4
| (if $chV4 != null then ($chV4 == "1" or $chV4 == true)
   elif (($sx0.nodeV4Only | type) == "boolean") then $sx0.nodeV4Only
   else (($kv.ss_basic_node_ipv4_only // "0") == "1") end) as $nodeV4Only
| (if $nodeV4Only then "ignlist" else "ignlist,ignlist6" end) as $nodeIpset
| ($rq0.epoch // $st0.epoch // {}) as $ep
| ($sx0.businessIPv6 // {}) as $b6in
| (($b6in.policy6 // $b6in.policy // $kv.ss_basic_proxy_ipv6_outbound // "follow") | tostring) as $b6pol
| (($b6in.enabled | boolval((($kv.ss_basic_proxy_ipv6 // "0") == "1")))) as $b6enabled
| (($b6in.aaaa // $sx0.businessAaaa // (if ($b6pol == "reject" or $b6pol == "filter") then "filter" else "keep" end)) | tostring) as $b6aaaa
| {enabled: $b6enabled, policy6: $b6pol, aaaa: $b6aaaa} as $businessIPv6

| (node_ids($kv) | map(node_info($kv; .))) as $nodes

| (if (($sx0.upstreams | type) == "array") then [ $sx0.upstreams[] ]
   elif (($sx0.upstreams | type) == "object") then
     [ $sx0.upstreams | to_entries[] | .key as $g | ((.value | if type == "array" then . else [.] end)[]) | (if type == "object" then . + {group: $g} else {group: $g, address: .} end) ]
   else
     ([ range(1; 4) as $i |
        if ($kv["ss_basic_chng_china_dns_\($i)_chk"] == "1") then
          (($kv["ss_basic_chng_china_net_\($i)_typ"] // "UDP") | ascii_downcase) as $t
          | ($t | if contains("dot") then "dot" elif contains("tcp") then "tcp" else "udp" end) as $tk
          | {group: "chn", proto: (if $tk == "dot" then "tls" elif $tk == "tcp" then "tcp" else "udp" end),
             address: ($kv["ss_basic_chng_china_\($tk)_\($i)_usr"] // $kv["ss_basic_chng_china_udp_\($i)_opt"] // "")}
        else empty end ]) as $chngC
     | ([ range(1; 4) as $i |
        if ($kv["ss_basic_chng_trust_dns_\($i)_chk"] == "1") then
          (($kv["ss_basic_chng_trust_net_\($i)_typ"] // "UDP") | ascii_downcase) as $t
          | ($t | if contains("dot") then "dot" elif contains("tcp") then "tcp" else "udp" end) as $tk
          | {group: "gfw", proto: (if $tk == "dot" then "tls" elif $tk == "tcp" then "tcp" else "udp" end),
             address: ($kv["ss_basic_chng_trust_\($tk)_\($i)_usr"] // $kv["ss_basic_chng_trust_udp_\($i)_opt"] // "")}
        else empty end ]) as $chngT
     | (if (($kv.ss_basic_smrt_chn_dns // "") | startswith("j1:")) then
          (try (($kv.ss_basic_smrt_chn_dns | sub("^j1:"; "")) | fromjson) catch null) as $j
          | [ $j.items[]? | {group:"chn", proto:(.proto // .type // "udp"), address:(.addr // .address // .server // ""), port:(.port // 53), host:(.host // "")} ]
        else [] end) as $smC
     | (if (($kv.ss_basic_smrt_gfw_dns // "") | startswith("j1:")) then
          (try (($kv.ss_basic_smrt_gfw_dns | sub("^j1:"; "")) | fromjson) catch null) as $j
          | [ $j.items[]? | {group:"gfw", proto:(.proto // .type // "udp"), address:(.addr // .address // .server // ""), port:(.port // 53), host:(.host // "")} ]
        else [] end) as $smG
     | if (($chngC + $chngT + $smC + $smG) | length) > 0 then ($chngC + $chngT + $smC + $smG)
       else [{group:"chn",proto:"udp",address:"192.0.2.53"},{group:"gfw",proto:"udp",address:"198.51.100.53"}] end
   end) as $upRaw
| ($upRaw | map(upstream_norm("chn"))) as $upAll
| ([ $upAll[] | select(.ok) | {group, proto, address, port, host} ] | sort_by(.group, .proto, .address, .port) | unique) as $upstreams
| ([ $upAll[] | select(.ok | not) | {group, reason: "invalid_upstream"} ]) as $invalidUpstreams
| ($upstreams | group_by(.group) | map({key: .[0].group, value: .}) | from_entries) as $upByGroup
| (([ $upstreams[] | select(.host != "" and (.host | is_dom)) | .host ] + [ ($sx0.bootstrapTargets // [])[]? | tostring | lowdom ]) | unique) as $bootstrapTargets

| ( [ $nodes[] | . as $n | select($n.domain != "" and not_removed($remSrcs; $n.source; $n.uid))
      | (($domOv[$n.uid] // $domOv[$n.id] // $n.domain) | lowdom) as $d
      | mk_occ($d; "node"; $n.source; $n.uid; "node"; "chn"; (if $nodeV4Only then "filter" else "keep" end); $nodeV4Only; $nodeIpset)
    ] as $derivedNode
  | [ $nodes[] as $n | select(($n.frontRef | test("^[1-9][0-9]*$"))) | $n.frontRef as $fid
      | [ $nodes[] | select(.id == $fid) | select(.domain != "" and not_removed($remSrcs; .source; .uid)) ][0] as $target
      | select($target != null)
      | mk_occ(($domOv[$target.uid] // $domOv[$target.id] // $target.domain) | lowdom; "front"; $target.source; $target.uid; "node"; "chn"; (if $nodeV4Only then "filter" else "keep" end); $nodeV4Only; $nodeIpset)
    ] as $derivedFront
  | ([ ($sx0.frontDomains // [])[]? | (if type == "string" then {domain: .} else . end) as $fd
        | ($fd.source // "front_explicit") as $fsrc
        | ($fd.sourceId // $fd.uid // "front_explicit") as $fsid
        | select(not_removed($remSrcs; $fsrc; $fsid))
        | mk_occ((ov_dom($domOv; ($fd.domain // $fd.host // ""); $fsid; $fsrc)) | lowdom; "front"; $fsrc; $fsid; ($fd.group // ($fd.policy | if type == "object" then .group else null end) // "node"); ($fd.upstream // ($fd.policy | if type == "object" then .upstream else null end) // "chn"); (if $nodeV4Only then "filter" else ($fd.aaaa // ($fd.policy | if type == "object" then .aaaa else null end) // "keep") end); $nodeV4Only; $nodeIpset) ]
      + [ ($sx0.frontNodes // [])[]? | tostring as $nid | [ $nodes[] | select(.id == $nid) | select(.domain != "" and not_removed($remSrcs; .source; .uid)) ][0] as $t
        | select($t != null) | mk_occ(($domOv[$t.uid] // $t.domain) | lowdom; "front"; $t.source; $t.uid; "node"; "chn"; (if $nodeV4Only then "filter" else "keep" end); $nodeV4Only; $nodeIpset) ]) as $frontExplicit
  | ([ ($sx0.sources // $sx0.domainSources // [])[]?, ($sx0.dedicatedSources // [])[]? ]
      | map(select(enabled_ok)) | map(
        (if type == "string" then {domain: .} else . end) as $s
        | ($s.source // $s.sourceId // $s.origin // (if $s.dedicated == true then "dedicated" else "explicit" end)) as $ssrc
        | ($s.sourceId // $s.uid // $s.id // "") as $ssid
        | select(not_removed($remSrcs; $ssrc; $ssid))
        | (($s.kind // $s.role // "node") | normkind) as $k
        | ((ov_dom($domOv; ($s.domain // $s.host // ""); $ssid; $ssrc)) | lowdom) as $d
        | (($s.policy // {}) | if type == "object" then . else {} end) as $pol
        | (($pol.group // $s.group) // (if ($k == "node" or $k == "front") then "node" elif $k == "bootstrap" then "bootstrap" else "business" end)) as $g
        | mk_occ($d; $k; $ssrc; $ssid; $g;
                 ($pol.upstream // $s.upstream // (if ($k == "node" or $k == "front") then "chn" elif $k == "bootstrap" then "direct" else "default" end));
                 (($pol.aaaa // $s.aaaa) // (if ($k == "node" or $k == "front") and $nodeV4Only then "filter" elif $k == "business" then $b6aaaa else "keep" end));
                 $nodeV4Only; $nodeIpset)
      )) as $explicitOcc
  | ([ ($sx0.businessDomains // [])[]? | (if type == "string" then {domain: .} else . end) as $bd
        | ($bd.policy | if type == "object" then . else {} end) as $bp
        | mk_occ(($bd.domain // $bd.host // "") | lowdom; "business"; ($bd.source // "business"); ($bd.id // ""); ($bp.group // $bd.group // "business");
                 ($bp.upstream // $bd.upstream // "default"); ($bp.aaaa // $bd.aaaa // $b6aaaa); $nodeV4Only; $nodeIpset) ]) as $bizOcc
  | ($derivedNode + $derivedFront + $frontExplicit + $explicitOcc + $bizOcc) as $occ
  | {occ: $occ,
     invalidDomains: ([ $occ[] | select(.domain | is_dom | not) | .domain ] | unique),
     directOcc: [ $occ[] | select((.kind == "node" or .kind == "front") and (.domain | is_dom)) ]
    }) as $cat

| ($cat.occ | map(select(.domain | is_dom))) as $validOcc
| ([ $validOcc[].domain ] | unique) as $allDomains
| (reduce $allDomains[] as $dom ({};
     [ $validOcc[] | select(.domain == $dom) ] as $rows
     | ([ $rows[].kind ] | unique) as $roles
     | (reduce ($rows | map(.policy))[] as $p ([]; if index($p) == null then . + [$p] else . end)) as $pols
     | ($sx0.choiceOrder // null) as $co
     | (if ($pols | length) == 1 then {p: $pols[0], by: "single"}
        elif ($co | type) == "array" then
          (reduce $co[] as $c ({found: null};
             if .found != null then .
             else
               (if ($c | type) == "object" then
                  ([ $pols[] | select(. == $c or .group == ($c.group // "")) ][0])
                else
                  ([ $pols[] | select(.group == ($c | tostring) or .upstream == ($c | tostring)) ][0])
                end) as $hit
               | if $hit != null then .found = $hit else . end
             end)) as $coHit
          | if $coHit.found != null then {p: $coHit.found, by: "choice_order"} else {p: $pols[0], by: "input_order"} end
        else {p: $pols[0], by: "input_order"} end) as $choice
     | .[$dom] = {
         domain: $dom, roles: $roles,
         sources: ([ $rows[] | {source, sourceId, kind} ] | unique | sort_by(.source, .kind, .sourceId)),
         sourceNames: ([ $rows[].source ] | unique | sort),
         policies: $pols,
         policyConflict: (($pols | length) > 1),
         policy: $choice.p, chosenBy: $choice.by,
         aaaa: (if ((($roles | index("node")) != null) or (($roles | index("front")) != null)) and $nodeV4Only then "filter" else ($choice.p.aaaa // "keep") end)
       }
   )) as $recMap
| ([ $recMap | to_entries[] | select(.value | ((.roles - ["node","front"]) | length) < (.roles | length)) ] | sort_by(.key)) as $directRecs
| ($directRecs | reduce .[] as $e ({}; .[$e.value.policy.group] = ((.[$e.value.policy.group] // []) + [$e.key]))) as $grpRaw
| (reduce ($grpRaw | to_entries | sort_by(.key))[] as $e ({}; .[$e.key] = ($e.value | unique | sort))) as $grpSorted
| (({"node": ($grpSorted["node"] // [])} + $grpSorted)) as $byGroup
| ($byGroup | to_entries | map(select(.value | length > 0) | {key: .key, value: .value})) as $nonEmptyGroups
| (($nonEmptyGroups | map({key: .key, value: (if .key == "node" then "node_direct" else (.key | grpname) end)})) | from_entries) as $setForGroup

| ($nonEmptyGroups | map({group: .key, set: $setForGroup[.key], domains: .value})) as $groupObjs
| ($groupObjs | map({name: .set, logical: .group, file: (if .group == "node" then "ss_node_domains.txt" else ("dns_group_" + .set + ".txt") end)})) as $sets0
| ($sets0 + (if ($bootstrapTargets | length) > 0 then [{name: "bootstrap_dns", logical: "bootstrap", file: "dns_bootstrap.txt"}] else [] end)) as $domainSets
| ($groupObjs | map({set: .set, group: .group, upstreamPolicy: ($recMap[.domains[0]].policy.upstream), rule: "direct_explicit", antiInherit: true, afterProxy: true, ipset: (if $nodeV4Only then "#4:ignlist,#6:-" else "#4:ignlist,#6:ignlist6" end)})) as $groupRules
| ([ ($sx0.antiInheritDomains // [])[]? | tostring | lowdom ] | unique | map(select(is_dom))) as $aiDoms
| ($groupRules + (if ($aiDoms | length) > 0 then [{set: "chnlist_noipset", group: "direct_exception", upstreamPolicy: "chn", rule: "direct_override_proxy_parent", antiInherit: true, afterProxy: true, ipset: "#4:chnlist,#6:chnlist6"}] else [] end) + (if ($bootstrapTargets | length) > 0 then [{set: "bootstrap_dns", group: "bootstrap", upstreamPolicy: "direct", rule: "bootstrap_direct", antiInherit: false, afterProxy: true, ipset: "#4:ignlist,#6:ignlist6"}] else [] end)) as $sdRules
| ([ $sdRules[] | select(.antiInherit) | .set ] | unique | sort) as $antiInherit
| ( [ $groupObjs[] | select(.group == "node") | "address /domain-set:" + .set + "/" + (if $nodeV4Only then "#6" else "-6" end) ]
    + [ $groupObjs[] | select(.group != "node") | "address /domain-set:" + .set + "/" + (if $nodeV4Only then "#6" else "-6" end) ]
    + (if ($bootstrapTargets | length) > 0 then ["address /domain-set:bootstrap_dns/-6"] else [] end)
    + (if ($aiDoms | length) > 0 then ["address /domain-set:chnlist_noipset/-6"] else [] end) ) as $sdIpv6

| ([ $groupObjs[] | {name: (if .group == "node" then "node" else .group end), tag: (if .group == "node" then "tag:node" else ("tag:" + .group) end), domainFile: (if .group == "node" then "ss_node_domains.txt" else ("dns_group_" + .set + ".txt") end), upstreamGroup: (if .group == "node" then "chn" else .group end), ipset: (if $nodeV4Only then "ignlist" else "ignlist,ignlist6" end), noIpv6: $nodeV4Only}] ) as $cdGroups
| (($sx0.noIpv6Tags // []) + (if $nodeV4Only then [ $cdGroups[].tag ] else [] end) | dedup_items) as $noIpv6Tags

| ( [ $groupObjs[] | .group as $g | "group:" + (if $g == "node" then "node" else $g end), "upstream:" + (if $g == "node" then "chn" else $g end) ]
    + (if ($dnsPlan == "1") then
         ([ $cdGroups[] | "chinadns-ng.group." + .name ] + (if $nodeV4Only then [ $cdGroups[] | "chinadns-ng.no-ipv6." + .tag ] else [] end))
       else
         ([ $domainSets[] | "smartdns.domain-set." + .name ] + [ $sdRules[] | "smartdns.domain-rules." + .set ] + [ $sdIpv6[] | "smartdns.ipv6:" + . ])
       end)
    + (if $nodeV4Only then ["policy:nodeV4Only=1"] else ["policy:nodeV4Only=0"] end) ) as $configRefs

| ($sx0.answers // $sx0.resolve // {}) as $ans
| ($recMap | to_entries | map(.value as $v | select(((($v.roles - ["node","front"]) | length) < ($v.roles | length))) | .key)) as $ndKeys
| (reduce $ndKeys[] as $d ({};
     ($ans[$d] // {}) as $a
     | ($a | if type == "object" then . else {} end) as $ao
     | ($ans | has($d)) as $answered
     | ($ao | addresses("A")) as $aList
     | ($ao | addresses("AAAA")) as $aaaaList
     | (($answered and (($aList | length) == 0)) and $nodeV4Only) as $noA
     | ($answered and (($aList | length) == 0) and (($aaaaList | length) == 0)) as $bothEmpty
     | .[$d] = {
         domain: $d,
         preferredFamily: (if (($aList | length) > 0) or ($answered | not) then "A" elif (($aaaaList | length) > 0) then (if $nodeV4Only then "none" else "AAAA" end) else "none" end),
         query: (if $nodeV4Only or (($aList | length) > 0) or ($answered | not) then "A" else "AAAA" end),
         reuseCachedAAAA: (if $nodeV4Only then false else true end),
         dropAAAA: (if $nodeV4Only then true else false end),
         unavailable: ($noA or $bothEmpty),
         code: (if $noA then "NO_NODE_A" elif $bothEmpty then "DOMAIN_UNRESOLVED" else null end),
         silentDirect: false, routeToDirect: false, dropAllAAAA: false
       }
   )) as $nodeAvailability

| {
    dnsPlan: $dnsPlan,
    planName: (if $dnsPlan == "2" then "smartdns" else "chinadns-ng" end),
    resolver: (if $dnsPlan == "2" then "smartdns" else "chinadns-ng" end),
    nodeV4Only: $nodeV4Only,
    wanEpoch: ($ep.wanEpoch // 0),
    bootId: ($ep.bootId // ""),
    resourceDigest: ($ep.resourceDigest // ""),
    businessIPv6: $businessIPv6,
    businessDomains: ([ $recMap | to_entries[] | select((.value.roles | index("business")) != null) | .key ] | sort),
    nodeDomains: ([ $recMap | to_entries[] | select((.value.roles | index("node")) != null) | .key ] | sort),
    frontDomains: ([ $recMap | to_entries[] | select((.value.roles | index("front")) != null) | .key ] | sort),
    bootstrapDomains: $bootstrapTargets,
    domainRecords: ([ $recMap | to_entries[] | .value ] | sort_by(.domain)),
    byDomain: $recMap,
    directGroups: {byGroup: $byGroup, node: ($byGroup["node"] // [])},
    upstreams: $upstreams,
    upstreamsByGroup: $upByGroup,
    bootstrapTargets: $bootstrapTargets,
    smartdns: {domainSets: $domainSets, rules: $sdRules, antiInherit: $antiInherit, ipv6Policy: $sdIpv6, directExceptions: $aiDoms},
    chinaDnsNg: {groups: $cdGroups, noIpv6Tags: $noIpv6Tags, nodeTag: "tag:node"},
    configRefs: ($configRefs | unique | sort),
    nodeAvailability: $nodeAvailability,
    warnings: ([ $recMap | to_entries[] | select(.value.policyConflict) | {code: "DNS_POLICY_CONFLICT", domain: .key, sources: .value.sourceNames, chosenGroup: .value.policy.group}] | sort_by(.domain)),
    invalidUpstreams: $invalidUpstreams,
    invalidDomains: $cat.invalidDomains,
    candidateCore: null
  }
| .candidateCore = {
    dnsPlan, nodeV4Only, wanEpoch, resourceDigest,
    directGroups, upstreams, upstreamsByGroup, bootstrapDomains, bootstrapTargets,
    smartdns: .smartdns, chinaDnsNg: .chinaDnsNg, configRefs, businessIPv6,
    domainPolicies: (reduce .domainRecords[] as $r ({}; .[$r.domain] = {group: $r.policy.group, upstream: $r.policy.upstream, aaaa: $r.aaaa, roles: $r.roles})),
    nodeAvailability
  }
| del(.candidateCore.nodeAvailability)
'

FSS4_DNS_JQ_PRECHECK="${FSS4_DNS_JQ_ADDRESSES}"'
def bval($d): if . == null then $d elif (. == true or . == "1" or . == "true") then true else false end;
def ok($sum): {ok: true, code: null, path: null, retry: null, bootstrap: $sum.bootstrap, groupSummary: $sum.groupSummary};
def fail($code; $path; $retry; $bootTargets):
  {ok: false, code: $code, path: $path, retry: $retry,
   bootstrap: {targets: $bootTargets, failures: []}, groupSummary: {checkedDomains: 0, groups: 0, conflicts: 0}};

($cand[0]) as $c
| ($sx[0] // {}) as $s
| ($fl[0] // {}) as $f
| ($c.bootstrapTargets // []) as $bt

| if (($c.invalidUpstreams // []) | length) > 0 then
    {ok:false, code:"INVALID_DNS_UPSTREAM", path:"upstreams", retry:"preview", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  elif (($c.invalidDomains // []) | length) > 0 then
    {ok:false, code:"INVALID_INPUT", path:"sources", retry:"preview", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  elif (($c.upstreams // []) | length) == 0 then
    {ok:false, code:"INVALID_DNS_UPSTREAM", path:"upstreams", retry:"preview", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  elif ($c.dnsPlan == "2") and ((($c.upstreamsByGroup.chn // []) | length) < 1 or (($c.upstreamsByGroup.chn // []) | length) > 16) then
    {ok:false, code:"INVALID_DNS_UPSTREAM", path:"upstreams.chn", retry:"preview", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  elif ($c.dnsPlan == "2") and ((($c.upstreamsByGroup.gfw // []) | length) < 1 or (($c.upstreamsByGroup.gfw // []) | length) > 16) then
    {ok:false, code:"INVALID_DNS_UPSTREAM", path:"upstreams.gfw", retry:"preview", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  elif (($s.bootstrapFail == true) or ($f.fault == "bootstrap_fail")) then
    {ok:false, code:"BOOTSTRAP_FAILED", path:"bootstrap", retry:"later", bootstrap:{targets:$bt, failures:$bt}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
  else
    ([ $bt[] as $d |
       ($s.bootstrap // {}) as $bm
       | if ($bm | type) != "object" or ($bm | has($d) | not) then {d: $d, ok: true}
         else ($bm[$d]) as $e
           | (if ($e | type) == "boolean" then $e
              elif ($e | type) == "string" then ($e != "fail")
              elif ($e | type) == "object" then
                (($e.ok != false) and
                 (if ($e | has("A")) then (($e.A // []) | type == "array" and (($e.A // []) | length) > 0) else true end) and
                 (if ($e | has("addresses")) then (($e.addresses // []) | length) > 0 else true end))
              else false end) as $eok
           | {d: $d, ok: $eok}
         end
      ] | map(select(.ok | not) | .d)) as $bFail
    | if ($bFail | length) > 0 then
        {ok:false, code:"BOOTSTRAP_FAILED", path:"bootstrap", retry:"later", bootstrap:{targets:$bt, failures:$bFail}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
      elif ($s.precheckFail == true or $f.fault == "group_precheck_fail") then
        {ok:false, code:"GROUP_PRECHECK_FAILED", path:"groups", retry:"later", bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:0,groups:0,conflicts:0}}
      else
        ($c.directGroups.byGroup // {}) as $bg
        | ([ $bg | to_entries[] | select((.value | length) > 0) | .key ]) as $gnames
        | ($s.groupFail // [] | if type == "array" then . else [] end) as $gfail
        | ( [ $bg | to_entries[] | .value[] ] | unique | sort ) as $dDomains
        | (reduce $dDomains[] as $d ({bad: null, noA: null, checked: 0};
             .checked = (.checked + 1)
             | ($s.precheckAnswers // {}) as $pa
             | ($s.answers // $s.resolve // {}) as $ans
             | (if ($pa | type) == "object" and ($pa | has($d)) then $pa[$d]
                elif ($ans | type) == "object" and ($ans | has($d)) then $ans[$d]
                else {A: ["192.0.2.10"]} end | if type == "object" then . else {} end) as $po
             | ($po | addresses("A") | length) as $an
             | ($po | addresses("AAAA") | length) as $aan
             | if (.noA == null) and $c.nodeV4Only and ($an == 0) then .noA = $d
               elif (.bad == null) and (($po.ok == false) or ($an == 0 and $aan == 0) or ($an == 0 and (($s.wan6Ready | bval(true)) == false))) then .bad = $d
               else . end)) as $gres
        | if ($gnames - ($gfail | map(tostring))) != $gnames then
            {ok:false, code:"GROUP_PRECHECK_FAILED", path:"groups", retry:"later",
             bootstrap:{targets:$bt, failures:[]}, groupSummary:{checkedDomains:($gres.checked), groups:($gnames|length), conflicts:0}}
          elif ($gres.noA != null) then
            {ok:false, code:"NO_NODE_A", path:"nodeV4Only", retry:"repair", bootstrap:{targets:$bt, failures:[]},
             groupSummary:{checkedDomains:($gres.checked), groups:($gnames|length), conflicts:0}}
          elif ($gres.bad != null) then
            {ok:false, code:"GROUP_PRECHECK_FAILED", path:"groups", retry:"repair", bootstrap:{targets:$bt, failures:[]},
             groupSummary:{checkedDomains:($gres.checked), groups:($gnames|length), conflicts:0}}
          else
            {ok:true, code:null, path:null, retry:null,
             bootstrap:{targets:$bt, failures:[]},
             groupSummary:{checkedDomains:($gres.checked), groups:($gnames|length), conflicts:([$c.warnings[]?] | length)}}
          end
      end
  end
'

FSS4_DNS_JQ_VERIFY='
def bval($d): if . == null then $d elif (. == true or . == "1" or . == "true") then true else false end;
def pick_bool2($a; $b; $d): if (($a == true) or ($a == false)) then $a elif (($b == true) or ($b == false)) then $b else $d end;
def normarr: if (. | type) == "array" then map(tostring) | sort else [] end;

($cand[0]) as $c
| ($sx[0] // {}) as $s
| ($fl[0] // {}) as $f
| ($s.listeners // {}) as $l
| ($l.udp | bval(true)) as $lu0
| ($l.tcp | bval(true)) as $lt0
| ($s.udpListener | bval($lu0)) as $lu1
| ($s.tcpListener | bval($lt0)) as $lt1
| (if ($f.udpReady == false) or ($f.fault == "tcp_only") then false else $lu1 end) as $udpL
| (if ($f.tcpReady == false) or (($f.fault // "") | (. == "udp_only" or . == "tcp_missing" or . == "protocol_udp_only")) then false else $lt1 end) as $tcpL
| (($l.owner // "") | tostring) as $owner
| (($owner == "") or ($owner == $c.resolver)) as $ownerOk
| ($udpL and $ownerOk) as $udpBase
| ($tcpL and $ownerOk) as $tcpBase
| ($s.answers // $s.resolve // {}) as $ans
| ($s.queryFail // {}) as $qf
| ($s.localQueries // {}) as $lq
| (if (($s.verifyDomains // []) | type) == "array" and (($s.verifyDomains | length) > 0)
    then [ $s.verifyDomains[] | tostring | ascii_downcase ]
    else ((($c.nodeDomains // []) + ($c.frontDomains // []) + ($c.businessDomains // [])) | map(ascii_downcase) | unique)
   end) as $vd0
| (if ($vd0 | length) > 0 then $vd0 else ["dns-check.invalid"] end) as $vds

| (reduce $vds[] as $d ({rows: [], udpOk: true, tcpOk: true, aOk: true, aaaaOk: true};
    ($ans[$d] | if type == "object" then . else null end) as $a
    | ($a // {A: ["192.0.2.80"], AAAA: ["2001:db8::80"]}) as $ao
    | ($a != null and (($ao | has("A")) | not)) as $noAField
    | (if $a != null and ($ao | has("A")) then ($ao.A | normarr)
       elif $noAField then ["192.0.2.80"]
       else ["192.0.2.80"] end) as $expA
    | ($c.byDomain[$d].aaaa // (if $c.nodeV4Only and (($c.nodeDomains | index($d)) != null or ($c.frontDomains | index($d)) != null) then "filter" else $c.businessIPv6.aaaa end) // "keep") as $pol
    | ($ao.aaaaRefused == true or $ao.aaaaRefused == "true") as $refusedAAAA
    | (if $pol == "filter" then []
       elif $refusedAAAA then []
       elif $a != null and ($ao | has("AAAA")) then ($ao.AAAA | normarr)
       else ["2001:db8::80"] end) as $expAAAA
    | ($lq[$d] | if type == "object" then . else {} end) as $q
    | ($qf[$d] | if type == "object" then . else {} end) as $qfD
    | pick_bool2($q.udp; $q.udpA; true) as $qUdp
    | pick_bool2($q.tcp; $q.tcpA; true) as $qTcp
    | (if ($q | has("A")) then ($q.A | normarr)
       elif ($qfD.A == true or $qf.udpA == true or $qf.tcpA == true or $f.aFail == true) then []
       else $expA end) as $obsA
    | (if ($q | has("AAAA")) then ($q.AAAA | normarr)
       elif ($qfD.AAAA == true) then (if $pol == "filter" then ["2001:db8::dead"] else [] end)
       elif ($f.dropBusinessAAAA == true and $pol == "keep") or ($f.aaaaLeak == true and $pol == "filter") then (if $pol == "filter" then ["2001:db8::dead"] else [] end)
       else $expAAAA end) as $obsAAAA
    | (($q.aaaaRcode // "") | tostring | ascii_upcase) as $rcode
    | (($rcode == "") or (if ($pol == "filter" or $refusedAAAA or ($expAAAA | length) == 0) then ($rcode == "NODATA" or $rcode == "REFUSED" or $rcode == "NOERROR") else ($rcode == "NOERROR") end)) as $rcodeOk
    | (($obsA == $expA) and ((($pol != "filter") or (($c.nodeDomains | index($d)) == null and ($c.frontDomains | index($d)) == null)) or (($expA | length) > 0))) as $aok
    | ((($obsAAAA | length) == ($expAAAA | length)) and ($obsAAAA == $expAAAA) and $rcodeOk) as $aaaok
    | ($udpBase and $qUdp) as $uok
    | ($tcpBase and $qTcp) as $tok
    | .rows = (.rows + [{domain: $d, policy: $pol, udpOk: $uok, tcpOk: $tok, aOk: $aok, aaaaOk: $aaaok, aCount: ($obsA | length), aaaaCount: ($obsAAAA | length), expectedFilterAAAA: ($pol == "filter")}])
    | .udpOk = (.udpOk and $uok)
    | .tcpOk = (.tcpOk and $tok)
    | .aOk = (.aOk and $aok)
    | .aaaaOk = (.aaaaOk and $aaaok)
  )) as $agg
| ($agg.udpOk and $agg.tcpOk) as $dualOk
| ($agg.aOk and $agg.aaaaOk) as $qOk
| (if ($dualOk | not) then {kind: "protocol", path: (if ($agg.udpOk | not) then "udp" else "tcp" end), domain: null}
    elif ($agg.aOk | not) then (([ $agg.rows[] | select(.aOk | not) | .domain ][0]) as $ad | {kind: "query", path: "A", domain: $ad})
    elif ($agg.aaaaOk | not) then (([ $agg.rows[] | select(.aaaaOk | not) | .domain ][0]) as $ad6 | {kind: "query", path: "AAAA", domain: $ad6})
    else null end) as $ff

| {udpReady: $udpBase, tcpReady: $tcpBase, queryReady: $qOk, aReady: $agg.aOk, aaaaReady: $agg.aaaaOk,
   udpQueriesOk: $agg.udpOk, tcpQueriesOk: $agg.tcpOk, dnsReady: ($dualOk and $qOk and $agg.udpOk and $agg.tcpOk),
   owner: $owner, ownerOk: $ownerOk, perDomain: $agg.rows, firstFailure: $ff,
   firewallReady: "unverified", hostReady: "unverified", dnsOnly: true}
'

FSS4_DNS_JQ_EVENT='
def ntype:
  (tostring | ascii_downcase) as $t
  | if ($t == "wan6_delayed" or $t == "wan6_defer" or $t == "ipv6_delayed") then "wan6_defer"
    elif ($t == "wan6_ready" or $t == "wan6_callback" or $t == "callback") then "wan6_ready"
    elif ($t == "redial" or $t == "wan_redial" or $t == "wan_redial_up") then "redial"
    elif ($t == "dns_reload" or $t == "reload") then "dns_reload"
    elif ($t == "sub_domain" or $t == "subscription_domain" or $t == "subscription_change") then "sub_domain"
    elif ($t == "plan_switch" or $t == "switch_plan") then "plan_switch"
    elif ($t == "source_remove" or $t == "remove_source" or $t == "source_removed") then "source_remove"
    elif $t == "disable" then "disable"
    elif ($t == "user_close" or $t == "close") then "user_close"
    else "other" end;

def safetok: (tostring | gsub("[^A-Za-z0-9_.:-]"; "_") | .[0:48]);
def safe_sid: (tostring | if . == "" then "" elif (test("://") or contains("@") or contains("?")) then "subscription_source" else (split("/")[0] | split("?")[0] | split("#")[0] | safetok) end);

def norm_rt:
  ({
    enabled: true, userClosed: false, runtime6: "unknown", config6: "inherit",
    queue: [], backoff: {attempts: 0, delaySec: 0, nextAtSec: 0},
    domainOverrides: {}, removedSources: [], planSwitch: null, failedRetries: [], seenEventIds: []
  }) * (if type == "object" then . else {} end);

def delay_for($delays; $n):
  ($delays | if type == "array" and length > 0 then . else [60,180,300] end) as $ds
  | ($ds[(($n - 1) | if . < 0 then 0 else . end)] // $ds[($ds | length) - 1]) as $d
  | if ($d | type) == "number" and $d > 0 then $d else 60 end;

def make_item($nt; $eid; $e; $cv; $cw; $ctid; $now; $q):
  ($q | map(select(.id == $eid and .version == $cv and .wanEpoch == $cw and .tableId == $ctid) | (.attempts // 0))[0] // 0) as $oldAtt
  | (if ($e.payload | type) == "object" then $e.payload else {} end) as $pl
  | (($e.tableId | if (type == "string") and (. != "") then . else null end) // $ctid) as $evTid
  | if $nt == "wan6_defer" then {id: $eid, type: "wan6_wait", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "waiting", needsWan6: true, attempts: $oldAtt, nextAtSec: $now, payload: $pl, ok: ($e.ok != false)}
    elif $nt == "wan6_ready" then {id: $eid, type: "wan6_apply", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: true, attempts: 0, nextAtSec: $now, payload: $pl, ok: ($e.ok != false)}
    elif $nt == "redial" then {id: $eid, type: "redial_recover", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: ($e.needsWan6 == true), attempts: $oldAtt, nextAtSec: $now, payload: $pl, ok: ($e.ok != false)}
    elif $nt == "dns_reload" then {id: $eid, type: "dns_reload", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: false, attempts: 0, nextAtSec: $now, payload: $pl, ok: ($e.ok != false)}
    elif $nt == "sub_domain" then
      (($pl.sourceId // $pl.uid // $pl.source // $e.sourceId // $e.uid // $e.source // "") | safe_sid) as $safeSubId
      | {id: $eid, type: "sub_domain", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: false, attempts: 0, nextAtSec: $now,
         payload: (($pl | del(.sourceId, .uid, .source)) + {domain: ($pl.domain // $e.domain // $e.newDomain // ""), sourceId: (if $safeSubId != "" then $safeSubId else "subscription" end)}), ok: ($e.ok != false)}
    elif $nt == "plan_switch" then {id: $eid, type: "plan_switch", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: false, attempts: 0, nextAtSec: $now, payload: ($pl + {dnsPlan: ($pl.dnsPlan // $e.dnsPlan // $e.plan // "")}), ok: ($e.ok != false)}
    elif $nt == "source_remove" then
      (($pl.sourceId // $pl.uid // $pl.source // $e.sourceId // $e.uid // $e.source // "") | safe_sid) as $safeRmId
      | {id: $eid, type: "source_remove", version: $cv, wanEpoch: $cw, tableId: $evTid, status: "queued", needsWan6: false, attempts: 0, nextAtSec: $now,
         payload: (($pl | del(.sourceId, .uid, .source)) + {sourceId: $safeRmId}), ok: ($e.ok != false)}
    else null end;

def apply_item_effect($item; $wan6ok):
  ($item.type) as $it
  | if ($it == "wan6_wait" or $it == "wan6_apply") then .runtime6 = "ready"
    elif $it == "redial_recover" then .runtime6 = (if $wan6ok then "ready" else "pending" end)
    elif $it == "sub_domain" then
      (($item.payload.domain // "") | tostring | ascii_downcase | sub("\\.$"; "")) as $nd
      | (($item.payload.sourceId // $item.payload.uid // $item.payload.source // "subscription") | safe_sid | if . == "" then "subscription" else . end) as $sid
      | (if ($nd | test("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")) then .domainOverrides[$sid] = $nd else . end)
    elif $it == "plan_switch" then
      (($item.payload.dnsPlan // $item.payload.plan // "") | tostring) as $pl
      | .planSwitch = (if ($pl == "2" or $pl == "smartdns") then "2" elif ($pl == "1" or $pl == "china" or $pl == "chinadns-ng") then "1" else .planSwitch end)
    elif $it == "source_remove" then
      (($item.payload.sourceId // $item.payload.uid // $item.payload.source // "") | safe_sid) as $rm
      | if $rm != "" then
          .domainOverrides |= del(.[$rm])
          | .removedSources = (((.removedSources // []) + [$rm]) | unique)
        else . end
    else . end;

def valid_counter: type == "number" and . >= 0 and . <= 9007199254740991 and floor == .;
def current($e; $c):
  ($e | type == "object") and ($c.currentVersion | valid_counter) and ($c.wanEpoch | valid_counter)
  and $e.version == $c.currentVersion and $e.wanEpoch == $c.wanEpoch
  and ((if $e.tableId == "" then null else $e.tableId end) == $c.tableId);
def same_generation($c): .s.seenGeneration == null or current(.s.seenGeneration; $c);
def remember($eid; $c):
  (if same_generation($c) then . else .s.seenEventIds = [] end)
  | .s.seenGeneration = {version:$c.currentVersion, wanEpoch:$c.wanEpoch, tableId:$c.tableId}
  | .s.seenEventIds |= ((. + [$eid])[-64:]);

def run_one($e_in; $c):
  ($e_in | if type == "object" then . else {} end) as $eo
  | ($eo.type | ntype) as $nt
  | (if (($eo.id // $eo.eventId) != null) then (($eo.id // $eo.eventId) | tostring)
       else ($nt + "-" + ($c.currentVersion | tostring) + "-" + ($c.wanEpoch | tostring)) end) as $eid
  | current($eo; $c) as $isCur
  | .report.processed += 1
  | if ($nt == "disable" or $nt == "user_close") then
      if ($isCur | not) then .report.discarded += 1
      else
        ((.s.queue // []) | length) as $ql
        | .s.enabled = false
        | (if $nt == "user_close" then .s.userClosed = true else . end)
        | .s.queue = []
        | remember($eid; $c)
        | .report.cancelled += $ql
        | .report.accepted += 1
        | .report.cancelEvents += 1
        | .report.lastAction = "cancel_queue"
      end
    elif ($isCur | not) then .report.discarded += 1
    elif same_generation($c) and ((.s.seenEventIds // []) | index($eid)) != null then .report.duplicates += 1
    else
      (make_item($nt; $eid; $eo; $c.currentVersion; $c.wanEpoch; $c.tableId; $c.nowSec; .s.queue)) as $item
      | if $item == null then .report.discarded += 1
        else
          remember($eid; $c)
          | .report.accepted += 1
          | if (.s.enabled and (.s.userClosed | not)) then
              (if $nt == "wan6_defer" then .s.runtime6 = "pending" else . end)
              | .s.queue |= (if $nt == "wan6_ready" then ([ .[] | select(.type != "wan6_wait" and .type != "wan6_apply") ] + [$item]) else ((map(select(.id != $eid))) + [$item]) end)
            else
              .report.cancelled += 1 | .report.cancelEvents += 1
            end
        end
    end;

def drain($c):
  (.s.queue // []) as $q0
  | reduce $q0[] as $item ({keep: [], s: .s, report: .report};
      if (current($item; $c) | not) or
         ($item.type == "sub_domain" and ((.s.removedSources // []) | index($item.payload.sourceId)) != null) then
        .report.discarded += 1
      elif (.s.enabled == false or .s.userClosed == true) then
        .report.cancelled += 1
      elif (($item.needsWan6 == true or $item.type == "wan6_apply" or $item.type == "wan6_wait") and ($c.wan6Ready | not)) then
        .keep += [($item + {status: "waiting"})] | .report.deferred += 1
      elif (($item.nextAtSec // 0) > $c.nowSec) then
        .keep += [$item] | .report.deferred += 1
      elif ($item.ok == false) then
        (($item.attempts // 0) + 1) as $na
        | (delay_for($c.retryDelays; $na)) as $d
        | if $na >= $c.maxAttempts then
            .s.backoff = {attempts: $na, delaySec: $d, nextAtSec: ($c.nowSec + $d)}
            | .s.failedRetries = ((.s.failedRetries + [{type: ($item.type // "dns"), attempts: $na, code: "RETRY_EXHAUSTED"}]) | .[0:8])
            | .report.exhausted += 1
          else
            .keep += [($item + {attempts: $na, status: "retry", nextAtSec: ($c.nowSec + $d)})]
            | .s.backoff = {attempts: $na, delaySec: $d, nextAtSec: ($c.nowSec + $d)}
            | .report.retried += 1
          end
      else
        .s.backoff = {attempts: 0, delaySec: 0, nextAtSec: 0}
        | .s |= apply_item_effect($item; $c.wan6Ready)
        | .report.applied += 1
        | .report.completed += 1
      end)
  | . as $a | .s.queue = $a.keep | {s: .s, report: .report};

($st[0] // {}) as $origState
| ($ctx[0] // {}) as $cin
| (if ($cin.nowSec | type) == "number" and $cin.nowSec >= 0 then $cin.nowSec else 0 end) as $now
| (if ($cin.maxAttempts | type) == "number" then ($cin.maxAttempts | floor) else 3 end) as $maxRaw
| (($maxRaw | if . < 1 then 1 elif . > 10 then 10 else . end)) as $maxA
| (($cin.retryDelays | if type == "array" and length > 0 then . else [60,180,300] end) | map(select(type == "number" and . > 0))) as $delays0
| (if ($delays0 | length) > 0 then $delays0 else [60,180,300] end) as $delays
| ($cin.wan6Ready == true) as $wan6ok
| {currentVersion: $cin.currentVersion, wanEpoch: $cin.wanEpoch, tableId: ($cin.tableId | if type == "string" and . != "" then . else null end), nowSec: $now, maxAttempts: $maxA, retryDelays: $delays, wan6Ready: $wan6ok, drainQueue: ($cin.drainQueue != false)} as $c
| ($origState | norm_rt) as $baseS
| {s: $baseS, report: {processed:0, accepted:0, applied:0, discarded:0, duplicates:0, cancelled:0, cancelEvents:0, deferred:0, retried:0, completed:0, exhausted:0, businessWrites:0}, lastAction: null} as $init
| (reduce (($ev[0] // []) | if type == "array" then . else [] end)[] as $e ($init; run_one($e; $c))) as $afterEv
| (if $c.drainQueue then ($afterEv | {s: .s, report: .report} | drain($c)) else {s: $afterEv.s, report: $afterEv.report} end) as $drained
| ($drained.s) as $nextS
| ($drained.report) as $rep
| (($nextS == $baseS) | not) as $dirty
| {state: (if $dirty then $nextS else $origState end), report: ($rep + {lastAction: ($afterEv.lastAction // null)}), dirty: $dirty}
'

FSS4_DNS_JQ_NODELOOKUP='
def num($d): if type == "number" then . elif type == "string" then (try tonumber catch $d) else $d end;
($in[0] // {}) as $i
| (($i.nodeV4Only == true) or ($i.nodeV4Only == "1")) as $v4
| (($i.nodeA // 0) | num(0)) as $na
| (($i.nodeAAAA // 0) | num(0)) as $na6
| (($i.dialerA // $i.landingA // 1) | num(0)) as $da
| ($i.wan6 | if . == false or . == "0" then false else true end) as $wan6
| ([ ($i.business6 // [])[]? | if . == "reject" then "filter" else "keep" end ]) as $bizAAAA
| (if $v4 and ($da == 0 or ($i.dialerCache != null)) then (if $da == 0 then false else true end) else false end) as $dialerHasA
| (if $v4 and $na == 0 and $na6 > 0 then
     {code: "NO_NODE_A", silentDirect: false, dropAllAAAA: false, unavailable: true, server: "unavailable",
      routeToDirect: false, preferredFamily: "none", query: "A", reuseAAAA: false, path: "NO_NODE_A",
      businessAAAA: $bizAAAA, businessIPv6Changed: false}
   elif $v4 then
     (($na > 0) and (($i.dialerA == null) or ($da > 0))) as $pathOk
     | {code: (if $pathOk then null else "NO_NODE_A" end), silentDirect: false, dropAllAAAA: false,
        unavailable: ($pathOk | not), server: (if $na > 0 then "A" else "unavailable" end),
        routeToDirect: false, preferredFamily: (if $na > 0 then "A" else "none" end),
        query: "A", reuseAAAA: false,
        path: (if $pathOk then "ok" else "NO_NODE_A" end),
        dialer: {reuseAAAA: false, query: "A", cacheDropped: ($i.dialerCache == "AAAA"), ok: (($i.dialerA == null) or ($da > 0))},
        businessAAAA: $bizAAAA, businessIPv6Changed: false}
   else
     (($na > 0) or (($na6 > 0) and $wan6)) as $pathOk
     | {code: (if $pathOk then null else "NO_NODE_A" end), silentDirect: false, dropAllAAAA: false,
        unavailable: ($pathOk | not), server: (if $na > 0 then "A" elif $na6 > 0 then "AAAA" else "unavailable" end),
        routeToDirect: false, preferredFamily: (if $na > 0 then "A" elif $na6 > 0 then "AAAA" else "none" end),
        query: (if $na > 0 then "A" else "AAAA" end), reuseAAAA: true,
        path: (if $pathOk then "ok" else "NO_NODE_A" end),
        businessAAAA: $bizAAAA, businessIPv6Changed: false}
   end)
'

fss4_dns_pick_tools() {
	local jq_bin
	local sha_bin
	jq_bin="${FSS4_JQ_BIN:-}"
	if [ -z "${jq_bin}" ] || [ ! -x "${jq_bin}" ]; then jq_bin="$(fss4_pick_jq 2>/dev/null)" || jq_bin=""; fi
	sha_bin="${FSS4_SHA256SUM_BIN:-}"
	if [ -z "${sha_bin}" ] || [ ! -x "${sha_bin}" ]; then sha_bin="$(fss4_pick_sha256 2>/dev/null)" || sha_bin=""; fi
	[ -n "${jq_bin}" ] && [ -n "${sha_bin}" ] || return 1
	FSS4_DNS_JQ="${jq_bin}"; FSS4_DNS_SHA="${sha_bin}"
	FSS4_TXN_JQ="${FSS4_TXN_JQ:-${jq_bin}}"; FSS4_TXN_SHA="${FSS4_TXN_SHA:-${sha_bin}}"
	FSS4_EXEC_JQ="${jq_bin}"; FSS4_EXEC_SHA="${sha_bin}"
	export FSS4_DNS_JQ FSS4_DNS_SHA FSS4_TXN_JQ FSS4_TXN_SHA FSS4_EXEC_JQ FSS4_EXEC_SHA
	return 0
}

fss4_dns_emit_fault() {
	local code="$1"
	local p="$2"
	local retry="$3"
	local exp="${4:-}"
	local obs="${5:-}"
	"${FSS4_DNS_JQ}" -cn --arg c "${code}" --arg p "${p}" --arg r "${retry}" --arg e "${exp}" --arg o "${obs}" \
		'{v:1, method:"change.preview", kind:"error",
		  data:{code:$c, path:$p, retry:$r, writes:0, requestId:null,
		        expected:(if $e == "" then null else $e end), observed:(if $o == "" then null else $o end)}}' 2>/dev/null
}

fss4_dns_write_fault_data() {
	local out="$1"
	local code="$2"
	local p="$3"
	local retry="$4"
	case "${retry}" in preview|repair) ;; *) retry="preview" ;; esac
	case "${code}" in ""|*[!A-Z0-9_]*) code="CONFLICT" ;; esac
	"${FSS4_DNS_JQ}" -cn --arg c "${code}" --arg p "${p}" --arg r "${retry}" \
		'{code:$c, path:$p, retry:$r, writes:0, requestId:null, expected:null, observed:null}' > "${out}" 2>/dev/null
}

fss4_dns_load_ss() {
	local out="$1" f="${FSS4_MOCK_SCOPE_STATE_FILE:-}"
	if fss4_has_fn fss4_exec_read_raw_scope_state; then
		fss4_exec_read_raw_scope_state "${out}" || return 1
		chmod 600 "${out}" 2>/dev/null || true
		return 0
	fi
	if [ -n "${f}" ] && [ -f "${f}" ] && [ ! -L "${f}" ]; then
		if "${FSS4_DNS_JQ}" -e 'if type == "object" then . else empty end' "${f}" > "${out}" 2>/dev/null; then
			chmod 600 "${out}" 2>/dev/null || true
			return 0
		fi
	fi
	printf '{}\n' > "${out}" || return 1
	chmod 600 "${out}" 2>/dev/null || true
	return 0
}

# Canonical sha256 of a JSON file (sorted keys, compact, no trailing newline) — matches router/shunt scopeStateDigest convention.
fss4_dns_ss_digest_of() {
	local f="$1" norm
	if fss4_has_fn fss4_exec_scope_state_hash; then
		fss4_exec_scope_state_hash "${f}"
		return $?
	fi
	[ -f "${f}" ] && [ ! -L "${f}" ] || return 1
	norm="$("${FSS4_DNS_JQ}" -cS '.' "${f}" 2>/dev/null)" || return 1
	[ -n "${norm}" ] || return 1
	printf '%s' "${norm}" | fss4_sha256_stdin "${FSS4_DNS_SHA}"
}

fss4_dns_live_ss_digest() {
	if fss4_has_fn fss4_exec_current_scope_state_hash; then
		fss4_exec_current_scope_state_hash
		return $?
	fi
	local f="${FSS4_MOCK_SCOPE_STATE_FILE:-}" empty_norm
	if [ -n "${f}" ] && [ -e "${f}" ]; then
		fss4_dns_ss_digest_of "${f}"
		return $?
	fi
	empty_norm="$(printf '{}' | "${FSS4_DNS_JQ}" -cS '.')" || return 1
	printf '%s' "${empty_norm}" | fss4_sha256_stdin "${FSS4_DNS_SHA}"
}

# Optimistic CAS write of external scopeState: refuses overwrite when disk canonical digest != expected_pre_hash.
# Atomic 0600 rename + directory sync + full canonical readback. Sets FSS4_DNS_SS_HASH on success (not a subshell).
fss4_dns_save_ss() {
	local src="$1"
	local expected_pre="$2"
	local dst="${FSS4_MOCK_SCOPE_STATE_FILE:-}"
	local dir
	local tmp
	local cur_hash
	local exp_hash
	local rb_hash
	local empty_norm
	[ -n "${FSS4_DNS_JQ:-}" ] || fss4_dns_pick_tools || return 1
	[ -f "${src}" ] && [ ! -L "${src}" ] || return 1
	"${FSS4_DNS_JQ}" -e 'if type == "object" then . else empty end' "${src}" >/dev/null 2>&1 || return 1
	exp_hash="$(fss4_dns_ss_digest_of "${src}")" || return 1
	[ -n "${expected_pre}" ] || return 1
	if [ -z "${dst}" ]; then
		FSS4_DNS_SS_HASH="${exp_hash}"
		return 0
	fi
	case "${dst}" in /*) ;; *) return 1 ;; esac
	if [ -e "${dst}" ] || [ -L "${dst}" ]; then
		[ -f "${dst}" ] && [ ! -L "${dst}" ] || return 1
		cur_hash="$(fss4_dns_ss_digest_of "${dst}")" || return 1
	else
		empty_norm="$(printf '{}' | "${FSS4_DNS_JQ}" -cS '.')" || return 1
		cur_hash="$(printf '%s' "${empty_norm}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")" || return 1
	fi
	[ "${cur_hash}" = "${expected_pre}" ] || return 1

	dir="${dst%/*}"; [ "${dir}" != "${dst}" ] || dir="."
	[ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
	tmp="$(fss4_mktemp_file "${dir}" ".fss4-dnsss")" || return 1
	if ! chmod 600 "${tmp}" 2>/dev/null || ! "${FSS4_DNS_JQ}" -c '.' "${src}" > "${tmp}" 2>/dev/null || [ ! -s "${tmp}" ]; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	if [ -L "${dst}" ] || ! sync "${tmp}" >/dev/null 2>&1 || ! mv -f "${tmp}" "${dst}" 2>/dev/null; then
		rm -f "${tmp}" 2>/dev/null || true
		return 1
	fi
	sync "${dir}" >/dev/null 2>&1 || true
	rb_hash="$(fss4_dns_ss_digest_of "${dst}" 2>/dev/null)" || return 1
	[ "${rb_hash}" = "${exp_hash}" ] || return 1
	FSS4_DNS_SS_HASH="${exp_hash}"
	return 0
}

# Merge-based optimistic CAS update on fresh disk scopeState (preserves unrelated concurrent fields).
# Args: work_dir jq_program_using_b_and_optional_x [params_json_file]. Bounded 3 attempts on CAS race.
fss4_dns_cas_update_ss() {
	local work="$1"
	local prog="$2"
	local params="${3:-}"
	local base
	local next
	local pre_hash
	local i
	local dst="${FSS4_MOCK_SCOPE_STATE_FILE:-}"
	[ -n "${FSS4_DNS_JQ:-}" ] || fss4_dns_pick_tools || return 1
	if [ -n "${dst}" ] && [ -L "${dst}" ]; then return 1; fi
	mkdir -p "${work}" 2>/dev/null || return 1
	chmod 700 "${work}" 2>/dev/null || true
	base="${work}/ss.cas.base.json"
	next="${work}/ss.cas.next.json"
	i=1
	while [ "${i}" -le 3 ]; do
		fss4_dns_load_ss "${base}" || return 1
		pre_hash="$(fss4_dns_ss_digest_of "${base}")" || return 1
		if [ -n "${params}" ]; then
			"${FSS4_DNS_JQ}" -cn --slurpfile b "${base}" --slurpfile x "${params}" "${prog}" > "${next}" 2>/dev/null || return 1
		else
			"${FSS4_DNS_JQ}" -cn --slurpfile b "${base}" "${prog}" > "${next}" 2>/dev/null || return 1
		fi
		[ -s "${next}" ] || return 1
		if fss4_dns_save_ss "${next}" "${pre_hash}"; then
			return 0
		fi
		i=$((i + 1))
	done
	return 1
}

# FSS4_FREE_BYTES / FSS4_MOCK_FREE_BYTES / low_space fixtures only apply when FSS4_TEST_MODE=1.
fss4_dns_now_epoch() {
	if fss4_has_fn fss4_exec_now_epoch; then
		fss4_exec_now_epoch
		return $?
	fi
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		if [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ] && fss4_dns_is_uint "${FSS4_PREVIEW_NOW_EPOCH:-}"; then
			printf '%s\n' "${FSS4_PREVIEW_NOW_EPOCH}"
		else
			printf '\n'
		fi
		return 0
	fi
	if [ "${FSS4_CLOCK_TRUSTED:-1}" = "0" ]; then
		printf '\n'
		return 0
	fi
	local n
	n="$(date +%s 2>/dev/null || true)"
	if fss4_dns_is_uint "${n}"; then printf '%s\n' "${n}"; else printf '\n'; fi
}

fss4_dns_check_space() {
	local budget="$1" fb="" avail="" sp_dir="${FSS4_TXN_DIR:-${TMPDIR:-/tmp}}"
	if [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		if [ "${FSS4_FAULT:-}" = "low_space" ]; then return 1; fi
		fb="${FSS4_FREE_BYTES:-${FSS4_MOCK_FREE_BYTES:-}}"
		if [ -n "${fb}" ] && fss4_dns_is_uint "${fb}"; then
			[ "${fb}" -ge "${budget}" ]
			return $?
		fi
	fi
	if [ ! -d "${sp_dir}" ]; then
		sp_dir="${sp_dir%/*}"
		[ -n "${sp_dir}" ] && [ -d "${sp_dir}" ] || sp_dir="${TMPDIR:-/tmp}"
	fi
	avail="$(df -Pk "${sp_dir}" 2>/dev/null | awk 'NR == 2 { a = $4 } END { if (a ~ /^[0-9]+$/) print a * 1024; else exit 1 }' 2>/dev/null)" || avail=""
	fss4_dns_is_uint "${avail}" || return 1
	[ "${avail}" -ge "${budget}" ]
}

fss4_dns_budget_for_store() {
	local sz
	sz="$(fss4_stat_size "${FSS4_MOCK_STORE_FILE}" 2>/dev/null || echo 0)" || sz=0
	fss4_dns_is_uint "${sz}" || sz=0
	printf '%s\n' "$((sz * 6 + 65536))"
}

fss4_dns_verify_grant() {
	local gh="$1"
	local gf="${FSS4_GRANT_FILE:-}"
	local mode
	local gval
	[ -n "${gf}" ] || return 0
	[ -f "${gf}" ] && [ ! -L "${gf}" ] || return 1
	mode="$(fss4_txn_stat_mode "${gf}" 2>/dev/null)" || return 1
	case "${mode}" in 600|400|200|100) ;; *) return 1 ;; esac
	case "${gh}" in ""|*[!0-9a-f]*) return 1 ;; esac
	[ "${#gh}" -eq 64 ] || return 1
	gval="$("${FSS4_DNS_JQ}" -r --arg s "${FSS4_DNS_SCOPE}" '
		if type == "object" and (.grantId | type == "string") and
		   ((.scope == $s) or ((.scopes | type == "array") and ((.scopes | index($s)) != null)))
		then .grantId else empty end' "${gf}" 2>/dev/null)" || return 1
	[ -n "${gval}" ] || return 1
	[ "$(printf '%s' "${gval}" | fss4_sha256_stdin "${FSS4_DNS_SHA}" 2>/dev/null)" = "${gh}" ]
}

fss4_dns_compile() {
	local st="$1"
	local ss="$2"
	local rq="$3"
	local out="$4"
	local tmp
	local tmpcd
	local cd
	umask 077
	tmp="${out}.raw"
	tmpcd="${out}.core"
	"${FSS4_DNS_JQ}" -cn --slurpfile st "${st}" --slurpfile sx "${ss}" --slurpfile rq "${rq}" "${FSS4_DNS_JQ_COMPILE}" > "${tmp}" 2>/dev/null || return 1
	"${FSS4_DNS_JQ}" -cS '.candidateCore' "${tmp}" > "${tmpcd}" 2>/dev/null || return 1
	cd="$(fss4_sha256_stdin "${FSS4_DNS_SHA}" < "${tmpcd}")" || return 1
	case "${cd}" in *[!0-9a-f]*) rm -f "${tmp}" "${tmpcd}"; return 1 ;; esac
	[ "${#cd}" -eq 64 ] || { rm -f "${tmp}" "${tmpcd}"; return 1; }
	"${FSS4_DNS_JQ}" -c --arg cd "${cd}" '. + {candidateDigest: $cd}' "${tmp}" > "${out}" 2>/dev/null || { rm -f "${tmp}" "${tmpcd}"; return 1; }
	chmod 600 "${out}" 2>/dev/null || true
	rm -f "${tmp}" "${tmpcd}" 2>/dev/null || true
	return 0
}

fss4_dns_plan_cand_digest() {
	"${FSS4_DNS_JQ}" -r '[.changes[]? | select(.field == "dns.candidateDigest") | .after][0] // ""' "$1" 2>/dev/null
}

# Pre-publish bootstrap + all-group precheck. Writes {ok,code,path,retry,...} to $5.
# $1 cand.json, $2 ss.json, $3 fault.json, $4 work_dir, $5 out.json
fss4_dns_run_prepublish() {
	local cand="$1"
	local ss="$2"
	local fl="$3"
	local work="$4"
	local out="$5"
	mkdir -p "${work}" 2>/dev/null || return 1
	"${FSS4_DNS_JQ}" -cn --slurpfile cand "${cand}" --slurpfile sx "${ss}" --slurpfile fl "${fl}" "${FSS4_DNS_JQ_PRECHECK}" > "${out}" 2>/dev/null || return 1
	[ -s "${out}" ]
}

# Verify recovery preimage + live storeDigest. Sets FSS4_DNS_STORE_HASH, FSS4_DNS_STORE_SAVED, FSS4_DNS_STORE_LOADED, FSS4_DNS_STORE_RUN.
fss4_dns_verify_recovery_live() {
	local rec_file="$1"
	local plan_id="$2"
	local work="$3"
	local pd
	local pd_digest
	local pd_full
	fss4_txn_load_evidence "${work}/ev" || return 1
	FSS4_DNS_STORE_HASH="${FSS4_STORE_HASH}"
	FSS4_DNS_STORE_SAVED="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${work}/ev/evidence.json")"
	FSS4_DNS_STORE_LOADED="$("${FSS4_DNS_JQ}" -r '.loadedRevision | tostring' "${work}/ev/evidence.json")"
	FSS4_DNS_STORE_RUN="$("${FSS4_DNS_JQ}" -r '.epoch.runEpoch' "${work}/ev/evidence.json")"
	[ "$("${FSS4_DNS_JQ}" -r '.verified // false' "${rec_file}" 2>/dev/null)" = "true" ] || return 1
	[ "$("${FSS4_DNS_JQ}" -r '.planId // ""' "${rec_file}")" = "${plan_id}" ] || return 1
	pd="$("${FSS4_DNS_JQ}" -r '.preimageDataFile // ""' "${rec_file}")"
	case "${pd}" in preimage-*.json) ;; *) return 1 ;; esac
	case "${pd}" in */*|*..*) return 1 ;; esac
	pd_full="${FSS4_TXN_DIR}/recovery/${pd}"
	[ -f "${pd_full}" ] && [ ! -L "${pd_full}" ] || return 1
	pd_digest="$("${FSS4_DNS_JQ}" -r '.preimageDigest // ""' "${rec_file}")"
	[ -n "${pd_digest}" ] && [ "$(fss4_sha256_stdin "${FSS4_DNS_SHA}" < "${pd_full}" 2>/dev/null)" = "${pd_digest}" ] || return 1
	[ "${FSS4_DNS_STORE_HASH}" = "$("${FSS4_DNS_JQ}" -r '.storeDigest // ""' "${rec_file}")" ]
}

fss4_dns_preview() (
	umask 077
	local req_file="$1"
	local work
	local jq_bin
	local sha_bin
	local dup
	local dup_arg
	local budget
	local expires_at=""
	local gh=""
	local gh_json="null"
	local prev_cd
	fss4_dns_pick_tools || { printf '%s\n' '{"v":1,"method":"change.preview","kind":"error","data":{"code":"TOOL_UNAVAILABLE","path":"jq","retry":"repair","writes":0,"requestId":null,"expected":null,"observed":null}}'; return 0; }
	fss4_dns_ensure_helpers || { fss4_dns_emit_fault "TOOL_UNAVAILABLE" "txn" "repair"; return 0; }
	[ -f "${req_file}" ] && [ ! -L "${req_file}" ] || { fss4_dns_emit_fault "INVALID_REQUEST" "request" "preview"; return 0; }
	work="$(fss4_mktemp_dir "fss4-dns-p")" || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "temp" "repair"; return 0; }
	chmod 700 "${work}" 2>/dev/null || true
	trap 'rm -rf "${work}"' EXIT
	trap 'exit 1' HUP INT TERM
	cp "${req_file}" "${work}/req.raw" 2>/dev/null || { fss4_dns_emit_fault "INVALID_REQUEST" "request" "preview"; return 0; }

	if [ -z "${FSS4_MOCK_STORE_FILE:-}" ] || [ ! -f "${FSS4_MOCK_STORE_FILE}" ] || [ ! -r "${FSS4_MOCK_STORE_FILE}" ] || [ -L "${FSS4_MOCK_STORE_FILE}" ] || fss4_path_has_symlink "${FSS4_MOCK_STORE_FILE}"; then
		fss4_dns_emit_fault "STORAGE_READ_ERROR" "mockStore" "repair"; return 0
	fi

	dup="$("${FSS4_DNS_JQ}" --stream -n "${FSS4_DUPKEY_JQ}" "${work}/req.raw" 2>/dev/null)" || dup="true"
	[ "${dup}" = "false" ] && dup_arg="false" || dup_arg="true"
	"${FSS4_DNS_JQ}" -c --argjson dupKeys "${dup_arg}" --slurpfile store "${FSS4_MOCK_STORE_FILE}" -s "${FSS4_DNS_JQ_VALIDATE_PREVIEW}" "${work}/req.raw" > "${work}/valid.json" 2>/dev/null || {
		fss4_dns_emit_fault "INVALID_REQUEST" "request" "preview"; return 0;
	}
	if ! "${FSS4_DNS_JQ}" -e 'has("__ok")' "${work}/valid.json" >/dev/null 2>&1; then
		fss4_dns_emit_fault "$("${FSS4_DNS_JQ}" -r '.code' "${work}/valid.json")" "$("${FSS4_DNS_JQ}" -r '.path' "${work}/valid.json")" "$("${FSS4_DNS_JQ}" -r '.retry' "${work}/valid.json")"
		return 0
	fi
	"${FSS4_DNS_JQ}" -c '.__ok' "${work}/valid.json" > "${work}/d.json" 2>/dev/null || return 0

	local raw_grant=""
	raw_grant="$("${FSS4_DNS_JQ}" -r '.grantId // ""' "${work}/d.json")"
	if [ -n "${raw_grant}" ]; then
		gh="$(printf '%s' "${raw_grant}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")" || { fss4_dns_emit_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"; return 0; }
		gh_json="\"${gh}\""
	fi
	if [ -n "${FSS4_GRANT_FILE:-}" ]; then
		if [ -z "${raw_grant}" ]; then
			fss4_dns_emit_fault "GRANT_REQUIRED" "grantId" "preview"; return 0
		fi
		if ! fss4_dns_verify_grant "${gh}"; then
			fss4_dns_emit_fault "FORBIDDEN" "grantId" "preview"; return 0
		fi
	fi

	if ! fss4_txn_load_evidence "${work}/ev"; then
		fss4_dns_emit_fault "STORAGE_READ_ERROR" "mockStore" "repair"; return 0
	fi
	local store_hash="${FSS4_STORE_HASH}"
	local base_req
	local base_live
	local epoch_diff
	base_req="$("${FSS4_DNS_JQ}" -r '.baseRevision' "${work}/d.json")"
	base_live="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${work}/ev/evidence.json")"
	if [ "${base_req}" != "${base_live}" ]; then
		fss4_dns_emit_fault "CONFLICT" "baseRevision" "preview" "${base_live}" "${base_req}"; return 0
	fi
	epoch_diff="$("${FSS4_DNS_JQ}" -rn --slurpfile r "${work}/d.json" --slurpfile e "${work}/ev/evidence.json" '
		["bootId","wanEpoch","runEpoch","savedRevision","loadedRevision","resourceDigest","capabilityDigest"]
		| map(select(. as $k | $r[0].epoch[$k] != $e[0].epoch[$k])) | .[0] // ""')"
	if [ -n "${epoch_diff}" ]; then
		fss4_dns_emit_fault "CONFLICT" "epoch.${epoch_diff}" "preview"; return 0
	fi

	budget="$(fss4_dns_budget_for_store)"
	if ! fss4_dns_check_space "${budget}"; then
		fss4_dns_emit_fault "NO_SPACE" "space" "repair"; return 0
	fi

	fss4_dns_load_ss "${work}/ss.json" || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "scopeState" "repair"; return 0; }
	"${FSS4_DNS_JQ}" -c '{changes, epoch}' "${work}/d.json" > "${work}/req_norm.json" 2>/dev/null || return 0
	if ! fss4_dns_compile "${FSS4_MOCK_STORE_FILE}" "${work}/ss.json" "${work}/req_norm.json" "${work}/cand.json"; then
		fss4_dns_emit_fault "INVALID_INPUT" "dns" "preview"; return 0
	fi
	if [ "$("${FSS4_DNS_JQ}" -r '(.invalidUpstreams | length) + (.invalidDomains | length)' "${work}/cand.json")" != "0" ]; then
		local fcode="INVALID_DNS_UPSTREAM"
		local fpath="upstreams"
		if [ "$("${FSS4_DNS_JQ}" -r '.invalidDomains | length' "${work}/cand.json")" != "0" ]; then fcode="INVALID_INPUT"; fpath="sources"; fi
		fss4_dns_emit_fault "${fcode}" "${fpath}" "preview"; return 0
	fi

	local cand_cd
	local node_v4_str
	cand_cd="$("${FSS4_DNS_JQ}" -r '.candidateDigest' "${work}/cand.json")"
	prev_cd="$("${FSS4_DNS_JQ}" -r '(.runtime.candidateDigest // "none") | tostring' "${work}/ss.json")"
	local snap_id
	local input_digest
	local plan_id
	snap_id="$("${FSS4_DNS_JQ}" -r '.snapshotId' "${work}/ev/evidence.json")"
	"${FSS4_DNS_JQ}" -cn --slurpfile d "${work}/d.json" --slurpfile c "${work}/cand.json" \
		--arg cd "${cand_cd}" --arg prev "${prev_cd}" '
		$d[0].changes + [{field:"dns.candidateDigest", before:$prev, after:$cd}]
	' > "${work}/changes_out.json" 2>/dev/null || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "plan" "preview"; return 0; }

	"${FSS4_DNS_JQ}" -cn --slurpfile d "${work}/d.json" --slurpfile c "${work}/cand.json" '
		([ $d[0].changes[]? | select((.field == "ss_basic_node_ipv4_only" or .field == "node.ipv4Only") and (.before != .after)) ] | length > 0) as $v4Chg |
		(["bootstrap_upstream","precheck_groups","reload_dns","verify_udp_tcp","verify_query"]
		 + (if $c[0].nodeV4Only then ["filter_node_aaaa"] else [] end)
		 + (if $v4Chg then ["full_restart"] else [] end))
	' > "${work}/effects.json" 2>/dev/null || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "plan" "preview"; return 0; }

	"${FSS4_DNS_JQ}" -cS -n --slurpfile d "${work}/d.json" --slurpfile c "${work}/cand.json" --slurpfile ch "${work}/changes_out.json" \
		--slurpfile ef "${work}/effects.json" --arg sd "${store_hash}" --arg s "${snap_id}" --arg gh "${gh}" '
		{baseRevision:$d[0].baseRevision, epoch:$d[0].epoch, op:"apply", scope:["dns.apply"],
		 changes:$ch[0], effects:$ef[0], candidateDigest:$c[0].candidateDigest, storeDigest:$sd, snapshotId:$s,
		 grantHash:(if $gh == "" then null else $gh end)}
	' > "${work}/core_in.json" 2>/dev/null || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "plan" "preview"; return 0; }
	input_digest="$(fss4_sha256_stdin "${FSS4_DNS_SHA}" < "${work}/core_in.json")" || { fss4_dns_emit_fault "TOOL_UNAVAILABLE" "sha256sum" "repair"; return 0; }
	plan_id="P${input_digest}"

	local now_ep
	now_ep="$(fss4_dns_now_epoch)" || now_ep=""
	if [ -n "${now_ep}" ] && fss4_dns_is_uint "${now_ep}" && [ "${FSS4_CLOCK_TRUSTED:-1}" != "0" ]; then
		expires_at="$(fss4_epoch_plus_300_iso "${now_ep}" 2>/dev/null)" || expires_at=""
	fi
	node_v4_str="$("${FSS4_DNS_JQ}" -r 'if .nodeV4Only then "1" else "0" end' "${work}/cand.json")"

	"${FSS4_DNS_JQ}" -cn --slurpfile d "${work}/d.json" --slurpfile c "${work}/cand.json" --slurpfile ch "${work}/changes_out.json" \
		--slurpfile ef "${work}/effects.json" --arg pid "${plan_id}" --arg idg "${input_digest}" --arg ex "${expires_at}" --arg snap "${snap_id}"  '
		($d[0].op) as $op |
		{ v:1, method:"change.preview", kind:"response",
		  data:{
		    baseRevision:$d[0].baseRevision,
		    epoch:$d[0].epoch,
		    op:"apply",
		    scope:["dns.apply"],
		    changes:$ch[0],
		    planId:$pid,
		    inputDigest:$idg,
		    effects:$ef[0],
		    untouched:["nodes","fallback","businessIPv6","firewall","ipv6Egress","systemService"],
		    snapshotId:$snap,
		    expiresAt:(if $ex == "" then null else $ex end),
		    ttlSec:300
		  } }
	' > "${work}/pr.out" 2>/dev/null || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "plan" "preview"; return 0; }

	"${FSS4_DNS_JQ}" -e '
		(.data | keys | sort) == (["baseRevision","epoch","op","scope","changes","planId","inputDigest","effects","untouched","snapshotId","expiresAt","ttlSec"] | sort)
	' "${work}/pr.out" >/dev/null 2>&1 || { fss4_dns_emit_fault "STORAGE_READ_ERROR" "planKeys" "preview"; return 0; }

	if [ -n "${FSS4_PREVIEW_META_OUT:-}" ]; then
		"${FSS4_DNS_JQ}" -cn --argjson bb "${budget}" --arg gh "${gh}" \
			'{budgetBytes:$bb} + (if ($gh | length) == 64 then {grantHash:$gh} else {} end)' > "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
		chmod 600 "${FSS4_PREVIEW_META_OUT}" 2>/dev/null || true
	fi
	cat "${work}/pr.out"
	return 0
)

fss4_dns_precheck() {
	umask 077
	local plan_file="$1"
	local plan_rec_file="$2"
	local rec_file="$3"
	local work="$4"
	local fault_out="$5"
	fss4_dns_pick_tools || { fss4_dns_write_fault_data "${fault_out}" "TOOL_UNAVAILABLE" "jq" "repair"; return 1; }
	fss4_dns_ensure_helpers || { fss4_dns_write_fault_data "${fault_out}" "TOOL_UNAVAILABLE" "txn" "repair"; return 1; }
	mkdir -p "${work}" 2>/dev/null || { fss4_dns_write_fault_data "${fault_out}" "CONFLICT" "work" "repair"; return 1; }
	chmod 700 "${work}" 2>/dev/null || true

	if [ "$("${FSS4_DNS_JQ}" -r 'if (.scope == ["dns.apply"] and .op == "apply") then "1" else "0" end' "${plan_file}" 2>/dev/null)" != "1" ]; then
		fss4_dns_write_fault_data "${fault_out}" "SCOPE_DENIED" "scope.0" "preview"; return 1
	fi
	local plan_id
	plan_id="$("${FSS4_DNS_JQ}" -r '.planId // ""' "${plan_file}")"
	if ! fss4_dns_verify_recovery_live "${rec_file}" "${plan_id}" "${work}"; then
		fss4_dns_write_fault_data "${fault_out}" "CONFLICT" "recovery" "preview"; return 1
	fi

	local budget
	budget="$("${FSS4_DNS_JQ}" -r '.budgetBytes // 0' "${rec_file}" 2>/dev/null)"
	fss4_dns_is_uint "${budget}" || budget=0
	if [ "${budget}" = "0" ] || ! fss4_dns_check_space "${budget}"; then
		fss4_dns_write_fault_data "${fault_out}" "NO_SPACE" "space" "repair"; return 1
	fi
	if [ -n "${FSS4_GRANT_FILE:-}" ] && ! fss4_dns_verify_grant "$("${FSS4_DNS_JQ}" -r '.grantHash // ""' "${plan_rec_file}")"; then
		fss4_dns_write_fault_data "${fault_out}" "FORBIDDEN" "grantId" "repair"; return 1
	fi

	local wan_diff
	wan_diff="$("${FSS4_DNS_JQ}" -rn --slurpfile p "${plan_file}" --slurpfile e "${work}/ev/evidence.json" \
		'if $p[0].epoch.wanEpoch != $e[0].epoch.wanEpoch then "wanEpoch" elif $p[0].epoch.bootId != $e[0].epoch.bootId then "bootId" else "" end')"
	if [ -n "${wan_diff}" ]; then
		fss4_dns_write_fault_data "${fault_out}" "CONFLICT" "epoch.${wan_diff}" "preview"; return 1
	fi

	fss4_dns_load_ss "${work}/ss_now.json" || { fss4_dns_write_fault_data "${fault_out}" "STORAGE_READ_ERROR" "scopeState" "repair"; return 1; }
	"${FSS4_DNS_JQ}" -cn --slurpfile p "${plan_file}" '{changes:$p[0].changes, epoch:$p[0].epoch}' > "${work}/req.json" 2>/dev/null || return 1
	if ! fss4_dns_compile "${FSS4_MOCK_STORE_FILE}" "${work}/ss_now.json" "${work}/req.json" "${work}/cand.json"; then
		fss4_dns_write_fault_data "${fault_out}" "INVALID_INPUT" "dns" "preview"; return 1
	fi
	# REPLAN if recomputed effects expand beyond the previewed plan's effects (e.g. node.ipv4Only / full_restart).
	if ! "${FSS4_DNS_JQ}" -n -e --slurpfile p "${plan_file}" --slurpfile c "${work}/cand.json" --slurpfile st "${FSS4_MOCK_STORE_FILE}" '
		(($st[0].kv.ss_basic_node_ipv4_only // "0") == "1") as $storeV4 |
		(([ $p[0].changes[]? | select((.field == "ss_basic_node_ipv4_only" or .field == "node.ipv4Only") and (.before != .after)) ] | length > 0) or ($c[0].nodeV4Only != $storeV4)) as $v4Chg |
		(["bootstrap_upstream","precheck_groups","reload_dns","verify_udp_tcp","verify_query"]
		 + (if $c[0].nodeV4Only then ["filter_node_aaaa"] else [] end)
		 + (if $v4Chg then ["full_restart"] else [] end)) as $reqEff |
		(($reqEff - ($p[0].effects // [])) | length) == 0
	' >/dev/null 2>&1; then
		fss4_dns_write_fault_data "${fault_out}" "REPLAN" "effects" "preview"; return 1
	fi
	local cd_now
	local cd_plan
	cd_now="$("${FSS4_DNS_JQ}" -r '.candidateDigest' "${work}/cand.json")"
	cd_plan="$(fss4_dns_plan_cand_digest "${plan_file}")"
	case "${cd_plan}" in ""|*[!0-9a-f]*) fss4_dns_write_fault_data "${fault_out}" "REPLAN" "inputDigest" "preview"; return 1 ;; esac
	if [ "${cd_now}" != "${cd_plan}" ]; then
		fss4_dns_write_fault_data "${fault_out}" "INPUT_CHANGED" "dns.candidateDigest" "preview"; return 1
	fi

	printf '{}\n' > "${work}/nofault.json"
	if ! fss4_dns_run_prepublish "${work}/cand.json" "${work}/ss_now.json" "${work}/nofault.json" "${work}/pre" "${work}/pre.json"; then
		fss4_dns_write_fault_data "${fault_out}" "GROUP_PRECHECK_FAILED" "groups" "later"; return 1
	fi
	if [ "$("${FSS4_DNS_JQ}" -r '.ok' "${work}/pre.json")" != "true" ]; then
		fss4_dns_write_fault_data "${fault_out}" \
			"$("${FSS4_DNS_JQ}" -r '.code // "GROUP_PRECHECK_FAILED"' "${work}/pre.json")" \
			"$("${FSS4_DNS_JQ}" -r '.path // "groups"' "${work}/pre.json")" \
			"$("${FSS4_DNS_JQ}" -r '.retry // "later"' "${work}/pre.json")"
		return 1
	fi
	return 0
}

fss4_dns_step() {
	local st="$1"
	local oc="$2"
	local sf="${FSS4_DNS_OUT}/stages.json"
	local nx="${FSS4_DNS_OUT}/stages.next.json"
	"${FSS4_DNS_JQ}" -cn --arg s "${st}" --arg o "${oc}" --slurpfile old "${sf}" '($old[0] // []) + [{stage:$s, outcome:$o}]' > "${nx}" 2>/dev/null && \
		mv -f "${nx}" "${sf}" 2>/dev/null || return 1
}

fss4_dns_receipt() {
	local out="$1"
	local state="$2"
	local sv="$3"
	local ld="$4"
	local run="$5"
	local comp="$6"
	local guard="$7"
	local rb="$8"
	local next="$9"
	local fcode="${10}"
	local fpath="${11}"
	fss4_dns_is_uint "${sv}" || sv=0
	fss4_dns_is_uint "${run}" || run=0
	case "${ld}" in null) ;; *) fss4_dns_is_uint "${ld}" || ld=null ;; esac
	fss4_dns_is_uint "${FSS4_DNS_WAN:-}" || FSS4_DNS_WAN=0
	"${FSS4_DNS_JQ}" -cn --arg rid "${FSS4_DNS_RID}" --arg st "${state}" \
		--argjson sv "${sv}" --argjson ld "${ld}" --argjson rn "${run}" \
		--arg comp "${comp}" --arg g "${guard}" --arg rb "${rb}" --arg nx "${next}" \
		--arg fc "${fcode}" --arg fp "${fpath}" \
		--arg b "${FSS4_DNS_BOOT:-B1}" --argjson w "${FSS4_DNS_WAN:-0}" '
		{requestId:$rid, state:$st, savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
		 components:($comp | fromjson), guardState:$g, rollback:$rb, nextAction:$nx,
		 failure:(if $fc == "" then null else {code:$fc, path:$fp} end)}
	' > "${out}" 2>/dev/null || return 1
	"${FSS4_DNS_JQ}" -e "${FSS4_TXN_RECEIPT_VALID_JQ}" "${out}" >/dev/null 2>&1
}

fss4_dns_fail_receipt() {
	local out_dir="$1"
	local state="$2"
	local sv="$3"
	local ld="$4"
	local run="$5"
	local comp="$6"
	local guard="$7"
	local rb="$8"
	local next="$9"
	local fcode="${10}"
	local fpath="${11}"
	fss4_dns_receipt "${out_dir}/receipt.json" "${state}" "${sv}" "${ld}" "${run}" "${comp}" "${guard}" "${rb}" "${next}" "${fcode}" "${fpath}"
}

fss4_dns_protected() {
	local work="$1"
	local code="$2"
	local path="$3"
	local rb="$4"
	local comp="$5"
	local sv_hint="$6"
	local run_hint="$7"
	local gstate
	local sv
	local rn
	local fl_file="${FSS4_DNS_FAULT_FILE:-}"
	if [ -n "${fl_file}" ] && [ -f "${fl_file}" ] && [ ! -L "${fl_file}" ] && \
	   [ "$("${FSS4_DNS_JQ}" -r 'if .guardWrite == false then "1" else "0" end' "${fl_file}" 2>/dev/null)" = "1" ]; then
		printf 'unknown\n' > "${work}/guard_flag.txt"
		gstate="unknown"
	else
		fss4_txn_set_guard_and_verify "active" "${FSS4_DNS_RID}" "${code}" "${work}/guard_flag.txt"
		gstate="$(cat "${work}/guard_flag.txt" 2>/dev/null)"
		case "${gstate}" in active) ;; *) gstate="unknown" ;; esac
	fi
	sv="${sv_hint}"; rn="${run_hint}"
	if fss4_txn_load_evidence "${work}/ev_prot" 2>/dev/null; then
		sv="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${work}/ev_prot/evidence.json")"
		rn="$("${FSS4_DNS_JQ}" -r '.epoch.runEpoch' "${work}/ev_prot/evidence.json")"
	fi
	fss4_dns_is_uint "${sv}" || sv="${sv_hint}"
	fss4_dns_is_uint "${rn}" || rn="${run_hint}"
	fss4_dns_fail_receipt "${FSS4_DNS_OUT}" "protected" "${sv}" "null" "${rn}" "${comp}" "${gstate}" "${rb}" "reconcile" "${code}" "${path}"
}

# CAS merge of failure/backoff bookkeeping ONLY in scopeState runtime; published config/cache/ready untouched.
fss4_dns_note_failure() {
	local work="$1"
	local code="$2"
	local version="$3"
	local wan="$4"
	local now_sec="$5"
	local max_a="$6"
	local dns_plan="$7"
	fss4_dns_is_uint "${version}" || version=0
	fss4_dns_is_uint "${wan}" || wan=0
	fss4_dns_is_uint "${now_sec}" || now_sec=0
	fss4_dns_is_uint "${max_a}" || max_a=3
	case "${dns_plan}" in "1"|"2") ;; *) dns_plan="1" ;; esac
	case "${code}" in ""|*[!A-Za-z0-9_]*) code="GROUP_PRECHECK_FAILED" ;; esac
	mkdir -p "${work}/note" 2>/dev/null || return 1
	chmod 700 "${work}/note" 2>/dev/null || true
	"${FSS4_DNS_JQ}" -cn --arg code "${code}" --argjson ver "${version}" --argjson wan "${wan}" \
		--argjson now "${now_sec}" --argjson maxA "${max_a}" --arg plan "${dns_plan}" \
		'{code:$code, ver:$ver, wan:$wan, now:$now, maxA:$maxA, plan:$plan}' > "${work}/note/params.json" 2>/dev/null || return 1
	chmod 600 "${work}/note/params.json" 2>/dev/null || true
	fss4_dns_cas_update_ss "${work}/note/cas" '
		($b[0]) as $doc | ($x[0]) as $p | ($doc.runtime // {}) as $r0 |
		([60,180,300]) as $ds |
		(($r0.backoff.attempts // 0) + 1) as $n0 |
		($n0 | if . > ($p.maxA + 1) then ($p.maxA + 1) else . end) as $n |
		(($n - 1) | if . >= ($ds | length) then (($ds | length) - 1) else . end) as $di |
		($ds[$di]) as $delay |
		(($r0.enabled != false) and ($r0.userClosed != true)) as $canRetry |
		$doc + {runtime: ($r0 + {
			lastFailure: {code: $p.code, version: $p.ver, wanEpoch: $p.wan, dnsPlan: $p.plan},
			backoff: (if $canRetry then {attempts: $n, delaySec: $delay, nextAtSec: ($p.now + $delay)}
					  else (($r0.backoff // {attempts:0, delaySec:0}) + {attempts: $n}) end),
			queue: (if $canRetry and ($n < $p.maxA) then
				([ ($r0.queue // [])[]? | select((.type // "") != "dns_apply_retry") ] +
				 [{id:("retry-" + ($p.ver | tostring)), type:"dns_apply_retry", version:$p.ver, wanEpoch:$p.wan, status:"retry", attempts:$n, nextAtSec:($p.now + $delay)}])
			elif $canRetry then [ ($r0.queue // [])[]? | select((.type // "") != "dns_apply_retry") ]
			else [] end),
			failedRetries: (if $canRetry and ($n >= $p.maxA) then ((($r0.failedRetries // []) + [{type:"dns_apply", attempts:$n, code:"RETRY_EXHAUSTED"}]) | .[0:8]) else ($r0.failedRetries // []) end)
		})}
	' "${work}/note/params.json"
}

FSS4_DNS_RT_PROJ_JQ='(.runtime // {}) | del(.lastFailure, .backoff, .queue, .failedRetries, .seenEventIds, .seenGeneration, .lastEventReport, .cancelReason)'

# Verify old published runtime config/groups/cache/ready, publishCount and dns-runtime.json all survived unchanged.
fss4_dns_runtime_preserved() {
	local work="$1"
	local cur_file="${work}/rt.proj.cur.json"
	local cur_hash
	local pre_hash
	local summary_now="${FSS4_TXN_DIR:-}/dns-runtime.json"
	fss4_dns_load_ss "${work}/ss.preserve.check.json" || return 1
	"${FSS4_DNS_JQ}" -c "${FSS4_DNS_RT_PROJ_JQ}" "${work}/ss.preserve.check.json" > "${cur_file}" 2>/dev/null || return 1
	cur_hash="$("${FSS4_DNS_JQ}" -cS '.' "${cur_file}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")" || return 1
	pre_hash="$(cat "${work}/rt.proj.pre.hash" 2>/dev/null)"
	[ -n "${pre_hash}" ] && [ "${cur_hash}" = "${pre_hash}" ] || return 1
	if [ -f "${work}/dns-runtime.pre.sha256" ]; then
		[ -f "${summary_now}" ] && [ ! -L "${summary_now}" ] || return 1
		[ "$(fss4_sha256_stdin "${FSS4_DNS_SHA}" < "${summary_now}")" = "$(cat "${work}/dns-runtime.pre.sha256")" ] || return 1
	else
		[ ! -e "${summary_now}" ] || return 1
	fi
	return 0
}

# Roll back store kv/loadedKv/loadedRevision/runEpoch with monotonic savedRevision (+1) and verify readback + runtime preservation.
# Sets FSS4_DNS_RB_OK (1|0), FSS4_DNS_RB_SV, FSS4_DNS_RB_RUN. Respects fault_file undo:false and readback:false.
fss4_dns_rollback_old_state() {
	local work="$1" expected_pre="$2" rb_doc="${work}/rollback_store.json" fl_file="${FSS4_DNS_FAULT_FILE:-}"
	local cur_sv next_sv orig_kv_h rb_kv_h orig_lkv_h rb_lkv_h rb_ld rb_rn old_ld old_rn
	FSS4_DNS_RB_OK="0"
	[ -n "${fl_file}" ] || fl_file="${work}/nofault.json"
	if [ -f "${fl_file}" ] && [ "$("${FSS4_DNS_JQ}" -r 'if .undo == false then "0" else "1" end' "${fl_file}" 2>/dev/null)" != "1" ]; then
		return 0
	fi
	cur_sv="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)" || return 0
	fss4_dns_is_uint "${cur_sv}" || return 0
	next_sv=$((cur_sv + 1))
	old_ld="$(cat "${work}/old_loaded.json" 2>/dev/null || printf 'null')"
	old_rn="$(cat "${work}/old_run.json" 2>/dev/null || printf '0')"
	# Restore pre-run kv + loadedKv + loadedRevision + runEpoch while incrementing savedRevision monotonically (never reuse old rev).
	"${FSS4_DNS_JQ}" -cn --slurpfile p "${work}/pre_store_full.json" --argjson ns "${next_sv}" '
		$p[0] | .savedRevision = $ns | .epoch.savedRevision = $ns
	' > "${rb_doc}" 2>/dev/null || return 0
	chmod 600 "${rb_doc}" 2>/dev/null || true
	if fss4_exec_store_write_doc "${expected_pre}" "${rb_doc}"; then
		local rb_exp_hash="${FSS4_EXPECT_STORE_HASH}" rb_flag
		if fss4_txn_load_evidence "${work}/ev_rb_done" && [ "${FSS4_STORE_HASH}" = "${rb_exp_hash}" ]; then
			orig_kv_h="$("${FSS4_DNS_JQ}" -cS '.' "${work}/orig_kv.json" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
			rb_kv_h="$("${FSS4_DNS_JQ}" -cS '.kv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
			orig_lkv_h="$("${FSS4_DNS_JQ}" -cS '.' "${work}/orig_loaded_kv.json" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
			rb_lkv_h="$("${FSS4_DNS_JQ}" -cS '.loadedKv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
			FSS4_DNS_RB_SV="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${work}/ev_rb_done/evidence.json")"
			rb_ld="$("${FSS4_DNS_JQ}" -r '.loadedRevision | tostring' "${work}/ev_rb_done/evidence.json")"
			rb_rn="$("${FSS4_DNS_JQ}" -r '.epoch.runEpoch' "${work}/ev_rb_done/evidence.json")"
			rb_flag="1"
			[ -f "${fl_file}" ] && rb_flag="$("${FSS4_DNS_JQ}" -r 'if .readback == false then "0" else "1" end' "${fl_file}" 2>/dev/null)"
			if [ "${rb_flag}" = "1" ] && [ "${orig_kv_h}" = "${rb_kv_h}" ] && [ "${orig_lkv_h}" = "${rb_lkv_h}" ] && \
			   [ "${FSS4_DNS_RB_SV}" = "${next_sv}" ] && [ "${rb_ld}" = "${old_ld}" ] && [ "${rb_rn}" = "${old_rn}" ] && \
			   fss4_dns_runtime_preserved "${work}"; then
				FSS4_DNS_RB_OK="1"
				FSS4_DNS_RB_RUN="${rb_rn}"
			fi
		fi
	fi
	return 0
}

# Write <out_dir>/evidence.json for router post-check / query reconciliation.
# Includes final scopeStateDigest (canonical sha256 of live scopeState doc) and checkpoint/store evidence.
fss4_dns_write_exec_evidence() {
	local loaded_flag="$1"
	local work="${FSS4_DNS_WORK}"
	local ss_file="${work}/ev.ss.json"
	local ss_digest
	local live_again
	fss4_dns_load_ss "${ss_file}" || return 1
	ss_digest="$(fss4_dns_ss_digest_of "${ss_file}")" || return 1
	live_again="$(fss4_dns_live_ss_digest)" || return 1
	[ "${ss_digest}" = "${live_again}" ] || return 1
	fss4_txn_load_evidence "${work}/ev.out_ev" || return 1
	local st_hash="${FSS4_STORE_HASH}"
	"${FSS4_DNS_JQ}" -cn --slurpfile ss "${ss_file}" --slurpfile st "${work}/ev.out_ev/evidence.json" \
		--arg ssd "${ss_digest}" --arg pre "${FSS4_DNS_PRE_SS_DIGEST:-}" --arg sth "${st_hash}" \
		--arg esh "${FSS4_DNS_EXPECT_SAVED_HASH:-}" --arg cpst "${FSS4_DNS_CHECKPOINT_STAGE:-}" \
		--arg cpst_h "${FSS4_DNS_CHECKPOINT_STORE_HASH:-}" --arg cpss_h "${FSS4_DNS_CHECKPOINT_SS_DIGEST:-}" \
		--argjson lflag "${loaded_flag}" --argjson rbok "${FSS4_DNS_ROLLBACK_VERIFIED:-false}" '
		{
		  schema: 1,
		  scopeStateDigest: $ssd,
		  expectedScopeStateDigest: $ssd,
		  preScopeStateDigest: (if $pre == "" then null else $pre end),
		  storeDigest: $sth,
		  expectedStoreHash: $sth,
		  checkpointStage: (if $cpst == "" then null else $cpst end),
		  checkpointStoreDigest: (if $cpst_h == "" then null else $cpst_h end),
		  checkpointScopeStateDigest: (if $cpss_h == "" then null else $cpss_h end),
		  checkpoint: {stage:(if $cpst == "" then null else $cpst end),
		               storeDigest:(if $cpst_h == "" then null else $cpst_h end),
		               scopeStateDigest:(if $cpss_h == "" then null else $cpss_h end)},
		  checkpointVerified: ($cpst != ""),
		  loadedVerified: $lflag,
		  rollbackVerified: $rbok,
		  publishCount: ($ss[0].runtime.publishCount // 0),
		  version: ($ss[0].runtime.version // $st[0].savedRevision),
		  savedRevision: $st[0].savedRevision,
		  loadedRevision: $st[0].loadedRevision,
		  runEpoch: $st[0].epoch.runEpoch,
		  bootId: $st[0].epoch.bootId,
		  wanEpoch: $st[0].epoch.wanEpoch
		} + (if $esh == "" then {} else {expectedSavedHash: $esh, expectedSavedScopeStateDigest: (if $cpss_h == "" then null else $cpss_h end)} end)
	' > "${work}/evidence.out.json" 2>/dev/null || return 1
	chmod 600 "${work}/evidence.out.json" 2>/dev/null || true
	mv -f "${work}/evidence.out.json" "${FSS4_DNS_OUT}/evidence.json" 2>/dev/null || return 1
	chmod 600 "${FSS4_DNS_OUT}/evidence.json" 2>/dev/null || true
	return 0
}

# Self-check evidence.json against fresh live scopeState digest + store hash before allowing loaded to stand.
fss4_dns_check_exec_evidence() {
	local mode="$1"
	local ev="${FSS4_DNS_OUT}/evidence.json"
	local live_ss
	local live_st
	local subdir="${FSS4_DNS_WORK}/ev.selfcheck"
	[ -f "${ev}" ] && [ ! -L "${ev}" ] || return 1
	live_ss="$(fss4_dns_live_ss_digest)" || return 1
	"${FSS4_DNS_JQ}" -e --arg ssd "${live_ss}" '
		.scopeStateDigest == $ssd and .expectedScopeStateDigest == $ssd and
		(.scopeStateDigest | type == "string" and test("^[0-9a-f]{64}$"))
	' "${ev}" >/dev/null 2>&1 || return 1
	fss4_txn_load_evidence "${subdir}" || return 1
	live_st="${FSS4_STORE_HASH}"
	"${FSS4_DNS_JQ}" -e --arg sth "${live_st}" '.expectedStoreHash == $sth and .storeDigest == $sth' "${ev}" >/dev/null 2>&1 || return 1
	if [ "${mode}" = "loaded" ]; then
		"${FSS4_DNS_JQ}" -e '
			.loadedVerified == true and (.loadedRevision != null) and (.loadedRevision == .savedRevision)
		' "${ev}" >/dev/null 2>&1 || return 1
	fi
	return 0
}

fss4_dns_exec_inner() {
	local plan_file="$1"
	local task_file="$2"
	local scope_state_file="$3"
	local recovery_file="$4"
	local fault_file="$5"
	local out_dir="$6"
	FSS4_DNS_OUT="${out_dir}"; FSS4_DNS_WORK="${out_dir}/work"; export FSS4_DNS_OUT
	local work="${FSS4_DNS_WORK}"
	[ -d "${work}" ] || { mkdir -p "${work}" && chmod 700 "${work}"; }
	printf '{}\n' > "${work}/nofault.json"
	chmod 600 "${work}/nofault.json" 2>/dev/null || true
	# fault_file is a read-only input snapshot: never cp/write into it. Pick a local effective fixture path only.
	local fl_file="${work}/nofault.json"
	if [ -f "${fault_file}" ] && [ ! -L "${fault_file}" ]; then fl_file="${fault_file}"; fi
	FSS4_DNS_FAULT_FILE="${fl_file}"; export FSS4_DNS_FAULT_FILE

	FSS4_DNS_RID="$("${FSS4_DNS_JQ}" -r '.requestId // ""' "${task_file}")"
	case "${FSS4_DNS_RID}" in ""|*[!A-Za-z0-9._:-]*) return 1 ;; esac
	local plan_id
	local old_saved
	local old_loaded
	local old_run
	local task_wan
	local task_boot
	plan_id="$("${FSS4_DNS_JQ}" -r '.planId // ""' "${plan_file}")"
	[ -n "${plan_id}" ] || plan_id="$("${FSS4_DNS_JQ}" -r '.planId // ""' "${task_file}")"
	old_saved="$("${FSS4_DNS_JQ}" -r '.savedBefore' "${task_file}")"
	old_loaded="$("${FSS4_DNS_JQ}" -r '.loadedBefore | tostring' "${task_file}")"
	old_run="$("${FSS4_DNS_JQ}" -r '.runEpoch' "${task_file}")"
	task_wan="$("${FSS4_DNS_JQ}" -r '.wanEpoch' "${task_file}")"
	task_boot="$("${FSS4_DNS_JQ}" -r '.bootId' "${task_file}")"
	fss4_dns_is_uint "${old_saved}" || old_saved=0
	fss4_dns_is_uint "${old_run}" || old_run=0

	FSS4_DNS_EXPECT_SAVED_HASH=""
	FSS4_DNS_CHECKPOINT_STAGE=""
	FSS4_DNS_CHECKPOINT_STORE_HASH=""
	FSS4_DNS_CHECKPOINT_SS_DIGEST=""
	FSS4_DNS_ROLLBACK_VERIFIED="false"
	FSS4_DNS_PRE_SS_DIGEST="$(fss4_dns_live_ss_digest 2>/dev/null)" || FSS4_DNS_PRE_SS_DIGEST=""

	fss4_dns_step "verify_recovery" "intent"
	if ! fss4_dns_verify_recovery_live "${recovery_file}" "${plan_id}" "${work}"; then
		fss4_dns_step "verify_recovery" "failed"
		FSS4_DNS_BOOT="$("${FSS4_DNS_JQ}" -r '.epoch.bootId // "B1"' "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)"
		FSS4_DNS_WAN="$("${FSS4_DNS_JQ}" -r '.epoch.wanEpoch // 0' "${FSS4_MOCK_STORE_FILE}" 2>/dev/null)"
		fss4_dns_fail_receipt "${out_dir}" "failed" "${old_saved}" "${old_loaded}" "${old_run}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "RECOVERY_INVALID" "recovery"
		return $?
	fi
	fss4_dns_step "verify_recovery" "ok"
	FSS4_DNS_PRE_STORE_HASH="${FSS4_DNS_STORE_HASH}"
	FSS4_DNS_BOOT="$("${FSS4_DNS_JQ}" -r '.epoch.bootId' "${work}/ev/evidence.json")"
	FSS4_DNS_WAN="$("${FSS4_DNS_JQ}" -r '.epoch.wanEpoch' "${work}/ev/evidence.json")"

	if [ "${task_wan}" != "${FSS4_DNS_WAN}" ] || [ "${task_boot}" != "${FSS4_DNS_BOOT}" ]; then
		fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "STALE_WAN_EPOCH" "wanEpoch"
		return $?
	fi

	cp "${FSS4_MOCK_STORE_FILE}" "${work}/pre_store_full.json" 2>/dev/null || return 1
	chmod 600 "${work}/pre_store_full.json"
	"${FSS4_DNS_JQ}" -c '.kv' "${work}/pre_store_full.json" > "${work}/orig_kv.json"
	"${FSS4_DNS_JQ}" -c '.loadedKv' "${work}/pre_store_full.json" > "${work}/orig_loaded_kv.json"
	printf '%s\n' "${old_loaded}" > "${work}/old_loaded.json"
	printf '%s\n' "${old_run}" > "${work}/old_run.json"

	# Pre-run published runtime projection digest + dns-runtime.json digest for rollback proof.
	fss4_dns_load_ss "${work}/ss.pre.json" || return 1
	"${FSS4_DNS_JQ}" -c "${FSS4_DNS_RT_PROJ_JQ}" "${work}/ss.pre.json" > "${work}/rt.proj.pre.json" 2>/dev/null || return 1
	"${FSS4_DNS_JQ}" -cS '.' "${work}/rt.proj.pre.json" | fss4_sha256_stdin "${FSS4_DNS_SHA}" > "${work}/rt.proj.pre.hash"
	if [ -n "${FSS4_TXN_DIR:-}" ] && [ -f "${FSS4_TXN_DIR}/dns-runtime.json" ] && [ ! -L "${FSS4_TXN_DIR}/dns-runtime.json" ]; then
		fss4_sha256_stdin "${FSS4_DNS_SHA}" < "${FSS4_TXN_DIR}/dns-runtime.json" > "${work}/dns-runtime.pre.sha256"
	fi

	# Pure event reduction (disabled flags and false defaults preserved by explicit boolean handling).
	cp "${work}/ss.pre.json" "${work}/ss_run.json"
	"${FSS4_DNS_JQ}" -c '.runtime // {}' "${work}/ss_run.json" > "${work}/rt_in.json"
	"${FSS4_DNS_JQ}" -c '.events // []' "${work}/ss_run.json" > "${work}/ev_list.json"
	local now_fb
	local max_a
	now_fb="$(fss4_dns_now_epoch 2>/dev/null || true)"; fss4_dns_is_uint "${now_fb}" || now_fb=0
	max_a="$("${FSS4_DNS_JQ}" -r 'if (.maxAttempts | type) == "number" then .maxAttempts else 3 end' "${work}/ss_run.json")"
	fss4_dns_is_uint "${max_a}" || max_a=3
	"${FSS4_DNS_JQ}" -cn --slurpfile ss "${work}/ss_run.json" --slurpfile e "${work}/ev/evidence.json" --argjson nowfb "${now_fb}" '
		{currentVersion: ($ss[0].configVersion // $e[0].savedRevision),
		 wanEpoch: $e[0].epoch.wanEpoch,
		 tableId: ($ss[0].tableId // null),
		 nowSec: (if ($ss[0].nowSec | type) == "number" then $ss[0].nowSec else $nowfb end),
		 maxAttempts: (if ($ss[0].maxAttempts | type) == "number" then $ss[0].maxAttempts else 3 end),
		 retryDelays: ($ss[0].retryDelays // [60,180,300]),
		 wan6Ready: ($ss[0].wan6Ready == true)}
	' > "${work}/ev_ctx.json"
	"${FSS4_DNS_JQ}" -cn --slurpfile st "${work}/rt_in.json" --slurpfile ev "${work}/ev_list.json" --slurpfile ctx "${work}/ev_ctx.json" "${FSS4_DNS_JQ_EVENT}" > "${work}/ev_out.json" 2>/dev/null || \
		"${FSS4_DNS_JQ}" -cn --slurpfile rt "${work}/rt_in.json" '{state:$rt[0], report:{discarded:0,applied:0,businessWrites:0}, dirty:false}' > "${work}/ev_out.json"

	# Use REDUCED runtime state for enabled / userClosed / queue decisions (never raw pre-event flags).
	"${FSS4_DNS_JQ}" -c '.state // {}' "${work}/ev_out.json" > "${work}/rt.reduced.json"
	local cfg_ver
	local now_sec
	cfg_ver="$("${FSS4_DNS_JQ}" -r 'if (.configVersion | type) == "number" then .configVersion else 0 end' "${work}/ss_run.json")"
	[ "${cfg_ver}" != "0" ] || cfg_ver="${FSS4_DNS_STORE_SAVED}"
	now_sec="$("${FSS4_DNS_JQ}" -r '.nowSec' "${work}/ev_ctx.json")"

	local dis_flag
	local dis_cas_ok
	dis_flag="$("${FSS4_DNS_JQ}" -rn --slurpfile ss "${work}/ss_run.json" --slurpfile rt "${work}/rt.reduced.json" \
		'if ($ss[0].enabled == false) or ($ss[0].userClosed == true) or ($rt[0].enabled == false) or ($rt[0].userClosed == true) then "1" else "0" end')"
	if [ "${dis_flag}" = "1" ]; then
		# Same-generation disable/user_close cancels queue, persists enabled:false, never publishes, 0 business writes.
		"${FSS4_DNS_JQ}" -cn --slurpfile ss "${work}/ss_run.json" --slurpfile rt "${work}/rt.reduced.json" '
			{userClosed: (($ss[0].userClosed == true) or ($rt[0].userClosed == true)),
			 seenGeneration: $rt[0].seenGeneration, seenEventIds: (($rt[0].seenEventIds // []) | if type == "array" then . else [] end)}
		' > "${work}/dis.params.json"
		fss4_dns_cas_update_ss "${work}/dis.cas" '
			($b[0]) as $doc | ($x[0]) as $p |
			$doc + {runtime: (($doc.runtime // {}) + {enabled:false, userClosed:$p.userClosed, queue:[], seenEventIds:$p.seenEventIds, seenGeneration:$p.seenGeneration})}
			| (if ($doc | has("enabled")) then .enabled = false else . end)
			| del(.events)
		' "${work}/dis.params.json"
		dis_cas_ok=$?
		fss4_dns_step "cancel_disabled_queue" "ok"
		if [ "${dis_cas_ok}" -ne 0 ]; then
			fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "SCOPE_STATE_CAS_FAILED" "scopeState"
			return $?
		fi
		fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "repair" "DNS_RECOVERY_DISABLED" "enabled"
		return $?
	fi

	"${FSS4_DNS_JQ}" -cn --slurpfile p "${plan_file}" '{changes:$p[0].changes, epoch:$p[0].epoch}' > "${work}/req.json"
	if ! fss4_dns_compile "${FSS4_MOCK_STORE_FILE}" "${work}/ss_run.json" "${work}/req.json" "${work}/cand.json"; then
		fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"failed","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "INVALID_INPUT" "dns"
		return $?
	fi
	local cd_now
	local cd_plan
	cd_now="$("${FSS4_DNS_JQ}" -r '.candidateDigest' "${work}/cand.json")"
	cd_plan="$(fss4_dns_plan_cand_digest "${plan_file}")"
	if [ "${cd_now}" != "${cd_plan}" ]; then
		fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "INPUT_CHANGED" "dns.candidateDigest"
		return $?
	fi

	fss4_dns_step "precheck_groups" "intent"
	if ! fss4_dns_run_prepublish "${work}/cand.json" "${work}/ss_run.json" "${fl_file}" "${work}/pre" "${work}/pre.json"; then
		printf '{"ok":false,"code":"GROUP_PRECHECK_FAILED","path":"groups","retry":"later"}\n' > "${work}/pre.json"
	fi
	if [ "$("${FSS4_DNS_JQ}" -r '.ok // false' "${work}/pre.json")" != "true" ]; then
		local pcode
		local ppath
		local next_act="preview"
		pcode="$("${FSS4_DNS_JQ}" -r '.code // "GROUP_PRECHECK_FAILED"' "${work}/pre.json")"
		ppath="$("${FSS4_DNS_JQ}" -r '.path // "groups"' "${work}/pre.json")"
		fss4_dns_step "precheck_groups" "failed"
		[ "${pcode}" = "NO_NODE_A" ] && next_act="repair"
		fss4_dns_fail_receipt "${out_dir}" "failed" "${FSS4_DNS_STORE_SAVED}" "${FSS4_DNS_STORE_LOADED}" "${FSS4_DNS_STORE_RUN}" '{"dns":"failed","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "${next_act}" "${pcode}" "${ppath}"
		return $?
	fi
	fss4_dns_step "bootstrap_upstream" "ok"
	fss4_dns_step "precheck_groups" "ok"

	local fault
	fault="$("${FSS4_DNS_JQ}" -r '.fault // ""' "${fl_file}" 2>/dev/null)"
	case "${fault}" in
	prewrite|before_write|prepared) fault="pre_write" ;;
	write_fail|write_mid) fault="mid_write" ;;
	load|loading) fault="load_fail" ;;
	undo_ok|rollback_success) fault="rollback_ok" ;;
	undo_fail|rollback_failed) fault="rollback_fail" ;;
	esac
	if [ "${fault}" = "pre_write" ]; then
		fss4_dns_step "write_candidate" "failed"
		fss4_dns_fail_receipt "${out_dir}" "failed" "${old_saved}" "${old_loaded}" "${old_run}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "PRE_WRITE_ABORT" "candidate"
		return $?
	fi

	local new_saved=$((old_saved + 1))
	local pre_store_hash="${FSS4_DNS_STORE_HASH}"
	"${FSS4_DNS_JQ}" -cn --slurpfile s "${work}/pre_store_full.json" --slurpfile c "${work}/cand.json" '
		$s[0].kv
		| .ss_basic_dns_plan = $c[0].dnsPlan
		| (if ($c[0].nodeV4Only or ($s[0].kv | has("ss_basic_node_ipv4_only"))) then .ss_basic_node_ipv4_only = (if $c[0].nodeV4Only then "1" else "0" end) else . end)
	' > "${work}/cand_kv.json" 2>/dev/null || return 1
	"${FSS4_DNS_JQ}" -cn --slurpfile s "${work}/pre_store_full.json" --slurpfile kv "${work}/cand_kv.json" \
		--slurpfile lk "${work}/orig_loaded_kv.json" --slurpfile ld "${work}/old_loaded.json" --argjson ns "${new_saved}" \
		'$s[0] | .kv = $kv[0] | .loadedKv = $lk[0] | .savedRevision = $ns | .epoch.savedRevision = $ns | .loadedRevision = $ld[0] | .epoch.loadedRevision = $ld[0]' \
		> "${work}/save_store.json" 2>/dev/null || return 1

	fss4_dns_step "write_candidate" "intent"
	if ! fss4_exec_store_write_doc "${pre_store_hash}" "${work}/save_store.json"; then
		fss4_dns_step "write_candidate" "failed"
		if fss4_txn_load_evidence "${work}/ev_wf" && [ "${FSS4_STORE_HASH}" = "${pre_store_hash}" ]; then
			fss4_dns_fail_receipt "${out_dir}" "failed" "${old_saved}" "${old_loaded}" "${old_run}" '{"dns":"unchanged","config":"unchanged","firewall":"unchanged"}' "unchanged" "not_required" "preview" "STORE_WRITE_FAILED" "candidate"
			return $?
		fi
		fss4_dns_protected "${work}" "STORE_WRITE_UNVERIFIED" "candidate" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${old_run}"
		return $?
	fi
	local expected_saved_hash="${FSS4_EXPECT_STORE_HASH}"
	if ! fss4_txn_load_evidence "${work}/ev_save" || [ "${FSS4_STORE_HASH}" != "${expected_saved_hash}" ]; then
		fss4_dns_protected "${work}" "STORE_READBACK_MISMATCH" "candidate" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${old_run}"
		return $?
	fi
	fss4_dns_step "write_candidate" "ok"
	fss4_dns_step "readback_candidate" "readback"

	local rec_saved="${work}/rec.saved.json"
	fss4_dns_receipt "${rec_saved}" "saved" "${new_saved}" "${old_loaded}" "${old_run}" '{"dns":"pending","config":"verified","firewall":"unchanged"}' "unchanged" "not_required" "query" "" "" || return 1
	fss4_exec_checkpoint "saved" "${rec_saved}" "true" "${expected_saved_hash}" || {
		fss4_dns_protected "${work}" "CHECKPOINT_FAILED" "task" "unavailable" '{"dns":"pending","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${old_run}"
		return $?
	}
	FSS4_DNS_EXPECT_SAVED_HASH="${expected_saved_hash}"
	FSS4_DNS_CHECKPOINT_STAGE="saved"
	FSS4_DNS_CHECKPOINT_STORE_HASH="${expected_saved_hash}"
	FSS4_DNS_CHECKPOINT_SS_DIGEST="$(fss4_dns_live_ss_digest 2>/dev/null)"
	fss4_dns_write_exec_evidence "false" >/dev/null 2>&1 || true
	fss4_exec_hold_hook "saved"

	if [ "${fault}" = "mid_write" ] || [ "${fault}" = "rollback_ok" ] || [ "${fault}" = "rollback_fail" ]; then
		fss4_dns_step "rollback" "intent"
		local rb_fail=0
		[ "${fault}" = "rollback_fail" ] && rb_fail=1
		[ "$("${FSS4_DNS_JQ}" -r 'if .undo == false then "1" else "0" end' "${fl_file}" 2>/dev/null)" = "1" ] && rb_fail=1
		local rb_ok=0
		local rb_sv="${new_saved}"
		if [ "${rb_fail}" = "0" ]; then
			local undo_doc="${work}/undo_store.json"
			local next_sv=$((new_saved + 1))
			"${FSS4_DNS_JQ}" -cn --slurpfile s "${work}/save_store.json" --slurpfile k "${work}/orig_kv.json" --slurpfile lk "${work}/orig_loaded_kv.json" --slurpfile ld "${work}/old_loaded.json" --argjson ns "${next_sv}" \
				'$s[0] | .kv = $k[0] | .loadedKv = $lk[0] | .savedRevision = $ns | .epoch.savedRevision = $ns | .loadedRevision = $ld[0] | .epoch.loadedRevision = $ld[0]' > "${undo_doc}" 2>/dev/null || rb_fail=1
			if [ "${rb_fail}" = "0" ] && fss4_exec_store_write_doc "${expected_saved_hash}" "${undo_doc}"; then
				if [ "$("${FSS4_DNS_JQ}" -r 'if .readback == false then "0" else "1" end' "${fl_file}" 2>/dev/null)" = "1" ] && \
				   fss4_txn_load_evidence "${work}/ev_rb" && [ "${FSS4_STORE_HASH}" = "${FSS4_EXPECT_STORE_HASH}" ]; then
					local okv
					local h1
					local h2
					local orig_lk
					okv="$("${FSS4_DNS_JQ}" -cS '.' "${work}/orig_kv.json" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
					h1="$("${FSS4_DNS_JQ}" -cS '.kv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
					orig_lk="$("${FSS4_DNS_JQ}" -cS '.' "${work}/orig_loaded_kv.json" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
					h2="$("${FSS4_DNS_JQ}" -cS '.loadedKv' "${FSS4_MOCK_STORE_FILE}" | fss4_sha256_stdin "${FSS4_DNS_SHA}")"
					rb_sv="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${work}/ev_rb/evidence.json")"
					[ "${okv}" = "${h1}" ] && [ "${orig_lk}" = "${h2}" ] && fss4_dns_runtime_preserved "${work}" && rb_ok=1
				fi
			fi
		fi
		if [ "${rb_ok}" = "1" ]; then
			fss4_dns_step "rollback" "ok"
			fss4_dns_step "rollback_readback" "readback"
			fss4_dns_step "compensated" "compensated"
			FSS4_DNS_ROLLBACK_VERIFIED="true"
			fss4_dns_fail_receipt "${out_dir}" "old_running" "${rb_sv}" "${old_loaded}" "${old_run}" '{"dns":"restored","config":"restored","firewall":"unchanged"}' "restored" "restored" "apply" "ROLLBACK_VERIFIED" "candidate"
			return $?
		fi
		fss4_dns_step "rollback" "failed"
		FSS4_DNS_ROLLBACK_VERIFIED="false"
		fss4_dns_protected "${work}" "ROLLBACK_UNVERIFIED" "rollback" "failed" '{"dns":"failed","config":"unknown","firewall":"unchanged"}' "${rb_sv}" "${old_run}"
		return $?
	fi

	local loading_rec="${work}/rec.loading.json"
	fss4_dns_receipt "${loading_rec}" "loading" "${new_saved}" "${old_loaded}" "${old_run}" '{"dns":"pending","config":"verified","firewall":"unchanged"}' "unchanged" "not_required" "query" "" "" || return 1
	fss4_exec_checkpoint "loading" "${loading_rec}" "false" || {
		fss4_dns_protected "${work}" "CHECKPOINT_FAILED" "task" "unavailable" '{"dns":"pending","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${old_run}"
		return $?
	}
	FSS4_DNS_CHECKPOINT_STAGE="loading"
	FSS4_DNS_CHECKPOINT_STORE_HASH="${expected_saved_hash}"
	FSS4_DNS_CHECKPOINT_SS_DIGEST="$(fss4_dns_live_ss_digest 2>/dev/null)"
	fss4_dns_write_exec_evidence "false" >/dev/null 2>&1 || true
	fss4_dns_step "load_candidate" "intent"
	fss4_exec_hold_hook "loading"

	if ! fss4_txn_load_evidence "${work}/ev_preload" || [ "${FSS4_STORE_HASH}" != "${expected_saved_hash}" ]; then
		fss4_dns_protected "${work}" "STORE_CHANGED_BEFORE_LOAD" "load" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${old_run}"
		return $?
	fi

	local new_run=$((old_run + 1))
	local load_doc="${work}/load_store.json"
	printf '%s\n' "${new_saved}" > "${work}/ns.json"
	printf '%s\n' "${new_run}" > "${work}/nr.json"
	"${FSS4_DNS_JQ}" -cn --slurpfile s "${work}/save_store.json" --slurpfile kv "${work}/cand_kv.json" --slurpfile ns "${work}/ns.json" --slurpfile nr "${work}/nr.json" \
		'$s[0] | .loadedKv = $kv[0] | .loadedRevision = $ns[0] | .epoch.loadedRevision = $ns[0] | .epoch.runEpoch = $nr[0]' > "${load_doc}" 2>/dev/null || return 1
	if ! fss4_exec_store_write_doc "${expected_saved_hash}" "${load_doc}"; then
		fss4_dns_protected "${work}" "LOAD_WRITE_FAILED" "load" "unavailable" '{"dns":"failed","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	fi
	local load_hash="${FSS4_EXPECT_STORE_HASH}"
	fss4_dns_step "load_candidate" "ok"
	fss4_exec_hold_hook "load_written"

	if ! "${FSS4_DNS_JQ}" -cn --slurpfile cand "${work}/cand.json" --slurpfile sx "${work}/ss_run.json" --slurpfile fl "${fl_file}" "${FSS4_DNS_JQ_VERIFY}" > "${work}/ver.json" 2>/dev/null; then
		printf '{"dnsReady":false}\n' > "${work}/ver.json"
	fi
	local ver_ok
	ver_ok="$("${FSS4_DNS_JQ}" -r 'if .dnsReady == true and .udpReady == true and .tcpReady == true and .queryReady == true then "1" else "0" end' "${work}/ver.json" 2>/dev/null)"
	[ "${fault}" = "load_fail" ] && ver_ok=0

	if [ "${ver_ok}" != "1" ]; then
		fss4_dns_step "verify_udp_tcp" "failed"
		fss4_dns_step "verify_query" "unverified"
		fss4_dns_step "rollback" "intent"
		fss4_dns_rollback_old_state "${work}" "${load_hash}"
		local fcode
		local fpath
		if [ "${fault}" = "load_fail" ]; then
			fcode="LOAD_PROOF_UNAVAILABLE"; fpath="load"
		elif [ "$("${FSS4_DNS_JQ}" -r '.udpReady // false' "${work}/ver.json")" != "true" ] || [ "$("${FSS4_DNS_JQ}" -r '.tcpReady // false' "${work}/ver.json")" != "true" ]; then
			fcode="DNS_PROTOCOL_NOT_READY"
			fpath="$("${FSS4_DNS_JQ}" -r 'if ((.udpReady // false) | not) then "udp" else "tcp" end' "${work}/ver.json")"
		else
			fcode="DNS_QUERY_VERIFY_FAILED"
			fpath="$("${FSS4_DNS_JQ}" -r '.firstFailure.path // "query"' "${work}/ver.json")"
		fi
		fss4_dns_note_failure "${work}" "${fcode}" "${cfg_ver}" "${FSS4_DNS_WAN}" "${now_sec}" "${max_a}" "$("${FSS4_DNS_JQ}" -r '.dnsPlan' "${work}/cand.json")" || true
		if [ "${FSS4_DNS_RB_OK}" = "1" ]; then
			fss4_dns_step "rollback" "ok"
			fss4_dns_step "rollback_readback" "readback"
			fss4_dns_step "compensated" "compensated"
			FSS4_DNS_ROLLBACK_VERIFIED="true"
			fss4_dns_fail_receipt "${out_dir}" "old_running" "${FSS4_DNS_RB_SV}" "${old_loaded}" "${FSS4_DNS_RB_RUN}" '{"dns":"restored","config":"restored","firewall":"unchanged"}' "restored" "restored" "apply" "${fcode}" "${fpath}"
			return $?
		fi
		fss4_dns_step "rollback" "failed"
		FSS4_DNS_ROLLBACK_VERIFIED="false"
		fss4_dns_protected "${work}" "${fcode}" "${fpath}" "failed" '{"dns":"failed","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	fi

	fss4_dns_step "verify_udp_tcp" "ok"
	fss4_dns_step "verify_query" "readback"

	# Build candidate runtime from reduced event state; explicit boolean fields (false never swallowed by //).
	"${FSS4_DNS_JQ}" -cn --slurpfile c "${work}/cand.json" --slurpfile v "${work}/ver.json" \
		--slurpfile ev "${work}/ev_out.json" --slurpfile rt "${work}/rt_in.json" \
		--argjson ver "${new_saved}" --argjson wan "${FSS4_DNS_WAN}" --arg boot "${FSS4_DNS_BOOT}" --arg rid "${FSS4_DNS_RID}" '
		(($ev[0].state // $rt[0]) // {}) as $base
		| ($base.cache // {A:{}, AAAA:{}}) as $c0
		| ($c0.AAAA // {}) as $aaaa0
		| ($c[0].nodeDomains + $c[0].frontDomains) as $nfront
		| ($c[0].nodeV4Only) as $nv
		| {
			published: true,
			version: $ver, wanEpoch: $wan, bootId: $boot, dnsPlan: $c[0].dnsPlan, nodeV4Only: $nv,
			resourceDigest: $c[0].resourceDigest, candidateDigest: $c[0].candidateDigest,
			directGroups: $c[0].directGroups, upstreams: $c[0].upstreams, upstreamsByGroup: $c[0].upstreamsByGroup,
			antiInherit: $c[0].smartdns.antiInherit, smartdns: $c[0].smartdns, chinaDnsNg: $c[0].chinaDnsNg,
			configRefs: $c[0].configRefs, businessIPv6: $c[0].businessIPv6, domainPolicies: $c[0].candidateCore.domainPolicies,
			nodeAvailability: $c[0].nodeAvailability,
			cache: ($c0 + {AAAA: (reduce $nfront[] as $d ($aaaa0; if $nv then del(.[$d]) else . end))}),
			ready: {udp: $v[0].udpReady, tcp: $v[0].tcpReady, query: $v[0].queryReady, a: $v[0].aReady, aaaa: $v[0].aaaaReady,
			        version: $ver, wanEpoch: $wan, verified: true, dnsOnly: true, firewallReady: "unverified", hostReady: "unverified"},
			publishCount: (($base.publishCount // 0) + 1),
			lastPublish: {requestId: $rid, version: $ver, wanEpoch: $wan, dnsPlan: $c[0].dnsPlan, nodeV4Only: $nv, candidateDigest: $c[0].candidateDigest},
			lastFailure: ($rt[0].lastFailure // null),
			backoff: {attempts: 0, delaySec: 0, nextAtSec: 0},
			queue: ([ ($base.queue // [])[]? | select(.type != "dns_apply_retry" and .version == $ver and .wanEpoch == $wan) ]),
			failedRetries: ($base.failedRetries // []),
			seenEventIds: ($base.seenEventIds // []), seenGeneration: $base.seenGeneration,
			enabled: (if $base.enabled == false then false else true end),
			userClosed: ($base.userClosed == true),
			config6: ($base.config6 // "inherit"), runtime6: ($base.runtime6 // "unknown"),
			domainOverrides: ($base.domainOverrides // {}), removedSources: ($base.removedSources // []), planSwitch: ($base.planSwitch // null),
			lastEventReport: $ev[0].report,
			firewallReady: "unverified", hostReady: "unverified"
		}
	' > "${work}/next_rt.json" 2>/dev/null || {
		fss4_dns_protected "${work}" "RUNTIME_BUILD_FAILED" "runtime" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	}

	# Publish runtime into scopeState via optimistic CAS merge on fresh disk doc (preserves unrelated background fields).
	"${FSS4_DNS_JQ}" -cn --slurpfile rt "${work}/next_rt.json" '{rt: $rt[0]}' > "${work}/pub.params.json" 2>/dev/null || return 1
	if [ -n "${FSS4_MOCK_SCOPE_STATE_FILE:-}" ]; then
		if ! fss4_dns_cas_update_ss "${work}/pub.cas" '($b[0]) + {runtime: $x[0].rt} | del(.events)' "${work}/pub.params.json"; then
			fss4_dns_step "publish_dns" "failed"
			fss4_dns_rollback_old_state "${work}" "${load_hash}"
			if [ "${FSS4_DNS_RB_OK}" = "1" ]; then
				FSS4_DNS_ROLLBACK_VERIFIED="true"
				fss4_dns_fail_receipt "${out_dir}" "old_running" "${FSS4_DNS_RB_SV}" "${old_loaded}" "${FSS4_DNS_RB_RUN}" '{"dns":"restored","config":"restored","firewall":"unchanged"}' "restored" "restored" "preview" "SCOPE_STATE_CAS_FAILED" "scopeState"
				return $?
			fi
			fss4_dns_protected "${work}" "SCOPE_STATE_CAS_FAILED" "scopeState" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
			return $?
		fi
	fi

	# Confirm our candidate runtime is still the published runtime on disk before reporting loaded.
	local live_ss_d
	local pub_check_ok=0
	live_ss_d="$(fss4_dns_live_ss_digest)" || live_ss_d=""
	fss4_dns_load_ss "${work}/ss.after_pub.json" || true
	if [ -n "${live_ss_d}" ] && "${FSS4_DNS_JQ}" -e --slurpfile c "${work}/cand.json" --argjson v "${new_saved}" \
		'.runtime.candidateDigest == $c[0].candidateDigest and .runtime.version == $v' "${work}/ss.after_pub.json" >/dev/null 2>&1; then
		pub_check_ok=1
	fi
	if [ "${pub_check_ok}" != "1" ]; then
		fss4_dns_rollback_old_state "${work}" "${load_hash}"
		if [ "${FSS4_DNS_RB_OK}" = "1" ]; then
			FSS4_DNS_ROLLBACK_VERIFIED="true"
			fss4_dns_fail_receipt "${out_dir}" "old_running" "${FSS4_DNS_RB_SV}" "${old_loaded}" "${FSS4_DNS_RB_RUN}" '{"dns":"restored","config":"restored","firewall":"unchanged"}' "restored" "restored" "preview" "SCOPE_STATE_PUBLISH_UNCONFIRMED" "scopeState"
			return $?
		fi
		fss4_dns_protected "${work}" "SCOPE_STATE_PUBLISH_UNCONFIRMED" "scopeState" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	fi

	"${FSS4_DNS_JQ}" -cn --slurpfile rt "${work}/next_rt.json" --slurpfile v "${work}/ver.json" --slurpfile c "${work}/cand.json" '
		{schema:1, kind:"fss4-dns-runtime", dnsPlan:$c[0].dnsPlan, nodeV4Only:$c[0].nodeV4Only, planName:$c[0].planName,
		 version:$rt[0].version, wanEpoch:$rt[0].wanEpoch, bootId:$rt[0].bootId, resourceDigest:$rt[0].resourceDigest,
		 candidateDigest:$rt[0].candidateDigest, directGroups:$rt[0].directGroups, upstreams:$rt[0].upstreams,
		 upstreamsByGroup:$rt[0].upstreamsByGroup, antiInherit:$rt[0].antiInherit, smartdns:$rt[0].smartdns,
		 chinaDnsNg:$rt[0].chinaDnsNg, configRefs:$rt[0].configRefs, businessIPv6:$rt[0].businessIPv6,
		 nodeAvailability:$rt[0].nodeAvailability, ready:$rt[0].ready, cache:$rt[0].cache,
		 publishCount:$rt[0].publishCount, lastEventReport:$rt[0].lastEventReport,
		 verify:{udpReady:$v[0].udpReady, tcpReady:$v[0].tcpReady, queryReady:$v[0].queryReady, aReady:$v[0].aReady, aaaaReady:$v[0].aaaaReady, firewallReady:"unverified", hostReady:"unverified"}}
	' > "${work}/runtime_summary.json" 2>/dev/null || return 1
	if [ -n "${FSS4_TXN_DIR:-}" ] && [ -d "${FSS4_TXN_DIR}" ] && [ ! -L "${FSS4_TXN_DIR}" ]; then
		fss4_txn_atomic_copy_json "${FSS4_TXN_DIR}/dns-runtime.json" "${work}/runtime_summary.json" || {
			fss4_dns_protected "${work}" "RUNTIME_RECORD_FAILED" "runtime" "unavailable" '{"dns":"verified","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
			return $?
		}
	fi
	fss4_dns_step "publish_dns" "ok"

	local fin_ev="${work}/ev_final"
	fss4_txn_load_evidence "${fin_ev}" || {
		fss4_dns_protected "${work}" "FINAL_EVIDENCE_UNAVAILABLE" "load" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	}
	local fin_sv
	local fin_ld
	local fin_run
	fin_sv="$("${FSS4_DNS_JQ}" -r '.savedRevision' "${fin_ev}/evidence.json")"
	fin_ld="$("${FSS4_DNS_JQ}" -r '.loadedRevision | tostring' "${fin_ev}/evidence.json")"
	fin_run="$("${FSS4_DNS_JQ}" -r '.epoch.runEpoch' "${fin_ev}/evidence.json")"
	if [ "${FSS4_STORE_HASH}" != "${load_hash}" ] || [ "${fin_sv}" != "${new_saved}" ] || [ "${fin_ld}" != "${new_saved}" ]; then
		fss4_dns_protected "${work}" "LOADED_STORE_DIGEST_MISMATCH" "load" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' "${new_saved}" "${new_run}"
		return $?
	fi
	FSS4_DNS_CHECKPOINT_STAGE="loaded"
	FSS4_DNS_CHECKPOINT_STORE_HASH="${load_hash}"
	FSS4_DNS_CHECKPOINT_SS_DIGEST="${live_ss_d}"
	fss4_dns_step "readback_loaded" "readback"
	fss4_dns_fail_receipt "${out_dir}" "loaded" "${fin_sv}" "${fin_ld}" "${fin_run}" '{"dns":"verified","config":"verified","firewall":"unchanged"}' "unchanged" "not_required" "none" "" ""
}

fss4_dns_exec() (
	umask 077
	local out_dir="$6"
	local work="${out_dir}/work"
	local inner_rc
	FSS4_DNS_OUT="${out_dir}"; FSS4_DNS_WORK="${work}"
	mkdir -p "${out_dir}" 2>/dev/null || return 1
	chmod 700 "${out_dir}" 2>/dev/null || true
	printf '[]\n' > "${out_dir}/stages.json"
	chmod 600 "${out_dir}/stages.json" 2>/dev/null || true
	fss4_dns_pick_tools || return 1
	fss4_dns_exec_inner "$@"
	inner_rc=$?
	if [ ! -f "${out_dir}/receipt.json" ]; then
		fss4_dns_write_exec_evidence "false" >/dev/null 2>&1 || true
		return "${inner_rc}"
	fi
	local r_state
	r_state="$("${FSS4_DNS_JQ}" -r '.state // ""' "${out_dir}/receipt.json" 2>/dev/null)"
	if [ "${r_state}" = "loaded" ]; then
		fss4_dns_write_exec_evidence "true" || true
		if ! fss4_dns_check_exec_evidence loaded; then
			fss4_dns_protected "${work}" "EVIDENCE_SELF_CHECK_FAILED" "evidence" "unavailable" '{"dns":"unknown","config":"unknown","firewall":"unchanged"}' 0 0 || true
			fss4_dns_write_exec_evidence "false" || true
		fi
	else
		fss4_dns_write_exec_evidence "false" || true
	fi
	# Final receipt (in case evidence self-check replaced loaded) must still validate.
	if [ -f "${out_dir}/receipt.json" ] && [ -f "${out_dir}/stages.json" ]; then
		return 0
	fi
	return "${inner_rc}"
)

fss4_dns_node_lookup() {
	local in_file="$1"
	fss4_dns_pick_tools || return 1
	"${FSS4_DNS_JQ}" -cn --slurpfile in "${in_file}" "${FSS4_DNS_JQ_NODELOOKUP}" 2>/dev/null
}

fss4_dns_event_reduce() {
	local st_file="$1"
	local ev_file="$2"
	local ctx_file="$3"
	fss4_dns_pick_tools || return 1
	"${FSS4_DNS_JQ}" -cn --slurpfile st "${st_file}" --slurpfile ev "${ev_file}" --slurpfile ctx "${ctx_file}" "${FSS4_DNS_JQ_EVENT}" 2>/dev/null
}

fss4_dns_cli() {
	umask 077
	fss4_dns_pick_tools || return 1
	case "${1:-}" in
	register)
		fss4_dns_register "${2:-${FSS4_DNS_SCOPE}}" || { printf '{"ok":false,"code":"SCOPE_DENIED"}\n'; return 1; }
		printf '{"ok":true}\n'
		return 0
		;;
	preview)
		local w
		local rc
		w="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-dns-cli")" || return 1
		chmod 600 "${w}" 2>/dev/null || true
		cat > "${w}" 2>/dev/null || { rm -f "${w}"; return 1; }
		fss4_dns_preview "${w}"; rc=$?
		rm -f "${w}" 2>/dev/null || true
		return "${rc}"
		;;
	compile)
		local w
		local out
		local rc
		w="$(fss4_mktemp_dir "fss4-dns-cl")" || return 1
		chmod 700 "${w}" 2>/dev/null || true
		out="${w}/out.json"
		if [ -n "${2:-}" ] && [ -n "${3:-}" ] && [ -n "${4:-}" ]; then
			fss4_dns_compile "${2}" "${3}" "${4}" "${out}"; rc=$?
		else
			cat > "${w}/in.raw" 2>/dev/null || return 1
			"${FSS4_DNS_JQ}" -c '.store // {}' "${w}/in.raw" > "${w}/st.json" || return 1
			"${FSS4_DNS_JQ}" -c '.scopeState // {}' "${w}/in.raw" > "${w}/ss.json" || return 1
			"${FSS4_DNS_JQ}" -c '.req // {changes:[], epoch:(.store.epoch // {})}' "${w}/in.raw" > "${w}/rq.json" || return 1
			fss4_dns_compile "${w}/st.json" "${w}/ss.json" "${w}/rq.json" "${out}"; rc=$?
		fi
		if [ "${rc}" -eq 0 ] && [ -f "${out}" ]; then cat "${out}"; fi
		rm -rf "${w}" 2>/dev/null || true
		return "${rc}"
		;;
	event)
		local w
		local rc
		w="$(fss4_mktemp_dir "fss4-dns-ev")" || return 1
		chmod 700 "${w}" 2>/dev/null || true
		cat > "${w}/in.raw" 2>/dev/null || return 1
		"${FSS4_DNS_JQ}" -c '.state // {}' "${w}/in.raw" > "${w}/st.json" || return 1
		"${FSS4_DNS_JQ}" -c 'if (.events | type) == "array" then .events elif (.event | type) == "object" then [.event] else [] end' "${w}/in.raw" > "${w}/ev.json" || return 1
		"${FSS4_DNS_JQ}" -c '.context // .ctx // {}' "${w}/in.raw" > "${w}/ctx.json" || return 1
		fss4_dns_event_reduce "${w}/st.json" "${w}/ev.json" "${w}/ctx.json" > "${w}/out.json"; rc=$?
		if [ "${rc}" -eq 0 ] && [ -s "${w}/out.json" ]; then cat "${w}/out.json"; printf '\n'; fi
		rm -rf "${w}" 2>/dev/null || true
		return "${rc}"
		;;
	node-lookup)
		local w
		local rc
		w="$(fss4_mktemp_file "${TMPDIR:-/tmp}" "fss4-dns-nl")" || return 1
		chmod 600 "${w}" 2>/dev/null || true
		cat > "${w}" 2>/dev/null || return 1
		fss4_dns_node_lookup "${w}" > "${w}.out"; rc=$?
		[ "${rc}" -eq 0 ] && [ -s "${w}.out" ] && { cat "${w}.out"; printf '\n'; }
		rm -f "${w}" "${w}.out" 2>/dev/null || true
		return "${rc}"
		;;
	*)
		return 1
		;;
	esac
}

if [ "${0##*/}" = "ss_fss4_dns.sh" ]; then
	fss4_dns_cli "${1:-}" "${2:-}" "${3:-}" "${4:-}"
	exit $?
fi
