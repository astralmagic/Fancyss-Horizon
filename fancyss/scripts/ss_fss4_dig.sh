#!/bin/sh
# #103 fixed HTTP presets and authenticated WS samples. No tool installation or cache maintenance.
fss4_dig_binding() (
	fss4_br_read_live_state "$FSS4_BR_WORK/dig-live.json" || exit 1
	"$FSS4_BR_JQ" -ce '
		.runtimeEvidence as $r |
		select(.serviceEnabled==true and .guardState=="unchanged" and .externalDrift==false and
			(.loadedDns=="1" or .loadedDns=="2") and (.loadedRevision|type)=="number" and
			.loadedRevision<=.savedRevision and $r.kind=="fss4-real-dns-runtime" and $r.schema==1 and
			$r.source=="real_dns_executor" and $r.verified==true and $r.dnsPlan==.loadedDns and
			$r.loadedRevision==.loadedRevision and $r.bootId==.bootId and $r.wanEpoch==.wanEpoch and
			$r.runEpoch==.runEpoch and $r.udpVerified==true and $r.tcpVerified==true and $r.queryVerified==true and
			$r.udp=="verified" and $r.tcp=="verified" and $r.query=="verified") |
		{epoch,loadedDns,loadedRevision,id:$r.lastRequestId}' "$FSS4_BR_WORK/dig-live.json"
)

# If query logging is already enabled, examine only the bounded append
# during this sample. Never enable logging. Require dnsmasq extra query ID
# plus loopback source and port. Multiple matches remain unattributed.
fss4_dig_log_cursor() {
	local uid
	uid="$(awk '$1=="Uid:" && $3~/^[0-9]+$/{print $3; exit}' /proc/$$/status)" && [ -n "$uid" ] || return 1
	[ -f "$1" ] && [ ! -L "$1" ] && [ "$(readlink -f "$1")" = "$1" ] &&
		[ "$(stat -c %u "$1")" = "$uid" ] && stat -c '%i:%s' "$1"
}
fss4_dig_trace() (
	[ -n "$cursor" ] || exit 1
	end="$(fss4_dig_log_cursor "$log")" || exit 1
	[ "${cursor%:*}" = "${end%:*}" ] || exit 1
	size=$(( ${end#*:} - ${cursor#*:} ))
	[ "$size" -gt 0 ] && [ "$size" -le 65536 ] || exit 1
	{ printf '%s\n' "$name"; tail -c "$size" "$log"; } | awk -v family="$family" '
		NR==1 { name=$0; next }
		{
			for (i=1;i<=NF-4;i++) {
				if ($i !~ /^[0-9]+$/ || $(i+1) !~ /^127\.0\.0\.1\/[0-9]+$/ || tolower($(i+3))!=name) continue
				id=$i "/" $(i+1); op=$(i+2)
				if (op=="query[" family "]" && $(i+4)=="from" && $(i+5)=="127.0.0.1") {
					matches++; key=id
				} else if (key==id && op=="forwarded" && $(i+4)=="to" && $(i+5) ~ /^[0-9a-fA-F:.]+(#[0-9]+)?$/) {
					result=($(i+5) ~ /^(127\.0\.0\.1|::1)(#[0-9]+)?$/ ? "loopback" : "external"); actions++
				} else if (key==id && op=="cached" && $(i+4)=="is" && result!="cache") {
					result="cache"; actions++
				}
			}
		}
		END { if (matches!=1 || actions!=1) exit 1; print result }
	' || exit 1
	[ "$end" = "$(fss4_dig_log_cursor "$log")" ]
)

# Only the authenticated RPC supplies this private file. Neither the name
# nor the caller's optional fields can reach command arguments.
fss4_dig_custom() (
	input="$FSS4_BR_WORK/env.raw"
	"$FSS4_BR_JQ" -e '
		keys==["data","kind","method","v"] and .v==1 and .method=="dns.sample" and .kind=="request" and
		(.data | keys==["domain","epoch","requestId","type"] and (.type=="A" or .type=="AAAA") and
		(.requestId|type=="string" and test("^D[0-9]{1,18}\\z")) and
		(.domain|type=="string" and length<=253 and test("^[a-z0-9.-]+\\z") and
		 (split(".") | length>1 and (.[-1]|test("[a-z]")) and
		 all(length<=63 and test("^[a-z0-9]([a-z0-9-]*[a-z0-9])?\\z")))))' "$input" >/dev/null || exit 1
	family="$("$FSS4_BR_JQ" -r .data.type "$input")" || exit 1
	fss4_dig_sample custom "$family" "$input" > "$FSS4_BR_WORK/custom.out" || exit 1
	"$FSS4_BR_JQ" -ce --slurpfile request "$input" '
		{v:1,kind:"response",method:"dns.sample",data:(. + {requestId:$request[0].data.requestId})}' "$FSS4_BR_WORK/custom.out"
) 2>/dev/null

# BusyBox 1.25 requires -t. Select the syntax before the query, never retry it.
fss4_dig_timeout() {
	case "$(timeout --help 2>&1 || :)" in
		*'[-t SECS]'*) timeout -t 4 "$@" ;;
		*) timeout 4 "$@" ;;
	esac
}

fss4_dig_sample() (
	group="$1"
	family="$2"
	case "$group" in
		custom)
			[ "$#" = 3 ] && [ "$3" = "$FSS4_BR_WORK/env.raw" ] || exit 1
			name="$("$FSS4_BR_JQ" -er .data.domain "$3")" || exit 1 ;;
		cdn) name=www.qq.com ;;
		apple-cn) name=www.apple.com.cn ;;
		google-cn) name=www.google.cn ;;
		gfwlist) name=www.google.com ;;
		chnlist) name=www.baidu.com ;;
		*) exit 1 ;;
	esac
	case "$family" in A|AAAA) ;; *) exit 1 ;; esac
	root="$(fss4_rt_root)" || exit 1
	tool="$root/koolshare/bin/dig"
	native=0
	if [ ! -e "$tool" ] && [ ! -L "$tool" ]; then
		tool="$root/koolshare/bin/fss-dns-filter"
		native=1
	fi
	[ -x "$tool" ] && [ ! -L "$tool" ] || exit 1
	before="$(fss4_dig_binding)" && [ -n "$before" ] || exit 1
	if [ "$group" = custom ]; then
		printf '%s\n' "$before" | "$FSS4_BR_JQ" -e --slurpfile request "$3" '.epoch==$request[0].data.epoch' >/dev/null || exit 1
	fi
	log="$root/tmp/dnsmasq.log"
	cursor="$(fss4_dig_log_cursor "$log")" || cursor=
	if [ "$native" = 1 ]; then
		summary="$(printf '%s. %s\n' "$name" "$family" | fss4_dig_timeout "$tool" -sample 2>/dev/null)" || exit 1
		printf '%s\n' "$summary" | grep -Eq '^(ok|empty|failed|nxdomain|refused|timeout) [0-9]+ ([0-9]+|null) ([0-9]+|null)$' || exit 1
	else
		rc=0
		# Absolute name, local resolver, no search suffix, .digrc or fallback TCP.
		answer="$(printf '%s. %s\n' "$name" "$family" |
			LC_ALL=C fss4_dig_timeout "$tool" -r @127.0.0.1 -p 53 +noall +comments +answer +stats \
				+time=2 +tries=1 +ignore +nosearch -f - 2>&1)" || rc=$?
		# Feed the private name on stdin, not through awk -v (visible in ps).
		summary="$(printf '%s\n' "$name." "$answer" | awk -v type="$family" -v rc="$rc" '
			NR==1 { owner=tolower($0); next }
			/^;; ->>HEADER<<-/ {
				headers++
				for (i=1;i<NF;i++) if ($i=="status:") { status=$(i+1); sub(/,$/,"",status) }
			}
			/^;; flags:/ && /[ ;]tc[ ;]/ { truncated=1 }
			/^;; Query time: [0-9]+ msec/ && $4<=10000 { ms=$4+0; timed=1 }
			/connection refused/ { refused=1 }
			/timed out/ { timeout=1 }
			$3=="IN" && ($4=="CNAME" || $4==type) {
				key=tolower($1)
				if (NF!=5 || $2 !~ /^[0-9]+$/ || key !~ /[.]$/) bad=1
				else if ($4=="CNAME") {
					if (key in alias || $5 !~ /[.]$/) bad=1
					alias[key]=tolower($5); links++
				} else {
					addresses[key]++; total++
				}
			}
			END {
				# Answer order is not guaranteed. Reject ambiguous chains and
				# unrelated records rather than attributing them to the query.
				while (owner in alias) {
					if (seen[owner]++ || hops>=16 || addresses[owner]) { bad=1; break }
					owner=alias[owner]; hops++
				}
				count=addresses[owner]+0
				if (total+0!=count || count>4096 || links+0!=hops+0) bad=1
				result="failed"
				if (refused) result="refused"
				else if (timeout || rc==124 || rc==143) result="timeout"
				else if (rc==0 && headers==1 && !truncated) {
					if (status=="REFUSED") result="refused"
					if (status=="NXDOMAIN") result="nxdomain"
					if (status=="NOERROR" && !bad) result=(count>0 ? "ok" : "empty")
				}
				print result, (result=="ok" ? count : 0), (timed ? ms : "null"), (result=="ok" || result=="empty" ? hops+0 : "null")
			}')" || exit 1
	fi
	trace="$(fss4_dig_trace)" || trace=
	[ "$before" = "$(fss4_dig_binding)" ] || exit 1
	set -f
	set -- $summary
	[ "$#" = 4 ] || exit 1
	printf '%s\n' "$before" | "$FSS4_BR_JQ" -c --arg trace "$trace" --arg group "$group" --arg type "$family" \
		--arg result "$1" --argjson count "$2" --argjson elapsed "$3" --argjson aliases "$4" --argjson now "$(date +%s)" '
		{schema:1,kind:"dns-sample",group:$group,type:$type,plan:.loadedDns,loadedRevision,
		 sampledAt:$now,result:$result,aliases:$aliases,count:$count,elapsedMs:$elapsed,upstream:(if $trace=="" then null else $trace end),writes:0}'
) 2>/dev/null
