#!/bin/sh
# #103 bridge-only sampler. One representative name per preset, never a
# browser supplied hostname. No tool installation or cache maintenance.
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

fss4_dig_sample() (
	group="$1"
	family="$2"
	case "$group" in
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
	[ -x "$tool" ] && [ ! -L "$tool" ] || exit 1
	before="$(fss4_dig_binding)" && [ -n "$before" ] || exit 1
	rc=0
	# Absolute name, local resolver, no search suffix, .digrc or fallback TCP.
	answer="$(printf '%s. %s\n' "$name" "$family" |
		LC_ALL=C timeout 4 "$tool" -r @127.0.0.1 -p 53 +noall +comments +answer +stats \
			+time=2 +tries=1 +ignore +nosearch -f - 2>&1)" || rc=$?
	[ "$before" = "$(fss4_dig_binding)" ] || exit 1
	summary="$(printf '%s\n' "$answer" | awk -v type="$family" -v rc="$rc" '
		/^;; ->>HEADER<<-/ {
			headers++
			for (i=1;i<NF;i++) if ($i=="status:") { status=$(i+1); sub(/,$/,"",status) }
		}
		/^;; flags:/ && /[ ;]tc[ ;]/ { truncated=1 }
		/^;; Query time: [0-9]+ msec/ && $4<=10000 { ms=$4+0; timed=1 }
		/connection refused/ { refused=1 }
		/timed out/ { timeout=1 }
		$3=="IN" && $4==type && NF==5 && $2 ~ /^[0-9]+$/ { count++ }
		END {
			result="failed"
			if (refused) result="refused"
			else if (timeout || rc==124 || rc==143) result="timeout"
			else if (rc==0 && headers==1 && !truncated) {
				if (status=="REFUSED") result="refused"
				if (status=="NXDOMAIN") result="nxdomain"
				if (status=="NOERROR") result=(count>0 ? "ok" : "empty")
			}
			print result, (result=="ok" ? count : 0), (timed ? ms : "null")
		}')" || exit 1
	set -- $summary
	[ "$#" = 3 ] || exit 1
	printf '%s\n' "$before" | "$FSS4_BR_JQ" -c --arg group "$group" --arg type "$family" \
		--arg result "$1" --argjson count "$2" --argjson elapsed "$3" --argjson now "$(date +%s)" '
		{schema:1,kind:"dns-sample",group:$group,type:$type,plan:.loadedDns,loadedRevision,
		 sampledAt:$now,result:$result,count:$count,elapsedMs:$elapsed,upstream:null,writes:0}'
) 2>/dev/null
