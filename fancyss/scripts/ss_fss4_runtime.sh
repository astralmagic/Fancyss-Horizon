#!/bin/sh
# #85 internal read-only observations, sourced by the bridge. Never source
# ss_base or the reload script here. They also perform initialization.
fss4_rt_root() {
	case "${FSS4_TEST_MODE:-0}:${FSS4_TEST_ROOT:-}" in
		1:/tmp/*) printf '%s' "$FSS4_TEST_ROOT" ;;
		1:*) return 1 ;;
		*) printf '' ;;
	esac
}

# Require the same identified Xray process to own BOTH loopback listeners.
# Refuse wildcard / competing listeners and recycled PIDs. Return a private
# identity token only to the caller, never include it in the response.
fss4_rt_owner() (
	root="$(fss4_rt_root)" || exit 1
	proc="$root/proc"
	ports="$(awk '
		$4=="0A" && $2 ~ /:(2765|5BA0)$/ {
			if ($2 !~ /^0100007F:/ || $10 !~ /^[1-9][0-9]*$/) bad=1
			if ($2 ~ /:2765$/) { api=$10; a++ } else { socks=$10; s++ }
		}
		END { if (bad || a!=1 || s!=1 || api==socks) exit 1; print api, socks }
	' "$proc/net/tcp" "$proc/net/tcp6")" || exit 1
	for comm in "$proc"/[0-9]*/comm; do
		[ -r "$comm" ] && IFS= read -r name < "$comm" && [ "$name" = xray ] || continue
		dir="${comm%/*}"
		exe="$(readlink "$dir/exe")" || continue
		case "$exe" in /data/xray|/koolshare/bin/xray|/jffs/.koolshare/bin/xray) ;; *) continue ;; esac
		start="$(awk '$2=="(xray)" && $22 ~ /^[0-9]+$/ {print $22}' "$dir/stat")" || continue
		[ -n "$start" ] || continue
		# Enumerate descriptors in a single process, no per-socket fork.
		if ls -l "$dir/fd/" | awk -v a="socket:[${ports% *}]" -v b="socket:[${ports#* }]" '
			$NF==a { api=1 } $NF==b { socks=1 } END { exit !(api && socks) }
		'; then
			printf '%s\n' "$dir $start $ports"
			exit 0
		fi
	done
	exit 1
)

# A plain single-node service has no routing API. Prove the SOCKS and
# transparent listeners independently and bind every socket to its actual
# executable, process generation and (for Xray) the same PID. ipt2socks can
# open both wildcard families and rss-redir can have multiple workers.
fss4_rt_plain_owner() (
	proc="$root/proc"
	ports="$(awk '
		$4=="0A" && $2 ~ /:(2765|5BA0|0D05)$/ {
			if ($10 !~ /^[1-9][0-9]*$/ || $2 ~ /:2765$/) bad=1
			else if ($2 ~ /:5BA0$/) {
				if ($2!="0100007F:5BA0") bad=1
				s++; socks=$10
			} else {
				if ($2 !~ /^0+:0D05$/) bad=1
				t++; redir=redir " " $10
			}
		}
		END { if (bad || s!=1 || !t || t>32) exit 1; print socks redir }
	' "$proc/net/tcp" "$proc/net/tcp6")" || exit 1
	socks="${ports%% *}"
	pending=" $ports "; xdir=""
	for comm in "$proc"/[0-9]*/comm; do
		[ -r "$comm" ] && IFS= read -r name < "$comm" || continue
		case "$name" in "$1"|"$2") ;; *) continue ;; esac
		dir="${comm%/*}"
		exe="$(readlink "$dir/exe")" || continue
		case "$exe" in "/data/$name"|"/koolshare/bin/$name"|"/jffs/.koolshare/bin/$name") ;; *) continue ;; esac
		start="$(awk -v n="($name)" '$2==n && $3!="Z" && $22 ~ /^[0-9]+$/ {print $22}' "$dir/stat")"
		[ -n "$start" ] || continue
		hits="$(ls -l "$dir/fd/" | awk -v ports="$ports" '
			BEGIN { n=split(ports,p); for (i=1;i<=n;i++) hit["socket:[" p[i] "]"]=p[i] }
			$NF in hit { print hit[$NF] }')" || exit 1
		for inode in $hits; do
			if [ "$inode" = "$socks" ]; then
				[ "$name" = "$1" ] || exit 1
				if [ "$name" = anytls-zig ]; then
					tr '\000' '\n' < "$dir/cmdline" | awk '
						prev=="-server" { print }
						{prev=$0}' | "$jq" -Rse --argjson n "$node" '.==$n.endpoint+"\n"' >/dev/null || exit 1
				fi
			else
				[ "$name" = "$2" ] || exit 1
			fi
			if [ "$name" = xray ]; then
				[ -z "$xdir" ] || [ "$xdir" = "$dir" ] || exit 1
				xdir="$dir"
			fi
			case "$pending" in
			*" $inode "*) token=" $inode "; pending="${pending%"$token"*} ${pending#*"$token"}" ;;
			esac
			printf '%s %s %s\n' "$dir" "$start" "$inode"
		done
	done
	[ "$pending" = " " ]
)

# Select the active node independently from a pending workspace action or
# speed-test target. Discard credentials before checking generated endpoints.
fss4_rt_single_node() {
	(
	case "$(rt_value fss_data_schema)" in
	2)
		id="$(rt_value fss_node_current)" || exit 1
		case "$id" in ""|0*|*[!0-9]*) exit 1 ;; esac
		raw="$(rt_value "fss_node_$id")" || exit 1
		printf '%s' "$raw" | "$jq" -Rce --arg id "$id" '
			@base64d|fromjson|select((._schema|tostring)=="2" and (._id|tostring)==$id)' || exit 1 ;;
	1|"")
		id="$(rt_value ssconf_basic_node)" || exit 1
		case "$id" in ""|0*|*[!0-9]*) exit 1 ;; esac
		kind="$(rt_value "ssconf_basic_type_$id")" || exit 1
		case "$kind" in
		6) prefix=naive_ ;; 8) prefix=hy2_ ;; 9) prefix=anytls_ ;; *) prefix="" ;;
		esac
		if [ "$kind" = 7 ]; then
			rt_value "ssconf_basic_tuic_json_$id" | "$jq" -Rce --arg id "$id" '{_id:$id,type:"7",tuic_json:(@base64d)}'
		else
			l3=""
			if [ "$kind" = 10 ]; then l3="$(rt_value "ssconf_basic_l3_proto_$id")" || exit 1; fi
			"$jq" -cn --arg id "$id" --arg type "$kind" --arg host "$(rt_value "ssconf_basic_${prefix}server_$id")" \
				--arg port "$(rt_value "ssconf_basic_${prefix}port_$id")" --arg l3 "$l3" \
				'{_id:$id,type:$type,server:$host,port:$port,l3_proto:$l3}'
		fi ;;
	*) exit 1 ;;
	esac
	) | "$jq" -ce '
	# Mirror ss_node_common: only pre-raw subscription records encode
	# this field. A schema 1 record has already been decoded above.
	def tuic:
		.tuic_json as $value |
		(if ._source=="subscribe" and ._b64_mode!="raw"
		 then try ($value|@base64d) catch $value else $value end)
		| try fromjson catch empty;
	(.type|tostring) as $t |
	(if $t=="6" then [.naive_server // .server,.naive_port // .port]
	 elif $t=="9" then [.anytls_server // .server,
		(.anytls_port // .port // "" | if .=="" then "443" else . end)]
	 elif $t=="8" then [.hy2_server // .server,.hy2_port // .port]
	 elif $t=="7" then [tuic.relay.server,""]
	 else [.server,.port] end) as [$host,$port] |
	select(($host|type=="string" and length>0 and (test("[[:cntrl:]]")|not))) |
	(if $t=="10" then select((.l3_proto|IN("wireguard","masque")) and
		($port|tostring|test("^[1-9][0-9]{0,4}\\z") and tonumber<=65535)) | {l3:.l3_proto} else {} end) +
	{id:(._id|tostring),type:$t,host:$host,port:($port|tostring),
	 endpoint:(if $t=="7" then $host else
		(if ($host|contains(":")) and ($host|startswith("[")|not) then "["+$host+"]" else $host end)
		+":"+($port|tostring) end)}'
}

# Internal only. The first field is a generation digest, the second is a
# deterministic configuration digest for rollback. Neither contains secrets.
fss4_rt_single() (
	node="$(fss4_rt_single_node)" && [ -n "$node" ] || exit 1
	kind="$(printf '%s' "$node" | "$jq" -er .type)" || exit 1
	cfg=""; hot=0
	case "$kind" in
	0|3|4|5|8|10)
		core=xray; relay=xray; cfg="$root/koolshare/ss/xray.json"
		hot="$(rt_value ss_basic_xray_node_hot_switch)" || exit 1
		case "$hot" in 1) ;; ""|0) hot=0 ;; *) exit 1 ;; esac ;;
	1) core=rss-local; relay=rss-redir; cfg="$root/koolshare/ss/ssr.json" ;;
	6) core=naive; relay=ipt2socks; cfg="$root/tmp/naive.json" ;;
	7) core=tuic-client; relay=ipt2socks; cfg="$root/koolshare/ss/tuic.json" ;;
	9) core=anytls-zig; relay=ipt2socks ;;
	*) exit 1 ;;
	esac
	if [ "$hot" = 1 ]; then
		live="$(fss4_rt_owner)" || exit 1
	else
		live="$(fss4_rt_plain_owner "$core" "$relay")" || exit 1
	fi
	[ -n "$live" ] || exit 1
	digest=""
	if [ -n "$cfg" ]; then
		[ -f "$cfg" ] && [ ! -L "$cfg" ] && [ "$(wc -c < "$cfg")" -le 4194304 ] || exit 1
		digest="$(rt_sha < "$cfg")" && [ -n "$digest" ] || exit 1
		"$jq" -es --argjson n "$node" --arg hot "$hot" '
			select(length==1)|.[0] |
			if $n.type=="1" then .local_port==3333 and .server==$n.host and (.server_port|tostring)==$n.port
			elif $n.type=="6" then .listen=="socks://127.0.0.1:23456" and (.proxy|endswith("@"+$n.endpoint))
			elif $n.type=="7" then .local.server=="127.0.0.1:23456" and .relay.server==$n.endpoint
			else
				.outbounds[0] as $ob |
				($ob.settings.vnext[0] // $ob.settings.servers[0] // $ob.settings) as $ep |
				(if $n.type=="10" then
					$ob.protocol==$n.l3 and
					(if $n.l3=="wireguard" then
						($ob.settings.peers|type=="array" and length==1 and .[0].endpoint==$n.endpoint)
					 else $ob.settings.address==$n.host and ($ob.settings.port|tostring)==$n.port end)
				 elif $n.type=="8" then $ep.address==$n.host and $ob.protocol=="hysteria" and
					($ep.port|tostring)==($n.port|split(",")[0]|split("-")[0])
				 else $ep.address==$n.host and ($ep.port|tostring)==$n.port and
					({"0":["shadowsocks"],"3":["vmess"],"4":["vless","vmess"],"5":["trojan"]}[$n.type]|index($ob.protocol)!=null) end) and
				any(.inbounds[]; .port==23456 and .protocol=="socks" and .listen=="127.0.0.1") and
				any(.inbounds[]; .port==3333 and .protocol=="dokodemo-door") and
				(if $hot=="1" then
					("proxy"+$n.id) as $tag |
					any(.inbounds[]; .port==10085 and .tag=="api-in" and .listen=="127.0.0.1") and
					$ob.tag==$tag and ([.outbounds[]|select(.tag==$tag)]|length==1) and
					([.routing.rules[]|select(.ruleTag=="fss_default")|.outboundTag]==[$tag])
				 else (($ob.tag // "")|IN("","proxy")) and
					(all(.inbounds[]; .port!=10085 and .tag!="api-in")) and
					(all(.routing.rules[]?; .ruleTag!="fss_default")) end)
			end' "$cfg" >/dev/null || exit 1
	fi
	if [ "$hot" = 1 ]; then
		fss4_rt_compare "$jq" | "$jq" -e '.order=="matched"' >/dev/null && [ "$live" = "$(fss4_rt_owner)" ] || exit 1
	else
		after="$(fss4_rt_plain_owner "$core" "$relay")" && [ "$live" = "$after" ] || exit 1
	fi
	[ -z "$cfg" ] || [ "$digest" = "$(rt_sha < "$cfg")" ] || exit 1
	owner="$(rt_hash "$live")" && routes="$(rt_hash "$node $digest")" || exit 1
	printf '%s %s\n' "$owner" "$routes"
)

# Use the same ordered rule_tag/tag projection as hot_routes_match_runtime.
# The API cannot verify match conditions, endpoint identities or LAN access.
fss4_rt_bounded() {
	# Some firmware images expose only the old BusyBox timeout -t form.
	if timeout 2 /bin/sh -c ':' >/dev/null 2>&1; then
		timeout 2 "$@"
	elif busybox timeout 2 /bin/sh -c ':' >/dev/null 2>&1; then
		busybox timeout 2 "$@"
	else
		busybox timeout -t 2 "$@"
	fi
}
fss4_rt_compare() (
	root="$(fss4_rt_root)" || exit 1
	config="$root/koolshare/ss/xray.json"
	[ -f "$config" ] && [ ! -L "$config" ] && [ "$(wc -c < "$config")" -le 4194304 ] || exit 1
	tool="$root/koolshare/bin/xapi-tool"
	[ -x "$tool" ] || exit 1
	raw="$(fss4_rt_bounded "$tool" routing-list-rule --server 127.0.0.1:10085)" || exit 1
	[ "${#raw}" -le 524288 ] || exit 1
	printf '%s\n' "$raw" | "$1" -ces --slurpfile config "$config" '
		if length!=1 or ($config|length)!=1 then error("count") else .[0] end |
		.rules as $live | $config[0].routing.rules as $disk |
		if ([$live,$disk] | all(type=="array" and length>0 and length<=8192)) and
			($live | all(type=="object" and (.rule_tag|type)=="string" and (.tag|type)=="string" and .tag!="")) and
			($disk | all(type=="object" and ((.ruleTag // "")|type)=="string" and (.outboundTag|type)=="string" and .outboundTag!=""))
		then {
			order:(if ($disk|map({rule_tag:(.ruleTag // ""),tag:.outboundTag}))==$live then "matched" else "different" end),
			rules:($live|length),outbounds:($live|map(.tag)|unique|length)
		} else error("shape") end'
)

# Ask Xray for cumulative counters without resetting them. Only count
# distinct proxy tags in the live, ordered projection. Never emit a tag.
fss4_rt_traffic() (
	jq_bin="$1"; config="$2"; root="$(fss4_rt_root)" || exit 1
	raw="$(fss4_rt_bounded "$root/koolshare/bin/xapi-tool" stats-query --server 127.0.0.1:10085 --pattern 'outbound>>>')" || exit 1
	[ "${#raw}" -le 524288 ] || exit 1
	printf '%s\n' "$raw" | "$jq_bin" -ces --slurpfile config "$config" '
		def uint: type=="number" and .>=0 and floor==. and .<=9007199254740991;
		select(length==1 and ($config|length)==1) | .[0] |
		# Native xapi-tool returns summary + stats without wrapper flags.
		# Never use its grand total: it includes unrelated/direct tags.
		select((.stats|type)=="object" and
			(if has("ok") or has("enabled") then .ok==1 and .enabled==1 else .summary.traffic_ready==1 end) and
			(if (.summary|type)=="object" and (.summary|has("traffic_ready")) then .summary.traffic_ready==1 else true end)) |
		.stats as $stats |
		[$config[0].routing.rules[].outboundTag | select(test("^proxy([0-9]+(_d[0-9]+)?)?\\z"))] |
		group_by(.) as $groups | [$groups[] | $stats[.[0]]] |
		select(length>0 and all((.uplink|uint) and (.downlink|uint))) |
		{targets:length,shared:([$groups[]|select(length>1)]|length),
			upload:(map(.uplink)|add),download:(map(.downlink)|add)} |
		select((.upload|uint) and (.download|uint))'
)

# Read only the verified owner's metrics, not the first process named xray.
fss4_rt_metrics() (
	root="$(fss4_rt_root)" || exit 1
	dir="$1"; start="$2"
	hz="$(getconf CLK_TCK 2>/dev/null)" || {
		case "$(uname -m)" in armv*|aarch64) hz=100 ;; *) exit 1 ;; esac
	}
	awk -v start="$start" -v hz="$hz" '
		NR==1 && $1 ~ /^[0-9]+([.][0-9]+)?$/ { up=$1; clock=1 }
		$1=="VmRSS:" && $2 ~ /^[0-9]+$/ && $3=="kB" { rss=$2; count++ }
		END {
			if (!clock || count!=1 || hz !~ /^[1-9][0-9]*$/ || start !~ /^[0-9]+$/ || up<start/hz) exit 1
			printf "{\"uptime\":%.0f,\"rssKiB\":%.0f}", int(up-start/hz), rss
		}' "$root/proc/uptime" "$dir/status"
)

fss4_rt_samples() (
	jq_bin="$1"; work="${2:-}"
	[ -n "$work" ] && [ -d "$work" ] || exit 1
	info="$(fss4_status_capture "$work/observed")" || exit 1
	set -- $info
	src="$1"; at="$2"; max_age="${3:-0}"
	"$jq_bin" -ces --arg source "$src" --argjson at "$at" --argjson maxAge "$max_age" '
		def result($key):
			[.results[] | objects | select(.name==$key)] |
			if length!=1 then "unknown"
			elif .[0].ok==true and (.[0].status_code==200 or .[0].status_code==204)
				and (.[0].elapsed_ms|type)=="number" and .[0].elapsed_ms>=0 then "ok"
			elif .[0].ok==false and (.[0].status_code|type)=="number" then "failed"
			else "unknown" end;
		select(length==1 and (.[0].results|type)=="array") | .[0] |
		{source:$source,at:$at,china:result("china"),foreign4:result("foreign4"),foreign6:result("foreign6")} +
		(if $maxAge > 10 then {maxAge:$maxAge} else {} end)' "$work/observed"
)

fss4_runtime_read() (
	jq_bin="$1"
	owner=null; traffic=null; samples=null; metrics=null
	detail='{"order":"unknown","rules":null,"outbounds":null}'
	if before="$(fss4_rt_owner)" && [ -n "$before" ]; then
		root="$(fss4_rt_root)" || exit 1
		config="$root/koolshare/ss/xray.json"
		digest=
		if [ -f "$config" ] && [ ! -L "$config" ]; then digest="$(sha256sum < "$config")" || digest=; fi
		readback="$(fss4_rt_compare "$jq_bin")" || readback="$detail"
		if [ -n "$digest" ] && printf '%s' "$readback" | "$jq_bin" -e '.order=="matched"' >/dev/null; then
			traffic="$(fss4_rt_traffic "$jq_bin" "$config")" || traffic=null
			if [ "$readback" != "$(fss4_rt_compare "$jq_bin")" ] ||
				[ "$digest" != "$(sha256sum < "$config")" ]; then
				readback="$detail"; traffic=null
			fi
		fi
		samples="$(fss4_rt_samples "$jq_bin" "${2:-}")" || samples=null
		# Only internal, whitespace-free values from fss4_rt_owner.
		set -- $before
		if [ "$#" = 4 ]; then metrics="$(fss4_rt_metrics "$1" "$2")" || metrics=null; fi
		if after="$(fss4_rt_owner)" && [ "$before" = "$after" ]; then
			owner=true
			detail="$readback"
		else
			traffic=null; samples=null; metrics=null
		fi
	fi
	"$jq_bin" -cn --argjson owner "$owner" --argjson detail "$detail" --argjson now "$(date +%s)" \
		--argjson metrics "$metrics" --argjson traffic "$traffic" --argjson samples "$samples" '
		$detail + {schema:1,kind:"xray-observation",sampledAt:$now,listenerOwner:$owner,
			metrics:$metrics,traffic:$traffic,samples:$samples,writes:0}'
) 2>/dev/null

# Active upstream application needs a real replacement process and a changed
# resolver configuration. Keep the fingerprint local to the workspace journal.
fss4_rt_upstream() (
	case "$1" in
	1) daemon=chinadns-ng; flag=-C; file=/tmp/chinadns_ng.conf; strategy="$(rt_value ss_basic_chng)" ;;
	2) daemon=smartdns; flag=-c; file=/tmp/smartdns_fancyss.conf; strategy="$(rt_value ss_basic_smrt)" ;;
	*) exit 1 ;;
	esac
	[ "$(fss4_br_dns_daemon_for_plan "$1")" = "$daemon" ] || exit 1
	port="$(printf '%04X' "$(fss4_br_dns_port)")" || exit 1
	proc="$root/proc"
	cfg="$root$file"
	[ -s "$cfg" ] && [ ! -L "$cfg" ] && [ -f "$cfg" ] && [ "$(wc -c < "$cfg")" -le 4194304 ] || exit 1
	inodes="$(awk -v port=":$port" '
		$2 ~ (port "$") {
			if (FILENAME ~ /tcp6?$/ && $4=="0A") tcp++
			else if (FILENAME ~ /udp6?$/ && $4=="07") udp++
			else next
			if ($10 !~ /^[1-9][0-9]*$/) bad=1
			print $10
		}
		END {if (bad || !tcp || !udp || tcp+udp>128) exit 1}
	' "$proc/net/tcp" "$proc/net/tcp6" "$proc/net/udp" "$proc/net/udp6")" || exit 1
	for comm in "$proc"/[0-9]*/comm; do
		[ -r "$comm" ] && IFS= read -r name < "$comm" && [ "$name" = "$daemon" ] || continue
		dir="${comm%/*}"
		exe="$(readlink "$dir/exe")" || continue
		case "$exe" in "/data/$daemon"|"/koolshare/bin/$daemon"|"/jffs/.koolshare/bin/$daemon") ;; *) continue ;; esac
		tr '\000' '\n' < "$dir/cmdline" | awk -v flag="$flag" -v cfg="$file" '
			prev==flag {count++; if ($0!=cfg) bad=1} {prev=$0} END {exit (bad || count!=1)}
		' || continue
		start="$(awk -v n="($daemon)" '$2==n && $3!="Z" && $22 ~ /^[0-9]+$/ {print $22}' "$dir/stat")"
		[ -n "$start" ] || continue
		ls -l "$dir/fd/" | awk -v ids="$inodes" '
			BEGIN {n=split(ids,a); for(i=1;i<=n;i++) need["socket:[" a[i] "]"]=1}
			$NF in need {delete need[$NF]}
			END {for(i in need) exit 1}
		' || continue
		# Do not mistake comments, timestamps or other plugin configuration
		# for a DNS change. Include Xray relay targets behind loopback servers.
		awk -v daemon="$daemon" -v strategy="$strategy" '
			/^[[:space:]]*(#|$)/ {next}
			$1=="default-tag" {mode=($2=="chn"?1:($2=="gfw"?2:0)); modes++}
			$1=="chnlist-first" {mode=3; modes++}
			$1=="cache-file" && $2==("/tmp/smartdns_" strategy ".cache") {cache=1}
			$1=="china-dns" {china=1}
			$1=="trust-dns" {trust=1}
			$1 ~ /^server(-tcp|-tls)?$/ && / -group chn( |$)/ {chn=1}
			$1 ~ /^server(-tcp|-tls)?$/ && / -group gfw( |$)/ {gfw=1}
			{print}
			END {
				if (strategy !~ /^[123]$/) exit 1
				if (daemon=="smartdns" ? !(chn && gfw && cache) : !(china && trust && modes==1 && mode==strategy)) exit 1
			}
		' "$cfg" > "$w/dns-effective" || exit 1
		if [ -f "$config" ]; then
			[ ! -L "$config" ] && [ "$(wc -c < "$config")" -le 4194304 ] &&
				"$jq" -ceS '[.inbounds[]? | select((.tag // "") | startswith("dns_udp_")) |
					[.port,.settings.address,.settings.port]]' "$config" >> "$w/dns-effective" || exit 1
		fi
		digest="$(rt_sha < "$w/dns-effective")" && [ -n "$digest" ] || exit 1
		printf '%s %s\n' "${dir##*/}-$start" "$digest"
		exit 0
	done
	exit 1
) 2>/dev/null
