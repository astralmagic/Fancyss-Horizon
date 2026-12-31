#!/bin/sh
# #294. Authenticated, independent latency jobs. No public webtest files,
# default route changes, legacy start scripts, arbitrary URLs or proxy reloads.
sp_fault() {
	fss4_br_emit_fault "$method" "$1" speed query 0 "${rid:-}" "" ""
	exit 0
}
sp_validate() {
	"$jq" -ce '
		def ident: type=="string" and length>0 and length<=256 and (test("[[:cntrl:]]")|not);
		def node: type=="object" and keys==["blob","id","identity","source","uid"] and
			(.id|type=="string" and test("^[1-9][0-9]{0,8}\\z")) and (.uid|ident) and
			(.identity|ident) and (.source|ident) and (.blob|type=="string" and (.=="" or test("^[a-f0-9]{64}\\z")));
		select(keys==["data","kind","method","v"] and .v==1 and .kind=="request") |
		.method as $m | .data | select(type=="object" and
			(.requestId|type=="string" and (test("^SP_[A-Za-z0-9_-]{8,70}\\z") or ($m=="speed.query" and .==""))) and
			(if $m=="speed.start" then keys==["nodes","requestId","schema","url"] and
				(.schema==1 or .schema==2) and (.url|IN("gstatic","google","cloudflare")) and
				(.nodes|type=="array" and length>0 and length<=8 and all(.[];node) and
					length==(unique_by(.uid)|length) and length==(unique_by(.id)|length))
			else ($m|IN("speed.stop","speed.clear","speed.query")) and keys==["requestId"] end))
	' "$w/env.raw" > "$input"
}

# Runtime identity covers the active listeners, boot, selected WAN, reconnect
# timestamp and routing generation. An unavailable witness is not success.
sp_epoch() {
	local live="" wan="" unit="" started="" routes="" ts="" gen="" boot=""
	[ "$(rt_value ss_basic_enable)" = 1 ] && [ "$(rt_value ss_basic_status)" = 1 ] || return 1
	boot="$(fss4_br_boot_id)" && [ "$boot" = "$boot_id" ] || return 1
	case "$(rt_value ss_basic_mode)" in
	7)
		live="$(fss4_rt_owner)" && [ -n "$live" ] && gen="$(rt_sha < "$root/koolshare/ss/xray.json")" || return 1 ;;
	1|2|3|5)
		live="$(fss4_rt_single)" || return 1
		gen="${live#* }"; live="${live% *}" ;;
	*) return 1 ;;
	esac
	unit="$(nvram get wan_unit)" || return 1
	case "$unit" in ""|0) unit=0 ;; 1) ;; *) return 1 ;; esac
	wan="$(rt_value fss4_wan_epoch)" && started="$(nvram get "wan${unit}_uptime")" || return 1
	case "$wan" in ""|0|*[!0-9]*) case "$started" in ""|0|*[!0-9]*) return 1 ;; esac ;; esac
	routes="$(awk 'NR>1 && $2=="00000000" {print $1,$3,$4,$7}' "$root/proc/net/route")" && [ -n "$routes" ] || return 1
	ts="$(rt_value fss_node_config_ts)" || return 1
	{ printf '%s\n' "$boot" "$live" "$wan" "$unit" "$started" "$routes" "$ts" "$gen"
		nvram get "wan${unit}_ipaddr"; rt_value fss_node_order; rt_value fss_data_schema; } | rt_sha
}

sp_source() (
	local id="$1" input="$w/selection" cached="$root/koolshare/configs/fancyss/node_json_cache/$1.json" actual=""
	rt_node "$id" target || return 1
	# Use the same saved input as node-tool. Do not refresh the shared cache.
	[ -s "$cached" ] && cached="$(fss4_br_resolve_safe_path "$cached")" && ! fss4_path_has_symlink "$cached" || return 1
	if [ "$schema" = 2 ]; then
		"$jq" -e --slurpfile n "$w/node" '.==$n[0]' "$cached" >/dev/null || return 1
	else
		# Schema 1 cache entries need an explicit matching identity and type.
		"$jq" -e --slurpfile n "$w/target" --arg id "$id" '
			(._id|tostring)==$id and (._identity // .identity)==$n[0].identity and
			(.type|tostring)==$n[0].type' "$cached" >/dev/null || return 1
	fi
	"$jq" -e '(.type|tostring|IN("0","3","4","5","8")) and
		([._dialer_proxy,._clash_dialer_proxy_raw,._dialer_proxy_identity,.v2ray_use_json,.xray_use_json,.ss_obfs] |
			all(.[]; (. // "" | tostring | IN("","0"))))' "$cached" >/dev/null || return 1
	# Require the saved server, not an unresolved local helper.
	"$jq" -er '(if (.type|tostring)=="8" then (.hy2_server // .server) else .server end) |
		select(type=="string" and test("^[a-zA-Z0-9:._-]+\\z") and
		(test("^(127\\.|0\\.|::1$|localhost$)";"i")|not))' "$cached" > "$w/server"
)

sp_outbound() {
	local id="$1" port="$2" out="$w/artifact" file=""
	printf '%s\n' "$id" > "$w/ids" || return 1
	mkdir "$out" || return 1
	fss4_rt_bounded "$node_tool" runtime-artifact --profile shunt --effective \
		--ids-file "$w/ids" --output-dir "$out" </dev/null >/dev/null 2>&1 || return 1
	file="$out/nodes/${id}_outbounds.json"
	[ -s "$file" ] && ! fss4_path_has_symlink "$file" && [ ! -e "$out/nodes/${id}_start.sh" ] &&
		grep -qx 'builder_native=1' "$out/cache.meta" &&
		! grep -Eq '^builder_(shell|missing|other)=[1-9]' "$out/cache.meta" || return 1
	# Reject direct, chained, local-helper, mismatched or unsupported profiles.
	"$jq" -ces --arg id "$id" --argjson port "$port" --rawfile server "$w/server" '
		($server|rtrimstr("\n")) as $host |
		select(length==1) | .[0] |
		select(type=="object" and .tag=="proxy"+$id and (.protocol|IN("vmess","vless","trojan","shadowsocks","hysteria")) and
			(.proxySettings==null) and .streamSettings.sockopt.dialerProxy==null and
			([.settings.vnext[]?.address,.settings.servers[]?.address,.settings.address] | map(select(.!=null))==[$host])) |
		{log:{loglevel:"none"},inbounds:[{listen:"127.0.0.1",port:$port,protocol:"socks",settings:{udp:false}}],
		 outbounds:[.]}
	' "$file" > "$w/xray.json"
}

sp_pid_generation() {
	case "$1" in ""|0|*[!0-9]*) return 1 ;; esac
	awk '{sub(/^.*[)] /,""); if ($1!="Z" && $20~/^[0-9]+$/)print $20}' "$root/proc/$1/stat" 2>/dev/null
}
sp_owns() {
	local pid="$1" start="$2" port="$3" inode=""
	[ -n "$start" ] && [ "$(sp_pid_generation "$pid")" = "$start" ] &&
		[ "$(readlink "$root/proc/$pid/exe")" = "$binary" ] || return 1
	inode="$(awk -v p="$port" '$4=="0A" && $2==sprintf("0100007F:%04X",p){n++;i=$10}
		END{if(n!=1 || i!~/^[0-9]+$/)exit 1;print i}' "$root/proc/net/tcp")" || return 1
	ls -l "$root/proc/$pid/fd/" | awk -v s="socket:[$inode]" '$NF==s {found=1} END{exit !found}' &&
		[ "$(sp_pid_generation "$pid")" = "$start" ]
}
sp_finish_child() {
	local n=0 current=""
	[ -n "$child" ] || return 0
	# Without a generation witness the child cannot pass the gate. Let it
	# exit without signalling an unverified PID.
	: > "$w/cancel-probe"
	if [ -z "$birth" ] || [ ! -f "$w/start-probe" ]; then
		wait "$child" 2>/dev/null || :
		return 0
	fi
	# Stop can race the shell -> Xray exec. Never target the shell or a
	# recycled PID. Recheck both witnesses immediately before each signal.
	while [ "$(readlink "$root/proc/$child/exe")" != "$binary" ]; do
		n=$((n+1))
		[ "$n" -lt 25 ] && [ -d "$root/proc/$child" ] || return 0
		current="$(sp_pid_generation "$child")"
		[ -z "$current" ] || [ "$current" = "$birth" ] || return 0
		usleep 100000 2>/dev/null || sleep 0.1
	done
	[ "$(sp_pid_generation "$child")" = "$birth" ] &&
		[ "$(readlink "$root/proc/$child/exe")" = "$binary" ] || return 0
	kill "$child" >/dev/null 2>&1 || return 0
	usleep 100000 2>/dev/null || sleep 0.1
	if [ "$(sp_pid_generation "$child")" = "$birth" ] && [ "$(readlink "$root/proc/$child/exe")" = "$binary" ]; then
		kill -9 "$child" >/dev/null 2>&1 || return 0
	fi
	wait "$child" 2>/dev/null || :
}
sp_measure() (
	local id="$1" endpoint="" port="" child="" birth="" tries=0 result=""
	case "$url" in
	gstatic) endpoint=https://www.gstatic.com/generate_204 ;;
	google) endpoint=https://www.google.com/generate_204 ;;
	cloudflare) endpoint=https://cp.cloudflare.com/generate_204 ;;
	*) exit 1 ;;
	esac
	port="$(awk -v seed="$seed" 'BEGIN{srand(seed);print 32000+int(rand()*25000)}')" || exit 1
	sp_outbound "$id" "$port" && sp_source "$id" || exit 1
	ln -s "$binary" "$w/fss4-probe" || exit 1
	trap 'sp_finish_child' EXIT
	trap 'exit 1' INT TERM
	(
		# Close inside the child, before any exec. Never let the runner
		# or writer lock leak into a long-lived probe.
		exec 6>&- 9>&-
		while [ ! -f "$w/start-probe" ]; do
			tries=$((tries+1))
			[ "$tries" -lt 25 ] && [ ! -f "$w/cancel-probe" ] || exit 1
			usleep 100000 2>/dev/null || sleep 0.1
		done
		[ ! -f "$w/cancel-probe" ] || exit 1
		exec "$w/fss4-probe" run -c "$w/xray.json"
	) </dev/null >/dev/null 2>&1 &
	child=$!
	birth="$(sp_pid_generation "$child")" && [ -n "$birth" ] && sp_active || exit 1
	: > "$w/start-probe" || exit 1
	while ! sp_owns "$child" "$birth" "$port"; do
		tries=$((tries+1))
		[ "$tries" -lt 25 ] && [ "$(sp_pid_generation "$child")" = "$birth" ] && sp_active || exit 1
		usleep 100000 2>/dev/null || sleep 0.1
	done
	sp_active && [ "$(sp_epoch)" = "$epoch" ] || exit 1
	# Ignore user curlrc/proxy bypass, reject redirects and non-204 responses.
	result="$("$curl" -q --socks5-hostname "127.0.0.1:$port" --noproxy '' --silent \
		--connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code} %{time_total}' "$endpoint")" || exit 2
	sp_owns "$child" "$birth" "$port" || exit 1
	printf '%s\n' "$result" | awk '$1=="204" && $2~/^[0-9]+[.][0-9]+$/ && $2>0 && $2<=5 {
		n=int($2*1000+0.5); print (n>0?n:1);ok=1} END{exit !ok}' || exit 2
)

# The runner never writes without a compare under the same short state lock
# as stop/clear. Late callbacks cannot resurrect a tombstone or a newer job.
sp_pending() {
	"$jq" -e --arg rid "$rid" --arg digest "$digest" \
		'.requestId==$rid and .digest==$digest and .state=="running"' "$task" >/dev/null
}
sp_time_left() {
	local t=""
	t="$(fss4_br_now_epoch)" && [ "$t" -ge "$started_at" ] && [ $((t-started_at)) -le 120 ]
}
sp_active() {
	sp_pending && sp_time_left
}
sp_control_lock() {
	local n=0
	while ! "$FSS4_BR_FLOCK" -n 7; do
		n=$((n+1))
		[ "$n" -lt 30 ] || return 1
		usleep 100000 2>/dev/null || sleep 0.1
	done
}
sp_record() (
	local key="$1" status="$2" ms="$3"
	exec 7>>"$dir/control" || exit 1
	sp_control_lock && sp_pending || exit 1
	# A late success must not resurrect a job reported as timed out.
	if ! sp_time_left; then key=-1; status=failed; ms=null; fi
	"$jq" -ce --arg state "$status" --argjson i "$key" --argjson ms "$ms" '
		if $i<0 and $state=="failed" then .state=$state
		elif $i<0 then .state=$state | .results=[] | .completed=0
		else select(.completed==$i and .results[$i].status=="waiting") |
			.results[$i].status=$state | .results[$i].ms=$ms | .completed+=1 |
			if .completed==.total then .state=(if any(.results[];.status=="ok") then "done" else "failed" end) else . end
		end' "$task" > "$job/event" && mv -f "$job/event" "$task"
)
sp_worker() (
	local i=0 id="" status="" ms="" code="" current="" seed="" w=""
	trap '' HUP
	trap 'if sp_pending; then sp_record -1 failed null; fi
		case "$job" in "$dir"/batch.*) rm -rf "$job" ;; esac' EXIT
	while [ "$i" -lt "$total" ]; do
		sp_active || exit 0
		w="$job/node-$i"
		mkdir "$w" || exit 1
		"$jq" -ce --argjson i "$i" '{target:.nodes[$i]}' "$job/request" > "$w/selection" || exit 1
		id="$("$jq" -er .target.id "$w/selection")" || exit 1
		seed="$(date +%s)" || exit 1
		seed=$((seed+i))
		if ! sp_current; then sp_record -1 stale null; exit 0; fi
		status=unavailable; ms=null
		if sp_source "$id"; then
			current="$(sp_measure "$id")"; code=$?
			case "$code" in
			0) case "$current" in ""|*[!0-9]*) ;; *) status=ok; ms="$current" ;; esac ;;
			2) status=failed ;;
			esac
			sp_source "$id" || { sp_record -1 stale null; exit 0; }
		fi
		sp_current || { sp_record -1 stale null; exit 0; }
		sp_record "$i" "$status" "$ms" || exit 0
		i=$((i+1))
	done
)
sp_current() {
	[ ! -e "$root/tmp/webtest.lock" ] && ! fss4_br_legacy_busy && [ "$(sp_epoch)" = "$epoch" ] &&
		{ [ -z "${src:-}" ] || [ "$(sp_fingerprint "$task")" = "$src" ]; }
}

sp_fingerprint() {
	local list="$1" id="" raw="" s=""
	s="$(rt_value fss_data_schema)" || return 1
	if [ "$s" = 2 ]; then
		: > "$w/fingerprint" || return 1
		"$jq" -er '.results[].id|select(type=="string" and test("^[1-9][0-9]{0,8}\\z"))' "$list" > "$w/bound-ids" || return 1
		while IFS= read -r id; do
			raw="$(rt_value "fss_node_$id")" && [ -n "$raw" ] || return 1
			printf '%s\n' "$raw" >> "$w/fingerprint" || return 1
		done < "$w/bound-ids"
	else
		dbus list ssconf_basic_ > "$w/raw" || return 1
		LC_ALL=C sort "$w/raw" > "$w/fingerprint" || return 1
	fi
	rt_sha < "$w/fingerprint"
}
sp_reply() {
	local now="" stale=false
	now="$(fss4_br_now_epoch)" || sp_fault TOOL_UNAVAILABLE
	if "$jq" -e '.state|IN("running","done","failed","stopped")' "$task" >/dev/null; then
		epoch="$(sp_epoch)" && [ "$(sp_fingerprint "$task")" = "$("$jq" -er .source "$task")" ] || stale=true
	fi
	"$jq" -c --arg method "$method" --arg epoch "$epoch" --argjson stale "$stale" --argjson now "$now" '
		(if .state=="cleared" then .
		 elif $stale or .epoch!=$epoch or .at>$now or $now-.at>900 then .state="stale"|.results=[]|.completed=0
		 elif .state=="running" and $now-.at>120 then .state="failed" else . end) |
		{v:1,kind:"response",method:$method,data:{requestId,state,total,completed,results,url,at,binding:.digest}}
	' "$task" || sp_fault STORAGE_READ_ERROR
}
sp_idle() {
	"$jq" -cn --arg method "$method" '{v:1,kind:"response",method:$method,
		data:{requestId:"",state:"idle",total:0,completed:0,results:[],binding:""}}'
	exit 0
}

fss4_speed() (
	umask 077
	w="$FSS4_BR_WORK"; jq="$FSS4_BR_JQ"; input="$w/speed-input"; epoch=""; rid=""; src=""
	. "$FSS4_BR_SCRIPT_DIR/ss_fss4_runtime.sh" || sp_fault TOOL_UNAVAILABLE
	root="$(fss4_rt_root)" || sp_fault TOOL_UNAVAILABLE
	[ -n "$root" ] || export PATH=/koolshare/bin:/koolshare/scripts:/bin:/usr/bin:/sbin:/usr/sbin
	sp_validate || sp_fault INVALID_REQUEST
	rid="$("$jq" -r .requestId "$input")"
	[ -n "$sess_op" ] && [ -f "$sess_file" ] && [ ! -L "$sess_file" ] &&
		[ "$(fss4_br_boot_id)" = "$boot_id" ] || sp_fault UNAUTHORIZED
	owner="$(rt_hash "$sess_op")" && [ -n "$owner" ] || sp_fault TOOL_UNAVAILABLE
	dir="$root/tmp/fss4-speed-v1"
	if [ "$method" = speed.query ] && [ ! -d "$dir" ]; then
		[ -z "$rid" ] && sp_idle
		sp_fault NOT_FOUND
	fi
	fss4_br_check_dir_path "$dir" 1 && [ ! -L "$dir/control" ] && [ ! -L "$dir/runner" ] &&
		[ ! -L "$dir/history" ] && [ ! -L "$dir/next" ] || sp_fault DURABILITY_UNAVAILABLE
	if [ -z "$root" ]; then
		[ "$(ls -nd "$dir" | awk '{print $3}')" = 0 ] || sp_fault DURABILITY_UNAVAILABLE
	fi
	task="$dir/$owner.json"
	[ ! -L "$task" ] || sp_fault DURABILITY_UNAVAILABLE
	FSS4_BR_FLOCK="$(fss4_pick_flock)" || sp_fault TOOL_UNAVAILABLE
	# Queries only read atomically published snapshots. Stop and clear have no
	# service-level side effects and must remain available during measurement.
	if [ "$method" = speed.query ]; then
		if [ ! -s "$task" ]; then [ -z "$rid" ] && sp_idle; sp_fault NOT_FOUND; fi
		cp "$task" "$w/snapshot" || sp_fault NOT_FOUND
		task="$w/snapshot"
		[ -z "$rid" ] || [ "$("$jq" -r .requestId "$task")" = "$rid" ] || sp_fault NOT_FOUND
		sp_reply; exit 0
	fi
	exec 7>>"$dir/control" || sp_fault BUSY
	sp_control_lock || sp_fault BUSY
	if [ "$method" != speed.start ]; then
		[ -s "$task" ] && [ "$("$jq" -r .requestId "$task")" = "$rid" ] || sp_fault NOT_FOUND
		"$jq" -ce --arg method "$method" '
			if $method=="speed.clear" then .results=[]|.completed=0|.total=0|.state="cleared"
			elif .state=="running" then .state="stopped" else . end' "$task" > "$dir/next" &&
			mv -f "$dir/next" "$task" || sp_fault STORAGE_READ_ERROR
		sp_reply; exit 0
	fi
	digest="$("$jq" -cS . "$input" | rt_sha)" || sp_fault TOOL_UNAVAILABLE
	if [ -s "$task" ] && [ "$("$jq" -r .requestId "$task")" = "$rid" ]; then
		[ "$("$jq" -r .digest "$task")" = "$digest" ] || sp_fault CONFLICT
		sp_reply; exit 0
	fi
	if [ -f "$dir/history" ] && grep -Fqx "$rid" "$dir/history"; then sp_fault CONFLICT; fi
	[ ! -f "$dir/history" ] || [ "$(wc -c < "$dir/history")" -lt 1048576 ] || sp_fault BUSY
	exec 6>>"$dir/runner" || sp_fault BUSY
	"$FSS4_BR_FLOCK" -n 6 || sp_fault BUSY
	lock="$(fss4_br_resolve_safe_path "$(fss4_br_writer_lock)")" || sp_fault DURABILITY_UNAVAILABLE
	[ -n "$lock" ] && ! fss4_path_has_symlink "$lock" || sp_fault DURABILITY_UNAVAILABLE
	exec 9>>"$lock" || sp_fault BUSY
	"$FSS4_BR_FLOCK" -s -n 9 || sp_fault BUSY
	FSS4_BR_TXN_ROOT="$txn"
	fss4_br_guard_blocks "$txn" && sp_fault PROTECTED
	fss4_br_find_blocker "$txn" >/dev/null && sp_fault BUSY
	[ ! -e "$txn/inflight.json" ] && [ ! -e "$root/tmp/webtest.lock" ] && ! fss4_br_legacy_busy || sp_fault BUSY
	node_tool="$root/koolshare/bin/node-tool"; curl="$root/koolshare/bin/curl-fancyss"
	binary="$(readlink -f "$root/koolshare/bin/xray")" || sp_fault TOOL_UNAVAILABLE
	if [ -z "$root" ]; then
		case "$binary" in /data/xray|/koolshare/bin/xray|/jffs/.koolshare/bin/xray) ;; *) sp_fault TOOL_UNAVAILABLE ;; esac
	fi
	[ -x "$binary" ] && [ -x "$curl" ] && [ -x "$node_tool" ] || sp_fault TOOL_UNAVAILABLE
	schema="$("$jq" -r .schema "$input")"
	case "$(rt_value fss_data_schema):$schema" in 2:2|1:1|:1) ;; *) sp_fault STALE_RULES ;; esac
	epoch="$(sp_epoch)" && [ -n "$epoch" ] || sp_fault SERVICE_NOT_READY
	url="$("$jq" -r .url "$input")"; total="$("$jq" -r '.nodes|length' "$input")"
	i=0; usable=0; : > "$w/rows"
	while [ "$i" -lt "$total" ]; do
		"$jq" -ce --argjson i "$i" '{target:.nodes[$i]}' "$input" > "$w/selection" || sp_fault INVALID_REQUEST
		id="$("$jq" -er .target.id "$w/selection")"
		( input="$w/selection"; rt_node "$id" target ) || sp_fault IDENTITY_MISMATCH
		sp_source "$id" && usable=1
		key="$("$jq" -cj '.target|[.id,.uid,.source,.identity,.blob]' "$w/selection" | rt_sha)" || sp_fault TOOL_UNAVAILABLE
		"$jq" -cn --arg key "$key" --arg id "$id" --argjson i "$i" \
			'{binding:$key,id:$id,index:$i,status:"waiting",ms:null}' >> "$w/rows" || sp_fault TOOL_UNAVAILABLE
		i=$((i+1))
	done
	[ "$usable" = 1 ] || sp_fault TOOL_UNAVAILABLE
	sp_current || sp_fault BUSY
	now="$(fss4_br_now_epoch)" || sp_fault TOOL_UNAVAILABLE
	started_at="$now"
	"$jq" -cs --arg epoch "$epoch" --arg id "$rid" --arg hash "$digest" --argjson at "$now" --arg url "$url" \
		'{requestId:$id,digest:$hash,epoch:$epoch,state:"running",at:$at,url:$url,total:length,completed:0,results:.}' \
		"$w/rows" > "$dir/next" || sp_fault TOOL_UNAVAILABLE
	src="$(sp_fingerprint "$dir/next")" && [ -n "$src" ] || sp_fault IDENTITY_MISMATCH
	"$jq" -c --arg sig "$src" '.source=$sig' "$dir/next" > "$w/next" && cp "$w/next" "$dir/next" || sp_fault DURABILITY_UNAVAILABLE
	job="$(fss4_mktemp_dir batch "$dir")" || sp_fault DURABILITY_UNAVAILABLE
	cp "$input" "$job/request" && printf '%s\n' "$rid" >> "$dir/history" && mv -f "$dir/next" "$task" || sp_fault DURABILITY_UNAVAILABLE
	# Close explicitly before forking. Shell-local temporary redirections
	# can retain a duplicate lock descriptor for the lifetime of a function.
	cp "$task" "$w/accepted" || sp_fault STORAGE_READ_ERROR
	exec 7>&-
	# Redirect permanently inside the background shell. Redirection on a
	# shell function can keep saved copies of the RPC pipes until it returns.
	(
		exec </dev/null >/dev/null 2>&1
		trap '' HUP
		sp_worker
	) &
	task="$w/accepted"
	sp_reply
)
