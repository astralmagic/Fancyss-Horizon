#!/bin/sh
# #287 / #288. Sourced inside the workspace transaction. Only ux_stage may
# register changes. No DBus writes or service invocations in this file.
ux_acl_projection() {
	dbus list ss_acl_ > "$w/acl-list" || return 1
	# Sort keys, not whole key=value lines (1 must sort before 10). Ignore
	# empty tombstones left by old editors. Never evaluate DBus as shell.
	"$jq" -Rrs '
		split("\n") | if last=="" then .[:-1] else . end |
		map(if test("^ss_acl_[a-zA-Z0-9_]+=[^[:cntrl:]]*\\z") then
			index("=") as $n | {key:.[:$n],value:.[($n+1):]}
			else error("invalid acl source") end) |
		if length!=(unique_by(.key)|length) then error("duplicate key") else . end |
		sort_by(.key)[] | select(.value!="" and
			(.key|test("^ss_acl_(default_(mode|mode_format|ports|udp|quic)|(ip|mac|mode|match|name|port|udp|quic)_[1-9][0-9]*)\\z"))) |
		.key+"="+.value
	' "$w/acl-list"
}

ux_device_build() {
	ux_acl_projection > "$w/acl-base" || return 1
	"$jq" -ce --rawfile base "$w/acl-base" --arg main "$mode" \
		--arg udpall "$(rt_value ss_basic_udpall)" --arg quic "$(rt_value ss_basic_block_quic)" '
		def bit: .=="0" or .=="1";
		def ipv4: type=="string" and (split(".")|length==4 and
			all(.[];test("^(0|[1-9][0-9]{0,2})\\z") and (tonumber<=255)));
		def cidr: type=="string" and (split("/")|length<=2 and (.[0]|ipv4) and
			(length==1 or (.[1]|test("^([1-9]|[12][0-9]|3[0-2])\\z"))));
		def mac: type=="string" and .!="00:00:00:00:00:00" and
			test("^[0-9A-F][02468ACE](:[0-9A-F]{2}){5}\\z");
		def ports: type=="string" and (.=="all" or (split(",")|length>0 and length<=15 and
			all(.[];test("^[1-9][0-9]{0,4}\\z") and (tonumber<=65535))));
		def policy: (.port|ports) and (.udp|bit) and (.quic|bit) and
			(.mode=="0" or .udp=="1" or .quic=="1");
		def fields: ["ip","mac","match","mode","name","port","quic","udp"];
		def valid: type=="object" and keys==fields and policy and (.mode|IN("0","1","2","3","5","7")) and
			(.mode!="7" or $main=="7") and (.mode!="3" or (.udp=="1" and .port=="all")) and
			(.name|type=="string" and test("^[a-zA-Z0-9_ .()一-鿿㐀-䶿-]{0,64}\\z")) and
			(if .match=="ip" then (.ip|cidr) and .mac==""
			 elif .match=="mac" then (.mac|mac) and (.ip=="" or (.ip|ipv4))
			 elif .match=="ip_mac" then (.ip|ipv4) and (.mac|mac) else false end);
		def key($i;$k): "ss_acl_"+$k+"_"+($i|tostring);
		def row($kv;$i): reduce fields[] as $k ({}; .[$k]=($kv[key($i;$k)] // ""));
		def bind($i;$r): reduce fields[] as $k ({}; .[key($i;$k)]=($r[$k] // ""));
		def indices: [keys[]|select(test("_[0-9]+\\z"))|split("_")|last|tonumber]|unique;
		def id: type=="number" and .==floor and .>0 and .<=999999999;
		def next($kv;$p):
			($kv|indices) as $ids | $p.index as $i | ($ids|index($i)) as $at |
			if $p.op=="default" then $p.row |
				select(($p|keys)==["op","row"] and keys==["mode","port","quic","udp"] and policy and
					(.mode=="follow" or (.mode=="0" and (($ids|length)>0 or $kv.ss_acl_default_mode=="0")))) |
				{ss_acl_default_mode:.mode,ss_acl_default_mode_format:"2",ss_acl_default_ports:.port,
					ss_acl_default_udp:.udp,ss_acl_default_quic:.quic}
			else select($i|id) |
				if $p.op=="add" or $p.op=="edit" then
					select(($p|keys)==["index","op","row"] and ($p.row|valid) and
						(if $p.op=="add" then $i==(($ids[-1] // 0)+1) and ($ids|length)<256 else $at!=null end)) |
					bind($i;$p.row)
				else select(($p|keys)==["index","op"] and $at!=null) |
					if $p.op=="delete" then bind($i;{})
					else select($p.op=="up" or $p.op=="down") |
						($at+(if $p.op=="up" then -1 else 1 end)) as $to |
						select($to>=0 and $to<($ids|length)) | $ids[$to] as $j |
						bind($i;row($kv;$j)) + bind($j;row($kv;$i))
					end
				end
			end;
		# Resolve legacy follows and defaults only for the runtime evidence.
		# Adding/removing a row must not rewrite a dormant default or a peer.
		def effective($kv):
			($kv|indices) as $ids |
			($kv.ss_acl_default_mode=="0") as $bypass |
			(($bypass|not) and $kv.ss_acl_default_mode_format!="2") as $legacy |
			[$ids[] as $i | row($kv;$i) |
				if .match=="" then .match=(if .mac!="" and (.ip|contains("/")|not) then "mac" else "ip" end) else . end |
				if .udp=="" then .udp=(if $udpall=="1" then "1" else "0" end) else . end |
				if .quic=="" then .quic=(if $quic=="0" then "0" else "1" end) else . end] +
			[{match:"default",mode:(if $bypass and ($ids|length)>0 then "0" else $main end),
			  port:(if $legacy then "22,80,443,8080,8443" else $kv.ss_acl_default_ports // "" end),
			  udp:(if $legacy then "0" else $kv.ss_acl_default_udp // "0" end),quic:($kv.ss_acl_default_quic // "1")}] |
			map(if .mode=="0" or .mode=="3" then .port="all"
				elif .port=="" and .match=="default" then .port=(if .mode=="1" then "80,443" else "22,80,443,8080,8443" end) else . end |
				if .mode=="3" then .udp="1" elif .udp!="1" then .quic="1" else . end |
				if .mode=="7" then .mode=$main else . end |
				if .match=="mac" then .ip="" elif .match=="ip" then .mac="" else . end |
				.mac=((.mac // "")|ascii_upcase) | .ip=(.ip // "")) |
			select(all(.[];policy and (.mode|IN("0","1","2","3","5","7")) and
				(if .match=="default" then true elif .match=="ip" then (.ip|cidr)
				elif .match=="mac" then (.mac|mac) elif .match=="ip_mac" then (.mac|mac) and (.ip|ipv4) else false end)));
		($base|split("\n")|map(select(length>0)|index("=") as $n|{key:.[:$n],value:.[($n+1):]})|from_entries) as $kv |
		select(($kv|indices|all(.[];id))) |
		next($kv;.params) as $changes |
		($kv+$changes|with_entries(select(.value!=""))) as $candidate |
		effective($candidate) as $runtime |
		{changes:$changes,runtime:$runtime}
	' "$input" > "$w/acl-plan"
}

ux_device_prepare() {
	local k="" v="" keys="$keys"
	ux_device_build || return 1
	"$jq" -er '.changes|keys[]' "$w/acl-plan" > "$w/acl-keys" || return 1
	while IFS= read -r k; do
		printf '%s\n' "$k" | grep -Eq '^ss_acl_(default_(mode|mode_format|ports|udp|quic)|(ip|mac|mode|match|name|port|udp|quic)_[1-9][0-9]*)$' || return 1
		v="$("$jq" -er --arg k "$k" '.changes[$k]|select(type=="string" and (test("[[:cntrl:]]")|not))' "$w/acl-plan")" || return 1
		keys="$keys $k"
		ux_stage "$k" "$v" || return 1
	done < "$w/acl-keys"
}

ux_list_prepare() {
	local k="" v=""
	# Browser submits normalized entries for changed lists only. Resolve keys
	# here, cap each payload before base64 encoding, never pass raw DBus data.
	"$jq" -ce '
		def ipv4: split(".")|length==4 and all(.[];test("^(0|[1-9][0-9]{0,2})\\z") and (tonumber<=255));
		def ipv6: split("::") as $g | ($g|length)<=2 and
			([$g[]|select(length>0)|split(":")[]] |
				all(.[];test("^[a-fA-F0-9]{1,4}\\z")) and (if ($g|length)==1 then length==8 else length<8 end));
		def address: type=="string" and test("^[a-fA-F0-9.:]+(/[1-9][0-9]{0,2})?\\z") and
			(split("/") as $p | (($p[1] // "1")|tonumber) as $n |
			if $p[0]|contains(":") then $n<=128 and ($p[0]|ipv6) else $n<=32 and ($p[0]|ipv4) end);
		def domain: type=="string" and length<=253 and (ipv4|not) and
			test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\\z");
		{whiteIp:"ss_wan_white_ip",whiteDomain:"ss_wan_white_domain",
		 blackIp:"ss_wan_black_ip",blackDomain:"ss_wan_black_domain"} as $keys |
		.params | select(type=="object" and length>0 and
			all(to_entries[]; .key as $k | ($keys[$k]!=null) and
				(.value|type=="array" and length<=512 and length==(unique|length) and
				all(.[]; if $k|endswith("Ip") then address else domain end) and (join("\n")|length<=24576)))) |
		with_entries(.key=$keys[.key]|.value=(.value|join("\n")|@base64))
	' "$input" > "$w/list-plan" || return 1
	"$jq" -er 'keys[]' "$w/list-plan" > "$w/list-keys" || return 1
	while IFS= read -r k; do
		case "$k" in ss_wan_white_ip|ss_wan_black_ip|ss_wan_white_domain|ss_wan_black_domain) ;; *) return 1 ;; esac
		v="$("$jq" -er --arg k "$k" '.[$k]' "$w/list-plan")" || return 1
		ux_stage "$k" "$v" || return 1
	done < "$w/list-keys"
}

ux_devices_prepare() {
	case "$action" in
	device) ux_device_prepare ;;
	list) ux_list_prepare ;;
	*) return 1 ;;
	esac
}

ux_acl_capture() {
	local family=4 tool=iptables chain=SHADOWSOCKS table="" out="" proto="" source=""
	for family in 4 6; do
		if [ "$family" = 6 ]; then
			[ "$(rt_value ss_basic_proxy_ipv6)" = 1 ] || continue
			case "$(rt_value ss_basic_mode):$(rt_value ss_basic_proxy_ipv6_outbound)" in
			7:*) ;; *:direct|*:reject) continue ;; esac
			tool=ip6tables; chain=SHADOWSOCKS6
		fi
		for table in nat mangle filter; do
			out="$w/live-$family-$table"
			"$tool" -t "$table" -S "$chain" > "$out" || return 1
			[ -s "$out" ] || return 1
			printf '%s %s\n' "$family" "$table" || return 1
			cat "$out" || return 1
			case "$table" in
			nat) proto=tcp; source=PREROUTING ;;
			filter) proto=udp; source=FORWARD ;;
			mangle) proto=udp; source=PREROUTING ;;
			esac
			"$tool" -t "$table" -S "$source" > "$w/hook" || return 1
			# An unrestricted UDP FORWARD hook also catches traffic outside
			# QUIC. Match the exact ingress emitted by ssconfig for each table.
			awk -v c="$chain" -v p="$proto" -v src="$source" '
				$1=="-A" && $2==src && $NF==c && ($(NF-1)=="-j" || $(NF-1)=="-g") {
					want="-A " src " -p " p
					if(src=="FORWARD")want=want ($5=="-m"?" -m udp":"") " --dport 443"
					if(++n>1 || $0!=(want " -j " c))exit 1
					print
				}
			' "$w/hook" > "$out-hook" || return 1
			if [ "$table" != mangle ] || grep -q " -[jg] $chain" "$out"; then [ -s "$out-hook" ] || return 1; fi
			cat "$out-hook" || return 1
		done
	done
}

ux_acl_verify() {
	local family="" table=""
	ux_acl_capture > "$w/current-firewall" || return 1
	"$jq" -er '.runtime[]|[.match,.ip,.mac,.port,.mode,.udp,.quic]|join("|")' "$w/acl-plan" > "$w/acl-effective" || return 1
	for family in 4 6; do
		[ -f "$w/live-$family-nat" ] || continue
		for table in nat mangle filter; do
			# Reconstruct the ordered rules including UDP 443 return and the
			# trailing default. IPv6 and filter use append_if_not_exists.
			awk -v fam="$family" -v table="$table" '
				function net(v,   n,a,b,i,r,p,s) {
					if(v=="")return ""
					n=split(v,a,"/"); p=n==2?a[2]+0:32
					split(a[1],b,"."); s=""
					for(i=1;i<=4;i++){
						r=p-8*(i-1); r=r<0?0:(r>8?8:r)
						s=s (i==1?"":".") (int(b[i]/(2^(8-r)))*(2^(8-r)))
					}
					return s "/" p
				}
				function add(port,target,   rule,jump){
					# A matching device must leave this chain. Only the final
					# TCP default uses a normal jump to a proxy subchain.
					jump=(target=="RETURN" || (table=="nat" && r[1]=="default"))?"-j":"-g"
					rule=ip "|" mac "|" port "|" jump "|" target
					if ((fam==6 || table=="filter") && seen[rule]++)return
					expected[++count]=rule
				}
				BEGIN{chain=fam==6?"SHADOWSOCKS6":"SHADOWSOCKS"
					suffix[1]="GFW";suffix[2]="CHN";suffix[3]="GAM";suffix[5]="GLO";suffix[7]="SHU"}
				NR==FNR{
					split($0,r,"[|]")
					if(fam==6 && r[1]!="mac" && r[1]!="default")next
					ip=net(r[2]); mac=r[3]; target=(r[5]=="0"?"RETURN":chain "_" suffix[r[5]])
					if(table=="nat")add(r[4],target)
					else if(table=="filter")add("443",r[7]=="1"?target:"RETURN")
					else if(r[5]=="0" || r[6]!="1")add("all","RETURN")
					else {if(r[7]=="1")add("443","RETURN"); add(r[4],target)}
					next
				}
				$1=="-A" && $2==chain && $0 !~ /--match-set ignlist6? dst /{
					ip="";mac="";port="all";proto="";target="";jump=""
					for(i=3;i<=NF;i++){
						if($i=="-s")ip=net($(++i))
						else if($i=="--mac-source")mac=toupper($(++i))
						else if($i=="--dport" || $i=="--dports")port=$(++i)
						else if($i=="-p")proto=$(++i)
						else if($i=="-m")i++
						else if($i=="-j" || $i=="-g"){jump=$i;target=$(++i)}
						else bad=1
					}
					if(proto!=(table=="nat"?"tcp":"udp") || expected[++actual]!=(ip "|" mac "|" port "|" jump "|" target))bad=1
				}
				END{exit (bad || !count || actual!=count)?1:0}
			' "$w/acl-effective" "$w/live-$family-$table" || return 1
		done
	done
}

# Recovery gets a new private work directory. The sealed device snapshot
# contains one heading per requested list, including unchanged lists that
# ux_stage correctly omitted from the journal's changed fields.
ux_lists_recover() {
	"$jq" -er --arg reload "$reload" --rawfile old "$w/old-devices" '
		def list_key: IN("ss_wan_white_ip","ss_wan_white_domain","ss_wan_black_ip","ss_wan_black_domain");
		map(.key) as $changed | select(($changed|length)>0 and all($changed[];list_key)) |
		(if $reload=="yes" then $old|split("\n")|map(select(list_key)) else $changed end) |
		select(.==unique and ($changed-.)==[]) | .[]
	' "$w/image" > "$w/list-keys" && [ -s "$w/list-keys" ]
}

# Domain files also contain built-in rules and IP sets include provider DNS.
# Compare additions and removals for user entries, not the entire mixed set.
ux_lists_capture() {
	local k="" color="" set="" suffix=""
	while IFS= read -r k; do
		case "$k" in ss_wan_white_*) color=white ;; ss_wan_black_*) color=black ;; *) return 1 ;; esac
		case "$k" in
		*_ip)
			: > "$w/live-$k" || return 1
			for suffix in "" 6; do
				set="${color}_static$suffix"
				ipset save "$set" > "$w/saved-set" || return 1
				awk -v s="$set" '$1=="create" && $2==s {created=1} $1=="add" && $2==s {print $3}
					END {exit created?0:1}' "$w/saved-set" >> "$w/live-$k" || return 1
			done ;;
		*_domain)
			[ -s "$root/tmp/${color}_list.txt" ] || return 1
			awk 'NF && $1 !~ /^#/ {print tolower($1)}' "$root/tmp/${color}_list.txt" > "$w/live-$k" || return 1 ;;
		*) return 1 ;;
		esac
		printf '%s\n' "$k" || return 1
		LC_ALL=C sort -u "$w/live-$k" || return 1
	done < "$w/list-keys"
}

ux_lists_verify() {
	local k="" phase="" kind=""
	ux_lists_capture > "$w/current-lists" || return 1
	while IFS= read -r k; do
		for phase in before after; do
			"$jq" -r --arg k "$k" --arg p "$phase" '.[] | select(.key==$k) | .[$p] |
				@base64d | split("\n")[] | sub("#.*$";"") | splits("\\s+") | select(length>0)' "$w/image" \
				> "$w/list-$phase" || return 1
		done
		case "$k" in *_ip) kind=ip ;; *) kind=domain ;; esac
		# Compare exact networks. ipset test alone also accepts a covering
		# supernet and cannot distinguish a failed /24 -> /32 replacement.
		awk -v kind="$kind" '
			function canonical(v,   n,x,addr,bits,g,a,b,num,p,i,j,h,z,w,off,r,out){
				v=tolower(v)
				if(kind=="domain"){sub(/^[*.]+/,"",v);return v}
				n=split(v,x,"/");addr=x[1];bits=index(addr,":")?16:8
				p=n==2?x[2]+0:(bits==16?128:32)
				if(bits==8)num=split(addr,w,".")
				else {
					num=8;split(addr,g,"::")
					a=split(g[1],z,":");off=split(g[2],b,":")
					for(i=1;i<=num;i++){
						h=(i<=a?z[i]:(i>8-off?b[i-8+off]:"0")); w[i]=0
						for(j=1;j<=length(h);j++)w[i]=16*w[i]+index("0123456789abcdef",substr(h,j,1))-1
					}
				}
				out=bits "/" p
				for(i=1;i<=num;i++){
					r=p-bits*(i-1); r=r<0?0:(r>bits?bits:r)
					out=out "/" (int(w[i]/(2^(bits-r)))*(2^(bits-r)))
				}
				return out
			}
			FILENAME==ARGV[1]{old[canonical($1)]=1;next}
			FILENAME==ARGV[2]{want[canonical($1)]=1;next}
			{live[canonical($1)]=1}
			END{for (v in want) if(!(v in live))exit 1
				for (v in old) if(!(v in want) && (v in live))exit 1}
		' "$w/list-before" "$w/list-after" "$w/live-$k" || return 1
	done < "$w/list-keys"
}

ux_devices_snapshot() {
	local dest="$w/old-devices"
	case "$1" in before) ;; restore) dest="$w/restored-devices" ;; *) return 1 ;; esac
	case "$action" in
	device) ux_acl_capture > "$dest" || return 1 ;;
	list) ux_lists_capture > "$dest" || return 1 ;;
	*) return 1 ;;
	esac
	[ -s "$dest" ] && { [ "$1" = before ] || cmp -s "$w/old-devices" "$dest"; }
}

ux_devices_verify() {
	case "$action" in device) ux_acl_verify ;; list) ux_lists_verify ;; *) return 1 ;; esac
}
