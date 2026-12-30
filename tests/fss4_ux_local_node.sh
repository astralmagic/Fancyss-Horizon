#!/bin/sh
# Exercise real jq preflight in a private, synthetic workspace. No firmware.
set -eu
umask 077
cd "$(dirname "$0")/.."
. ./fancyss/scripts/ss_fss4_local_node.sh
FSS4_BR_SCRIPT_DIR=./fancyss/scripts
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
input="$w/input"
schema=2
edition=full
rid=UX_fixture_0001
jq=jq
rt_value() { if [ -f "$w/db-$1" ]; then cat "$w/db-$1"; fi; }
rt_hash() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }
rt_valid_json() { jq -es 'length==1' "$1" >/dev/null; }
fss4_br_dbus_key_exists() { [ -f "$w/db-$1" ]; }
ux_stage() {
	case "$1" in fss_node_1|fss_node_2|fss_node_order|fss_node_next_id|fss_node_catalog_ts|fss_node_config_ts) ;; *) exit 1 ;; esac
	printf '%s' "$2" > "$w/next-$1"
}
reject() {
	rm -f "$w"/next-*
	if ux_local_prepare; then echo "accepted invalid case: $1" >&2; exit 1; fi
	[ ! -f "$w/next-fss_node_1" ] && [ ! -f "$w/next-fss_node_2" ]
}
cat > "$w/add" <<'EOF'
{"action":"localNode","schema":2,"params":{"id":"1","before":"","at":"1798615902000","fields":{"type":"4","name":"Example","server":"fixture.invalid","port":"443","mode":"2","xray_network":"xhttp","xray_xhttp_mode":"stream-one","xray_network_security":"tls","xray_network_security_alpn_h3":"1","xray_uuid":"32670453-c6ed-4028-8389-4194126a5118"}}}
EOF
cp "$w/add" "$input"
printf 1798615902000 > "$w/db-fss_node_catalog_ts"
ux_local_prepare
[ "$(cat "$w/next-fss_node_order")" = 1 ] && [ "$(cat "$w/next-fss_node_next_id")" = 2 ]
[ "$(cat "$w/next-fss_node_catalog_ts")" = 1798615902001 ] && [ "$(cat "$w/next-fss_node_config_ts")" = 1 ]
cp "$w/next-fss_node_1" "$w/first"
rid=UX_fixture_retry
ux_local_prepare
cmp "$w/first" "$w/next-fss_node_1"
jq -Re '@base64d|fromjson|._source=="manual" and ._id=="1" and ._rev==1 and .xray_prot=="vless"
	and ._identity_ver=="1" and ._identity==(._identity_primary+"_"+._identity_secondary)
	and .xray_xhttp_mode=="stream-one" and .xray_network_security_alpn_h3=="1"' "$w/first" >/dev/null
# A subsequent whole-library reconciliation must preserve strict dialer IDs.
(
	KSROOT="$w"
	. ./fancyss/scripts/ss_node_common.sh
	fss_enrich_node_identity_file "$w/local-node" "$w/reconciled" "" "" "" "" ""
	cmp "$w/local-node" "$w/reconciled"
)
for mutation in '.params.fields._identity="forged"' '.params.fields.type="3"' '.params.id="3"' \
	'.params.fields._source="subscribe"' '.params.fields.port="65536"' '.params.fields.xray_network_security_alpn_h2="1"' \
	'.params.fields.xray_xhttp_mode="bogus"' '.params.fields.name="line\nbreak"' '.params.fields.xray_uuid=""'; do
	jq "$mutation" "$w/add" > "$input"
	reject "$mutation"
done
for record in '{"type":"0","server":"test.invalid","port":"443","method":"aes-256-gcm","password":"fixture"}' \
	'{"type":"1","server":"test.invalid","port":"443","method":"aes-256-cfb","password":"fixture","rss_protocol":"origin","rss_obfs":"plain"}' \
	'{"type":"3","server":"test.invalid","port":"443","v2ray_uuid":"32670453-c6ed-4028-8389-4194126a5118","v2ray_network":"ws","v2ray_network_security":"tls","v2ray_security":"auto"}' \
	'{"type":"5","server":"test.invalid","port":"443","trojan_uuid":"fixture"}' \
	'{"type":"6","naive_server":"test.invalid","naive_port":"443","naive_prot":"https","naive_user":"tester","naive_pass":"fixture"}' \
	'{"type":"7","tuic_server":"test.invalid:443","tuic_uuid":"32670453-c6ed-4028-8389-4194126a5118","tuic_password":"fixture","tuic_alpn":"h3"}' \
	'{"type":"8","hy2_server":"test.invalid","hy2_port":"443","hy2_pass":"fixture"}' \
	'{"type":"9","anytls_server":"test.invalid","anytls_port":"443","anytls_pass":"fixture"}'; do
	printf '%s' "$record" > "$w/protocol"
	jq --slurpfile p "$w/protocol" '.params.fields=($p[0]+{mode:"2",name:"fixture"})' "$w/add" > "$input"
	ux_local_prepare
	if jq -e '.params.fields.type=="7"' "$input" >/dev/null; then
		jq -Re '@base64d|fromjson|.tuic_password==null and (.tuic_json|fromjson|.relay.alpn==["h3"] and .relay.password=="fixture")' "$w/next-fss_node_1" >/dev/null
		jq '.params.fields.tuic_json="{}"' "$input" > "$w/altered"
		cp "$w/altered" "$input"
		reject raw_tuic
	fi
done
edition=lite
reject lite
edition=full
printf 1 > "$w/db-fss_node_order"
printf 2 > "$w/db-fss_node_next_id"
cp "$w/first" "$w/db-fss_node_1"
rid=UX_fixture_0002
jq '.params.id="2"' "$w/add" > "$input"
reject duplicate
jq --arg hash "$(rt_hash "$(rt_value fss_node_1)")" '.params.before=$hash|.params.fields={type:"4",name:"Updated"}' "$w/add" > "$w/edit"
cp "$w/edit" "$input"
ux_local_prepare
[ ! -f "$w/next-fss_node_order" ] && [ ! -f "$w/next-fss_node_next_id" ]
jq -Re --rawfile prior "$w/first" '(@base64d|fromjson) as $v | ($prior|@base64d|fromjson) as $old |
	$v.name=="Updated" and $v._rev==2 and $v.xray_uuid==$old.xray_uuid and $v._identity!=$old._identity
	and $v._identity_primary!=$old._identity_primary and $v._identity_secondary==$old._identity_secondary
	and $v.xray_xhttp_mode=="stream-one" and $v.xray_network_security_alpn_h3=="1"' "$w/next-fss_node_1" >/dev/null
[ "$(cat "$w/next-fss_node_config_ts")" = 1 ]
jq '.params.fields={type:"4",server:"another.invalid"}' "$w/edit" > "$input"
ux_local_prepare
jq -Re --rawfile prior "$w/first" '(@base64d|fromjson) as $v | ($prior|@base64d|fromjson) as $old |
	$v._identity_primary==$old._identity_primary and $v._identity_secondary!=$old._identity_secondary' "$w/next-fss_node_1" >/dev/null
jq -Rer '@base64d|fromjson|._identity' "$w/next-fss_node_1" > "$w/db-ss_basic_shunt_default_dialer_node_identity"
reject candidate_identity_reference
jq -Rer '@base64d|fromjson|._identity' "$w/first" > "$w/db-ss_basic_shunt_default_dialer_node_identity"
reject old_identity_reference
printf '' > "$w/db-ss_basic_shunt_default_dialer_node_identity"
cp "$w/edit" "$input"
printf 1 > "$w/db-fss_node_current"
reject active
printf '' > "$w/db-fss_node_current"
jq -nr '[{ipv6_dialer_node_id:"1"}]|tojson|@base64' > "$w/db-ss_basic_shunt_rules"
reject shunt
printf '' > "$w/db-ss_basic_shunt_rules"
jq -Rr '@base64d|fromjson|._source="subscribe"|tojson|@base64' "$w/first" > "$w/db-fss_node_1"
reject stale
jq --arg hash "$(rt_hash "$(rt_value fss_node_1)")" '.params.before=$hash' "$w/edit" > "$input"
reject subscription
echo "PASS local node preview validation, idempotent output, credential preservation and reference guards"
# A second record remains. The target must be unused, correctly bound and
# represented exactly once in the inventory. Never contact an actual DBus.
dbus() {
	[ "$1" = list ] && [ "$2" = fss_node_ ] || return 1
	for i in 1 2 3; do
		if [ -f "$w/db-fss_node_$i" ]; then
			printf 'fss_node_%s=%s\n' "$i" "$(rt_value "fss_node_$i")"
		fi
	done
}
reject_remove() {
	rm -f "$w"/next-*
	if ux_local_remove_prepare; then echo "accepted removal case: $1" >&2; exit 1; fi
	[ ! -f "$w/next-fss_node_order" ] && [ ! -f "$w/next-fss_node_1" ]
}
cp "$w/first" "$w/db-fss_node_1"
jq -Rr '@base64d|fromjson|._id="2"|._identity="other"|.server="another.invalid"|tojson|@base64' "$w/first" > "$w/db-fss_node_2"
printf '2,1' > "$w/db-fss_node_order"
printf 1 > "$w/db-ss_basic_enable"
printf 2 > "$w/db-fss_node_current"
jq -Rn --arg hash "$(rt_hash "$(rt_value fss_node_1)")" 'input|@base64d|fromjson|
	{action:"removeNode",schema:2,params:{id:"1",before:$hash,identity:._identity,uid:("local:"+._identity)}}' "$w/first" > "$w/remove"
cp "$w/remove" "$input"
ux_local_remove_prepare
[ "$(cat "$w/next-fss_node_catalog_ts")" = 1798615902001 ] && [ "$(cat "$w/next-fss_node_config_ts")" = 1 ]
[ -f "$w/next-fss_node_1" ] && [ ! -s "$w/next-fss_node_1" ] && [ "$(cat "$w/next-fss_node_order")" = 2 ]
cmp "$w/first" "$w/db-fss_node_1"
jq '.params.uid="local:other"' "$w/remove" > "$input"
reject_remove uid
cp "$w/remove" "$input"
printf 1 > "$w/db-fss_node_failover_backup"
reject_remove backup
printf '' > "$w/db-fss_node_failover_backup"
jq -r .params.identity "$w/remove" > "$w/db-ss_basic_proxy_ipv6_node_identity"
reject_remove ipv6
printf '' > "$w/db-ss_basic_proxy_ipv6_node_identity"
cp "$w/db-fss_node_2" "$w/db-fss_node_3"
reject_remove orphan
rm -f "$w/db-fss_node_3"
jq -Rr '@base64d|fromjson|._dialer_proxy="1"|tojson|@base64' "$w/db-fss_node_2" > "$w/changed"
cp "$w/changed" "$w/db-fss_node_2"
reject_remove dialer
echo "PASS removal preview order, inventory, UID and inactive reference guards"
