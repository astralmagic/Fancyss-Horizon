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
	'{"type":"10","server":"mesh.invalid","port":"443","l3_proto":"masque","masque_mode":"standard","masque_alpn":"h2","masque_user":"lab","masque_pass":"fixture","masque_ip_stack":"dual"}' \
	'{"type":"10","server":"wire.invalid","port":"51820","l3_proto":"wireguard","wg_secret_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","wg_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","wg_local_addr":"10.4.0.2/32","wg_mtu":"1280","wg_fm_mode":"0"}' \
	'{"type":"9","anytls_server":"test.invalid","anytls_port":"443","anytls_pass":"fixture"}'; do
	printf '%s' "$record" > "$w/protocol"
	jq --slurpfile p "$w/protocol" '.params.fields=($p[0]+{mode:"2",name:"fixture"})' "$w/add" > "$input"
	ux_local_prepare
	# All supported legacy records use the same canonical input as schema 2.
	# Only declared base64 fields change representation on disk.
	(
		schema=1
		node_id=1
		action=localNode
		dbus() { [ "$1" = list ] && [ "$2" = ssconf_basic_ ]; }
		ux_stage() {
			case "$1" in fss_node_catalog_ts|fss_node_config_ts) ;; *) ux_legacy_key "$1" || exit 1 ;; esac
			printf '%s' "$2" > "$w/legacy-$1"
		}
		jq '.schema=1' "$input" > "$w/legacy-input"
		input="$w/legacy-input"
		ux_local_prepare
		case "$(cat "$w/legacy-ssconf_basic_type_1")" in
		0|1) [ "$(cat "$w/legacy-ssconf_basic_password_1")" = Zml4dHVyZQ== ] ;;
		3) [ "$(cat "$w/legacy-ssconf_basic_v2ray_uuid_1")" = 32670453-c6ed-4028-8389-4194126a5118 ] ;;
		5) [ "$(cat "$w/legacy-ssconf_basic_trojan_uuid_1")" = fixture ] ;;
		6) [ "$(cat "$w/legacy-ssconf_basic_naive_pass_1")" = Zml4dHVyZQ== ] ;;
		7) jq -Re '@base64d|fromjson|.relay.password=="fixture" and .relay.alpn==["h3"]' "$w/legacy-ssconf_basic_tuic_json_1" >/dev/null ;;
		8) [ "$(cat "$w/legacy-ssconf_basic_hy2_pass_1")" = fixture ] ;;
		9) [ "$(cat "$w/legacy-ssconf_basic_anytls_pass_1")" = fixture ] ;;
		10)
			case "$(cat "$w/legacy-ssconf_basic_l3_proto_1")" in
			masque) [ "$(cat "$w/legacy-ssconf_basic_masque_pass_1")" = Zml4dHVyZQ== ] ;;
			wireguard) [ "$(base64 -d < "$w/legacy-ssconf_basic_wg_secret_key_1")" = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= ] ;;
			*) exit 1 ;;
			esac ;;
		*) exit 1 ;;
		esac
	)
	if jq -e '.params.fields.type=="10"' "$input" >/dev/null; then
		jq -Re --slurpfile p "$w/protocol" '(@base64d|fromjson) as $v | $v.l3_proto==$p[0].l3_proto and
			$v.wg_secret_key==$p[0].wg_secret_key and $v.masque_pass==$p[0].masque_pass' "$w/next-fss_node_1" >/dev/null
		edition=lite
		ux_local_prepare
		edition=full
		cp "$input" "$w/original-l3"
		jq '.params.fields.l3_finalmask_json="{}"' "$w/original-l3" > "$input"
		reject unsupported_l3_extension
		jq '.params.fields|=if .l3_proto=="wireguard" then .wg_mtu="64" else .masque_alpn="http" end' "$w/original-l3" > "$input"
		reject invalid_l3_record
		jq '.params.fields|=if .l3_proto=="wireguard" then .masque_pass="bad" else .wg_secret_key="bad" end' "$w/original-l3" > "$input"
		reject mixed_l3_fields
	fi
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
# The credential and unedited transport fields stay on the router. The
# source can be active; only an unoccupied new local ID may be written.
method=workspace.preview
dbus() {
	[ "$1" = list ] && [ "$2" = fss_node_ ] || return 1
	printf 'fss_node_1=%s\n' "$(rt_value fss_node_1)"
	if [ -f "$w/db-fss_node_2" ]; then printf 'fss_node_2=%s\n' "$(rt_value fss_node_2)"; fi
}
jq -Rr '@base64d|fromjson|._source="subscribe"|._source_scope="profile_p1"|._profile_id="p1"|
	._uid="stable-source"|._identity="source-one"|._source_url_hash="private-hash"|.group="travel"|
	.xray_show="0"|.xray_network_path="/old"|tojson|@base64' "$w/first" > "$w/db-fss_node_1"
printf 1 > "$w/db-fss_node_current"
jq --arg digest "$(rt_hash "$(rt_value fss_node_1)")" '.params.id="2" |
	.params.copyFrom={id:"1",identity:"source-one",source:"p1",uid:"stable-source",blob:$digest} |
	.params.fields={type:"4",name:"Local copy",xray_network_path:"/new"}' "$w/add" > "$w/copy-request"
cp "$w/copy-request" "$input"
ux_local_prepare || { echo "schema 2 subscription copy rejected" >&2; exit 1; }
jq -Re '@base64d|fromjson|._source=="manual" and ._source_scope=="local" and ._id=="2" and ._rev==1 and
	._uid==null and ._profile_id=="" and ._source_url_hash=="" and ._airport_identity=="local" and .group==null and ._identity!="source-one" and
	.xray_uuid=="32670453-c6ed-4028-8389-4194126a5118" and .xray_network_path=="/new" and .xray_xhttp_mode=="stream-one"' \
	"$w/next-fss_node_2" >/dev/null
echo "PASS schema 2 subscription copy, detached identity and preserved connection"
cp "$w/next-fss_node_2" "$w/db-fss_node_2"
reject orphan_copy
rm -f "$w/db-fss_node_2"
for change in '.params.copyFrom.id="2"' '.params.copyFrom.uid="mismatch"' '.params.copyFrom.source="other"' \
	'.params.copyFrom.identity="changed"' '.params.copyFrom.blob=("0"*64)' '.params.before=("0"*64)' \
	'.params.fields.xray_network_path="/old"' '.params.fields._profile_id="other"' '.params.copyFrom.fields={}' \
	'.params.fields.type="5"'; do
	jq "$change" "$w/copy-request" > "$input"
	reject forged_copy
done
cp "$w/copy-request" "$input"
cp "$w/first" "$w/db-fss_node_1"
jq --arg digest "$(rt_hash "$(rt_value fss_node_1)")" '.params.copyFrom.blob=$digest' "$w/copy-request" > "$input"
reject manual_source
: > "$w/db-fss_node_current"
# Ignore an opaque peer's endpoint, never its identity or dialer references.
# This is an ordinary addition. Do not reuse the rejected copyFrom binding.
jq '.params.id="2"' "$w/add" > "$input"
jq -nr '{_schema:2,_id:"1",_identity:"opaque",type:"4",xray_use_json:"1",xray_json:"{}"}|tojson|@base64' > "$w/db-fss_node_1"
ux_local_prepare || { echo "add alongside an opaque peer rejected" >&2; exit 1; }
cp "$w/next-fss_node_2" "$w/db-fss_node_2"
printf '1,2' > "$w/db-fss_node_order"
jq --arg h "$(rt_hash "$(rt_value fss_node_2)")" '.params.id="2"|.params.before=$h|.params.fields={type:"4",name:"Opaque peer edit"}' "$w/add" > "$input"
ux_local_prepare
jq -Rr '@base64d|fromjson|._dialer_proxy="2"|tojson|@base64' "$w/db-fss_node_1" > "$w/changed"
cp "$w/changed" "$w/db-fss_node_1"
reject opaque_dialer
printf 1 > "$w/db-fss_node_order"
rm -f "$w/db-fss_node_2"
cp "$w/first" "$w/db-fss_node_1"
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

# Schema 1 uses one numbered key per field, never a node blob. Keep a
# separate inventory to exercise creation, recovery and stale rebinding.
schema=1
action=localNode
node_id=1
rt_sha() { sha256sum | awk '{print $1}'; }
dbus() {
	[ "$1" = list ] && [ "$2" = ssconf_basic_ ] || return 1
	cat "$w/legacy-live"
}
ux_stage() {
	case "$1" in fss_node_catalog_ts|fss_node_config_ts) ;; *) ux_legacy_key "$1" || exit 1 ;; esac
	printf '%s' "$2" > "$w/next-$1"
}
legacy_reject() {
	rm -f "$w"/next-*
	if [ "$action" = removeNode ]; then
		if ux_local_remove_prepare; then echo "accepted legacy removal: $1" >&2; exit 1; fi
	else
		if ux_local_prepare; then echo "accepted legacy mutation: $1" >&2; exit 1; fi
	fi
	[ ! -f "$w/next-fss_node_catalog_ts" ]
}
legacy_hash() {
	ux_legacy_projection > "$w/legacy-all"
	awk -F= -v id="$node_id" '$1 ~ ("_" id "$")' "$w/legacy-all" | rt_sha
}
legacy_commit() {
	for f in "$w"/next-ssconf_basic_*; do
		printf '%s=%s\n' "${f##*/next-}" "$(cat "$f")" >> "$w/legacy-live"
	done
	rm -f "$w"/next-*
}
for key in ssconf_basic_node ssconf_basic_name_2 ssconf_basic_name_01 ssconf_basic_name_1_1 \
	ssconf_basic_group_1 ssconf_basic__profile_id_1 ssconf_basic_xray_json_1 fss_node_1; do
	if ux_legacy_key "$key"; then echo "unsafe legacy field: $key" >&2; exit 1; fi
done
ux_legacy_key ssconf_basic__identity_1
rm -f "$w"/next-*
: > "$w/legacy-live"
: > "$w/db-fss_node_current"
: > "$w/db-ss_basic_enable"
jq '.schema=1' "$w/add" > "$input"
ux_local_prepare
[ "$(cat "$w/next-ssconf_basic_name_1")" = Example ]
[ "$(cat "$w/next-ssconf_basic_xray_network_security_alpn_h3_1")" = 1 ]
[ "$(cat "$w/next-ssconf_basic_xray_xhttp_mode_1")" = stream-one ]
[ "$(cat "$w/next-ssconf_basic_xray_prot_1")" = vless ]
[ -s "$w/next-ssconf_basic__identity_1" ]
[ ! -f "$w/next-fss_node_1" ] && [ ! -f "$w/next-ssconf_basic_node" ]
[ ! -f "$w/next-ssconf_basic__schema_1" ]
legacy_commit
legacy_reject occupied
node_id=2
jq '.schema=1|.params.id="2"' "$w/add" > "$input"
legacy_reject duplicate
cp "$w/legacy-live" "$w/single"
printf '%s\n' ssconf_basic_group_1=travel ssconf_basic_xray_show_1=0 >> "$w/legacy-live"
node_id=1
orig_hash="$(legacy_hash)"
node_id=2
jq --arg hash "$orig_hash" --arg ident "$(sed -n 's/^ssconf_basic__identity_1=//p' "$w/legacy-live")" '
	.schema=1|.params.copyFrom={id:"1",blob:$hash,identity:$ident,uid:("group:travel:"+$ident),source:"group:travel"}' \
	"$w/copy-request" > "$input"
ux_local_prepare || { echo "schema 1 subscription copy rejected" >&2; exit 1; }
[ "$(cat "$w/next-ssconf_basic_xray_uuid_2")" = 32670453-c6ed-4028-8389-4194126a5118 ]
[ "$(cat "$w/next-ssconf_basic_xray_network_path_2")" = /new ]
[ ! -e "$w/next-ssconf_basic_group_2" ]
echo "PASS schema 1 subscription copy, detached identity and preserved connection"
printf '%s\n' ssconf_basic_xray_network_path_1=/changed >> "$w/legacy-live"
legacy_reject changed_source
jq '.schema=1|.params.id="2"' "$w/add" > "$input"
printf '%s\n' ssconf_basic_name_1=Opaque ssconf_basic_type_1=4 ssconf_basic_xray_use_json_1=1 \
	ssconf_basic_xray_json_1=e30= ssconf_basic__identity_1=opaque > "$w/legacy-live"
ux_local_prepare
legacy_commit
jq --arg h "$(legacy_hash)" '.schema=1|.params.id="2"|.params.before=$h|.params.fields={type:"4",name:"Opaque peer edit"}' "$w/add" > "$input"
ux_local_prepare
printf '%s\n' ssconf_basic__dialer_proxy_1=2 >> "$w/legacy-live"
legacy_reject opaque_dialer
cp "$w/single" "$w/legacy-live"
jq '.schema=1|.params.id="2"|.params.fields={type:"0",mode:"2",name:"Two",server:"another.invalid",port:"443",
	method:"aes-256-gcm",password:"sample=",ss_obfs:"http",ss_obfs_host:"host.invalid"}' "$w/add" > "$input"
ux_local_prepare
[ "$(cat "$w/next-ssconf_basic_password_2")" = "c2FtcGxlPQ==" ]
identity="$(cat "$w/next-ssconf_basic__identity_2")"
legacy_commit
cp "$w/legacy-live" "$w/legacy-pair"
hash="$(legacy_hash)"
jq --arg hash "$hash" '.schema=1|.params.id="2"|.params.before=$hash|.params.fields={type:"0",name:"Edited",ss_obfs_host:""}' \
	"$w/add" > "$w/legacy-edit"
cp "$w/legacy-edit" "$input"
ux_local_prepare
[ "$(cat "$w/next-ssconf_basic_password_2")" = "c2FtcGxlPQ==" ]
[ "$(cat "$w/next-ssconf_basic_name_2")" = Edited ]
[ "$(cat "$w/next-ssconf_basic__identity_2")" != "$identity" ]
[ -f "$w/next-ssconf_basic_ss_obfs_host_2" ] && [ ! -s "$w/next-ssconf_basic_ss_obfs_host_2" ]
printf 2 > "$w/db-ssconf_basic_node"
legacy_reject active
printf 1 > "$w/db-ssconf_basic_node"
printf '%s' "$identity" > "$w/db-ss_basic_shunt_default_node_identity"
legacy_reject identity
: > "$w/db-ss_basic_shunt_default_node_identity"
jq -nr '[{ipv6_dialer_node_id:"2"}]|tojson|@base64' > "$w/db-ss_basic_shunt_rules"
legacy_reject shunt
: > "$w/db-ss_basic_shunt_rules"
printf '%s\n' 'ssconf_basic__dialer_proxy_1=2' >> "$w/legacy-live"
legacy_reject chain
sed 's/^ssconf_basic_name_2=.*/ssconf_basic_name_2=Changed/' "$w/legacy-pair" > "$w/legacy-live"
legacy_reject stale
printf '%s\n' 'ssconf_basic_ping_2=200' >> "$w/legacy-live"
printf '%s\n' '[{"key":"ssconf_basic_name_2","before":"Two","exists":true},{"key":"ssconf_basic_ping_2","before":"","exists":false}]' > "$w/image"
ux_legacy_projection recover > "$w/legacy-recovered"
LC_ALL=C sort -t '=' -k1,1 "$w/legacy-pair" > "$w/legacy-sorted"
cmp "$w/legacy-recovered" "$w/legacy-sorted"
cp "$w/legacy-pair" "$w/legacy-live"
printf '%s\n' 'ssconf_basic_group_2=Subscription' >> "$w/legacy-live"
jq --arg hash "$(legacy_hash)" '.params.before=$hash' "$w/legacy-edit" > "$input"
legacy_reject subscription
sed '/^ssconf_basic__identity_2=/d' "$w/legacy-pair" > "$w/legacy-live"
jq --arg hash "$(legacy_hash)" '.params.before=$hash' "$w/legacy-edit" > "$input"
legacy_reject anonymous
cp "$w/legacy-pair" "$w/legacy-live"
action=removeNode
printf 1 > "$w/db-ss_basic_enable"
jq -n --arg hash "$hash" --arg ident "$identity" '{action:"removeNode",schema:1,
	params:{id:"2",before:$hash,identity:$ident,uid:("local:"+$ident)}}' > "$w/legacy-remove"
jq '.params.uid="local:wrong"' "$w/legacy-remove" > "$input"
legacy_reject uid
cp "$w/legacy-remove" "$input"
printf '%s\n' 'ssconf_basic_ping_2=' >> "$w/legacy-live"
legacy_reject empty_key
cp "$w/legacy-pair" "$w/legacy-live"
printf 2 > "$w/db-ss_failover_s4_3"
legacy_reject backup
: > "$w/db-ss_failover_s4_3"
ux_local_remove_prepare
[ ! -f "$w/next-ssconf_basic_name_1" ]
while IFS='=' read -r key rest; do
	case "$key" in *_2) [ -f "$w/next-$key" ] && [ ! -s "$w/next-$key" ] ;; esac
done < "$w/legacy-live"
[ -s "$w/next-fss_node_catalog_ts" ] && [ -s "$w/next-fss_node_config_ts" ]
echo "PASS legacy local node creation, scoped field writes, credential preservation, recovery and removal guards"
