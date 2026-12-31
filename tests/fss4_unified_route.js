// #278. Exercise real cold-route generation in an isolated temporary directory.
// No dbus, network, Xray or administrator privileges. CI needs sh, awk and jq.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname,'..','fancyss');
const sources = ['scripts/ss_node_shunt.sh','scripts/ss_shunt_hot_reload.sh','ss/ssconfig.sh'];
const [lib,hot,service] = sources.map(file=>fs.readFileSync(path.join(root,file),'utf8').replace(/\r\n/g,'\n'));
function fn(text,name) {
    const start=text.indexOf('\n'+name+'()'), end=text.indexOf('\n}',start);
    assert.ok(start>=0 && end>start,name);
    return text.slice(start,end+2);
}
// The public entrypoints must guard before any legacy switch/write can start.
for (const [source,name,before] of [[hot,'hot_switch_default_node','hot_ensure_state_dir'],
    [hot,'hot_reload_apply','hot_build_next_state'],[hot,'hot_reload_revert','dbus set'],
    [service,'failover_switch','fss_get_current_node_id']]) {
    const f=fn(source,name);
    assert.ok(f.includes('ss_basic_shunt_unified') && f.indexOf('ss_basic_shunt_unified')<f.indexOf(before),name);
}
const builder=fn(lib,'fss_shunt_build_xray_config');
for (const entry of ['dns_relay','status_probe','webrtc'])
    assert.match(builder,new RegExp('fss_shunt_emit_'+entry+'_route_rule [^\\n]*"\\$current_tag"'));
assert.ok(builder.includes('current_tag="$default_outbound_tag"'));
assert.ok(builder.includes('current_tag=reject'));
assert.ok(fn(service,'detect_ip').includes('ss_basic_shunt_default_node'));
assert.ok(!fn(lib,'fss_shunt_unified_identity_matches').includes('dbus set'));
console.log('unified route source contract OK');

const sh=process.env.FSS_TEST_SH || 'sh';
function run(args,cwd,input) {
    return spawnSync(sh,args,{cwd,input,encoding:'utf8',timeout:60000});
}
if (process.platform==='win32' && !process.env.FSS_TEST_SH && run(['-c','exit 0']).status!==0) {
    console.warn('SKIP isolated route generation (no POSIX shell on Windows)');
    process.exit(0);
}
// The fallback cron entry rebuilt during a service restart must match the subscription editor.
const cronBody=fn(service,"write_cron_job");
const cronStart=cronBody.indexOf("if is_cron_int_range \"${ss_basic_node_update_hr}\"");
const cronEnd=cronBody.indexOf("\n\t\t\tfi",cronStart);
assert.ok(cronStart>=0 && cronEnd>cronStart);
const cronFixture=[fn(service,"subscription_cron_weekday"),fn(service,"is_cron_int_range"),
    "ss_basic_node_update_hr=6; echo_date() { :; }; cru() { echo \"$3\"; }",
    "rebuild() { local sub_cron_day; ss_basic_node_update_day=$1;",
    cronBody.slice(cronStart,cronEnd)+"\nfi\n}",
    "for dow in 0 1 2 3 4 5 6 7 8 invalid; do rebuild \"$dow\"; done"].join("\n");
const cronTest=run(["-s"],root,cronFixture);
assert.equal(cronTest.status,0,cronTest.stderr);
assert.deepEqual(cronTest.stdout.trim().split("\n"),["*","1","2","3","4","5","6","0"].map(d=>
    "0 6 * * "+d+" /koolshare/scripts/ss_node_subscribe.sh fancyss 3"));
console.log("PASS subscription schedule on service restart, including daily and Sunday");
for (const file of sources) {
    const r=run(['-n',file],root);
    assert.equal(r.status,0,file+' '+(r.error || r.stderr));
}
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-routes-'));
try {
    fs.writeFileSync(path.join(tmp,'routes.sh'),lib);
    fs.writeFileSync(path.join(tmp,'netflix.domains'),'domain:netflix.invalid\n');
    fs.writeFileSync(path.join(tmp,'active'),'netflix|3|netflix.domains|custom|custom|\n');
    fs.writeFileSync(path.join(tmp,'targets'),'3\n');
    fs.writeFileSync(path.join(tmp,'v6'),'netflix|REJECT\n');
    for (const id of ['1','2','2_d0','2_d4','3','4','5','9']) {
        fs.writeFileSync(path.join(tmp,id+'_outbounds.json'),JSON.stringify({tag:'proxy'+id,protocol:'freedom'}));
    }
    const blobs=[2,4,5].map(id=>'fss_node_'+id+') echo '+Buffer.from(JSON.stringify({
        _id:id,_schema:2,_identity:'uid-'+id
    })).toString('base64')+' ;;').join('\n');
    const checks=[
        fn(hot,'hot_switch_default_node'),fn(hot,'hot_reload_apply'),fn(hot,'hot_reload_revert'),
        fn(service,'failover_switch'),fn(service,'check_frn_public_ip')
    ].join('\n');
    const script=String.raw`
KSROOT=./no-router
dbus() {
    case "$1" in export) return 0 ;; get) ;; *) echo "$1" >> unauthorized; return 1 ;; esac
    case "$2" in
        fss_data_schema) echo "$storageFormat" ;;
        fss_node_order) echo '1,2,3,4,5,9' ;;
        ss_basic_shunt_default_node_identity) echo "$expected" ;;
        ssconf_basic__identity_2) echo uid-2 ;;
        ssconf_basic__identity_4) echo uid-4 ;;
        ${blobs}
    esac
}
. ./routes.sh
${checks}
fss_pick_jq_bin() { echo jq; }
fss_shunt_node_supported() { case "$1" in 1|2|3|4|5|9) return 0 ;; *) return 1 ;; esac; }
fss_shunt_get_current_node_id() { echo 1; }
fss_shunt_get_active_rule_count() { echo 1; }
fss_shunt_get_first_rule_target_id() { echo 3; }
fss_shunt_prepare_runtime() { :; }
fss_shunt_prepare_outbound_cache() { :; }
fss_shunt_write_hot_reload_state() { :; }
fss_shunt_rule_ipv6_requested() { return 0; }
fss_shunt_log() { :; }
hot_log() { :; }
echo_date() { :; }
gen_xray_dns_inbound() { echo '{"tag":"dns_udp_1055"},' >> "$1"; }
has_dns_udp_relay_targets() { return 0; }
iter_dns_udp_relay_targets() { printf '1055\037test\n'; }
FSS_SHUNT_RUNTIME_OUTBOUND_DIR=.
FSS_SHUNT_RUNTIME_ACTIVE_FILE=active
FSS_SHUNT_RUNTIME_TARGET_FILE=targets
FSS_SHUNT_RUNTIME_IPV6_FILE=v6
FSS_SHUNT_RUNTIME_CHAIN_DEP_FILE=deps
ss_basic_mode=7
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_node=9
ss_basic_block_webrtc=1
ss_basic_block_webrtc_action=proxy
ss_basic_shunt_default_node=2
ss_basic_shunt_default_dialer_node=4
ss_basic_shunt_default_dialer_node_identity=uid-4
expected=uid-2
storageFormat=1
ss_basic_shunt_unified=0
fss_get_node_identity_by_id() { echo "uid-$1"; }
fss_shunt_build_xray_config legacy 1 || exit 1
ss_basic_shunt_unified=1
hot_reload_apply
[ "$?" = 10 ] || exit 2
hot_reload_revert && exit 3
hot_switch_default_node 5 && exit 4
failover_switch switch_next 2 5 && exit 5
for storageFormat in 1 2; do
    expected=uid-2
    [ "$(fss_shunt_get_default_node_id)" = 2 ] || exit 6
    fss_shunt_build_xray_config "chain-$storageFormat" 1 || exit 7
    expected=reused
    fss_shunt_build_xray_config stale 1 && exit 8
done
expected=uid-2
ss_basic_shunt_default_dialer_node_identity=uid-2
ss_basic_shunt_default_dialer_node=2
fss_shunt_build_xray_config cycle 1 && exit 9
ss_basic_shunt_default_dialer_node=4
fss_shunt_build_xray_config wrongfront 1 && exit 10
ss_basic_shunt_default_dialer_node_identity=
ss_basic_shunt_default_dialer_node=NONE
ss_basic_proxy_ipv6_outbound=node
fss_shunt_build_xray_config nofront 1 || exit 11
ss_basic_shunt_default_node=5
expected=uid-5
ss_basic_shunt_default_dialer_node=
ss_basic_proxy_ipv6_outbound=direct
fss_shunt_build_xray_config changed 1 || exit 12
ss_basic_proxy_ipv6_outbound=reject
fss_shunt_build_xray_config reject6 1 || exit 13
ss_basic_proxy_ipv6_outbound=follow
expected=
ss_basic_shunt_default_node=DIRECT
fss_shunt_build_xray_config direct 1 || exit 14
check_frn_public_ip || exit 15
FSS_SHUNT_RUNTIME_ACTIVE_FILE=absent
fss_shunt_build_xray_config empty 1 && exit 16
ss_basic_shunt_default_node=REJECT
fss_shunt_build_xray_config invalid 1 && exit 17
ss_basic_shunt_default_node=2
expected=uid-2
ss_basic_shunt_default_dialer_node=4
ss_basic_shunt_default_dialer_node_identity=uid-4
rm -f 2_d4_outbounds.json
fss_shunt_build_xray_config missing 1 && exit 18
exit 0
`;
    const r=run(['-s'],tmp,script);
    assert.equal(r.status,0,String(r.error || r.stderr));
    const exists=name=>fs.existsSync(path.join(tmp,name));
    for (const file of ['unauthorized','stale','cycle','wrongfront','empty','invalid','missing']) assert.ok(!exists(file),file);
    for (const [file,fallback,internal,probe6] of [
        ['legacy','proxy2_d4','proxy1',null],
        ['chain-1','proxy2_d4','proxy2_d4','proxy2_d4'],
        ['chain-2','proxy2_d4','proxy2_d4','proxy2_d4'],
        ['nofront','proxy2_d0','proxy2_d0','proxy9'],
        ['changed','proxy5','proxy5','reject'],
        ['reject6','proxy5','proxy5','reject'],
        ['direct','direct','reject','reject']
    ]) {
        const cfg=JSON.parse(fs.readFileSync(path.join(tmp,file),'utf8'));
        const rules=cfg.routing.rules;
        const byTag=tag=>rules.filter(r=>r.ruleTag===tag);
        const index=tag=>rules.findIndex(r=>r.ruleTag===tag);
        function target(tag,out) {
            assert.deepEqual(byTag(tag).map(r=>r.outboundTag),[out],file+' '+tag);
            assert.equal(cfg.outbounds.filter(o=>o.tag===out).length,1);
        }
        target('fss_default',fallback);
        assert.equal(rules.at(-1).ruleTag,'fss_default');
        target('fss_netflix_domain','proxy3');
        target('fss_netflix_domain_v6','reject');
        for (const tag of ['fss_in_socks','fss_in_dns_udp','fss_in_status_probe','fss_webrtc']) {
            target(tag,internal);
            assert.ok(index(tag)<index('fss_netflix_domain_v6'));
        }
        if (probe6) {
            target('fss_in_status_probe_v6',probe6);
            assert.ok(index('fss_in_status_probe_v6')<index('fss_netflix_domain_v6'));
            assert.ok(!cfg.outbounds.some(o=>o.tag==='proxy1'));
        } else assert.equal(byTag('fss_in_status_probe_v6').length,0);
    }
    console.log('unified route offline generation OK');
} finally {
    fs.rmSync(tmp,{recursive:true,force:true});
}
