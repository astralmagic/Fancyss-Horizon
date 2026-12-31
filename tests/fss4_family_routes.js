'use strict';
// #289. Exercise the real WebRTC route emitter. Legacy builders keep their
// per-service IPv6 order and unified builders put dedicated traffic first.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const lib=fs.readFileSync('fancyss/scripts/ss_node_shunt.sh','utf8').replace(/\r\n/g,'\n');
function extract(name) {
    const i=lib.indexOf('\n'+name+'()'), j=lib.indexOf('\n}',i);
    assert.ok(i>0 && j>i,name);
    return lib.slice(i,j+2);
}
const build=extract('fss_shunt_build_xray_config');
const rtc='fss_shunt_emit_webrtc_route_rule "${current_id}" 1 "$current_tag"';
const service=build.indexOf('fss_shunt_emit_routing_rules_json');
assert.ok(build.indexOf(rtc)>0 && build.indexOf(rtc)<service && build.lastIndexOf(rtc)>service);
assert.ok(build.includes('!= 7:1 ] && [ -s "${FSS_SHUNT_RUNTIME_IPV6_FILE:-}" ]'));
if (process.platform!=='linux') {
    console.log('PASS #289 route order contract, SKIP shell fixtures on this platform');
    process.exit(0);
}
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-family-routes-'));
try {
    for (const f of ['2_outbounds.json','5_outbounds.json','ipv6']) fs.writeFileSync(path.join(dir,f),'fixture');
    const script=['fss_shunt_get_ipv6_outbound_mode','fss_shunt_get_webrtc_proxy_target',
        'fss_shunt_emit_webrtc_route_rule'].map(extract).join('\n')+String.raw`
fss_shunt_node_supported() { [ "$1" = 2 ] || [ "$1" = 5 ]; }
fss_shunt_unified_identity_matches() { [ "$2" = "id-$1" ]; }
fss_shunt_needs_ipv6_inbound() { [ "$separate" = 1 ]; }
fss_shunt_global_ipv6_outbound_tag() { echo proxy5; }
FSS_SHUNT_RUNTIME_OUTBOUND_DIR=.
FSS_SHUNT_RUNTIME_IPV6_FILE=ipv6
ss_basic_mode=7
ss_basic_shunt_unified=1
ss_basic_block_webrtc=1
ss_basic_block_webrtc_action=proxy
ss_basic_proxy_ipv6_outbound=follow
separate=1
emit() { fss_shunt_emit_webrtc_route_rule 1 "$2" proxy2_d0 > "$1"; }
emit four 0
emit follow 1
ss_basic_proxy_ipv6_outbound=node
emit global 1
ss_basic_proxy_ipv6_outbound=direct
emit direct 1
ss_basic_proxy_ipv6_outbound=reject
emit blocked 1
ss_basic_block_webrtc_node=2
ss_basic_block_webrtc_node_identity=id-2
ss_basic_block_webrtc_ports=all
emit fixed4 0
emit fixed6 1
ss_basic_block_webrtc_node_identity=old
emit recycled 1
ss_basic_block_webrtc_ipv6=0
emit only4 1
ss_basic_block_webrtc_ipv6=1
separate=0
emit shared 1
separate=1
ss_basic_shunt_unified=0
emit legacy6 1
emit legacy4 0
ss_basic_proxy_ipv6_outbound=follow
emit legacyFollow 1
`;
    const r=spawnSync('/bin/sh',['-s'],{cwd:dir,input:script,encoding:'utf8'});
    assert.equal(r.status,0,r.stderr);
    const read=f=>fs.readFileSync(path.join(dir,f),'utf8');
    for(const [f,out] of Object.entries({four:'proxy2_d0',follow:'proxy2_d0',global:'proxy5',direct:'reject',
        blocked:'reject',fixed4:'proxy2',fixed6:'proxy2',recycled:'reject',legacy4:'proxy2',legacyFollow:'proxy2'})) {
        const row=JSON.parse(read(f));
        assert.equal(row.outboundTag,out,f);assert.equal(row.network,'udp');
        assert.equal(row.ruleTag,['four','fixed4','legacy4'].includes(f)?'fss_webrtc':'fss_webrtc_v6');
    }
    for (const f of ['only4','shared','legacy6']) assert.equal(read(f),'');
    assert.equal(JSON.parse(read('fixed6')).port,undefined);
    assert.equal(JSON.parse(read('four')).port,'3478-3481,5349,19302-19309');
    console.log('PASS #289 per-family WebRTC bindings and legacy fallbacks');
} finally {fs.rmSync(dir,{recursive:true,force:true});}
