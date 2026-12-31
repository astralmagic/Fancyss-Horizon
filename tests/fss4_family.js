'use strict';
// Staged-only transactions and isolated runtime evidence. Never run firmware.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const source=fs.readFileSync('fancyss/scripts/ss_fss4_family.sh','utf8');
assert.doesNotMatch(source,/dbus\s+(?:set|remove)|\.\/ssconfig|eval\s/);
if (process.platform!=='linux') {
    console.log('PASS #289 transaction isolation, SKIP Linux shell fixtures');
    process.exit(0);
}
const root=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-family-'));
const file=k=>path.join(root,k);
const write=(k,v)=>fs.writeFileSync(file(k),v);
const read=k=>fs.readFileSync(file(k),'utf8');
const program=String.raw`
. ./fancyss/scripts/ss_fss4_devices.sh
. ./fancyss/scripts/ss_fss4_family.sh
jq=jq; w="$root"; input="$w/request"; config="$w/xray"; action=family; mode=7
rt_value() { jq -r --arg k "$1" '.[$k] // ""' "$w/db"; }
ux_stage() { jq -cn --arg k "$1" --arg v "$2" '{($k):$v}' >> "$w/changes"; }
rt_node() { jq -e --arg id "$1" --arg role "$2" '.[$role] | .uid=="local:id-"+$id and .source=="local" and .identity=="id-"+$id' "$input" >/dev/null; }
ux_rule_chain() { [ "$2" = "id-$1" ]; }
ux_rule_read() { printf '[]\n' > "$2"; }
ux_rule_table() { return 0; }
ux_rule_verify() { return 0; }
: > "$w/changes"
ux_family_prepare || exit 17
[ "$check" = 1 ] || exit 0
# Feed the real capture and verification paths deterministic firewall rows.
jq -s 'add' "$w/db" "$w/changes" > "$w/new" && cp "$w/new" "$w/db" || exit 18
fixture_fw() {
    [ "$2" = -t ] && [ "$4" = -S ] || return 1
    case "$1" in 4) base=SHADOWSOCKS ;; 6) base=SHADOWSOCKS6 ;; esac
    case "$5" in
        "") cat "$w/in-$1-$3" ;;
        "$base")
            if [ -f "$w/acl-$1-$3" ]; then cat "$w/acl-$1-$3"
            elif [ "$3" = nat ]; then printf '%s_SHU\n' "-A $base -p tcp -j $base"
            else echo "-A $base -p udp -j RETURN"; fi ;;
        PREROUTING) if [ "$3" = nat ]; then echo "-A PREROUTING -p tcp -j $base"
            else echo "-A PREROUTING -p udp -j $base"; fi ;;
        FORWARD) echo "-A FORWARD -p udp -m udp --dport 443 -j $base" ;;
        *) return 1 ;;
    esac
}
iptables() { fixture_fw 4 "$@"; }
ip6tables() { fixture_fw 6 "$@"; }
cp "$w/var/run/fss_ipv6_runtime.state" "$w/oldstate"
ux_family_snapshot before || exit 19
cp "$w/nextstate" "$w/var/run/fss_ipv6_runtime.state"
ux_family_verify || exit 20
cp "$w/oldstate" "$w/var/run/fss_ipv6_runtime.state"
ux_family_snapshot restore || exit 21
`;
const db={ss_basic_mode:'7',ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'1',ss_basic_shunt_default_node_identity:'id-1',
    ss_basic_proxy_ipv6:'1',ss_basic_proxy_ipv6_outbound:'follow',ss_basic_proxy_ipv6_priority:'override',
    ss_basic_block_webrtc:'0',ss_basic_block_webrtc_action:'proxy',ss_basic_block_webrtc_node:'2',
    ss_basic_block_webrtc_node_identity:'id-2',ss_basic_block_webrtc_ipv6:'1'};
const target={id:'2',uid:'local:id-2',source:'local',identity:'id-2',blob:''};
const dual={page:'dual',enabled:'1',outbound:'node',priority:'override',target};
const rtc={page:'rtc',enabled:'1',action:'proxy',ports:'common',ipv6:'1',target};
const runtime='RUNTIME_MODE=tproxy_v6\nWAIT_STATE=ready\nCONFIG_VER=1|7|1|1|node|2|override|1|1\nGENERATION=2.11\n';
function run(params,overrides={},check=0,expected=0,state=runtime) {
    write('request',JSON.stringify({params}));write('db',JSON.stringify({...db,...overrides}));
    write('var/run/fss_ipv6_runtime.state','GENERATION=1.10\nWAIT_STATE=ready\n');write('nextstate',state);
    const r=spawnSync('/bin/sh',['-c',program],{env:{...process.env,root,check:String(check)},encoding:'utf8'});
    assert.equal(r.status,expected,JSON.stringify(params)+' '+r.stderr);
    if (expected===0) return Object.assign({},...read('changes').trim().split('\n').map(k=>JSON.parse(k)));
}
try {
    fs.mkdirSync(file('koolshare/res'),{recursive:true});fs.mkdirSync(file('var/run'),{recursive:true});
    write('koolshare/res/shunt_manifest.json.js','var SHUNT_PRESET_MANIFEST = [{"id":"demo"}];\n');
    assert.deepEqual(run({page:'dual',enabled:'0'}),{ss_basic_proxy_ipv6:'0'});
    assert.deepEqual(run({page:'rtc',enabled:'0'}),{ss_basic_block_webrtc:'0'});
    assert.equal(run(dual).ss_basic_proxy_ipv6_node_identity,'id-2');
    assert.equal(run({...dual,target:'',outbound:'direct'}).ss_basic_proxy_ipv6_node,undefined);
    assert.equal(run({...dual,target:'',outbound:'follow',priority:''}).ss_basic_proxy_ipv6_priority,undefined);
    assert.equal(run(rtc).ss_basic_block_webrtc_node_identity,'id-2');
    assert.equal(run({...rtc,target:''}).ss_basic_block_webrtc_node_identity,'');
    assert.equal(run({...rtc,target:'',action:'reject'}).ss_basic_block_webrtc_node,undefined);
    for(const bad of [{...dual,target:{...target,identity:'stale'}},{...rtc,target:{...target,source:'old'}},
        {...dual,target:''},{...rtc,ipv6:'true'},{...dual,enabled:'0'},{...rtc,ports:'53'},
        {...rtc,action:'reject'},{...rtc,ss_basic_enable:'0'}]) run(bad,{},0,17);
    run(rtc,{ss_basic_proxy_ipv6:'0'},0,17);
    run(dual,{ss_basic_shunt_unified:'0'},0,17);
    const xray={inbounds:[{tag:'tproxy-in-v6',port:3334}],outbounds:[{tag:'proxy1'},{tag:'proxy2'}],
        routing:{rules:[{ruleTag:'fss_in_socks',outboundTag:'proxy1'},
            {ruleTag:'fss_in_ipv6_exit',inboundTag:['tproxy-in-v6'],outboundTag:'proxy2'},
            {ruleTag:'fss_default',outboundTag:'proxy1'}]}};
    write('xray',JSON.stringify(xray));
    for(const f of [4,6]) for(const t of ['nat','filter','mangle']) write('in-'+f+'-'+t,'');
    const shu='-A SHADOWSOCKS6_SHU -p tcp -j REDIRECT --to-ports 3334\n', glo=shu.replace('SHU','GLO');
    write('in-6-nat',shu+glo);
    run(dual,{},1);
    run(dual,{},1,20,runtime.replace('ready','waiting'));
    run(dual,{},1,20,runtime.replace('2.11','1.10'));
    run(dual,{},1,20,runtime.replace('tproxy_v6','off'));
    for(const broken of [glo,shu.replace('3334','3333')+glo,shu+shu.replace('3334','3333')])
        {write('in-6-nat',broken);run(dual,{},1,20);}
    write('acl-6-nat','-A SHADOWSOCKS6 -p tcp -g SHADOWSOCKS6_CHN\n-A SHADOWSOCKS6 -p tcp -j SHADOWSOCKS6_SHU\n');
    write('in-6-nat',shu+glo);run(dual,{},1,20);
    write('in-6-nat',shu+glo+shu.replace('SHU','CHN'));run(dual,{},1);
    write('acl-6-mangle','-A SHADOWSOCKS6 -p udp -g SHADOWSOCKS6_CHN\n');
    const udp='-A SHADOWSOCKS6_CHN -p udp -j TPROXY --on-port 3334 --tproxy-mark 0x7\n';
    write('in-6-mangle',udp.replace('3334','3333'));run(dual,{},1,20);
    write('in-6-mangle',udp);run(dual,{},1);
    const rtc4={ruleTag:'fss_webrtc',inboundTag:['tproxy-in'],network:'udp',outboundTag:'proxy2',port:'3478-3481,5349,19302-19309'};
    xray.routing.rules.splice(1,0,rtc4);write('xray',JSON.stringify(xray));
    const saved6={ss_basic_proxy_ipv6_node:'2',ss_basic_proxy_ipv6_node_identity:'id-2',ss_basic_proxy_ipv6_outbound:'node'};
    const ipv4={...rtc,ipv6:'0'};
    run(ipv4,saved6,1,20);
    write('in-4-mangle','-A PREROUTING -i br+ -p udp -j SHADOWSOCKS_WEBRTC\n'+
        '-A SHADOWSOCKS_WEBRTC -p udp -m set --match-set ignlist dst -j RETURN\n'+
        '-A SHADOWSOCKS_WEBRTC -p udp -m multiport --dports 3478:3481,5349,19302:19309 -j TPROXY --on-port 3333 --tproxy-mark 0x7\n');
    run(ipv4,saved6,1);
    rtc4.outboundTag='proxy1';write('xray',JSON.stringify(xray));run(ipv4,saved6,1,20);
    console.log('PASS #289 strict family plans and generation, WAN, routing and firewall checks');
} finally {fs.rmSync(root,{recursive:true,force:true});}
