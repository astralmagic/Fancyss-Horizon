'use strict';
// Isolated authenticated RPC fixture. Network calls and runtime witnesses
// are replaced at the measurement boundary. No live DBus, sockets or nodes.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const crypto=require('node:crypto');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const source=fs.readFileSync('fancyss/scripts/ss_fss4_speed.sh','utf8');
assert.doesNotMatch(source,/dbus\s+(?:set|remove)|killall|ss_webtest\.sh|ssconfig\.sh|eval\s|--insecure/);
assert.match(source,/--socks5-hostname "127\.0\.0\.1:\$port"/);
assert.match(source,/sp_owns "\$child" "\$birth" "\$port"/);
assert.match(source,/exec 6>&- 9>&-[\s\S]+exec "\$w\/fss4-probe"/);
assert.match(source,/exec <\/dev\/null >\/dev\/null 2>&1\s+trap '' HUP\s+sp_worker\s+\) &/);
assert.match(source,/sp_control_lock && sp_pending[\s\S]+if ! sp_time_left; then key=-1; status=failed/);
if (process.platform!=='linux') {
    console.log('PASS #294 isolation contract, SKIP Linux jq and flock fixtures');
    process.exit(0);
}
const root=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-speed-'));
const file=k=>path.join(root,k);
const write=(k,v)=>fs.writeFileSync(file(k),v);
const sha=v=>crypto.createHash('sha256').update(v).digest('hex');
const pause=ms=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
const runner=String.raw`
. ./fancyss/scripts/ss_fss4_retarget.sh
. ./fancyss/scripts/ss_fss4_speed.sh
FSS4_BR_SCRIPT_DIR="$fixture"
FSS4_BR_WORK="$fixture/request"
FSS4_BR_JQ=jq
txn="$fixture/txn";sess_op=test;sess_file="$fixture/auth";boot_id="fixture-boot"
method="$(jq -r .method "$FSS4_BR_WORK/env.raw")"
fss4_br_emit_fault() { jq -cn --arg code "$2" '{error:$code}'; }
fss4_rt_root() { echo "$fixture"; }
fss4_br_boot_id() { echo fixture-boot; }
fss4_br_now_epoch() { if [ -f "$fixture/time" ]; then cat "$fixture/time"; else date +%s; fi; }
fss4_br_check_dir_path() { mkdir -p "$1"; }
fss4_pick_flock() { which flock; }
fss4_br_writer_lock() { echo "$fixture/writer"; }
fss4_br_resolve_safe_path() { echo "$1"; }
fss4_path_has_symlink() { return 1; }
fss4_br_guard_blocks() { return 1; }
fss4_br_find_blocker() { return 1; }
fss4_br_legacy_busy() { [ -f "$fixture/legacy" ]; }
fss4_mktemp_dir() { mktemp -d "$2/$1.XXXXXX"; }
rt_sha() { sha256sum | cut -d " " -f 1; }
rt_valid_json() { jq -e 'type=="object"' "$1" >/dev/null; }
rt_value() { jq -r --arg k "$1" '.[$k] // ""' "$fixture/db"; }
sp_epoch() { cat "$fixture/epoch"; }
sp_measure() {
    echo "$1" >> "$fixture/calls"
    t=0
    while [ -f "$fixture/pause" ]; do
        if [ "$t" -ge 180 ]; then : > "$fixture/timed-out"; return 1; fi
        sleep 0.05; t=$((t+1))
    done
    case "$1" in 2) echo 42 ;; 8) return 2 ;; *) return 1 ;; esac
}
if [ -f "$fixture/bridge" ]; then
    # Match fss4_br_rpc: private response file, then emit the WS response.
    ( fss4_speed ) > "$FSS4_BR_WORK/response" 2>/dev/null || exit 1
    cat "$FSS4_BR_WORK/response"
else
    fss4_speed
fi
`;
function rpc(op,data) {
    write('request/env.raw',JSON.stringify({v:1,kind:'request',method:'speed.'+op,data}));
    const r=spawnSync('/bin/sh',['-c',runner],{env:{...process.env,fixture:root},encoding:'utf8',timeout:15000});
    assert.equal(r.status,0,r.stderr+' '+r.stdout);
    const response=JSON.parse(r.stdout);
    assert.doesNotMatch(r.stdout,/test-password|server\.invalid|identity|local:n/);
    return response.data || response;
}
function waitUntil(test) {
    for(let i=0;i<80;i++){if(test())return;pause(75);}
    throw new Error('timed out waiting for isolated speed fixture');
}
// Exercise the actual launch gate and EXIT handler with a disposable marker
// process. No probe socket, network access or signals to real PIDs.
function childProbe(scenario) {
    const w=file(scenario);
    fs.mkdirSync(w);
    fs.writeFileSync(path.join(w,'fixture-probe'),String.raw`#!/bin/sh
if [ -e "/proc/$$/fd/6" ] || [ -e "/proc/$$/fd/9" ]; then : > "$w/leaked"; fi
: > "$w/ran"
`,{mode:0o700});
    const script=String.raw`
. ./fancyss/scripts/ss_fss4_speed.sh
root="$w"; binary="$w/fixture-probe"; url=gstatic; seed=42
exec 6>>"$w/runner" 9>>"$w/writer"
sp_outbound() { return 0; }
sp_source() { return 0; }
sp_owns() { return 1; }
sp_pid_generation() {
    [ "$scenario" != missing ] && [ ! -f "$w/killed" ] || return 1
    mkdir -p "$w/proc/$1"
    if [ "$scenario" = recycled ] && [ -f "$w/retry" ]; then echo 7; else echo 42; fi
}
sp_active() {
    [ ! -f "$w/start-probe" ] && return 0
    n=0
    while [ ! -f "$w/ran" ] && [ "$n" -lt 80 ]; do n=$((n+1)); sleep 0.025; done
    return 1
}
readlink() {
    if [ ! -f "$w/retry" ]; then : > "$w/retry"; echo /bin/sh; else echo "$binary"; fi
}
kill() { : > "$w/killed"; }
sp_measure 2
`;
    const r=spawnSync('/bin/sh',['-c',script],{env:{...process.env,w,scenario},encoding:'utf8',timeout:7000});
    assert.equal(r.status,1,scenario+' '+r.stderr);
    const exists=name=>fs.existsSync(path.join(w,name));
    assert.equal(exists('leaked'),false,scenario);
    assert.equal(exists('ran'),scenario!=='missing',scenario);
    assert.equal(exists('killed'),scenario==='racing',scenario);
}
// Execute the real epoch and workspace service checks, independent of the
// speed worker fixture. The selected node is not the node under measurement.
function serviceEvidence() {
    const dir=file('service'), put=(p,v)=>fs.writeFileSync(path.join(dir,p),v,{mode:0o700});
    for (const d of ['proc/net','proc/22/fd','proc/23/fd','koolshare/ss','koolshare/bin','tmp'])
        fs.mkdirSync(path.join(dir,d),{recursive:true});
    const probe=String.raw`
. ./fancyss/scripts/ss_fss4_retarget.sh
. ./fancyss/scripts/ss_fss4_runtime.sh
. ./fancyss/scripts/ss_fss4_workspace.sh
. ./fancyss/scripts/ss_fss4_speed.sh
jq=jq; root="$FSS4_TEST_ROOT"; w="$root/tmp"; config="$root/koolshare/ss/xray.json"
action=restart; boot_id=fixture; schema=2
rt_value() { jq -r --arg k "$1" '.[$k] // ""' "$root/db"; }
rt_sha() { sha256sum | cut -d ' ' -f1; }
fss4_br_boot_id() { echo fixture; }
fss4_br_verify_dns_3stage() { [ "$1" = 1 ]; }
nvram() { case "$2" in wan_unit) echo 0;; wan0_uptime) echo 42;; esac; }
if ux_running before; then echo ok; else echo refused; fi
sp_epoch || echo refused
`;
    function check(want, label) {
        const r=spawnSync('/bin/sh',['-c',probe],{encoding:'utf8',env:{...process.env,FSS4_TEST_MODE:'1',FSS4_TEST_ROOT:dir}});
        assert.equal(r.status,0,r.stderr);
        const [ux,speed]=r.stdout.trim().split('\n');
        assert.equal(ux,want?'ok':'refused',label+' '+r.stderr);
        assert.match(speed,want?/^[a-f0-9]{64}$/:/^refused$/,label+' '+r.stderr);
        return speed;
    }
    const db={ss_basic_enable:'1',ss_basic_status:'1',ss_basic_dns_plan:'1',fss_data_schema:'2',fss_node_current:'1',
        ss_basic_mode:'2',ss_basic_xray_node_hot_switch:'0'};
    const set=(node,opts={})=>put('db',JSON.stringify({...db,...opts,
        fss_node_1:Buffer.from(JSON.stringify({_id:'1',_schema:2,...node})).toString('base64')}));
    put('proc/net/route','Iface Destination Gateway Flags RefCnt Use Metric\nwan0 00000000 01010101 0003 0 0 5\n');
    put('proc/net/tcp6','');
    const socks='0: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n', relay='1: 00000000:0D05 0:0 0A 0 0 0 0 0 3\n',
        api='2: 0100007F:2765 0:0 0A 0 0 0 0 0 1\n';
    const link=(p,to)=>{fs.rmSync(path.join(dir,p),{force:true});fs.symlinkSync(to,path.join(dir,p));};
    function proc(pid,name,started=42) {
        put('proc/'+pid+'/comm',name+'\n');
        put('proc/'+pid+'/stat',[pid,'('+name+')',...Array(19).fill(1),started].join(' ')+'\n');
        link('proc/'+pid+'/exe','/data/'+name);
    }
    proc(22,'xray');
    for(const id of [1,2,3]) link('proc/22/fd/'+id,'socket:['+id+']');
    put('proc/net/tcp',socks+relay);
    const node={type:'4',server:'one.invalid',port:'443'};
    const cfg={outbounds:[{tag:'proxy',protocol:'vless',settings:{vnext:[{address:node.server,port:443}]}}],
        inbounds:[{port:23456,protocol:'socks',listen:'127.0.0.1'},{port:3333,protocol:'dokodemo-door'}]};
    put('koolshare/ss/xray.json',JSON.stringify(cfg));
    set(node);const old=check(true,'plain Xray');
    proc(22,'xray',43);assert.notEqual(check(true,'new generation'),old);
    set({...node,server:'wrong.invalid'});check(false,'wrong outbound');
    for(const l3 of ['wireguard','masque']) {
        const tunnel={...node,type:'10',l3_proto:l3};
        const settings=l3==='wireguard'?{peers:[{endpoint:node.server+':443'}]}:{address:node.server,port:443};
        put('koolshare/ss/xray.json',JSON.stringify({...cfg,outbounds:[{tag:'proxy',protocol:l3,settings}]}));
        set(tunnel);check(true,l3);
        set({...tunnel,port:'444'});check(false,l3+' wrong endpoint');
        set({...tunnel,l3_proto:l3==='wireguard'?'masque':'wireguard'});check(false,l3+' wrong protocol');
    }
    put('koolshare/ss/xray.json',JSON.stringify(cfg));
    set(node,{ss_basic_mode:'7'});check(false,'shunt needs API');
    const hot={ss_basic_xray_node_hot_switch:'1'};
    set(node,hot);check(false,'hot switch needs API');
    put('proc/net/tcp',socks+relay+api);
    cfg.inbounds.push({port:10085,tag:'api-in',listen:'127.0.0.1'});
    cfg.outbounds[0].tag='proxy1';cfg.routing={rules:[{ruleTag:'fss_default',outboundTag:'proxy1'}]};
    put('koolshare/ss/xray.json',JSON.stringify(cfg));
    put('koolshare/bin/xapi-tool',`#!/bin/sh
echo '{"rules":[{"rule_tag":"fss_default","tag":"proxy1"}]}'
`);
    check(true,'hot switch');
    put('koolshare/bin/xapi-tool',`#!/bin/sh
echo '{"rules":[{"rule_tag":"fss_default","tag":"proxy2"}]}'
`);
    check(false,'wrong live rule');
    fs.unlinkSync(path.join(dir,'koolshare/ss/xray.json'));
    fs.unlinkSync(path.join(dir,'proc/22/fd/3'));
    link('proc/23/fd/3','socket:[3]');
    put('proc/net/tcp',socks+relay);
    proc(22,'rss-local');proc(23,'rss-redir');
    set({...node,type:'1'});put('koolshare/ss/ssr.json',JSON.stringify({server:node.server,server_port:443,local_port:3333}));
    check(true,'SSR without Xray');
    proc(23,'ipt2socks');check(false,'SSR requires rss-redir');
    proc(22,'naive');set({type:'6',naive_server:node.server,naive_port:'443'});
    put('tmp/naive.json',JSON.stringify({listen:'socks://127.0.0.1:23456',proxy:'https://u:p@one.invalid:443'}));
    check(true,'naive');
    proc(22,'tuic-client');const tuic={relay:{server:'one.invalid:443'}};
    set({type:'7',tuic_json:JSON.stringify(tuic)});
    put('koolshare/ss/tuic.json',JSON.stringify({...tuic,local:{server:'127.0.0.1:23456'}}));
    check(true,'TUIC');
    const encodeRelay=server=>Buffer.from(JSON.stringify({relay:{server}})).toString('base64');
    const legacyTuic={type:'7',_source:'subscribe',_b64_mode:'base64',tuic_json:encodeRelay(tuic.relay.server)};
    set(legacyTuic);check(true,'legacy subscription TUIC');
    set({...legacyTuic,tuic_json:encodeRelay('other.invalid:443')});check(false,'legacy TUIC relay mismatch');
    set({...legacyTuic,_b64_mode:'raw'});check(false,'raw TUIC must not be decoded twice');
    set({...legacyTuic,_b64_mode:'raw',tuic_json:JSON.stringify(tuic)});check(true,'raw subscription TUIC');
    set({},{fss_data_schema:'1',ssconf_basic_node:'1',ssconf_basic_type_1:'7',ssconf_basic_tuic_json_1:legacyTuic.tuic_json});
    check(true,'schema 1 TUIC');
    proc(22,'anytls-zig');set({type:'9',anytls_server:node.server,anytls_port:'443'});
    put('proc/22/cmdline',['anytls-zig','-server','one.invalid:443','-l','127.0.0.1:23456',''].join('\0'));
    check(true,'AnyTLS');
    set({type:'9',anytls_server:node.server,anytls_port:''});check(true,'AnyTLS blank port defaults to 443');
    set({type:'9',anytls_server:node.server});check(true,'AnyTLS missing port defaults to 443');
    set({type:'9',anytls_server:node.server,anytls_port:'8443'});check(false,'AnyTLS explicit port mismatch');
    set({},{fss_data_schema:'1',ssconf_basic_node:'1',ssconf_basic_type_1:'9',ssconf_basic_anytls_server_1:node.server});
    check(true,'schema 1 AnyTLS default port');
    link('proc/22/exe','/tmp/anytls-zig');check(false,'untrusted binary');
    proc(22,'anytls-zig');put('proc/net/tcp',socks);check(false,'missing transparent listener');
}
try {
    serviceEvidence();
    for (const scenario of ['missing','racing','recycled']) childProbe(scenario);
    for(const d of ['tmp','koolshare/bin','koolshare/configs/fancyss/node_json_cache','request','txn']) fs.mkdirSync(file(d),{recursive:true});
    for(const b of ['node-tool','curl-fancyss','xray']){
        const k='koolshare/bin/'+b;write(k,'#!/bin/sh\nexit 99\n');fs.chmodSync(file(k),0o700);
    }
    write('auth','test');write('epoch','one');write('ss_fss4_runtime.sh',':\n');
    const db={fss_data_schema:'2',fss_node_order:'2,8'};
    const nodes=['2','8'].map(id=>{
        const node={_schema:'2',_id:id,_identity:'n'+id,password:'test-password',
            ...(id==='8'?{type:'8',hy2_server:'server.invalid'}:{type:'4',server:'server.invalid'})};
        const raw=JSON.stringify(node);write('koolshare/configs/fancyss/node_json_cache/'+id+'.json',raw);
        const b64=Buffer.from(raw).toString('base64');db['fss_node_'+id]=b64;
        return {id,uid:'local:n'+id,source:'local',identity:'n'+id,blob:sha(b64)};
    });
    write('db',JSON.stringify(db));
    const first={requestId:'SP_first_0123456789'}, start={...first,schema:2,nodes,url:'gstatic'};
    assert.equal(rpc('query',{requestId:''}).state,'idle');
    assert.equal(rpc('start',{...start,url:'https://example.invalid'}).error,'INVALID_REQUEST');
    assert.equal(rpc('start',{...start,nodes:[nodes[0],nodes[0]]}).error,'INVALID_REQUEST');
    assert.equal(rpc('start',{...start,nodes:[{...nodes[0],identity:'wrong'}]}).error,'IDENTITY_MISMATCH');
    write('legacy','1');assert.equal(rpc('start',start).error,'BUSY');fs.unlinkSync(file('legacy'));
    write('pause','1');
    const accepted=rpc('start',start);
    assert.ok(!fs.existsSync(file('timed-out')),'the start response waited for measurement');
    assert.equal(accepted.state,'running',accepted.error);
    assert.equal(accepted.total,2);
    assert.deepEqual(accepted.results.map(row=>row.id),['2','8']);
    waitUntil(()=>fs.existsSync(file('calls')));
    assert.equal(rpc('query',{requestId:''}).requestId,first.requestId);
    assert.equal(rpc('start',start).state,'running');
    const second={requestId:'SP_second_0123456789'};
    assert.equal(rpc('start',{...start,...second}).error,'BUSY');
    assert.equal(rpc('stop',first).state,'stopped');
    assert.equal(rpc('clear',first).state,'cleared');fs.unlinkSync(file('pause'));
    waitUntil(()=>!fs.readdirSync(file('tmp/fss4-speed-v1')).some(p=>p.startsWith('batch.')));
    assert.equal(rpc('query',first).state,'cleared');assert.equal(rpc('start',start).state,'cleared');
    assert.equal(fs.readFileSync(file('calls'),'utf8').trim(),'2');
    assert.equal(rpc('start',{...start,...second}).state,'running');
    let seen;
    waitUntil(()=>{seen=rpc('query',second);return seen.state==='done';});
    assert.equal(seen.completed,2);assert.equal(seen.results[0].ms,42);assert.equal(seen.results[1].status,'failed');
    assert.equal(fs.readFileSync(file('calls'),'utf8').trim().split('\n').at(-1),'8','schema 2 HY2 reached measurement');
    assert.equal(seen.results[0].binding,sha(JSON.stringify(['2','local:n2','local','n2',nodes[0].blob])));
    assert.equal(rpc('clear',first).error,'NOT_FOUND');
    write('epoch','two');assert.equal(rpc('query',second).state,'stale');
    write('epoch','one');
    waitUntil(()=>!fs.readdirSync(file('tmp/fss4-speed-v1')).some(p=>p.startsWith('batch.')));
    const late={requestId:'SP_deadline_0123456789'};
    write('calls','');write('pause','1');write('time','1800000000');write('bridge','1');
    assert.equal(rpc('start',{...start,...late}).state,'running');
    assert.ok(!fs.existsSync(file('timed-out')),'the bridge response waited for measurement');
    waitUntil(()=>fs.readFileSync(file('calls'),'utf8').trim()==='2');
    assert.equal(rpc('start',{...start,...late}).state,'running');
    write('time','1800000121');
    assert.equal(rpc('query',late).state,'failed');
    fs.unlinkSync(file('pause'));
    waitUntil(()=>!fs.readdirSync(file('tmp/fss4-speed-v1')).some(p=>p.startsWith('batch.')));
    write('time','1800000010'); // a corrected clock must not revive the expired job
    const failed=rpc('query',late);
    assert.equal(failed.state,'failed');assert.equal(failed.completed,0);
    assert.ok(failed.results.every(r=>r.ms===null));
    assert.equal(fs.readFileSync(file('calls'),'utf8').trim(),'2');
    assert.equal(rpc('start',{...start,...late}).state,'failed');
    db.fss_node_2='recycled';write('db',JSON.stringify(db));
    assert.equal(rpc('query',late).state,'stale');assert.deepEqual(rpc('query',late).results,[]);
    console.log('PASS #294 generation, dedup, stop, tombstones, identity, lock contention and stale WAN');
} finally {fs.rmSync(root,{recursive:true,force:true});}
