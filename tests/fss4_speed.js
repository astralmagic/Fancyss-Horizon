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
fss4_br_now_epoch() { date +%s; }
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
    while [ -f "$fixture/pause" ] && [ "$t" -lt 100 ]; do sleep 0.05; t=$((t+1)); done
    case "$1" in 2) echo 42 ;; 8) return 2 ;; *) return 1 ;; esac
}
fss4_speed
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
try {
    for(const d of ['tmp','koolshare/bin','koolshare/configs/fancyss/node_json_cache','request','txn']) fs.mkdirSync(file(d),{recursive:true});
    for(const b of ['node-tool','curl-fancyss','xray']){
        const k='koolshare/bin/'+b;write(k,'#!/bin/sh\nexit 99\n');fs.chmodSync(file(k),0o700);
    }
    write('auth','test');write('epoch','one');write('ss_fss4_runtime.sh',':\n');
    const db={fss_data_schema:'2',fss_node_order:'2,8'};
    const nodes=['2','8'].map(id=>{
        const node={_schema:'2',_id:id,_identity:'n'+id,server:'server.invalid',password:'test-password',type:'4'};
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
    assert.equal(seen.results[0].binding,sha(JSON.stringify(['2','local:n2','local','n2',nodes[0].blob])));
    assert.equal(rpc('clear',first).error,'NOT_FOUND');
    write('epoch','two');assert.equal(rpc('query',second).state,'stale');
    write('epoch','one');db.fss_node_2='recycled';write('db',JSON.stringify(db));
    assert.equal(rpc('query',second).state,'stale');assert.deepEqual(rpc('query',second).results,[]);
    console.log('PASS #294 generation, dedup, stop, tombstones, identity, lock contention and stale WAN');
} finally {fs.rmSync(root,{recursive:true,force:true});}
