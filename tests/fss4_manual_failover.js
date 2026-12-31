'use strict';
// #296. Run the actual bridge and workspace journal inside the isolated
// router fixture. The private speed fixture never enters the WS request.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const {execFileSync}=require('node:child_process');
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const shell=fs.readFileSync('fancyss/scripts/ss_fss4_manual_failover.sh','utf8');
const workspace=fs.readFileSync('fancyss/scripts/ss_fss4_workspace.sh','utf8');
const tasks=fs.readFileSync('fancyss/res/fss4-ux-tasks.js','utf8');
const keys=('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode '+
    'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node '+
    'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets '+
    'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node '+
    'fss_node_current fss_node_current_identity fss_node_order fss_node_failover_backup fss_node_failover_identity '+
    'ss_failover_enable ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity').split(' ');
assert.ok(tasks.includes(keys.slice(15).join(' ')));
assert.ok(workspace.includes(keys.slice(18).join(' ')));
assert.match(workspace,/manualFailover\) ux_target && ux_manual_verify/);
assert.match(workspace,/ux_manual_sample \|\| ux_fault SAMPLE_EXPIRED[\s\S]*ux_apply_fields && saved=/);
assert.match(shell,/sp_epoch[\s\S]*sp_fingerprint[\s\S]*\.binding==\$key/);
assert.match(shell,/ss_basic_xray_node_hot_switch[\s\S]*if \$plain then[\s\S]*\.routing\.rules \/\/ \[\]/);
assert.doesNotMatch(shell,/dbus\s+(?:set|save|remove)|ssconfig\.sh|ux_stage ss_failover_|webtest\.txt/);
if(process.platform!=='linux'){
    console.log('Manual failover contract passed. Linux WS integration requires the /tmp router fixture.');
    process.exit(0);
}
const {fixture}=require('./fss4_retarget');
function router(name) {
    const {client,env,put,payload}=fixture('manual'+name);
    const root=env.dir, privateDir=root+'/tmp/fss4-speed-v1', speedFile=privateDir+'/'+hash('router-admin')+'.json';
    const conf=root+'/koolshare/ss/xray.json';
    const read=()=>JSON.parse(fs.readFileSync(conf,'utf8'));
    const update=delta=>env.writeDbus({...env.readDbus(),...delta});
    update({ss_basic_proxy_ipv6:'0',ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'1',
        ss_basic_shunt_default_node_identity:'a',fss_node_failover_backup:'2',fss_node_failover_identity:'local:b',
        ss_failover_s4_1:'2',ss_failover_s4_2:'3',ss_failover_enable:'0',fss4_wan_epoch:'4',
        ss_basic_block_webrtc:'1',ss_basic_block_webrtc_action:'proxy'});
    fs.mkdirSync(privateDir,{recursive:true,mode:0o700});
    fs.mkdirSync(root+'/koolshare/scripts',{recursive:true});
    put('/koolshare/scripts/ss_node_shunt.sh','fss_shunt_unified_identity_matches() { :; }\n');
    put('/proc/net/route','Iface Destination Gateway Flags RefCnt Use Metric\nwan0 00000000 01010101 0003 0 0 5\n');
    put('/bin/nvram','#!/bin/sh\ncase "$2" in wan_unit) echo 0;; wan0_uptime) echo 25;; wan0_ipaddr) echo 192.0.2.1;; esac\n');
    put('/tmp/fss4-speed-v1/control','');
    const cfg=read();
    for(const ruleTag of ['fss_in_socks','fss_in_dns_udp','fss_in_status_probe','fss_webrtc','fss_default'])
        cfg.routing.rules.push({ruleTag,outboundTag:'proxy1'});
    put('/koolshare/ss/xray.json',JSON.stringify(cfg));
    put('/koolshare/ss/ssconfig.sh',[
        '#!/bin/sh','set -e','[ "$1" = restart ]','cd "$FSS4_TEST_ROOT"','echo restart >> restarts',
        'id="$(dbus get ss_basic_shunt_default_node)"','drift=false',
        'if [ -e drift ] && [ "$id" = 2 ]; then drift=true; fi',
        'jq --arg tag "proxy$id" --argjson drift "$drift" \'',
        '  (.routing.rules[]|select(.ruleTag|IN("fss_in_socks","fss_in_dns_udp","fss_in_status_probe","fss_webrtc","fss_default"))|.outboundTag)=$tag |',
        '  .routing.rules[0].outboundTag=(if $drift then "proxy2" else "proxy1" end)\' koolshare/ss/xray.json > updated',
        'mv updated koolshare/ss/xray.json',
        'awk \'{$22=$22+1; print}\' proc/22/stat > proc/22/next','mv proc/22/next proc/22/stat',''
    ].join('\n'));
    function projection() {
        const db=env.readDbus();
        return hash(keys.map(k=>(db[k]||'')+'\n').join(''));
    }
    function sample(target,patch={}) {
        const db=env.readDbus(),start=fs.readFileSync(root+'/proc/22/stat','utf8').trim().split(/\s+/)[21];
        const epoch=db.ss_basic_mode==='7'?hash([env.env.FSS4_BOOT_ID,root+'/proc/22 '+start+' 1 2',db.fss4_wan_epoch,'0','25',
            'wan0 01010101 0003 5','',hash(fs.readFileSync(conf)),'192.0.2.1',db.fss_node_order,'2',''].join('\n')):
            execFileSync('/bin/sh',['-c',`
                . ./fancyss/scripts/ss_fss4_retarget.sh
                . ./fancyss/scripts/ss_fss4_runtime.sh
                . ./fancyss/scripts/ss_fss4_speed.sh
                jq=jq; root="$FSS4_TEST_ROOT"; boot_id="$FSS4_BOOT_ID"
                rt_sha() { sha256sum | cut -d ' ' -f1; }
                fss4_br_boot_id() { echo "$FSS4_BOOT_ID"; }
                sp_epoch
            `],{encoding:'utf8',env:env.env}).trim();
        assert.match(epoch,/^[a-f0-9]{64}$/);
        const binding=hash(JSON.stringify([target.id,target.uid,target.source,target.identity,target.blob]));
        const data={requestId:'SP_manual000'+target.id,at:+env.env.FSS4_NOW_EPOCH,epoch,digest:hash('speed'),
            source:hash(db['fss_node_'+target.id]+'\n'),total:1,completed:1,url:'gstatic',state:'done',
            results:[{id:target.id,index:0,status:'ok',ms:20,binding}],...patch};
        fs.writeFileSync(speedFile,JSON.stringify(data),{mode:0o600});
    }
    function op(back=false,custom={}) {
        const before=back?payload.after:payload.before,target=back?payload.before:payload.after;
        const data={requestId:'UX_'+crypto.randomBytes(12).toString('hex'),action:'manualFailover',base:projection(),schema:2,
            params:{before,target,front:'',sample:'SP_manual000'+target.id,...custom}};
        return verb=>client.nativeAction(verb,verb==='query'?{requestId:data.requestId}:data);
    }
    return {env,client,put,payload,read,update,sample,op,projection};
}
async function single(hot) {
    const {env,client,put,payload,read,update,sample,op,projection}=router(hot?'hot':'plain');
    const backup=JSON.parse(Buffer.from(env.readDbus().fss_node_2,'base64').toString());
    backup.server='backup.invalid';
    const blob=Buffer.from(JSON.stringify(backup)).toString('base64');
    payload.after.blob=hash(blob);
    update({ss_basic_mode:'2',fss_node_current_identity:'a',ss_basic_xray_node_hot_switch:hot?'1':'0',fss_node_2:blob});
    const original=env.readDbus();
    const config=id=>{
        const tag=hot?'proxy'+id:'proxy',address=id==='1'?'hidden.invalid':backup.server;
        const cfg={inbounds:[{port:23456,protocol:'socks',listen:'127.0.0.1'},
            {port:3333,protocol:'dokodemo-door',listen:'0.0.0.0'}],
            outbounds:[{tag,protocol:'vless',settings:{vnext:[{address,port:443}]}}]};
        if(hot){
            cfg.inbounds.push({port:10085,tag:'api-in',listen:'127.0.0.1'});
            cfg.outbounds.push({tag:'api',protocol:'freedom'});
            cfg.routing={rules:[{inboundTag:['api-in'],outboundTag:'api'},{ruleTag:'fss_default',outboundTag:tag}]};
        }
        return cfg;
    };
    for(const id of ['1','2'])put('/config'+id,JSON.stringify(config(id)));
    put('/koolshare/ss/xray.json',JSON.stringify(config('1')));
    put('/proc/net/tcp',(hot?'0: 0100007F:2765 0:0 0A 0 0 0 0 0 1\n':'')+
        '1: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n2: 00000000:0D05 0:0 0A 0 0 0 0 0 3\n');
    fs.symlinkSync('socket:[3]',env.dir+'/proc/22/fd/3');
    if(!hot)fs.unlinkSync(env.dir+'/koolshare/bin/xapi-tool');
    else put('/koolshare/bin/xapi-tool',`#!/bin/sh
[ "$1" = routing-list-rule ] || exit 1
jq '{rules:[.routing.rules[]|{rule_tag:(.ruleTag // ""),tag:.outboundTag}]}' "$FSS4_TEST_ROOT/koolshare/ss/xray.json"
`);
    put('/koolshare/ss/ssconfig.sh',`#!/bin/sh
set -e
cd "$FSS4_TEST_ROOT"
[ "$1" = restart ]
id="$(dbus get fss_node_current)"
cp "config$id" koolshare/ss/xray.json
if [ "$id" = 2 ] && [ -f drift ]; then
    jq '.routing.rules += [{ruleTag:"unexpected",outboundTag:"proxy"}]' "config$id" > koolshare/ss/xray.json
fi
awk '{$22=$22+1; print}' proc/22/stat > proc/22/next
mv proc/22/next proc/22/stat
`);
    sample(payload.after);
    assert.equal((await client.speed('query',{requestId:''})).state,'done');
    const swap=op();
    const ready=await swap('preview');
    assert.equal(ready.state,'ready',JSON.stringify(ready));
    assert.deepEqual(env.dbusSets(),[]);
    const receipt=await swap('confirm');
    assert.equal(receipt.state,'applied',JSON.stringify(receipt));
    assert.equal(receipt.savedHash,projection());
    assert.deepEqual(read(),config('2'));
    assert.deepEqual(env.readDbus(),{...original,ssconf_basic_node:'2',fss_node_current:'2',fss_node_current_identity:'b',
        fss_node_failover_backup:'1',fss_node_failover_identity:'local:a'});
    assert.equal((await op(true)('preview')).error,'SAMPLE_EXPIRED');
    sample(payload.before);
    const reverse=op(true);
    assert.equal((await reverse('preview')).state,'ready');
    assert.equal((await reverse('confirm')).state,'applied');
    assert.deepEqual(read(),config('1'));
    assert.deepEqual(env.readDbus(),original);
    if(!hot){
        sample(payload.after);
        put('/drift','1');
        const drift=op();
        assert.equal((await drift('preview')).state,'ready');
        assert.equal((await drift('confirm')).state,'restored');
        assert.deepEqual(env.readDbus(),original);
        assert.deepEqual(read(),config('1'));
    }
    client.close();
}
async function run() {
    await single(false);
    await single(true);
    const {client,env,update,sample,payload,op,projection,read}=router('swap');
    const original=env.readDbus(), initialRules=read().routing.rules;
    let request=op();
    assert.equal((await request('preview')).error,'SAMPLE_EXPIRED');
    sample(payload.after);
    assert.equal((await client.speed('query',{requestId:''})).state,'done');
    assert.equal((await op(false,{ms:12})('preview')).error,'INVALID_REQUEST');
    assert.equal((await op(false,{front:'NONE'})('preview')).error,'INVALID_REQUEST');
    update({ss_basic_shunt_unified:'0'});
    assert.equal((await op()('preview')).error,'INVALID_CHAIN');
    update({ss_basic_shunt_unified:'1',fss_node_failover_identity:'old'});
    assert.equal((await op()('preview')).error,'IDENTITY_MISMATCH');
    env.writeDbus(original);
    for(const patch of [{at:+env.env.FSS4_NOW_EPOCH-900},{at:+env.env.FSS4_NOW_EPOCH+1},
            {epoch:hash('old')},{source:hash('old')},{state:'stale'},{requestId:'SP_unrelated'}]) {
        sample(payload.after,patch);
        assert.equal((await op()('preview')).error,'SAMPLE_EXPIRED');
    }
    sample(payload.after);
    request=op();
    assert.equal((await request('preview')).state,'ready');
    update({fss4_wan_epoch:'5'});
    assert.equal((await request('confirm')).error,'SAMPLE_EXPIRED');
    env.writeDbus(original);
    assert.deepEqual(env.dbusSets(),[]);
    assert.ok(!fs.existsSync(env.dir+'/restarts'));
    request=op();
    assert.equal((await request('preview')).writes,0);
    const receipt=await request('confirm');
    assert.equal(receipt.state,'applied',JSON.stringify(receipt));
    assert.equal(receipt.savedHash,projection());
    assert.deepEqual(await request('query'),receipt);
    assert.deepEqual(env.readDbus(),{...original,ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'b',
        fss_node_failover_backup:'1',fss_node_failover_identity:'local:a'});
    assert.deepEqual(read().routing.rules.slice(0,3),initialRules.slice(0,3));
    assert.equal((await op(true)('preview')).error,'SAMPLE_EXPIRED');
    sample(payload.before);request=op(true);
    assert.equal((await request('preview')).state,'ready');
    assert.equal((await request('confirm')).state,'applied');
    assert.deepEqual(env.readDbus(),original);
    assert.deepEqual(read().routing.rules,initialRules);
    client.close();

    const drift=router('drift'), back=drift.op();
    drift.sample(drift.payload.after);drift.put('/drift','1');
    assert.equal((await back('preview')).state,'ready');
    assert.equal((await back('confirm')).state,'restored');
    assert.deepEqual(drift.env.readDbus(),original);
    assert.deepEqual(drift.read().routing.rules,initialRules);
    drift.client.close();
}
run().then(()=>console.log('Manual failover WS preflight, generation checks, swap, reverse and rollback passed'),
    error=>{console.error(error);process.exitCode=1;});
