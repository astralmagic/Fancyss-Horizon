'use strict';
// Run through the real WS entry point and restricted script in an isolated
// /tmp router. No browser stubs can provide a successful device receipt.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const {fixture} = require('./fss4_retarget');
const hash = v => crypto.createHash('sha256').update(v).digest('hex');
const prefs = 'row node_cards noserver qrcode tablet dragable'.split(' ').map(k=>'ss_basic_'+k);
const routes = ('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode '+
    'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node '+
    'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets '+
    'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node').split(' ');
function projection(x,action) {
    const s=x.env.readDbus(), keys=action==='preferences'?prefs:action==='order'?['fss_node_order']:
        action==='checks'?'ss_basic_status_mode ss_basic_interval ss_failover_s5 ss_basic_furl ss_basic_curl'.split(' '):
        routes.concat(s.fss_data_schema==='2'?['fss_node_current','fss_node_current_identity','fss_node_order']:[]);
    return hash(keys.map(k=>(s[k]||'')+'\n').join(''));
}
function installUnified(x) {
    fs.mkdirSync(x.env.dir+'/koolshare/scripts',{recursive:true});
    x.put('/koolshare/scripts/ss_node_shunt.sh','fss_shunt_unified_identity_matches() { :; }\n');
}
function op(x,action,params) {
    const {client,env}=x;
    const requestId='UX_'+crypto.randomBytes(12).toString('hex');
    const data={requestId,base:projection(x,action),action,params,schema:+env.readDbus().fss_data_schema};
    const call=verb=>client.nativeAction(verb,verb==='query'||verb==='recover'?{requestId}:data);
    return {data,call,async preview(){
        const db=env.readDbus(), writes=env.dbusSets();
        const response=await call('preview');
        assert.ok(response.reload==='yes'||response.reload==='no','preview reload field'); const {reload,...rest}=response; assert.deepEqual(rest,{requestId,state:'ready',writes:0,action});
        assert.deepEqual(env.readDbus(),db);
        assert.deepEqual(env.dbusSets(),writes);
    }};
}
async function run() {
    const values={row:'16',node_cards:'1',qrcode:'0',tablet:'1',noserver:'1',dragable:'0'};
    for(const schema of [1,2]) {
        const x=fixture('prefs'+schema,schema);
        const bad=op(x,'preferences',{...values,ss_basic_enable:'0'});
        assert.equal((await bad.call('preview')).error,'INVALID_REQUEST');
        assert.deepEqual(x.env.dbusSets(),[]);
        const p=op(x,'preferences',values);
        await p.preview();
        const receipt=await p.call('confirm');
        assert.equal(receipt.state,'saved',JSON.stringify(receipt));
        assert.equal(receipt.savedHash,projection(x,'preferences'));
        assert.equal(x.env.readDbus().ss_basic_row,'16');
        assert.equal(x.env.readDbus().ss_basic_enable,'1');
        const writes=x.env.dbusSets();
        assert.deepEqual(await p.call('confirm'),receipt);
        assert.deepEqual(await p.call('query'),receipt);
        assert.deepEqual(x.env.dbusSets(),writes);
        const race=op(x,'preferences',{...values,row:'18'});
        await race.preview();
        x.env.writeDbus({...x.env.readDbus(),ss_basic_row:'19'});
        assert.equal((await race.call('confirm')).error,'STALE_RULES');
        assert.equal(x.env.readDbus().ss_basic_row,'19');
        const check=op(x,'checks',{ss_basic_interval:'4',ss_basic_furl:'http://cp.cloudflare.com'});
        await check.preview();
        assert.equal((await check.call('confirm')).state,'saved');
        assert.equal(x.env.readDbus().ss_basic_interval,'4');
        for (const payload of [{ss_basic_enable:'0'},{ss_basic_curl:'http://example.invalid'},{ss_basic_interval:'6'},{}]) {
            assert.equal((await op(x,'checks',payload).call('preview')).error,'INVALID_REQUEST');
        }
        if(schema===2){
            const db=x.env.readDbus();
            const binding=hash(['1','2','3'].map(id=>hash(db['fss_node_'+id])).join(','));
            const o=op(x,'order',{before:'1,2,3',after:'2,3,1',binding});
            await o.preview();assert.equal((await o.call('confirm')).state,'saved');
            assert.equal(x.env.readDbus().fss_node_order,'2,3,1');
        }
        assert.equal(fs.existsSync(x.env.dir+'/restarts'),false);
        x.client.close();
    }
    {
        const x=fixture('direct-bootstrap'), {env}=x;
        const direct=()=>op(x,'exit',{target:'DIRECT',front:''});
        assert.equal((await direct().call('preview')).error,'TOOL_UNAVAILABLE');
        installUnified(x);
        await direct().preview();
        const withoutTarget=[{id:'local',enabled:'1',target_node_id:'DIRECT',ipv6_node_id:'2'},
            {id:'disabled',enabled:'0',target_node_id:'2'}];
        env.writeDbus({...env.readDbus(),ss_basic_shunt_rules:Buffer.from(JSON.stringify(withoutTarget)).toString('base64')});
        assert.equal((await direct().call('preview')).error,'EMPTY_RULES');
        await op(x,'exit',{target:x.payload.after,front:''}).preview();
        assert.deepEqual(env.dbusSets(),[]);
        x.client.close();
    }
    // A process can die between the marker and indexed receipt, between
    // individual writes, or after the terminal receipt but before unlink.
    for (const step of ['marker','partial','terminal']) {
        const x=fixture('interrupt-'+step), {env}=x;
        const request=op(x,'preferences',values);
        const original=env.readDbus();
        await request.preview();
        const committed=await request.call('confirm');
        assert.equal(committed.state,'saved');
        const completed=env.readDbus();
        const id=request.data.requestId;
        const active=env.txn+'/workspace.active';
        const task=env.txn+'/recovery/ux-'+hash(id)+'.receipt';
        const backup=env.txn+'/recovery/workspace.json';
        const marker={...JSON.parse(fs.readFileSync(task,'utf8')),state:'running',savedHash:''};
        assert.match(marker.journal,/^[0-9a-f]{64}$/);
        assert.equal(Object.hasOwn(committed,'journal'),false);
        fs.writeFileSync(active,JSON.stringify(marker),{mode:0o600});
        if(step==='marker') {
            fs.unlinkSync(task);
            env.writeDbus(original);
        } else if(step==='partial') {
            fs.copyFileSync(active,task);
            env.writeDbus({...original,ss_basic_row:values.row});
        }
        const snapshot=env.readDbus(), writes=env.dbusSets();
        assert.equal((await request.call('query')).state,'protected');
        assert.deepEqual(env.dbusSets(),writes);
        if(step==='partial') {
            const recover=async()=>assert.equal((await request.call('recover')).error,'PROTECTED');
            fs.writeFileSync(active,JSON.stringify({...marker,owner:'different-user'}));
            await recover();
            fs.writeFileSync(active,JSON.stringify(marker));
            const bytes=fs.readFileSync(backup);
            fs.appendFileSync(backup,' ');
            await recover();
            fs.writeFileSync(backup,bytes);
            fs.writeFileSync(env.txn+'/guard.json',JSON.stringify({schema:1,state:'active',requestId:'other',reason:'WORKSPACE_FAILED'}),{mode:0o600});
            await recover();
            assert.ok(fs.existsSync(env.txn+'/guard.json'));
            fs.unlinkSync(env.txn+'/guard.json');
            env.writeDbus({...snapshot,ss_basic_tablet:'external'});
            await recover();
            assert.equal(env.readDbus().ss_basic_tablet,'external');
            assert.deepEqual(env.dbusSets(),writes);
            env.writeDbus(snapshot);
        }
        const result=await request.call('recover');
        assert.equal(result.state,step==='terminal'?'saved':'restored',JSON.stringify(result));
        assert.deepEqual(env.readDbus(),step==='terminal'?completed:original);
        assert.ok(!fs.existsSync(active));
        const after=env.dbusSets();
        assert.deepEqual(await request.call('recover'),result);
        assert.deepEqual(await request.call('query'),result);
        assert.deepEqual(env.dbusSets(),after);
        x.client.close();
    }
    // Start with live split routing, switch to default non-API Xray, then
    // to an SSR node. A saved target alone cannot prove either transition.
    {
        const x=fixture('singlemode'),{env,put}=x;
        const root=env.dir;
        const ssr=Buffer.from(JSON.stringify({_schema:2,_id:'3',_identity:'c',type:'1',
            name:'SSR',server:'ssr.invalid',port:'443'})).toString('base64');
        env.writeDbus({...env.readDbus(),ss_basic_xray_node_hot_switch:'0',fss_node_3:ssr});
        const other={...x.six,blob:hash(ssr)};
        const plain={inbounds:[{port:23456,protocol:'socks',listen:'127.0.0.1'},{port:3333,protocol:'dokodemo-door'}],
            outbounds:[{tag:'proxy',protocol:'vless',settings:{vnext:[{address:'hidden.invalid',port:443}]}}]};
        put('/plain',JSON.stringify(plain));
        put('/listens','0: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n1: 00000000:0D05 0:0 0A 0 0 0 0 0 3\n');
        put('/ssr',JSON.stringify({server:'ssr.invalid',server_port:443,local_port:3333}));
        fs.mkdirSync(root+'/proc/23/fd',{recursive:true});
        put('/koolshare/ss/ssconfig.sh',`#!/bin/sh
set -e
cd "$FSS4_TEST_ROOT"
[ "$1" = restart ]
cp listens proc/net/tcp
case "$(dbus get fss_node_current)" in
2)
    cp plain koolshare/ss/xray.json
    ln -sf 'socket:[3]' proc/22/fd/3
    awk '{$22=$22+1; print}' proc/22/stat > proc/22/next
    mv proc/22/next proc/22/stat ;;
3)
    rm -f koolshare/ss/xray.json proc/22/fd/3
    cp ssr koolshare/ss/ssr.json
    for spec in 22:rss-local 23:rss-redir; do
        pid=$(echo "$spec"|cut -d: -f1)
        name=$(echo "$spec"|cut -d: -f2)
        echo "$name" > "proc/$pid/comm"
        ln -sf "/data/$name" "proc/$pid/exe"
        awk -v p="$pid" -v n="$name" '{$1=p; $2="(" n ")"; $22=$22+1; print}' proc/22/stat > "proc/$pid/next"
        mv "proc/$pid/next" "proc/$pid/stat"
    done
    ln -sf 'socket:[3]' proc/23/fd/3 ;;
*) exit 1 ;;
esac
`);
        assert.equal((await op(x,'exit',{target:other,front:''}).call('preview')).error,'IDENTITY_MISMATCH');
        const single=op(x,'mode',{mode:'2',ingress:'2',target:x.payload.after,front:''});
        await single.preview();
        const applied=await single.call('confirm');
        assert.equal(applied.state,'applied',JSON.stringify(applied));
        assert.equal(env.readDbus().fss_node_current,'2');
        fs.unlinkSync(root+'/koolshare/bin/xapi-tool');
        put('/koolshare/webs/Module_shadowsocks.asp','var PKG_TYPE="lite"\n');
        const swap=op(x,'exit',{target:other,front:''});
        await swap.preview();
        const switched=await swap.call('confirm');
        assert.equal(switched.state,'applied',JSON.stringify(switched));
        assert.equal(env.readDbus().fss_node_current,'3');
        await op(x,'restart',{}).preview();
        fs.unlinkSync(root+'/proc/23/fd/3');
        assert.equal((await op(x,'restart',{}).call('preview')).error,'BASE_NOT_LOADED');
        x.client.close();
    }
    for(const scenario of ['success','fault','identity','failure']) {
        const x=fixture('switch'+scenario), {env,put}=x;
        installUnified(x);
        env.writeDbus({...env.readDbus(),ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'b'});
        const db=env.readDbus();
        const request=op(x,'exit',{target:x.payload.after,front:''});
        put('/koolshare/ss/ssconfig.sh',`#!/bin/sh
set -e
[ "$1" = restart ]
cd "$FSS4_TEST_ROOT"
echo restart >> restarts
[ ! -e failure ]
if [ "$(dbus get ss_basic_shunt_unified)" = 1 ]; then
    [ ! -e fault ]
    jq '.routing.rules += [{ruleTag:"fss_in_socks",outboundTag:"proxy2"},{ruleTag:"fss_default",outboundTag:"proxy2"}]' original > koolshare/ss/xray.json
else
    cp original koolshare/ss/xray.json
fi
awk '{$22=$22+1; print}' proc/22/stat > proc/22/next
mv proc/22/next proc/22/stat
`);
        fs.copyFileSync(env.dir+'/koolshare/ss/xray.json',env.dir+'/original');
        await request.preview();
        if(scenario==='identity')env.writeDbus({...db,fss_node_2:db.fss_node_3});
        if(scenario==='fault'||scenario==='failure')put('/'+scenario,'1');
        const r=await request.call('confirm');
        if(scenario==='identity'){
            assert.equal(r.error,'IDENTITY_MISMATCH');
            assert.deepEqual(env.dbusSets(),[]);
        } else {
            assert.equal(r.state,({success:'applied',fault:'restored',failure:'protected'})[scenario],JSON.stringify(r));
            assert.deepEqual(await request.call('query'),r);
            assert.equal(env.readDbus().ss_basic_shunt_rules,db.ss_basic_shunt_rules);
            assert.equal(env.readDbus().fss_node_current,'1');
            assert.equal(env.readDbus().ss_basic_shunt_unified,scenario==='success'?'1':undefined);
            assert.equal(fs.existsSync(env.txn+'/workspace.active'),scenario==='failure');
            if(scenario==='failure') {
                assert.ok(fs.existsSync(env.txn+'/guard.json'));
                assert.equal((await request.call('recover')).state,'protected');
                assert.ok(fs.existsSync(env.txn+'/workspace.active'));
                fs.unlinkSync(env.dir+'/failure');
                const recovered=await request.call('recover');
                assert.equal(recovered.state,'restored',JSON.stringify(recovered));
                assert.equal(recovered.savedHash,request.data.base);
                assert.deepEqual(env.readDbus(),db);
                assert.ok(!fs.existsSync(env.txn+'/workspace.active'));
                assert.ok(!fs.existsSync(env.txn+'/guard.json'));
                const restarts=fs.readFileSync(env.dir+'/restarts','utf8');
                assert.deepEqual(await request.call('query'),recovered);
                assert.deepEqual(await request.call('recover'),recovered);
                assert.equal(fs.readFileSync(env.dir+'/restarts','utf8'),restarts);
                await op(x,'preferences',values).preview();
            }
        }
        x.client.close();
    }
    console.log('PASS workspace preview, isolated fields, scoped readback, idempotency, stale tab and recovery');
}
if(require.main===module)run().catch(e=>{console.error(e);process.exitCode=1;});
