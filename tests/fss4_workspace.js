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
function op(x,action,params) {
    const {client,env}=x;
    const requestId='UX_'+crypto.randomBytes(12).toString('hex');
    const data={requestId,base:projection(x,action),action,params,schema:+env.readDbus().fss_data_schema};
    const call=verb=>client.nativeAction(verb,verb==='query'?{requestId}:data);
    return {data,call,async preview(){
        const db=env.readDbus(), writes=env.dbusSets();
        const response=await call('preview');
        assert.deepEqual(response,{requestId,state:'ready',writes:0,action});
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
    for(const scenario of ['success','fault','identity','failure']) {
        const x=fixture('switch'+scenario), {env,put}=x;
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
        }
        x.client.close();
    }
    console.log('PASS workspace preview, isolated fields, scoped readback, idempotency, stale tab and recovery');
}
if(require.main===module)run().catch(e=>{console.error(e);process.exitCode=1;});
