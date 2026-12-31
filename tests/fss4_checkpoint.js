'use strict';
// Exercise the actual authenticated WS bridge with the router process fixture.
// No upload, download or service mutation is part of making a private point.
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
const script=fs.readFileSync(require.resolve('../fancyss/scripts/ss_fss4_checkpoint.sh'),'utf8');
assert.doesNotMatch(script,/dbus (set|remove|save|export)|ssconfig\.sh|\/tmp\/upload|mktemp|command -v|\bid -u\b/);
assert.match(script,/fss4_br_atomic_copy_json/);
assert.match(script,/fss4_br_guard_blocks/);
if(process.platform!=='linux'){
    console.log('Checkpoint static checks passed. Linux is required for router WS tests.');
    process.exit(0);
}

const {fixture}=require('./fss4_retarget');
const request=()=>({requestId:'CK_'+crypto.randomBytes(16).toString('hex')});
const secret='private-subscription-fixture', stale='unrelated-transient-key';
const version='4.0.0-dev.41';
function setup(schema,edition){
    const x=fixture('checkpoint-'+schema,schema), root=x.env.dir;
    const arch=schema===2?'hnd_v8':'hnd';
    x.put('/koolshare/ss/version',version+'\n');
    x.put('/koolshare/webs/Module_shadowsocks.asp','var PKG_TYPE="'+edition+'"\nvar PKG_ARCH="'+arch+'"\n');
    const kv={...x.env.readDbus(),ss_basic_version_local:version,ss_basic_shunt_default_node:'2',
        ss_basic_shunt_default_node_identity:'b',ss_basic_shunt_default_dialer_node:'3',
        ss_basic_shunt_default_dialer_node_identity:'c',ss_basic_password:stale,
        ss_basic_token:stale,ss_fss4_other:stale,ss_acl_default_ports:'80,443',ss_subprof_ids:'abc',
        ss_subprof_abc:Buffer.from(JSON.stringify({id:'abc',link:secret})).toString('base64'),
        ss_subprof_abc_state:stale,ssr_subscribe_mode:'2',fss_data_legacy_snapshot:stale,
        ss_failover_node_identity:'c',fss_failover_node_identity:'c',ss_failover_s4_3:'3'};
    if(schema===2)Object.assign(kv,{fss_node_current_identity:'a',fss_node_failover_backup:'3',fss_node_failover_identity:'c'});
    else for(const k of ['fss_node_order','fss_node_current'])delete kv[k];
    x.env.writeDbus(kv);
    x.latest=x.env.txn+'/recovery/checkpoint.current';
    x.previous=x.env.txn+'/recovery/checkpoint.previous';
    x.preview=()=>x.client.checkpoint('preview',x.id);
    x.confirm=plan=>x.client.checkpoint('confirm',{...x.id,digest:plan.digest});
    x.query=requestId=>x.client.checkpoint('query',{requestId});
    x.id=request();
    x.initial=kv;
    x.arch=arch;
    return x;
}

async function run(){
    for (const [schema,edition] of [[1,'full'],[2,'lite']]){
        const x=setup(schema,edition);
        assert.deepEqual(await x.query('CK_latest'),{error:'NOT_FOUND'});
        assert.deepEqual(await x.client.checkpoint('preview',{...x.id,path:'other-path'}),{error:'INVALID_REQUEST'});
        const plan=await x.preview();
        assert.equal(plan.state,'ready',JSON.stringify(plan));
        assert.equal(plan.writes,0);
        assert.equal(plan.rotates,false);
        assert.equal(plan.summary.arch,x.arch);
        assert.equal(plan.summary.edition,edition);
        assert.equal(plan.summary.nodes,3);
        assert.equal(plan.summary.schema,schema);
        assert.equal(plan.summary.legacySplit,true);
        assert.equal(plan.summary.missing,0);
        assert.ok(!fs.existsSync(x.latest));
        assert.deepEqual(await x.confirm({digest:'0'.repeat(64)}),{error:'REPLAN'});
        assert.deepEqual(await x.query(x.id.requestId),{error:'PENDING'});
        x.env.writeDbus({...x.initial,ss_basic_enable:'0'});
        assert.deepEqual(await x.confirm(plan),{error:'REPLAN'});
        x.env.writeDbus(x.initial);
        const good=await x.confirm(plan);
        assert.equal(good.state,'verified',JSON.stringify(good));
        assert.equal(good.matches,true);
        assert.equal(good.compatible,true);
        assert.deepEqual(await x.query(x.id.requestId),good);
        assert.deepEqual(await x.confirm({digest:'0'.repeat(64)}),{error:'CONFLICT'});
        assert.deepEqual(await x.confirm(plan),good);
        assert.equal(fs.statSync(x.latest).mode&0o777,0o600);
        assert.ok(!fs.existsSync(x.previous));
        const saved=fs.readFileSync(x.latest,'utf8');
        assert.ok(!saved.includes(stale));
        const actual=JSON.parse(saved).payload.image.kv;
        for(const k of ['ss_basic_enable','ss_basic_mode','ss_basic_shunt_rules','ss_basic_shunt_default_node',
            'ss_basic_shunt_default_node_identity','ss_basic_shunt_default_dialer_node','ss_basic_shunt_default_dialer_node_identity',
            'ss_acl_default_ports','ss_subprof_ids','ss_subprof_abc','ssr_subscribe_mode','ss_failover_node_identity','fss_failover_node_identity',
            ...(schema===2?['fss_node_current','fss_node_current_identity','fss_node_failover_identity','fss_node_1']:['ssconf_basic_node','ssconf_basic__identity_1'])])
            assert.equal(actual[k],x.initial[k],k);
        const changed={...x.initial,ss_basic_shunt_unified:'1',ss_basic_day:'6'};
        x.env.writeDbus(changed);
        assert.equal((await x.query('CK_latest')).matches,false);
        x.id=request();
        const next=await x.preview();
        assert.equal(next.summary.legacySplit,false);
        assert.equal((await x.confirm(next)).state,'verified');
        assert.equal(fs.readFileSync(x.previous,'utf8'),saved);
        assert.equal((await x.query('CK_previous')).matches,false);
        assert.equal((await x.query('CK_latest')).matches,true);
        assert.deepEqual(x.env.readDbus(),changed);
        assert.deepEqual(x.env.dbusSets(),[]);
        assert.ok(!fs.existsSync(x.env.dir+'/restarts'));
        assert.doesNotMatch(JSON.stringify([x.env.wsCalls,x.env.httpCalls,plan,good]),/hidden\.invalid|private-subscription|ss_basic|ssconf_basic|lab-1/);
        assert.ok(!JSON.stringify([x.env.wsCalls,x.env.httpCalls,plan,good]).includes(x.initial.ss_subprof_abc));

        x.id=request();
        const third=await x.preview();
        assert.equal(third.rotates,true);
        x.env.env.FSS4_NOW_EPOCH=String(Number(x.env.env.FSS4_NOW_EPOCH)+181);
        assert.deepEqual(await x.confirm(third),{error:'REPLAN'});
        const current=fs.readFileSync(x.latest,'utf8');
        x.put('/koolshare/bin/df',"#!/bin/sh\necho 'dev 1 0 1 0% /'\n");
        x.env.env.PATH=x.env.dir+'/koolshare/bin:'+x.env.env.PATH;
        x.env.env.FSS4_FREE_BYTES='20000000';
        assert.deepEqual(await x.preview(),{error:'DURABILITY_UNAVAILABLE'});
        assert.equal(fs.readFileSync(x.latest,'utf8'),current);
        fs.unlinkSync(x.env.dir+'/koolshare/bin/df');
        x.env.writeDbus({...changed,fss_data_migrating:'1'});
        assert.deepEqual(await x.preview(),{error:'STALE_RULES'});
        x.env.writeDbus({...changed,ss_basic_shunt_default_dialer_node_identity:'a'});
        assert.deepEqual(await x.preview(),{error:'STALE_RULES'});
        x.env.writeDbus(schema===2?{...changed,fss_node_1:changed.fss_node_2}:{...changed,ssconf_basic__identity_1:'b'});
        assert.deepEqual(await x.preview(),{error:'STALE_RULES'});
        x.env.writeDbus(changed);
        fs.writeFileSync(x.latest,current.replace('"ss_basic_day":"6"','"ss_basic_day":"7"'));
        assert.deepEqual(await x.query('CK_latest'),{error:'CORRUPT'});
        assert.deepEqual(await x.preview(),{error:'CORRUPT'});
        assert.equal((await x.query('CK_previous')).state,'verified');
        assert.equal(fs.readFileSync(x.previous,'utf8'),saved);
        fs.unlinkSync(x.latest);
        fs.symlinkSync(x.previous,x.latest);
        assert.deepEqual(await x.preview(),{error:'DURABILITY_UNAVAILABLE'});
        assert.equal((await x.query('CK_previous')).state,'verified');
        assert.equal(fs.readFileSync(x.previous,'utf8'),saved);
        assert.deepEqual(x.env.dbusSets(),[]);
        x.client.close();
    }
}
run().then(()=>console.log('Checkpoint WS: private capture, idempotency, drift, two generations, capacity and corrupt-file checks passed'),
    err=>{console.error(err);process.exitCode=1;});
