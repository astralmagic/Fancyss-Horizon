'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-diagnostics');
const R=require('../fancyss/res/fss4-routes');
const epoch=R.makeEpoch();
const snapshot={epoch,loadedEvidence:{...epoch,verified:true,readback:true},snapshotId:'R12',schema:2,nodes:[{locator:1,uid:'N:1',identity:'n1',source:'N',type:4,state:'ready'}],
    refs:['system','fallback'].map(role=>({owner:role==='system'?'sys':'def',role,family:'both',binding:'fixed',uid:'N:1',locator:1,active:true,front:'inherit',frontUid:null})),
    rules:[],kv:{ss_basic_mode:'7'},acl:{mainMode:7,rows:[]},capabilities:{udp:true,ext:true,mangle:true}};
const det=R.computeRoutesCompileDetailed(R.makeCompileData({view:'loaded'}),snapshot);
const table=det.table, req=R.makeTraceData({tableId:table.tableId});
const route=M.trace(req,table);
assert.equal(route.label,'fallback');
assert.ok(route.canProbe);
const client={query:req,route,kind:'client',result:'ok',samePath:true,at:100};
const view=(c,now=101)=>M.inspect(req,table,{client:c},now,50);
assert.equal(view(client).clientVerified,true);
assert.equal(view({...client,route:{...route,loaded:false}}).client,'expired');
assert.equal(view({...client,route:{...route,revision:999}}).client,'expired');
const original=JSON.stringify(req);
const dual=M.inspectBoth(req,table,{'4':{client},'6':{client}},101,50);
assert.deepEqual(dual.map(v=>v.family),['4','6']);
assert.equal(dual[0].client,'ok');
assert.notEqual(dual[1].client,'ok');
assert.equal(dual[0].route.label,'fallback');
assert.equal(JSON.stringify(req),original);
assert.equal(M.inspectBoth({...req,device:{...req.device,address:'192.0.2.2'}},table),null);
assert.equal(M.inspectBoth({...req,device:{...req.device,domain:'::1'}},table),null);
assert.ok(M.inspectBoth({...req,epoch:{...epoch,wanEpoch:42}},table).every(v=>v.route.error==='STALE_TABLE'));
assert.ok(M.inspectBoth(req,{...table,view:'saved'},{'4':{client}},101,50).every(v=>v.client==='unknown'));
assert.equal(view({...client,kind:'foreign4'}).clientVerified,false);
assert.equal(view({...client,samePath:false}).client,'limited');
assert.equal(view(client,150).client,'expired');
for(const device of [{family:'6'},{transport:'udp'},{mac:'02:00:00:00:00:28'},{source4:'192.0.2.2'},{port:80},{domain:'other.invalid'}]) {
    assert.equal(view({...client,query:{...req,device:R.makeDevice(device)}}).client,'expired');
}
assert.equal(view({...client,route:{...route,path:['front','N:1']}}).client,'expired');
assert.equal(view({...client,query:{...req,epoch:{...epoch,runEpoch:42}}}).client,'expired');
assert.equal(M.trace(req,{...table,view:'saved'}).canProbe,false);
assert.equal(M.trace({...req,epoch:{...epoch,wanEpoch:22}},table).error,'STALE_TABLE');
const s=M.session(), token=s.begin(req,table,0);
assert.equal(s.begin(req,table,1),null);
assert.equal(s.read(10000).result,'timeout');
const b=s.begin(req,table,10001);
const reply={...client,kind:'request'};
assert.equal(s.receive({...reply,id:token.id},req,table,10002),false);
assert.ok(s.receive({...reply,id:b.id,at:10002},req,table,10002));
s.leave();assert.equal(s.read(10003),null);
const row={tag:'out',at:1,up:0,down:5};
assert.deepEqual(M.aggregate([row,row]),{targets:1,upload:0,download:5});
assert.equal(M.aggregate([{tag:'out'}]).upload,null);
console.log('PASS #91 diagnostics');
async function probes() {
    let live = {query:req,table}, sent, finish, aborts=0, timer, now=100;
    const clock = {now:()=>now, set:(cb,t)=>{assert.equal(t,10000);timer=cb;return 1;},clear:()=>{timer=null;}};
    const current=()=>live;
    const agent=M.createProbe(task=>{
        sent=task;
        return {promise:new Promise(resolve=>{finish=resolve;}),abort(){aborts++;}};
    },current,clock);
    assert.equal(await M.createProbe(null,current).run(),'limited');
    live={query:req,table:{...table,view:'saved'}};
    assert.equal(await agent.run(),'limited');
    assert.equal(sent,undefined);
    live={query:req,table};
    let pending=agent.run();
    assert.equal(await agent.run(),'busy');
    assert.deepEqual(sent.query,req);
    assert.equal(sent.retries,0);
    finish({...reply,id:sent.id});
    assert.equal(await pending,'ok');
    pending=agent.run(); finish({...reply,id:sent.id,samePath:false});
    assert.equal(await pending,'limited');
    pending=agent.run(); finish({...reply,id:sent.id,at:99});
    assert.equal(await pending,'expired');
    pending=agent.run(); live=null; finish({...reply,id:sent.id});
    assert.equal(await pending,'expired');
    live={query:req,table};
    pending=agent.run(); const late=finish; timer();
    assert.equal(await pending,'timeout');
    pending=agent.run(); late({...reply,id:sent.id}); agent.cancel();
    assert.equal(await pending,'cancelled');
    assert.equal(aborts,2);
    assert.equal(timer,null);
    pending=agent.run(); now+=10000; finish({...reply,id:sent.id});
    assert.equal(await pending,'timeout');
    assert.equal(await M.createProbe(()=>Promise.reject(new Error('offline')),current).run(),'failed');
}
probes().then(()=>console.log('PASS #91 single-flight probe')).catch(e=>{console.error(e);process.exitCode=1;});

for(const change of [{family:'6'},{status:'blocked'},{reason:'WAN6_PENDING'},{canProbe:false},{label:'not_entered'}]) {
    const mismatch={...client,route:{...route,...change}};
    assert.equal(view(mismatch).client,'expired');
    const flow=M.session(), task=flow.begin(req,table,99);
    assert.equal(flow.receive({...mismatch,kind:'request',id:task.id},req,table,101),false);
    assert.ok(flow.receive({...reply,id:task.id},req,table,101));
    assert.equal(flow.receive({...reply,id:task.id},req,table,101),false);
}
for(const change of [{verified:false},{readback:false},{runEpoch:42},{wanEpoch:42},{bootId:'other'},{loadedRevision:11}]) {
    const stale={...table,loadedEvidence:{...snapshot.loadedEvidence,...change}};
    assert.equal(M.trace(req,stale).loaded,false);
    assert.equal(M.session().begin(req,stale,101),null);
    assert.equal(M.inspect(req,stale,{client},101,50).clientVerified,false);
}
const predicted=R.computeRoutesCompileDetailed(R.makeCompileData({view:'loaded'}),{...snapshot,loadedEvidence:null}).table;
assert.equal(predicted.evidence,'predicted');
const request=R.makeTraceData({tableId:predicted.tableId});
assert.ok(M.inspectBoth(request,predicted,{},101,50).every(v=>!v.route.loaded && !v.route.canProbe));
assert.deepEqual(M.aggregate([{...row,epoch},{...row,epoch:{...epoch,runEpoch:42},at:2,up:99},
    {...row,tag:'old'}],epoch),{targets:1,upload:0,download:5});
assert.equal(M.aggregate([row,{...row,up:3}]).upload,null);
console.log('PASS #91 loaded evidence and sample isolation');

// #310 PR4 · DIG / log / executor failure taxonomy and read-only recovery entries.
for (const [code,label] of [['query_failed','查询失败'],['execution_failed','执行失败'],['receipt_unavailable','回执不可用'],['unverifiable_response','响应不可验证']]) {
    for (const area of ['dig','logs','diag']) {
        const f=M.channelFailure(code,area);
        assert.equal(f.label,label);
        assert.equal(f.code,code);
        assert.equal(f.writes,0);
        assert.equal(f.allowLoadDns,false);
        assert.ok(f.retryLabel && f.repairRoute && f.repairLabel);
        assert.doesNotMatch(f.repairLabel,/加载|应用\s*DNS/);
    }
}
const df=[
    [{supported:false},'receipt_unavailable'],
    [{supported:true,rejected:true},'execution_failed'],
    [{supported:true,rawReceived:false},'receipt_unavailable'],
    [{supported:true,rawReceived:true,validSample:false},'unverifiable_response'],
    [{supported:true,rawReceived:true,validSample:true,expired:true},'unverifiable_response'],
    [{supported:true,rawReceived:true,validSample:true,stale:true},'unverifiable_response'],
    [{supported:true,rawReceived:true,validSample:true,result:'timeout'},'query_failed'],
    [{supported:true,rawReceived:true,validSample:true,result:'refused'},'query_failed'],
    [{supported:true,rawReceived:true,validSample:true,result:'failed'},'query_failed']
];
for(const [input,code] of df) assert.equal(M.digFailure(input).code,code,JSON.stringify(input));
assert.equal(M.digFailure({supported:true,rawReceived:true,validSample:true,result:'ok'}),null);
assert.equal(M.digFailure({supported:true,rawReceived:true,validSample:true,result:'nxdomain'}),null);
assert.match(M.digFailure(df[4][0]).reason,/采样已过期/);
const lf=[
    [{noFetch:true},'receipt_unavailable'],
    [{threw:true},'query_failed'],
    [{rejected:true},'execution_failed'],
    [{httpBad:true,status:403},'receipt_unavailable'],
    [{contentFailed:true},'unverifiable_response']
];
for(const [input,code] of lf) assert.equal(M.logFailure(input).code,code,JSON.stringify(input));
assert.equal(M.logFailure({}).code,'receipt_unavailable');
assert.equal(M.logFailure({}).label,'回执不可用');
assert.equal(M.logFailure().code,'receipt_unavailable');
assert.doesNotMatch(M.logFailure({httpBad:true,status:403}).reason,/SECRET/);
console.log('PASS #310 PR4 failure taxonomy');
