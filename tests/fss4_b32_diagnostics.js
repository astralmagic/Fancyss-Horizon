'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-diagnostics');
const R=require('../fancyss/res/fss4-routes');
const epoch=R.makeEpoch();
const snapshot={epoch,snapshotId:'R12',schema:2,nodes:[{locator:1,uid:'N:1',identity:'n1',source:'N',type:4,state:'ready'}],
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
assert.ok(s.receive({...reply,id:b.id},req,table,10002));
s.leave();assert.equal(s.read(10003),null);
const row={tag:'out',at:1,up:0,down:5};
assert.deepEqual(M.aggregate([row,row]),{targets:1,upload:0,download:5});
assert.equal(M.aggregate([{tag:'out'}]).upload,null);
console.log('PASS #91 diagnostics');
