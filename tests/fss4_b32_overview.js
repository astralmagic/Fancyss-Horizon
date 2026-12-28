'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-overview');
const one={uid:'A',valid:true,run:true,shunt:true}, two={...one,uid:'B'};
assert.equal(M.choices([]).mode,'import');
assert.equal(M.choices([{...one,shunt:false}]).mode,'single');
assert.equal(M.choices([one,two]).system,null);
let w=M.start({nodes:[],enabled:false,revision:3});
assert.equal(w.stage('p',1).apply,false);
assert.equal(w.cancel().choices.run.length,0);
w.stage('a',1);
const r={handle:'a',savedRevision:4,previousRevision:3,nodes:[one],enabled:false,state:'saved_only'};
assert.equal(w.imported({...r,handle:'old'}),false);
assert.ok(w.imported(r));
assert.equal(w.cancel().choices.system,'A');
const p={mode:'shunt',revision:4,system:'A',ruleCount:0,fallback:'direct'};
assert.equal(w.preview(p),null);
p.fallback='follow';
const confirm={plan:w.preview(p).plan,outletConfirmed:true,impactConfirmed:true};
assert.equal(w.confirm(confirm,5),null);
w.preview(p);
assert.equal(w.confirm(confirm,4).plan.udp,false);
assert.equal(w.confirm(confirm,4),null);
assert.equal(w.view().enabled,false);
const live={revision:4,system:'A',wan6:false,nodeIPv4Only:true,businessIPv6:true,
    services:[{name:'S',ipv4:{tag:'t'},ipv6:{tag:'t'}},{invalid:true,ipv4:{tag:'t'}}]};
const x={loaded:live,running:true,savedRevision:5,draft:true,system:'B'};
const v=M.overview(x);
assert.equal(v.targets,1);assert.equal(v.invalid,1);
assert.equal(v.system,'A');assert.ok(v.draft && v.pending);
assert.equal(v.businessIPv6,'unknown');
assert.equal(M.overview({...x,loaded:{...live,wan6:true}}).businessIPv6,'yes');
assert.equal(M.overview({...x,running:false}).system,null);
assert.equal(M.overview({...x,startFailed:true}).state,'failed');
assert.equal(M.overview({}).state,'unknown');
assert.equal(M.toggle(x,false).impact,'possible_direct');
assert.equal(M.toggle({},true),null);
// A component receipt must never be interpreted as proof of a running service.
const epoch = {bootId:'boot',runEpoch:2,wanEpoch:3,savedRevision:5,loadedRevision:4,resourceDigest:'r',capabilityDigest:'c'};
const runtimeEvidence = {...epoch,savedRevision:4,lastRequestId:'r1',schema:1,kind:'fss4-real-dns-runtime',
    source:'real_dns_executor',verified:true,dnsPlan:'1',udp:'verified',tcp:'verified',query:'verified',
    udpVerified:true,tcpVerified:true,queryVerified:true};
const probe={...epoch,epoch,runtimeEvidence,guardState:'unchanged',serviceEnabled:true,externalDrift:false,
    loadedDns:'1',realWriteScope:'dns.plan',ok:true,writes:0};
assert.deepEqual(M.dnsReadback(probe),{saved:5,loaded:4,plan:'1',state:'pending',writes:0});
for(const patch of [{bootId:'old'},{wanEpoch:4},{runEpoch:1},{queryVerified:'true'},{tcpVerified:false},{udp:null},{loadedRevision:3}])
    assert.equal(M.dnsReadback({...probe,runtimeEvidence:{...runtimeEvidence,...patch}}).loaded,null);
for(const patch of [{externalDrift:true},{guardState:'active'},{serviceEnabled:false},{loadedDns:'2'}])
    assert.equal(M.dnsReadback({...probe,...patch}).plan,null);
assert.equal(M.dnsReadback({...probe,ok:false}),null);
for(const patch of [{running:false},{startFailed:true}]) {
    const stale=M.overview({...x,...patch,loaded:{...live,process:true,proxy:true,memory:33,upload:21,wan6:true}});
    assert.deepEqual([stale.process,stale.proxy,stale.wan6,stale.memory,stale.upload],['unknown','unknown','unknown',null,null]);
}
assert.equal(M.choices([one,{...one}]).system,null);
const bad=M.start({nodes:[one],revision:4,enabled:false});
for(const flag of [0,'0','false',{},1]) {
    assert.ok(bad.preview(p));
    assert.equal(bad.confirm({...confirm,impactConfirmed:flag},4),null);
}
assert.equal(bad.preview(null),null);
assert.equal(bad.stage('x',1).baseRevision,4);
assert.equal(bad.imported({...r,handle:'x',previousRevision:4,savedRevision:4.5}),false);
assert.equal(bad.imported({...r,handle:'x',previousRevision:4,savedRevision:5,nodes:[one,one]}),false);
console.log('PASS #85 overview');

for (const change of [{savedRevision:8},{nodes:[]},{nodes:[null]},{nodes:[one,two]},
    {nodes:[{...one,uid:' A'}]},{rolesUnchanged:false},{serviceRunning:true},{serviceStarted:'0'}]) {
    const wizard=M.start({revision:3,enabled:false});
    wizard.stage('a',1);
    assert.equal(wizard.imported({...r,...change}),false);
    assert.equal(wizard.view().revision,3);
}
for (const change of [{savedRevision:3},{externalDrift:true},{guardState:'protected'},
    {loaded:{...live,loadedVerified:0}},{startFailed:'false'}]) {
    assert.equal(M.overview({...x,...change}).state,'unknown');
    assert.equal(M.toggle({...x,...change},false),null);
}
const I=require('../fancyss/res/fss4-imports'), N=require('../fancyss/res/fss4-network');
function fixture(schema){
    const center=I.createImportsCenter({kv:{ss_basic_enable:'0'},schema,serviceRunning:false,savedRevision:12,edition:'full'});
    const content='vless://'+require('node:crypto').randomUUID()+'@test.invalid:443?security=tls&type=tcp#test';
    center.ingestFile({name:'a.txt',content,size:content.length});
    const v=center.getViewModel().file;
    const r=center.confirmImport({source:'file',planId:v.pendingPlanId,inputGeneration:v.inputGeneration,inputDigest:v.inputDigest});
    assert.equal(r.ok,true);
    return center;
}
for(const schema of [1,2]) {
    const center=fixture(schema), vm=center.getViewModel(), saved=center.getSavedNodes(), capability=N.capabilityForProtocol;
    const from=M.savedImport(vm,saved,capability);
    assert.deepEqual(from,{revision:13,enabled:false,nodes:[{...one,uid:saved[0].uid}]});
    const wizard=M.start(from), input={...p,revision:13,system:saved[0].uid};
    const proposal=wizard.preview(input);
    assert.equal(proposal.writes,0);
    wizard.cancel();
    const approval={...confirm,plan:proposal.plan};
    assert.equal(wizard.confirm(approval,13),null);
    wizard.preview(input);
    assert.equal(wizard.confirm({...approval,outletConfirmed:false},13),null);
    wizard.preview(input);
    assert.equal(wizard.confirm(approval,13).requiresTransaction,true);
    assert.equal(wizard.confirm(approval,13),null);
    assert.equal(center.getViewModel().serviceRunning,false);
    assert.deepEqual(center.getSavedNodes(),saved);
    for(const mismatch of [{serviceStarted:true},{rolesUnchanged:false},{savedRevision:11},{refsGraphVerified:false},
        {loadedRevision:13},{importedCount:2},{importedNodes:[null]},{postImportReturn:null}])
        assert.equal(M.savedImport({...vm,lastImportResult:{...vm.lastImportResult,...mismatch}},saved,capability),null);
    assert.equal(M.savedImport(vm,[{...saved[0],locator:2}],capability),null);
}
console.log('PASS #99 -> #85 saved-only import and explicit activation rehearsal');
