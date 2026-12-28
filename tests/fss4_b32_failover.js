'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-failover');
const nodes = ['A','B','C','D'].map((uid,i)=>({uid,locator:i+1,compatible:uid!=='C'}));
for(const schema of [1,2]) {
    const x={schema,system:'A',nodes,shunt:true,kv:{ss_failover_s4_3:'4',fss_node_failover_backup:'4',
        ss_failover_enable:'1',ss_failover_s4_1:'1',ss_failover_c1:'1',ss_failover_s1:'3'},
        refs:[{owner:'system',role:'system',family:4},{owner:'stream',binding:'follow',active:true,family:6},
            ...['fixedA','fixedC','direct','reject','front'].map(owner=>({owner,binding:'fixed',uid:'A',family:4}))]};
    assert.equal(M.inspect(x).backup,'D');
    assert.equal(M.inspect(x).policy.mode,'notify');
    assert.ok(M.rehearse(x).errors.includes('ACTION_FORBIDDEN'));
    const patch = M.editBackup(x,'B');
    assert.equal(patch.writes,0);
    assert.equal(Object.keys(patch.fields).includes('ss_failover_s4_3'),schema===1);
    Object.assign(x.kv,patch.fields);
    assert.equal(M.inspect(x).backup,'B');
    for(const invalid of ['A','C','Z']) assert.ok(M.editBackup(x,invalid).error);
    x.kv.ss_failover_s4_1='2';
    const plan=M.rehearse(x);
    assert.deepEqual(plan.affects,['system.4','stream.6']);
    assert.equal(plan.unchanged.length,5);
    assert.equal(plan.eligible,false);
    x.refs[1].frontOk=false;
    assert.ok(M.rehearse(x).errors.includes('FOLLOW_CHAIN_INVALID'));
    assert.equal(M.evaluate(x,{policy:M.inspect(x).policy},{}).handoff,null);
    assert.equal(M.inspect({...x,nodes:[nodes[0],{uid:'Z',locator:2}]}).reason,'IDENTITY_MISMATCH');
    Object.assign(x.kv,M.editBackup(x,null).fields);
    assert.equal(M.inspect(x).backup,null);
}
assert.equal(M.inspect({schema:2}).policy.mode,'notify');
console.log('PASS #83 failover');

const H = require('../fancyss/res/fss4-health');
function fixture(schema) {
    const req=H.makeEvaluateData(), epoch=req.epoch, digest='fixture-path-for-u8';
    const kv=schema===1 ? {ss_failover_s4_3:'8',fss_failover_node_identity:'A:u8'} :
        {fss_node_failover_backup:'8',fss_node_failover_identity:'A:u8'};
    const refs=[
        {owner:'sys',role:'system',family:'both',active:true,binding:'fixed',uid:req.system,locator:2},
        {owner:'video',role:'service',family:'4',active:true,binding:'fixed',uid:req.system,locator:2},
        {owner:'fallback',role:'fallback',family:'both',active:true,binding:'direct'},
        {owner:'rtc',role:'webrtc',family:'4',active:true,binding:'follow',frontOk:true},
        {owner:'media',role:'service',family:'6',active:false,binding:'follow'}
    ];
    const nodes=[2,8,41].map(locator=>({locator,uid:'A:u'+locator,compatible:true}));
    const x={schema,kv,nodes,system:req.system,shunt:true,epoch,refs,authorized:true,grantId:'G1',scopeMatch:true};
    const ctx={shunt:true,system:req.system,order:req.order.slice(),refs:structuredClone(refs),policy:{...req.policy},
        nowMs:req.nowMs,currentEpoch:epoch,meta:{'A:u8':{protocol:'vmess',connectionDigest:'c8',chainDigest:'path8'}},
        grant:{...req.policy,policyVersion:12,followOwners:['rtc.4']},
        round:{eventId:'E17',sampleId:'s5',seq:5,decision:'verify_candidate'},
        proof:{proofId:'p8',eventId:'E17',grantId:'G1',candidate:'A:u8',epoch,sampleId:'s5',seq:5,
            verifiedPathDigest:digest,followOwners:['rtc.4'],followPathDigests:{'rtc.4':'rtc-path'},ok:true,expiresAtMs:40000},
        verification:{proofId:'p8',candidate:'A:u8',sampleId:'s5',ok:true,verified:true,epoch,
            verifiedPathDigest:digest,pathDigest:digest,path:['A:u8'],landingUid:'A:u8'},
        followVerifications:{'rtc.4':{family:'4',path:['A:u8'],ok:true,verifiedPathDigest:'rtc-path',epoch,landingUid:'A:u8'}}};
    return {x,req,ctx};
}
for(const schema of [1,2]) {
    const {x,req,ctx}=fixture(schema);
    const before=structuredClone({x,req,ctx});
    const ok=M.evaluate(x,req,ctx);
    assert.equal(ok.handoff?.persistAllowed,true,JSON.stringify(ok));
    assert.equal(ok.writes,0);
    assert.deepEqual({x,req,ctx},before);
    for(const corrupt of [
        c=>delete c.proof, c=>c.proofs={p8:{...c.proof,consumed:true}}, c=>c.refs[0].uid='A:u8',
        c=>c.refs[3].frontOk=false, c=>c.proof.expiresAtMs=c.nowMs, c=>c.proof.consumed=true,
        c=>c.followVerifications['rtc.4'].family='6',
        (c,b)=>delete b.kv[b.schema===1?'fss_failover_node_identity':'fss_node_failover_identity'],
        (c,b)=>c.schema=3-b.schema, (c,b)=>b.refs.push(null),
        c=>c.grant.revoked=true, c=>c.grant.followOwners=[], c=>c.usedProofIds=['p8'],
        c=>c.round.eventId='old', c=>c.wanPending=true, c=>c.actionInFlight=true,
        c=>delete c.followVerifications, c=>c.followVerifications['rtc.4'].path=[],
        c=>c.followVerifications['rtc.4'].verifiedPathDigest='replaced',
        c=>c.verification.path=[], c=>c.verification.landingUid='A:u41',
        c=>c.refs.push({role:'service',owner:'other',binding:'follow',active:true,family:'6'}),
        (c,b)=>b.refs[3].active='1', (c,b)=>b.nodes.push({uid:'D',locator:8,compatible:true}),
        (c,b)=>b.authorized=false, (c,b)=>b.refs[3].frontOk=false,
        (c,b)=>b.epoch={...b.epoch,wanEpoch:9},
        (c,b,r)=>r.window[2].source='webtest'
    ]) {
        const {x,req,ctx}=fixture(schema);
        corrupt(ctx,x,req);
        assert.equal(M.evaluate(x,req,ctx).handoff,null,String(corrupt));
    }
    const expected = schema===1?['shunt.runner','ssconf_basic_node','ss_failover_s4_3','fss_failover_node_identity']:
        ['shunt.runner','fss_node_current','fss_node_failover_backup','fss_node_current_identity','fss_node_failover_identity'];
    assert.deepEqual(ok.handoff.previewRequest.data.changes.map(c=>c.field),expected);
    assert.equal(ok.handoff.previewRequest.data.baseRevision,req.epoch.savedRevision);
    assert.deepEqual(ok.handoff.authorizedFollowOwners,['rtc.4']);
    const kv={...x.kv};
    for(const change of ok.handoff.changes) kv[change.field]=change.after;
    assert.equal(M.inspect({...x,kv,system:'A:u8'}).backup,'A:u2');
    assert.ok(!ok.handoff.changes.some(c=>/rule|fallback|default_node/.test(c.field)));
}
console.log('PASS #83 grant and full-path evidence before isolated handoff');
