'use strict';
// M2 SC-05. Exercise real draft and reference models with two independent sources.
const assert = require('node:assert/strict');
const Sub = require('../fancyss/res/fss4-subscribe.js');
const Drafts = require('../fancyss/res/fss4-drafts.js');
const epoch = {bootId:'B1', wanEpoch:4, runEpoch:7, savedRevision:12, loadedRevision:12,
    resourceDigest:'rules1', capabilityDigest:'cap1'};
const nodes = ['A','B'].map((source, i) => ({source, uid:source+':tokyo', identity:'tokyo',
    locator:i ? 8 : 2, name:'Tokyo', type:4}));
const incoming = {status:'ok', nodes:[{source:'A',identity:'new',name:'Tokyo',type:4,locator:9}]};
const netflix = {owner:'netflix',role:'service',family:'4',active:true,binding:'fixed',
    uid:'A:tokyo',locator:2,front:'inherit',frontUid:null};

for (const schema of [1,2]) {
    function setup(refs = []) {
        const kv = {ss_basic_proxy_ipv6_node:'',ss_basic_dns_plan:'1'};
        const session = Drafts.createDraftSession({schema,kv,savedKv:kv,loadedKv:kv,epoch});
        const center = Sub.createSubscribeCenter({schema,epoch,nodes,refs,loadedRefs:refs,loadedNodes:nodes,
            loadedEvidence:{...epoch,verified:true,kvDigest:'kv12'}, loadedKvDigest:'kv12',draftSession:session,
            profiles:['A','B'].map(id => ({id,name:'Same',enabled:true,url:'https://'+id+'.invalid/sub'}))});
        return {center,session};
    }
    for (const action of ['purge','sync','all']) {
        const {center,session} = setup();
        const before = center.getNodes();
        const p = action==='purge' ? center.previewDeleteProfile('A',{cleanupNodes:true}) :
            action==='sync' ? center.previewSyncProfile('A',incoming) :
            center.previewSyncAll({A:incoming,B:{status:'unchanged'}});
        assert.ok(p.ok);
        if (action==='purge') assert.equal(p.allowed,true);
        session.setFieldDraft('ss_basic_proxy_ipv6_node','2');
        const draft = session.listDrafts();
        const r = action==='purge' ? center.confirmDeleteProfile(p.planId) :
            action==='sync' ? center.confirmSyncProfile(p.planId) : center.confirmSyncAll(p.planId);
        assert.equal(r.code,'CONFLICT',action);
        assert.equal(r.writes,0);
        assert.equal(r.downloads,0);
        assert.deepEqual(center.getNodes(),before);
        assert.deepEqual(session.listDrafts(),draft);
    }
    const independent = setup();
    const remove = independent.center.previewDeleteProfile('A',{cleanupNodes:false});
    independent.session.setFieldDraft('ss_basic_dns_plan','2');
    const pending = independent.session.listDrafts();
    const done = independent.center.confirmDeleteProfile(remove.planId,{requestId:'U_REMOVE'});
    assert.ok(done.ok);
    assert.deepEqual(independent.session.listDrafts(),pending);
    const released = independent.center.getNodes();
    assert.equal(released.find(n=>n.uid==='A:tokyo').source,'local');
    assert.equal(released.find(n=>n.uid==='B:tokyo').source,'B');
    independent.session.setFieldDraft('ss_basic_proxy_ipv6_node','8');
    assert.ok(independent.center.confirmDeleteProfile(remove.planId,{requestId:'U_REMOVE'}).idempotentReplay);

    const referenced = setup();
    referenced.session.setFieldDraft('ss_basic_proxy_ipv6_node','2');
    assert.equal(referenced.center.previewDeleteProfile('A',{cleanupNodes:true,draftRefs:[]}).allowed,false);
    const {center} = setup([netflix]);
    const p = center.previewSyncProfile('A',incoming);
    assert.equal(p.sourcePreview.items.missing[0].uid,netflix.uid);
    assert.ok(p.sourcePreview.refsPlan.impacts.some(i=>i.owner==='netflix' && i.reason==='IN_USE'));
    const previous = center.getNodes();
    const refused = center.confirmSyncProfile(p.planId,{forceUnsafe:true});
    assert.equal(refused.ok,false);
    assert.deepEqual(center.getNodes(),previous);
    const cancelled = center.previewDeleteProfile('A',{cleanupNodes:false});
    center.cancelPreview();
    assert.equal(center.confirmDeleteProfile(cancelled.planId).code,'PLAN_MISSING');
    assert.deepEqual(center.getNodes(),previous);
    // The same bare identity across two sources is ambiguous even if a locator still exists.
    function target(identity) {
        return Sub.extractRefsFromKv({ss_basic_shunt_rules:[{id:'netflix',target_node_id:'8',
            target_node_identity:identity}]},nodes,{schema}).find(r=>r.owner==='netflix');
    }
    assert.equal(target('B:tokyo').uid,'B:tokyo');
    assert.ok(!nodes.some(n=>n.uid===target('tokyo').uid));
}
console.log('PASS M2 source identity, late references and cancellation on both stores');
