'use strict';
// Use the same R12 and update inputs as M2 and the #126 failure suite.
const assert = require('node:assert/strict');
const {fixture, cases: previous} = require('./fss4_m2_rehearsal');
const update = require('./fss4_update_fixture');
const path = require('node:path');
const api = name => require(path.join(process.argv[2] || path.resolve(__dirname,'../fancyss/res'),'fss4-'+name+'.js'));
const key = process.argv[3] || 'hnd_full';
const edition = key.split('_').pop(), arch = key.slice(0,-edition.length-1);
const drafts = base => api('drafts').createDraftSession({...base,savedKv:base.kv,loadedKv:base.kv});
const cases = {
    'SC-02'(base) {
        const s=drafts(base), field=base.schema===1?'ssconf_basic_node':'fss_node_current';
        s.beginEditor({id:'switch',field,entryValue:'1'});
        s.selectEditor('2');
        s.switchPage('#logs');
        assert.equal(s.getEditor().value,'2');
        assert.equal(s.cancelEditor().restored,'1');
        assert.equal(s.getDraftCount(),0);
        assert.equal(base.kv[field],'1');
        s.setFieldDraft('ss_basic_dns_plan','2');
        assert.deepEqual(s.buildWriteSet().changes,[{field:'ss_basic_dns_plan',before:'1',after:'2'}]);
    },
    'SC-04'(base) {
        const f=api('failover'), x={...base,system:'N:u1',shunt:true,
            nodes:base.nodes.map(n=>({...n,compatible:true})),
            refs:[{owner:'sys',role:'system',family:4},{owner:'other',binding:'fixed',uid:'N:u1',family:4},
                {owner:'stream',binding:'follow',active:true,family:6}]};
        Object.assign(x.kv,{ss_failover_enable:'1',ss_failover_s4_1:'2',ss_failover_c1:'1',ss_failover_s1:'3'});
        const patch=f.editBackup(x,'N:u2');
        assert.equal(patch.writes,0);
        Object.assign(x.kv,patch.fields);
        const plan=f.rehearse(x);
        assert.deepEqual(plan.affects,['sys.4','stream.6']);
        assert.equal(plan.unchanged.length,1);
        assert.equal(plan.eligible,false);
        x.refs[2].frontOk=false;
        assert.ok(f.rehearse(x).errors.includes('FOLLOW_CHAIN_INVALID'));
        x.nodes[1].uid='replacement';
        assert.equal(f.inspect(x).reason,'IDENTITY_MISMATCH');
    },
    'SC-06'(base) {
        const i=api('imports').createImportsCenter({edition,schema:base.schema,kv:{ss_basic_enable:'0'},serviceRunning:false,savedRevision:12});
        const content='vless://'+require('node:crypto').randomUUID()+'@first.invalid:443?security=tls&type=tcp#fixture';
        i.ingestFile({name:'a.txt',size:content.length,content});
        const v=i.getViewModel();
        assert.equal(v.savedNodeCount,0);
        const r=i.confirmImport({source:'file',planId:v.file.pendingPlanId,inputGeneration:v.file.inputGeneration,inputDigest:v.file.inputDigest});
        assert.equal(r.ok,true);
        assert.deepEqual([r.savedRevision,r.loadedRevision,r.rolesUnchanged,r.serviceRunning,r.serviceStarted],[13,null,true,false,false]);
        assert.equal(r.postImportReturn.requiresSeparateEnableConfirm,true);
        const n=i.getSavedNodes()[0], cap=api('network').capabilityForProtocol(n.type,'0',edition);
        const w=api('overview').start({enabled:false,revision:13,nodes:[{uid:n.uid,valid:cap.save,run:cap.run,shunt:cap.shunt}]});
        const p={mode:'shunt',fallback:'follow',revision:13,system:n.uid};
        const confirm={plan:w.preview(p).plan,outletConfirmed:true,impactConfirmed:true};
        assert.deepEqual([confirm.plan.udp,confirm.plan.ipv6,confirm.plan.webRTC],[false,false,false]);
        w.cancel();
        assert.equal(w.confirm(confirm,13),null);
        w.preview(p);
        assert.equal(w.confirm(confirm,13).requiresTransaction,true);
        assert.equal(w.confirm(confirm,13),null);
        assert.equal(i.getViewModel().serviceRunning,false);
    },
    'SC-09'(base) {
        const draft=drafts(base);
        draft.setFieldDraft('ss_basic_dns_plan','2');
        const diff=draft.listDrafts();
        previous['HOT-124'](base);
        assert.deepEqual(draft.listDrafts(),diff);
        const o=api('overview'), s={savedRevision:13,running:true,loaded:{revision:12,system:'N:u1'}};
        assert.equal(o.overview(s).pending,true);
        assert.equal(o.overview({...s,startFailed:true}).system,null);
        assert.equal(o.toggle({...s,startFailed:true},true),null);
    },
    'XP-02'(base) {
        previous['TASK-97-105'](base);
        const s=drafts(base);
        s.setFieldDraft('ss_basic_dns_plan','2');
        const before=s.listDrafts(), log=api('logs').logs(1000);
        log.select('plugin');
        assert.ok(log.accept({...log.poll(),rows:[{seq:1,at:9,version:12,event:'success',raw:'private.invalid'}]}));
        assert.doesNotMatch(JSON.stringify(log.read()),/private/);
        const center=api('maintenance').createMaintenanceCenter({...base,draftSession:s,updateEvidence:{requestId:'U-1'}});
        assert.equal(center.getViewModel('update').updateProgress.next,'query');
        assert.deepEqual(s.listDrafts(),before);
        assert.equal(base.kv.ss_basic_dns_plan,'1');
    },
    'XP-05'(base) {
        const b=api('backup-ui'), doc=JSON.parse(b.serializeNativeJsonExport(base.kv));
        doc.nodes.push({...doc.nodes[0],_id:'90',_identity:'u90',type:'9',name:'extra'});
        doc.node_order.push('90');
        const inspect=pkgType=>b.inspectBackupPreflight(JSON.stringify(doc),{currentKv:base.kv,pkgType,storeSchema:base.schema});
        assert.equal(inspect('full').allowed,true);
        assert.deepEqual(inspect('lite').quarantinedNodeIds,['90']);
        doc.node_current='90';
        assert.equal(inspect('lite').allowed,false);
        assert.equal(inspect('lite').silentFallback,false);
        assert.equal(inspect('full').allowed,true);
        const deletion=api('subscribe').createSubscribeCenter(base).previewBatchDelete('all');
        assert.deepEqual([deletion.targetCount,deletion.writes,deletion.delegatedTo89],[6,0,true]);
        previous['RESTORE-104'](base);
    },
    'XP-06'(base) {
        const a=drafts(base), b=drafts(base);
        a.setFieldDraft('ss_basic_dns_plan','2');
        assert.ok(a.beforeUnloadPrompt());
        assert.equal(b.beforeUnloadPrompt(),null);
        const c=api('latency').createLatencyController({epoch:base.epoch,nowSec:()=>1000,
            nodes:[{nodeUid:'N:u1',locator:'1',type:'4',name:'one',server:'one.invalid',port:'443',connectionDigest:'c1',savedRevision:12}]});
        const ownership={runnerPid:4242,generation:'g1',listenPort:10801,portVerified:true};
        c.recordSample({nodeUid:'N:u1',state:'ok',latencyMs:0,sampledAtSec:1000,ownership});
        assert.equal(c.getNodeSampleView('N:u1',1900).state,'expired');
        assert.equal(c.getEligibleSamplesForFailover(1900).eligible.length,0);
        c.destroy();
        assert.equal(a.getDraftCount(),1);
    },
    'XP-09'(base) {
        const outcome=api('latency').classifyOutcome({state:'timeout'},{});
        assert.deepEqual([outcome.state,outcome.isNodeConnectivityFailure],['process_not_ready',false]);
        previous['HOT-124'](base);
    },
    'XP-10'(base) {
        const m=api('maintenance'), input=update.fixture(arch,edition,false,true,'package');
        const dry=m.inspectUpdatePreflight(input);
        assert.equal(dry.ok,true);
        assert.equal(dry.snapshot.enabled,false);
        input.freeBytes['/tmp']=0;
        const low=m.inspectUpdatePreflight(input);
        assert.equal(low.ok,false);
        assert.deepEqual(low.operations,[]);
        const snap={requestId:'U-M3',serviceRunning:false};
        assert.equal(m.updateProgress(snap,null).next,'query');
        const receipt={kind:'receipt',requestId:snap.requestId,state:'protected',loadedVerified:false,
            failure:{code:'REGISTRATION_UNRECOVERED'},components:['files','registration','version','comm','service']
            .map(name=>({name,status:name==='registration'?'failed':'verified'}))};
        assert.equal(m.updateProgress(snap,receipt).next,'update.registrationRepair');
        assert.equal(m.updateProgress(snap,{...receipt,requestId:'other'}).next,'query');
    }
};
const report={};
for (const schema of [1,2]) {
    const base=fixture(schema,edition);
    report[schema]=[];
    for (const [id,run] of Object.entries(cases)) {
        run(structuredClone(base));
        report[schema].push(id);
    }
}
console.log(JSON.stringify(report));
