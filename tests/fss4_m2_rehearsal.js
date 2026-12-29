'use strict';
// The package runner supplies a private directory containing only source-matched JS.
const assert = require('node:assert/strict');
const path = require('node:path');
const res = process.argv[2] || path.resolve(__dirname, '../fancyss/res');
const api = name => require(path.join(res, 'fss4-' + name + '.js'));
const ctx = {};
require('node:vm').runInNewContext(require('node:fs').readFileSync(path.join(res, 'shunt_manifest.json.js'), 'utf8'), ctx);
const manifest = ctx.SHUNT_PRESET_MANIFEST;
const epoch = {bootId:'B1', wanEpoch:4, runEpoch:7, savedRevision:12, loadedRevision:12,
    resourceDigest:'rules1', capabilityDigest:'cap1'};
const nodes = [1,2,3,4,5,6].map(locator => ({
    locator, uid:'N:u'+locator, source:'N', identity:'u'+locator, name:'N'+locator, type:4, state:'ready',
    server:'n'+locator+'.invalid', a:['203.0.113.'+locator], aaaa:['2001:db8::'+locator]
}));
const netflix = {id:'netflix', enabled:true, preset:'netflix', action:'proxy', domains:['netflix.invalid'],
    target_node_id:'2', target_node_uid:'N:u2', target_node_identity:'u2',
    dialer_node_id:'3', dialer_node_uid:'N:u3', dialer_node_identity:'u3',
    ipv6_mode:'node', ipv6_node_id:'4', ipv6_node_uid:'N:u4', ipv6_node_identity:'u4', ipv6_dialer_node_id:''};
const fallback = {binding:'fixed', locator:1, targetUid:'N:u1', identity:'u1'};
const probes = ['tv','phone'].map((id,i) => ({id, entry:'lan', source4:'192.0.2.'+(26+i),
    source6:'2001:db8::'+(26+i), mac:'02:00:00:00:00:'+(26+i), transport:'tcp', port:443, domain:'netflix.invalid'}));
const tv = {index:1, id:'tv', match:'mac', ip:probes[0].source4, mac:probes[0].mac, name:'TV', mode:'7', port:'all'};
const cases = {
    'RESTORE-104'(base) {
        const backup = api('backup-ui');
        const doc = JSON.parse(backup.serializeNativeJsonExport(base.kv));
        const preflight = () => backup.inspectBackupPreflight(JSON.stringify(doc),
            {currentKv:base.kv,pkgType:base.edition,storeSchema:base.schema});
        assert.equal(preflight().allowed,true);
        doc.node_current='999';
        const bad = preflight();
        assert.equal(bad.allowed,false);
        assert.equal(bad.silentFallback,false);
        assert.ok(bad.issues.some(i=>i.code==='DANGLING_CURRENT_REF'));
        assert.equal(bad.referenceCheck.realWriteOpen,false);
    },
    'NODE-86-96-99'(base) {
        const draftSession = api('drafts').createDraftSession({...base,savedKv:base.kv,loadedKv:base.kv});
        const library = api('nodes').createNodeLibraryStore({...base,loadedKv:base.kv,draftSession});
        const list = () => library.getLibraryViewModel().flatNodes;
        assert.equal(list().length,6);
        const view = list();
        const preview = library.openRoleAction('setSystem',view[1].uid).editor.preview.switchPlan;
        assert.deepEqual([preview.writes,preview.loadedVerified,preview.evidence],[0,false,'predicted']);
        library.cancelRoleAction();
        assert.equal(draftSession.getDraftCount(),0);
        assert.deepEqual(list(),view);
        const st = api('node-editor').createNodeEditorStore(base);
        st.openAdd(4);
        st.setField('xray_network','xhttp');
        st.setField('xray_xhttp_mode','stream-one');
        st.setField('xray_network_security','tls');
        st.setField('xray_network_security_alpn_h2','1');
        st.setField('xray_network_security_alpn_h3','1');
        const f = st.getViewModel().fields;
        assert.deepEqual([f.xray_xhttp_mode,f.xray_network_security_alpn_h3,f.xray_network_security_alpn_h2],['stream-one','1','']);
        const imp = api('imports').createImportsCenter({...base,serviceRunning:false,draftSession});
        assert.equal(imp.ingestFile({name:'empty.yaml',size:0,content:''},{via:'picker'}).code,'EMPTY_FILE');
        assert.equal(imp.confirmImport({source:'file'}).writes,0);
        assert.equal(draftSession.getDraftCount(),0);
    },
    'TASK-97-105'(base) {
        const s = api('drafts').createDraftSession({...base,savedKv:base.kv,loadedKv:base.kv});
        s.setFieldDraft('ss_basic_dns_plan','2');
        const previous = s.listDrafts();
        const c = api('cron-core').createCronCoreCenter({...base,draftSession:s,serviceRunning:false,
            unrelatedDrafts:previous, scheduleExecutor(req) {
                assert.equal(req.scope,'cron.reboot');
                assert.ok(!('ss_basic_dns_plan' in req.cronKv));
                return {ok:true,requestId:req.requestId};
            }});
        c.setCronField('ss_reboot_check','1');
        assert.equal(c.saveSchedule({requestId:'plan'}).saved,true);
        assert.equal(c.confirmImmediateReboot({confirmed:true}).code,'SERVICE_STOPPED_CANNOT_REBOOT');
        const l = api('latency').createLatencyController({...base,draftSession:s,onSettingsSave(req) {
            assert.deepEqual(req.scope,['latency.settings']);
            assert.equal(req.serviceStartOrReload,false);
            assert.equal(req.commitsRouteDraft,false);
            return {ok:true};
        }});
        l.setSettingsDraft({ss_basic_lt_cru_time:'60'});
        assert.ok(l.saveSettings().ok);
        l.destroy();
        assert.deepEqual(s.listDrafts(),previous);
    },
    'XP-07'(base) {
        const store = api('dns-config').createDnsConfigStore(base);
        const ref = (owner,role,family,binding,locator=null) => ({owner,role,family,binding,locator,
            active:true, uid:locator?'N:u'+locator:null, front:'inherit',frontUid:null});
        const refs = [ref('sys','system','both','fixed',1),ref('def','fallback','both','fixed',1),
            ref('sys','ipv6','6','fixed',5),ref('A','service','4','fixed',1),ref('B','service','4','fixed',2),
            ref('A','service','6','inherit'),ref('B','service','6','reject')];
        const rules = ['A','B'].map((id,i)=>({id,enabled:1,target_node_id:String(i+1),
            ipv6_mode:i?'reject':'inherit',domains:['same.invalid']}));
        for (const reverse of [false,true]) {
            const snapshot = {...base,refs,rules:reverse?rules.slice().reverse():rules,
                acl:{rows:[tv],mainMode:7,dnsHijack:true},capabilities:{udp:true,ext:true,mangle:true}};
            const out = store.evaluateDnsRouting({snapshot, resolvers:['china','smart'],policy6:'override',entry6:true,
                samples:['4','6'].map(family=>({label:'ov'+family, family, domain:'same.invalid'}))});
            for (const resolver of ['china','smart']) {
                const [v4,v6] = out.byResolver[resolver].traces;
                assert.equal(v4.detail.landingLocator,reverse?2:1);
                assert.equal(v6.trace.action,'reject');
                assert.deepEqual([v6.trace.dnsA,v6.trace.dnsAAAA],['keep','filter']);
            }
        }
        const ed = api('acl-editor').createAclEditor({kv:{...base.kv, ss_acl_default_mode:'0',
            ss_acl_default_mode_format:'2',ss_acl_default_ports:'all'},probes,previewTargets:['tv','phone']});
        assert.equal(ed.getViewModel().defaultRow.effective.mode,7);
        const add = ed.requestAddRow({...tv,ip:'',mode:'1'});
        assert.equal(add.defaultAction,'cancel');
        assert.equal(ed.getViewModel().rows.length,0);
        assert.equal(ed.confirmPendingScopeAction().writes,0);
        assert.equal(ed.getViewModel().defaultRow.effective.mode,0);
        const del = ed.requestDeleteRow(1);
        assert.ok(del.scopeExpanded && del.confirmRequired);
        const phone = del.preview.subjects.find(s=>s.target==='phone');
        assert.deepEqual([phone.before.family4.effective.mode,phone.after.family4.effective.mode],[0,7]);
        ed.cancelPendingScopeAction();
        assert.equal(ed.getViewModel().rows.length,1);
        assert.equal(ed.requestDeleteRow(1).writes,0);
        assert.equal(ed.confirmPendingScopeAction().writes,0);
        assert.equal(ed.getViewModel().defaultRow.effective.mode,7);
    },
    'XP-08'(base) {
        for (const match of [null,'ip','mac','ip_mac']) {
            const kv = {...base.kv,ss_acl_ip_1:tv.ip,ss_acl_mac_1:tv.mac,ss_acl_mode_1:'7',ss_acl_port_1:'all'};
            if (match) kv.ss_acl_match_1=match;
            const row = api('acl-editor').createAclEditor({kv}).getViewModel().rows[0];
            assert.ok(row.valid);
            assert.equal(row.effective.match,match||'mac');
            assert.equal(row.effective.ipv6Applicable,!match || match==='mac');
            if (match==='ip') assert.equal(row.effective.mac,'');
        }
        const dc = api('dns-config'), de = api('dns-exec');
        for (const dialerA of [0,1]) {
            const result = dc.evaluateNodeLookup({nodeV4Only:true,nodeA:1,landingA:1,dialerCache:'AAAA',dialerA});
            assert.equal(result.path,dialerA?'ok':'NO_NODE_A');
            assert.equal(result.reuseAAAA,false);
            if (!dialerA) assert.equal(result.silentDirect,false);
        }
        const event = {id:'cb',type:'wan6_ready',version:12,wanEpoch:4,tableId:'T12'};
        const context = {currentVersion:12,wanEpoch:4,tableId:'T12',wan6Ready:false};
        const pending = de.processRecoveryEvents({config6:'node'},[{...event,wanEpoch:3},event],context);
        assert.deepEqual([pending.report.discarded,pending.report.applied,pending.report.businessWrites],[1,0,0]);
        const up = de.processRecoveryEvents(pending.state,[event],{...context,wan6Ready:true});
        assert.deepEqual([up.report.applied,up.state.runtime6,up.state.config6,up.report.businessWrites],[1,'ready','node',0]);
    },
    'WB-101'(base) {
        const m = api('wblist').createWblistManager({...base,mode:'7',dnsPlan:'1',
            lists:{ss_wan_black_ip:'198.51.100.10\n2001:db8:b::10'},
            runtimeSets:{black_list6:['2001:db8::8'],fss_shunt_rule6:['2001:db8:99::/48']},
            loadedEvidence:{verified:true,loadedRevision:12,state:'loaded'}});
        m.setListText('ss_wan_black_ip','198.51.100.10\n2001:db8:b::20');
        const rows = m.precheck().setOwnership.rows;
        assert.equal(rows.find(r=>r.name==='black_static6').sameCountDifferentDigest,true);
        for (const name of ['black_static','black_list6','fss_shunt_rule6'])
            assert.equal(rows.find(r=>r.name===name).dirty,false);
    },
    'HOT-124'(base) {
        const se = api('shunt-exec');
        const store = {...base,loadedKv:{...base.kv},savedRevision:12,loadedRevision:12};
        const loadedTable = {tableId:'T12',entry6:true,order4:['netflix'],order6:['dual'],rows:[
            {id:'netflix',domains:netflix.domains,action:'proxy',target_node_id:'2',front:'3'},
            {id:'dual',family:'6',domains:netflix.domains,action:'proxy',target_node_id:'4',front:'NONE'}]};
        const candidateTable = structuredClone(loadedTable);
        candidateTable.tableId='T13';
        candidateTable.rows[0].target_node_id='6';
        const plan = se.buildShuntExecPlan({store,loadedTable,candidateTable,runner:'hot',
            dnsRecords:Object.fromEntries(nodes.map(n=>[n.server,{a:n.a}])),
            changes:[{field:'ss_basic_shunt_rules',before:JSON.stringify(loadedTable.rows),after:JSON.stringify(candidateTable.rows)}]});
        assert.equal(plan.reloadMode,'hot_reload');
        const endpoints = items => items.filter(i=>i.kind==='outbound').map(i=>i.uid).sort();
        assert.deepEqual(endpoints(plan.toReclaim),['u2']);
        assert.deepEqual(endpoints(plan.reused),['u3','u4']);
        const run = (fault,faultSpec) => se.evaluateExecLifecycle(plan,{requestId:'U_HOT',fault,faultSpec});
        assert.equal(run(null).receipt.loadedRevision,13);
        for (const fault of ['family2','stale_label']) {
            const out = run(fault);
            assert.deepEqual([out.state,out.receipt.loadedRevision,out.reclaim.addedBypassRemaining],['old_running',12,0]);
            assert.deepEqual(out.reclaim.cleanedDisk,[]);
        }
        const failed = run('table2',{undoTable1:'unknown'});
        assert.deepEqual([failed.state,failed.receipt.loadedRevision,failed.guards.releaseGuard],['protected',null,false]);
    },
    'SC-01'(base) {
        const m = api('dualstack').createDualstackManager(base);
        const before = m.getRules();
        m.openRuleEditor('netflix', {sourceEntry:'nodes'});
        const p = m.setEditorIpv4({target_node_id:'6'});
        assert.ok(p.canStage);
        assert.deepEqual(p.diff.changed.map(i=>i.scope), ['ipv4.target']);
        assert.deepEqual(p.ipv4.chain.path, ['N:u3','N:u6']);
        assert.deepEqual(p.ipv6.chain.path, ['N:u4']);
        assert.equal(m.cancelRuleEditor().writes, 0);
        assert.deepEqual(m.getRules(), before);
    },
    'SC-03'(base) {
        const m = api('dualstack').createDualstackManager({...base, fallback:{binding:'direct'}});
        assert.equal(m.deleteRule('netflix').code,'EMPTY_DIRECT_FALLBACK');
        assert.equal(m.confirmDraft().code,'PROTECTION_DECISION_REQUIRED');
        assert.equal(m.getFallback().binding,'direct');
    },
    'SC-05'(base) {
        const ref = {owner:'netflix',role:'service',family:'4',active:true,binding:'fixed',
            uid:'N:u2',locator:2,front:'inherit',frontUid:null};
        const center = api('subscribe').createSubscribeCenter({schema:base.schema, epoch, nodes:[nodes[1]],
            refs:[ref], loadedRefs:[ref], loadedNodes:[nodes[1]],
            loadedEvidence:{...epoch, verified:true, kvDigest:'kv12'}, loadedKvDigest:'kv12',
            profiles:[{id:'N',name:'N',enabled:true,url:'https://n.invalid/sub'}]});
        const p = center.previewSyncProfile('N',{status:'ok', nodes:[
            {source:'N',identity:'new',name:nodes[1].name,type:4,locator:9}]});
        assert.equal(p.sourcePreview.items.missing[0].uid, ref.uid);
        assert.ok(p.sourcePreview.refsPlan.impacts.some(i=>i.owner==='netflix' && i.reason==='IN_USE'));
        assert.equal(center.previewDeleteProfile('N',{cleanupNodes:true}).allowed, false);
    },
    'SC-07'(base) {
        const sr = api('shunt-rules');
        const custom = {id:'custom_work', label:'Work', policy:'proxy',
            domain_b64:Buffer.from('work.invalid').toString('base64'), ip_b64:''};
        const rules = ['ai','claude','custom_work'].map((preset,i)=>({id:'r'+i, enabled:true,
            preset, action:'proxy', target_node_id:String(i+1)}));
        const m = sr.createShuntRulesManager({...base, rules, customPresets:[custom]});
        assert.ok(m.getOverlaps().items.some(i=>i.kind==='potential_shadowing' && i.later.ruleId==='r1'));
        m.moveRuleBefore('r1','r0');
        assert.equal(m.applyResourceRefresh({kind:'shunt_assets',version:'v2',assetMaterials:{}}).orderPreserved,true);
        m.openCustomPresetEditor(custom.id);
        m.saveCustomPresetDraft({name:'Draft'});
        assert.equal(m.getCustomPresets()[0].label,'Draft');
        m.cancelCustomPresetEdit();
        assert.equal(m.getCustomPresets()[0].label, 'Work');
        assert.deepEqual(m.getRuleOrderIds(),['r1','r0','r2']);
    },
    'SC-08'(base) {
        const rtc = api('network').createNetworkCenter({...base,kv:{...base.kv, ss_basic_block_webrtc:'1',
            ss_basic_block_webrtc_action:'proxy',ss_basic_block_webrtc_node:'4',ss_basic_block_webrtc_node_identity:'u4'}});
        assert.equal(rtc.getWebrtcSummary().binding.resolvedUid,'N:u4');
        rtc.setDraftWebrtc({node:'99'});
        assert.equal(rtc.getWebrtcSummary().autoFallbackToSystemCount,0);
        const matrix = row => api('network').evaluateDeviceMatrix({...base,aclRows:[row]},probes).probeResults;
        const blocked = matrix({...tv,mode:'0'});
        const enabled = matrix(tv);
        for (const family of ['4','6']) {
            const status = (r,i) => r.filter(x=>x.family===family)[i].classified.outcomeCode;
            assert.equal(status(blocked,0),'not_entered:device_bypass');
            assert.equal(status(enabled,0),'entered:service_rule_matched');
            assert.equal(status(blocked,1),status(enabled,1));
        }
    },
    'XP-01'(base) {
        const kv = {...base.kv,submgr_profile_schedule_week:'2',ss_basic_shunt_rules:JSON.stringify(base.rules)};
        const s = api('drafts').createDraftSession({schema:base.schema, kv, savedKv:kv, loadedKv:kv, epoch});
        s.setFieldDraft('submgr_profile_schedule_week','5',{page:'#profiles'});
        s.setFieldDraft('ss_basic_proxy_ipv6','0',{page:'#dual'});
        assert.deepEqual(s.getDiffModel().items.map(i=>i.field).sort(), ['ss_basic_proxy_ipv6','submgr_profile_schedule_week']);
        const result = s.discardAll({confirmed:true});
        assert.deepEqual(result.resets.map(i=>i.value).sort(),['1','2']);
        assert.equal(s.getDraftCount(),0);
        assert.deepEqual(JSON.parse(kv.ss_basic_shunt_rules), [netflix]);
    },
};
function fixture(schema, edition) {
    const kv = {ss_basic_mode:'7', ss_basic_enable:'1', ss_basic_dns_plan:'1', ss_basic_proxy_ipv6:'1',
        ss_basic_dns_hijack:'1', ss_basic_shunt_default_node:'1', fss_data_schema:String(schema)};
    kv[schema===1?'ssconf_basic_node':'fss_node_current'] = '1';
    if (schema===2) kv.fss_node_order = nodes.map(n=>n.locator).join(',');
    for (const n of nodes) {
        const id = String(n.locator);
        const row = {_identity:n.identity,_source:n.source, type:'4',name:n.name,server:n.server,port:'443'};
        if (schema===2) kv['fss_node_'+id] = JSON.stringify({...row,_id:id});
        else for (const [k,v] of Object.entries(row)) kv['ssconf_basic_'+k+'_'+id] = v;
    }
    return {kv, snapshotId:'R12', epoch, manifest, schema, edition,
        nodes, rules:[netflix], entry6:true, fallback, global6:{mode:'node',locator:5,targetUid:'N:u5',identity:'u5'}};
}
module.exports = {cases, fixture};
if (require.main === module) {
    const report = {};
    for (const schema of [1,2]) {
        const base = fixture(schema, process.argv[3] || 'full');
        report[schema] = [];
        for (const [name,check] of Object.entries(cases)) {
            check(structuredClone(base));
            report[schema].push(name);
        }
    }
    console.log(JSON.stringify(report));
}
