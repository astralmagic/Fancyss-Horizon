'use strict';
// Each case runs in a fresh, offline page using the current package's ASP script order.
const phase3 = [
    'shunt-hot', 'shunt-rollback', 'shunt-reconnect',
    'dns-plan', 'dns-tcp-loss', 'dns-wan6',
    'backup-reference', 'backup-lite', 'backup-protected',
    'cron-collision', 'cron-downgrade', 'cron-stopped'
];

async function exercisePhase3(id) {
    const check = (ok, label) => { if (!ok) throw Error(id + ': ' + label); };
    const initial = snapshot(), draft = JSON.stringify(session.listDrafts());
    const epoch = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
        resourceDigest: 'rules1', capabilityDigest: 'cap1'};
    const kv = {ss_basic_enable: '1', ss_basic_mode: '7', ss_basic_dns_plan: '1', ss_basic_shunt_default_node: '2',
        fss_data_schema: '2', fss_node_current: '2', fss_node_order: '2,3,8,41'};
    const dnsRecords = {}, answers = {};
    for (const n of kv.fss_node_order.split(',')) {
        const server = 'n' + n + '.invalid';
        kv['fss_node_' + n] = JSON.stringify({_id: n, type: '4', _source: 'local', name: 'N' + n,
            _identity: 'u' + n, server, port: '443'});
        dnsRecords[server] = {a: ['203.0.113.' + n]};
        answers[server] = {A: dnsRecords[server].a, AAAA: ['2001:db8::' + n]};
    }
    const store = {kv, loadedKv: {...kv}, schema: 2, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12, epoch};
    const loadedTable = {tableId: 'T12', entry6: true, order4: ['video', 'fixed'], order6: ['dual'], rows: [
        {id: 'video', domains: ['video.invalid'], action: 'proxy', target_node_id: '2', front: '41'},
        {id: 'fixed', domains: ['fixed.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
        {id: 'dual', family: '6', domains: ['dual.invalid'], action: 'proxy', target_node_id: '8', front: '41'}
    ]};
    const candidateTable = structuredClone(loadedTable);
    candidateTable.tableId = 'T13';
    candidateTable.rows[0].target_node_id = '3';
    const shunt = {store, loadedTable, candidateTable, dnsRecords, runner: 'hot',
        changes: [{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}]};
    const se = Fss4ShuntExec;
    if (id.startsWith('shunt-')) {
        const preview = session.getShuntExecPreview(shunt);
        const plan = se.buildShuntExecPlan(shunt);
        check(preview.ok && preview.writes === 0 && plan.reloadMode === 'hot_reload', 'hot preview ' + plan.reloadMode);
        const requestId = 'U_HOT';
        const run = fault => se.evaluateExecLifecycle(plan, {requestId, fault});
        if (id === 'shunt-reconnect') {
            const methods = [];
            let receipt;
            const channel = {transport: 'http', capabilities: Object.fromEntries(Fss4Txn.TRANSPORT_CAPABILITIES.map(k => [k, true])),
                send(raw, meta) {
                    const data = JSON.parse(raw).data;
                    check(data.requestId === requestId, 'wrong task');
                    methods.push(meta.transport + ':' + meta.method);
                    if (meta.method === 'change.confirm') {
                        receipt = run(null).txnReceipt;
                        throw Error('reply lost');
                    }
                    return {v: 1, method: 'change.query', kind: 'response', data: receipt};
                }};
            const result = Fss4Txn.createTxnAdapter({...channel, transport: 'ws'}).confirm({planId: 'P_HOT', requestId, inputDigest: 'a'.repeat(64)});
            check(result.kind === 'error' && result.data.retry === 'query', 'lost reply');
            const reconnected = Fss4Drafts.createDraftSession({...channel, kv, epoch, schema: 2});
            const reply = Fss4Txn.createTxnAdapter(channel).query(requestId);
            const shuntView = reconnected.presentShuntExecReceipt(reply);
            check(reply.kind === 'response' && shuntView.loadedVerified && shuntView.taskId === requestId &&
                shuntView.loadedRevision === 13, 'shunt query lost original loaded version');
            // Scope-specific shunt evidence cannot verify the separate DNS draft.
            reconnected.setFieldDraft('ss_basic_dns_plan', '2');
            const pendingDns = JSON.stringify(reconnected.listDrafts());
            const lookup = await reconnected.queryOriginal(requestId);
            check(!lookup.loadedVerified && lookup.state === 'unknown' && lookup.loadedRevision === null,
                'foreign receipt promoted DNS');
            check(reconnected.listDrafts().length === 1 && JSON.stringify(reconnected.listDrafts()) === pendingDns,
                'foreign receipt discarded DNS draft');
            const again = await reconnected.confirm({confirmed: true, requestId});
            check(lookup.requestId === requestId && lookup.queryOnly && !again.ok, 'original read-only task');
            check(methods.join(',') === 'ws:change.confirm,http:change.query,http:change.query', 'confirmation replayed');
        } else {
            const rollback = id === 'shunt-rollback';
            const out = run(rollback ? 'table2' : null);
            const view = session.presentShuntExecReceipt(out.txnReceipt, {tables: out.tables,
                readbackVerified: out.receipt.evidenceLevel === 'loaded', rollbackDetail: out.receipt.rollback});
            check(view.state === (rollback ? 'old_running' : 'loaded') && view.loadedRevision === (rollback ? 12 : 13), 'wrong revision ' + view.state);
            check(view.loadedVerified === !rollback && view.releaseGuard, 'guard or readback');
            if (rollback) {
                check(view.rollback.verified && view.rollback.addedBypassRemaining === 0, 'partial compensation');
                check(!session.presentShuntExecReceipt(out.txnReceipt, {}).releaseGuard, 'missing proof');
            } else check(preview.reused.length && preview.added.length, 'shared front not reused');
        }
    } else if (id.startsWith('dns-')) {
        const de = Fss4DnsExec, dc = Fss4DnsConfig;
        const scopeState = {answers, businessDomains: [], wan6Ready: true};
        const config = extra => dc.createDnsConfigStore({kv, epoch, edition: PKG_TYPE, dnsExecScopeState: scopeState, ...extra});
        if (id === 'dns-plan') {
            const page = config();
            const read = () => page.getViewModel('dns').dnsExecObservation;
            const before = read();
            page.setDnsPlan('2');
            const after = read();
            check(before.expected.dnsPlan === '1' && after.expected.dnsPlan === '2', 'resolver preview');
            check(before.expected.candidateDigest !== after.expected.candidateDigest && after.evidenceLevel !== 'loaded', 'stale digest or false publication');
        } else if (id === 'dns-tcp-loss') {
            const plan = de.compileDnsExecPlan({store, scopeState});
            const pub = de.evaluateDnsPublish(plan, {answers, listeners: {udp: true, tcp: false}, oldDns: 'verified'});
            const view = config({dnsExecPublish: pub}).getViewModel('dns').dnsExecObservation;
            check(pub.state === 'old_running' && !pub.loadedVerified && pub.publishCount === 0, 'published partial DNS');
            check(!view.listeners.dualProtocolReady && view.evidenceLevel !== 'loaded', 'failed protocol marked ready');
        } else {
            const context = {currentVersion: 12, wanEpoch: 4, tableId: 'T12', wan6Ready: false};
            const event = {id: 'cb', type: 'wan6_ready', version: 12, wanEpoch: 4, tableId: 'T12'};
            const stale = dc.evaluateWan6Scenario({wanEpoch: 4, callback: 3, config6: 'node'});
            const pending = de.processRecoveryEvents(stale, [{...event, wanEpoch: 3}, event], context);
            check(stale.discard && pending.report.discarded === 1 && pending.report.applied === 0, 'premature WAN6');
            const up = de.processRecoveryEvents(pending.state, [event], {...context, wan6Ready: true});
            check(up.report.applied === 1 && up.state.runtime6 === 'ready' && up.state.config6 === 'node' &&
                up.report.businessWrites === 0 && up.report.duplicateRules === 0, 'WAN6 recovery');
        }
    } else if (id.startsWith('backup-')) {
        const backup = Fss4BackupUi;
        const doc = JSON.parse(backup.serializeNativeJsonExport(kv));
        const inspect = pkgType => backup.inspectBackupPreflight(JSON.stringify(doc), {currentKv: kv, pkgType, storeSchema: 2});
        if (id === 'backup-reference') {
            const valid = inspect(PKG_TYPE);
            doc.node_current = '999';
            const invalid = inspect(PKG_TYPE);
            check(valid.allowed && invalid.referenceCheck.available && !invalid.allowed && !invalid.silentFallback, 'dangling identity');
            check(invalid.issues.some(it => it.code === 'DANGLING_CURRENT_REF') && !invalid.referenceCheck.realWriteOpen, 'missing blocker');
        } else if (id === 'backup-lite') {
            doc.nodes.push({_id: '60', _identity: 'u60', type: '6', name: 'Full', server: 'n60.invalid', port: '443'});
            doc.node_order.push('60');
            const full = inspect('full'), lite = inspect('lite');
            check(full.allowed && lite.quarantinedNodeIds.includes('60') && lite.losses.includes('liteCapabilityIsolation'), 'isolation');
            doc.node_current = '60';
            const blocked = inspect('lite');
            check(!blocked.allowed && blocked.referenceCheck.available && blocked.issues.some(it => it.code === 'FULL_ONLY_ACTIVE_REF'), 'active downgrade');
        } else {
            const center = backup.createBackupCenter({kv, edition: PKG_TYPE, savedRevision: 12, loadedRevision: 12});
            const guarded = center.applyReceipt({requestId: 'U_POST', state: 'loaded', savedRevision: 13, loadedRevision: 13,
                bootId: 'B1', wanEpoch: 4, runEpoch: 8, components: {config: 'verified'}, guardState: 'unchanged',
                rollback: 'not_required', nextAction: 'none', failure: null},
                {scope: 'backup.restore', candidateKv: {...kv, ss_basic_shunt_default_node: '999'}});
            check(guarded.postRestoreRefCheck.unresolvedActiveRefs && guarded.protectedGuard && guarded.retainSnapshot, 'unsafe restore');
            check(center.getViewModel().loadedRevision === null && center.beginClearScope('all').clears === 0 &&
                guarded.repairLink.targetHash === '#main', 'recovery entry');
        }
    } else {
        const cron = Fss4CronCore;
        if (id === 'cron-downgrade') {
            const pref = cron.evaluateHotReloadState({mode: '7', hotReloadPref: '1', serviceRunning: true, xrayApiReady: false});
            const plan = se.buildShuntExecPlan({...shunt, runner: pref.effectiveAction === 'full_restart' ? 'cold' : 'hot'});
            check(pref.downgradeCode === 'XRAY_API_UNAVAILABLE' && plan.reloadMode === 'full_restart' && plan.requiresProtectedGuard, 'unsafe hot reload');
        } else {
            const runs = [];
            const center = cron.createCronCoreCenter({kv, savedRevision: 12,
                activeTasks: [{id: 'sync', type: 'subscribe_sync', state: 'running'}],
                rebootExecutor(task) {
                    runs.push(task.requestId);
                    const out = se.evaluateExecLifecycle({...shunt, runner: 'cold', candidateTable: loadedTable, changes: []}, task);
                    return {ok: out.state === 'loaded' && out.receipt.loadedRevision === task.savedRevision};
                }});
            const opts = {requestId: 'U_QUEUE', collisionPolicy: 'queue', confirmed: true};
            center.requestImmediateReboot(opts);
            check(center.confirmImmediateReboot(opts).queued && !runs.length && !center.advanceRebootQueue().ok, 'overlap');
            if (id === 'cron-stopped') center.setRuntimeContext({serviceRunning: false});
            center.setActiveExternalTasks([]);
            const result = center.advanceRebootQueue();
            if (id === 'cron-stopped') {
                check(!result.ok && !runs.length && center.queryRebootTask(opts.requestId).task.state === 'cancelled', 'stopped service restarted');
            } else {
                check(result.ok && result.task.state === 'succeeded' && !center.advanceRebootQueue().ok &&
                    runs.join() === opts.requestId, 'queue must execute once');
            }
        }
    }
    check(initial === snapshot() && writeCount === 0, 'unexpected business write or external call');
    check(draft === JSON.stringify(session.listDrafts()), 'unrelated draft changed');
}

module.exports = {phase3, exercisePhase3};
