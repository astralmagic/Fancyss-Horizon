'use strict';
const assert = require('node:assert/strict');
const BackupUi = require('../fancyss/res/fss4-backup-ui.js');

for (const clear of [false, true]) {
	const kv = {
		ss_basic_enable: '1', fss_node_current: '2', fss_data_schema: '2', fss_node_order: '2',
		fss_node_2: JSON.stringify({_id: '2', _identity: 'A:u2', type: '4', name: 'A', server: 'n.invalid', port: '443'})
	};
	const requestId = clear ? 'U_CLEAR_LOST' : 'U_RESTORE_LOST';
	let sends = 0, mismatch = true, pending = true;
	const center = BackupUi.createBackupCenter({
		edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12,
		recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608},
		backupAdapter: {
			confirm() { sends++; if (clear) throw Error('offline'); return null; },
			query(id) {
				assert.equal(id, requestId);
				return {kind: 'response', data: {requestId: mismatch ? 'U_OTHER' : id, state: pending ? 'loading' : 'loaded',
					savedRevision: 13, loadedRevision: pending ? 12 : 13, runEpoch: 8, guardState: 'unchanged',
					bootId: 'B1', wanEpoch: 4, components: {config: 'verified'}, rollback: 'not_required',
					nextAction: pending ? 'query' : 'none', failure: null}};
			}
		}
	});
	if (clear) {
		assert.ok(center.beginClearScope('all').ok);
		assert.ok(center.confirmClearStep2({confirmed: true, ackScope: true}).ok);
		assert.ok(center.buildClearPreview({grantId: 'fixture'}).ok);
	} else {
		assert.ok(center.stageUpload({content: BackupUi.serializeNativeJsonExport(kv)}).ok);
		assert.ok(center.buildRestorePreview({grantId: 'fixture', confirmLossy: true}).ok);
		center.acknowledgeLosses(true);
	}
	const submit = () => clear ? center.confirmClear({requestId}) : center.confirmRestore({requestId});
	assert.equal(submit().retry, 'query');
	assert.equal(submit().ok, false);
	assert.equal(sends, 1);
	assert.equal(center.queryOriginal('U_OTHER').ok, false);
	assert.equal(center.queryOriginal().ok, false);
	assert.equal(center.getViewModel().savedRevision, 12);
	mismatch = false;
	assert.equal(center.queryOriginal().receipt.state, 'loading');
	assert.equal(submit().ok, false);
	assert.equal(sends, 1);
	pending = false;
	const result = center.queryOriginal();
	assert.ok(result.ok);
	assert.equal(center.getViewModel().savedRevision, 13);
	if (clear) assert.equal(center.getViewModel().savedNodeCount, 0);
	else assert.ok(result.receiptState.postRestoreRefCheck.recheckedAfterRestore);
	assert.ok(center.queryOriginal(requestId).ok);
	assert.equal(center.getAccounting().clears, clear ? 1 : 0);
	assert.equal(center.getAccounting().writes, 1);
	assert.equal(sends, 1);
	assert.equal(JSON.stringify(center.getViewModel()).includes('_candidateKv'), false);
}
console.log('PASS #104 reconnect after restore and clear');

// #104 Replace or cancel while a different file is still being read.
{
	const {MiniDocument} = require('./fss4_dom_harness.js');
	const doc = new MiniDocument();
	const host = doc.createElement('div');
	doc.body.appendChild(host);
	const config = {ss_basic_enable:'0', ss_basic_dns_plan:'1', fss_data_schema:'2'};
	const opts = {kv:config, schema:2, savedRevision:12, loadedRevision:12,
		recoveryPoint:{verified:true, snapshotId:'R12', freeBytes:8388608}};
	const center = BackupUi.createBackupCenter(opts);
	let reader;
	const mount = BackupUi.mountBackupUi(host, {center, document:doc,
		FileReader:class { readAsText() { reader=this; } }});
	mount.show();
	const choose = () => {
		const file = host.querySelector('[data-fss4-bk-field="backup_file"]');
		file.files = [{name:'pending.json'}];
		file._listeners.find(l => l.type === 'change').fn({target:file});
		return reader;
	};
	const content = BackupUi.serializeNativeJsonExport(config);
	const staged = center.stageUpload({content});
	const original = center.buildRestorePreview({grantId:'fixture', confirmLossy:true});
	assert.ok(original.ok, JSON.stringify(original));
	const late = choose();
	assert.equal(center.getViewModel().upload.activeInputHandle, null);
	assert.equal(center.isDirty(), true);
	assert.equal(center.confirmRestore().code, 'REPLAN');
	host.querySelector('[data-fss4-bk-action="cancel-restore"]').click();
	late.result = content;
	late.onload();
	assert.equal(center.getViewModel().upload.activeFileDigest, null);
	assert.equal(center.isDirty(), false);
	const switched = choose();
	assert.ok(center.selectUpload(staged.inputHandle, staged.fileDigest).ok);
	switched.result = BackupUi.serializeNativeJsonExport({...config,ss_basic_dns_plan:'2'});
	switched.onload();
	assert.equal(center.getViewModel().upload.activeFileDigest, staged.fileDigest);
	choose().onerror();
	assert.equal(center.getViewModel().upload.activeFileDigest, null);
	assert.equal(center.getAccounting().confirmCalls, 0);
	mount.unmount();

	for (const bad of ['stage','preflight','preview','epoch','missing','none']) {
		const input = {inputHandle:staged.inputHandle, fileDigest:staged.fileDigest, format:'json',
			byteCount:Buffer.byteLength(content), expiresAt:'2030-01-01T00:00:00Z'};
		const check = BackupUi.toStrictPreflightData(staged.preflight, staged.inputHandle);
		const plan = structuredClone(original.plan);
		if (bad === 'stage') input.fileDigest = 'b'.repeat(64);
		if (bad === 'preflight') check.inputHandle = 'F' + 'c'.repeat(64);
		if (bad === 'preview') plan.changes.find(c => c.field === 'backup.fileDigest').after = 'a'.repeat(64);
		if (bad === 'epoch') plan.epoch.wanEpoch++;
		const response = data => ({kind:'response', data});
		const probe = BackupUi.createBackupCenter({...opts, backupAdapter:{
			stage:()=>response(input), preflight:()=>response(check),
			preview:()=>bad === 'missing' ? null : response(plan), confirm:()=>assert.fail('stale plan sent')
		}});
		const upload = probe.stageUpload({content});
		if (bad === 'stage' || bad === 'preflight') assert.equal(upload.code, 'INPUT_CHANGED');
		else {
			assert.ok(upload.ok, JSON.stringify(upload));
			const result = probe.buildRestorePreview({grantId:'fixture', confirmLossy:true});
			if (bad === 'none') assert.ok(result.ok, JSON.stringify(result));
			else assert.equal(result.code, 'INPUT_CHANGED');
		}
		if (bad === 'none') probe.setRecoveryPoint({...opts.recoveryPoint, snapshotId:'replacement'});
		assert.equal(probe.confirmRestore().code, 'REPLAN');
		assert.equal(probe.getAccounting().writes, 0);
	}
	console.log('PASS #104 pending files and mismatched restore plans');
}
