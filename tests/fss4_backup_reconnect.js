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
