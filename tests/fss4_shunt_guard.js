'use strict';
const assert = require('node:assert/strict');
const {normalizeReceipt} = require('../fancyss/res/fss4-shunt-exec.js');
const receipt = {
	requestId: 'U_ROLLBACK', state: 'old_running', savedRevision: 14, loadedRevision: 12,
	bootId: 'B1', wanEpoch: 4, runEpoch: 8, components: {config: 'restored', runtime: 'restored'},
	guardState: 'restored', rollback: 'restored', nextAction: 'apply', failure: null
};
const ok = {readbackVerified: true, releaseGuard: true};
assert.equal(normalizeReceipt(receipt, ok).releaseGuard, true);
for (const [change, context] of [
	[{}, {releaseGuard: true}],
	[{loadedRevision: null}, ok],
	[{components: {runtime: 'failed'}}, ok],
	[{}, {...ok, readbackVerified: false}],
	[{}, {...ok, rollbackDetail: {status: 'failed'}}],
	[{}, {...ok, rollbackDetail: {verified: false}}],
	[{}, {...ok, rollbackDetail: {addedBypassRemaining: 1}}]
]) {
	const result = normalizeReceipt({...receipt, ...change}, context);
	assert.equal(result.releaseGuard, false);
	assert.equal(result.rollback.verified, false);
}
const loaded = {...receipt, state: 'loaded', loadedRevision: 14, components: {runtime: 'verified'}, rollback: 'not_required'};
const residual = normalizeReceipt(loaded, {...ok, rollbackDetail: {addedBypassRemaining: 1}});
assert.equal(residual.loadedVerified, false);
assert.equal(residual.releaseGuard, false);
console.log('PASS #124 rollback evidence and residual bypasses');
