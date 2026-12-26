// #90. The summary, compiler and switch preview must agree even on partial legacy data.
'use strict';
const assert = require('node:assert/strict');
const Net = require('../fancyss/res/fss4-network.js');

const nodes = [2, 4, 8].map(locator => ({
	locator, uid: 'A:u' + locator, identity: 'u' + locator, source: 'A', type: 4
}));
function center(overrides, list = nodes) {
	return Net.createNetworkCenter({nodes: list, kv: {
		ss_basic_mode: '7', fss_node_current: '2', ss_basic_block_webrtc: '1',
		ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: '',
		ss_basic_block_webrtc_node_identity: 'u4', ...overrides
	}});
}
const retained = center({});
assert.equal(retained.getWebrtcSummary().binding.resolvedUid, 'A:u4');
assert.equal(retained.previewSystemSwitch(8).newTargetUid, 'A:u4');
assert.equal(retained.getDraftDiff().dirty, false);
retained.setDraftWebrtc({action: 'reject'});
assert.equal(retained.getWebrtcSummary().binding.mode, 'fixed');
retained.setDraftWebrtc({action: 'proxy', node: ''});
assert.equal(retained.getWebrtcSummary().binding.mode, 'follow');
assert.equal(retained.previewSystemSwitch(8).newTargetUid, 'A:u8');
assert.ok(retained.getDraftDiff().items.some(i => i.key === 'ss_basic_block_webrtc_node_identity' && i.draft === ''));
retained.resetDraft();
assert.equal(retained.previewSystemSwitch(8).newTargetUid, 'A:u4');

for (const broken of [
	center({ss_basic_block_webrtc_node_identity: 'missing'}),
	center({ss_basic_block_webrtc_node: '4', ss_basic_block_webrtc_node_uid: 'B:missing'}),
	center({ss_basic_block_webrtc_node: '4', ss_basic_block_webrtc_node_uid: 'A:u8'}),
	center({}, nodes.concat({locator: 9, uid: 'B:u4', identity: 'u4', source: 'B', type: 4}))
]) {
	const b = broken.getWebrtcSummary().binding;
	assert.equal(b.mode, 'fixed');
	assert.equal(b.blocked, true);
	assert.equal(b.resolvedUid, null);
	assert.equal(b.refsPlan.allowed, false);
	assert.equal(b.routeCompileBlocked, true);
	assert.equal(broken.previewSystemSwitch(8).newTargetLocator, null);
	assert.equal(broken.getDiagnostics().writes, 0);
}
const missingSystem = center({ss_basic_block_webrtc_node_identity: '', fss_node_current_identity: 'stale'});
assert.equal(missingSystem.getWebrtcSummary().binding.blocked, true);
console.log('fss4_rtc_identity passed');
