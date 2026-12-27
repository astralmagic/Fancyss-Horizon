'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {processRecoveryEvents} = require('../fancyss/res/fss4-dns-exec.js');

const reducers = [processRecoveryEvents];
if (process.platform === 'linux') {
	const script = require.resolve('../fancyss/scripts/ss_fss4_dns.sh');
	execFileSync('sh', ['-n', script]);
	reducers.push((state, events, context) => JSON.parse(execFileSync('sh', [script, 'event'], {
		input: JSON.stringify({state, events, context}), encoding: 'utf8'
	})));
}
for (const reduce of reducers) {
	const context = {currentVersion: 7, wanEpoch: 2, tableId: 'T7', wan6Ready: false};
	const event = {id: 'callback', type: 'wan6_ready', version: 7, wanEpoch: 2, tableId: 'T7'};
	const first = reduce({runtime6: 'pending', config6: 'on'}, [event], context);
	assert.equal(first.report.applied, 0);
	assert.equal(first.state.runtime6, 'pending');
	assert.equal(first.state.queue.length, 1);
	assert.equal(first.state.queue[0].needsWan6, true);
	first.state.queue[0].needsWan6 = false; // queue persisted by a previous client
	const waiting = reduce(first.state, [], context);
	assert.equal(waiting.report.deferred, 1);
	assert.equal(waiting.report.applied, 0);
	const up = {...context, wan6Ready: true};
	assert.equal(reduce(waiting.state, [], {...up, wanEpoch: 3}).report.discarded, 1);
	const done = reduce(waiting.state, [event], up);
	assert.equal(done.report.applied, 1);
	assert.equal(done.state.config6, 'on');
	assert.equal(done.state.runtime6, 'ready');
	assert.equal(done.state.queue.length, 0);
	assert.equal(reduce(done.state, [event], up).report.applied, 0);
}
console.log('PASS #125 WAN6 readback, reducers:', reducers.length);
