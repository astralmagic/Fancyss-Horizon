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

	// A callback name is not a listener readback. Handle pre-M2 queues missing needsWan6.
	for (const wan6Ready of [undefined, null, '1', 1, false]) {
		const stale = {...first.state.queue[0], type:'wan6_wait', needsWan6:false};
		const quiet = reduce({...first.state,queue:[stale]}, [], {...context,wan6Ready});
		assert.equal(quiet.report.applied,0);
		assert.equal(quiet.report.deferred,1);
		assert.equal(quiet.state.runtime6,'pending');
		const unseen = reduce({runtime6:'pending'},[event],{...context,wan6Ready});
		assert.equal(unseen.report.applied,0);
		assert.equal(unseen.state.runtime6,'pending');
		const redial = reduce({runtime6:'pending'},[{...event,type:'redial'}],{...context,wan6Ready});
		assert.equal(redial.state.runtime6,'pending');
	}
	assert.equal(reduce({},[event],{...up,tableId:null}).report.applied,0);
	assert.equal(reduce({},[{...event,version:0,wanEpoch:0,tableId:null}],{wan6Ready:true}).report.applied,0);

	// Re-using an event ID must not suppress a fresh generation or reopen a stale one.
	for (const [change,ctx] of [[{wanEpoch:3},{wanEpoch:3}], [{version:8},{currentVersion:8}],
		[{tableId:'T8'},{tableId:'T8'}]]) {
		const fresh = {...event,...change};
		const next = {...up,...ctx};
		const result = reduce(first.state,[fresh],next);
		assert.equal(result.report.applied,1);
		assert.equal(result.state.runtime6,'ready');
		assert.equal(result.state.config6,'on');
		const replay = reduce(result.state,[event,fresh],next);
		assert.equal(replay.report.discarded,1);
		assert.equal(replay.report.duplicates,1);
		assert.equal(replay.report.applied,0);
		assert.equal(replay.dirty,false);
	}
	const removed = reduce({domainOverrides:{A:'old.invalid'}},[
		{...event,type:'source_remove',sourceId:'A',id:'remove'},
		{...event,type:'sub_domain',sourceId:'A',domain:'late.invalid',id:'late'}
	],up);
	assert.equal(removed.report.applied,1);
	assert.equal(removed.report.discarded,1);
	assert.deepEqual(removed.state.domainOverrides,{});
	assert.equal(removed.report.businessWrites,0);
}
console.log('PASS #125 WAN6 readback, reducers:', reducers.length);
