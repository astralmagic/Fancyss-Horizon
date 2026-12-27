'use strict';
const assert = require('node:assert/strict');
const {createCronCoreCenter} = require('../fancyss/res/fss4-cron-core.js');

for (const value of [false, 0, '0', null]) {
	const opts = {requestId: 'queued', collisionPolicy: 'queue', confirmed: true};
	const stopped = createCronCoreCenter({serviceRunning: value});
	assert.equal(stopped.confirmImmediateReboot(opts).code, 'SERVICE_STOPPED_CANNOT_REBOOT');
	let runs = 0;
	const center = createCronCoreCenter({
		serviceRunning: '1',
		activeTasks: [{id: 'sync', type: 'subscribe_sync', state: 'running'}],
		rebootExecutor() { runs++; return {ok: true}; }
	});
	center.requestImmediateReboot(opts);
	assert.equal(center.confirmImmediateReboot(opts).queued, true);
	center.setRuntimeContext({serviceRunning: value});
	center.setActiveExternalTasks([]);
	assert.equal(center.advanceRebootQueue().ok, false);
	assert.equal(center.queryRebootTask(opts.requestId).task.state, 'cancelled');
	center.setRuntimeContext({serviceRunning: true});
	assert.equal(center.advanceRebootQueue().ok, false);
	assert.equal(center.confirmImmediateReboot(opts).task.state, 'cancelled');
	assert.equal(runs, 0);
}
console.log('PASS #105 stopped service cancels queued restart');
