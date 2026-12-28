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

for (const reply of [null, undefined, {}, {ok: 'true'}, {state: 'unknown', ok: true},
	{requestId: 'other', state: 'failed'}, {requestId: 'other', ok: true}, new Error('offline')]) {
	let schedules = 0, reboots = 0;
	function respond() {
		if (reply instanceof Error) throw reply;
		return reply;
	}
	const center = createCronCoreCenter({
		serviceRunning: true, savedRevision: 12, mode: '7', activeOutbound: 'B', dnsPlan: '1',
		kv: {ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '15'},
		unrelatedDrafts: [{page: '#rules', field: 'ss_basic_shunt_rules'}],
		scheduleExecutor(req) {
			schedules++;
			assert.equal(req.scope, 'cron.reboot');
			assert.ok(!('ss_basic_shunt_rules' in req.cronKv));
			return respond();
		},
		rebootExecutor(req) {
			reboots++;
			assert.equal(req.savedRevision, 12);
			assert.equal(req.uncommittedDraftsIncluded, false);
			return respond();
		}
	});
	center.setCronField('ss_basic_time_hour', '6');
	assert.equal(center.saveSchedule({requestId: 'plan'}).state, 'disconnected_pending_query');
	assert.equal(center.queryScheduleSaveTask('plan', reply).result.saved, false);
	assert.equal(center.saveSchedule({requestId: 'second'}).requestId, 'plan');
	assert.equal(center.queryScheduleSaveTask('plan', {state: 'in_progress'}).result.state, 'in_progress');
	assert.equal(center.queryScheduleSaveTask('plan', {requestId: 'plan', ok: true}).result.saved, true);
	assert.equal(schedules, 1);
	assert.equal(reboots, 0);
	const opts = {requestId: 'restart', confirmed: true};
	center.requestImmediateReboot(opts);
	assert.equal(center.confirmImmediateReboot(opts).task.state, 'disconnected_pending_query');
	assert.equal(center.reconnectRebootTask('restart', reply).task.readback, null);
	assert.equal(center.requestImmediateReboot({requestId: 'new'}).code, 'REBOOT_ALREADY_ACTIVE');
	assert.equal(center.reconnectRebootTask('restart', {ok: true}).task.readback.verified, false);
	const readback = {processStatus: {running: true, core: 'xray'}, executedSavedRevision: 12,
		uncommittedDraftsApplied: false, actualPath: {mode: '7', dnsPlan: '1', activeOutbound: 'B', fullRestart: true}};
	assert.equal(center.queryRebootTask('restart', {requestId: 'restart', ok: true, readback}).task.readback.verified, true);
	assert.equal(reboots, 1);
}
for (const evidence of [{executedSavedRevision: 1}, {uncommittedDraftsApplied: true},
	{processStatus: {running: false}}, {actualPath: {activeOutbound: 'other'}}]) {
	const center = createCronCoreCenter({serviceRunning: true, savedRevision: 12,
		rebootExecutor: () => ({ok: true, readback: {...evidence, verified: true}})});
	center.requestImmediateReboot({requestId: 'bad'});
	const {task} = center.confirmImmediateReboot({requestId: 'bad', confirmed: true});
	assert.equal(task.state, 'failed');
	assert.equal(task.readback.verified, false);
	for (const name of Object.keys(evidence)) assert.deepEqual(task.readback[name], evidence[name]);
}
console.log('PASS #105 original request, no replay, independent save and verified readback');
