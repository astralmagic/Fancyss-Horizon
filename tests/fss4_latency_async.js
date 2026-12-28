// Real Promise resolution, shared runner isolation and a fake clock. No service is started.
'use strict';
const assert = require('node:assert/strict');
const L = require('../fancyss/res/fss4-latency.js');
const nodes = [1, 2, 3].map(i => ({nodeUid: 'A:u' + i, type: '4', locator: String(i)}));
const success = {
	state: 'ok', latencyMs: 0, sampledAtSec: 1000,
	ownership: {runnerPid: 732, generation: 'g1', listenPort: 19801, portVerified: true}
};
const tick = () => new Promise(resolve => setImmediate(resolve));

async function checkPageRefresh() {
	const fs = require('node:fs');
	const vm = require('node:vm');
	const page = fs.readFileSync(require.resolve('../fancyss/webs/Module_shadowsocks.asp'), 'utf8');
	const script = page.match(/id="fss4-latency-page-script">([\s\S]*?)<\/script>/);
	assert.ok(script);
	const db = {fss_data_schema: '1', ssconf_basic_type_1: '4', ssconf_basic__identity_1: 'A:u1',
		ssconf_basic_name_1: 'original', ssconf_basic_server_1: 'node.invalid', ssconf_basic_port_1: '443'};
	const ctx = {db_ss: db, document: {getElementById: () => ({})}, location: {hash: '#nodes'},
		Fss4Latency: {...L, mountLatencyPage(el, opts) {
			return {controller: L.createLatencyController(opts.controllerOptions), render() {}, unmount() {}};
		}}};
	ctx.window = ctx;
	vm.runInNewContext(script[1], ctx);
	const api = ctx.Fss4LatencyPage;
	let finish;
	api.init({featureEnabled: true, nowSec: () => 1000, runner: () => new Promise(resolve => { finish = resolve; })});
	const ctrl = api.getController();
	ctrl.setSettingsDraft({ss_basic_lt_cru_time: '60'});
	assert.ok(ctrl.startSingleTest('A:u1').ok);
	db.ssconf_basic_name_1 = 'renamed';
	api.syncFromDbus();
	finish(success);
	await tick();
	api.syncFromDbus();
	assert.equal(api.getController(), ctrl);
	assert.equal(ctrl.getNodeSampleView('A:u1').latencyMs, 0);
	assert.equal(ctrl.getSettingsView().values.ss_basic_lt_cru_time, '60');
	assert.ok(ctrl.startSingleTest('A:u1').ok);
	db.ssconf_basic__identity_1 = 'B:replacement';
	api.syncFromDbus();
	finish({...success, latencyMs: 77});
	await tick();
	assert.equal(ctrl.getViewModel().single.running, false);
	assert.equal(ctrl.getNodeSampleView('B:replacement').state, 'untested');
	assert.equal(ctrl.getSampleCount(), 1);
	delete db.ssconf_basic__identity_1;
	api.syncFromDbus();
	assert.equal(ctrl.startSingleTest('loc:1').ok, false);
	db.ss_basic_furl = 'https://new.invalid/';
	api.syncFromDbus();
	assert.notEqual(api.getController(), ctrl);
	assert.equal(api.getController().getSampleCount(), 0);
	api.unmount();
}

async function run() {
	await checkPageRefresh();
	const legacy = L.extractNodesFromLegacyDbus({
		fss_data_schema: '1', ssconf_basic_type_2: '4', ssconf_basic__identity_2: 'old'
	}, {fss_node_order: '8', fss_node_2: {type: '4', _identity: 'wrong'}}, null, null, 'full', 1);
	assert.equal(legacy[0].nodeUid, 'local:old');

	const asyncSave = L.createLatencyController({onSettingsSave: () => Promise.reject(new Error('offline'))});
	const before = asyncSave.getSavedSettingsView();
	asyncSave.setSettingsDraft({ss_basic_lt_cru_opts: '1'});
	const failed = asyncSave.saveSettings();
	assert.equal(asyncSave.saveSettings().ok, false);
	assert.equal((await failed).ok, false);
	assert.deepEqual(asyncSave.getSavedSettingsView(), before);
	asyncSave.destroy();

	for (const response of [undefined, null, false, 1, {}, {ok: '1'}, {ok: true, saved: false},
		{ok: true, state: 'unknown'}, {ok: true, state: 'in_progress'}, {state: 'failed'}]) {
		let sent = 0;
		const ctl = L.createLatencyController({onSettingsSave(req) {
			assert.deepEqual(req.scope, ['latency.settings']);
			assert.equal(req.commitsRouteDraft, false);
			assert.equal(req.serviceStartOrReload, false);
			return Promise.resolve(++sent === 1 ? response : {ok: true, state: 'succeeded'});
		}});
		const original = ctl.getSavedSettingsView();
		ctl.setSettingsDraft({ss_basic_lt_cru_time: '60'});
		assert.equal((await ctl.saveSettings()).ok, false);
		assert.deepEqual(ctl.getSavedSettingsView(), original);
		assert.equal(ctl.getSettingsView().values.ss_basic_lt_cru_time, '60');
		assert.equal((await ctl.saveSettings()).ok, true);
		assert.notDeepEqual(ctl.getSavedSettingsView(), original);
		ctl.destroy();
	}

	const pending = [];
	let peak = 0;
	const ctl = L.createLatencyController({
		nodes, featureEnabled: true, nowSec: () => 1000,
		runner: req => new Promise((resolve, reject) => {
			pending.push({resolve, reject, uid: req.node.nodeUid});
			peak = Math.max(peak, pending.length);
		})
	});
	assert.equal(ctl.startSingleTest('A:u1').ok, true);
	assert.equal(ctl.startBatch().code, 'SINGLE_BUSY');
	pending.shift().resolve(success);
	await tick();
	assert.equal(ctl.getNodeSampleView('A:u1').latencyMs, 0);
	assert.equal(ctl.startBatch({method: 'service_probe'}).ok, false);
	ctl.startBatch();
	pending.shift().reject(new Error('private driver diagnostic'));
	await tick();
	assert.equal(pending[0].uid, 'A:u2');
	pending.shift().resolve({...success, method: 'service_probe'});
	await tick();
	assert.equal(ctl.getServiceProbeState().healthy, null);
	assert.equal(pending[0].uid, 'A:u3');
	pending.shift().resolve(success);
	await tick();
	const batch = ctl.getBatchProgress();
	assert.equal(batch.completed, 3);
	assert.equal(batch.runnerFaultCount, 2);
	assert.equal(batch.nodeFailureCount, 0);
	assert.equal(batch.okCount, 1);
	assert.equal(peak, 1);
	assert.ok(!JSON.stringify(ctl.getViewModel()).includes('private driver diagnostic'));

	for (const abort of [() => ctl.stopBatch(), () => ctl.clearCache(),
		() => ctl.updateNodeFront('A:u1', 'A:u3'), () => ctl.syncUrlsFromChecks({furl: 'https://probe.invalid/'})]) {
		ctl.clearCache();
		ctl.startBatch();
		abort();
		pending.shift().resolve(success);
		await tick();
		assert.equal(pending.length, 0);
		assert.equal(ctl.getSampleCount(), 0);
	}
	ctl.startSingleTest('A:u1');
	ctl.replaceNodeAtLocator(1, {nodeUid: 'B:new', type: '4'});
	pending.shift().resolve(success);
	await tick();
	assert.equal(ctl.getSampleCount(), 0);
	ctl.startSingleTest('A:u2');
	pending.shift().reject(new Error('private driver diagnostic'));
	await tick();
	assert.equal(ctl.getViewModel().single.running, false);
	assert.equal(ctl.getNodeSampleView('A:u2').isRunnerFault, true);
	ctl.destroy();

	const timers = new Map();
	let seq = 0;
	const scheduler = {
		setInterval(fn, ms) { timers.set(++seq, {fn, ms}); return seq; },
		clearInterval(id) { timers.delete(id); }
	};
	let calls = 0, reads = 0, saveOk = true;
	const worker = L.createLatencyController({
		nodes: [nodes[0]], scheduler, nowSec: () => 1000, featureEnabled: true,
		runner() { calls++; return success; }, onAutoRefreshRead() { reads++; },
		onSettingsSave() { return {ok: saveOk}; },
		kv: {ss_basic_lt_cru_opts: '1', ss_basic_lt_cru_time: '15'}
	});
	assert.equal(timers.size, 0);
	worker.setScheduledTaskEnabled(true);
	for (const period of [15, 20, 30, 60]) {
		worker.setSettingsDraft({ss_basic_lt_cru_time: String(period)});
		worker.saveSettings();
		assert.equal(timers.size, 1);
		const timer = [...timers.values()][0];
		assert.equal(timer.ms, period * 60000);
		timer.fn();
		assert.equal(worker.getBatchProgress().triggerMode, 'scheduled');
		assert.equal(worker.getNodeSampleView('A:u1', 1000 + period * 60).state, 'expired');
	}
	const staleTimer = [...timers.values()][0];
	worker.setSettingsDraft({ss_basic_lt_cru_opts: '0', ss_basic_lt_web_time: '20'});
	saveOk = false;
	assert.equal(worker.saveSettings().ok, false);
	assert.equal([...timers.values()][0], staleTimer);
	saveOk = true;
	worker.saveSettings();
	staleTimer.fn();
	assert.equal(timers.size, 0);
	worker.setPageActive(true);
	assert.equal([...timers.values()][0].ms, 1200000);
	[...timers.values()][0].fn();
	assert.equal(reads, 1);
	assert.equal(calls, 4);
	worker.destroy();
	assert.equal(timers.size, 0);
	console.log('fss4_latency_async passed');
}
run().catch(err => { console.error(err); process.exitCode = 1; });
