#!/usr/bin/env node
/* ASP VM + DOM + REAL Fss4Nav page tests for Issue #97 (#speed / latency-test).
 * Covers:
 * - Static ASP hygiene (script load order after fss4-transport.js, #fss4-latency-root/#fss4-latency-speed without data-fss4-hash,
 *   zero static <input>/<select>/<textarea> added to raw ASP HTML, all 6 legacy 3.6.10 latency functions intact, 760px CSS)
 * - REAL fancyss/res/fss4-nav.js navigation (history.pushState/replaceState, goBack, goForward, visibilitychange) proving
 *   foreground polling genuinely stops on leaving #speed and resumes + auto-renders DOM on returning
 * - Real Schema 2 Base64 JSON decoding, secret-only-in-fss_node_1 redaction, HY2/JSON/dialer identity hydration
 * - Settings diff preview panel (Confirm / Cancel), ss_basic_latency_val persistence, conditional branch preservation
 * - Real Fss4Drafts session invariance, browser PR1 no-runner fail-closed behavior, #checks URL sync, 0 ms & provenance rendering
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const LATENCY_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-latency.js'), 'utf8');
const DRAFTS_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'), 'utf8');
const CHANGE_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js'), 'utf8');
const TXN_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8');
const NavTest = require('./fss4_nav.js');

const VALID_OWNERSHIP = {
	runnerPid: 5151,
	generation: 'page-gen-1',
	listenPort: 10820,
	portVerified: true
};

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/* 1. Static ASP integration & #93 static control hygiene checks. */
assert.equal((ASP.match(/src="\/res\/fss4-latency\.js"/g) || []).length, 1, 'Module must load fss4-latency.js exactly once');
const transportTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-transport.js"></script>';
const latencyTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-latency.js"></script>';
const tIdx = ASP.indexOf(transportTag);
const lIdx = ASP.indexOf(latencyTag);
assert.ok(tIdx > 0 && lIdx > tIdx && (lIdx - (tIdx + transportTag.length)) <= 4,
	'fss4-latency.js must load immediately after fss4-transport.js');

assert.ok(ASP.includes('id="fss4-latency-root"'), '#fss4-latency-root missing');
assert.ok(ASP.includes('id="fss4-latency-speed"') && ASP.includes('data-fss4-latency-route="speed"'),
	'#fss4-latency-speed with data-fss4-latency-route="speed" missing');
assert.ok(!/id="fss4-latency-(?:root|speed)"[^>]*data-fss4-hash/.test(ASP),
	'latency containers must NEVER carry data-fss4-hash');

const latencyRootMatch = ASP.match(/<div id="fss4-latency-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(latencyRootMatch, 'latency root block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(latencyRootMatch[0]),
	'raw ASP #fss4-latency-root must contain ZERO static <input>/<select>/<textarea> tags (#93 330/308 audit)');

assert.ok(ASP.includes('fss4_latency_sync_from_dbus'), 'get_dbus_data / init hook for fss4_latency_sync_from_dbus missing');

for (const legacyFn of [
	'function open_latency_sett(',
	'function save_latency_sett(',
	'function test_latency_single(',
	'function test_latency_now(',
	'function stop_latency_batch(',
	'function clear_latency_cache('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 latency function must stay intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-latency-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'latency CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), 'latency 760px media query missing');

const bootMatch = ASP.match(/<script type="text\/javascript" id="fss4-latency-page-script">([\s\S]*?)<\/script>/);
assert.ok(bootMatch, '#fss4-latency-page-script missing');
const bootSrc = bootMatch[1];
assert.ok(!bootSrc.includes('.innerHTML'), 'latency bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'latency bootstrap must not depend on ASP server tags');
assert.ok(!/\b(update_ss|updatelist|push_data|push_data_ws|dummy_script|save_latency_sett|test_latency_now|test_latency_single|stop_latency_batch|clear_latency_cache)\s*\(/.test(bootSrc),
	'latency bootstrap must not call legacy write/test functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns/.test(bootSrc),
	'latency bootstrap must avoid tokens stripped by build.sh Lite sed');
new vm.Script(bootSrc, {filename: 'fss4-latency-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-latency-page-script.release.js'});

function walk(el, fn) {
	fn(el);
	const kids = el._childNodes || el.childNodes || [];
	for (const c of Array.from(kids)) walk(c, fn);
}
function findAll(root, pred) {
	const out = [];
	walk(root, el => { if (pred(el)) out.push(el); });
	return out;
}
function fireChange(el) {
	if (typeof el.dispatchEvent === 'function') {
		el.dispatchEvent({type: 'change', target: el});
		return;
	}
	for (const rec of (el._listeners || []).slice()) {
		if (rec.type === 'change') rec.fn({type: 'change', target: el});
	}
}

function makeFakeScheduler() {
	let nextId = 1;
	const active = new Map();
	return {
		active,
		setTimeout(fn, ms) { const id = nextId++; active.set(id, {kind: 'timeout', fn, ms}); return id; },
		clearTimeout(id) { active.delete(id); },
		setInterval(fn, ms) { const id = nextId++; active.set(id, {kind: 'interval', fn, ms}); return id; },
		clearInterval(id) { active.delete(id); },
		tickAll() {
			for (const e of Array.from(active.values())) e.fn();
		}
	};
}

function runRealFss4NavLifecycleAndDomChecks() {
	const secretOnlyInB64 = 'OnlyInBase64NodeSecret!77';
	const credFurl = 'http://tester:urlpass99@probe.example.invalid/generate_204?token=urltok88';
	const dbSs = {
		ss_basic_enable: '0',
		ss_basic_mode: '7',
		ss_basic_furl: credFurl,
		ss_basic_curl: 'http://www.baidu.com',
		ss_basic_lt_cru_opts: '0',
		ss_basic_lt_cru_time: '20',
		ss_basic_lt_web_time: '30',
		ss_basic_latency_val: '2',
		fss4_saved_revision: '12'
	};
	const dbFss = {
		fss_data_schema: '2',
		fss_node_order: '1,2,3,4',
		fss_node_1: b64Json({
			_id: '1', _identity: 'A:b64_hy2', type: '8', name: 'HY2 <img src=x onerror=alert(1)>',
			hy2_server: 'hy2.example.invalid', hy2_port: '20000-50000', hy2_pass: secretOnlyInB64, _dialer_proxy: '0'
		}),
		fss_node_2: b64Json({
			_id: '2', _identity: 'A:b64_vless', type: '4', name: 'VLESS-Json-Chain',
			xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'vless'}]}),
			_dialer_proxy: '1', _dialer_proxy_identity: 'A:b64_hy2'
		}),
		fss_node_3: b64Json({
			_id: '3', _identity: 'A:b64_anytls', type: '9', name: 'AnyTLS-Lite',
			anytls_server: 'at.example.invalid', anytls_port: '443', anytls_pass: 'AnyPass!33'
		}),
		fss_node_4: b64Json({
			_id: '4', _identity: 'A:b64_vmess', type: '3', name: 'VMess-Direct',
			server: 'vm.example.invalid', port: '443', _dialer_proxy: 'none'
		})
	};

	/* Use REAL fancyss/res/fss4-nav.js via NavTest.buildFixture (history.pushState/replaceState, NO fake hashchange)! */
	const f = NavTest.buildFixture({edition: 'lite', hash: '#speed', dbSs, dbFss, schema2: true});
	if (!f.doc.getElementById('ssf_test_url')) {
		const ssf = f.doc.createElement('span'); ssf.id = 'ssf_test_url'; ssf.textContent = credFurl; f.doc.body.appendChild(ssf);
	}
	if (!f.doc.getElementById('ssc_test_url')) {
		const ssc = f.doc.createElement('span'); ssc.id = 'ssc_test_url'; ssc.textContent = 'http://www.baidu.com'; f.doc.body.appendChild(ssc);
	}
	if (!f.doc.getElementById('ss_basic_furl')) {
		const fsel = f.doc.createElement('select'); fsel.id = 'ss_basic_furl'; fsel.value = credFurl; f.doc.body.appendChild(fsel);
	}
	if (!f.doc.getElementById('ss_basic_curl')) {
		const csel = f.doc.createElement('select'); csel.id = 'ss_basic_curl'; csel.value = 'http://www.baidu.com'; f.doc.body.appendChild(csel);
	}
	f.win.ss_nodes = ['1', '2', '3', '4'];
	f.win.confs = {};
	f.win.is_fss4_nav_enabled = () => true;
	const dbSsBefore = JSON.stringify(f.win.db_ss);
	const dbFssBefore = JSON.stringify(f.win.db_fss);

	const ctx = vm.createContext(f.win);
	vm.runInContext(CHANGE_SRC, ctx, {filename: 'fss4-change.js'});
	vm.runInContext(TXN_SRC, ctx, {filename: 'fss4-txn.js'});
	vm.runInContext(DRAFTS_SRC, ctx, {filename: 'fss4-drafts.js'});
	vm.runInContext(LATENCY_SRC, ctx, {filename: 'fss4-latency.js'});
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-latency-page-script.js'});

	/* Start REAL Fss4Nav controller. */
	f.ctrl.start();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'latency-test', 'real Fss4Nav started on latency-test (#speed)');

	/* Create a REAL Fss4Drafts session with real {kv} and an unsaved DNS draft to prove zero mutation/commits! */
	const realDraftKv = Object.assign({ss_basic_dns_plan: '1'}, dbSs);
	const realDraftSess = f.win.Fss4Drafts.createDraftSession({
		kv: realDraftKv,
		savedKv: realDraftKv,
		loadedKv: realDraftKv,
		savedRevision: 12,
		loadedRevision: 12
	});
	realDraftSess.setFieldDraft('ss_basic_dns_plan', '2');
	const draftSnapBefore = JSON.stringify({
		hasUnsaved: realDraftSess.hasUnsaved(),
		writeSet: realDraftSess.buildWriteSet(),
		stats: realDraftSess.getStats()
	});

	const sched = makeFakeScheduler();
	let pollTicks = 0;
	let urlSyncCaptured = [];
	let clockSec = 1766712000; /* real 2025/2026 epoch seconds */

	f.win.Fss4LatencyPage.init({
		navController: f.ctrl,
		scheduler: sched,
		pollIntervalMs: 1000,
		nowSec: () => clockSec,
		onPollTick: () => { pollTicks++; },
		onUrlSync: ev => { urlSyncCaptured.push(ev); }
	});
	/* Call syncFromDbus() then init({}) again to prove recreate:true does NOT leak into state.options! */
	f.win.fss4_latency_sync_from_dbus();
	const ctrlBefore = f.win.Fss4LatencyPage.getController();
	f.win.Fss4LatencyPage.init({});
	assert.equal(f.win.Fss4LatencyPage.getController(), ctrlBefore, 'recreate:true must NOT persist into state.options');

	const navPage = f.doc.getElementById('fss4-page-latency-test');
	const speedEl = f.doc.getElementById('fss4-latency-speed');
	assert.ok(findAll(navPage, el => el === speedEl).length === 1, '#fss4-latency-speed mounted inside real #fss4-page-latency-test');
	assert.equal(f.doc.getElementById('fss4-latency-root').style.display, 'none');

	/* Check real Schema 2 Base64 decoding, secret redaction, URL credential redaction, XSS safety, and protocol validation! */
	const initialText = speedEl.textContent;
	const initialVmJson = JSON.stringify(f.win.Fss4LatencyPage.getController().getViewModel(clockSec));
	assert.ok(!initialText.includes(secretOnlyInB64) && !initialVmJson.includes(secretOnlyInB64), 'secret inside Base64 fss_node_1 MUST be redacted');
	assert.ok(!initialText.includes('urlpass99') && !initialText.includes('urltok88'), 'URL credentials MUST be redacted in DOM');
	assert.ok(!initialVmJson.includes('urlpass99') && !initialVmJson.includes('urltok88'), 'URL credentials MUST be redacted in ViewModel');
	assert.ok(initialText.includes('<img src=x onerror=alert(1)>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(speedEl, el => el.tagName && el.tagName.toLowerCase() === 'img').length, 0);

	const ctrl = f.win.Fss4LatencyPage.getController();
	const hy2Row = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-node-uid') === 'A:b64_hy2')[0];
	const vlessRow = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-node-uid') === 'A:b64_vless')[0];
	const anytlsRow = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-node-uid') === 'A:b64_anytls')[0];
	assert.ok(hy2Row, 'HY2 node decoded from Base64 with real _identity');
	assert.equal(hy2Row.getAttribute('data-fss4-latency-state'), 'untested', 'HY2 port-hop node must NOT be flagged config_invalid');
	assert.ok(hy2Row.textContent.includes('直连 -> A:b64_hy2'), 'sentinel _dialer_proxy="0" must normalize to direct/none, NEVER loc:0');
	assert.ok(vlessRow && vlessRow.textContent.includes('A:b64_hy2 -> A:b64_vless'), 'chained VLESS JSON node resolves _dialer_proxy_identity');
	assert.equal(vlessRow.getAttribute('data-fss4-latency-state'), 'untested', 'VLESS xray_use_json node must NOT be flagged config_invalid');
	assert.ok(anytlsRow && anytlsRow.getAttribute('data-fss4-latency-state') === 'static_unsupported', 'Lite AnyTLS statically unsupported');

	/* Browser PR1 no-runner fail-closed click check: clicking Start Batch / Single Test does NOT hang rows in queued/testing! */
	const startBtn = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-action') === 'start-batch')[0];
	startBtn.click();
	assert.equal(ctrl.getBatchProgress().status, 'idle', 'no-runner click must fail closed without hanging in running/queued');
	assert.ok(speedEl.textContent.includes('尚未接入实机批量测速执行器'));
	assert.equal(hy2Row.getAttribute('data-fss4-latency-state'), 'untested');

	/* Start deferred batch to verify REAL Fss4Nav pushState/goBack/visibilitychange polling lifecycle + auto-render! */
	const bStart = ctrl.startBatch({deferExecution: true});
	assert.equal(bStart.ok, true);
	ctrl.ingestBatchResult(bStart.batchGeneration, 'A:b64_hy2', {state: 'ok', latencyMs: 0, ownership: VALID_OWNERSHIP, sampledAtSec: clockSec});
	assert.ok(speedEl.textContent.includes('0 ms'), '0 ms rendered via controller subscription without manual render()');
	assert.ok(speedEl.textContent.includes('2025-') || speedEl.textContent.includes('2026-'), 'real ISO timestamp rendered (never 2083)');
	assert.ok(!speedEl.textContent.includes('2083-'), '2083 real-clock bug must not occur');
	assert.equal(ctrl.getActivePollTimerCount(), 1, '1 foreground poll timer active on #speed');

	/* Tick once on #speed -> pollTicks increments AND subscribed DOM automatically refreshes! */
	sched.tickAll();
	assert.equal(pollTicks, 1);
	assert.ok(speedEl.textContent.includes('前台轮询 1'), 'poll tick must automatically re-render mounted DOM');

	/* Navigate away using REAL Fss4Nav.navigateHash('#nodes') (history.pushState, NO hashchange)! */
	f.ctrl.navigateHash('#nodes');
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-library');
	assert.equal(ctrl.getActivePollTimerCount(), 0, 'leaving #speed via REAL Fss4Nav pushState MUST stop foreground poll timers');
	assert.equal(sched.active.size, 0, 'scheduler must have ZERO timers while on #nodes');
	sched.tickAll();
	assert.equal(pollTicks, 1, 'zero poll ticks while away from #speed');

	/* Shared read-only projection for #nodes cards/table shows 0 ms + queued while away! */
	const proj = f.win.Fss4LatencyPage.getNodesProjection(clockSec + 5);
	assert.equal(proj.rows.find(r => r.nodeUid === 'A:b64_hy2').latencyMs, 0);
	assert.equal(proj.rows.find(r => r.nodeUid === 'A:b64_vless').state, 'queued');

	/* Return to #speed via REAL Fss4Nav.goBack() -> exact progress 2/4 restored & single poll timer resumed! */
	f.ctrl.goBack();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'latency-test');
	assert.equal(ctrl.getActivePollTimerCount(), 1, 'returning to #speed via REAL Fss4Nav.goBack() resumes single poll timer');
	assert.equal(ctrl.getBatchProgress().completed, 2);
	assert.ok(speedEl.textContent.includes('进度：2/4'), 'in-flight batch progress restored in DOM');
	sched.tickAll();
	assert.equal(pollTicks, 2);
	assert.ok(speedEl.textContent.includes('前台轮询 2'));

	/* Document hidden stops polling; visible restores polling! */
	f.doc.visibilityState = 'hidden';
	f.doc.dispatchEvent({type: 'visibilitychange'});
	assert.equal(ctrl.getActivePollTimerCount(), 0, 'hidden document stops foreground poll timer');
	f.doc.visibilityState = 'visible';
	f.doc.dispatchEvent({type: 'visibilitychange'});
	assert.equal(ctrl.getActivePollTimerCount(), 1, 'visible document on #speed restores poll timer');

	/* Finish batch and verify distinct expired (with timestamp) vs no_timestamp in DOM! */
	ctrl.ingestBatchResult(bStart.batchGeneration, 'A:b64_vless', {state: 'ok', latencyMs: 33, ownership: VALID_OWNERSHIP, sampledAtSec: clockSec});
	ctrl.ingestBatchResult(bStart.batchGeneration, 'A:b64_vmess', {state: 'ok', latencyMs: 44, ownership: VALID_OWNERSHIP, omitTimestamp: true});
	clockSec += 900; /* exactly TTL -> A:b64_hy2 & A:b64_vless expire, A:b64_vmess stays no_timestamp */
	f.win.Fss4LatencyPage.getHandle().render();
	const expRow = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-node-uid') === 'A:b64_hy2')[0];
	const noTsRow = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-node-uid') === 'A:b64_vmess')[0];
	assert.equal(expRow.getAttribute('data-fss4-latency-state'), 'expired');
	assert.ok(expRow.textContent.includes('采样:'), 'expired row still renders sampledAt timestamp');
	assert.equal(noTsRow.getAttribute('data-fss4-latency-state'), 'no_timestamp', 'missing timestamp renders distinct no_timestamp');

	/* Settings diff preview panel (Cancel vs Confirm), conditional branch preservation, ss_basic_latency_val, & #checks sync! */
	const cruBranch = () => findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-branch') === 'cru_time')[0];
	const webBranch = () => findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-branch') === 'web_time')[0];
	const fieldSel = name => findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-field') === name)[0];

	assert.equal(webBranch().style.display, 'block');
	assert.equal(cruBranch().style.display, 'none');

	const cruOpt = fieldSel('ss_basic_lt_cru_opts');
	cruOpt.value = '1';
	fireChange(cruOpt);
	assert.equal(cruBranch().style.display, 'block');
	assert.equal(webBranch().style.display, 'none');
	assert.equal(ctrl.getSettingsView().values.ss_basic_lt_web_time, '30', 'hidden web_time preserved');

	const furlSel = fieldSel('ss_basic_furl');
	furlSel.value = 'http://cp.cloudflare.com';
	fireChange(furlSel);

	/* Clicking Save opens diff preview first; settingsSaves stays 0! */
	findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-action') === 'save-settings')[0].click();
	const prevBox = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-preview') === 'settings')[0];
	assert.ok(prevBox, 'diff preview panel must appear before saving');
	assert.ok(prevBox.textContent.includes('ss_basic_furl'));
	assert.ok(!prevBox.textContent.includes('urlpass99'), 'preview diff redacts old credential URL');
	assert.equal(ctrl.getRequestAccounting().settingsSaves, 0, 'opening preview must NOT save yet');

	/* Cancel preview -> closes without saving! */
	findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-action') === 'cancel-save-settings')[0].click();
	assert.equal(findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-preview') === 'settings').length, 0);
	assert.equal(ctrl.getRequestAccounting().settingsSaves, 0);

	/* Toggle feature opens diff preview with ss_basic_latency_val: 2 -> 0, then Confirm saves! */
	findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-action') === 'toggle-feature')[0].click();
	const prevBox2 = findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-preview') === 'settings')[0];
	assert.ok(prevBox2 && prevBox2.textContent.includes('ss_basic_latency_val: 2 -> 0'));
	findAll(speedEl, el => el.getAttribute && el.getAttribute('data-fss4-latency-action') === 'confirm-save-settings')[0].click();
	assert.equal(ctrl.getRequestAccounting().settingsSaves, 1);
	assert.equal(ctrl.getSavedSettingsView().values.ss_basic_latency_val, '0');
	assert.equal(urlSyncCaptured.length, 1);
	assert.equal(f.doc.getElementById('ss_basic_furl').value, 'http://cp.cloudflare.com');
	assert.equal(f.doc.getElementById('ssf_test_url').textContent, 'http://cp.cloudflare.com');
	assert.equal(f.doc.getElementById('ssc_test_url').textContent, 'http://www.baidu.com');

	/* Reverse sync from #checks -> updates #speed cleanly. */
	const rev = f.win.Fss4LatencyPage.syncUrlsFromChecks({furl: 'http://captive.apple.com', curl: 'http://www.sina.com'});
	assert.equal(rev.targetChanged, true);
	assert.equal(ctrl.getSavedSettingsView().values.ss_basic_furl, 'http://captive.apple.com');

	/* Zero DBus mutation, zero write XHRs, and real Fss4Drafts session 100% untouched! */
	assert.equal(JSON.stringify(f.win.db_ss), dbSsBefore);
	assert.equal(JSON.stringify(f.win.db_fss), dbFssBefore);
	assert.equal(f.net.writeCalls().length, 0, 'zero legacy write XHR calls');
	assert.equal(JSON.stringify({
		hasUnsaved: realDraftSess.hasUnsaved(),
		writeSet: realDraftSess.buildWriteSet(),
		stats: realDraftSess.getStats()
	}), draftSnapBefore, 'real Fss4Drafts session must remain 100% untouched');

	f.win.Fss4LatencyPage.unmount();
	f.ctrl.stop();
}

runRealFss4NavLifecycleAndDomChecks();
console.log('tests/fss4_page_latency.js: all checks passed');
