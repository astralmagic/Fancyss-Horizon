#!/usr/bin/env node
/* ASP VM + strict no-innerHTML DOM + REAL Fss4Nav page tests for Issue #105 (#cron + #core).
 * Verifies:
 * - Static ASP hygiene (UTF-8 BOM + LF, exact script order imports < cron-core < dns_servers,
 *   #fss4-cron-core-root / #fss4-cron-main / #fss4-core-main with ZERO static inputs and NO data-fss4-hash,
 *   legacy 3.6.10 set_cron / verifyFields / resolve_config_submit_action intact, 760px CSS,
 *   pure ES5 bootstrap, release comment-strip safety, arm/lite sed safety)
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly
 * - Empty DBus boots cleanly with 0 DBus writes and 0 unsolicited pre-DBus Fss4Drafts creation
 * - Strict no-innerHTML DOM: #cron 6-mode switching preserving hidden fields, validation errors,
 *   save-schedule vs immediate-reboot confirmation separation, #core perf/startup/read-only 5 opt keys
 *   (ZERO enable checkboxes in internal opt panel!), XSS literal textContent, zero secrets in DOM
 * - Closure-safe guarded unwrapHistory(): stacked outer wrapper + out-of-order unmount() + re-init()
 *   WITHOUT resetting history.pushState fires syncRoute() EXACTLY 1x (not 2x)
 * - Real fancyss/res/fss4-nav.js navigation (#cron, #core, #checks, #main) with valid allowedKeys
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP = ASP_BUF.toString('utf8');
const NavTest = require('./fss4_nav.js');
const NavMod = require(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'));

/* 1. Static ASP & Hygiene Checks */
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.equal(ASP.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-cron-core\.js"/g) || []).length, 1, 'Module must load fss4-cron-core.js exactly once');

const impIdx = ASP.indexOf('src="/res/fss4-imports.js"');
const ccIdx = ASP.indexOf('src="/res/fss4-cron-core.js"');
const dnsIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(impIdx > 0 && ccIdx > impIdx && ccIdx < dnsIdx,
	'exact script order must satisfy fss4-imports.js < fss4-cron-core.js < dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-cron-core-root"'), '#fss4-cron-core-root missing');
assert.ok(ASP.includes('id="fss4-cron-main"') && ASP.includes('data-fss4-cc-route="cron"'), '#fss4-cron-main mount missing');
assert.ok(ASP.includes('id="fss4-core-main"') && ASP.includes('data-fss4-cc-route="core"'), '#fss4-core-main mount missing');
assert.ok(!/id="fss4-(?:cron-core-root|cron-main|core-main)"[^>]*data-fss4-hash/.test(ASP),
	'cron-core mounts must NEVER carry data-fss4-hash');
assert.equal((ASP.match(/fss4_cron_core_sync_from_dbus\(\)/g) || []).length, 2,
	'fss4_cron_core_sync_from_dbus() must be called in both init() and get_dbus_data()');

const rootBlockMatch = ASP.match(/<div id="fss4-cron-core-root"[\s\S]*?data-fss4-cc-route="core"[^>]*><\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, '#fss4-cron-core-root block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'#fss4-cron-core-root must contain ZERO static <input>/<select>/<textarea> tags (#93 330/308 audit)');

for (const legacyFn of [
	'function set_cron(',
	'function verifyFields(',
	'function resolve_config_submit_action('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must stay intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?\.fss4-cc-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'cron-core CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing for cron-core mount');
assert.ok(cssMatch[1].includes('overflow-wrap:anywhere') && cssMatch[1].includes('word-break:break-word'), 'long text wrapping missing');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-cron-core-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, '#fss4-cron-core-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not use ASP server tags');
assert.ok(!/\b(let|const)\s+[A-Za-z_$]|=>|`|\bObject\.assign\b|\blocalStorage\b|\bsessionStorage\b/.test(bootSrc),
	'bootstrap must be pure ES5 without web storage');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|set_cron|save)\s*\(/.test(bootSrc),
	'bootstrap must not invoke legacy write functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns|fancyss-hnd|anytls_server|ss_basic_mcore|ss_basic_tfo/.test(bootSrc),
	'bootstrap must avoid tokens stripped by build.sh Lite/arm sed');
new vm.Script(bootSrc, {filename: 'fss4-cron-core-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-cron-core-page-script.release.js'});

const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-imports.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-cron-core.js'));

/* 2. Strict No-innerHTML Fake DOM */
class StrictFakeElement {
	constructor(doc, tag) {
		this.ownerDocument = doc;
		this.tagName = String(tag).toLowerCase();
		this.childNodes = [];
		this.parentNode = null;
		this.style = {};
		this.attributes = {};
		this.className = '';
		this._text = '';
		this._listeners = {};
		this.type = '';
		this.checked = false;
		this.disabled = false;
		this.value = '';
		this.selected = false;
		this.selectionStart = 0;
		this.selectionEnd = 0;
	}
	get firstChild() { return this.childNodes[0] || null; }
	set textContent(v) { this._text = String(v); this.childNodes = []; }
	get textContent() {
		if (this.childNodes.length) return this.childNodes.map(c => c.textContent).join('') + (this._text || '');
		return this._text || '';
	}
	set innerHTML(_) { throw new Error('innerHTML assignment is forbidden'); }
	get innerHTML() { throw new Error('innerHTML read is forbidden'); }
	appendChild(ch) {
		if (ch.parentNode) ch.parentNode.removeChild(ch);
		ch.parentNode = this;
		this.childNodes.push(ch);
		return ch;
	}
	removeChild(ch) {
		const i = this.childNodes.indexOf(ch);
		if (i !== -1) this.childNodes.splice(i, 1);
		ch.parentNode = null;
		return ch;
	}
	setAttribute(k, v) { this.attributes[k] = String(v); }
	getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
	addEventListener(type, fn) {
		if (!this._listeners[type]) this._listeners[type] = [];
		this._listeners[type].push(fn);
	}
	focus() { this.ownerDocument.activeElement = this; }
	setSelectionRange(s, e) { this.selectionStart = s; this.selectionEnd = e; }
	dispatch(type, extra) {
		const ev = Object.assign({type, target: this, preventDefault() {}}, extra || {});
		for (const fn of (this._listeners[type] || []).slice()) fn(ev);
	}
	click() {
		if (this.disabled) return;
		this.dispatch('click');
	}
}

class StrictFakeDocument {
	constructor() {
		this.byId = Object.create(null);
		this.listeners = {};
		this.activeElement = null;
	}
	createElement(tag) { return new StrictFakeElement(this, tag); }
	getElementById(id) { return this.byId[id] || null; }
	addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
	emit(type) { for (const fn of (this.listeners[type] || [])) fn({type}); }
	register(id, tag = 'div') {
		const el = new StrictFakeElement(this, tag);
		el.setAttribute('id', id);
		this.byId[id] = el;
		return el;
	}
}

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

const SECRET_PW = 'DomCronCoreSecret!105';
const SECRET_TOK = 'DOM_CRON_SECRET_TOK_777';

function runStandaloneDomAndHistoryChecks() {
	const doc = new StrictFakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const ccRoot = doc.register('fss4-cron-core-root');
	ccRoot.style.display = 'none';
	const cronMain = doc.register('fss4-cron-main');
	cronMain.setAttribute('data-fss4-cc-route', 'cron');
	cronMain.style.display = 'none';
	const coreMain = doc.register('fss4-core-main');
	coreMain.setAttribute('data-fss4-cc-route', 'core');
	coreMain.style.display = 'none';
	ccRoot.appendChild(cronMain);
	ccRoot.appendChild(coreMain);

	let legacyCalls = 0;
	const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
	const winListeners = {};
	const loc = {hash: '#cron'};
	let origPushCalls = 0;
	let origReplaceCalls = 0;
	const origPush = function(st, title, url) {
		origPushCalls += 1;
		if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
	};
	const origReplace = function(st, title, url) {
		origReplaceCalls += 1;
		if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
	};
	const hist = {pushState: origPush, replaceState: origReplace};

	const sandbox = {
		console, document: doc, location: loc, history: hist,
		addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
		removeEventListener(type, fn) {
			if (!winListeners[type]) return;
			const ix = winListeners[type].indexOf(fn);
			if (ix !== -1) winListeners[type].splice(ix, 1);
		},
		emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
		PKG_TYPE: 'full', PKG_ARCH: 'hnd_v8',
		db_ss: {}, db_fss: {},
		push_data: legacy, push_data_ws: legacy, dummy_script: legacy, set_cron: legacy, save: legacy,
		fetch: legacy, XMLHttpRequest: function() { return {open: legacy, send: legacy}; },
		setTimeout, clearTimeout, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
		encodeURIComponent, decodeURIComponent
	};
	sandbox.window = sandbox;
	sandbox.globalThis = sandbox;
	vm.createContext(sandbox);

	/* Load EVERY /res/fss4-*.js script in EXACT ASP declaration order */
	for (const fname of ASP_FSS4_SCRIPTS) {
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), sandbox, {filename: fname});
	}
	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-cron-core-page-script.js'});

	/* 2a. Empty DBus boot: 0 writes, 0 unsolicited Fss4Drafts creation, honest savedRevision=0 & loadedRevision=null (no fake 12!) */
	doc.emit('DOMContentLoaded');
	assert.equal(sandbox.__fss4UnifiedDraftUi, undefined, 'must NOT create unsolicited pre-DBus Fss4Drafts session');
	const vmEmpty = sandbox.Fss4CronCorePage.getCenter().getCronViewModel();
	assert.equal(vmEmpty.accounting.dbusWrites, 0);
	assert.equal(vmEmpty.cronJobs.rebootJobCount, 0);
	assert.equal(vmEmpty.savedRevision, 0, 'empty DBus must not fabricate fake savedRevision 12');
	assert.equal(vmEmpty.loadedRevision, null, 'empty DBus must not fabricate fake loadedRevision 12');
	assert.equal(ccRoot.style.display, 'block');
	assert.equal(cronMain.style.display, 'block');
	assert.equal(coreMain.style.display, 'none');

	/* 2b. Switch #cron mode to 5 (自定义), test XSS literal safety & secret redaction */
	const modeSel = findAll(cronMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_reboot_check')[0];
	assert.ok(modeSel);
	modeSel.value = '5';
	modeSel.dispatch('change');
	const custInp = findAll(cronMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_custom')[0];
	assert.ok(custInp);
	custInp.focus();
	custInp.value = '<img src=x onerror=alert(1)>';
	custInp.dispatch('input', {isComposing: false});
	assert.equal(findAll(cronMain, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	assert.ok(findAll(cronMain, el => el.getAttribute('data-fss4-cc-error-for') === 'ss_basic_custom').length === 1);

	/* Fix custom input to valid CSV, save schedule -> 1 reboot job, 0 reboot executions */
	const custInp2 = findAll(cronMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_custom')[0];
	custInp2.value = '8,15';
	custInp2.dispatch('input', {isComposing: false});
	findAll(cronMain, el => el.getAttribute('data-fss4-cc-action') === 'save-schedule')[0].click();
	const vmSaved = sandbox.Fss4CronCorePage.getCenter().getCronViewModel();
	assert.equal(vmSaved.cronJobs.rebootJobCount, 1);
	assert.equal(vmSaved.savedSummary.cronExpression, '0 8,15 * * *');
	assert.equal(vmSaved.accounting.rebootExecutions, 0);

	/* 2c. Switch to #core: inspect perf, startup skips ("跳过"), and strictly read-only 5 opt keys (ZERO inputs inside opt panel!) */
	sandbox.Fss4CronCorePage.show('core');
	assert.equal(coreMain.style.display, 'block');
	assert.equal(cronMain.style.display, 'none');

	const optPanel = findAll(coreMain, el => el.getAttribute('data-fss4-cc-internal-opts') === 'readonly')[0];
	assert.ok(optPanel, 'read-only internal opt diagnostic panel must exist');
	assert.equal(findAll(optPanel, el => el.tagName === 'input' || el.tagName === 'button' || el.tagName === 'select').length, 0,
		'internal opt diagnostic panel must have ZERO interactive enable toggles!');
	assert.equal(findAll(optPanel, el => Boolean(el.getAttribute('data-fss4-cc-opt-key'))).length, 5);

	/* Toggle a startup skip checkbox -> label explicitly says 跳过 & status becomes skipped_by_user */
	const noNetCb = findAll(coreMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_nonetcheck')[0];
	assert.ok(noNetCb);
	noNetCb.checked = true;
	noNetCb.dispatch('change');
	assert.ok(coreMain.textContent.includes('跳过'));
	assert.ok(coreMain.textContent.includes('skipped_by_user'));

	/* Toggle ss_basic_tfo & ss_basic_mcore on #core, switch #core -> #cron -> #core, verify protocol & TFO preferences stay intact! */
	const nodeHotCb = findAll(coreMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_xray_node_hot_switch')[0];
	assert.ok(nodeHotCb);
	assert.equal(nodeHotCb.checked, false);
	nodeHotCb.checked = true;
	nodeHotCb.dispatch('change');
	const tfoCb = findAll(coreMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_tfo')[0];
	const mcoreCb = findAll(coreMain, el => el.getAttribute('data-fss4-cc-field') === 'ss_basic_mcore')[0];
	tfoCb.checked = true;
	tfoCb.dispatch('change');
	mcoreCb.checked = true;
	mcoreCb.dispatch('change');
	sandbox.Fss4CronCorePage.show('cron');
	sandbox.Fss4CronCorePage.show('core');
	const coreVmAfterSwitch = sandbox.Fss4CronCorePage.getCenter().getCoreViewModel();
	assert.equal(coreVmAfterSwitch.draft.ss_basic_xray_node_hot_switch, '1');
	assert.equal(coreVmAfterSwitch.saved.ss_basic_xray_node_hot_switch, '0');
	assert.equal(coreVmAfterSwitch.draft.ss_basic_tfo, '1', '#cron <-> #core switch must preserve ss_basic_tfo');
	assert.equal(coreVmAfterSwitch.draft.ss_basic_mcore, '1', '#cron <-> #core switch must preserve ss_basic_mcore');
	assert.equal(coreVmAfterSwitch.draft.ss_basic_nonetcheck, '1', '#cron <-> #core switch must preserve startup skip');
	assert.equal(coreVmAfterSwitch.perNodeProtocolTfo.nodeLevelTfoPreserved, true);

	/* Dynamic IDs never collide with static ASP IDs */
	const staticIds = new Set([
		'ss_reboot_check', 'ss_basic_week', 'ss_basic_day', 'ss_basic_inter_min', 'ss_basic_inter_hour',
		'ss_basic_inter_day', 'ss_basic_inter_pre', 'ss_basic_custom', 'ss_basic_time_hour', 'ss_basic_time_min',
		'ss_basic_mcore', 'ss_basic_tfo', 'ss_basic_shunt_hot_reload', 'ss_basic_xray_node_hot_switch',
		'ss_basic_nonetcheck', 'ss_basic_nochnipcheck', 'ss_basic_nofrnipcheck', 'ss_basic_noruncheck'
	]);
	for (const el of findAll(ccRoot, e => Boolean(e.getAttribute('id')))) {
		assert.ok(!staticIds.has(el.getAttribute('id')), 'dynamic ID collided with static ASP ID: ' + el.getAttribute('id'));
	}

	/* Secret redaction in DOM when DBus carries sensitive keys + XSS activeOutbound */
	sandbox.db_ss = {
		ss_basic_enable: '1',
		ss_basic_status: '1',
		ss_basic_password: SECRET_PW,
		ss_online_links: Buffer.from('https://sub.secret.invalid/api?token=' + SECRET_TOK, 'utf8').toString('base64')
	};
	sandbox.Fss4CronCorePage.init({
		recreate: true,
		activeOutbound: '<script>evil()</script> Bearer ' + SECRET_TOK
	});
	sandbox.Fss4CronCorePage.show('cron');
	const secDom = cronMain.textContent + '\n' + coreMain.textContent;
	assert.ok(secDom.includes('<script>evil()</script>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(ccRoot, el => el.tagName === 'script').length, 0);
	assert.equal(secDom.includes(SECRET_PW), false, 'DBus password must NOT leak into DOM');
	assert.equal(secDom.includes(SECRET_TOK), false, 'token must NOT leak into DOM');

	/* 2d. Per-wrap closure-safe unwrapHistory(): stacked outer wrapper + out-of-order unmount() + re-init() -> syncRoute fires 1x! */
	const ccWrappedPush = sandbox.history.pushState;
	assert.notEqual(ccWrappedPush, origPush, 'history.pushState wrapped while mounted');
	let outerPushCalls = 0;
	const outerWrapper = function() {
		outerPushCalls += 1;
		return ccWrappedPush.apply(sandbox.history, arguments);
	};
	sandbox.history.pushState = outerWrapper;

	/* Unmount BEFORE outerWrapper unmounts -> must NOT clobber outerWrapper */
	assert.equal(sandbox.Fss4CronCorePage.unmount(), true);
	assert.equal(sandbox.history.pushState, outerWrapper, 'unwrapHistory must NOT overwrite stacked outer wrapper');
	const pushBefore = origPushCalls;
	sandbox.history.pushState({}, '', '#cron');
	assert.equal(outerPushCalls, 1);
	assert.equal(origPushCalls, pushBefore + 1, 'inner closed-over origPush still executes cleanly');
	assert.equal(ccRoot.style.display, 'none', 'unmounted syncRoute must NOT fire');

	/* Re-init() WITHOUT resetting history.pushState -> calling pushState fires render/show EXACTLY 1x (NOT 2x)! */
	sandbox.Fss4CronCorePage.init({});
	const hReinit = sandbox.Fss4CronCorePage.getHandle('cron');
	const origShow = hReinit.show;
	let reinitShowCalls = 0;
	hReinit.show = function() {
		reinitShowCalls += 1;
		return origShow.apply(this, arguments);
	};
	loc.hash = '#cron';
	sandbox.history.pushState({}, '', '#cron');
	assert.equal(outerPushCalls, 2);
	assert.equal(reinitShowCalls, 1, 'per-wrap token MUST ensure syncRoute fires 1x, NOT 2x');
	assert.equal(sandbox.Fss4CronCorePage.unmount(), true);
	assert.equal(sandbox.history.pushState, outerWrapper);

	/* In-order unmount restores origPush & origReplace cleanly */
	sandbox.history.pushState = origPush;
	sandbox.history.replaceState = origReplace;
	sandbox.Fss4CronCorePage.init({});
	assert.notEqual(sandbox.history.pushState, origPush);
	assert.equal(sandbox.Fss4CronCorePage.unmount(), true);
	assert.equal(sandbox.history.pushState, origPush);
	assert.equal(sandbox.history.replaceState, origReplace);
	assert.equal((winListeners.hashchange || []).length, 0);
	assert.equal((winListeners.popstate || []).length, 0);
	assert.equal(legacyCalls, 0);
}

/* 3. REAL fancyss/res/fss4-nav.js Integration (#cron, #core, #checks, #main) */
function runRealFss4NavChecks() {
	const dbSs = {
		ss_basic_enable: '1',
		ss_basic_status: '1',
		ss_basic_mode: '7',
		ss_reboot_check: '1',
		ss_basic_time_hour: '4',
		ss_basic_time_min: '30',
		ss_basic_status_mode: 'serve',
		ss_basic_fw_batch_restore: '0'
	};
	const dbFss = {fss_data_schema: '2'};
	const f = NavTest.buildFixture({edition: 'full', hash: '#cron', dbSs, dbFss, schema2: true});
	const dbSsBefore = JSON.stringify(f.win.db_ss);
	const dbFssBefore = JSON.stringify(f.win.db_fss);
	f.win.is_fss4_nav_enabled = () => true;

	const ctx = vm.createContext(f.win);
	for (const fname of ASP_FSS4_SCRIPTS) {
		if (fname === 'fss4-nav.js') continue;
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), ctx, {filename: fname});
	}
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-cron-core-page-script.js'});

	f.ctrl.start();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'system-maintenance');
	f.win.Fss4CronCorePage.init({});
	f.win.fss4_cron_core_sync_from_dbus();
	f.win.Fss4CronCorePage.show('#cron');
	f.win.Fss4CronCorePage.show('#core');

	assert.equal(f.doc.getElementById('fss4-page-cron-reboot'), null, 'retired classic cron container absent');
	assert.equal(f.doc.getElementById('fss4-page-perf-startup'), null, 'retired classic perf container absent');
	const cronRoute = NavMod.resolveRoute('#cron');
	assert.equal(cronRoute.pageId, 'system-maintenance');
	assert.equal(cronRoute.canonicalHash, '#system');
	assert.deepEqual(cronRoute.params, {tab: 'schedule', focus: 'cron'});
	assert.equal(findAll(f.doc.getElementById('fss4-cron-core-root'), el => el.id === 'fss4-cron-main').length, 1);
	assert.equal(findAll(f.doc.getElementById('fss4-cron-core-root'), el => el.id === 'fss4-core-main').length, 1);

	/* Exercise real Fss4Nav navigation: #cron -> #core -> #checks -> #main with valid allowedKeys */
	const visited = [];
	const origNavHash = f.win.Fss4Nav.navigateHash;
	f.win.Fss4Nav.navigateHash = function(fullHash) {
		const res = NavMod.resolveRoute(fullHash);
		visited.push({fullHash, pageId: res.pageId, canonicalHash: res.canonicalHash, params: res.params});
		return origNavHash ? origNavHash.apply(this, arguments) : f.ctrl.navigateHash(fullHash);
	};

	const cronEl = f.doc.getElementById('fss4-cron-main');
	const coreEl = f.doc.getElementById('fss4-core-main');
	findAll(cronEl, el => typeof el.getAttribute === 'function' && el.getAttribute('data-fss4-cc-nav') === '#core')[0].click();
	findAll(coreEl, el => typeof el.getAttribute === 'function' && el.getAttribute('data-fss4-cc-nav') === '#checks')[0].click();
	findAll(cronEl, el => typeof el.getAttribute === 'function' && el.getAttribute('data-fss4-cc-nav') === '#main')[0].click();

	assert.deepEqual(visited.map(v => v.pageId), ['system-maintenance', 'protection', 'plan-overview']);
	assert.deepEqual(visited.map(v => v.canonicalHash), ['#system', '#protection', '#home']);
	assert.equal(visited[0].params.tab, 'schedule');
	assert.equal(visited[0].params.focus, 'core');
	assert.equal(visited[1].params.focus, 'ss_basic_status_mode');
	assert.equal(visited[2].params.open, 'tasks');

	/* Zero DBus mutations during entire navigation & rendering lifecycle */
	assert.equal(JSON.stringify(f.win.db_ss), dbSsBefore, 'zero db_ss writes');
	assert.equal(JSON.stringify(f.win.db_fss), dbFssBefore, 'zero db_fss writes');

	f.win.Fss4CronCorePage.unmount();
	f.ctrl.stop();
}

runStandaloneDomAndHistoryChecks();
runRealFss4NavChecks();
console.log('fss4_page_cron_core.js: ALL TESTS PASSED');
