#!/usr/bin/env node
/* ASP VM + strict no-innerHTML DOM + REAL Fss4Nav page tests for Issue #104 (#backup).
 * Verifies:
 * - Static ASP hygiene (UTF-8 BOM + LF, exact script order imports < backup < backup-ui < dns_servers,
 *   #fss4-backup-root / #fss4-backup-main with ZERO static inputs and NO data-fss4-hash,
 *   legacy 3.6.10 backup/restore/clear controls & functions intact, 760px CSS, release comment strip safety)
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly
 * - Empty DBus boots cleanly with 0 nodes, 0 writes, 0 unsolicited pre-DBus Fss4Drafts creation
 * - Strict no-innerHTML DOM across all 4 sections (export/package, preflight, conflicts, danger/clear)
 * - File upload, dual-upload replacement digest guard, async FileReader out-of-order guard, XSS literal safety,
 *   zero plaintext credentials/URLs/tokens in DOM
 * - Closure-safe per-wrap unwrapHistory(): stacked outer wrapper + out-of-order unmount() + re-init()
 *   WITHOUT resetting history.pushState fires syncRoute() EXACTLY 1x (never 2x)!
 * - Real fancyss/res/fss4-nav.js navigation (#backup, #main, #nodes, #profiles, #update) with valid allowedKeys
 *   and zero DBus/XHR writes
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

function b64Json(o) { return Buffer.from(JSON.stringify(o), 'utf8').toString('base64'); }

/* 1. Static ASP & Hygiene Checks */
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.equal(ASP.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-backup\.js"/g) || []).length, 1, 'Module must load fss4-backup.js exactly once');
assert.equal((ASP.match(/src="\/res\/fss4-backup-ui\.js"/g) || []).length, 1, 'Module must load fss4-backup-ui.js exactly once');

const impIdx = ASP.indexOf('src="/res/fss4-imports.js"');
const bakIdx = ASP.indexOf('src="/res/fss4-backup.js"');
const bakUiIdx = ASP.indexOf('src="/res/fss4-backup-ui.js"');
const dnsIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(impIdx > 0 && bakIdx > impIdx && bakUiIdx > bakIdx && bakUiIdx < dnsIdx,
	'exact script order must satisfy fss4-imports.js < fss4-backup.js < fss4-backup-ui.js < dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-backup-root"'), '#fss4-backup-root missing');
assert.ok(ASP.includes('id="fss4-backup-main"') && ASP.includes('data-fss4-backup-route="backup"'), '#fss4-backup-main mount missing');
assert.ok(!/id="fss4-backup-(?:root|main)"[^>]*data-fss4-hash/.test(ASP), 'backup mounts must NEVER carry data-fss4-hash');
assert.ok(ASP.includes('fss4_backup_ui_sync_from_dbus'), 'init/get_dbus_data hook fss4_backup_ui_sync_from_dbus missing');

const rootBlockMatch = ASP.match(/<div id="fss4-backup-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, '#fss4-backup-root block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'#fss4-backup-root must contain ZERO static <input>/<select>/<textarea> tags');

for (const legacyAnchor of [
	'id="ss_file"',
	'download_route_file(1)',
	'download_route_file(12)',
	'download_route_file(2)',
	'function upload_ss_backup(',
	'function restore_ss_conf(',
	'function remove_SS_node('
]) {
	assert.ok(ASP.includes(legacyAnchor), 'legacy 3.6.10 backup anchor must stay intact: ' + legacyAnchor);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?\.fss4-bk-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'backup CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing for backup mount');
assert.ok(cssMatch[1].includes('overflow-wrap:anywhere') && cssMatch[1].includes('word-break:break-word'), 'long text wrapping missing');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-backup-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, '#fss4-backup-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not use ASP server tags');
assert.ok(!/\b(let|const)\s+[A-Za-z_$]|=>|`|\bObject\.assign\b|\blocalStorage\b|\bsessionStorage\b/.test(bootSrc),
	'bootstrap must be pure ES5 without web storage');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|download_route_file|upload_ss_backup|restore_ss_conf|remove_SS_node)\s*\(/.test(bootSrc),
	'bootstrap must not invoke legacy write/backup functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns|anytls_server/.test(bootSrc),
	'bootstrap must avoid tokens stripped by build.sh Lite sed');
assert.ok(bootSrc.includes('sha256Hex('), 'dbusSignature must hash raw KV values via sha256Hex (never retain plaintext)');
new vm.Script(bootSrc, {filename: 'fss4-backup-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-backup-page-script.release.js'});

const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-imports.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-backup.js'));
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-backup.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-backup-ui.js'));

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
		this.files = [];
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

const DOM_SECRET_PW = 'BackupDomPass!8821';
const DOM_SECRET_URL = 'https://sub.dom.invalid/backup?token=DOM_TOK_4410';

function makeSampleBackupJson(pw) {
	return JSON.stringify({
		format: 'fancyss-backup',
		schema_version: 2,
		storage_schema: '2',
		created_at: '2026-12-27T00:00:00Z',
		plugin_version: '3.6.10',
		global: {
			ss_basic_mode: '7',
			ss_basic_dns_plan: '2',
			ss_basic_shunt_default_node: '2',
			ss_basic_subscription_url: DOM_SECRET_URL
		},
		acl: {ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: '02:00:00:00:00:01'},
		nodes: [
			{_id: '41', type: '8', name: 'N41', server: '2001:db8::41', port: '443', hy2_pass: pw, _identity: 'A:u41'},
			{_id: '2', type: '4', name: 'N2', server: 'n2.example.invalid', port: '443', password: pw, _identity: 'A:u2'},
			{_id: '8', type: '3', name: 'N8', server: 'n8.example.invalid', port: '443', password: pw, _identity: 'A:u8'}
		],
		node_order: ['41', '2', '8'],
		node_current: '2',
		node_failover_backup: '8',
		node_next_id: '42'
	});
}

function runStandaloneDomAndHistoryChecks() {
	const doc = new StrictFakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const bRoot = doc.register('fss4-backup-root');
	bRoot.style.display = 'none';
	const bMain = doc.register('fss4-backup-main');
	bMain.setAttribute('data-fss4-backup-route', 'backup');
	bMain.style.display = 'none';
	bRoot.appendChild(bMain);

	let legacyCalls = 0;
	const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
	const winListeners = {};
	const loc = {hash: '#backup?return=main'};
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
		PKG_TYPE: 'lite', PKG_ARCH: 'hnd_v8',
		db_ss: {}, db_fss: {},
		push_data: legacy, push_data_ws: legacy, dummy_script: legacy, save: legacy,
		download_route_file: legacy, upload_ss_backup: legacy, restore_ss_conf: legacy, remove_SS_node: legacy,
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
	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-backup-page-script.js'});

	/* 2a. Empty DBus boot: 0 nodes, 0 writes, 0 unsolicited Fss4Drafts creation */
	doc.emit('DOMContentLoaded');
	assert.equal(sandbox.__fss4UnifiedDraftUi, undefined, 'must NOT create unsolicited pre-DBus Fss4Drafts session');
	const vmEmpty = sandbox.Fss4BackupPage.getCenter().getViewModel();
	assert.equal(vmEmpty.savedNodeCount, 0);
	assert.equal(vmEmpty.accounting.writes, 0);
	assert.equal(vmEmpty.edition, 'lite');
	assert.equal(bRoot.style.display, 'block');

	/* All 4 sections present in strict no-innerHTML DOM */
	for (const sec of ['export', 'preflight', 'conflicts', 'danger']) {
		assert.equal(findAll(bMain, el => el.getAttribute('data-fss4-bk-section') === sec).length, 1, 'missing section ' + sec);
	}
	assert.ok(bMain.textContent.includes('不可用于配置恢复'), 'package archive warning visible');

	/* 2b. File upload with XSS filename + secret content: XSS rendered as literal textContent, zero secrets in DOM */
	const fileInp = findAll(bMain, el => el.getAttribute('data-fss4-bk-field') === 'backup_file')[0];
	assert.ok(fileInp);
	assert.notEqual(fileInp.getAttribute('id'), 'ss_file', 'dynamic file input ID must not collide with static ss_file');
	const xssName = '<img src=x onerror=alert(1)>_backup.sh';
	const sampleJson = makeSampleBackupJson(DOM_SECRET_PW);
	fileInp.files = [{name: xssName, size: sampleJson.length, content: sampleJson}];
	fileInp.dispatch('change');

	const domAfterUp = bMain.textContent;
	assert.ok(domAfterUp.includes('<img src=x onerror=alert(1)>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(bMain, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	assert.equal(domAfterUp.includes(DOM_SECRET_PW), false, 'DOM leaked backup password');
	assert.equal(domAfterUp.includes(DOM_SECRET_URL), false, 'DOM leaked backup subscription URL');
	assert.equal(domAfterUp.includes('DOM_TOK_4410'), false, 'DOM leaked backup URL token');
	assert.ok(domAfterUp.includes('格式：json'), 'content-based format detected json despite .sh suffix');

	/* Dirty state prevents fss4_backup_ui_sync_from_dbus() from wiping active preflight! */
	assert.equal(sandbox.fss4_backup_ui_sync_from_dbus(), false, 'syncFromDbus must preserve dirty upload preflight');

	/* 2c. File replacement digest guard & async FileReader out-of-order guard */
	const digest1 = sandbox.Fss4BackupPage.getCenter().getViewModel().upload.activeFileDigest;
	const pendingReaders = [];
	sandbox.FileReader = function() {
		this.result = '';
		this.onload = null;
		this.onerror = null;
		this.readAsText = (f) => { pendingReaders.push({reader: this, file: f}); };
	};
	/* Re-init with FileReader attached */
	sandbox.Fss4BackupPage.unmount();
	sandbox.Fss4BackupPage.init({recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536}});
	sandbox.Fss4BackupPage.show('#backup');

	const fInpA = findAll(bMain, el => el.getAttribute('data-fss4-bk-field') === 'backup_file')[0];
	fInpA.files = [{name: 'slow_A.json', size: sampleJson.length}];
	fInpA.dispatch('change');
	const fInpB = findAll(bMain, el => el.getAttribute('data-fss4-bk-field') === 'backup_file')[0];
	const sampleJsonB = makeSampleBackupJson('AnotherPass!7733');
	fInpB.files = [{name: 'fast_B.json', size: sampleJsonB.length}];
	fInpB.dispatch('change');
	assert.equal(pendingReaders.length, 2);

	/* File B finishes FIRST, stale File A resolves AFTER -> File A MUST be discarded! */
	pendingReaders[1].reader.result = sampleJsonB;
	pendingReaders[1].reader.onload();
	const activeAfterB = sandbox.Fss4BackupPage.getCenter().getViewModel().upload;
	assert.equal(activeAfterB.activeFilename, 'fast_B.json');
	assert.notEqual(activeAfterB.activeFileDigest, digest1);
	pendingReaders[0].reader.result = sampleJson;
	pendingReaders[0].reader.onload();
	assert.equal(sandbox.Fss4BackupPage.getCenter().getViewModel().upload.activeFilename, 'fast_B.json',
		'stale async FileReader onload must NOT overwrite newer file selection');

	/* 2d. Clear protection two-step flow -> staged draft -> cancel via DOM buttons */
	findAll(bMain, el => el.getAttribute('data-fss4-bk-action') === 'begin-clear-all')[0].click();
	const ackChk = findAll(bMain, el => el.getAttribute('data-fss4-bk-field') === 'clear_ack_scope')[0];
	assert.ok(ackChk, 'step 2 scope ack checkbox must render');
	ackChk.checked = true;
	findAll(bMain, el => el.getAttribute('data-fss4-bk-action') === 'confirm-clear-step2')[0].click();
	assert.equal(sandbox.Fss4BackupPage.getCenter().getViewModel().danger.phase, 'draft_staged');
	findAll(bMain, el => el.getAttribute('data-fss4-bk-action') === 'cancel-clear-draft')[0].click();
	assert.equal(sandbox.Fss4BackupPage.getCenter().getViewModel().danger.phase, 'idle');
	assert.equal(sandbox.Fss4BackupPage.getCenter().getViewModel().accounting.writes, 0);

	/* 2d2. Unapplied draft diff rendered in DOM (redacted incl. j1:<b64> & B64 ss_dnsmasq!) & default NO_SNAPSHOT shown on lossy legacy card */
	const domJ1Secret = 'DomSmartDnsTok#8891';
	const domDnsmasqSecret = 'DomDnsmasqPass#7742';
	sandbox.Fss4BackupPage.unmount();
	sandbox.Fss4BackupPage.init({
		kv: {
			fss_data_schema: '2', fss_node_order: '41,2', fss_node_current: '2',
			ss_basic_dns_plan: '1', ss_basic_password: DOM_SECRET_PW,
			fss_node_41: JSON.stringify({_id: '41', type: '8', _identity: 'A:u41', password: DOM_SECRET_PW}),
			fss_node_2: JSON.stringify({_id: '2', type: '4', _identity: 'A:u2', password: DOM_SECRET_PW})
		},
		unappliedDrafts: [
			{field: 'ss_basic_dns_plan', label: 'DNS 方案', after: '2', sensitive: false},
			{field: 'ss_basic_password', label: '密码', after: DOM_SECRET_PW, sensitive: true},
			{field: 'ss_basic_smrt_chn_dns', label: 'SmartDNS', after: 'j1:' + Buffer.from(JSON.stringify({api_key: domJ1Secret}), 'utf8').toString('base64'), sensitive: false},
			{field: 'ss_dnsmasq', label: 'Dnsmasq', after: Buffer.from('# password=' + domDnsmasqSecret + '\n', 'utf8').toString('base64'), sensitive: false}
		],
		recoveryPoint: {verified: false}
	});
	sandbox.Fss4BackupPage.show('#backup');
	const diffBox = findAll(bMain, el => el.getAttribute('data-fss4-bk-unapplied-diff') === '1')[0];
	assert.ok(diffBox, 'unapplied-draft diff box must render in DOM');
	assert.ok(diffBox.textContent.includes('ss_basic_dns_plan'), 'DOM diff shows field name');
	assert.equal(diffBox.textContent.includes(DOM_SECRET_PW), false, 'DOM diff must redact secret draft values');
	assert.equal(diffBox.textContent.includes(domJ1Secret), false, 'DOM diff must redact j1:<b64> draft secrets');
	assert.equal(diffBox.textContent.includes(Buffer.from(JSON.stringify({api_key: domJ1Secret}), 'utf8').toString('base64')), false, 'DOM diff must not leak raw j1 base64');
	assert.equal(diffBox.textContent.includes(domDnsmasqSecret), false, 'DOM diff must redact Base64 ss_dnsmasq draft secrets');
	assert.equal(diffBox.textContent.includes(Buffer.from('# password=' + domDnsmasqSecret + '\n', 'utf8').toString('base64')), false, 'DOM diff must not leak raw Base64 ss_dnsmasq');
	assert.ok(bMain.textContent.includes('NO_SNAPSHOT'), 'default NO_SNAPSHOT notice shown on lossy legacy export without snapshot');

	/* 2e. Stacked per-wrap unwrapHistory(): outer wrapper + out-of-order unmount() + re-init() fires syncRoute 1x! */
	const wrappedPush = sandbox.history.pushState;
	assert.notEqual(wrappedPush, origPush, 'history.pushState wrapped while mounted');
	let outerCalls = 0;
	const outerWrapper = function() {
		outerCalls += 1;
		return wrappedPush.apply(sandbox.history, arguments);
	};
	sandbox.history.pushState = outerWrapper;

	/* Out-of-order unmount BEFORE outerWrapper unmounts */
	assert.equal(sandbox.Fss4BackupPage.unmount(), true);
	assert.equal(sandbox.history.pushState, outerWrapper, 'unwrapHistory must NOT clobber stacked outer wrapper');
	const pushBefore = origPushCalls;
	sandbox.history.pushState({}, '', '#backup');
	assert.equal(outerCalls, 1);
	assert.equal(origPushCalls, pushBefore + 1, 'inner closed-over origPush executes cleanly');
	assert.equal(bRoot.style.display, 'none', 'unmounted syncRoute must NOT fire');

	/* Re-init() WITHOUT resetting sandbox.history.pushState = origPush -> syncRoute fires EXACTLY 1x (NOT 2x)! */
	sandbox.Fss4BackupPage.init({});
	const hRe = sandbox.Fss4BackupPage.getHandle();
	const origShow = hRe.show;
	let showCalls = 0;
	hRe.show = function() {
		showCalls += 1;
		return origShow.apply(this, arguments);
	};
	loc.hash = '#backup';
	sandbox.history.pushState({}, '', '#backup');
	assert.equal(outerCalls, 2);
	assert.equal(showCalls, 1, 'per-wrap token MUST ensure syncRoute fires exactly 1x, NOT 2x!');
	assert.equal(sandbox.Fss4BackupPage.unmount(), true);
	assert.equal(sandbox.history.pushState, outerWrapper);

	/* In-order unmount restores origPush & origReplace cleanly */
	sandbox.history.pushState = origPush;
	sandbox.history.replaceState = origReplace;
	sandbox.Fss4BackupPage.init({});
	assert.notEqual(sandbox.history.pushState, origPush);
	assert.equal(sandbox.Fss4BackupPage.unmount(), true);
	assert.equal(sandbox.history.pushState, origPush);
	assert.equal(sandbox.history.replaceState, origReplace);
	assert.equal((winListeners.hashchange || []).length, 0);
	assert.equal((winListeners.popstate || []).length, 0);
	assert.equal(legacyCalls, 0);
}

/* 3. REAL fancyss/res/fss4-nav.js Integration (#backup, #main, #nodes, #profiles, #update) */
function runRealFss4NavChecks() {
	const dbSs = {
		ss_basic_enable: '0',
		ss_basic_mode: '7',
		ss_basic_dns_plan: '1',
		ss_basic_password: DOM_SECRET_PW,
		ss_basic_subscription_url: DOM_SECRET_URL
	};
	const dbFss = {
		fss_data_schema: '2',
		fss_node_order: '2,8,41',
		fss_node_current: '2',
		fss_node_failover_backup: '8',
		fss_node_2: b64Json({_id: '2', name: 'N2', type: '4', server: 'n2.invalid', port: '443', password: DOM_SECRET_PW, _identity: 'A:u2'}),
		fss_node_8: b64Json({_id: '8', name: 'N8', type: '3', server: 'n8.invalid', port: '443', password: DOM_SECRET_PW, _identity: 'A:u8'}),
		fss_node_41: b64Json({_id: '41', name: 'N41', type: '8', server: '2001:db8::41', port: '443', hy2_pass: DOM_SECRET_PW, _identity: 'A:u41'})
	};
	const f = NavTest.buildFixture({edition: 'full', hash: '#backup?return=main', dbSs, dbFss, schema2: true});
	const dbSsBefore = JSON.stringify(f.win.db_ss);
	const dbFssBefore = JSON.stringify(f.win.db_fss);
	f.win.is_fss4_nav_enabled = () => true;
	const ctx = vm.createContext(f.win);
	for (const fname of ASP_FSS4_SCRIPTS) {
		if (fname === 'fss4-nav.js') continue;
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), ctx, {filename: fname});
	}
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-backup-page-script.js'});

	f.ctrl.start();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'system-maintenance');
	f.win.Fss4BackupPage.init({});
	f.win.fss4_backup_ui_sync_from_dbus();
	f.win.Fss4BackupPage.show('#backup');

	const backupRoute = NavMod.resolveRoute('#backup?return=main');
	assert.equal(backupRoute.pageId, 'system-maintenance');
	assert.equal(backupRoute.canonicalHash, '#system');
	assert.equal(backupRoute.params.tab, 'backup');

	const bkHost = f.doc.getElementById('fss4-backup-main');
	assert.ok(bkHost, '#fss4-backup-main exists');
	assert.equal(findAll(f.doc.getElementById('fss4-backup-root'), el => el.id === 'fss4-backup-main').length, 1, '#fss4-backup-main inside #fss4-backup-root');
	assert.equal(bkHost.textContent.includes(DOM_SECRET_PW), false);
	assert.equal(bkHost.textContent.includes(DOM_SECRET_URL), false);

	/* Verify real Fss4Nav navigation from #backup to #main, #nodes, #profiles, #update with valid allowedKeys */
	const recorded = [];
	const origNavHash = f.win.Fss4Nav.navigateHash;
	f.win.Fss4Nav.navigateHash = function(fullHash) {
		const res = NavMod.resolveRoute(fullHash);
		recorded.push({fullHash, pageId: res.pageId, params: res.params});
		return origNavHash ? origNavHash.apply(this, arguments) : f.ctrl.navigateHash(fullHash);
	};

	for (const [act, expectedPage, expectedCanonicalHash, expectedSourceKept] of [
		['nav-main', 'plan-overview', '#home', false],
		['nav-nodes', 'node-library', '#nodes', true],
		['nav-profiles', 'subscriptions', '#subscriptions', false],
		['nav-update', 'system-maintenance', '#system', false],
		['danger-nav-nodes', 'node-library', '#nodes', true],
		['danger-nav-profiles', 'subscriptions', '#subscriptions', false]
	]) {
		const btn = findAll(bkHost, el => el.getAttribute && el.getAttribute('data-fss4-bk-action') === act)[0];
		assert.ok(btn, 'missing nav button: ' + act);
		btn.click();
		const last = recorded[recorded.length - 1];
		assert.equal(last.pageId, expectedPage, 'nav button ' + act + ' must route to ' + expectedPage);
		assert.equal(NavMod.resolveRoute(last.fullHash).canonicalHash, expectedCanonicalHash);
		if (expectedSourceKept) assert.equal(last.params.source, 'backup');
	}
	assert.equal(recorded.length, 6);

	/* Zero DBus/XHR writes! */
	assert.equal(f.net.writeCalls().length, 0, 'zero write XHR calls');
	assert.equal(JSON.stringify(f.win.db_ss), dbSsBefore);
	assert.equal(JSON.stringify(f.win.db_fss), dbFssBefore);
	f.win.Fss4BackupPage.unmount();
	f.ctrl.stop();
}

runStandaloneDomAndHistoryChecks();
runRealFss4NavChecks();
console.log('ALL fss4_page_backup_ui tests passed.');
