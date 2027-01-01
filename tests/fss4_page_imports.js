#!/usr/bin/env node
/* ASP VM + strict no-innerHTML DOM + REAL Fss4Nav page tests for Issue #99 (#imports).
 * Verifies:
 * - Static ASP hygiene (UTF-8 BOM + LF, exact script order subscribe < imports < dns_servers,
 *   #fss4-imports-root / #fss4-imp-main with ZERO static inputs and NO data-fss4-hash,
 *   legacy 3.6.10 import/ssLinks functions intact, 760px CSS, release comment strip safety)
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly
 * - Empty DBus boots cleanly with 0 nodes, 0 profiles, 0 writes, 0 unsolicited pre-DBus Fss4Drafts creation
 * - Strict no-innerHTML DOM: 3 source tabs switching preserving inputs, file picker + drag-and-drop +
 *   same-file re-selection, XSS literal textContent, zero plaintext passwords/tokens/URLs in DOM/storage/logs
 * - Closure-safe guarded unwrapHistory(): stacked outer wrapper after out-of-order unmount() still succeeds
 *   without throwing and without firing unmounted syncRoute()!
 * - Real fancyss/res/fss4-nav.js navigation (#imports, #nodes, #profiles, #logs, #welcome) with valid allowedKeys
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
assert.equal((ASP.match(/src="\/res\/fss4-imports\.js"/g) || []).length, 1, 'Module must load fss4-imports.js exactly once');

const subIdx = ASP.indexOf('src="/res/fss4-subscribe.js"');
const impIdx = ASP.indexOf('src="/res/fss4-imports.js"');
const dnsIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(subIdx > 0 && impIdx > subIdx && impIdx < dnsIdx,
	'exact script order must satisfy fss4-subscribe.js < fss4-imports.js < dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-imports-root"'), '#fss4-imports-root missing');
assert.ok(ASP.includes('id="fss4-imp-main"') && ASP.includes('data-fss4-imp-route="imports"'), '#fss4-imp-main mount missing');
assert.ok(!/id="fss4-imp(?:orts-root|-main)"[^>]*data-fss4-hash/.test(ASP), 'imports mounts must NEVER carry data-fss4-hash');
assert.ok(ASP.includes('fss4_imports_sync_from_dbus'), 'init/get_dbus_data hook fss4_imports_sync_from_dbus missing');

const rootBlockMatch = ASP.match(/<div id="fss4-imports-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, '#fss4-imports-root block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'#fss4-imports-root must contain ZERO static <input>/<select>/<textarea> tags (#93 330/308 audit)');

for (const legacyFn of [
	'function submit_subscription_uri_from_manager(',
	'function submit_subscription_yaml_from_manager(',
	'function submit_sslinks_login(',
	'function start_sslinks_auto_subscribe(',
	'function show_sslinks_login_form('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must stay intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?\.fss4-imp-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'imports CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing for imports mount');
assert.ok(cssMatch[1].includes('overflow-wrap:anywhere') && cssMatch[1].includes('word-break:break-word'), 'long text wrapping missing');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-imports-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, '#fss4-imports-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not use ASP server tags');
assert.ok(!/\b(let|const)\s+[A-Za-z_$]|=>|`|\bObject\.assign\b|\blocalStorage\b|\bsessionStorage\b/.test(bootSrc),
	'bootstrap must be pure ES5 without web storage');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|submit_subscription_uri_from_manager|submit_subscription_yaml_from_manager|submit_sslinks_login|start_sslinks_auto_subscribe)\s*\(/.test(bootSrc),
	'bootstrap must not invoke legacy write functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns|anytls_server/.test(bootSrc),
	'bootstrap must avoid tokens stripped by build.sh Lite sed');
new vm.Script(bootSrc, {filename: 'fss4-imports-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-imports-page-script.release.js'});

const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-subscribe.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-imports.js'));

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

const SECRET_PW = 'DomTestSecretPass!77';
const SECRET_TOK = 'Bearer DOM_SECRET_TOK_999';
const SECRET_SUB = 'https://sub.dom.invalid/api?token=DOM_SUB_SECRET_888';

function runStandaloneDomAndHistoryChecks() {
	const doc = new StrictFakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const iRoot = doc.register('fss4-imports-root');
	iRoot.style.display = 'none';
	const iMain = doc.register('fss4-imp-main');
	iMain.setAttribute('data-fss4-imp-route', 'imports');
	iMain.style.display = 'none';
	iRoot.appendChild(iMain);

	let legacyCalls = 0;
	const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
	const winListeners = {};
	const loc = {hash: '#imports?return=welcome'};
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
	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-imports-page-script.js'});

	/* 2a. Empty DBus boot: 0 nodes, 0 writes, 0 unsolicited Fss4Drafts creation */
	doc.emit('DOMContentLoaded');
	assert.equal(sandbox.__fss4UnifiedDraftUi, undefined, 'must NOT create unsolicited pre-DBus Fss4Drafts session');
	const vmEmpty = sandbox.Fss4ImportsPage.getCenter().getViewModel();
	assert.equal(vmEmpty.savedNodeCount, 0);
	assert.equal(vmEmpty.accounting.writes, 0);
	assert.equal(vmEmpty.edition, 'lite');
	assert.equal(iRoot.style.display, 'block');

	/* 2b. URI tab XSS literal safety + secret redaction + IME focus safety */
	const uriTa = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'submgr_uri_input')[0];
	assert.ok(uriTa);
	uriTa.focus();
	uriTa.value = 'trojan://' + encodeURIComponent(SECRET_PW) + '@t.example.com:443#%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E\nanytls://AnySec99@a.example.com:443#Any-Lite';
	uriTa.dispatch('compositionstart');
	uriTa.dispatch('input', {isComposing: true});
	assert.equal(doc.activeElement, uriTa);
	uriTa.dispatch('compositionend');
	uriTa.dispatch('input', {isComposing: false});
	findAll(iMain, el => el.getAttribute('data-fss4-imp-action') === 'parse-uri')[0].click();

	const uriDomText = iMain.textContent;
	assert.ok(uriDomText.includes('<img src=x onerror=alert(1)>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(iMain, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	assert.equal(uriDomText.includes(SECRET_PW), false, 'Trojan secret must NOT appear in DOM');
	assert.equal(uriDomText.includes('AnySec99'), false, 'AnyTLS secret must NOT appear in DOM');
	assert.ok(uriDomText.includes('Full 专属协议'), 'Lite version limitation shown');

	/* 2c. File tab: picker + drag-and-drop unified pipeline + same-file re-selection */
	findAll(iMain, el => el.getAttribute('data-fss4-imp-tab') === 'file')[0].click();
	const fileInp = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'submgr_yaml_file')[0];
	assert.ok(fileInp);
	const sampleYaml = "proxies:\n  - {name: YamlPick, type: trojan, server: yp.example.com, port: 443, password: '" + SECRET_PW + "'}\n";
	fileInp.files = [{name: 'sub.yaml', size: sampleYaml.length, content: sampleYaml}];
	fileInp.dispatch('change');
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.via, 'picker');
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.selectionSeq, 1);

	/* Re-select exact same file via picker */
	const fileInp2 = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'submgr_yaml_file')[0];
	fileInp2.files = [{name: 'sub.yaml', size: sampleYaml.length, content: sampleYaml}];
	fileInp2.dispatch('change');
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.selectionSeq, 2);

	/* Drag-and-drop onto dropzone */
	const dropZone = findAll(iMain, el => el.getAttribute('data-fss4-imp-dropzone') === '1')[0];
	assert.ok(dropZone);
	const dropTxt = 'hy2://HyDropSec!1@hd.example.com:443?mport=443,20000-20010#Drop-HY2\n';
	dropZone.dispatch('drop', {dataTransfer: {files: [{name: 'drop.txt', size: dropTxt.length, content: dropTxt}]}});
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.via, 'drop');
	assert.equal(iMain.textContent.includes(SECRET_PW), false);
	assert.equal(iMain.textContent.includes('HyDropSec!1'), false);

	/* 2d. ssLinks tab: password NEVER echoed in DOM, login/sync split, expiredAt formatted, isDirty blocks syncFromDbus wipe */
	findAll(iMain, el => el.getAttribute('data-fss4-imp-tab') === 'sslinks')[0].click();
	const emInp = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'sslinks_login_email')[0];
	const pwInp = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'sslinks_login_password')[0];
	const preChk = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'sslinks_prelogin_confirm')[0];
	emInp.value = 'user@example.com';
	emInp.dispatch('input', {isComposing: false});
	pwInp.value = SECRET_PW;
	pwInp.dispatch('input', {isComposing: false});
	preChk.checked = true;
	preChk.dispatch('change');
	/* After re-render triggered by checkbox change, password DOM input MUST remain blank (never echoed)! */
	const pwInpAfter = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'sslinks_login_password')[0];
	assert.equal(pwInpAfter.value, '', 'password input value must NEVER echo secret back on re-render');
	assert.equal(iMain.textContent.includes(SECRET_PW), false);

	/* Simulate login + sync failure via center and inspect DOM */
	const center = sandbox.Fss4ImportsPage.getCenter();
	const loginReq = center.submitSsLinksLogin({deferSettlement: true});
	center.settleSsLinksLogin(loginReq.requestToken, {
		ok: true, email: 'user@example.com', auth_data: SECRET_TOK, plan_name: 'Pro',
		expired_at: 1800000000, transfer_used: 100, transfer_enable: 10000,
		subscribe_url: SECRET_SUB
	}, {incomingSpec: {status: 'failed', reason: 'sync failed'}});
	const sslDom = iMain.textContent;
	assert.ok(sslDom.includes('logged_in') && sslDom.includes('sync_failed'), 'both login & sync states shown distinctly');
	assert.ok(sslDom.includes('有效期至：'), 'formatted expiredAt shown visibly in account summary');
	assert.equal(findAll(iMain, el => el.getAttribute('data-fss4-imp-action') === 'sslinks-retry-sync').length, 1);
	for (const sec of [SECRET_PW, SECRET_TOK, 'DOM_SECRET_TOK_999', SECRET_SUB, 'DOM_SUB_SECRET_888']) {
		assert.equal(sslDom.includes(sec), false, 'ssLinks DOM leaked secret: ' + sec);
	}
	/* Cluster 8: fss4_imports_sync_from_dbus() must NOT recreate/wipe split login_ok+sync_failed state! */
	assert.equal(sandbox.fss4_imports_sync_from_dbus(), false, 'syncFromDbus must preserve active ssLinks split retry state');
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().sslinks.syncState, 'sync_failed');

	/* Cluster 9 & 10: Async FileReader out-of-order guard + returnToFix focus + skipped triggers "仅导入有效项" */
	const pendingReaders = [];
	sandbox.FileReader = function() {
		this.result = '';
		this.onload = null;
		this.onerror = null;
		this.readAsText = (f) => { pendingReaders.push({reader: this, file: f}); };
	};
	findAll(iMain, el => el.getAttribute('data-fss4-imp-tab') === 'file')[0].click();
	const asyncInp = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'submgr_yaml_file')[0];
	asyncInp.files = [{name: 'slow_A.txt', size: 50}];
	asyncInp.dispatch('change');
	const asyncInp2 = findAll(iMain, el => el.getAttribute('data-fss4-imp-field') === 'submgr_yaml_file')[0];
	asyncInp2.files = [{name: 'fast_B.txt', size: 52}];
	asyncInp2.dispatch('change');
	assert.equal(pendingReaders.length, 2);
	/* File B finishes FIRST, then stale File A resolves AFTER File B -> File A MUST be discarded! */
	pendingReaders[1].reader.result = 'trojan://FastBSecret!2@fastb.example.com:443#Fast-B\nss://aes-256-gcm:ShSec@st.example.com:443?plugin=shadow-tls#Skipped-ST\n';
	pendingReaders[1].reader.onload();
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.fileName, 'fast_B.txt');
	const confBtnSkip = findAll(iMain, el => el.getAttribute('data-fss4-imp-action') === 'confirm-import')[0];
	assert.ok(confBtnSkip.textContent.includes('仅导入有效项'), 'skipped row must trigger 仅导入有效项 button label');
	pendingReaders[0].reader.result = 'trojan://SlowASecret!1@slowa.example.com:443#Slow-A\n';
	pendingReaders[0].reader.onload();
	assert.equal(sandbox.Fss4ImportsPage.getCenter().getViewModel().file.fileName, 'fast_B.txt',
		'stale async FileReader onload for File A must NOT overwrite File B');

	/* returnToFix focuses active input cleanly */
	findAll(iMain, el => el.getAttribute('data-fss4-imp-tab') === 'uri')[0].click();
	doc.activeElement = null;
	findAll(iMain, el => el.getAttribute('data-fss4-imp-action') === 'return-to-fix')[0].click();
	assert.equal(doc.activeElement && doc.activeElement.getAttribute('data-fss4-imp-field'), 'submgr_uri_input',
		'returnToFix must focus submgr_uri_input');

	/* 2e. Dynamic DOM IDs never collide with static ASP IDs & unique across mounts */
	const staticIds = new Set(['submgr_uri_input', 'submgr_yaml_file', 'sslinks_login_email', 'sslinks_login_password']);
	for (const el of findAll(iMain, e => Boolean(e.getAttribute('id')))) {
		assert.ok(!staticIds.has(el.getAttribute('id')), 'dynamic ID collided with static ASP ID: ' + el.getAttribute('id'));
	}

	/* 2f. Cluster 1: Stacked outer wrapper + out-of-order unmount() + re-init() WITHOUT resetting history.pushState -> syncRoute fires EXACTLY 1x (not 2x)! */
	const importsWrappedPush = sandbox.history.pushState;
	assert.notEqual(importsWrappedPush, origPush, 'history.pushState wrapped while mounted');
	let outerPushCalls = 0;
	const outerWrapper = function() {
		outerPushCalls += 1;
		return importsWrappedPush.apply(sandbox.history, arguments);
	};
	sandbox.history.pushState = outerWrapper;

	/* Unmount Fss4ImportsPage BEFORE outerWrapper unmounts! */
	assert.equal(sandbox.Fss4ImportsPage.unmount(), true);
	/* Must NOT clobber outerWrapper! */
	assert.equal(sandbox.history.pushState, outerWrapper, 'unwrapHistory must NOT overwrite stacked outer wrapper');
	/* Calling outerWrapper now invokes the inner closed-over origPush cleanly WITHOUT TypeError and WITHOUT re-showing unmounted page! */
	const pushBefore = origPushCalls;
	sandbox.history.pushState({}, '', '#imports');
	assert.equal(outerPushCalls, 1);
	assert.equal(origPushCalls, pushBefore + 1, 'local closure origPush must still execute cleanly');
	assert.equal(iRoot.style.display, 'none', 'unmounted syncRoute must NOT fire');

	/* Re-init() WITHOUT resetting sandbox.history.pushState = origPush! Old wrap1 stays in chain behind outerWrapper,
	 * new wrap2 wraps outerWrapper. Calling pushState MUST fire syncRoute/render EXACTLY 1x (not 2x)! */
	sandbox.Fss4ImportsPage.init({});
	const hReinit = sandbox.Fss4ImportsPage.getHandle();
	const origReinitShow = hReinit.show;
	let reinitShowCalls = 0;
	hReinit.show = function() {
		reinitShowCalls += 1;
		return origReinitShow.apply(this, arguments);
	};
	loc.hash = '#imports';
	sandbox.history.pushState({}, '', '#imports');
	assert.equal(outerPushCalls, 2, 'outerWrapper still in chain and executed');
	assert.equal(reinitShowCalls, 1, 'per-wrap token MUST ensure syncRoute fires exactly 1x, NOT 2x!');
	assert.equal(sandbox.Fss4ImportsPage.unmount(), true);
	assert.equal(sandbox.history.pushState, outerWrapper, 'second unmount restores back to outerWrapper');

	/* Now test normal in-order unmount restores origPush directly */
	sandbox.history.pushState = origPush;
	sandbox.history.replaceState = origReplace;
	sandbox.Fss4ImportsPage.init({});
	assert.notEqual(sandbox.history.pushState, origPush);
	assert.equal(sandbox.Fss4ImportsPage.unmount(), true);
	assert.equal(sandbox.history.pushState, origPush, 'in-order unmount restores origPush');
	assert.equal(sandbox.history.replaceState, origReplace, 'in-order unmount restores origReplace');
	assert.equal((winListeners.hashchange || []).length, 0);
	assert.equal((winListeners.popstate || []).length, 0);
	assert.equal(legacyCalls, 0);
}

/* 3. REAL fancyss/res/fss4-nav.js Integration (#imports, #nodes, #profiles, #logs, #welcome) */
function runRealFss4NavChecks() {
	const dbSs = {
		ss_basic_enable: '0',
		ss_basic_mode: '7'
	};
	const dbFss = {
		fss_data_schema: '2',
		fss_node_1: b64Json({_id: '1', name: 'Existing-1', type: '4', server: 'e1.example.com', port: '443', xray_uuid: '11111111-2222-3333-4444-555555555555'})
	};
	const f = NavTest.buildFixture({edition: 'full', hash: '#imports?return=nodes&source=uri', dbSs, dbFss, schema2: true});
	const dbSsBefore = JSON.stringify(f.win.db_ss);
	const dbFssBefore = JSON.stringify(f.win.db_fss);
	f.win.is_fss4_nav_enabled = () => true;
	const ctx = vm.createContext(f.win);
	for (const fname of ASP_FSS4_SCRIPTS) {
		if (fname === 'fss4-nav.js') continue;
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), ctx, {filename: fname});
	}
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-imports-page-script.js'});

	f.ctrl.start();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'subscriptions');
	f.win.Fss4ImportsPage.init({});
	f.win.fss4_imports_sync_from_dbus();
	f.win.Fss4ImportsPage.show('#imports');

	const importsRoute = NavMod.resolveRoute('#imports');
	assert.equal(importsRoute.pageId, 'subscriptions');
	assert.equal(importsRoute.canonicalHash, '#subscriptions');
	assert.equal(importsRoute.params.open, 'import');

	const impHost = f.doc.getElementById('fss4-imp-main');
	assert.ok(impHost, '#fss4-imp-main exists');
	assert.equal(findAll(f.doc.getElementById('fss4-imports-root'), el => el.id === 'fss4-imp-main').length, 1, '#fss4-imp-main inside #fss4-imports-root');

	/* Test real Fss4Nav navigation to #nodes, #profiles, #logs, #welcome with valid allowedKeys */
	const recorded = [];
	const origNavHash = f.win.Fss4Nav.navigateHash;
	f.win.Fss4Nav.navigateHash = function(fullHash) {
		const res = NavMod.resolveRoute(fullHash);
		recorded.push({fullHash, pageId: res.pageId, params: res.params});
		return origNavHash ? origNavHash.apply(this, arguments) : f.ctrl.navigateHash(fullHash);
	};

	for (const [act, expectedPage, expectedCanonicalHash, expectedSourceKept] of [
		['nav-nodes', 'node-library', '#nodes', true],
		['nav-profiles', 'subscriptions', '#subscriptions', false],
		['nav-logs', 'history-logs', '#logs', true],
		['nav-welcome', 'plan-overview', '#home', false]
	]) {
		const btn = findAll(impHost, el => el.getAttribute && el.getAttribute('data-fss4-imp-action') === act)[0];
		assert.ok(btn, 'missing nav button: ' + act);
		btn.click();
		const last = recorded[recorded.length - 1];
		assert.equal(last.pageId, expectedPage, 'nav button ' + act + ' must route to ' + expectedPage);
		assert.equal(NavMod.resolveRoute(last.fullHash).canonicalHash, expectedCanonicalHash);
		if (expectedSourceKept) assert.equal(last.params.source, 'imports');
	}

	/* Zero DBus/XHR writes! */
	assert.equal(f.net.writeCalls().length, 0, 'zero write XHR calls');
	assert.equal(JSON.stringify(f.win.db_ss), dbSsBefore);
	assert.equal(JSON.stringify(f.win.db_fss), dbFssBefore);
	f.win.Fss4ImportsPage.unmount();
	f.ctrl.stop();
}

runStandaloneDomAndHistoryChecks();
runRealFss4NavChecks();
console.log('ALL fss4_page_imports tests passed.');
