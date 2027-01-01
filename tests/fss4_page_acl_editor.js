#!/usr/bin/env node
/* ASP VM + strict no-innerHTML DOM + REAL fancyss/res/fss4-nav.js page tests for Issue #100 (#acl).
 * Verifies:
 * - Static ASP wiring: UTF-8 BOM + LF, script order indexOf('fss4-acl.js') < indexOf('fss4-acl-editor.js') < indexOf('dns_servers.json.js'),
 *   #fss4-acl-editor-root + #fss4-acl-main (data-fss4-acl-route="acl", NEVER data-fss4-hash), ZERO static <input>/<select>/<textarea>,
 *   760px CSS, release-strip syntax safety, zero legacy write calls, ALL 3.6.10 legacy ACL functions intact
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly with zero errors
 * - Fresh install / empty DBus opens cleanly with ZERO auto-loaded demo fixtures
 * - REAL fancyss/res/fss4-nav.js hosting (#fss4-page-acl), #acl?field=...&focus=... deep-link focus,
 *   query-param serialization for Fss4Nav.navigateHash(fullHash), history.pushState/replaceState wrapping AND clean restoration on unmount()
 * - Input focus, caret (selectionStart/selectionEnd), and CJK IME composition preservation on input events
 * - LAN client picker (window.clientList), ip_mac -> ip warning + cancel/confirm, QUIC two prompts + cancel,
 *   UDP-off auto-reverting QUIC, Decision F 1 -> 0 TV delete previewing Phone 0 -> 7 (default cancel, 0 writes)
 * - Schema 1 (fss_data_schema==='1', ssconf_basic__identity_*) & Schema 2 Base64 hydration (never falling back to nodes[0])
 * - Live #90 Fss4Network sync notification + real Fss4Drafts preservation (zero unsolicited pre-DBus init)
 * - XSS literal textContent, full secret redaction, Fail-Closed DEPENDENCY_MISSING when Fss4Acl absent, zero DBus writes.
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
const TXN_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8');
const REFS_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'), 'utf8');
const EDITOR_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-acl-editor.js'), 'utf8');
const NavMod = require(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'));
const NavTest = require('./fss4_nav.js');

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/* 1. Static ASP & Hygiene Assertions */
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.equal(ASP.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-acl-editor\.js"/g) || []).length, 1, 'Module must load fss4-acl-editor.js exactly once');

const aclIdx = ASP.indexOf('src="/res/fss4-acl.js"');
const netIdx = ASP.indexOf('src="/res/fss4-network.js"');
const aclEdIdx = ASP.indexOf('src="/res/fss4-acl-editor.js"');
const dnsServersIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(aclIdx > 0 && netIdx > aclIdx && aclEdIdx > netIdx && aclEdIdx < dnsServersIdx,
	'load order must satisfy fss4-acl.js < fss4-network.js < fss4-acl-editor.js < dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-acl-editor-root"'), '#fss4-acl-editor-root missing');
assert.ok(ASP.includes('id="fss4-acl-main"') && ASP.includes('data-fss4-acl-route="acl"'), '#fss4-acl-main with data-fss4-acl-route="acl" missing');
assert.ok(!/id="fss4-acl-(?:editor-root|main)"[^>]*data-fss4-hash/.test(ASP), 'ACL editor containers must NEVER carry data-fss4-hash');
assert.ok(ASP.includes('fss4_acl_editor_sync_from_dbus'), 'init() / get_dbus_data() hook fss4_acl_editor_sync_from_dbus missing');

const rootBlockMatch = ASP.match(/<div id="fss4-acl-editor-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, '#fss4-acl-editor-root block not found');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'raw ASP #fss4-acl-editor-root must contain ZERO static <input>/<select>/<textarea> tags (#93 330/308 audit)');

/* ALL legacy 3.6.10 ACL functions must remain intact! */
for (const legacyFn of [
	'function get_acl_source_meta(',
	'function normalize_acl_default_raw_mode(',
	'function sync_acl_checkbox_state_by_mode(',
	'function handle_acl_quic_toggle(',
	'function refresh_acl_html(',
	'function pullLANIPList(',
	'function addTr(',
	'function delTr('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 ACL function must remain intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-acl-ed-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'ACL editor CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing');
assert.ok(cssMatch[1].includes('overflow-wrap') && cssMatch[1].includes('word-break'), 'long text wrapping missing');
assert.ok(!/fss4-acl-ed-[^{]*\{[^}]*width:\s*([89]\d\d|\d{4,})px/.test(cssMatch[1]), 'fixed width > 760px on ACL mount');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-acl-editor-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, '#fss4-acl-editor-page-script missing');
const bootSrc = scriptMatch[1];
const netScriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-network-page-script">([\s\S]*?)<\/script>/);
assert.ok(netScriptMatch, '#fss4-network-page-script missing');
const netBootSrc = netScriptMatch[1];

assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not contain ASP server tags');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|addTr|delTr|save)\s*\(/.test(bootSrc), 'bootstrap must not call legacy write functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns/.test(bootSrc), 'bootstrap must avoid Lite-stripped tokens');
/* Pure ES5 static check on #fss4-acl-editor-page-script */
const bootStripped = bootSrc
	.replace(/\/\*[\s\S]*?\*\//g, ' ')
	.replace(/\/\/[^\n]*/g, ' ')
	.replace(/'(?:\\.|[^'\\])*'/g, "''")
	.replace(/"(?:\\.|[^"\\])*"/g, '""');
assert.ok(!/\bconst\b/.test(bootStripped), 'ASP bootstrap ES5 violation: const');
assert.ok(!/\blet\b/.test(bootStripped), 'ASP bootstrap ES5 violation: let');
assert.ok(!/=>/.test(bootStripped), 'ASP bootstrap ES5 violation: =>');
assert.ok(!/`/.test(bootSrc), 'ASP bootstrap ES5 violation: backtick');
assert.ok(!/\bObject\.assign\b/.test(bootStripped), 'ASP bootstrap ES5 violation: Object.assign');
assert.ok(!/\.includes\b/.test(bootStripped), 'ASP bootstrap ES5 violation: .includes');
assert.ok(!/\bclass\s+[A-Za-z_]/.test(bootStripped), 'ASP bootstrap ES5 violation: class');
assert.ok(!/\.\.\./.test(bootStripped), 'ASP bootstrap ES5 violation: spread/rest');
new vm.Script(bootSrc, {filename: 'fss4-acl-editor-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-acl-editor-page-script.release.js'});

/* Extract EXACT ordered /res/fss4-*.js scripts from ASP! */
const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(
	ASP_FSS4_SCRIPTS.indexOf('fss4-acl.js') !== -1 &&
	ASP_FSS4_SCRIPTS.indexOf('fss4-acl.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-acl-editor.js'),
	'exact ASP script order must load fss4-acl.js before fss4-acl-editor.js'
);

/* 2. Strict Fake DOM (forbids .innerHTML reads/writes & supports focus/caret/IME!) */
class FakeElement {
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
		this.selectionStart = 0;
		this.selectionEnd = 0;
		this.focusCount = 0;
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
	dispatch(type) {
		for (const fn of (this._listeners[type] || []).slice()) fn({type, target: this});
	}
	focus() {
		this.ownerDocument.activeElement = this;
		this.focusCount += 1;
	}
	setSelectionRange(start, end) {
		this.selectionStart = start;
		this.selectionEnd = end;
	}
	click() {
		if (this.disabled) return;
		this.dispatch('click');
	}
}

class FakeDocument {
	constructor() {
		this.byId = Object.create(null);
		this.listeners = {};
		this.activeElement = null;
	}
	createElement(tag) { return new FakeElement(this, tag); }
	getElementById(id) { return this.byId[id] || null; }
	addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
	emit(type) { for (const fn of (this.listeners[type] || []).slice()) fn({type}); }
	register(id, tag = 'div') {
		const el = new FakeElement(this, tag);
		el.setAttribute('id', id);
		this.byId[id] = el;
		return el;
	}
}

function walk(el, fn) {
	fn(el);
	for (const c of el.childNodes.slice()) walk(c, fn);
}
function findAll(root, pred) {
	const out = [];
	walk(root, el => { if (pred(el)) out.push(el); });
	return out;
}
function findField(root, fieldName) {
	const list = findAll(root, el => el.getAttribute('data-fss4-acl-field') === fieldName);
	assert.ok(list.length > 0, 'field not found: ' + fieldName);
	return list[0];
}
function findAction(root, actionName, targetIndex = null) {
	const list = findAll(root, el => {
		if (el.getAttribute('data-fss4-acl-action') !== actionName) return false;
		if (targetIndex !== null && el.getAttribute('data-fss4-acl-target-index') !== String(targetIndex)) return false;
		return true;
	});
	assert.ok(list.length > 0, 'action not found: ' + actionName + (targetIndex !== null ? ' #' + targetIndex : ''));
	return list[0];
}

const SECRET_PW = 'S3cr3t-ACL-Pass!2026';
const SECRET_SUB = 'https://sub.invalid/acl-secret-token-7766';
const SECRET_HOST = 'SecretHostAlias!44';

function makePageSandbox({
	pkgType = 'full',
	hash = '',
	navEnabled = false,
	dbSs = null,
	dbFss = null,
	dbAcl = null,
	clientList = null,
	loadExactAspScripts = true,
	includeNetworkBoot = false
} = {}) {
	const doc = new FakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';

	if (includeNetworkBoot) {
		const nRoot = doc.register('fss4-network-root');
		nRoot.style.display = 'none';
		const nDev = doc.register('fss4-net-devices');
		nDev.setAttribute('data-fss4-net-route', 'devices');
		nDev.style.display = 'none';
		const nRtc = doc.register('fss4-net-rtc');
		nRtc.setAttribute('data-fss4-net-route', 'rtc');
		nRtc.style.display = 'none';
		nRoot.appendChild(nDev);
		nRoot.appendChild(nRtc);
	}

	const aRoot = doc.register('fss4-acl-editor-root');
	aRoot.style.display = 'none';
	const aMain = doc.register('fss4-acl-main');
	aMain.setAttribute('data-fss4-acl-route', 'acl');
	aMain.style.display = 'none';
	aRoot.appendChild(aMain);

	if (navEnabled) {
		const pAcl = doc.register('fss4-page-acl', 'section');
		const pAclCard = doc.createElement('div');
		pAclCard.className = 'fss4-page-card';
		pAcl.appendChild(pAclCard);
		if (includeNetworkBoot) {
			const pIng = doc.register('fss4-page-net-ingress', 'section');
			const pIngCard = doc.createElement('div');
			pIngCard.className = 'fss4-page-card';
			pIng.appendChild(pIngCard);
			const pRtc = doc.register('fss4-page-webrtc', 'section');
			const pRtcCard = doc.createElement('div');
			pRtcCard.className = 'fss4-page-card';
			pRtc.appendChild(pRtcCard);
		}
	}

	let legacyCalls = 0;
	const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
	const winListeners = {};
	const navCalls = [];
	const loc = {hash};
	const origPushState = function pushState(st, title, url) {
		if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
	};
	const origReplaceState = function replaceState(st, title, url) {
		if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
	};
	const hist = {pushState: origPushState, replaceState: origReplaceState};
	const sandbox = {
		console,
		document: doc,
		location: loc,
		history: hist,
		addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
		removeEventListener(type, fn) {
			const arr = winListeners[type];
			if (!arr) return;
			const idx = arr.indexOf(fn);
			if (idx !== -1) arr.splice(idx, 1);
		},
		emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
		PKG_TYPE: pkgType,
		PKG_ARCH: 'hnd_v8',
		db_ss: dbSs !== null ? dbSs : {},
		db_fss: dbFss !== null ? dbFss : {},
		db_acl: dbAcl !== null ? dbAcl : {},
		clientList: clientList !== null ? clientList : undefined,
		push_data: legacy, push_data_ws: legacy, dummy_script: legacy, save: legacy, addTr: legacy, delTr: legacy,
		fetch: legacy, XMLHttpRequest: function() { return {open: legacy, send: legacy}; },
		setTimeout, clearTimeout, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
	};
	sandbox.window = sandbox;
	sandbox.globalThis = sandbox;
	vm.createContext(sandbox);

	if (loadExactAspScripts) {
		for (const fname of ASP_FSS4_SCRIPTS) {
			vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), sandbox, {filename: fname});
		}
	} else {
		/* Negative Fail-Closed bundle omitting Fss4Acl */
		vm.runInContext(TXN_SRC, sandbox, {filename: 'fss4-txn.js'});
		vm.runInContext(REFS_SRC, sandbox, {filename: 'fss4-refs.js'});
		vm.runInContext(EDITOR_SRC, sandbox, {filename: 'fss4-acl-editor.js'});
	}

	if (navEnabled) {
		const realNav = sandbox.Fss4Nav || NavMod;
		sandbox.is_fss4_nav_enabled = () => true;
		sandbox.Fss4Nav = {
			isEnabled: () => true,
			resolveRoute: realNav.resolveRoute,
			navigateHash: (fullHash) => {
				const resolved = realNav.resolveRoute(fullHash);
				navCalls.push({hash: fullHash, resolved});
				sandbox.history.pushState({}, '', fullHash);
			},
		};
	}

	if (includeNetworkBoot) {
		vm.runInContext(netBootSrc, sandbox, {filename: 'fss4-network-page-script.js'});
	}
	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-acl-editor-page-script.js'});
	return {
		doc, sandbox, navCalls, origPushState, origReplaceState,
		getLegacyCalls: () => legacyCalls,
		dbSnap: () => JSON.stringify({db_ss: sandbox.db_ss, db_fss: sandbox.db_fss, db_acl: sandbox.db_acl}),
	};
}

function runChecks() {
	/* 1. Exact ASP <script> order boot + empty DBus opens cleanly with ZERO auto-loaded demo fixtures & zero unsolicited Fss4Drafts init */
	const pEmpty = makePageSandbox({pkgType: 'full', hash: '#acl', navEnabled: true, dbSs: {}, dbFss: {}, dbAcl: {}});
	assert.ok(pEmpty.sandbox.Fss4Acl, 'Fss4Acl booted');
	assert.ok(pEmpty.sandbox.Fss4Routes, 'Fss4Routes booted');
	assert.ok(pEmpty.sandbox.Fss4Drafts, 'Fss4Drafts booted');
	assert.ok(pEmpty.sandbox.Fss4Network, 'Fss4Network booted');
	assert.ok(pEmpty.sandbox.Fss4AclEditor, 'Fss4AclEditor booted');
	pEmpty.doc.emit('DOMContentLoaded');
	const emptyText = pEmpty.doc.getElementById('fss4-acl-main').textContent;
	for (const demoTok of ['TV客厅', 'HK-VLESS-02', '02:00:00:00:00:26']) {
		assert.ok(!emptyText.includes(demoTok), 'empty DBus must NOT auto-load demo fixture: ' + demoTok);
	}
	assert.equal(pEmpty.getLegacyCalls(), 0);

	/* 2. Real Fss4Nav hosting, Schema 2 Base64 + LAN clientList, deep-link focus, focus/caret/IME preservation,
	 *    QUIC two prompts, UDP-off auto-revert, ip_mac->ip warning, Decision F 1->0, #90 Fss4Network sync, #82 Fss4Drafts invariance,
	 *    XSS + secret redaction, and history.pushState/replaceState restoration on unmount()! */
	const p = makePageSandbox({
		pkgType: 'full',
		hash: '#acl?field=ss_acl_match_1&focus=ss_acl_row_1',
		navEnabled: true,
		includeNetworkBoot: true,
		dbSs: {
			ss_basic_mode: '7',
			ss_basic_proxy_ipv6: '1',
			ss_basic_dns_plan: '1',
			ss_basic_anytls_udp: '0',
			ss_basic_password: SECRET_PW,
			ss_basic_subscription_url: SECRET_SUB,
		},
		dbFss: {
			fss_data_schema: '2',
			fss_node_order: '2,6',
			fss_node_current: '2',
			fss_node_current_identity: 'u2',
			fss_node_2: b64Json({_id: '2', type: '4', name: 'VLESS-Active', password: SECRET_PW, _identity: 'u2', _profile_id: 'A'}),
			fss_node_6: b64Json({_id: '6', type: '6', name: 'Naive-Other', _identity: 'u6', _profile_id: 'A'}),
		},
		dbAcl: {
			ss_acl_default_mode: '0',
			ss_acl_default_mode_format: '2',
			ss_acl_default_ports: '80,443',
			ss_acl_default_udp: '0',
			ss_acl_default_quic: '1',
			ss_acl_match_1: 'ip_mac',
			ss_acl_ip_1: '192.0.2.26',
			ss_acl_mac_1: '02:00:00:00:00:26',
			ss_acl_name_1: `<img src=x onerror=alert(1)> TV ${SECRET_HOST}`,
			ss_acl_mode_1: '7',
			ss_acl_port_1: '80,443',
			ss_acl_udp_1: '0',
			ss_acl_quic_1: '1',
		},
		clientList: {
			'02:00:00:00:00:30': {ip: '192.0.2.30', mac: '02:00:00:00:00:30', nickName: `Console ${SECRET_HOST}`},
		},
	});
	const dbBefore = p.dbSnap();
	const syncEvents = [];
	const draftKv = {ss_basic_dns_plan: '1'};
	const realDraftSess = p.sandbox.Fss4Drafts.createDraftSession({
		baseRevision: 12, savedRevision: 12, loadedRevision: 12,
		kv: draftKv, savedKv: draftKv, loadedKv: draftKv,
	});
	realDraftSess.setFieldDraft('ss_basic_dns_plan', '2');
	const draftBefore = JSON.stringify(realDraftSess.buildWriteSet());

	p.doc.emit('DOMContentLoaded');
	p.sandbox.Fss4NetworkPage.init({recreate: true});
	p.sandbox.Fss4AclEditorPage.init({recreate: true, secrets: [SECRET_HOST], onNetworkSync: ev => syncEvents.push(ev)});
	p.sandbox.fss4_acl_editor_sync_from_dbus();

	const aclPage = p.doc.getElementById('fss4-page-acl');
	const aclMain = p.doc.getElementById('fss4-acl-main');
	assert.equal(p.sandbox.Fss4AclEditorPage.isNavHosted(), true);
	assert.equal(findAll(aclPage, el => el === aclMain).length, 1, '#fss4-acl-main mounted inside #fss4-page-acl');
	assert.equal(p.doc.getElementById('apply_button').style.display, 'block', 'Fss4Nav mode must NOT hide #apply_button');
	assert.equal(p.doc.getElementById('tablet_0').style.display, 'block', 'Fss4Nav mode must NOT hide #tablet_0');

	/* Deep-link #acl?field=ss_acl_match_1&focus=ss_acl_row_1 focused row 1 match badge without mutating values! */
	const focusedEls = findAll(aclMain, el => el.getAttribute('data-fss4-acl-focused') === '1');
	assert.equal(focusedEls.length, 1, 'deep-link must mark exactly one focused target');
	assert.equal(focusedEls[0].getAttribute('data-fss4-acl-field'), 'ss_acl_match_1');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getDraftDiff().dirty, false, 'deep-link must not mutate values');

	/* XSS literal textContent & secret redaction in DOM */
	assert.ok(aclMain.textContent.includes('<img src=x onerror=alert(1)>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(aclMain, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	for (const sec of [SECRET_PW, SECRET_SUB, SECRET_HOST]) {
		assert.ok(!aclMain.textContent.includes(sec), 'DOM leaked secret: ' + sec);
	}

	/* Input focus, caret & IME composition preservation on text input! */
	const ipInput = findField(aclMain, 'ss_acl_ip');
	ipInput.focus();
	ipInput.dispatch('compositionstart');
	ipInput.value = '192.0.2.8';
	ipInput.setSelectionRange(9, 9);
	ipInput.dispatch('input');
	assert.equal(p.doc.activeElement, ipInput, 'input event during IME composition MUST NOT destroy/blur active input');
	assert.equal(ipInput.selectionStart, 9, 'caret position preserved');
	ipInput.value = '192.0.2.88';
	ipInput.setSelectionRange(10, 10);
	ipInput.dispatch('compositionend');
	assert.equal(p.doc.activeElement, ipInput, 'compositionend MUST NOT blur active input');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().addForm.ip, '192.0.2.88');

	/* LAN client picker populates IP, MAC, and redacted alias! */
	const picker = findField(aclMain, 'lan_client_picker');
	picker.value = '0';
	picker.dispatch('change');
	assert.equal(findField(aclMain, 'ss_acl_ip').value, '192.0.2.30');
	assert.equal(findField(aclMain, 'ss_acl_mac').value, '02:00:00:00:00:30');
	assert.ok(findField(aclMain, 'ss_acl_name').value.includes('Console'));
	assert.ok(!findField(aclMain, 'ss_acl_name').value.includes(SECRET_HOST));

	/* Interactive ip_mac -> ip warning + cancel restores original fields! */
	findAction(aclMain, 'edit-row', 1).click();
	const editMatchSel = findField(aclMain, 'ss_acl_match_1');
	editMatchSel.value = 'ip';
	editMatchSel.dispatch('change');
	assert.ok(aclMain.textContent.includes('清空并解除 MAC 绑定'));
	findAction(aclMain, 'save-edit', 1).click();
	assert.ok(findAll(aclMain, el => el.getAttribute('data-fss4-acl-section') === 'mac-unbind-confirm').length === 1);
	findAction(aclMain, 'cancel-mac-unbind').click();
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.match, 'ip_mac');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.mac, '02:00:00:00:00:26');

	/* Interactive QUIC disable two prompts + Cancel zero-diff + udpOff checkbox unchecked & linked-fix badge + UDP-off auto-revert! */
	const rowQuic = findField(aclMain, 'ss_acl_quic_1');
	assert.equal(rowQuic.getAttribute('data-fss4-acl-control-key'), 'row:1:quic', 'row QUIC checkbox must carry control-key');
	assert.equal(findField(aclMain, 'ss_acl_udp_1').getAttribute('data-fss4-acl-control-key'), 'row:1:udp', 'row UDP checkbox must carry control-key');
	rowQuic.checked = false;
	rowQuic.dispatch('change');
	const qDialog1 = findAll(aclMain, el => el.getAttribute('data-fss4-acl-section') === 'quic-confirm')[0];
	assert.equal(qDialog1.getAttribute('data-fss4-acl-prompt-kind'), 'udpOff');
	findAction(aclMain, 'cancel-quic').click();
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.quic, '1');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getDraftDiff().dirty, false, 'Cancel QUIC in DOM must leave draft clean');

	/* Confirm udpOff QUIC disable -> checkbox stays unchecked (.checked===false) with linked-fix badge, then toggles back to checked! */
	const rowQuicOff = findField(aclMain, 'ss_acl_quic_1');
	rowQuicOff.checked = false;
	rowQuicOff.dispatch('change');
	findAction(aclMain, 'confirm-quic').click();
	const rowQuicAfterOff = findField(aclMain, 'ss_acl_quic_1');
	assert.equal(rowQuicAfterOff.checked, false, 'udpOff QUIC checkbox MUST reflect raw preference (false), NOT trap user');
	assert.ok(findAll(aclMain, el => el.getAttribute('data-fss4-acl-quic-effective') === 'blocked_linked_fix').length >= 1,
		'effective linked-fix badge must be visible alongside unchecked QUIC box');
	rowQuicAfterOff.checked = true;
	rowQuicAfterOff.dispatch('change');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.quic, '1', 'user can toggle QUIC back to blocked');

	const rowUdp = findField(aclMain, 'ss_acl_udp_1');
	rowUdp.checked = true;
	rowUdp.dispatch('change');
	const rowQuic2 = findField(aclMain, 'ss_acl_quic_1');
	rowQuic2.checked = false;
	rowQuic2.dispatch('change');
	const qDialog2 = findAll(aclMain, el => el.getAttribute('data-fss4-acl-section') === 'quic-confirm')[0];
	assert.equal(qDialog2.getAttribute('data-fss4-acl-prompt-kind'), 'udpOn');
	findAction(aclMain, 'confirm-quic').click();
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.quic, '0');

	const rowUdpOff = findField(aclMain, 'ss_acl_udp_1');
	rowUdpOff.checked = false;
	rowUdpOff.dispatch('change');
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows[0].raw.quic, '1', 'disabling UDP auto-reverts QUIC to blocked');
	assert.ok(aclMain.textContent.includes('自动恢复“屏蔽 QUIC”'));

	/* Decision F 1 -> 0 delete preview in DOM: deleting TV previews Phone 0 -> 7, Cancel keeps TV, Confirm deletes & syncs #90! */
	findAction(aclMain, 'delete-row', 1).click();
	const sDialog = findAll(aclMain, el => el.getAttribute('data-fss4-acl-section') === 'scope-confirm')[0];
	assert.ok(sDialog && (sDialog.textContent.includes('0 → 7') || sDialog.textContent.includes('不通过代理（0） → xray分流模式（7）')));
	findAction(aclMain, 'cancel-scope').click();
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows.length, 1, 'Cancel keeps TV');

	findAction(aclMain, 'delete-row', 1).click();
	findAction(aclMain, 'confirm-scope').click();
	assert.equal(p.sandbox.Fss4AclEditorPage.getEditor().getViewModel().rows.length, 0, 'Confirm deletes TV in draft');
	assert.ok(syncEvents.length > 0 && syncEvents[syncEvents.length - 1].effectiveDeviceCount === 0, '#90 sync callback received updated count');
	/* Real #90 Fss4NetworkPage received the live sync without DBus mutation! */
	assert.equal(p.sandbox.Fss4NetworkPage.getCenter().getViewModel('devices').devices.filter(d => d.kind === 'row').length, 0);

	/* Verify #90 is NOT poisoned after #100 resetDraft + DBus reload (Cluster 8)! */
	p.sandbox.Fss4AclEditorPage.getEditor().resetDraft();
	p.sandbox.db_acl = {
		ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443',
		ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: '02:00:00:00:00:51', ss_acl_name_1: 'ReloadedA', ss_acl_mode_1: '7', ss_acl_port_1: '80,443',
		ss_acl_match_2: 'mac', ss_acl_ip_2: '', ss_acl_mac_2: '02:00:00:00:00:52', ss_acl_name_2: 'ReloadedB', ss_acl_mode_2: '2', ss_acl_port_2: '80,443',
	};
	p.sandbox.fss4_network_sync_from_dbus();
	p.sandbox.fss4_acl_editor_sync_from_dbus();
	assert.equal(p.sandbox.Fss4NetworkPage.getCenter().getViewModel('devices').devices.filter(d => d.kind === 'row').length, 2,
		'#90 MUST see newly reloaded win.db_acl rows after #100 sync (zero sticky poisoning)');
	/* Restore p.sandbox.db_acl before dbSnap check below */
	p.sandbox.db_acl = JSON.parse(dbBefore).db_acl;
	p.sandbox.fss4_network_sync_from_dbus();
	p.sandbox.fss4_acl_editor_sync_from_dbus();

	// Interleave independent #90 WebRTC and #100 ACL drafts in both orders.
	const network = () => p.sandbox.Fss4NetworkPage.getCenter();
	const aclEditor = () => p.sandbox.Fss4AclEditorPage.getEditor();
	const countRows = () => network().getViewModel('devices').devices.filter(d => d.kind === 'row').length;
	const deleteLast = () => {
		findAction(aclMain, 'delete-row', 1).click();
		findAction(aclMain, 'confirm-scope').click();
	};
	const rtcDraft = () => network().setDraftWebrtc({enabled: true, action: 'block'});
	rtcDraft();
	const rtcDiff = JSON.stringify(network().getDraftDiff());
	deleteLast();
	assert.equal(countRows(), 0);
	assert.equal(JSON.stringify(network().getDraftDiff()), rtcDiff);
	network().resetDraft();
	assert.equal(countRows(), 0, 'resetting WebRTC must preserve ACL preview');
	p.sandbox.fss4_network_sync_from_dbus();
	assert.equal(countRows(), 0, 'network remount still uses the current ACL preview');
	aclEditor().resetDraft();
	assert.equal(countRows(), 1);
	deleteLast();
	rtcDraft();
	aclEditor().resetDraft();
	assert.equal(countRows(), 1, 'ACL reset removes override even with unsaved WebRTC settings');
	assert.equal(JSON.stringify(network().getDraftDiff()), rtcDiff);
	network().resetDraft();
	p.sandbox.fss4_network_sync_from_dbus();
	p.sandbox.fss4_acl_editor_sync_from_dbus();
	assert.equal(countRows(), 1);
	assert.equal(network().getDraftDiff().dirty, false);
	assert.equal(aclEditor().getDraftDiff().dirty, false);
	assert.equal(p.dbSnap(), dbBefore);

	/* Clicking #devices & #diag buttons serialize query params cleanly for Fss4Nav.navigateHash(fullHash)! */
	findAction(aclMain, 'goto-devices').click();
	const devCall = p.navCalls[p.navCalls.length - 1];
	assert.equal(devCall.hash, '#devices?source=acl');
	assert.equal(devCall.resolved.pageId, 'device-access');
	assert.equal(devCall.resolved.params.source, 'acl');

	findAction(aclMain, 'goto-diag-default').click();
	const diagCall = p.navCalls[p.navCalls.length - 1];
	assert.ok(diagCall.hash.startsWith('#diag?') && diagCall.hash.includes('device=default') && diagCall.hash.includes('family=4') && diagCall.hash.includes('source=acl'));
	assert.equal(diagCall.resolved.pageId, 'diag-path');

	/* Verify zero DBus writes & real Fss4Drafts session untouched! */
	assert.equal(p.dbSnap(), dbBefore, 'zero DBus mutations allowed');
	assert.equal(JSON.stringify(realDraftSess.buildWriteSet()), draftBefore, 'unrelated Fss4Drafts untouched');
	assert.equal(p.getLegacyCalls(), 0);

	/* Verify unmount() cleans DOM AND removes #100's history wrapper without clobbering #90! */
	const aclWrappedPush = p.sandbox.history.pushState;
	const aclWrappedReplace = p.sandbox.history.replaceState;
	assert.notEqual(aclWrappedPush, p.origPushState, 'pushState wrapped while mounted');
	assert.equal(p.sandbox.Fss4AclEditorPage.unmount(), true);
	assert.notEqual(p.sandbox.history.pushState, aclWrappedPush, 'unmount() MUST remove #100 pushState wrapper');
	assert.notEqual(p.sandbox.history.replaceState, aclWrappedReplace, 'unmount() MUST remove #100 replaceState wrapper');
	assert.equal(aclMain.childNodes.length, 0);

	/* 3. Schema 1 hydration (fss_data_schema==='1' precedence + canonical ssconf_basic__identity_*, never nodes[0]) */
	const pS1 = makePageSandbox({
		pkgType: 'full',
		hash: '#acl',
		navEnabled: true,
		dbSs: {
			fss_data_schema: '1',
			ss_basic_mode: '7',
			ssconf_basic_node: '2',
			fss_node_current_identity: 'u_s1_naive',
			ssconf_basic_type_1: '4',
			ssconf_basic_name_1: 'FirstVless',
			ssconf_basic__identity_1: 'u_s1_vless',
			ssconf_basic_type_2: '6',
			ssconf_basic_name_2: 'ActiveNaive',
			ssconf_basic__identity_2: 'u_s1_naive',
		},
		dbFss: {},
		dbAcl: {},
	});
	pS1.doc.emit('DOMContentLoaded');
	pS1.sandbox.fss4_acl_editor_sync_from_dbus();
	const vmS1 = pS1.sandbox.Fss4AclEditorPage.getEditor().getViewModel();
	assert.equal(vmS1.schema, 1);
	assert.equal(vmS1.capabilities.udp, false);
	assert.equal(vmS1.capabilities.systemNode.identity, 'u_s1_naive');
	assert.equal(pS1.getLegacyCalls(), 0);
	assert.notEqual(pS1.sandbox.history.pushState, pS1.origPushState, 'pushState wrapped on mount');
	pS1.sandbox.Fss4AclEditorPage.unmount();
	assert.equal(pS1.sandbox.history.pushState, pS1.origPushState, 'unmount() MUST restore exact original history.pushState');
	assert.equal(pS1.sandbox.history.replaceState, pS1.origReplaceState, 'unmount() MUST restore exact original history.replaceState');

	/* 4. Negative Fail-Closed test: omitting Fss4Acl renders DEPENDENCY_MISSING in DOM */
	const pMiss = makePageSandbox({pkgType: 'full', hash: '#acl', navEnabled: true, loadExactAspScripts: false});
	pMiss.doc.emit('DOMContentLoaded');
	pMiss.sandbox.fss4_acl_editor_sync_from_dbus();
	const missEl = pMiss.doc.getElementById('fss4-acl-main');
	assert.ok(missEl.textContent.includes('DEPENDENCY_MISSING'), 'missing Fss4Acl must render DEPENDENCY_MISSING banner');
	assert.ok(missEl.textContent.includes('unknown'), 'missing Fss4Acl must report evidence unknown');
	assert.equal(pMiss.getLegacyCalls(), 0);
	pMiss.sandbox.Fss4AclEditorPage.unmount();

	/* 5. REAL fancyss/res/fss4-nav.js controller integration via NavTest.buildFixture! */
	const realNavFix = NavTest.buildFixture({
		edition: 'full',
		hash: '#acl?field=ss_acl_match_1&focus=ss_acl_row_1',
		dbSs: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_dns_plan: '1'},
		dbFss: {
			fss_data_schema: '2',
			fss_node_current: '2',
			fss_node_order: '2',
			fss_node_2: b64Json({_id: '2', type: '4', name: 'RealNav-VLESS', _identity: 'u2'}),
		},
		schema2: true,
	});
	realNavFix.win.db_acl = {
		ss_acl_default_mode: '0',
		ss_acl_default_mode_format: '2',
		ss_acl_default_ports: '80,443',
		ss_acl_match_1: 'mac',
		ss_acl_ip_1: '',
		ss_acl_mac_1: '02:00:00:00:00:26',
		ss_acl_name_1: 'RealNavTV',
		ss_acl_mode_1: '7',
		ss_acl_port_1: '80,443',
	};
	realNavFix.win.is_fss4_nav_enabled = () => true;
	const origRealPush = realNavFix.win.history.pushState;
	const origRealReplace = realNavFix.win.history.replaceState;
	const realCtx = vm.createContext(realNavFix.win);
	for (const fname of ['fss4-txn.js', 'fss4-refs.js', 'fss4-acl.js', 'fss4-routes.js', 'fss4-acl-editor.js']) {
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), realCtx, {filename: fname});
	}
	vm.runInContext(bootSrc, realCtx, {filename: 'fss4-acl-editor-page-script.js'});
	realNavFix.ctrl.start();
	assert.equal(realNavFix.ctrl.getDiagnostics().activePageId, 'device-access', 'real Fss4Nav started on #acl resolves to canonical device-access');
	realNavFix.win.Fss4AclEditorPage.init({});
	realNavFix.win.Fss4AclEditorPage.show('#acl');
	const realAclCanonicalPage = realNavFix.doc.getElementById('fss4-page-device-access');
	const realAclMain = realNavFix.doc.getElementById('fss4-acl-main');
	assert.ok(realAclCanonicalPage, 'canonical #fss4-page-device-access container exists');
	assert.equal(realNavFix.doc.getElementById('fss4-page-acl'), null, 'retired #fss4-page-acl container absent');
	assert.ok(realAclMain, '#fss4-acl-main exists');
	assert.ok(realAclMain.textContent.includes('RealNavTV'), 'Fss4AclEditorPage hydrated db_acl row');
	const aclLegacyResolved = NavMod.resolveRoute('#acl?field=ss_acl_match_1&focus=ss_acl_row_1');
	assert.equal(aclLegacyResolved.pageId, 'device-access');
	assert.equal(aclLegacyResolved.canonicalHash, '#devices');
	assert.equal(aclLegacyResolved.params.field, 'ss_acl_match_1');
	/* Navigate via real Fss4Nav pushState and return via goBack() — all resolve to canonical device-access */
	realNavFix.ctrl.navigateHash('#devices?source=acl');
	assert.equal(realNavFix.ctrl.getDiagnostics().activePageId, 'device-access');
	realNavFix.ctrl.goBack();
	assert.equal(realNavFix.ctrl.getDiagnostics().activePageId, 'device-access');
	assert.equal(realNavFix.net.writeCalls().length, 0, 'zero legacy write XHR calls under real Fss4Nav');
	realNavFix.win.Fss4AclEditorPage.unmount();
	assert.equal(realNavFix.win.history.pushState, origRealPush, 'real Fss4Nav history.pushState restored on unmount');
	assert.equal(realNavFix.win.history.replaceState, origRealReplace, 'real Fss4Nav history.replaceState restored on unmount');
	realNavFix.ctrl.stop();

	/* 6. Round-1 Review DOM Checks: S108-14 defPortSel, ePortSel game/bypass forcing, mode reasons,
	 *    Array+MAC window.clientList, focus preservation after deep-link, and init({recreate:true}) unmount cleanup! */
	const merlinArr = [];
	merlinArr[0] = '02:00:00:00:00:66';
	merlinArr['02:00:00:00:00:66'] = {ip: '192.0.2.66', mac: '02:00:00:00:00:66', nickName: 'MerlinArrayBox'};
	const p6 = makePageSandbox({
		pkgType: 'full',
		hash: '#acl?field=ss_acl_match_1&focus=ss_acl_row_1',
		navEnabled: true,
		dbSs: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
		dbFss: {
			fss_data_schema: '2', fss_node_order: '6', fss_node_current: '6',
			fss_node_6: b64Json({_id: '6', type: '6', name: 'Naive-Restricted', _identity: 'u6'}),
		},
		dbAcl: {
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '1', ss_acl_default_ports: '443', ss_acl_default_udp: '1', ss_acl_default_quic: '1',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: '02:00:00:00:00:26', ss_acl_name_1: 'GameBox', ss_acl_mode_1: '3', ss_acl_port_1: '80,443',
		},
		clientList: merlinArr,
	});
	p6.doc.emit('DOMContentLoaded');
	p6.sandbox.fss4_acl_editor_sync_from_dbus();
	const m6 = p6.doc.getElementById('fss4-acl-main');
	/* S108-14: defPortSel displays effective legacy ports 22,80,443,8080,8443 (NOT stale hidden 443!) */
	assert.equal(findField(m6, 'ss_acl_default_ports').value, '22,80,443,8080,8443', 'S108-14 defPortSel must display effective legacy ports');
	/* Real Asuswrt-Merlin Array+MAC clientList populated LAN picker */
	const p6Picker = findField(m6, 'lan_client_picker');
	assert.ok(p6Picker.textContent.includes('MerlinArrayBox'), 'Array+MAC clientList must populate LAN picker');
	/* Unsupported mode reasons rendered visibly in Add form (Naive locks game mode 3 & xray shunt 7!) */
	const addModeReasonEl = findAll(m6, el => el.getAttribute('data-fss4-acl-mode-reasons') === 'add')[0];
	assert.ok(addModeReasonEl && addModeReasonEl.textContent.includes('NaïveProxy'), 'Add form must display unsupported mode reasons');
	/* Row edit form: ePortSel disabled & value==='all' in game mode (3) and disabled in bypass (0), plus visible Edit mode reasons & （受限）! */
	findAction(m6, 'edit-row', 1).click();
	const ePortGame = findField(m6, 'ss_acl_port_1');
	assert.equal(ePortGame.disabled, true, 'ePortSel must be disabled in game mode 3');
	assert.equal(ePortGame.value, 'all', 'ePortSel must display all in game mode 3');
	const editModeReasonEl = findAll(m6, el => el.getAttribute('data-fss4-acl-mode-reasons') === 'edit-1')[0];
	assert.ok(editModeReasonEl && editModeReasonEl.textContent.includes('NaïveProxy'), 'Edit form must display unsupported mode reasons');
	const eModeSel = findField(m6, 'ss_acl_mode_1');
	assert.ok(eModeSel.textContent.includes('（受限）'), 'Edit mode select must consistently annotate restricted modes');
	eModeSel.value = '0';
	eModeSel.dispatch('change');
	assert.equal(findField(m6, 'ss_acl_port_1').disabled, true, 'ePortSel must be disabled in bypass mode 0');
	findAction(m6, 'cancel-edit', 1).click();

	/* Focus preservation on subsequent re-render after initial deep-link focus was already applied once! */
	const addNameEl = findField(m6, 'ss_acl_name');
	addNameEl.focus();
	const addModeEl = findField(m6, 'ss_acl_mode');
	addModeEl.focus();
	addModeEl.value = '2';
	addModeEl.dispatch('change');
	assert.equal(p6.doc.activeElement.getAttribute('data-fss4-acl-control-key'), 'add:mode',
		're-render after initial deep-link must restore prevFocus (add:mode), NOT jump back to deep-link target');

	/* init({recreate:true}) unmounts previous handle cleanly (no stale listener leak!) */
	const hBefore = p6.sandbox.Fss4AclEditorPage.getHandle();
	let unmountSpyCount = 0;
	const origUnmount = hBefore.unmount;
	hBefore.unmount = function() { unmountSpyCount++; return origUnmount.apply(this, arguments); };
	p6.sandbox.Fss4AclEditorPage.init({recreate: true});
	assert.equal(unmountSpyCount, 1, 'init({recreate:true}) MUST call previous handle unmount() before overwriting state.routes');
	const hAfter = p6.sandbox.Fss4AclEditorPage.getHandle();
	assert.notEqual(hBefore, hAfter);
	p6.sandbox.Fss4AclEditorPage.unmount();

	/* 7. Round-2 DOM Checks: mainMode === 6 Add form defaults to mode '0' matching narrowed select,
	 *    and opening Edit on a legacy row omitting udp/quic displays true inherited eUdpChk / eQuicChk state! */
	const p7 = makePageSandbox({
		pkgType: 'full',
		hash: '#acl',
		navEnabled: true,
		dbSs: {ss_basic_mode: '6', ss_basic_udpall: '1', ss_basic_block_quic: '0'},
		dbFss: {
			fss_data_schema: '2', fss_node_order: '2', fss_node_current: '2',
			fss_node_2: b64Json({_id: '2', type: '4', name: 'VLESS-R2', _identity: 'u2'}),
		},
		dbAcl: {
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: '02:00:00:00:00:26',
			ss_acl_name_1: 'LegacyInheritRow', ss_acl_mode_1: '7', ss_acl_port_1: '80,443',
		},
	});
	p7.doc.emit('DOMContentLoaded');
	p7.sandbox.fss4_acl_editor_sync_from_dbus();
	const m7 = p7.doc.getElementById('fss4-acl-main');
	assert.equal(findField(m7, 'ss_acl_mode').value, '0', 'mainMode=6 DOM Add select must default to 0');
	findAction(m7, 'edit-row', 1).click();
	assert.equal(findField(m7, 'ss_acl_udp_1').checked, true, 'Edit form eUdpChk must reflect inherited ss_basic_udpall=1');
	assert.equal(findField(m7, 'ss_acl_quic_1').checked, false, 'Edit form eQuicChk must reflect inherited ss_basic_block_quic=0');
	p7.sandbox.Fss4AclEditorPage.unmount();
}

runChecks();
console.log('tests/fss4_page_acl_editor.js: all checks passed');
