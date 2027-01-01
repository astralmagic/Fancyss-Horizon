#!/usr/bin/env node
/* ASP VM + strict no-innerHTML DOM + REAL Fss4Nav page tests for Issue #98 (#profiles & #defaults).
 * Verifies:
 * - Static ASP wiring (UTF-8 BOM + LF, exact script order transport < subscribe < dns_servers,
 *   #fss4-subscribe-root / #fss4-sub-profiles / #fss4-sub-defaults with ZERO static inputs and NO data-fss4-hash,
 *   all legacy 3.6.10 subscription functions intact, 760px CSS, release comment strip safety)
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly
 * - Fresh install / empty DBus opens cleanly with ZERO auto-loaded demo fixtures, ZERO downloads,
 *   ZERO writes, and ZERO unsolicited pre-DBus Fss4Drafts session creation
 * - REAL fancyss/res/fss4-nav.js navigation, history.pushState/replaceState wrapping + restoration on unmount(),
 *   and query param serialization onto targetHash for Fss4Nav.navigateHash(fullHash)
 * - Schema 2 Base64 UTF-8 JSON & canonical Schema 1 (ssconf_basic__identity_*, fss_data_schema='1' precedence) hydration
 * - Input focus/caret/IME preservation on input events, XSS literal textContent, full secret/URL redaction,
 *   unique DOM IDs across mounts, and zero legacy DBus/XHR writes.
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

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/* 1. Static ASP & Hygiene Assertions */
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.equal(ASP.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-subscribe\.js"/g) || []).length, 1, 'Module must load fss4-subscribe.js exactly once');

const tIdx = ASP.indexOf('src="/res/fss4-transport.js"');
const nIdx = ASP.indexOf('src="/res/fss4-network.js"');
const sIdx = ASP.indexOf('src="/res/fss4-subscribe.js"');
const dnsIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(tIdx > 0 && nIdx > tIdx && sIdx > nIdx && sIdx < dnsIdx,
	'exact script order must satisfy fss4-transport.js < fss4-network.js < fss4-subscribe.js < dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-subscribe-root"'), '#fss4-subscribe-root missing');
assert.ok(ASP.includes('id="fss4-sub-profiles"') && ASP.includes('data-fss4-sub-route="profiles"'), '#fss4-sub-profiles mount missing');
assert.ok(ASP.includes('id="fss4-sub-defaults"') && ASP.includes('data-fss4-sub-route="defaults"'), '#fss4-sub-defaults mount missing');
assert.ok(!/id="fss4-sub-(?:root|profiles|defaults)"[^>]*data-fss4-hash/.test(ASP), 'subscribe mounts must NEVER carry data-fss4-hash');
assert.ok(ASP.includes('fss4_subscribe_sync_from_dbus'), 'init/get_dbus_data hook fss4_subscribe_sync_from_dbus missing');

const rootBlockMatch = ASP.match(/<div id="fss4-subscribe-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, '#fss4-subscribe-root block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'#fss4-subscribe-root must contain ZERO static <input>/<select>/<textarea> tags (#93 330/308 audit)');

for (const legacyFn of [
	'function open_subscription_manager(',
	'function open_subscription_profile_editor(',
	'function get_subscription_profile_editor_payload(',
	'function sync_subscription_profiles(',
	'function get_online_nodes(',
	'function open_subscription_log_layer('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 subscription function must stay intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-sub-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'subscribe CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing for subscribe mount');
assert.ok(cssMatch[1].includes('overflow-wrap:anywhere') && cssMatch[1].includes('word-break:break-word'), 'long text wrapping missing');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-subscribe-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, '#fss4-subscribe-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not use ASP server tags');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|save_online_nodes|call_subscription_profile_api|sync_subscription_profiles|get_online_nodes)\s*\(/.test(bootSrc),
	'bootstrap must not invoke legacy write/sync functions');
assert.ok(!/naiveproxy|proto-anytls|fancyss-full|fancyss-dns/.test(bootSrc),
	'bootstrap must avoid tokens stripped by build.sh Lite sed');
new vm.Script(bootSrc, {filename: 'fss4-subscribe-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-subscribe-page-script.release.js'});

const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-transport.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-subscribe.js'),
	'ASP script order places fss4-subscribe.js after fss4-transport.js');

/* 2. Strict No-innerHTML Fake DOM + Focus/Caret/IME Support */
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
		const ev = Object.assign({type, target: this}, extra || {});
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

const SECRET_URL = 'https://admin:SecretPass!88@sub.secret.invalid/api/v1?token=SUPERSECRET99';
const SECRET_LINK = 'https://legacy.secret.invalid/download?token=LEGACYTOK77';
const SECRET_PW = 'NodeHy2Secret!66';

function runStandaloneStrictDomAndFocusChecks() {
	const doc = new StrictFakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const sRoot = doc.register('fss4-subscribe-root');
	sRoot.style.display = 'none';
	const sProf = doc.register('fss4-sub-profiles');
	sProf.setAttribute('data-fss4-sub-route', 'profiles');
	sProf.style.display = 'none';
	const sDef = doc.register('fss4-sub-defaults');
	sDef.setAttribute('data-fss4-sub-route', 'defaults');
	sDef.style.display = 'none';
	sRoot.appendChild(sProf);
	sRoot.appendChild(sDef);

	let legacyCalls = 0;
	const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
	const winListeners = {};
	const loc = {hash: ''};
	const origPush = function(st, title, url) { if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#')); };
	const origReplace = function(st, title, url) { if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#')); };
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
		push_data: legacy, push_data_ws: legacy, dummy_script: legacy, save: legacy,
		fetch: legacy, XMLHttpRequest: function() { return {open: legacy, send: legacy}; },
		setTimeout, clearTimeout, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
		encodeURIComponent, decodeURIComponent
	};
	sandbox.window = sandbox;
	sandbox.globalThis = sandbox;
	vm.createContext(sandbox);

	/* Load EVERY /res/fss4-*.js script in EXACT ASP declaration order! */
	for (const fname of ASP_FSS4_SCRIPTS) {
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), sandbox, {filename: fname});
	}
	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-subscribe-page-script.js'});

	/* 2a. Fresh install / empty DBus: ZERO auto-loaded demo fixtures, ZERO downloads, ZERO unsolicited Fss4Drafts init! */
	doc.emit('DOMContentLoaded');
	assert.equal(sandbox.__fss4UnifiedDraftUi, undefined, 'must NOT create unsolicited pre-DBus Fss4Drafts session');
	const freshVm = sandbox.Fss4SubscribePage.getCenter().getViewModel('profiles');
	assert.equal(freshVm.profiles.length, 0, 'empty DBus must open with 0 profiles (no demo fixtures)');
	assert.equal(freshVm.accounting.downloads, 0);
	assert.equal(freshVm.accounting.writes, 0);
	assert.ok(!sProf.textContent.includes('主力订阅'), 'must not auto-load demo fixture');

	/* 2b. Hydrate Schema 2 Base64 UTF-8 JSON + live shunt rules refs + XSS + secrets */
	sandbox.db_ss = {
		ss_basic_mode: '7',
		ss_basic_online_links_proxy: '1',
		ss_basic_sub_node_log: '1',
		ss_basic_sub_keep_info_node: '1',
		ss_basic_hy2_up_speed: '50',
		ss_basic_exclude: '旧版默认排除',
		ss_adv_sub: '0',
		ss_basic_shunt_rules: b64Json([{id: 'netflix', enabled: 1, target_node_id: '2', target_node_identity: 'u2'}]),
		ss_online_links: Buffer.from(SECRET_LINK, 'utf8').toString('base64'),
		ss_subprof_ids: 'pA',
		ss_subprof_pA: b64Json({
			id: 'pA',
			name: '主力 <img src=x onerror=alert(1)>',
			url: SECRET_URL,
			enabled: true,
			schedule: {enabled: true, type: '4', interval_unit: '2', interval_value: '24', minute: '10'}
		})
	};
	sandbox.db_fss = {
		fss_data_schema: '2',
		fss_node_current: '2',
		fss_node_order: '2',
		fss_node_2: b64Json({_id: '2', name: '东京HY2', type: '8', _identity: 'u2', _profile_id: 'pA', hy2_pass: SECRET_PW})
	};
	const dbSsBefore = JSON.stringify(sandbox.db_ss);
	const dbFssBefore = JSON.stringify(sandbox.db_fss);
	sandbox.fss4_subscribe_sync_from_dbus();
	sandbox.Fss4SubscribePage.show('#profiles');

	/* Cluster 3: Live DBus refs hydrated automatically without explicit opts.refs */
	const livePageRefs = sandbox.Fss4SubscribePage.getCenter().getRefs();
	assert.ok(livePageRefs.some(r => r.owner === 'netflix' && r.uid === 'pA:u2'), 'live DBus ss_basic_shunt_rules must hydrate refs');

	const profText = sProf.textContent;
	assert.ok(profText.includes('<img src=x onerror=alert(1)>'), 'XSS rendered strictly as literal textContent');
	assert.equal(findAll(sProf, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	assert.ok(profText.includes('历史有效 23'), 'legacy 24-hour interval warning rendered in DOM');
	for (const sec of [SECRET_URL, 'SecretPass!88', 'SUPERSECRET99', SECRET_LINK, 'LEGACYTOK77', SECRET_PW]) {
		assert.ok(!profText.includes(sec), '#profiles DOM leaked secret: ' + sec);
	}

	/* 2c. Focus / Caret / IME preservation + URL input preservation across re-render + explicit inherit option + external focus guard! */
	const editBtn = findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'edit-profile')[0];
	editBtn.click();
	const modeSel = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_subscribe_mode')[0];
	assert.ok(modeSel && modeSel.value === 'inherit', 'inheritable select must expose and preserve explicit inherit choice');
	const nameInp = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_name')[0];
	assert.ok(nameInp);
	nameInp.focus();
	nameInp.value = '新别名-测试';
	nameInp.setSelectionRange(3, 3);
	nameInp.dispatch('compositionstart');
	nameInp.dispatch('input', {isComposing: true});
	assert.equal(doc.activeElement, nameInp, 'input during IME composition must NOT rebuild/blur input');
	nameInp.dispatch('compositionend');
	assert.equal(doc.activeElement, nameInp, 'compositionend must keep exact DOM node & focus');
	nameInp.value = '新别名-完成';
	nameInp.dispatch('input', {isComposing: false});
	assert.equal(doc.activeElement, nameInp, 'normal input event must preserve exact DOM node & caret without tearing down');

	/* Cluster 6: User-typed submgr_profile_url survives re-render triggered by another select change! */
	const urlInp = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_url')[0];
	assert.ok(urlInp && urlInp.value === '', 'raw saved secret URL must NOT be echoed into input value');
	urlInp.value = 'https://typed-draft.example.invalid/sub';
	urlInp.dispatch('input', {isComposing: false});
	const dlSel = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_download_policy')[0];
	dlSel.value = 'proxy';
	dlSel.dispatch('change');
	const urlInpAfter = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_url')[0];
	assert.equal(urlInpAfter.value, 'https://typed-draft.example.invalid/sub', 'user-typed URL must survive re-render');
	/* Clear URL back to blank (keep existing) & disable 24h schedule -> preview + confirm error banner on CONFLICT! */
	urlInpAfter.value = '';
	urlInpAfter.dispatch('input', {isComposing: false});
	const schChk = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_schedule_enabled')[0];
	schChk.checked = false;
	schChk.dispatch('change');
	const prevSaveBtn = findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'preview-save-profile')[0];
	prevSaveBtn.click();
	sandbox.Fss4SubscribePage.getCenter().simulateExternalRevisionBump(99, 'bg');
	const confirmBtn = findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'confirm-preview')[0];
	confirmBtn.click();
	const errBanner = findAll(sProf, el => el.getAttribute('data-fss4-sub-notice') === 'action-error')[0];
	assert.ok(errBanner, 'failed confirm-preview must display visible action-error banner in UI');
	assert.equal(errBanner.getAttribute('data-fss4-sub-error-code'), 'CONFLICT');

	/* External focus outside #fss4-sub-profiles must NOT be stolen on render()! */
	const extInp = doc.register('external-unrelated-input', 'input');
	extInp.setAttribute('data-fss4-sub-focus-key', 'submgr_profile_name');
	extInp.focus();
	sandbox.Fss4SubscribePage.getHandle('profiles').render();
	assert.equal(doc.activeElement, extInp, 'render() must NEVER steal focus from elements outside mount container');

	/* Focus/caret restoration still works when activeElement IS inside #fss4-sub-profiles! */
	const nameInpNow = findAll(sProf, el => el.getAttribute('data-fss4-sub-field') === 'submgr_profile_name')[0];
	nameInpNow.focus();
	nameInpNow.setSelectionRange(2, 2);
	sandbox.Fss4SubscribePage.getHandle('profiles').render();
	assert.equal(doc.activeElement.getAttribute('data-fss4-sub-field'), 'submgr_profile_name');
	assert.equal(doc.activeElement.selectionStart, 2);

	/* Cluster 4: Brand-new profile editor also offers save-and-sync button! */
	findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'cancel-editor')[0].click();
	findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'add-profile')[0].click();
	assert.equal(findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'preview-save-and-sync').length, 1,
		'new profile editor must also expose save-and-sync preview button');
	findAll(sProf, el => el.getAttribute('data-fss4-sub-action') === 'cancel-editor')[0].click();

	/* 2d. Switch to #defaults, check hidden advanced branch preservation, typed ss_online_links survival & redaction */
	sandbox.Fss4SubscribePage.show('#defaults');
	const defText = sDef.textContent;
	assert.ok(defText.includes('仅旧来源生效'));
	assert.ok(!defText.includes('LEGACYTOK77') && !defText.includes('SUPERSECRET99'));
	const advBranch = findAll(sDef, el => el.getAttribute('data-fss4-sub-branch') === 'advanced')[0];
	assert.equal(advBranch.style.display, 'none', 'advanced Hy2 branch hidden when ss_adv_sub=0');
	assert.equal(sandbox.Fss4SubscribePage.getCenter().getViewModel('defaults').defaults.valuesDisplay.ss_basic_hy2_up_speed, '50', 'hidden Hy2 value preserved');
	const linksTa = findAll(sDef, el => el.getAttribute('data-fss4-sub-field') === 'ss_online_links')[0];
	linksTa.value = 'https://new-legacy.example.invalid/list';
	linksTa.dispatch('input', {isComposing: false});
	const advChk = findAll(sDef, el => el.getAttribute('data-fss4-sub-field') === 'ss_adv_sub')[0];
	advChk.checked = true;
	advChk.dispatch('change');
	const linksTaAfter = findAll(sDef, el => el.getAttribute('data-fss4-sub-field') === 'ss_online_links')[0];
	assert.equal(linksTaAfter.value, 'https://new-legacy.example.invalid/list', 'typed ss_online_links must survive re-render');

	/* 2e. Dynamic DOM IDs never collide with static ASP IDs & unique across mounts */
	const staticIds = new Set(['ss_online_links', 'ssr_subscribe_mode', 'submgr_profile_name', 'submgr_profile_url']);
	for (const el of findAll(sDef, e => Boolean(e.getAttribute('id')))) {
		assert.ok(!staticIds.has(el.getAttribute('id')), 'dynamic ID collided with static ASP ID: ' + el.getAttribute('id'));
	}
	const m1 = doc.createElement('div'), m2 = doc.createElement('div');
	const h1 = sandbox.Fss4Subscribe.mountSubscribe(m1, {document: doc, center: sandbox.Fss4SubscribePage.getCenter(), route: 'defaults'});
	const h2 = sandbox.Fss4Subscribe.mountSubscribe(m2, {document: doc, center: sandbox.Fss4SubscribePage.getCenter(), route: 'defaults'});
	const ids1 = findAll(m1, e => Boolean(e.getAttribute('id'))).map(e => e.getAttribute('id'));
	const ids2 = findAll(m2, e => Boolean(e.getAttribute('id'))).map(e => e.getAttribute('id'));
	for (const id1 of ids1) assert.ok(!ids2.includes(id1), 'duplicate ID across mounts: ' + id1);
	h1.unmount();
	h2.unmount();

	/* 2f. Unmount restores win.history.pushState/replaceState, and re-init after unmount cleanly re-binds hashchange/popstate! */
	assert.notEqual(sandbox.history.pushState, origPush, 'history.pushState wrapped while mounted');
	assert.equal(sandbox.Fss4SubscribePage.unmount(), true);
	assert.equal(sandbox.history.pushState, origPush, 'unmount() MUST restore original win.history.pushState');
	assert.equal(sandbox.history.replaceState, origReplace, 'unmount() MUST restore original win.history.replaceState');
	assert.equal((winListeners.hashchange || []).length, 0, 'unmount() must unbind hashchange');
	assert.equal((winListeners.popstate || []).length, 0, 'unmount() must unbind popstate');
	/* Re-init after unmount -> hashchange responds again! */
	sandbox.Fss4SubscribePage.init({});
	assert.equal((winListeners.hashchange || []).length, 1, 're-init after unmount must re-bind hashchange');
	loc.hash = '#profiles';
	sandbox.emitWindow('hashchange');
	assert.equal(sRoot.style.display, 'block', 're-bound hashchange must show #profiles cleanly');
	assert.equal(sandbox.Fss4SubscribePage.unmount(), true);
	assert.equal(legacyCalls, 0);
	assert.equal(JSON.stringify(sandbox.db_ss), dbSsBefore);
	assert.equal(JSON.stringify(sandbox.db_fss), dbFssBefore);
}

/* 3. REAL fancyss/res/fss4-nav.js Navigation, Schema 1 Precedence & Query Param Serialization */
function runRealFss4NavIntegrationChecks() {
	const dbSs = {
		fss_data_schema: '1',
		ssconf_basic_node: '2',
		ssconf_basic_name_2: 'S1-东京-VLESS',
		ssconf_basic_type_2: '4',
		ssconf_basic__identity_2: 'tokyo_s1',
		ssconf_basic__profile_id_2: 'profS1',
		ss_subprof_ids: 'profS1',
		ss_subprof_profS1: b64Json({id: 'profS1', name: 'Schema1来源', url: SECRET_URL, enabled: true}),
		ss_online_links: Buffer.from(SECRET_LINK, 'utf8').toString('base64')
	};
	const dbFss = {
		fss_node_99: b64Json({_id: '99', name: 'Residual-S2', type: '4', _identity: 'r99'})
	};
	const f = NavTest.buildFixture({edition: 'lite', hash: '#profiles', dbSs, dbFss, schema2: false});
	f.win.is_fss4_nav_enabled = () => true;
	const ctx = vm.createContext(f.win);
	for (const fname of ASP_FSS4_SCRIPTS) {
		if (fname === 'fss4-nav.js') continue; // already loaded by NavTest.buildFixture!
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), ctx, {filename: fname});
	}
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-subscribe-page-script.js'});

	f.ctrl.start();
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'subscriptions');
	f.win.Fss4SubscribePage.init({});
	f.win.fss4_subscribe_sync_from_dbus();
	f.win.Fss4SubscribePage.show('#profiles');
	f.win.Fss4SubscribePage.show('#defaults');

	assert.equal(f.doc.getElementById('fss4-page-sub-profiles'), null, 'retired classic sub-profiles container absent');
	assert.equal(f.doc.getElementById('fss4-page-sub-defaults'), null, 'retired classic sub-defaults container absent');
	const profPage = f.doc.getElementById('fss4-sub-profiles');
	const defPage = f.doc.getElementById('fss4-sub-defaults');
	assert.ok(profPage && defPage, '#fss4-sub-profiles and #fss4-sub-defaults exist');
	assert.equal(NavMod.resolveRoute('#profiles').pageId, 'subscriptions');
	assert.equal(NavMod.resolveRoute('#profiles').canonicalHash, '#subscriptions');
	assert.equal(NavMod.resolveRoute('#defaults').pageId, 'subscriptions');
	assert.equal(NavMod.resolveRoute('#defaults').params.open, 'defaults');

	const center = f.win.Fss4SubscribePage.getCenter();
	const vmProf = center.getViewModel('profiles');
	assert.equal(vmProf.storageSchema, 1, 'canonical Schema 1 precedence preserved');
	assert.equal(vmProf.edition, 'lite');
	assert.equal(vmProf.profiles[0].nodeCount, 1, 'Schema 1 ssconf_basic__profile_id_2 hydrated accurately');
	assert.equal(center.getNodes().length, 1, 'residual Schema 2 node ignored under fss_data_schema=1');

	/* Cross-page button serializes query params onto targetHash for real Fss4Nav.navigateHash(fullHash)! */
	const origNavHash = f.win.Fss4Nav.navigateHash;
	const recordedHashes = [];
	f.win.Fss4Nav.navigateHash = function(fullHash) {
		recordedHashes.push({hash: fullHash, resolved: NavMod.resolveRoute(fullHash)});
		return origNavHash ? origNavHash.apply(this, arguments) : f.ctrl.navigateHash(fullHash);
	};
	const gotoDefBtn = findAll(profPage, el => el.getAttribute && el.getAttribute('data-fss4-sub-action') === 'goto-defaults')[0];
	assert.ok(gotoDefBtn);
	gotoDefBtn.click();
	assert.equal(recordedHashes.length, 1);
	assert.equal(recordedHashes[0].hash, '#defaults?source=profiles');
	assert.equal(recordedHashes[0].resolved.pageId, 'subscriptions');
	assert.equal(recordedHashes[0].resolved.canonicalHash, '#subscriptions');
	assert.equal(recordedHashes[0].resolved.params.open, 'defaults');

	/* Navigate via REAL Fss4Nav.navigateHash('#defaults') and verify batch-delete #89 handoff uses ONLY Fss4Nav allowedKeys! */
	f.ctrl.navigateHash('#defaults');
	assert.equal(f.ctrl.getDiagnostics().activePageId, 'subscriptions');
	const batchBtn = findAll(defPage, el => el.getAttribute && el.getAttribute('data-fss4-sub-action') === 'batch-delete-sub')[0];
	batchBtn.click();
	const handoffBtn = findAll(defPage, el => el.getAttribute && el.getAttribute('data-fss4-sub-action') === 'handoff-batch-89')[0];
	assert.ok(handoffBtn);
	handoffBtn.click();
	const lastNav = recordedHashes[recordedHashes.length - 1];
	assert.equal(lastNav.hash, '#nodes?notice=batch_delete_subscribe&source=defaults');
	assert.equal(lastNav.resolved.pageId, 'node-library');
	assert.equal(lastNav.resolved.params.notice, 'batch_delete_subscribe', 'Fss4Nav.resolveRoute must preserve notice param');
	assert.equal(lastNav.resolved.params.source, 'defaults');

	/* In-place db_ss profile value update hydrates into refreshed center & rendered #profiles view */
	f.win.db_ss.ss_subprof_profS1 = b64Json({id: 'profS1', name: 'Schema1更新后别名', url: SECRET_URL, enabled: true});
	f.win.Fss4SubscribePage.init({recreate: true});
	f.win.Fss4SubscribePage.show('#profiles');
	const refreshedVm = f.win.Fss4SubscribePage.getCenter().getViewModel('profiles');
	assert.equal(refreshedVm.profiles[0].name, 'Schema1更新后别名', 'in-place db_ss profile edit must hydrate into center view model');
	assert.ok(profPage.textContent.includes('Schema1更新后别名'), 'in-place db_ss profile edit must render in #profiles view');
	assert.equal(JSON.stringify(refreshedVm).includes(SECRET_URL), false, 'secret subscription URL must not leak into view model');
	assert.equal(f.net.writeCalls().length, 0, 'zero write XHR calls');

	f.win.Fss4SubscribePage.unmount();
	f.ctrl.stop();
}

runStandaloneStrictDomAndFocusChecks();
runRealFss4NavIntegrationChecks();
console.log('tests/fss4_page_subscribe.js: all checks passed');
