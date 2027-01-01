// ASP VM + strict no-innerHTML DOM + real Fss4Nav page tests for Issue #96 (#config).
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP = ASP_BUF.toString('utf8');

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}
function b64Str(s) {
	return Buffer.from(String(s), 'utf8').toString('base64');
}

// =========================================================================
// 1. Static ASP Wiring, Script Load Order, Zero Static Form Controls & Legacy Preservation
// =========================================================================
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP.includes('\r\n'), 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-node-editor\.js"/g) || []).length, 1, 'Module must load fss4-node-editor.js exactly once');

const nodesScriptIdx = ASP.indexOf('src="/res/fss4-nodes.js"');
const editorScriptIdx = ASP.indexOf('src="/res/fss4-node-editor.js"');
const dnsServersIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(nodesScriptIdx > 0 && editorScriptIdx > nodesScriptIdx && editorScriptIdx < dnsServersIdx,
	'fss4-node-editor.js MUST load after fss4-nodes.js and before dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-node-editor-root"'), '#fss4-node-editor-root container missing');
assert.ok(ASP.includes('id="fss4-node-editor-config"') && ASP.includes('data-fss4-editor-route="config"'),
	'#fss4-node-editor-config mount container missing');
assert.ok(!/id="fss4-node-editor-(?:root|config)"[^>]*data-fss4-hash/.test(ASP),
	'node editor mount containers must NEVER carry data-fss4-hash');

const rootBlockMatch = ASP.match(/<div id="fss4-node-editor-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, 'fss4-node-editor-root HTML block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'CRITICAL (#93 330/308 audit): zero static <input>/<select>/<textarea> inside #fss4-node-editor-root');

assert.ok(ASP.includes('fss4_node_editor_sync_from_dbus'), 'fss4_node_editor_sync_from_dbus hook missing');
for (const legacyFn of [
	'function getNodeCtx(', 'function applyNodeVisibility(', 'function should_show_xray_flow(',
	'function is_shunt_supported_node(', 'function tabclickhandler(', 'function add_ss_node_conf(',
	'function edit_conf_table(', 'function edit_ss_node_conf(', 'function cancel_add_node(',
	'function normalize_hy2_port_spec('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must remain intact: ' + legacyFn);
}

const cssMatch = ASP.match(/\.fss4-ne-root[\s\S]*?<\/style>/);
assert.ok(cssMatch, 'node-editor scoped CSS block missing');
assert.ok(cssMatch[0].includes('@media (max-width: 760px)'), '760px media query missing');
assert.ok(cssMatch[0].includes('overflow-wrap:anywhere') && cssMatch[0].includes('word-break:break-word'), 'text wrapping missing');

const bootMatch = ASP.match(/<script type="text\/javascript" id="fss4-node-editor-page-script">([\s\S]*?)<\/script>/);
assert.ok(bootMatch, 'fss4-node-editor-page-script missing');
const bootSrc = bootMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not depend on ASP tags');
assert.ok(!/\bObject\.assign\b/.test(bootSrc), 'bootstrap must be strict ES5');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|add_ss_node_conf|edit_ss_node_conf|update_ss)\s*\(/.test(bootSrc),
	'bootstrap must not call legacy write functions');
new vm.Script(bootSrc, {filename: 'fss4-node-editor-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-node-editor-page-script.release.js'});

// Extract exact ordered /res/fss4-*.js list from Module_shadowsocks.asp!
const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-nodes.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-node-editor.js'),
	'exact ASP script order places fss4-node-editor.js after fss4-nodes.js');

// =========================================================================
// 2. Strict No-innerHTML DOM Harness (Focus, Caret, IME, Escape Bubbling)
// =========================================================================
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
		this.selected = false;
		this.id = '';
		this.selectionStart = 0;
		this.selectionEnd = 0;
	}
	get firstChild() { return this.childNodes[0] || null; }
	set textContent(v) { this._text = String(v); this.childNodes = []; }
	get textContent() {
		if (this.childNodes.length) return this.childNodes.map(c => c.textContent).join('') + (this._text || '');
		return this._text || '';
	}
	set innerHTML(_) { throw new Error('innerHTML assignment is strictly forbidden'); }
	get innerHTML() { throw new Error('innerHTML read is strictly forbidden'); }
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
	setAttribute(k, v) {
		this.attributes[k] = String(v);
		if (k === 'id') this.id = String(v);
	}
	getAttribute(k) {
		if (k === 'id' && this.id) return this.id;
		return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
	}
	addEventListener(type, fn) {
		if (!this._listeners[type]) this._listeners[type] = [];
		this._listeners[type].push(fn);
	}
	focus() { this.ownerDocument.activeElement = this; }
	setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; }
	dispatch(type, ev) {
		let stopped = false;
		let defaultPrevented = false;
		const payload = Object.assign({
			type, target: this,
			stopPropagation() { stopped = true; },
			preventDefault() { defaultPrevented = true; },
			get defaultPrevented() { return defaultPrevented; }
		}, ev || {});
		let cur = this;
		while (cur && !stopped) {
			for (const fn of (cur._listeners[type] || []).slice()) fn(payload);
			cur = cur.parentNode;
		}
		return payload;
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
		this.body = new FakeElement(this, 'body');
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
function findByAttr(root, attr, val) {
	return findAll(root, el => el.getAttribute(attr) === val);
}

const SECRET_UUID = '99998888-7777-6666-5555-444433332222';
const SECRET_ANYTLS = 'AnyTLS-TopSecret-9988!';
function sampleSchema2Fss() {
	return {
		fss_data_schema: '2',
		fss_node_current: '2',
		fss_node_current_identity: 'u2',
		fss_node_order: '2,8,9',
		fss_node_2: b64Json({
			_id: '2', _schema: 2, _source: 'subscribe', _profile_id: 'A', _identity: 'u2',
			name: 'HK-Alpha', type: '4', xray_prot: 'vless', server: 'hk.example.invalid', port: '443',
			xray_uuid: SECRET_UUID, xray_network: 'tcp', xray_network_security: 'tls', xray_network_security_sni: 'hk.sni.invalid', mode: '2'
		}),
		fss_node_8: b64Json({
			_id: '8', _schema: 2, _source: 'local', _identity: 'u8',
			name: '<img src=x onerror=alert(1)> Hy2-Beta', type: '8', hy2_server: 'hy2.example.invalid', hy2_port: '443',
			hy2_pass: 'HY2_SECRET_PW', hy2_obfs: '0', mode: '2'
		}),
		fss_node_9: b64Json({
			_id: '9', _schema: 2, _source: 'local', _identity: 'u9',
			name: 'AnyTLS-Dormant', type: '9', anytls_server: 'at.example.invalid', anytls_port: '8443', anytls_pass: SECRET_ANYTLS, mode: '2'
		})
	};
}

function makePageSandbox({pkgType = 'full', hash = '', navEnabled = false, dbSs = null, dbFss = null, draftSession = null} = {}) {
	const doc = new FakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const neRoot = doc.register('fss4-node-editor-root');
	neRoot.style.display = 'none';
	const neCfg = doc.register('fss4-node-editor-config');
	neCfg.setAttribute('data-fss4-editor-route', 'config');
	neCfg.style.display = 'none';
	neRoot.appendChild(neCfg);

	if (navEnabled) {
		const pEd = doc.register('fss4-page-node-editor', 'section');
		const card = doc.createElement('div');
		card.className = 'fss4-page-card';
		pEd.appendChild(card);
	}

	let legacyCalls = 0;
	let draftGetSessionCalls = 0;
	const navCalls = [];
	const legacyTrap = () => { legacyCalls++; throw new Error('legacy write/network called'); };
	const winListeners = {};
	const loc = {hash};
	const hist = {
		pushState(_st, _t, url) {
			if (typeof url === 'string') {
				const hi = url.indexOf('#');
				loc.hash = hi !== -1 ? url.slice(hi) : '';
			}
		},
		replaceState(_st, _t, url) {
			if (typeof url === 'string') {
				const hi = url.indexOf('#');
				loc.hash = hi !== -1 ? url.slice(hi) : '';
			}
		}
	};

	const sandbox = {
		console, document: doc, location: loc, history: hist,
		addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
		emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
		PKG_TYPE: pkgType, PKG_ARCH: 'hnd_v8',
		db_ss: dbSs !== null ? dbSs : {ss_basic_mode: '7', ss_basic_dns_plan: '1', ss_basic_enable: '1'},
		db_fss: dbFss !== null ? dbFss : sampleSchema2Fss(),
		Buffer,
		fss4_draft_is_active: () => Boolean(draftSession),
		fss4_draft_get_session: () => { draftGetSessionCalls++; return draftSession; },
		push_data: legacyTrap, push_data_ws: legacyTrap, dummy_script: legacyTrap,
		add_ss_node_conf: legacyTrap, edit_ss_node_conf: legacyTrap, update_ss: legacyTrap, fetch: legacyTrap,
		setTimeout, clearTimeout, Promise, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
		encodeURIComponent, decodeURIComponent
	};
	sandbox.window = sandbox;
	sandbox.globalThis = sandbox;
	vm.createContext(sandbox);

	// Load EVERY /res/fss4-*.js script in EXACT ASP declaration order!
	for (const fname of ASP_FSS4_SCRIPTS) {
		vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', fname), 'utf8'), sandbox, {filename: fname});
	}

	if (navEnabled) {
		// Wrap REAL Fss4Nav.resolveRoute while recording navigateHash(fullHash) calls
		const realNav = sandbox.Fss4Nav;
		sandbox.is_fss4_nav_enabled = () => true;
		sandbox.Fss4Nav = {
			isEnabled: () => true,
			resolveRoute: realNav.resolveRoute,
			navigateHash(fullHash) {
				const resolved = realNav.resolveRoute(fullHash);
				navCalls.push({hash: fullHash, resolved});
				sandbox.history.pushState({fss4: true}, '', resolved.fullHash);
				return true;
			},
			openGroup() { sandbox.history.pushState({}, '', '#home'); return true; },
			openLegacyTab() { sandbox.history.pushState({}, '', '#home'); return true; },
			goBack() { sandbox.history.pushState({}, '', '#home'); return true; },
			goForward() { sandbox.history.pushState({}, '', '#config'); return true; }
		};
	}

	vm.runInContext(bootSrc, sandbox, {filename: 'fss4-node-editor-page-script.js'});
	return {
		doc, sandbox, navCalls,
		getLegacyCalls: () => legacyCalls,
		getDraftGetSessionCalls: () => draftGetSessionCalls,
		dbSsBefore: JSON.stringify(sandbox.db_ss),
		dbFssBefore: JSON.stringify(sandbox.db_fss)
	};
}

// =========================================================================
// 3. Exact ASP Script Boot, Empty DBus (Zero Demo Fixtures), Zero Pre-DBus Draft Init, Zero nodes[0] Fallback
// =========================================================================
{
	const pEmpty = makePageSandbox({pkgType: 'full', hash: '#config', dbSs: {}, dbFss: {}});
	assert.ok(pEmpty.sandbox.Fss4NodeEditor, 'Fss4NodeEditor booted cleanly from exact ASP script order');
	pEmpty.doc.emit('DOMContentLoaded');
	assert.equal(pEmpty.getDraftGetSessionCalls(), 0, 'DOMContentLoaded must NOT eagerly call fss4_draft_get_session()');
	assert.equal(pEmpty.sandbox.Fss4NodeEditorPage.getStore().getViewModel().nodes.length, 0, 'empty DBus loads ZERO demo fixtures');
	assert.equal(pEmpty.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'empty');
	assert.equal(pEmpty.getLegacyCalls(), 0);

	// Non-empty DBus opened at bare #config does NOT auto-select nodes[0]!
	const pNoAuto = makePageSandbox({pkgType: 'full', hash: '#config'});
	pNoAuto.doc.emit('DOMContentLoaded');
	assert.equal(pNoAuto.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'empty', 'must NOT silently fallback to nodes[0]');
	assert.equal(pNoAuto.sandbox.Fss4NodeEditorPage.getStore().getViewModel().uid, null);
}

// =========================================================================
// 4. Real Fss4Nav Hosting, #config?uid=... Deep Link, pushState/replaceState & Unmount Restoration
// =========================================================================
{
	const pNav = makePageSandbox({pkgType: 'full', hash: '#home', navEnabled: true});
	const origPush = pNav.sandbox.history.pushState;
	const origReplace = pNav.sandbox.history.replaceState;
	pNav.doc.emit('DOMContentLoaded');
	pNav.sandbox.fss4_node_editor_sync_from_dbus();

	// Canonical Fss4Nav routing contract: legacy #config?uid=... resolves to node-library (#nodes) with node param.
	const legacyCfgRoute = pNav.sandbox.Fss4Nav.resolveRoute('#config?uid=A:u2');
	assert.equal(legacyCfgRoute.pageId, 'node-library');
	assert.equal(legacyCfgRoute.canonicalHash, '#nodes');
	assert.equal(legacyCfgRoute.params.node, 'A:u2');
	assert.equal(legacyCfgRoute.params.uid, undefined, 'route layer normalizes uid into canonical node param');
	const bareCfgRoute = pNav.sandbox.Fss4Nav.resolveRoute('#config');
	assert.equal(bareCfgRoute.pageId, 'node-library');
	assert.equal(bareCfgRoute.canonicalHash, '#nodes');
	assert.equal(pNav.sandbox.Fss4Nav.resolveRoute('#nodes').pageId, 'node-library');

	// Module-level deep-link handling is driven directly via Fss4NodeEditorPage.show (canonical #nodes no longer mounts legacy config host).
	const edPage = pNav.doc.getElementById('fss4-page-node-editor');
	assert.equal(findByAttr(edPage, 'id', 'fss4-node-editor-config').length, 1, 'editor mount container present in harness host');
	pNav.sandbox.Fss4NodeEditorPage.show('#config?uid=A:u2');
	const vm2 = pNav.sandbox.Fss4NodeEditorPage.getStore().getViewModel();
	assert.equal(vm2.mode, 'edit');
	assert.equal(vm2.uid, 'A:u2');
	assert.equal(vm2.fields.name, 'HK-Alpha');
	assert.ok(!edPage.textContent.includes(SECRET_UUID), 'raw UUID must NEVER appear in DOM');

	// An explicit stable ID cannot fall back to a reused slot, even with a previous edit open.
	for (const q of ['uid=gone%3Au2&locator=2', 'uid=A%3Au2&locator=8', 'uid=A%3Au2&locator=bad']) {
		pNav.sandbox.Fss4NodeEditorPage.show('#config?' + q);
		const store = pNav.sandbox.Fss4NodeEditorPage.getStore();
		assert.equal(store.getViewModel().mode, 'not_found', q);
		assert.equal(store.getViewModel().uid, null);
		assert.notEqual(store.getViewModel().fields.name, 'HK-Alpha');
		assert.equal(store.setField('name', 'Mistaken edit').ok, false);
		assert.equal(store.stageToDraft().code, 'NO_ACTIVE_NODE');
		assert.equal(store.getStagedNodes().length, 0);
	}
	for (const q of ['locator=2', 'uid=A%3Au2&locator=2']) {
		pNav.sandbox.Fss4NodeEditorPage.show('#config?' + q);
		assert.equal(pNav.sandbox.Fss4NodeEditorPage.getStore().getViewModel().uid, 'A:u2');
	}
	assert.equal(JSON.stringify(pNav.sandbox.db_fss), pNav.dbFssBefore);
	assert.equal(pNav.getLegacyCalls(), 0);

	// Direct history.pushState('#config?uid=local:u8') opens Hy2 node, XSS stays literal textContent!
	pNav.sandbox.history.pushState({}, '', '#config?uid=local:u8');
	const vm8 = pNav.sandbox.Fss4NodeEditorPage.getStore().getViewModel();
	assert.equal(vm8.uid, 'local:u8');
	assert.ok(edPage.textContent.includes('<img src=x onerror=alert(1)>'), 'XSS rendered as literal textContent');
	assert.equal(findAll(edPage, el => el.tagName === 'img' || el.tagName === 'script').length, 0);
	assert.ok(!edPage.textContent.includes('HY2_SECRET_PW'));

	// Clicking "返回节点库 (#nodes)" serializes params onto fullHash for Fss4Nav.navigateHash!
	findByAttr(edPage, 'data-fss4-editor-action', 'goto-nodes')[0].click();
	const lastNav = pNav.navCalls[pNav.navCalls.length - 1];
	assert.ok(lastNav.hash.startsWith('#nodes?'), 'must serialize query params onto hash: ' + lastNav.hash);
	assert.ok(lastNav.hash.includes('source=config') && lastNav.hash.includes('uid=local%3Au8'));
	assert.equal(lastNav.resolved.pageId, 'node-library');
	assert.equal(lastNav.resolved.params.source, 'config');
	assert.equal(lastNav.resolved.params.node, 'local:u8', 'canonical route maps return-link uid to node param');

	// Unmount restores original history.pushState & replaceState cleanly!
	pNav.sandbox.Fss4NodeEditorPage.unmount();
	assert.equal(pNav.sandbox.history.pushState, origPush, 'unmount restores original history.pushState');
	assert.equal(pNav.sandbox.history.replaceState, origReplace, 'unmount restores original history.replaceState');
	assert.equal(pNav.getLegacyCalls(), 0);
	assert.equal(JSON.stringify(pNav.sandbox.db_ss), pNav.dbSsBefore);
	assert.equal(JSON.stringify(pNav.sandbox.db_fss), pNav.dbFssBefore);
}

// =========================================================================
// 5. Focus / Caret / IME Preservation & Escape Cancel Preserving Unrelated DNS Draft!
// =========================================================================
{
	const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
	const baseKv = Object.assign({ss_basic_mode: '7', ss_basic_dns_plan: '1'}, sampleSchema2Fss());
	const draftSess = Drafts.createDraftSession({
		schema: 2, kv: baseKv, loadedKv: baseKv,
		epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r', capabilityDigest: 'c'},
		savedRevision: 12, loadedRevision: 12, baseRevision: 12
	});
	draftSess.setIntent({field: 'ss_basic_dns_plan', after: '2', page: '#dns'});

	const p = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u2', draftSession: draftSess});
	p.doc.emit('DOMContentLoaded');
	p.sandbox.fss4_node_editor_sync_from_dbus();
	const cfgEl = p.doc.getElementById('fss4-node-editor-config');

	// Trigger live input on xray_encryption (which triggers scheduleRender -> xray_flow toggle) and verify focus + caret!
	const encIn = findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_encryption')[0];
	assert.ok(encIn, 'xray_encryption input rendered');
	encIn.value = 'mlkem768';
	encIn.selectionStart = 5;
	encIn.selectionEnd = 5;
	encIn.dispatch('input');
	assert.equal(p.doc.activeElement && p.doc.activeElement.getAttribute('data-fss4-editor-field'), 'xray_encryption', 'focus preserved across input re-render');
	assert.equal(p.doc.activeElement.selectionStart, 5, 'caret start preserved');
	assert.equal(p.doc.activeElement.selectionEnd, 5, 'caret end preserved');
	assert.equal(findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_flow').length, 1, 'seed encryption shows xray_flow');

	// IME composition: start on VLESS ws + encryption='none' (xray_flow hidden!), compose 'mlkem768' ->
	// mid-composition xray_flow stays hidden, compositionend triggers conditional re-render showing xray_flow!
	const netSel = findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_network')[0];
	netSel.value = 'ws';
	netSel.dispatch('change');
	const encReset = findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_encryption')[0];
	encReset.value = 'none';
	encReset.dispatch('input');
	assert.equal(findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_flow').length, 0, 'ws + encryption=none hides xray_flow');

	const encIn2 = findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_encryption')[0];
	encIn2.dispatch('compositionstart');
	encIn2.value = 'mlkem768';
	encIn2.selectionStart = 8;
	encIn2.selectionEnd = 8;
	encIn2.dispatch('input');
	assert.equal(p.sandbox.Fss4NodeEditorPage.getStore().getViewModel().fields.xray_encryption, 'none',
		'IME mid-composition must NOT prematurely mutate/rebuild');
	assert.equal(findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_flow').length, 0,
		'xray_flow must remain hidden mid-composition');
	encIn2.dispatch('compositionend');
	assert.equal(p.sandbox.Fss4NodeEditorPage.getStore().getViewModel().fields.xray_encryption, 'mlkem768',
		'compositionend commits composed value cleanly');
	assert.equal(findByAttr(cfgEl, 'data-fss4-editor-field', 'xray_flow').length, 1,
		'compositionend triggers conditional re-render to show xray_flow');
	assert.equal(p.doc.activeElement && p.doc.activeElement.getAttribute('data-fss4-editor-field'), 'xray_encryption',
		'focus preserved after compositionend conditional re-render');

	// Press Escape -> restores node snapshot & zeroes node diff while keeping DNS draft intact!
	const nameIn = findByAttr(cfgEl, 'data-fss4-editor-field', 'name')[0];
	nameIn.value = 'Temp-Unsaved-Name';
	nameIn.dispatch('input');
	assert.equal(p.sandbox.Fss4NodeEditorPage.getStore().isDirty(), true);
	nameIn.dispatch('keydown', {key: 'Escape'});
	assert.equal(p.sandbox.Fss4NodeEditorPage.getStore().isDirty(), false, 'Escape zeroes node diff');
	assert.equal(p.sandbox.Fss4NodeEditorPage.getStore().getViewModel().fields.name, 'HK-Alpha');
	assert.equal(draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan' && i.modifiedValue === '2'), true,
		'Escape on node editor MUST preserve unrelated DNS draft');

	// Verify unique dynamic control IDs (zero collision with static ASP ss_basic_* / ss_node_table_*)
	const allIds = findAll(cfgEl, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	for (const id of allIds) {
		assert.ok(!id.startsWith('ss_basic_') && !id.startsWith('ss_node_table_'), 'dynamic ID must not collide with static ASP ID: ' + id);
	}
}

// =========================================================================
// 6. Schema 1 & Lite Package Hydration in DOM (Dormant Full-Only Preserved, Zero DBus Writes)
// =========================================================================
{
	const pS1 = makePageSandbox({
		pkgType: 'lite',
		hash: '#config?uid=subS1:u5',
		dbSs: {
			fss_data_schema: '1',
			ssconf_basic_name_5: 'Lite-SS-S1',
			ssconf_basic_server_5: 's1.example.invalid',
			ssconf_basic_port_5: '8388',
			ssconf_basic_method_5: 'aes-256-gcm',
			ssconf_basic_password_5: b64Str('S1_PW_SECRET'),
			ssconf_basic__identity_5: 'subS1:u5',
			ssconf_basic__profile_id_5: 'subS1',
			ssconf_basic_type_9: '9',
			ssconf_basic_name_9: 'Dormant-AnyTLS-S1',
			ssconf_basic_anytls_server_9: 'at.example.invalid',
			ssconf_basic_anytls_port_9: '443',
			ssconf_basic_anytls_pass_9: SECRET_ANYTLS
		},
		dbFss: {}
	});
	pS1.doc.emit('DOMContentLoaded');
	const st = pS1.sandbox.Fss4NodeEditorPage.getStore();
	assert.equal(st.getViewModel().schema, 1);
	assert.equal(st.getViewModel().edition, 'lite');
	assert.equal(st.getViewModel().uid, 'subS1:u5');
	assert.equal(st.getViewModel().fullOnlyDormantCount, 1);
	assert.equal(st.getViewModel().supportedProtocols.length, 7);
	const cfgEl = pS1.doc.getElementById('fss4-node-editor-config');
	assert.ok(!cfgEl.textContent.includes('S1_PW_SECRET'));
	assert.ok(!cfgEl.textContent.includes(SECRET_ANYTLS));
	assert.equal(pS1.getLegacyCalls(), 0);
}

// =========================================================================
// 7. Round 1 Review DOM Regressions: Cold-Load Deep Link, Continuous Add + syncFromDbus,
//    #89 affectedPaths + field:type Error, Sensitive JSON Textarea Retention, & Zero DOM Secret Leak
// =========================================================================
{
	// 7a. Cold load at #config?uid=A:u2 BEFORE DBus hydrates (even after Fss4Nav strips query -> #config!)
	const pCold = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u2', navEnabled: true, dbSs: {}, dbFss: {}});
	pCold.doc.emit('DOMContentLoaded');
	assert.equal(pCold.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'not_found', 'pre-DBus cold load stays not_found without nodes[0] fallback');
	// Simulate Fss4Nav normalizing URL hash to bare #config before DBus arrives
	pCold.sandbox.location.hash = '#config';
	// Now async get_dbus_data() populates db_ss & db_fss and calls fss4_node_editor_sync_from_dbus()
	pCold.sandbox.db_ss = {ss_basic_mode: '7', ss_basic_dns_plan: '1'};
	pCold.sandbox.db_fss = sampleSchema2Fss();
	pCold.sandbox.fss4_node_editor_sync_from_dbus();
	const vmCold = pCold.sandbox.Fss4NodeEditorPage.getStore().getViewModel();
	assert.equal(vmCold.mode, 'edit', 'cold-load #config?uid=A:u2 must open edit mode after DBus hydrates');
	assert.equal(vmCold.uid, 'A:u2');
	assert.equal(vmCold.fields.name, 'HK-Alpha');

	// 7b. Cold load at #config?uid=A:u2 -> navigate away to #home BEFORE DBus -> syncFromDbus must NOT reopen A:u2!
	const pLeave = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u2', navEnabled: true, dbSs: {}, dbFss: {}});
	pLeave.doc.emit('DOMContentLoaded');
	pLeave.sandbox.Fss4Nav.navigateHash('#home');
	pLeave.sandbox.db_ss = {ss_basic_mode: '7'};
	pLeave.sandbox.db_fss = sampleSchema2Fss();
	pLeave.sandbox.fss4_node_editor_sync_from_dbus();
	assert.equal(pLeave.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'empty',
		'navigating away to #home must clear stale pendingDeepLinkHash');

	// 7c. Continuous add + syncFromDbus() preserves stagedNodes AND add mode!
	const pCont = makePageSandbox({pkgType: 'full', hash: '#config', navEnabled: true});
	pCont.doc.emit('DOMContentLoaded');
	pCont.sandbox.fss4_node_editor_sync_from_dbus();
	const edCont = pCont.doc.getElementById('fss4-page-node-editor');
	findByAttr(edCont, 'data-fss4-editor-action', 'open-add')[0].click();
	findByAttr(edCont, 'data-fss4-editor-proto', '5')[0].click();
	const caBox = findByAttr(edCont, 'data-fss4-editor-control', 'continue-add')[0];
	caBox.checked = true;
	caBox.dispatch('change');
	findByAttr(edCont, 'data-fss4-editor-field', 'name')[0].value = 'Cont-Node-A';
	findByAttr(edCont, 'data-fss4-editor-field', 'name')[0].dispatch('input');
	findByAttr(edCont, 'data-fss4-editor-field', 'server')[0].value = 'ca.invalid';
	findByAttr(edCont, 'data-fss4-editor-field', 'server')[0].dispatch('input');
	findByAttr(edCont, 'data-fss4-editor-field', 'port')[0].value = '443';
	findByAttr(edCont, 'data-fss4-editor-field', 'port')[0].dispatch('input');
	findByAttr(edCont, 'data-fss4-editor-field', 'trojan_uuid')[0].value = 'CONT_PW_A';
	findByAttr(edCont, 'data-fss4-editor-field', 'trojan_uuid')[0].dispatch('input');
	findByAttr(edCont, 'data-fss4-editor-action', 'stage')[0].click();
	assert.equal(pCont.sandbox.Fss4NodeEditorPage.getStore().getStagedNodes().length, 1);
	assert.equal(pCont.sandbox.Fss4NodeEditorPage.getStore().isDirty(), false);
	// Background syncFromDbus() fires while form is clean -> stagedNodes & continueAdd MUST survive!
	pCont.sandbox.fss4_node_editor_sync_from_dbus();
	assert.deepEqual(Array.from(pCont.sandbox.Fss4NodeEditorPage.getStore().getStagedNodes(), n => n.name), ['Cont-Node-A'],
		'syncFromDbus must preserve continuous-add stagedNodes');
	assert.equal(pCont.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'add');
	assert.equal(pCont.sandbox.Fss4NodeEditorPage.getStore().getViewModel().continueAdd, true);

	// 7d. DOM rendering of field:'type' error (CAPABILITY_LOSS), #89 affectedPaths, goto-repair,
	//     sensitive JSON textarea retention across re-render, and ZERO secret leak in DOM!
	const Roles = require(path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js'));
	const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
	const ssShunt = {
		ss_basic_mode: '7', ss_basic_dns_plan: '1',
		ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
		ss_basic_shunt_rules: b64Json([{id: 'video', enabled: '1', target_node_id: '2', target_node_identity: 'u2'}])
	};
	const fssShunt = sampleSchema2Fss();
	const combinedKv = Object.assign({}, ssShunt, fssShunt);
	const dig = Roles.storageDigestOf(combinedKv);
	const epoch = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r1', capabilityDigest: 'c1'};
	const evidence = {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: dig};
	const draftDom = Drafts.createDraftSession({schema: 2, kv: combinedKv, loadedKv: combinedKv, epoch, savedRevision: 12, loadedRevision: 12, baseRevision: 12});

	const pDom = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u2', navEnabled: true, dbSs: ssShunt, dbFss: fssShunt, draftSession: draftDom});
	pDom.sandbox.FSS4_PAGE_LOADED_KV = combinedKv;
	pDom.sandbox.FSS4_PAGE_LOADED_EVIDENCE = evidence;
	pDom.sandbox.FSS4_PAGE_EPOCH = epoch;
	pDom.doc.emit('DOMContentLoaded');
	pDom.sandbox.fss4_node_editor_sync_from_dbus();
	const edDom = pDom.doc.getElementById('fss4-page-node-editor');

	// Switch active shunt VLESS node to TUIC (7), type invalid JSON with TOP_SECRET_TUIC_PASS_999 & URL in name
	findByAttr(edDom, 'data-fss4-editor-proto', '7')[0].click();
	const nameEl = findByAttr(edDom, 'data-fss4-editor-field', 'name')[0];
	nameEl.value = 'https://sub.example.com/api?token=DOM_SECRET_TOK';
	nameEl.dispatch('input');
	const tuicTa = findByAttr(edDom, 'data-fss4-editor-field', 'tuic_json')[0];
	const badTuicInput = '{"relay":{"password":"TOP_SECRET_TUIC_PASS_999"';
	tuicTa.value = badTuicInput;
	tuicTa.dispatch('input');
	findByAttr(edDom, 'data-fss4-editor-action', 'preview')[0].click();

	// Sensitive JSON textarea retains active user text across validation error re-render!
	const tuicTaAfter = findByAttr(edDom, 'data-fss4-editor-field', 'tuic_json')[0];
	assert.equal(tuicTaAfter.value, badTuicInput, 'sensitive JSON textarea must retain user input across error re-render');
	// ZERO secret leak in DOM textContent or error elements!
	assert.ok(!edDom.textContent.includes('TOP_SECRET_TUIC_PASS_999'), 'invalid TUIC JSON secret must NEVER leak into DOM');
	assert.ok(!edDom.textContent.includes('DOM_SECRET_TOK'), 'URL query secret must NEVER leak into DOM');
	assert.equal(findByAttr(edDom, 'data-fss4-editor-error-for', 'type').length, 1, 'field:type CAPABILITY_LOSS error rendered in DOM');
	assert.equal(findByAttr(edDom, 'data-fss4-editor-error-for', 'type')[0].getAttribute('data-fss4-editor-error-code'), 'CAPABILITY_LOSS');
	assert.ok(findByAttr(edDom, 'data-fss4-editor-impact-path', 'video:service:4').length >= 1, '#89 affectedPath rendered in DOM');
	assert.equal(findByAttr(edDom, 'data-fss4-editor-action', 'goto-repair').length, 1, '#89 goto-repair button rendered in DOM');

	// Clicking goto-repair navigates to #nodes with uid & source=config!
	findByAttr(edDom, 'data-fss4-editor-action', 'goto-repair')[0].click();
	const repNav = pDom.navCalls[pDom.navCalls.length - 1];
	assert.ok(repNav.hash.startsWith('#nodes?') && repNav.hash.includes('uid=A%3Au2'), 'goto-repair navigates to #nodes for #89 repair');

	// Clicking cancel-from-impact restores VLESS & clears ephemeral sensitive textarea!
	findByAttr(edDom, 'data-fss4-editor-action', 'cancel-from-impact')[0].click();
	assert.equal(pDom.sandbox.Fss4NodeEditorPage.getStore().getViewModel().type, 4, 'cancel-from-impact restores VLESS');
	assert.equal(pDom.sandbox.Fss4NodeEditorPage.getStore().isDirty(), false);
	assert.equal(pDom.getLegacyCalls(), 0);
}

// =========================================================================
// 8. Round 2 Review Regressions: Cross-Node Ephemeral Secret & Preview Isolation
//    + Pre-DBus Deep-Link Switch (#config?uid=A:u1 -> pushState #config?uid=local:u8 -> syncFromDbus)
// =========================================================================
{
	// 8a. Cross-node secret bleed via deep-link openEdit + render() (TUIC-A -> TUIC-B)!
	const tuicFss = {
		fss_data_schema: '2', fss_node_order: '10,11',
		fss_node_10: b64Json({_id: '10', _source: 'local', _identity: 'tuicA', type: '7', name: 'TUIC-A', tuic_json: JSON.stringify({relay: {server: 'a.invalid:443', password: 'A_ORIG'}})}),
		fss_node_11: b64Json({_id: '11', _source: 'local', _identity: 'tuicB', type: '7', name: 'TUIC-B', tuic_json: JSON.stringify({relay: {server: 'b.invalid:443', password: 'B_ORIG'}})})
	};
	const pTuic = makePageSandbox({pkgType: 'full', hash: '#config?uid=local:tuicA', navEnabled: true, dbSs: {ss_basic_mode: '2'}, dbFss: tuicFss});
	pTuic.doc.emit('DOMContentLoaded');
	pTuic.sandbox.fss4_node_editor_sync_from_dbus();
	const edTuic = pTuic.doc.getElementById('fss4-page-node-editor');
	const taA = findByAttr(edTuic, 'data-fss4-editor-field', 'tuic_json')[0];
	assert.ok(taA, 'TUIC-A textarea rendered');
	taA.value = '{"relay":{"server":"a.invalid:443","password":"NODE_A_SUPER_SECRET"}}';
	taA.dispatch('input');
	// Also open preview panel on TUIC-A so lastPreview is populated!
	findByAttr(edTuic, 'data-fss4-editor-action', 'preview')[0].click();
	assert.equal(findByAttr(edTuic, 'data-fss4-editor-preview', '1').length, 1, 'preview rendered for TUIC-A');

	// Now switch externally via store.openEdit('local:tuicB') + handle.render() (simulating deep-link switch!)
	const handleTuic = pTuic.sandbox.Fss4NodeEditorPage.getHandle();
	handleTuic.store.openEdit('local:tuicB');
	handleTuic.render();
	const taB = findByAttr(edTuic, 'data-fss4-editor-field', 'tuic_json')[0];
	assert.ok(taB, 'TUIC-B textarea rendered');
	assert.equal(taB.value, '', 'TUIC-B textarea MUST NOT inherit TUIC-A ephemeral secret input');
	assert.ok(!edTuic.textContent.includes('NODE_A_SUPER_SECRET'), 'TUIC-A secret must NEVER bleed into TUIC-B DOM');
	assert.equal(findByAttr(edTuic, 'data-fss4-editor-preview', '1').length, 0, 'lastPreview must clear on external node switch');

	// 8b. Pre-DBus deep-link switch: cold-load #config?uid=A:u1 -> pre-DBus pushState(#config?uid=local:u8) -> syncFromDbus opens local:u8!
	const pPreSwitch = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u1', navEnabled: true, dbSs: {}, dbFss: {}});
	pPreSwitch.doc.emit('DOMContentLoaded');
	assert.equal(pPreSwitch.sandbox.Fss4NodeEditorPage.getStore().getViewModel().mode, 'not_found');
	// Before DBus finishes, user/deep-link switches via history.pushState to #config?uid=local:u8
	pPreSwitch.sandbox.history.pushState({}, '', '#config?uid=local:u8');
	// Even if Fss4Nav subsequently strips query to bare #config before DBus arrives:
	pPreSwitch.sandbox.location.hash = '#config';
	pPreSwitch.sandbox.db_ss = {ss_basic_mode: '7'};
	pPreSwitch.sandbox.db_fss = sampleSchema2Fss();
	pPreSwitch.sandbox.fss4_node_editor_sync_from_dbus();
	const vmSw = pPreSwitch.sandbox.Fss4NodeEditorPage.getStore().getViewModel();
	assert.equal(vmSw.mode, 'edit', 'syncFromDbus must open switched deep-link node');
	assert.equal(vmSw.uid, 'local:u8', 'must open latest pre-DBus deep link local:u8, NOT stale A:u1');

	// 8c. Transient initialStagedNodes is NOT leaked into state.options across later recreates!
	const pReopen = makePageSandbox({pkgType: 'full', hash: '#config?uid=A:u2', navEnabled: true});
	pReopen.doc.emit('DOMContentLoaded');
	pReopen.sandbox.fss4_node_editor_sync_from_dbus();
	const reopenStore = () => pReopen.sandbox.Fss4NodeEditorPage.getStore();
	reopenStore().setField('name', 'Staged-before-refresh');
	assert.ok(reopenStore().stageToDraft().ok);
	pReopen.sandbox.fss4_node_editor_sync_from_dbus();
	assert.equal(reopenStore().getViewModel().fields.name, 'Staged-before-refresh');
	assert.equal(reopenStore().getStagedNodes().length, 1);
	assert.ok(!JSON.stringify(reopenStore().getStagedNodes()).includes(SECRET_UUID));
	assert.equal(pReopen.getLegacyCalls(), 0);

	const pHygiene = makePageSandbox({pkgType: 'full', hash: '#config', navEnabled: true});
	pHygiene.doc.emit('DOMContentLoaded');
	pHygiene.sandbox.fss4_node_editor_sync_from_dbus();
	const stH = pHygiene.sandbox.Fss4NodeEditorPage.getStore();
	stH.openAdd(5);
	stH.setField('name', 'Staged-Once'); stH.setField('server', 's.invalid'); stH.setField('port', '443'); stH.setField('trojan_uuid', 'pw');
	assert.equal(stH.stageToDraft().ok, true);
	pHygiene.sandbox.fss4_node_editor_sync_from_dbus();
	assert.equal(pHygiene.sandbox.Fss4NodeEditorPage.getStore().getStagedNodes().length, 1);
	// Explicit init({recreate: true}) without initialStagedNodes starts clean (not stale persisted initialStagedNodes)!
	pHygiene.sandbox.Fss4NodeEditorPage.init({recreate: true});
	assert.equal(pHygiene.sandbox.Fss4NodeEditorPage.getStore().getStagedNodes().length, 0,
		'state.options must NOT retain transient initialStagedNodes across recreate');
}

console.log('tests/fss4_page_node_editor.js: all checks passed');
