// ASP VM + DOM page tests for Issue #86 (#nodes / #prefs):
// Real ASP script order (incl. fss4-health.js), zero unsolicited pre-DBus draft init,
// real QR + clipboard wiring, route-change share clearing (hashchange/popstate/Fss4Nav pushState),
// deep-link #nodes?uid=..., HTML5 dragstart/dragover/drop in both #nodes and #prefs,
// ss_basic_row pagination, invalid/paused/orphaned/pendingRemoved rendering, keyboard/focus/scroll restore,
// 4 QR x drag combinations, and legacy 3.6.10 preservation.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_BUF = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'));
const ASP = ASP_BUF.toString('utf8');
const CHANGE_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js'), 'utf8');
const TXN_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8');
const ROLES_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js'), 'utf8');
const REFS_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'), 'utf8');
const DRAFTS_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'), 'utf8');
const HEALTH_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-health.js'), 'utf8');
const NODES_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-nodes.js'), 'utf8');

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

// 1. Static ASP integration, script load order & hygiene checks
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP.includes('\r\n'), 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-health\.js"/g) || []).length, 1, 'Module must load fss4-health.js exactly once');
assert.equal((ASP.match(/src="\/res\/fss4-nodes\.js"/g) || []).length, 1, 'Module must load fss4-nodes.js exactly once');
assert.ok(ASP.indexOf('src="/res/fss4-transport.js"') < ASP.indexOf('src="/res/fss4-health.js"'),
	'fss4-health.js must load after fss4-transport.js');
assert.ok(ASP.indexOf('src="/res/fss4-health.js"') < ASP.indexOf('src="/res/fss4-nodes.js"'),
	'fss4-health.js must load right before fss4-nodes.js');

assert.ok(ASP.includes('id="fss4-nodes-root"'), '#fss4-nodes-root container missing');
assert.ok(ASP.includes('id="fss4-nodes-main"') && ASP.includes('data-fss4-nodes-route="nodes"'), '#fss4-nodes-main mount missing');
assert.ok(ASP.includes('id="fss4-nodes-prefs"') && ASP.includes('data-fss4-nodes-route="prefs"'), '#fss4-nodes-prefs mount missing');
assert.ok(!/id="fss4-nodes-(?:main|prefs|root)"[^>]*data-fss4-hash/.test(ASP),
	'nodes mount containers must NEVER carry data-fss4-hash');

const rootBlockMatch = ASP.match(/<div id="fss4-nodes-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, 'fss4-nodes-root HTML block missing');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]),
	'CRITICAL (#93 330/308 audit): zero static <input>/<select>/<textarea> inside raw ASP #fss4-nodes-root');

assert.ok(ASP.includes('fss4_nodes_sync_from_dbus'), 'get_dbus_data hook fss4_nodes_sync_from_dbus missing');
for (const legacyFn of ['function select_node_card(', 'function apply_this_ss_node(', 'function makeQRcode(', 'function copy_qrcode_share_uri(', 'function select_default_node(']) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must remain intact: ' + legacyFn);
}

const bootMatch = ASP.match(/<script type="text\/javascript" id="fss4-nodes-page-script">([\s\S]*?)<\/script>/);
assert.ok(bootMatch, 'fss4-nodes-page-script missing');
const bootSrc = bootMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap must not depend on ASP tags');
assert.ok(!/\bObject\.assign\b/.test(bootSrc), 'bootstrap must be strict ES5');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|save_row|update_ss|select_node_card|apply_this_ss_node)\s*\(/.test(bootSrc),
	'bootstrap must not call legacy write/select functions');
new vm.Script(bootSrc, {filename: 'fss4-nodes-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-nodes-page-script.release.js'});

// Strict no-innerHTML DOM harness with focus, selection, scrollTop, drag/drop & bubbling!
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
		this.scrollTop = 0;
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
	select() {}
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
		this.readyState = 'loading';
		this.activeElement = null;
		this.body = new FakeElement(this, 'body');
		this.execCommandCalls = [];
	}
	createElement(tag) { return new FakeElement(this, tag); }
	getElementById(id) { return this.byId[id] || null; }
	addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
	emit(type) { for (const fn of (this.listeners[type] || []).slice()) fn({type}); }
	execCommand(cmd) { this.execCommandCalls.push(cmd); return true; }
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
function sampleDbFss() {
	return {
		fss_data_schema: '2',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		fss_node_order: '2,8,41,60',
		fss_node_2: b64Json({
			_id: '2', _schema: 2, _source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u2',
			name: 'HK-Alpha', type: '4', xray_prot: 'vless', server: 'hk-alpha.example.invalid', port: '443',
			xray_uuid: SECRET_UUID, xray_network: 'tcp', xray_network_security: 'tls', mode: '2'
		}),
		fss_node_8: b64Json({
			_id: '8', _schema: 2, _source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u8',
			name: 'JP-Beta', type: '4', xray_prot: 'vless', server: 'jp-beta.example.invalid', port: '443',
			xray_uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', xray_network: 'tcp', xray_network_security: 'tls', mode: '2'
		}),
		fss_node_41: b64Json({
			_id: '41', _schema: 2, _source: 'local', _identity: 'local:u41',
			name: '<img src=x onerror=alert(1)> US-Gamma', type: '4', xray_prot: 'vless', server: 'us-gamma.example.invalid', port: '443',
			xray_uuid: '12341234-1234-1234-1234-123412341234', xray_network: 'tcp', xray_network_security: 'tls', mode: '2'
		}),
		fss_node_60: b64Json({
			_id: '60', _schema: 2, _source: 'local', _identity: 'local:u60',
			name: 'AnyTLS-FullOnly', type: '9', anytls_server: 'anytls.example.invalid', anytls_port: '8443', anytls_pass: 'secretany', mode: '2'
		})
	};
}

function makePageSandbox({pkgType = 'full', hash = '', navEnabled = false, dbSs = null, dbFss = null, withClipboard = true, isSecureContext = true, rejectClipboard = false} = {}) {
	const doc = new FakeDocument();
	for (let i = 0; i <= 10; i++) {
		const t = doc.register('tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
	}
	doc.register('apply_button').style.display = 'block';
	doc.register('ss_failover_save').style.display = 'block';
	const nRoot = doc.register('fss4-nodes-root');
	nRoot.style.display = 'none';
	const nMain = doc.register('fss4-nodes-main');
	nMain.setAttribute('data-fss4-nodes-route', 'nodes');
	nMain.style.display = 'none';
	const nPrefs = doc.register('fss4-nodes-prefs');
	nPrefs.setAttribute('data-fss4-nodes-route', 'prefs');
	nPrefs.style.display = 'none';
	nRoot.appendChild(nMain);
	nRoot.appendChild(nPrefs);
	doc.register('ssconf_basic_node', 'input').value = '2';
	doc.register('ss_basic_enable', 'input').checked = true;

	if (navEnabled) {
		const pLib = doc.register('fss4-page-node-library', 'section');
		const pLibCard = doc.createElement('div'); pLibCard.className = 'fss4-page-card'; pLib.appendChild(pLibCard);
		const pDisp = doc.register('fss4-page-node-display', 'section');
		const pDispCard = doc.createElement('div'); pDispCard.className = 'fss4-page-card'; pDisp.appendChild(pDispCard);
	}

	let legacyCalls = 0;
	let draftGetSessionCalls = 0;
	const qrRendered = [];
	const clipboardWrites = [];
	const legacyTrap = () => { legacyCalls++; throw new Error('legacy write/select called unexpectedly'); };
	const winListeners = {};
	const defaultDbSs = Object.assign({
		ss_basic_enable: '1', ss_basic_mode: '7',
		ss_basic_row: '15', ss_basic_qrcode: '1', ss_basic_dragable: '1',
		ss_basic_node_cards: '1', ss_basic_tablet: '0', ss_basic_noserver: '0',
		ss_failover_s4_2: '2',
		ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'subA:u2',
		ss_basic_shunt_rules: b64Json([
			{id: 'video', name: 'Video', enabled: '1', target_node_id: '2', target_node_identity: 'subA:u2', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'local:u41'},
			{id: 'paused_r', name: 'Paused', enabled: '0', target_node_id: '8', target_node_identity: 'subA:u8', ipv6_mode: 'inherit'},
			{id: 'dangling_r', name: 'Dangling', enabled: '1', target_node_id: '99', target_node_identity: 'subA:u99', ipv6_mode: 'inherit'}
		])
	}, dbSs || {});
	const liveDbFss = dbFss !== null ? dbFss : sampleDbFss();
	const loadedKv = Object.assign({}, defaultDbSs, liveDbFss);

	const sandbox = {
		console, document: doc, location: {hash},
		history: {
			pushState(_st, _t, url) {
				if (typeof url === 'string') {
					const hi = url.indexOf('#');
					sandbox.location.hash = hi !== -1 ? url.slice(hi) : '';
				}
			},
			replaceState(_st, _t, url) {
				if (typeof url === 'string') {
					const hi = url.indexOf('#');
					sandbox.location.hash = hi !== -1 ? url.slice(hi) : '';
				}
			}
		},
		isSecureContext,
		addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
		emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
		PKG_TYPE: pkgType, PKG_ARCH: 'hnd_v8',
		db_ss: defaultDbSs, db_fss: liveDbFss, FSS4_PAGE_LOADED_KV: loadedKv,
		Buffer,
		QRCode: function(el, opts) {
			qrRendered.push({el, text: opts.text});
			const cv = doc.createElement('canvas');
			cv.setAttribute('data-qr-drawn', '1');
			el.appendChild(cv);
		},
		navigator: withClipboard ? {
			clipboard: {
				writeText(t) {
					if (rejectClipboard) return Promise.reject(new Error('denied'));
					clipboardWrites.push(t);
					return Promise.resolve();
				}
			}
		} : {},
		fss4_draft_is_active: () => false,
		fss4_draft_get_session: () => { draftGetSessionCalls++; return null; },
		push_data: legacyTrap, push_data_ws: legacyTrap, dummy_script: legacyTrap,
		save_row: legacyTrap, update_ss: legacyTrap, select_node_card: legacyTrap, apply_this_ss_node: legacyTrap,
		fetch: legacyTrap,
		setTimeout, clearTimeout, Promise, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
		encodeURIComponent, decodeURIComponent
	};
	sandbox.QRCode.CorrectLevel = {H: 2};
	if (navEnabled) {
		sandbox.is_fss4_nav_enabled = () => true;
		sandbox.Fss4Nav = {
			isEnabled: () => true,
			navigateHash(h) { sandbox.location.hash = h; return true; },
			openGroup() { sandbox.location.hash = '#home'; return true; },
			openLegacyTab() { sandbox.location.hash = '#home'; return true; },
			goBack() { sandbox.location.hash = '#home'; return true; },
			goForward() { sandbox.location.hash = '#prefs'; return true; }
		};
	}
	sandbox.window = sandbox;
	sandbox.globalThis = sandbox;
	vm.createContext(sandbox);
	for (const [name, src] of [
		['fss4-change.js', CHANGE_SRC], ['fss4-txn.js', TXN_SRC],
		['fss4-roles.js', ROLES_SRC], ['fss4-refs.js', REFS_SRC],
		['fss4-drafts.js', DRAFTS_SRC], ['fss4-health.js', HEALTH_SRC],
		['fss4-nodes.js', NODES_SRC], ['fss4-nodes-page-script.js', bootSrc]
	]) {
		vm.runInContext(src, sandbox, {filename: name});
	}
	return {
		doc, sandbox, qrRendered, clipboardWrites,
		getLegacyCalls: () => legacyCalls,
		getDraftGetSessionCalls: () => draftGetSessionCalls,
		dbSsBefore: JSON.stringify(sandbox.db_ss),
		dbFssBefore: JSON.stringify(sandbox.db_fss)
	};
}

// Real #97 controller, zero sample, clear, and a reused locator.
{
	const p = makePageSandbox({hash: '#nodes?uid=subA:u8'});
	const L = require('../fancyss/res/fss4-latency.js');
	const calls = [];
	const ctl = L.createLatencyController({
		featureEnabled: true, nowSec: () => 1000,
		nodes: [{nodeUid: 'subA:u8', type: '4', locator: '8'}],
		runner: req => {
			calls.push(req.node.nodeUid);
			return {state: 'ok', latencyMs: 0, sampledAtSec: 1000,
				ownership: {runnerPid: 732, generation: 'g1', listenPort: 19801, portVerified: true}};
		}
	});
	p.sandbox.Fss4LatencyPage = {getController: () => ctl};
	p.doc.emit('DOMContentLoaded');
	const store = p.sandbox.Fss4NodesPage.getStore();
	const main = p.doc.getElementById('fss4-nodes-main');
	const click = () => findByAttr(main, 'data-fss4-nodes-entry', 'latencyTest')[0].click();
	assert.deepEqual(calls, []);
	click();
	assert.deepEqual(calls, ['subA:u8']);
	assert.equal(store.getDetailViewModel().node.latency.ms, 0);
	assert.ok(main.textContent.includes('0 ms'));
	ctl.clearCache();
	assert.equal(store.getDetailViewModel().node.latency.ms, null);
	ctl.replaceNodeAtLocator(8, {nodeUid: 'other:u8', type: '4'});
	click();
	assert.deepEqual(calls, ['subA:u8']);
	assert.ok(main.textContent.includes('身份一致'));
	assert.equal(store.getPendingIntents().length, 0);
	assert.equal(JSON.stringify(p.sandbox.db_ss), p.dbSsBefore);
	assert.equal(JSON.stringify(p.sandbox.db_fss), p.dbFssBefore);
	assert.equal(p.getLegacyCalls(), 0);
	ctl.destroy();
}

// 2. Zero unsolicited pre-DBus draft init + Real QR & Clipboard wiring + Route-change share clearing + Deep link!
{
	const p = makePageSandbox({pkgType: 'full', hash: '#home'});
	p.doc.emit('DOMContentLoaded');
	assert.equal(p.getDraftGetSessionCalls(), 0, 'DOMContentLoaded must NOT eagerly call fss4_draft_get_session()');
	assert.equal(p.sandbox.Fss4NodesPage.getStore(), null, 'standalone non-nodes hash does not eagerly mount');

	// Deep link #nodes?uid=subA:u8 jumps directly to u8 view-only!
	p.sandbox.location.hash = '#nodes?uid=subA:u8';
	p.sandbox.emitWindow('hashchange');
	const mainEl = p.doc.getElementById('fss4-nodes-main');
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 1, 'deep link #nodes?uid=subA:u8 opens detail');
	assert.equal(p.getLegacyCalls(), 0);

	// Real QR code drawn inside isolated canvas + zero UUID in non-share textContent!
	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(mainEl, 'data-fss4-nodes-entry', 'qrCode')[0].click();
	assert.equal(p.qrRendered.length, 1, 'real QRCode constructor invoked on explicit QR request');
	assert.ok(p.qrRendered[0].text.includes(SECRET_UUID));
	assert.ok(!mainEl.textContent.includes(SECRET_UUID), 'raw UUID must NEVER appear in DOM textContent');
	assert.equal(findByAttr(mainEl, 'data-qr-drawn', '1').length, 1);

	// Real clipboard copy via navigator.clipboard.writeText
	findByAttr(mainEl, 'data-fss4-nodes-entry', 'copyShareUri')[0].click();
	assert.equal(p.clipboardWrites.length, 1);
	assert.ok(p.clipboardWrites[0].includes(SECRET_UUID));

	// Switching #nodes -> #prefs via hashchange IMMEDIATELY clears share state!
	assert.equal(p.sandbox.Fss4NodesPage.getStore().hasActiveShare(), true);
	p.sandbox.location.hash = '#prefs';
	p.sandbox.emitWindow('hashchange');
	assert.equal(p.sandbox.Fss4NodesPage.getStore().hasActiveShare(), false, '#nodes -> #prefs must clear share state');

	// Verify textarea fallback clipboard copy removes ephemeral textarea immediately
	const pNoClip = makePageSandbox({pkgType: 'full', hash: '#nodes', withClipboard: false});
	pNoClip.doc.emit('DOMContentLoaded');
	const m2 = pNoClip.doc.getElementById('fss4-nodes-main');
	findByAttr(m2, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(m2, 'data-fss4-nodes-entry', 'copyShareUri')[0].click();
	assert.deepEqual(pNoClip.doc.execCommandCalls, ['copy']);
	assert.equal(pNoClip.doc.body.childNodes.length, 0, 'ephemeral textarea must be removed immediately after copy');
}

// 3. Real HTML5 dragstart/dragover/drop in BOTH #nodes (card + table) and #prefs (grouped) + Scroll/Escape/Focus/Orphaned/Paused badges!
{
	const p = makePageSandbox({pkgType: 'full', hash: '#nodes'});
	p.doc.emit('DOMContentLoaded');
	const mainEl = p.doc.getElementById('fss4-nodes-main');

	// Verify paused badge status & orphaned dangling ref banner rendered in DOM!
	assert.ok(findByAttr(mainEl, 'data-fss4-nodes-badge-status', 'paused').length >= 1, 'paused badge status rendered');
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-orphaned-refs', '1').length, 1, 'orphaned dangling refs rendered');

	// Real HTML5 dragstart -> dragover (preventDefault) -> drop on #nodes card view!
	const dtStore = {};
	const dt = {
		setData(k, v) { dtStore[k] = v; },
		getData(k) { return dtStore[k] || ''; }
	};
	const card41 = findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'local:u41')[0];
	const card8 = findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0];
	card41.dispatch('dragstart', {dataTransfer: dt});
	const overEv = card8.dispatch('dragover', {dataTransfer: dt});
	assert.equal(overEv.defaultPrevented, true, 'dragover MUST call preventDefault()');
	const dropEv = card8.dispatch('drop', {dataTransfer: dt});
	assert.equal(dropEv.defaultPrevented, true, 'drop MUST call preventDefault()');
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-order-banner', '1').length, 1, 'inline order staging banner shown on #nodes');
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-failover-diff', 'changed').length, 1, 'failover diff updated on drag');
	// Inline reorder button click does NOT open card detail (stopPropagation)
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 0);
	findByAttr(mainEl, 'data-fss4-nodes-action', 'cancel-order')[0].click();
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-order-banner', '1').length, 0);

	// Capture scrollTop -> open detail -> open createNewRule (verify preset/name inputs) -> Escape on detail -> scrollTop & focus restored!
	mainEl.scrollTop = 185;
	const row8 = findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0];
	const kdDown = row8.dispatch('keydown', {key: 'ArrowDown'});
	assert.equal(kdDown.defaultPrevented, true, 'ArrowDown must call preventDefault()');
	assert.equal(p.doc.activeElement && p.doc.activeElement.getAttribute('data-fss4-nodes-item-uid'), 'local:u41', 'focus moved to next item');

	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0].click();
	findByAttr(mainEl, 'data-fss4-nodes-role-action', 'createNewRule')[0].click();
	const presetIn = findByAttr(mainEl, 'data-fss4-nodes-field', 'new_rule_preset')[0];
	const nameIn = findByAttr(mainEl, 'data-fss4-nodes-field', 'new_rule_name')[0];
	assert.ok(presetIn && nameIn, 'createNewRule editor renders preset and ruleName inputs');
	// Press Escape from INSIDE detail panel -> cancels role editor first, then closes detail & restores scrollTop!
	mainEl.scrollTop = 420;
	presetIn.dispatch('keydown', {key: 'Escape'});
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-editor', 'createNewRule').length, 0);
	assert.equal(mainEl.scrollTop, 185, 'scrollTop restored on cancel');
	const detailEl = findByAttr(mainEl, 'data-fss4-nodes-detail-uid', 'subA:u8')[0];
	detailEl.dispatch('keydown', {key: 'Escape'});
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 0);
	assert.equal(p.doc.activeElement && p.doc.activeElement.getAttribute('data-fss4-nodes-item-uid'), 'subA:u8', 'focus restored to item on Escape');

	// Verify #prefs grouped order & HTML5 drag-and-drop
	p.sandbox.Fss4NodesPage.show('#prefs');
	const prefsEl = p.doc.getElementById('fss4-nodes-prefs');
	assert.ok(findByAttr(prefsEl, 'data-fss4-nodes-order-group', 'subA').length === 1);
	assert.ok(findByAttr(prefsEl, 'data-fss4-nodes-order-group', 'local').length === 1);
	const oRow41 = findByAttr(prefsEl, 'data-fss4-nodes-order-uid', 'local:u41')[0];
	const oRow8 = findByAttr(prefsEl, 'data-fss4-nodes-order-uid', 'subA:u8')[0];
	oRow41.dispatch('dragstart', {dataTransfer: dt});
	oRow8.dispatch('dragover', {dataTransfer: dt});
	oRow8.dispatch('drop', {dataTransfer: dt});
	assert.equal(findByAttr(prefsEl, 'data-fss4-nodes-failover-diff', 'changed').length, 1);
	findByAttr(prefsEl, 'data-fss4-nodes-action', 'cancel-order')[0].click();
	assert.equal(findByAttr(prefsEl, 'data-fss4-nodes-failover-diff', 'unchanged').length, 1);
}

// 4. ss_basic_row (10–27) real visible row pagination projection in DOM!
{
	const manyFss = {fss_data_schema: '2', fss_node_current: '1', fss_node_current_identity: 'subA:u1'};
	const ids = [];
	for (let i = 1; i <= 15; i++) {
		ids.push(String(i));
		manyFss['fss_node_' + i] = b64Json({
			_id: String(i), _schema: 2, _source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u' + i,
			name: 'N-' + i, type: '4', xray_prot: 'vless', server: 'n' + i + '.example.invalid', port: '443', xray_uuid: 'u-' + i
		});
	}
	manyFss.fss_node_order = ids.join(',');
	const pRow = makePageSandbox({pkgType: 'full', hash: '#nodes', dbSs: {ss_basic_row: '10', ss_basic_node_cards: '0'}, dbFss: manyFss});
	pRow.doc.emit('DOMContentLoaded');
	const mRow = pRow.doc.getElementById('fss4-nodes-main');
	const viewEl = findByAttr(mRow, 'data-fss4-nodes-view', 'nodes')[0];
	assert.equal(viewEl.getAttribute('data-fss4-nodes-row-limit'), '10');
	assert.equal(viewEl.getAttribute('data-fss4-nodes-rendered-count'), '10', 'page 1 renders exactly ss_basic_row=10 rows');
	assert.equal(findAll(mRow, el => el.getAttribute('data-fss4-nodes-item-uid') !== null).length, 10);
	findByAttr(mRow, 'data-fss4-nodes-action', 'page-next')[0].click();
	assert.equal(findAll(mRow, el => el.getAttribute('data-fss4-nodes-item-uid') !== null).length, 5, 'page 2 renders remaining 5 rows');
}

// 5. All 4 combinations of ss_basic_qrcode (0/1) x ss_basic_dragable (0/1) in DOM!
for (const qr of ['0', '1']) {
	for (const drag of ['0', '1']) {
		const p = makePageSandbox({pkgType: 'full', hash: '#nodes', dbSs: {ss_basic_qrcode: qr, ss_basic_dragable: drag}});
		p.doc.emit('DOMContentLoaded');
		const mainEl = p.doc.getElementById('fss4-nodes-main');
		findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
		assert.equal(findByAttr(mainEl, 'data-fss4-nodes-entry', 'qrCode')[0].disabled, qr === '0');
		assert.equal(findByAttr(mainEl, 'data-fss4-nodes-entry', 'copyShareUri')[0].disabled, qr === '0');
		assert.equal(findByAttr(mainEl, 'data-fss4-nodes-inline-move', 'up:subA:u8')[0].disabled, drag === '0');
		p.sandbox.Fss4NodesPage.show('#prefs');
		const prefsEl = p.doc.getElementById('fss4-nodes-prefs');
		assert.equal(findByAttr(prefsEl, 'data-fss4-nodes-move', 'up:subA:u8')[0].disabled, drag === '0');
		assert.equal(p.getLegacyCalls(), 0);
	}
}

// 6. #84 Fss4Nav pushState route transition clears active share + hosts mounts without hiding legacy shell!
{
	const pNav = makePageSandbox({pkgType: 'lite', hash: '#nodes', navEnabled: true});
	pNav.doc.emit('DOMContentLoaded');
	pNav.sandbox.fss4_nodes_sync_from_dbus();
	assert.equal(pNav.sandbox.Fss4NodesPage.isNavHosted(), true);
	const mainEl = pNav.doc.getElementById('fss4-nodes-main');
	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(mainEl, 'data-fss4-nodes-entry', 'qrCode')[0].click();
	assert.equal(pNav.sandbox.Fss4NodesPage.getStore().hasActiveShare(), true);
	// Fss4Nav.navigateHash uses pushState (NO hashchange fired!) -> hook MUST still clear active share!
	pNav.sandbox.Fss4Nav.navigateHash('#prefs');
	assert.equal(pNav.sandbox.Fss4NodesPage.getStore().hasActiveShare(), false,
		'Fss4Nav pushState navigation #nodes -> #prefs must clear active share state');
	// Verify pendingRemoved renders when system switches from u2 to u8
	pNav.sandbox.Fss4Nav.navigateHash('#nodes');
	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0].click();
	assert.ok(!mainEl.textContent.includes('预计操作 ·'));
	findByAttr(mainEl, 'data-fss4-nodes-role-action', 'setSystem')[0].click();
	assert.ok(mainEl.textContent.includes('预计操作 ·'));
	assert.equal(pNav.sandbox.Fss4NodesPage.getStore().getDetailViewModel('subA:u8').roleEditor.preview.switchPlan.loadedVerified, false);
	findByAttr(mainEl, 'data-fss4-nodes-action', 'confirm-role')[0].click();
	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-usage-section', 'pending-removed').length, 1, 'pendingRemoved section rendered');
	assert.equal(pNav.doc.getElementById('apply_button').style.display, 'block');
	assert.equal(pNav.doc.getElementById('tablet_0').style.display, 'block');
}

// 7. Table view parity (HTML5 drag/drop + same detail), search input focus/selection preservation & legacy 3.6.10 VM execution!
{
	const p = makePageSandbox({pkgType: 'full', hash: '#nodes'});
	p.doc.emit('DOMContentLoaded');
	const mainEl = p.doc.getElementById('fss4-nodes-main');

	// Search input preserves focus + cursor selection across live re-renders!
	const searchIn = findByAttr(mainEl, 'data-fss4-nodes-control', 'search')[0];
	searchIn.value = 'JP';
	searchIn.selectionStart = 2;
	searchIn.selectionEnd = 2;
	searchIn.dispatch('input');
	assert.equal(p.doc.activeElement && p.doc.activeElement.getAttribute('data-fss4-nodes-control'), 'search', 'search focus preserved');
	assert.equal(p.doc.activeElement.selectionStart, 2, 'search cursor start preserved');
	assert.equal(p.doc.activeElement.selectionEnd, 2, 'search cursor end preserved');
	const searchClear = findByAttr(mainEl, 'data-fss4-nodes-control', 'search')[0];
	searchClear.value = '';
	searchClear.dispatch('input');

	// Switch to Table view and verify same detail + HTML5 dragstart/dragover/drop on table rows!
	findByAttr(mainEl, 'data-fss4-nodes-action', 'view-table')[0].click();
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-view-mode', 'table').length, 1);
	const dtStore = {};
	const dt = { setData(k, v) { dtStore[k] = v; }, getData(k) { return dtStore[k] || ''; } };
	const tr41 = findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'local:u41')[0];
	const tr8 = findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0];
	assert.equal(tr41.tagName, 'tr', 'table view renders <tr> items');
	tr41.dispatch('dragstart', {dataTransfer: dt});
	assert.equal(tr8.dispatch('dragover', {dataTransfer: dt}).defaultPrevented, true);
	assert.equal(tr8.dispatch('drop', {dataTransfer: dt}).defaultPrevented, true);
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-order-banner', '1').length, 1);
	findByAttr(mainEl, 'data-fss4-nodes-action', 'cancel-order')[0].click();
	findByAttr(mainEl, 'data-fss4-nodes-item-uid', 'subA:u8')[0].click();
	assert.equal(findByAttr(mainEl, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 1, 'table view opens identical detail panel');
	assert.equal(p.getLegacyCalls(), 0);

	// Dynamic VM check: legacy 3.6.10 functions extracted from Module_shadowsocks.asp still execute cleanly!
	const mSelCard = ASP.match(/function select_node_card\(nodeId\) \{[\s\S]*?\n\}/);
	const mCopyUri = ASP.match(/function copy_qrcode_share_uri\(\) \{[\s\S]*?\n\}/);
	assert.ok(mSelCard && mCopyUri, 'legacy select_node_card & copy_qrcode_share_uri must extract cleanly');
	let legacyNodeVal = '';
	let selCalls = 0, defCalls = 0, copiedLegacy = '';
	const legacyMsgs = [];
	const legacyCtx = vm.createContext({
		Date,
		nodeCardSuppressSelectUntil: 0,
		resolve_node_id: id => String(id),
		E: () => ({ set value(v) { legacyNodeVal = v; } }),
		ss_node_sel: () => { selCalls++; },
		select_default_node: () => { defCalls++; },
		current_qrcode_share_uri: 'vless://legacy@example.invalid:443#Legacy',
		navigator: {},
		window: {isSecureContext: false},
		fallback_copy_text: txt => { copiedLegacy = txt; return true; },
		layer: {msg: m => legacyMsgs.push(m)}
	});
	vm.runInContext(mSelCard[0] + '\n' + mCopyUri[0], legacyCtx);
	legacyCtx.select_node_card('8');
	assert.equal(legacyNodeVal, '8');
	assert.equal(selCalls, 1);
	assert.equal(defCalls, 1);
	legacyCtx.copy_qrcode_share_uri();
	assert.equal(copiedLegacy, 'vless://legacy@example.invalid:443#Legacy');
	assert.equal(legacyMsgs[0], '节点 URI 已复制');
}

// 8. Round 2 Fixes 4 & 6: history.pushState/replaceState share clearing + QR DOM wipe + prefs->nodes re-render + keyboard on inline reorder button + clipboard fallback!
(async () => {
	// A. Direct history.pushState / replaceState (like internal Fss4Nav click closures that bypass outer Fss4Nav methods!) clears activeShare AND wipes QR DOM!
	const pHist = makePageSandbox({pkgType: 'full', hash: '#nodes', navEnabled: true});
	const origPush = pHist.sandbox.history.pushState;
	const origReplace = pHist.sandbox.history.replaceState;
	pHist.doc.emit('DOMContentLoaded');
	const mH = pHist.doc.getElementById('fss4-nodes-main');
	const pH = pHist.doc.getElementById('fss4-nodes-prefs');
	findByAttr(mH, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(mH, 'data-fss4-nodes-entry', 'qrCode')[0].click();
	assert.equal(pHist.sandbox.Fss4NodesPage.getStore().hasActiveShare(), true);
	assert.equal(findByAttr(mH, 'data-qr-drawn', '1').length, 1, 'QR canvas drawn');
	// Call history.pushState directly (zero hashchange/popstate, zero Fss4Nav.* method!)
	pHist.sandbox.history.pushState({p: 'prefs'}, '', '#prefs');
	assert.equal(pHist.sandbox.Fss4NodesPage.getStore().hasActiveShare(), false, 'direct history.pushState clears activeShare');
	assert.equal(findByAttr(mH, 'data-qr-drawn', '1').length, 0, 'direct history.pushState immediately wipes QR canvas from DOM');
	// Change display pref on #prefs (e.g. ss_basic_qrcode = 0) and apply in session, then return via history.replaceState('#nodes') -> #nodes MUST re-render updated pref!
	const qrChk = findByAttr(pH, 'data-fss4-nodes-pref', 'ss_basic_qrcode')[0];
	qrChk.checked = false;
	qrChk.dispatch('change');
	findByAttr(pH, 'data-fss4-nodes-action', 'confirm-prefs')[0].click();
	pHist.sandbox.history.replaceState({p: 'nodes'}, '', '#nodes');
	assert.equal(findByAttr(mH, 'data-fss4-nodes-entry', 'qrCode')[0].disabled, true, 'returning to #nodes re-renders updated prefs');
	// Unmount restores original history.pushState / replaceState!
	pHist.sandbox.Fss4NodesPage.unmount();
	assert.equal(pHist.sandbox.history.pushState, origPush, 'unmount restores original history.pushState');
	assert.equal(pHist.sandbox.history.replaceState, origReplace, 'unmount restores original history.replaceState');

	// B. Keyboard Space / Enter on focused inline reorder button MUST NOT open detail or hijack button activation!
	const pKbd = makePageSandbox({pkgType: 'full', hash: '#nodes'});
	pKbd.doc.emit('DOMContentLoaded');
	const mK = pKbd.doc.getElementById('fss4-nodes-main');
	const upBtn = findByAttr(mK, 'data-fss4-nodes-inline-move', 'up:subA:u8')[0];
	const spEv = upBtn.dispatch('keydown', {key: ' '});
	assert.equal(spEv.defaultPrevented, false, 'Space on inline reorder button must NOT be hijacked');
	assert.equal(findByAttr(mK, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 0, 'Space on inline reorder button must NOT open detail');
	const enEv = upBtn.dispatch('keydown', {key: 'Enter'});
	assert.equal(enEv.defaultPrevented, false, 'Enter on inline reorder button must NOT be hijacked');
	assert.equal(findByAttr(mK, 'data-fss4-nodes-detail-uid', 'subA:u8').length, 0, 'Enter on inline reorder button must NOT open detail');

	// C. Clipboard fallback when isSecureContext=false OR navigator.clipboard.writeText rejects!
	const pInsec = makePageSandbox({pkgType: 'full', hash: '#nodes', withClipboard: true, isSecureContext: false});
	pInsec.doc.emit('DOMContentLoaded');
	const mInsec = pInsec.doc.getElementById('fss4-nodes-main');
	findByAttr(mInsec, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(mInsec, 'data-fss4-nodes-entry', 'copyShareUri')[0].click();
	assert.equal(pInsec.clipboardWrites.length, 0, 'clipboard.writeText skipped when isSecureContext=false');
	assert.deepEqual(pInsec.doc.execCommandCalls, ['copy'], 'textarea fallback executed when isSecureContext=false');
	assert.equal(pInsec.doc.body.childNodes.length, 0, 'ephemeral textarea removed');

	const pRej = makePageSandbox({pkgType: 'full', hash: '#nodes', withClipboard: true, isSecureContext: true, rejectClipboard: true});
	pRej.doc.emit('DOMContentLoaded');
	const mRej = pRej.doc.getElementById('fss4-nodes-main');
	findByAttr(mRej, 'data-fss4-nodes-item-uid', 'subA:u2')[0].click();
	findByAttr(mRej, 'data-fss4-nodes-entry', 'copyShareUri')[0].click();
	await new Promise(r => setImmediate(r));
	assert.deepEqual(pRej.doc.execCommandCalls, ['copy'], 'textarea fallback executed when writeText rejects');
	assert.equal(pRej.doc.body.childNodes.length, 0, 'ephemeral textarea removed after async fallback');

	console.log('tests/fss4_page_nodes.js: all checks passed');
})().catch(err => {
	console.error(err);
	process.exit(1);
});
