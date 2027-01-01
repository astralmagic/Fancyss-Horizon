#!/usr/bin/env node
/* Static ASP checks, exact ASP <script> load-order VM, strict no-.innerHTML DOM rendering,
 * real #84 Fss4Nav navigation across #dns/#china/#smart/#dual/#dig, empty DBus boot,
 * stacked unwrapHistory() out-of-order safety, focus/caret/IME continuity, XSS literal safety,
 * Schema 1/Schema 2 & Lite hydration, and zero DBus writes tests for Issue #102. */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP = ASP_BUF.toString('utf8');
const RES_DIR = path.join(ROOT, 'fancyss', 'res');
const HARNESS = require(path.join(ROOT, 'tests', 'fss4_dom_harness.js'));

function b64(s) { return Buffer.from(String(s), 'utf8').toString('base64'); }
function b64Json(obj) { return b64(JSON.stringify(obj)); }
function stripStringsAndComments(code) {
	return code
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/\/\/[^\n]*/g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

/* =========================================================================
 * 1. Static ASP Integrity, BOM/LF, Exact Script Order, Zero Static Inputs,
 *    Zero data-fss4-hash, Pure ES5 Inline Bootstrap, Legacy Preservation
 * ========================================================================= */
assert.ok(ASP_BUF.slice(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP_BUF.includes(Buffer.from('\r\n')), 'Module_shadowsocks.asp must stay LF-only');

const aspFss4Scripts = Array.from(ASP.matchAll(/<script[^>]+src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.equal(aspFss4Scripts.filter(x => x === 'fss4-dns-config.js').length, 1, 'must load fss4-dns-config.js exactly once');
assert.ok(aspFss4Scripts.indexOf('fss4-routes.js') < aspFss4Scripts.indexOf('fss4-dns-config.js'), 'fss4-dns-config.js must load after fss4-routes.js');
assert.ok(aspFss4Scripts.indexOf('fss4-node-editor.js') < aspFss4Scripts.indexOf('fss4-dns-config.js'), 'fss4-dns-config.js must load after fss4-node-editor.js');
assert.ok(ASP.indexOf('src="/res/fss4-dns-config.js"') < ASP.indexOf('src="/res/dns_servers.json.js"'), 'fss4-dns-config.js must stay in fss4-*.js block before dns_servers.json.js');

const rootBlock = ASP.match(/<div id="fss4-dns-config-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlock, 'fss4-dns-config-root mount block missing');
assert.ok(rootBlock[0].includes('id="fss4-dns-plan-main"') && rootBlock[0].includes('data-fss4-dns-route="dns"'));
assert.ok(rootBlock[0].includes('id="fss4-dns-china-main"') && rootBlock[0].includes('data-fss4-dns-route="china"'));
assert.ok(rootBlock[0].includes('id="fss4-dns-smart-main"') && rootBlock[0].includes('data-fss4-dns-route="smart"'));
assert.ok(!/data-fss4-hash/.test(rootBlock[0]), 'DNS mount divs must NEVER carry data-fss4-hash');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlock[0]), 'ZERO static input/select/textarea inside #fss4-dns-config-root (#93 330/308 invariant)');
assert.ok(ASP.includes('fss4_dns_config_sync_from_dbus'), 'fss4_dns_config_sync_from_dbus hook missing in init()');
const getDbusIdx = ASP.indexOf('function get_dbus_data');
assert.ok(getDbusIdx !== -1 && ASP.slice(getDbusIdx, getDbusIdx + 6000).includes('fss4_dns_config_sync_from_dbus()'),
	'get_dbus_data() must hook fss4_dns_config_sync_from_dbus()');

for (const legacyFn of [
	'function collect_smartdns_dns_groups_for_save(',
	'function sync_chinadns_ipv6_drop_proxy_ui(',
	'function ipv6_proxy_is_reject_fw_ui(',
	'function init_smartdns_dns_ui(',
	'function add_smartdns_dns_item(',
	'function remove_smartdns_dns_item(',
	'function restart_dnsmaq(',
	'function dns_test('
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 DNS function must remain intact: ' + legacyFn);
}

const cssMatch = ASP.match(/\.fss4-dns-root[\s\S]*?<\/style>/);
assert.ok(cssMatch && cssMatch[0].includes('@media (max-width: 760px)'), 'scoped 760px media query missing');
assert.ok(cssMatch[0].includes('overflow-wrap:anywhere') && cssMatch[0].includes('word-break:break-word'), 'text wrap CSS missing');

const bootMatch = ASP.match(/<script type="text\/javascript" id="fss4-dns-config-page-script">([\s\S]*?)<\/script>/);
assert.ok(bootMatch, 'fss4-dns-config-page-script missing');
const bootSrc = bootMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'inline bootstrap must NEVER use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'inline bootstrap must not contain ASP tags');
assert.ok(!/\bObject\.assign\b/.test(bootSrc), 'inline bootstrap must be pure ES5');
assert.ok(!/\bArray\.from\b/.test(bootSrc), 'inline bootstrap must be pure ES5');
assert.ok(!/\b(let|const|class)\b/.test(stripStringsAndComments(bootSrc)), 'inline bootstrap must contain zero ES6 let/const/class');
assert.ok(!/=>/.test(stripStringsAndComments(bootSrc)), 'inline bootstrap must contain zero arrow functions');
assert.ok(!/`/.test(stripStringsAndComments(bootSrc)), 'inline bootstrap must contain zero template literals');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|update_ss|restart_dnsmaq|dns_test)\s*\(/.test(bootSrc), 'inline bootstrap must NEVER call legacy write functions');
new vm.Script(bootSrc, {filename: 'fss4-dns-config-page-script.js'});
new vm.Script(bootSrc.split(/\r?\n/).filter(l => !/^\s*\/\//.test(l)).join('\n'), {filename: 'fss4-dns-config-page-script.release.js'});

/* =========================================================================
 * 2. Strict No-innerHTML DOM Helper & Real ASP + Fss4Nav Sandbox Builder
 * ========================================================================= */
function walk(el, fn) {
	fn(el);
	const kids = el._childNodes || el.childNodes || [];
	for (const c of kids.slice()) walk(c, fn);
}
function findAll(root, pred) {
	const out = [];
	walk(root, el => { if (pred(el)) out.push(el); });
	return out;
}
function findByAttr(root, attr, val) {
	return findAll(root, el => el.getAttribute && el.getAttribute(attr) === val);
}
function triggerEl(el, type, evObj) {
	const ev = Object.assign({
		type, target: el, currentTarget: el, defaultPrevented: false,
		preventDefault() { this.defaultPrevented = true; },
		stopPropagation() {}
	}, evObj || {});
	if (Array.isArray(el._listeners)) {
		const list = el._listeners.filter(l => l.type === type).slice();
		for (const l of list) l.fn.call(el, ev);
		return ev;
	}
	if (typeof el.dispatchEvent === 'function') {
		el.dispatchEvent(ev);
		return ev;
	}
	return ev;
}

function makeAspSandbox({navEnabled = true, hash = '#dns', pkgType = 'full', dbSs = null, dbFss = null, ipv6Service = true, draftSession = null} = {}) {
	const {win, doc, scheduler} = HARNESS.createMiniWindow({hash});
	/* Guard innerHTML strictly on every newly created DNS mount element! */
	const origCreate = doc.createElement.bind(doc);
	let dnsGuardActive = false;
	doc.createElement = function(tag) {
		const el = origCreate(tag);
		el.selectionStart = 0;
		el.selectionEnd = 0;
		el.focus = function() { doc.activeElement = el; };
		el.setSelectionRange = function(a, b) { el.selectionStart = a; el.selectionEnd = b; };
		if (dnsGuardActive) {
			Object.defineProperty(el, 'innerHTML', {
				get() { throw new Error('innerHTML read forbidden in DNS page'); },
				set() { throw new Error('innerHTML write forbidden in DNS page'); }
			});
		}
		return el;
	};

	win.window = win;
	win.self = win;
	win.top = win;
	win.globalThis = win;
	win.document = doc;
	win.PKG_TYPE = pkgType;
	win.PKG_ARCH = 'hnd_v8';
	win.PKG_NAME = 'fancyss';
	win.PKG_EXTA = '';
	win.console = console;
	win.smartdnsIpv6ServiceEnabled = ipv6Service;
	win.isp_dns_1 = '202.96.128.86';
	win.isp_dns_2 = '202.96.128.166';

	const $ = HARNESS.createJQueryLite(win, doc);
	win.$ = win.jQuery = $;
	win.E = id => (typeof id === 'string' ? doc.getElementById(id) : id);
	win.showhide = (id, show) => { const el = doc.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };

	for (let i = 0; i <= 10; i++) {
		const t = doc.createElement('div');
		t.setAttribute('id', 'tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
		doc.body.appendChild(t);
	}
	const applyBtn = doc.createElement('div');
	applyBtn.setAttribute('id', 'apply_button');
	applyBtn.style.display = 'block';
	doc.body.appendChild(applyBtn);
	const failSave = doc.createElement('input');
	failSave.setAttribute('id', 'ss_failover_save');
	failSave.style.display = 'block';
	doc.body.appendChild(failSave);

	const rootEl = doc.createElement('div');
	rootEl.setAttribute('id', 'fss4-dns-config-root');
	rootEl.style.display = 'none';
	for (const [id, route] of [
		['fss4-dns-plan-main', 'dns'],
		['fss4-dns-china-main', 'china'],
		['fss4-dns-smart-main', 'smart']
	]) {
		const m = doc.createElement('div');
		m.setAttribute('id', id);
		m.setAttribute('data-fss4-dns-route', route);
		m.style.display = 'none';
		rootEl.appendChild(m);
	}
	doc.body.appendChild(rootEl);

	let legacyWrites = 0;
	let draftSessionLookups = 0;
	const forbid = () => { legacyWrites++; throw new Error('legacy DBus write / network called'); };
	win.db_ss = dbSs !== null ? dbSs : {};
	win.db_fss = dbFss !== null ? dbFss : {};
	win.verifyFields = () => {};
	win.update_visibility = () => {};
	win.refresh_shunt_ui = () => {};
	win.stop_front_status_runtime = () => {};
	win.stop_shunt_stats_runtime = () => {};
	win.stop_node_latency_live_runtime = () => {};
	win.stop_shunt_uptime_tick = () => {};
	win.close_optional_socket = () => {};
	win.htmlEscape = s => String(s || '');
	win.push_data = forbid;
	win.push_data_ws = forbid;
	win.dummy_script = forbid;
	win.restart_dnsmaq = forbid;
	win.dns_test = forbid;
	win.save = forbid;
	win.fetch = forbid;
	win.XMLHttpRequest = function() { return {open: forbid, send: forbid}; };
	win.setTimeout = scheduler.setTimeout;
	win.clearTimeout = scheduler.clearTimeout;
	win.fss4_draft_is_active = () => Boolean(draftSession);
	win.fss4_draft_get_session = () => { draftSessionLookups++; return draftSession; };
	win.is_fss4_nav_enabled = () => navEnabled && Boolean(win.Fss4Nav && win.Fss4Nav.isEnabled());

	const ctx = vm.createContext(win);
	/* Load ALL /res/fss4-*.js scripts in EXACT Module_shadowsocks.asp order + real dns_servers.json.js! */
	for (const scriptName of aspFss4Scripts) {
		vm.runInContext(fs.readFileSync(path.join(RES_DIR, scriptName), 'utf8'), ctx, {filename: scriptName});
	}
	vm.runInContext(fs.readFileSync(path.join(RES_DIR, 'dns_servers.json.js'), 'utf8'), ctx, {filename: 'dns_servers.json.js'});
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-dns-config-page-script.js'});

	let navCtrl = null;
	if (navEnabled) {
		navCtrl = win.Fss4Nav.createController({
			window: win, document: doc, location: win.location, history: win.history,
			setTimeout: scheduler.setTimeout, clearTimeout: scheduler.clearTimeout,
			ajax: () => ({abort() {}})
		});
		win.Fss4Nav._setDefaultController(navCtrl);
		navCtrl.start();
	}

	/* Enable strict no-innerHTML trap AFTER Fss4Nav built its shell, right before DNS renders! */
	dnsGuardActive = true;

	return {
		win, doc, scheduler, navCtrl,
		getLegacyWrites: () => legacyWrites,
		getDraftSessionLookups: () => draftSessionLookups,
		dbSsBefore: JSON.stringify(win.db_ss),
		dbFssBefore: JSON.stringify(win.db_fss)
	};
}

/* =========================================================================
 * 3. Empty DBus Boot (Zero Demo Fixtures, Zero Eager Draft Init, Zero Writes)
 * ========================================================================= */
{
	const empty = makeAspSandbox({navEnabled: true, hash: '#dns', dbSs: {}, dbFss: {}});
	empty.win.Fss4DnsConfigPage.init({});
	assert.equal(empty.getDraftSessionLookups(), 0, 'pre-DBus init must NOT eagerly call fss4_draft_get_session()');
	const vm0 = empty.win.Fss4DnsConfigPage.getStore().getViewModel('dns');
	assert.equal(vm0.conflicts.totalDomains, 0, 'empty DBus must NOT auto-load demo node/conflict fixtures');
	assert.equal(vm0.runtimeEvidence.loadedVerified, false);
	assert.equal(empty.getLegacyWrites(), 0);
	empty.navCtrl.stop();
}

/* =========================================================================
 * 4. Real Fss4Nav Canonical #dns Hosting + Module Route Mounts for
 *    #dns/#china/#smart and Legacy #dual Redirect, Shared Unified Draft,
 *    XSS Literal Safety, Focus/Caret/IME Continuity, Zero Secret Leaks
 * ========================================================================= */
{
	const SECRET_PASS = 'DnsPageSecretPass!5544';
	const SECRET_SUB = 'https://user:pass@sub.secret.invalid/api?token=DNS_TOK_102';
	const XSS_DM = '# <img src=x onerror=alert(1)>\naddress=/weibo.com/2.2.2.2';
	const box = makeAspSandbox({
		navEnabled: true,
		hash: '#dns',
		dbSs: {
			ss_basic_mode: '7',
			ss_basic_dns_plan: '1',
			ss_basic_node_ipv4_only: '0',
			ss_basic_dns_serverx: '0',
			ss_dnsmasq: b64(XSS_DM),
			ss_basic_password: SECRET_PASS,
			ss_online_links: SECRET_SUB
		},
		dbFss: {
			fss_data_schema: '2',
			fss_node_1: b64Json({_id: '1', type: '4', name: 'N1', server: 'node1.example.invalid', _identity: 'u1', _source: 'airA', password: SECRET_PASS})
		}
	});
	box.win.Fss4DnsConfigPage.init({});
	box.win.fss4_dns_config_sync_from_dbus();

	assert.equal(box.win.Fss4DnsConfigPage.isNavHosted(), true);
	const pDns = box.doc.getElementById('fss4-page-dns-plan');
	const mDns = box.doc.getElementById('fss4-dns-plan-main');
	const mChina = box.doc.getElementById('fss4-dns-china-main');
	const mSmart = box.doc.getElementById('fss4-dns-smart-main');
	/* Canonical Fss4Nav only creates #fss4-page-dns-plan; classic chinadns/smartdns page shells are retired. */
	assert.ok(pDns, 'canonical #fss4-page-dns-plan container exists');
	assert.equal(box.doc.getElementById('fss4-page-chinadns'), null, 'retired classic chinadns container absent');
	assert.equal(box.doc.getElementById('fss4-page-smartdns'), null, 'retired classic smartdns container absent');
	assert.equal(findAll(pDns, el => el === mDns).length, 1, 'mDns hosted inside canonical #fss4-page-dns-plan');
	/* Module .show() still renders china/smart routes into their mounts under #fss4-dns-config-root. */
	box.win.Fss4DnsConfigPage.show('#china');
	box.win.Fss4DnsConfigPage.show('#smart');
	const rootWrap = box.doc.getElementById('fss4-dns-config-root');
	assert.equal(findAll(rootWrap, el => el === mChina).length, 1, 'mChina stays under module root');
	assert.equal(findAll(rootWrap, el => el === mSmart).length, 1, 'mSmart stays under module root');
	assert.equal(findByAttr(mChina, 'data-fss4-dns-view', 'china').length, 1, 'china route content rendered');
	assert.equal(findByAttr(mSmart, 'data-fss4-dns-view', 'smart').length, 1, 'smart route content rendered');

	/* XSS in ss_dnsmasq stays literal textContent/value with zero <img> elements, and zero secret leaks! */
	assert.equal(findAll(mDns, el => String(el.tagName || '').toLowerCase() === 'img').length, 0);
	const dmTa = findByAttr(mDns, 'data-fss4-dns-field', 'ss_dnsmasq')[0];
	assert.ok(dmTa && dmTa.value === XSS_DM);
	const allText = mDns.textContent + mChina.textContent + mSmart.textContent + JSON.stringify(box.win.Fss4DnsConfigPage.getStore().getSanitizedKv());
	assert.ok(!allText.includes(SECRET_PASS) && !allText.includes(SECRET_SUB) && !allText.includes('DNS_TOK_102'), 'secrets must NEVER appear in DOM or sanitized KV');

	/* Focus / caret / IME preservation while typing in ss_dnsmasq textarea! */
	dmTa.dispatchEvent && dmTa.dispatchEvent({type: 'compositionstart'});
	triggerEl(dmTa, 'compositionstart');
	dmTa.value = XSS_DM + '\n# mid-ime';
	triggerEl(dmTa, 'input');
	assert.equal(box.win.Fss4DnsConfigPage.getStore().getViewModel('dns').planFields.ss_dnsmasq, XSS_DM, 'IME mid-composition must not prematurely re-render');
	dmTa.selectionStart = 12;
	dmTa.selectionEnd = 12;
	triggerEl(dmTa, 'compositionend');
	assert.equal(box.doc.activeElement && box.doc.activeElement.getAttribute('data-fss4-dns-focus-key'), 'ss_dnsmasq');
	assert.equal(box.doc.activeElement.selectionStart, 12);

	/* Click #smart link via REAL Fss4Nav -> resolves to canonical dns-plan (#dns, engine=smart),
	 * shows "设置保留" banner on SmartDNS module mount and does NOT switch active plan! */
	const navSmartBtn = findByAttr(mDns, 'data-fss4-dns-action', 'nav-smart')[0];
	const smartResolved = box.win.Fss4Nav.resolveRoute(navSmartBtn.getAttribute('data-fss4-dns-target'));
	assert.equal(smartResolved.pageId, 'dns-plan');
	assert.equal(smartResolved.canonicalHash, '#dns');
	assert.equal(smartResolved.params.engine, 'smart');
	navSmartBtn.click();
	const diagAfterSmart = box.navCtrl.getDiagnostics();
	assert.equal(diagAfterSmart.activePageId, 'dns-plan');
	assert.equal(diagAfterSmart.canonicalHash, '#dns');
	assert.ok(String(box.win.location.hash).indexOf('engine=smart') !== -1, 'canonical #dns hash carries engine=smart: ' + box.win.location.hash);
	assert.equal(box.win.Fss4DnsConfigPage.getStore().getActivePlan(), '1', 'viewing #smart route MUST NOT switch active plan');
	box.win.Fss4DnsConfigPage.show('#smart');
	assert.equal(findByAttr(mSmart, 'data-fss4-dns-inactive-banner', '1').length, 1, 'SmartDNS inactive banner shown');

	/* Click "选用此方案" on SmartDNS mount -> switches active plan to SmartDNS ('2') and shows "设置保留" on ChinaDNS! */
	findByAttr(mSmart, 'data-fss4-dns-action', 'activate-plan')[0].click();
	assert.equal(box.win.Fss4DnsConfigPage.getStore().getActivePlan(), '2');
	const navChinaBtn = findByAttr(mSmart, 'data-fss4-dns-action', 'nav-china')[0];
	const chinaResolved = box.win.Fss4Nav.resolveRoute(navChinaBtn.getAttribute('data-fss4-dns-target'));
	assert.equal(chinaResolved.pageId, 'dns-plan');
	assert.equal(chinaResolved.canonicalHash, '#dns');
	assert.equal(chinaResolved.params.engine, 'china');
	navChinaBtn.click();
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'dns-plan');
	assert.ok(String(box.win.location.hash).indexOf('engine=china') !== -1, 'canonical #dns hash carries engine=china: ' + box.win.location.hash);
	box.win.Fss4DnsConfigPage.show('#china');
	assert.equal(findByAttr(mChina, 'data-fss4-dns-inactive-banner', '1').length, 1, 'ChinaDNS inactive banner shown');

	/* Link to legacy #dual keeps source=dns&field=... and Fss4Nav resolves it to canonical network-family (#network, focus=...) IPv6 page! */
	const navDualBtn = findByAttr(mChina, 'data-fss4-dns-action', 'nav-dual')[0];
	const dualTarget = navDualBtn.getAttribute('data-fss4-dns-target');
	assert.ok(dualTarget.includes('field=ss_basic_node_ipv4_only') && dualTarget.includes('source=dns'), 'module link carries source=dns & field: ' + dualTarget);
	const dualResolved = box.win.Fss4Nav.resolveRoute(dualTarget);
	assert.equal(dualResolved.pageId, 'network-family');
	assert.equal(dualResolved.canonicalHash, '#network');
	assert.equal(dualResolved.params.focus, 'ss_basic_node_ipv4_only');
	navDualBtn.click();
	const diagAfterDual = box.navCtrl.getDiagnostics();
	assert.equal(diagAfterDual.activePageId, 'network-family');
	assert.equal(diagAfterDual.canonicalHash, '#network');
	assert.ok(diagAfterDual.visiblePageIds.indexOf('network-family') !== -1, 'canonical network-family page container visible');
	const curHash = box.win.location.hash;
	assert.ok(curHash.startsWith('#network') && curHash.includes('focus=ss_basic_node_ipv4_only'), 'resolved canonical #network hash with focus param: ' + curHash);

	/* ChinaDNS <option> text includes [IPv4]/[IPv6] AND SmartDNS visibly renders pendingRejectedInput on 17th server! */
	const chinaOptTexts = findAll(mChina, el => el.tagName === 'OPTION').map(el => el.textContent);
	assert.ok(chinaOptTexts.some(t => t.includes('[IPv4]')), 'ChinaDNS options must show IPv4 address family');
	assert.ok(chinaOptTexts.some(t => t.includes('[IPv6]')), 'ChinaDNS options must show IPv6 address family');
	const pageStore = box.win.Fss4DnsConfigPage.getStore();
	const smCands = pageStore.getCatalog().smartdns.chn;
	assert.equal(pageStore.setSmartdnsGroup('chn', smCands.slice(0, 16)).ok, true);
	assert.equal(pageStore.addSmartdnsServer('chn', smCands[16]).code, 'SMARTDNS_GROUP_LIMIT_EXCEEDED');
	box.win.Fss4DnsConfigPage.getHandle('smart').render();
	const pendBox = findByAttr(mSmart, 'data-fss4-dns-smart-pending-input', 'chn');
	assert.equal(pendBox.length, 1, 'SmartDNS UI must visibly render preserved pendingRejectedInput on >16 rejection');

	/* Dynamic IDs never collide with static ASP ss_basic_* / ss_dnsmasq / smartdns_*_selector IDs! */
	const dynIds = findAll(mDns, el => Boolean(el.getAttribute && el.getAttribute('id')))
		.concat(findAll(mChina, el => Boolean(el.getAttribute && el.getAttribute('id'))))
		.concat(findAll(mSmart, el => Boolean(el.getAttribute && el.getAttribute('id'))))
		.map(el => el.getAttribute('id'));
	assert.ok(dynIds.length >= 20);
	for (const id of dynIds) {
		assert.ok(!id.startsWith('ss_basic_') && id !== 'ss_dnsmasq' && !id.startsWith('smartdns_'), 'dynamic ID collision: ' + id);
	}
	assert.equal(box.getLegacyWrites(), 0);
	assert.equal(JSON.stringify(box.win.db_ss), box.dbSsBefore);
	assert.equal(JSON.stringify(box.win.db_fss), box.dbFssBefore);
	box.navCtrl.stop();
}

/* =========================================================================
 * 5. Closure-Safe Guarded unwrapHistory(): Stacked Outer Wrapper + Out-of-Order unmount()!
 * ========================================================================= */
{
	const stand = makeAspSandbox({navEnabled: false, hash: '#dns'});
	let basePushCalls = 0;
	let baseReplaceCalls = 0;
	const origPush = function(_s, _t, url) {
		basePushCalls++;
		if (url && String(url).includes('#')) stand.win.location._hash = String(url).slice(String(url).indexOf('#'));
	};
	const origReplace = function(_s, _t, url) {
		baseReplaceCalls++;
		if (url && String(url).includes('#')) stand.win.location._hash = String(url).slice(String(url).indexOf('#'));
	};
	stand.win.history.pushState = origPush;
	stand.win.history.replaceState = origReplace;

	stand.win.Fss4DnsConfigPage.init({});
	const dnsWrappedPush = stand.win.history.pushState;
	assert.notEqual(dnsWrappedPush, origPush);

	/* Another module wraps history.pushState AFTER our init() (stacked outer wrapper)! */
	let outerPushCalls = 0;
	const outerPush = function() {
		outerPushCalls++;
		return dnsWrappedPush.apply(stand.win.history, arguments);
	};
	stand.win.history.pushState = outerPush;

	/* Unmount our page OUT OF ORDER while outerPush is on top! */
	assert.equal(stand.win.Fss4DnsConfigPage.unmount(), true);
	assert.equal(stand.win.history.pushState, outerPush, 'out-of-order unmount MUST NOT clobber outer stacked pushState wrapper');
	assert.equal(stand.win.history.replaceState, origReplace, 'unstacked replaceState MUST be restored cleanly');

	/* Invoking outerPush after our unmount MUST still reach origPush cleanly without throwing or re-showing DNS! */
	stand.win.history.pushState({}, '', '#china');
	assert.equal(outerPushCalls, 1);
	assert.equal(basePushCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-dns-config-root').style.display, 'none', 'unmounted wrapper must NOT invoke syncRoute');

	/* Re-init() while outerPush is still stacked on top of old inner wrapper MUST NOT double-fire syncRoute! */
	const reRoutes = stand.win.Fss4DnsConfigPage.init({});
	let renderCount = 0;
	const origShowFn = reRoutes.show;
	reRoutes.show = function() {
		renderCount++;
		return origShowFn.apply(this, arguments);
	};
	stand.win.history.pushState({}, '', '#smart');
	assert.equal(outerPushCalls, 2, 'outer wrapper still called once');
	assert.equal(basePushCalls, 2, 'base origPush still called once');
	assert.equal(renderCount, 1, 'per-wrapper active flag must prevent old inner wrapper from double-firing syncRoute after re-init');
	assert.equal(stand.win.Fss4DnsConfigPage.unmount(), true);

	/* Normal unstacked init + unmount restores origPush directly */
	stand.win.history.pushState = origPush;
	stand.win.Fss4DnsConfigPage.init({});
	stand.win.history.pushState({}, '', '#smart');
	assert.equal(stand.doc.getElementById('fss4-dns-smart-main').style.display, 'block');
	assert.equal(stand.win.Fss4DnsConfigPage.unmount(), true);
	assert.equal(stand.win.history.pushState, origPush);
	assert.equal(stand.win.history.replaceState, origReplace);
	assert.equal(baseReplaceCalls, 0);
	assert.equal(stand.getLegacyWrites(), 0);
}

/* =========================================================================
 * 6. Schema 2 Empty Never Resurrects Schema 1; Legacy Schema 1 Missing Type Defaults to 0
 * ========================================================================= */
{
	/* Schema 2 with 0 nodes MUST NOT resurrect residual Schema 1 nodes! */
	const s2Empty = makeAspSandbox({
		navEnabled: false, hash: '#dns',
		dbSs: {
			ssconf_basic_name_1: 'StaleS1',
			ssconf_basic_server_1: 'stale.s1.invalid'
		},
		dbFss: {fss_data_schema: '2'}
	});
	s2Empty.win.Fss4DnsConfigPage.init({});
	assert.equal(s2Empty.win.Fss4DnsConfigPage.getStore().getSchema(), 2);
	assert.equal(s2Empty.win.Fss4DnsConfigPage.getStore().analyzeConflicts().totalDomains, 0, 'empty Schema 2 must NOT resurrect Schema 1 nodes');

	/* Schema 1 missing ssconf_basic_type_1 defaults to type 0 (SS) and hydrates cleanly! */
	const s1NoType = makeAspSandbox({
		navEnabled: false, hash: '#dns', pkgType: 'lite',
		dbSs: {
			ssconf_basic_name_1: 'LegacySS',
			ssconf_basic_server_1: 'legacy.ss.invalid',
			ssconf_basic_type_9: '9',
			ssconf_basic_anytls_server_9: 'dormant.anytls.invalid'
		},
		dbFss: {}
	});
	s1NoType.win.Fss4DnsConfigPage.init({});
	const confS1 = s1NoType.win.Fss4DnsConfigPage.getStore().analyzeConflicts();
	assert.equal(s1NoType.win.Fss4DnsConfigPage.getStore().getSchema(), 1);
	assert.deepEqual(Array.from(confS1.domains, d => d.domain), ['legacy.ss.invalid'], 'Schema 1 missing type defaults to 0 (SS); dormant Lite Full-only type 9 excluded');

	/* Cluster 1 & 3 & 5 page-level checks: decode ss_basic_shunt_rules (Base64), read-only locked open not dirty,
	 * cancelDraft clears #82 DNS intents preserving #dual draft, and adversarial header/cookie secret redaction in DOM! */
	const shuntRulesB64 = Buffer.from(JSON.stringify([
		{id: 'vid', enabled: 1, target_node_id: '1', ipv6_mode: 'reject', domains: ['video.rule.invalid']}
	]), 'utf8').toString('base64');
	const rulesBox = makeAspSandbox({
		navEnabled: false, hash: '#dns',
		dbSs: {
			ss_basic_mode: '7',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'follow',
			ss_basic_chng_ipv6_drop_proxy: '1',
			ss_basic_shunt_rules: shuntRulesB64,
			ss_dnsmasq: Buffer.from('Authorization: Bearer PAGE_SECRET_JWT_123\nCookie: sid=PAGE_COOKIE_456\naddress=/ok.invalid/1.1.1.1', 'utf8').toString('base64')
		}
	});
	const pageDraftSess = rulesBox.win.Fss4Drafts.createDraftSession({
		schema: 2, kv: {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '1'},
		loadedKv: {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '1'},
		epoch: rulesBox.win.Fss4Routes.makeEpoch(), savedRevision: 1, loadedRevision: 1, baseRevision: 1
	});
	pageDraftSess.setIntent({field: 'ss_basic_proxy_ipv6', after: '0', page: '#dual'});
	rulesBox.win.Fss4DnsConfigPage.init({draftSession: pageDraftSess});
	const rStore = rulesBox.win.Fss4DnsConfigPage.getStore();
	assert.equal(rStore.isDirty(), false, 'read-only locked page open must NOT be dirty');
	const pvR = rStore.previewApply();
	assert.deepEqual(Array.from(pvR.ruleDomains), ['video.rule.invalid'], 'buildStoreOptions must decode db_ss.ss_basic_shunt_rules');
	rStore.setDnsPlan('2');
	assert.equal(rStore.stageToDraft({op: 'save'}).ok, true);
	assert.ok(pageDraftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan'));
	rStore.cancelDraft();
	assert.ok(!pageDraftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan'), 'cancelDraft must clear staged DNS intents in #82 draftSession');
	assert.ok(pageDraftSess.getDiffModel().items.some(i => i.field === 'ss_basic_proxy_ipv6'), 'cancelDraft must keep unrelated #dual draft');
	const domDm = rulesBox.doc.getElementById('fss4-dns-plan-main').textContent + '\n' +
		findByAttr(rulesBox.doc.getElementById('fss4-dns-plan-main'), 'data-fss4-dns-field', 'ss_dnsmasq')[0].value;
	assert.ok(!domDm.includes('PAGE_SECRET_JWT_123') && !domDm.includes('PAGE_COOKIE_456'), 'Bearer/Cookie secrets must never appear in page DOM');
	assert.ok(domDm.includes('address=/ok.invalid/1.1.1.1'), 'non-secret dnsmasq rule preserved');
}

console.log('tests/fss4_page_dns_config.js: all checks passed');
