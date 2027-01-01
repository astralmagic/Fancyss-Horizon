#!/usr/bin/env node
/* Page mount, exact ASP <script> load order VM, strict no-innerHTML DOM, REAL Fss4Nav navigation
 * (#devices / #dig / #diag), keyboard return to offending line #2 preserving other lists & IPv6 drafts,
 * clear-single-box isolation, focus/caret/IME preservation, zero DBus writes, and 3.6.10 legacy preservation (#101). */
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

/* 1. Static ASP Integrity, BOM/LF, Script Order, Zero Static Controls, Legacy 3.6.10 Preservation */
assert.ok(ASP_BUF.slice(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP_BUF.includes(Buffer.from('\r\n')), 'Module_shadowsocks.asp must stay LF-only');

const aspFss4Scripts = Array.from(ASP.matchAll(/<script[^>]+src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.equal(aspFss4Scripts.filter(x => x === 'fss4-wblist.js').length, 1, 'ASP must load fss4-wblist.js exactly once');
const shuntIdx = ASP.indexOf('src="/res/fss4-shunt-rules.js"');
const wbIdx = ASP.indexOf('src="/res/fss4-wblist.js"');
const dnsIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(shuntIdx > 0 && wbIdx > shuntIdx && wbIdx < dnsIdx, 'fss4-wblist.js must load after fss4-shunt-rules.js and before dns_servers.json.js');

const rootBlock = ASP.match(/<div id="fss4-wblist-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlock, '#fss4-wblist-root mount block missing');
assert.ok(rootBlock[0].includes('id="fss4-wb-wan"'));
assert.ok(rootBlock[0].includes('data-fss4-wb-route="wan"'));
assert.ok(!/data-fss4-hash/.test(rootBlock[0]), '#fss4-wb-wan must NEVER carry data-fss4-hash');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlock[0]), '#fss4-wblist-root must contain ZERO static input/select/textarea (#93 330/308 invariant)');

assert.ok((ASP.match(/fss4_wblist_sync_from_dbus\s*\(\)/g) || []).length >= 2, 'fss4_wblist_sync_from_dbus() must be hooked in both init() and get_dbus_data()');

for (const legacyAnchor of [
	'function is_valid_static_ipv4_addr(',
	'function is_valid_static_ipv6_addr(',
	'function is_valid_static_ip_cidr(',
	'function validate_static_ip_cidr_textarea(',
	'id="table_wblist"',
	"id:'ss_wan_white_ip'",
	"id:'ss_wan_white_domain'",
	"id:'ss_wan_black_ip'",
	"id:'ss_wan_black_domain'"
]) {
	assert.ok(ASP.includes(legacyAnchor), 'legacy 3.6.10 anchor must remain intact: ' + legacyAnchor);
}

const cssMatch = ASP.match(/\.fss4-wb-mount[\s\S]*?@media \(max-width: 760px\)\{[\s\S]*?\.fss4-wb-mount[\s\S]*?\}/);
assert.ok(cssMatch, 'scoped .fss4-wb-* CSS with 760px media query missing');
assert.ok(cssMatch[0].includes('overflow-wrap:anywhere') && cssMatch[0].includes('word-break:break-word'));
assert.ok(!/fss4-wb-[^{]*\{[^}]*width:\s*([89]\d\d|\d{4,})px/.test(cssMatch[0]), 'no fixed width > 760px on .fss4-wb-*');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-wblist-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'fss4-wblist-page-script missing');
const bootSrc = scriptMatch[1];
for (const bad of ['.innerHTML', 'insertAdjacentHTML', '<%', 'dummy_script', 'push_data(', 'push_data_ws(', 'save(', 'fss4_draft_get_session(']) {
	assert.ok(!bootSrc.includes(bad), 'forbidden token in fss4-wblist-page-script: ' + bad);
}
assert.ok(bootSrc.includes('navigateHash'), 'bootstrap must use real Fss4Nav.navigateHash');
new vm.Script(bootSrc, {filename: 'fss4-wblist-page-script.js'});
new vm.Script(bootSrc.split(/\r?\n/).filter(l => !/^\s*\/\//.test(l)).join('\n'), {filename: 'fss4-wblist-page-script.release.js'});

const SECRET_PW = 'PageWbSecret!2026';
const SECRET_URI = 'https://alice:topsecret@sub.wb.invalid/profile?token=tok_abc987654';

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
function findField(root, fieldKey) {
	const list = findAll(root, el => el.getAttribute && el.getAttribute('data-fss4-wb-field') === fieldKey);
	assert.ok(list.length === 1, 'expected exactly 1 textarea for ' + fieldKey + ', got ' + list.length);
	return list[0];
}
function findActionBtn(root, action, extraAttr, extraVal) {
	const list = findAll(root, el => {
		if (String(el.tagName || '').toLowerCase() !== 'button' || !el.getAttribute) return false;
		if (el.getAttribute('data-fss4-wb-action') !== action) return false;
		if (extraAttr && el.getAttribute(extraAttr) !== extraVal) return false;
		return true;
	});
	assert.ok(list.length > 0, 'button not found: ' + action + (extraVal ? (' ' + extraVal) : ''));
	return list[0];
}
function findNavBtn(root, target) {
	const list = findAll(root, el => el.getAttribute && el.getAttribute('data-fss4-wb-nav') === target);
	assert.ok(list.length > 0, 'nav button not found: ' + target);
	return list[0];
}
function triggerEl(el, type, evObj) {
	const ev = Object.assign({
		type,
		target: el,
		currentTarget: el,
		defaultPrevented: false,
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
	if (typeof el.click === 'function' && type === 'click') {
		el.click();
		return ev;
	}
	return ev;
}

/* Guard every newly created element inside #fss4-wb-wan so ANY innerHTML access throws immediately! */
function enforceNoInnerHtmlOnSubtree(rootEl) {
	const origCreate = rootEl.ownerDocument.createElement.bind(rootEl.ownerDocument);
	let guarded = false;
	return {
		enable() {
			if (guarded) return;
			guarded = true;
			rootEl.ownerDocument.createElement = function(tag) {
				const el = origCreate(tag);
				Object.defineProperty(el, '__wbCreated', {value: true, configurable: true});
				Object.defineProperty(el, 'innerHTML', {
					configurable: true,
					get() { throw new Error('innerHTML read is forbidden inside fss4-wblist'); },
					set() { throw new Error('innerHTML write is forbidden inside fss4-wblist'); }
				});
				if (typeof el.setSelectionRange !== 'function') {
					el.selectionStart = 0;
					el.selectionEnd = 0;
					el.setSelectionRange = function(a, b) {
						this.selectionStart = a;
						this.selectionEnd = b;
					};
				}
				const origFocus = typeof el.focus === 'function' ? el.focus.bind(el) : null;
				el.focus = function() {
					el._focusCalls = (el._focusCalls || 0) + 1;
					if (el.ownerDocument) el.ownerDocument.activeElement = el;
					if (origFocus) origFocus();
				};
				return el;
			};
		},
		restore() {
			if (!guarded) return;
			guarded = false;
			rootEl.ownerDocument.createElement = origCreate;
		}
	};
}

function makeRealAspSandbox({navEnabled = true, hash = '#wan', dbSs = null, dbFss = null, dbAcl = null, pkgType = 'full'} = {}) {
	const {win, doc, scheduler} = HARNESS.createMiniWindow({hash});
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

	const wbRoot = doc.createElement('div');
	wbRoot.setAttribute('id', 'fss4-wblist-root');
	wbRoot.style.display = 'none';
	const wbMount = doc.createElement('div');
	wbMount.setAttribute('id', 'fss4-wb-wan');
	wbMount.setAttribute('data-fss4-wb-route', 'wan');
	wbMount.style.display = 'none';
	wbRoot.appendChild(wbMount);
	doc.body.appendChild(wbRoot);

	let legacyWrites = 0;
	const forbid = () => { legacyWrites++; throw new Error('legacy DBus write called'); };

	const b64 = s => Buffer.from(String(s), 'utf8').toString('base64');
	const defaultDbSs = {
		ss_basic_enable: '1',
		ss_basic_mode: '2',
		ss_basic_dns_plan: '1',
		ss_basic_proxy_ipv6: '1',
		ss_wan_white_ip: b64('# keep direct ?\n# ref https://example.org/list\n203.0.113.10\n2001:db8:1::10'),
		ss_wan_white_domain: b64('# direct dom\ndirect.invalid\nshared.invalid'),
		ss_wan_black_ip: b64('# proxy ip\n198.51.100.10\n2001:db8:2::10'),
		ss_wan_black_domain: b64('# proxy dom\nproxy.invalid\nshared.invalid'),
		ss_basic_password: SECRET_PW,
		ss_online_links: SECRET_URI,
		ss_basic_naive_server: 'hidden.naive.invalid'
	};

	win.db_ss = dbSs !== null ? dbSs : defaultDbSs;
	win.db_fss = dbFss !== null ? dbFss : {fss_data_schema: '2'};
	win.db_acl = dbAcl !== null ? dbAcl : {};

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
	win.save = forbid;
	win.fetch = forbid;
	win.XMLHttpRequest = function() { return {open: forbid, send: forbid}; };
	win.setTimeout = scheduler.setTimeout;
	win.clearTimeout = scheduler.clearTimeout;
	win.is_fss4_nav_enabled = () => navEnabled && Boolean(win.Fss4Nav && win.Fss4Nav.isEnabled());

	const ctx = vm.createContext(win);
	/* Load ALL /res/fss4-*.js scripts in EXACT Module_shadowsocks.asp order! */
	for (const scriptName of aspFss4Scripts) {
		vm.runInContext(fs.readFileSync(path.join(RES_DIR, scriptName), 'utf8'), ctx, {filename: scriptName});
	}
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-wblist-page-script.js'});

	assert.ok(win.Fss4Routes && win.Fss4Acl && win.Fss4Wblist, 'Fss4Routes/Fss4Acl/Fss4Wblist must boot cleanly in exact ASP script order');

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

	const noInnerGuard = enforceNoInnerHtmlOnSubtree(wbMount);
	return {win, doc, scheduler, navCtrl, wbMount, noInnerGuard, getLegacyWrites: () => legacyWrites, dbBefore: JSON.stringify(win.db_ss)};
}

function runPageTests() {
	/* 1. Fresh install / empty DBus opens cleanly with ZERO auto-loaded demo fixtures & ZERO DBus writes */
	const fresh = makeRealAspSandbox({navEnabled: true, hash: '#wan', dbSs: {}, dbFss: {}, dbAcl: {}});
	fresh.noInnerGuard.enable();
	fresh.win.Fss4WblistPage.init({});
	fresh.win.fss4_wblist_sync_from_dbus();
	assert.equal(fresh.win.Fss4WblistPage.isNavHosted(), false, 'classic #fss4-page-wblist host is retired in 13-page nav');
	assert.ok(fresh.doc.getElementById('fss4-page-ip-lists'), 'canonical #fss4-page-ip-lists container exists');
	assert.equal(fresh.doc.getElementById('fss4-page-wblist'), null, 'retired classic #fss4-page-wblist container absent');
	const freshWanRoute = fresh.win.Fss4Nav.resolveRoute('#wan');
	assert.equal(freshWanRoute.pageId, 'ip-lists');
	assert.equal(freshWanRoute.canonicalHash, '#lists');
	fresh.win.Fss4WblistPage.show();
	assert.equal(fresh.doc.getElementById('fss4-wblist-root').style.display, 'block', 'module falls back to standalone root when classic nav host is absent');
	const fMgr = fresh.win.Fss4WblistPage.getManager();
	for (const k of fresh.win.Fss4Wblist.LIST_KEYS) {
		assert.equal(fMgr.getLists()[k], '', 'empty DBus must open empty list without auto demo fixture: ' + k);
	}
	assert.equal(fresh.getLegacyWrites(), 0);
	fresh.noInnerGuard.restore();
	fresh.navCtrl.stop();

	/* 2. Live hydrated #wan under 13-page nav (canonical container exists, classic host retired, module root fallback) with strict no-innerHTML DOM! */
	const box = makeRealAspSandbox({navEnabled: true, hash: '#wan', pkgType: 'lite'});
	box.noInnerGuard.enable();
	box.win.Fss4WblistPage.init({
		unrelatedDrafts: {
			ss_basic_proxy_ipv6: {before: '0', after: '1'},
			ss_basic_proxy_ipv6_node: {before: '', after: '41'}
		}
	});
	box.win.fss4_wblist_sync_from_dbus();
	box.win.Fss4WblistPage.show();

	const canonicalListsSec = box.doc.getElementById('fss4-page-ip-lists');
	assert.ok(canonicalListsSec, 'canonical #fss4-page-ip-lists container exists');
	assert.equal(box.doc.getElementById('fss4-page-wblist'), null, 'retired classic #fss4-page-wblist container absent');
	assert.equal(box.win.Fss4WblistPage.isNavHosted(), false);
	const boxWanRoute = box.win.Fss4Nav.resolveRoute('#wan');
	assert.equal(boxWanRoute.pageId, 'ip-lists');
	assert.equal(boxWanRoute.canonicalHash, '#lists');
	const wbRoot = box.doc.getElementById('fss4-wblist-root');
	assert.equal(findAll(wbRoot, el => el === box.wbMount).length, 1, '#fss4-wb-wan must mount once inside #fss4-wblist-root fallback');

	const mgr = box.win.Fss4WblistPage.getManager();
	const domText = box.wbMount.textContent;
	assert.ok(domText.includes('优先直连（旧：白名单'));
	assert.ok(domText.includes('强制代理（旧：黑名单'));
	assert.ok(domText.includes('定制规则合集（#custom）'));
	assert.ok(domText.includes('LIST_CONFLICT'));
	assert.ok(!domText.includes(SECRET_PW) && !domText.includes(SECRET_URI) && !domText.includes('topsecret'), 'secrets must NEVER leak into #wan DOM');
	assert.equal(mgr.getHiddenPreservedKv().ss_basic_naive_server.preserved, true, 'Lite mode preserves Full-only hidden keys');

	/* 3. Focus, caret & IME preservation while typing + keyboard return to offending line #2! */
	const taBlackIp = findField(box.wbMount, 'ss_wan_black_ip');
	const taWhiteIp = findField(box.wbMount, 'ss_wan_white_ip');
	const taWhiteDom = findField(box.wbMount, 'ss_wan_white_domain');
	const taBlackDom = findField(box.wbMount, 'ss_wan_black_domain');
	const origWhiteIpText = taWhiteIp.value;
	const origWhiteDomText = taWhiteDom.value;
	const origBlackDomText = taBlackDom.value;
	/* Cluster 1 + 4: Base64 containing '/' decoded via rawKvBase64: true AND non-secret comment link preserved! */
	assert.ok(origWhiteIpText.includes('# keep direct ?') && origWhiteIpText.includes('# ref https://example.org/list'),
		'live Base64 containing / and non-secret # ref https://example.org/list must hydrate verbatim');

	/* Cluster 4: reset-list preserves non-secret reference link verbatim AND never leaks secrets */
	taWhiteIp.value = '192.0.2.99';
	triggerEl(taWhiteIp, 'input');
	findActionBtn(box.wbMount, 'reset-list', 'data-fss4-wb-list', 'ss_wan_white_ip').click();
	assert.ok(taWhiteIp.value.includes('# ref https://example.org/list'), 'reset-list must preserve non-secret reference comment verbatim');

	/* Simulate IME composition + live typing of invalid line #2: 192.0.2.0/33 */
	taBlackIp.focus();
	triggerEl(taBlackIp, 'compositionstart');
	taBlackIp.value = '198.51.100.10\n192.0.2.0/3';
	taBlackIp.selectionStart = taBlackIp.selectionEnd = taBlackIp.value.length;
	triggerEl(taBlackIp, 'input');
	assert.equal(findField(box.wbMount, 'ss_wan_black_ip'), taBlackIp, 'textarea node MUST NOT be recreated during composition');

	taBlackIp.value = '198.51.100.10\n192.0.2.0/33';
	taBlackIp.selectionStart = taBlackIp.selectionEnd = taBlackIp.value.length;
	triggerEl(taBlackIp, 'compositionend');
	assert.equal(findField(box.wbMount, 'ss_wan_black_ip'), taBlackIp, 'textarea node MUST remain identical after compositionend');
	assert.equal(taBlackIp.selectionStart, taBlackIp.value.length, 'caret position must not reset while typing');
	assert.ok(box.wbMount.textContent.includes('第 2 行') && box.wbMount.textContent.includes('192.0.2.0/33'));
	assert.equal(mgr.precheck().canApply, false);

	/* Keyboard return (Enter keydown on error jump button) jumps straight to line #2 offsets & focuses taBlackIp! */
	const jumpBtn = findActionBtn(box.wbMount, 'jump-line', 'data-fss4-wb-line', '2');
	const focusBefore = taBlackIp._focusCalls || 0;
	triggerEl(jumpBtn, 'keydown', {key: 'Enter'});
	assert.ok((taBlackIp._focusCalls || 0) > focusBefore, 'keyboard Enter must focus offending textarea');
	assert.equal(box.doc.activeElement, taBlackIp);
	const expectedOff = box.win.Fss4Wblist.computeLineOffsets(taBlackIp.value, 2);
	assert.equal(taBlackIp.selectionStart, expectedOff.start, 'selectionStart must land on exact start of line #2');
	assert.equal(taBlackIp.selectionEnd, expectedOff.end, 'selectionEnd must land on exact end of line #2');

	/* Other 3 lists & unrelated IPv6 #82 drafts remain 100% preserved! */
	assert.equal(taWhiteIp.value, origWhiteIpText);
	assert.equal(taWhiteDom.value, origWhiteDomText);
	assert.equal(taBlackDom.value, origBlackDomText);
	assert.equal(mgr.getUnrelatedDrafts().ss_basic_proxy_ipv6.after, '1');
	assert.equal(mgr.getUnrelatedDrafts().ss_basic_proxy_ipv6_node.after, '41');

	/* Also verify IPv6 /129 line #2 rejection then /32 fix */
	taBlackIp.value = '2001:db8::1\n2001:db8::/129';
	triggerEl(taBlackIp, 'input');
	assert.equal(mgr.precheck().canApply, false);
	assert.equal(mgr.validate('live').firstError.lineNumber, 2);
	assert.equal(mgr.validate('submit').firstError.lineNumber, 2);
	taBlackIp.value = '2001:db8::1\n2001:db8::/32';
	triggerEl(taBlackIp, 'input');
	assert.equal(mgr.precheck().canApply, true);

	/* 4. Clear-single-box isolation: clear ONLY ss_wan_black_ip, other 3 lists & IPv6 drafts untouched! */
	findActionBtn(box.wbMount, 'clear-list', 'data-fss4-wb-list', 'ss_wan_black_ip').click();
	assert.equal(taBlackIp.value, '');
	assert.equal(mgr.getLists().ss_wan_black_ip, '');
	assert.equal(mgr.getLists().ss_wan_white_ip, origWhiteIpText);
	assert.equal(mgr.getLists().ss_wan_white_domain, origWhiteDomText);
	assert.equal(mgr.getLists().ss_wan_black_domain, origBlackDomText);
	assert.equal(mgr.getUnrelatedDrafts().ss_basic_proxy_ipv6.after, '1');

	/* Cancel restores exact saved raw text including comments & shared.invalid conflict without mutating db_ss */
	findActionBtn(box.wbMount, 'cancel-all').click();
	assert.ok(taBlackIp.value.includes('# proxy ip') && taBlackIp.value.includes('198.51.100.10'));
	assert.equal(box.getLegacyWrites(), 0);
	assert.equal(JSON.stringify(box.win.db_ss), box.dbBefore);

	/* 5. XSS literal textContent check (no injected DOM elements!) */
	taWhiteDom.value = '<img src=x onerror=alert(1)>.invalid';
	triggerEl(taWhiteDom, 'input');
	assert.equal(findAll(box.wbMount, el => String(el.tagName || '').toLowerCase() === 'img').length, 0);
	findActionBtn(box.wbMount, 'reset-list', 'data-fss4-wb-list', 'ss_wan_white_domain').click();

	/* 6. REAL Fss4Nav.navigateHash resolves legacy jump targets (#devices, #dig, #diag) to canonical 13-page routes */
	box.noInnerGuard.restore(); /* Fss4Nav itself uses innerHTML when rendering other pages */
	findNavBtn(box.wbMount, 'devices').click();
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'device-access');
	const devHashRoute = box.win.Fss4Nav.resolveRoute(box.win.location.hash);
	assert.equal(devHashRoute.pageId, 'device-access');
	assert.equal(devHashRoute.canonicalHash, '#devices');
	assert.equal(devHashRoute.params.source, 'wan');
	assert.ok(box.win.location.hash.startsWith('#devices?'));

	box.navCtrl.navigateHash('#wan');
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'ip-lists', '#wan canonicalizes to ip-lists');
	findNavBtn(box.wbMount, 'dig').click();
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'diag-path');
	const digHashRoute = box.win.Fss4Nav.resolveRoute(box.win.location.hash);
	assert.equal(digHashRoute.pageId, 'diag-path');
	assert.equal(digHashRoute.canonicalHash, '#diag');
	assert.equal(digHashRoute.params.tab, 'dns');
	assert.ok(box.win.location.hash.startsWith('#diag?'));

	box.navCtrl.navigateHash('#wan');
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'ip-lists');
	findNavBtn(box.wbMount, 'diag').click();
	assert.equal(box.navCtrl.getDiagnostics().activePageId, 'diag-path');
	const diagHashRoute = box.win.Fss4Nav.resolveRoute(box.win.location.hash);
	assert.equal(diagHashRoute.pageId, 'diag-path');
	assert.equal(diagHashRoute.canonicalHash, '#diag');
	assert.equal(diagHashRoute.params.source, 'wan');
	assert.ok(box.win.location.hash.startsWith('#diag?'));
	assert.equal(box.getLegacyWrites(), 0);
	box.navCtrl.stop();

	/* 7. Standalone mode: history.pushState/replaceState wrapper + unmount restores originals + unique mount IDs */
	const stand = makeRealAspSandbox({navEnabled: false, hash: ''});
	let pushCalls = 0;
	let replaceCalls = 0;
	const origPush = function(_s, _t, url) { pushCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	const origReplace = function(_s, _t, url) { replaceCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	stand.win.history.pushState = origPush;
	stand.win.history.replaceState = origReplace;

	stand.win.Fss4WblistPage.init({});
	assert.notEqual(stand.win.history.pushState, origPush, 'init must wrap history.pushState');
	assert.notEqual(stand.win.history.replaceState, origReplace, 'init must wrap history.replaceState');

	stand.win.history.pushState({}, '', '#wan?from=test');
	assert.equal(pushCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-wblist-root').style.display, 'block');
	assert.equal(stand.doc.getElementById('fss4-wb-wan').style.display, 'block');

	stand.win.history.replaceState({}, '', '#home');
	assert.equal(replaceCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-wblist-root').style.display, 'none');

	/* Unique dynamic IDs never collide with static ASP ss_wan_* IDs or sibling mounts! */
	const staticIds = new Set(['ss_wan_white_ip', 'ss_wan_white_domain', 'ss_wan_black_ip', 'ss_wan_black_domain']);
	const mA = stand.doc.createElement('div');
	const mB = stand.doc.createElement('div');
	const hA = stand.win.Fss4Wblist.mountWblist(mA, {document: stand.doc, manager: stand.win.Fss4WblistPage.getManager()});
	const hB = stand.win.Fss4Wblist.mountWblist(mB, {document: stand.doc, manager: stand.win.Fss4WblistPage.getManager()});
	const idsA = findAll(mA, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	const idsB = findAll(mB, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	assert.ok(idsA.length >= 4 && idsB.length >= 4);
	for (const id of idsA) {
		assert.ok(!staticIds.has(id), 'dynamic ID must not collide with static ASP ID: ' + id);
		assert.ok(!idsB.includes(id), 'sibling mounts must have unique IDs: ' + id);
	}
	hA.unmount();
	hB.unmount();

	assert.equal(stand.win.Fss4WblistPage.unmount(), true);
	assert.equal(stand.win.history.pushState, origPush, 'unmount must restore history.pushState');
	assert.equal(stand.win.history.replaceState, origReplace, 'unmount must restore history.replaceState');

	/* Cluster 3: Stacked outer wrapper on history.pushState/replaceState survives unmount() without clobbering or TypeError! */
	stand.win.Fss4WblistPage.init({});
	const wbWrappedPush = stand.win.history.pushState;
	const wbWrappedReplace = stand.win.history.replaceState;
	let outerPushCalls = 0;
	let outerReplaceCalls = 0;
	const outerPush = function() { outerPushCalls += 1; return wbWrappedPush.apply(this, arguments); };
	const outerReplace = function() { outerReplaceCalls += 1; return wbWrappedReplace.apply(this, arguments); };
	stand.win.history.pushState = outerPush;
	stand.win.history.replaceState = outerReplace;

	assert.equal(stand.win.Fss4WblistPage.unmount(), true);
	assert.equal(stand.win.history.pushState, outerPush, 'unmount must NOT overwrite an outer history.pushState wrapper');
	assert.equal(stand.win.history.replaceState, outerReplace, 'unmount must NOT overwrite an outer history.replaceState wrapper');
	/* Calling outer wrapper after unmount delegates safely via closure without TypeError or triggering syncRoute! */
	stand.win.history.pushState({}, '', '#wan');
	stand.win.history.replaceState({}, '', '#home');
	assert.equal(outerPushCalls, 1);
	assert.equal(outerReplaceCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-wblist-root').style.display, 'none', 'unmounted wrapper must not re-show #fss4-wblist-root');
	assert.equal(stand.getLegacyWrites(), 0);

	/* Cluster 1 + 4 page test: corrupted Base64 in live db_ss fails closed via rawKvBase64: true, AND secret in saved list stays scrubbed after reset-list! */
	const secBox = makeRealAspSandbox({
		navEnabled: true,
		hash: '#wan',
		dbSs: {
			ss_basic_enable: '1',
			ss_basic_mode: '2',
			ss_basic_password: SECRET_PW,
			ss_acl_match_1: '1',
			ss_acl_ip_1: '192.168.50.77',
			ss_acl_name_1: 'Router ' + SECRET_PW,
			ss_acl_mode_1: '2',
			ss_acl_port_1: 'all',
			ss_acl_udp_1: '0',
			ss_acl_quic_1: '0',
			ss_wan_white_ip: Buffer.from('# ref https://example.org/list\n# ' + SECRET_PW + '\n203.0.113.10', 'utf8').toString('base64'),
			ss_wan_black_ip: '!!!corrupt-base64!!!'
		}
	});
	secBox.win.Fss4WblistPage.init({});
	secBox.win.fss4_wblist_sync_from_dbus();
	const secMgr = secBox.win.Fss4WblistPage.getManager();
	assert.equal(secMgr.precheck().canApply, false, 'live corrupt Base64 in db_ss must fail closed');
	assert.equal(secMgr.precheck().validation.firstError.code, 'INVALID_BASE64_PAYLOAD');
	assert.equal(secMgr.validateSubmit().ok, false, 'live corrupt Base64 validateSubmit() must fail closed');
	assert.equal(secMgr.validateSubmit().firstError.code, 'INVALID_BASE64_PAYLOAD');
	/* Verify readAclFromDbus() + compileRoutes()/traceRoute() never leak DBus password from ss_acl_name_1 */
	const secCompileJson = JSON.stringify({
		compiled: secMgr.compileRoutes(),
		traced: secMgr.traceRoute({source4: '192.168.50.77', domain: 'example.invalid', family: '4'})
	});
	assert.ok(!secCompileJson.includes(SECRET_PW), 'readAclFromDbus/compileRoutes/traceRoute must redact DBus password');
	const secTaWhite = findField(secBox.wbMount, 'ss_wan_white_ip');
	assert.ok(secTaWhite.value.includes('# ref https://example.org/list'), 'non-secret reference link kept on open');
	assert.ok(!secTaWhite.value.includes(SECRET_PW), 'DBus password scrubbed in textarea on open');
	/* Split-token secret in DOM textarea must never leak in .fss4-wb-err-text or anywhere in DOM */
	const SPLIT_TOK = 'tok_live_abc123456';
	const SPLIT_PASS = 'MyInlinePass999';
	secTaWhite.value = 'Authorization: Bearer ' + SPLIT_TOK + '\npassword: ' + SPLIT_PASS;
	triggerEl(secTaWhite, 'input');
	const errTextNodes = findAll(secBox.wbMount, n => (n.className || '').includes('fss4-wb-err-text'));
	assert.ok(errTextNodes.length >= 1, 'split-token invalid lines must render .fss4-wb-err-text');
	const errTextAll = errTextNodes.map(n => n.textContent).join('\n');
	assert.ok(!errTextAll.includes(SPLIT_TOK), 'split Bearer token must NOT leak in DOM .fss4-wb-err-text');
	assert.ok(!errTextAll.includes(SPLIT_PASS), 'split password token must NOT leak in DOM .fss4-wb-err-text');
	assert.ok(!secBox.wbMount.textContent.includes(SPLIT_TOK), 'split Bearer token must NOT leak anywhere in DOM');
	assert.ok(!secBox.wbMount.textContent.includes(SPLIT_PASS), 'split password token must NOT leak anywhere in DOM');
	/* Also verify split-token secret in domain textarea */
	const secTaBlackDom = findField(secBox.wbMount, 'ss_wan_black_domain');
	secTaBlackDom.value = 'Authorization: Bearer ' + SPLIT_TOK + '\npassword: ' + SPLIT_PASS;
	triggerEl(secTaBlackDom, 'input');
	assert.ok(!secBox.wbMount.textContent.includes(SPLIT_TOK), 'split Bearer token in domain box must NOT leak in DOM');
	assert.ok(!secBox.wbMount.textContent.includes(SPLIT_PASS), 'split password token in domain box must NOT leak in DOM');
	findActionBtn(secBox.wbMount, 'reset-list', 'data-fss4-wb-list', 'ss_wan_white_ip').click();
	assert.ok(secTaWhite.value.includes('# ref https://example.org/list'), 'non-secret reference link kept after reset-list');
	assert.ok(!secTaWhite.value.includes(SECRET_PW), 'DBus password stays scrubbed after reset-list');
	assert.ok(!secBox.wbMount.textContent.includes(SECRET_PW));
	assert.equal(secBox.getLegacyWrites(), 0);
	secBox.navCtrl.stop();
}

runPageTests();
console.log('tests/fss4_page_wblist.js: all checks passed');
