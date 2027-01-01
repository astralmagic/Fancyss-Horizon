#!/usr/bin/env node
/* Page mount, exact ASP script-order loading (incl. fss4-acl.js -> fss4-routes.js), real #84 Fss4Nav integration,
 * live Schema 2 DBus hydration with zero secret leakage, typing focus/IME continuity, Firefox DnD,
 * #rules/#library/#custom interactions, zero-write custom preset lifecycle, and legacy preservation tests (#87). */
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
const RULES_NG2_ROOT = path.join(ROOT, 'fancyss', 'ss', 'rules_ng2');
const HARNESS = require(path.join(ROOT, 'tests', 'fss4_dom_harness.js'));

/* 1. Static ASP integrity, BOM/LF, exact script order (fss4-acl.js BEFORE fss4-routes.js), zero static inputs, zero data-fss4-hash, legacy preservation. */
assert.ok(ASP_BUF.slice(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP_BUF.includes(Buffer.from('\r\n')), 'Module_shadowsocks.asp must stay LF-only');

const aspFss4Scripts = Array.from(ASP.matchAll(/<script[^>]+src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(aspFss4Scripts.includes('fss4-acl.js'), 'ASP must load /res/fss4-acl.js');
assert.ok(aspFss4Scripts.includes('fss4-routes.js'), 'ASP must load /res/fss4-routes.js');
assert.ok(aspFss4Scripts.includes('fss4-shunt-rules.js'), 'ASP must load /res/fss4-shunt-rules.js');
assert.ok(aspFss4Scripts.indexOf('fss4-acl.js') < aspFss4Scripts.indexOf('fss4-routes.js'),
	'fss4-acl.js MUST load before fss4-routes.js so browser Fss4Routes initializes');
assert.ok(aspFss4Scripts.indexOf('fss4-transport.js') < aspFss4Scripts.indexOf('fss4-shunt-rules.js'),
	'fss4-shunt-rules.js must load after fss4-transport.js');
assert.equal(aspFss4Scripts.filter(x => x === 'fss4-shunt-rules.js').length, 1);

const rootBlock = ASP.match(/<div id="fss4-shunt-rules-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlock, 'fss4-shunt-rules-root mount block missing');
assert.ok(rootBlock[0].includes('data-fss4-shunt-route="rules"'));
assert.ok(rootBlock[0].includes('data-fss4-shunt-route="library"'));
assert.ok(rootBlock[0].includes('data-fss4-shunt-route="custom"'));
assert.ok(!/data-fss4-hash/.test(rootBlock[0]), 'shunt mount divs must NEVER carry data-fss4-hash');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlock[0]), 'shunt mount HTML must contain ZERO static input/select/textarea controls (#93 330/308 invariant)');
assert.ok(ASP.includes('fss4_shunt_rules_sync_from_dbus'));

for (const legacyFn of [
	'function init_shunt_preset_map(',
	'function normalize_shunt_rule(',
	'function normalize_shunt_custom_preset(',
	'function render_shunt_rule_list(',
	'function open_shunt_rule_editor(',
	'function delete_shunt_rule(',
	'function open_shunt_custom_presets_manager(',
	'function delete_shunt_custom_preset_from_form(',
	'function save_shunt_custom_preset_from_form(',
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 shunt function must remain intact: ' + legacyFn);
}

const styleMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-shunt-mount[\s\S]*?)<\/style>/);
assert.ok(styleMatch && styleMatch[1].includes('@media (max-width: 760px)'));
assert.ok(!/fss4-shunt-mount[^{]*\{[^}]*width:\s*([89]\d\d|\d{4,})px/.test(styleMatch[1]));

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-shunt-rules-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'fss4-shunt-rules-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!/\b(push_data|push_data_ws|dummy_script|persist_shunt_custom_presets_state|delete_shunt_custom_preset_from_form|save_shunt_custom_preset_from_form)\s*\(/.test(bootSrc));
assert.ok(!bootSrc.includes('innerHTML'));
assert.ok(!bootSrc.includes('<%'));
assert.ok(bootSrc.includes('navigateHash'), 'bootstrap must use real Fss4Nav.navigateHash API');
assert.ok(!/\bFss4Nav\.navigate\s*\(/.test(bootSrc), 'bootstrap must NOT call nonexistent Fss4Nav.navigate()');
new vm.Script(bootSrc, {filename: 'fss4-shunt-rules-page-script.js'});
new vm.Script(bootSrc.split(/\r?\n/).filter(l => !/^\s*\/\//.test(l)).join('\n'), {filename: 'fss4-shunt-rules-page-script.release.js'});

const PW_SECRET = 'PageSecretPass!887766';
const SUB_SECRET = 'https://user:secret@sub.page.invalid/feed';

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
function findActionBtn(root, action) {
	const list = findAll(root, el => String(el.tagName || '').toLowerCase() === 'button' && el.getAttribute && el.getAttribute('data-fss4-sr-action') === action);
	assert.ok(list.length > 0, 'button not found for action=' + action);
	return list[0];
}
function findField(root, field) {
	const list = findAll(root, el => el.getAttribute && el.getAttribute('data-fss4-shunt-field') === field);
	assert.ok(list.length > 0, 'field not found: ' + field);
	return list[0];
}
function triggerEl(el, type, evObj) {
	const ev = Object.assign({
		type,
		target: el,
		currentTarget: el,
		defaultPrevented: false,
		preventDefault() { this.defaultPrevented = true; },
		stopPropagation() {},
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

/* Build a sandbox loading ALL /res/fss4-*.js scripts in EXACT Module_shadowsocks.asp order + REAL fss4-nav.js! */
function makeRealAspSandbox({navEnabled = true, hash = '#rules', rules = null, customPresets = null, includeShuntStateMutation = false} = {}) {
	const {win, doc, scheduler} = HARNESS.createMiniWindow({hash});
	win.window = win;
	win.self = win;
	win.top = win;
	win.globalThis = win;
	win.document = doc;
	win.PKG_TYPE = 'full';
	win.PKG_ARCH = 'hnd_v8';
	win.PKG_NAME = 'fancyss';
	win.PKG_EXTA = '';
	win.console = console;

	const $ = HARNESS.createJQueryLite(win, doc);
	win.$ = win.jQuery = $;
	win.E = id => (typeof id === 'string' ? doc.getElementById(id) : id);
	win.showhide = (id, show) => { const el = doc.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };

	/* Build minimal legacy DOM containers so REAL Fss4Nav.createController().start() mounts cleanly! */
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

	const sRoot = doc.createElement('div');
	sRoot.setAttribute('id', 'fss4-shunt-rules-root');
	sRoot.style.display = 'none';
	for (const [id, route] of [
		['fss4-shunt-rules-main', 'rules'],
		['fss4-shunt-presets-main', 'library'],
		['fss4-shunt-custom-main', 'custom'],
	]) {
		const m = doc.createElement('div');
		m.setAttribute('id', id);
		m.setAttribute('data-fss4-shunt-route', route);
		m.style.display = 'none';
		sRoot.appendChild(m);
	}
	doc.body.appendChild(sRoot);

	let legacyWrites = 0;
	const forbid = () => { legacyWrites++; throw new Error('legacy DBus write called'); };

	const defaultCustom = customPresets !== null ? customPresets : [{
		id: 'custom_team',
		label: '团队常用',
		description: '团队内部服务',
		policy: 'proxy',
		domain_b64: Buffer.from('team.invalid\nfull:git.team.invalid\nkeyword:intranet', 'utf8').toString('base64'),
		ip_b64: Buffer.from('203.0.113.0/28', 'utf8').toString('base64'),
	}];
	const defaultRules = rules !== null ? rules : [
		{id: 'r_ai', enabled: '1', source: 'builtin', preset: 'ai', target_node_id: '1', target_node_identity: 'u1', ipv6_mode: 'node', ipv6_node_id: '2', ipv6_node_identity: 'u2', remark: 'AI'},
		{id: 'r_claude', enabled: '1', source: 'builtin', preset: 'claude', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit', remark: 'Claude / Anthropic'},
		{id: 'r_team', enabled: '1', source: 'builtin', preset: 'custom_team', target_node_id: '1', target_node_identity: 'u1', ipv6_mode: 'inherit', remark: '团队常用'},
	];

	/* Real Schema 2 Base64 JSON nodes WITH sensitive credentials that MUST be scrubbed! */
	const node1Doc = {_id: '1', type: '4', name: 'HK-1', _identity: 'u1', _source: 'A', server: 'hk1.secret.invalid', port: '443', xray_uuid: PW_SECRET};
	const node2Doc = {_id: '2', type: '4', name: 'JP-2', _identity: 'u2', _source: 'A', server: 'jp2.secret.invalid', port: '443', password: PW_SECRET};

	win.db_ss = {
		ss_basic_enable: '1',
		ss_basic_mode: '7',
		ss_basic_proxy_ipv6: '1',
		ss_basic_proxy_ipv6_outbound: 'node',
		ss_basic_proxy_ipv6_node: '2',
		ss_basic_proxy_ipv6_node_identity: 'u2',
		ss_basic_proxy_ipv6_priority: 'fallback',
		ss_basic_shunt_default_node: 'DIRECT',
		ss_basic_shunt_rules: Buffer.from(JSON.stringify(defaultRules), 'utf8').toString('base64'),
		ss_basic_shunt_custom_presets: Buffer.from(JSON.stringify(defaultCustom), 'utf8').toString('base64'),
		ss_basic_password: PW_SECRET,
		ss_online_links: SUB_SECRET,
		ss_subprof_1_url: SUB_SECRET,
	};
	win.db_fss = {
		fss_data_schema: '2',
		fss_node_current: '1',
		fss_node_current_identity: 'u1',
		fss_node_order: '1,2',
		fss_node_1: Buffer.from(JSON.stringify(node1Doc), 'utf8').toString('base64'),
		fss_node_2: Buffer.from(JSON.stringify(node2Doc), 'utf8').toString('base64'),
	};
	win.db_acl = {
		ss_acl_match_1: 'mac',
		ss_acl_mac_1: '02:00:00:00:00:26',
		ss_acl_mode_1: '7',
		ss_acl_port_1: 'all',
	};
	win.confs = {'1': {name: 'HK-1', type: '4'}, '2': {name: 'JP-2', type: '4'}}; /* Legacy confs intentionally stripped _identity! */
	/* Simulate legacy shuntRulesState mutating dangling targets if requested. */
	win.shuntRulesState = includeShuntStateMutation ? [] : defaultRules.slice();
	win.shuntCustomPresetsState = defaultCustom.slice();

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
	win.persist_shunt_custom_presets_state = forbid;
	win.delete_shunt_custom_preset_from_form = forbid;
	win.save_shunt_custom_preset_from_form = forbid;
	win.save = forbid;
	win.fetch = forbid;
	win.XMLHttpRequest = function() { return {open: forbid, send: forbid}; };
	win.setTimeout = scheduler.setTimeout;
	win.clearTimeout = scheduler.clearTimeout;
	win.is_fss4_nav_enabled = () => navEnabled && Boolean(win.Fss4Nav && win.Fss4Nav.isEnabled());

	const ctx = vm.createContext(win);
	/* Load ALL /res/fss4-*.js scripts in EXACT Module_shadowsocks.asp order (NO manual out-of-band injection!) */
	for (const scriptName of aspFss4Scripts) {
		const fp = path.join(RES_DIR, scriptName);
		vm.runInContext(fs.readFileSync(fp, 'utf8'), ctx, {filename: scriptName});
	}
	vm.runInContext(fs.readFileSync(path.join(RES_DIR, 'shunt_manifest.json.js'), 'utf8'), ctx, {filename: 'shunt_manifest.json.js'});
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-shunt-rules-page-script.js'});

	/* Verify Fss4Routes initialized cleanly from exact ASP script order! */
	assert.ok(win.Fss4Acl && typeof win.Fss4Acl.computeAclNormalizeModel === 'function', 'Fss4Acl loaded via ASP script order');
	assert.ok(win.Fss4Routes && typeof win.Fss4Routes.computeRoutesCompileDetailed === 'function', 'Fss4Routes loaded cleanly via ASP script order');

	let navCtrl = null;
	if (navEnabled) {
		navCtrl = win.Fss4Nav.createController({
			window: win, document: doc, location: win.location, history: win.history,
			setTimeout: scheduler.setTimeout, clearTimeout: scheduler.clearTimeout,
			ajax: () => ({abort() {}}),
		});
		win.Fss4Nav._setDefaultController(navCtrl);
		navCtrl.start();
	}

	return {win, doc, scheduler, navCtrl, getLegacyWrites: () => legacyWrites, dbBefore: JSON.stringify(win.db_ss)};
}

function runPageTests() {
	const realAiText = fs.readFileSync(path.join(RULES_NG2_ROOT, 'site', 'ai.txt'), 'utf8');
	const realClaudeText = fs.readFileSync(path.join(RULES_NG2_ROOT, 'site', 'claude.txt'), 'utf8');
	const realGcnText = fs.readFileSync(path.join(RULES_NG2_ROOT, 'site', 'google-cn.txt'), 'utf8');
	const assetMaterials = {siteAssets: {ai: realAiText, claude: realClaudeText, 'google-cn': realGcnText}};

	/* 1. REAL Fss4Nav integration, live Schema 2 hydration (preferring raw db_ss over mutated shuntRulesState),
	 * zero secret leakage, real Fss4Nav.navigateHash + pushState + query hash! */
	const nav = makeRealAspSandbox({navEnabled: true, hash: '#rules?from=test', includeShuntStateMutation: true});
	nav.win.Fss4ShuntRulesPage.init({
		assetMaterials,
		unrelatedDrafts: {ss_basic_dns_plan: {before: '1', after: '2'}},
	});
	nav.win.fss4_shunt_rules_sync_from_dbus();

	assert.equal(nav.win.Fss4ShuntRulesPage.isNavHosted(), true);
	const mgr = nav.win.Fss4ShuntRulesPage.getManager();
	/* Must have loaded all 3 rules from raw db_ss.ss_basic_shunt_rules even though win.shuntRulesState was empty! */
	assert.equal(mgr.getRules().length, 3, 'bootstrap must hydrate from raw db_ss.ss_basic_shunt_rules');
	/* Real Schema 2 Base64 node identities hydrated (not stripped win.confs)! */
	const vmR0 = mgr.getViewModel('rules');
	assert.deepEqual(Array.from(vmR0.availableNodes).map(n => [n.locator, n.identity]), [[1, 'u1'], [2, 'u2']]);
	/* Zero secret leaks into sanitized kv, snapshot, ViewModel, or DOM! */
	const mRules = nav.doc.getElementById('fss4-shunt-rules-main');
	const mPresets = nav.doc.getElementById('fss4-shunt-presets-main');
	const mCustom = nav.doc.getElementById('fss4-shunt-custom-main');
	const allRenderedAndState = JSON.stringify({
		kv: mgr.getSanitizedKv(),
		snap: mgr.buildRoutesSnapshot({view: 'draft'}).snapshot.kv,
		rulesText: mRules.textContent,
		libText: mPresets.textContent,
		customText: mCustom.textContent,
	});
	for (const sec of [PW_SECRET, SUB_SECRET, 'hk1.secret.invalid', 'jp2.secret.invalid', 'fss_node_1', 'ss_online_links']) {
		assert.ok(!allRenderedAndState.includes(sec), 'secret leaked in live hydrated page: ' + sec);
	}

	/* Verify mounts in canonical Fss4Nav containers and legacy route -> canonical page mapping */
	const pRules = nav.doc.getElementById('fss4-page-shunt-rules');
	assert.equal(findAll(pRules, el => el === mRules).length, 1);
	assert.equal(nav.doc.getElementById('fss4-page-shunt-presets'), null, 'retired #fss4-page-shunt-presets container absent');
	assert.equal(nav.doc.getElementById('fss4-page-shunt-custom'), null, 'retired #fss4-page-shunt-custom container absent');
	const libRoute = nav.win.Fss4Nav.resolveRoute('#library');
	assert.equal(libRoute.pageId, 'shunt-rules');
	assert.equal(libRoute.canonicalHash, '#rules');
	assert.equal(libRoute.params.tab, 'presets');
	const customRoute = nav.win.Fss4Nav.resolveRoute('#custom?edit=1');
	assert.equal(customRoute.pageId, 'shunt-rules');
	assert.equal(customRoute.canonicalHash, '#rules');
	assert.equal(customRoute.params.kind, 'custom');
	nav.win.Fss4ShuntRulesPage.getHandle('library').render();
	nav.win.Fss4ShuntRulesPage.getHandle('custom').render();

	/* Verify #rules renders fallback label, target selector, insert-position selector, and 44/44 potential shadowing! */
	assert.ok(mRules.textContent.includes('未命中兜底'));
	assert.ok(mRules.textContent.includes('潜在遮蔽') && mRules.textContent.includes('44/44') && mRules.textContent.includes('非流量命中率'));
	assert.ok(findField(mRules, 'add_target'), 'target node selector rendered');
	assert.ok(findField(mRules, 'add_position'), 'adjustable insert position selector rendered');

	/* Firefox DnD test: dragstart sets dataTransfer text/plain, dragover calls preventDefault, drop reorders, dragend clears! */
	const rowClaude = findAll(mRules, el => el.getAttribute && el.getAttribute('data-fss4-rule-id') === 'r_claude')[0];
	const rowAi = findAll(mRules, el => el.getAttribute && el.getAttribute('data-fss4-rule-id') === 'r_ai')[0];
	const dtStore = {};
	let dragoverPrevented = false;
	triggerEl(rowClaude, 'dragstart', {
		dataTransfer: {
			effectAllowed: '',
			setData(k, v) { dtStore[k] = v; },
			getData(k) { return dtStore[k] || ''; },
		},
	});
	assert.equal(dtStore['text/plain'], 'r_claude', 'Firefox DnD dragstart must call dataTransfer.setData("text/plain", ruleId)');
	triggerEl(rowAi, 'dragover', {preventDefault() { dragoverPrevented = true; }});
	assert.equal(dragoverPrevented, true, 'dragover must call preventDefault()');
	triggerEl(rowAi, 'drop', {
		dataTransfer: {getData(k) { return dtStore[k] || ''; }},
	});
	triggerEl(rowClaude, 'dragend', {});
	assert.deepEqual(Array.from(mgr.getRuleOrderIds()).slice(0, 2), ['r_claude', 'r_ai']);

	/* Verify empty proxy target is BLOCKED (TARGET_SELECTION_REQUIRED) in #rules add bar, and library handoff clears sticky pendingAddPresetId! */
	const presetSel0 = findField(mRules, 'add_preset');
	const actSel0 = findField(mRules, 'add_action');
	const targetSel0 = findField(mRules, 'add_target');
	presetSel0.value = 'openai';
	triggerEl(presetSel0, 'change');
	actSel0.value = 'proxy';
	triggerEl(actSel0, 'change');
	targetSel0.value = '';
	triggerEl(targetSel0, 'change');
	findActionBtn(mRules, 'append-rule').click();
	assert.equal(mgr.getRules().length, 3, 'clicking append-rule with action=proxy and empty target must NOT add unbound rule');
	assert.ok(mRules.textContent.includes('显式选择目标节点'), 'empty proxy target rejection must display explicit notice');

	/* Simulate #library handoff of a proxy preset -> sets pendingAddPresetId -> select target & append -> pendingAddPresetId cleared (never snaps back!) */
	const handoffRes = mgr.selectBuiltInPreset('openai');
	assert.equal(handoffRes.code, 'TARGET_SELECTION_REQUIRED');
	assert.equal(mgr.getViewModel('rules').pendingAddPresetId, 'openai');
	nav.win.Fss4ShuntRulesPage.getHandle('rules').render();
	assert.equal(findField(mRules, 'add_preset').value, 'openai');
	const targetSel1 = findField(mRules, 'add_target');
	targetSel1.value = '2';
	triggerEl(targetSel1, 'change');
	findActionBtn(mRules, 'append-rule').click();
	assert.equal(mgr.getRules().length, 4);
	assert.equal(mgr.getRules()[3].preset, 'openai');
	assert.equal(mgr.getRules()[3].target_node_id, '2');
	assert.equal(mgr.getViewModel('rules').pendingAddPresetId, null, 'successful append must clear pendingAddPresetId');
	const presetSelAfter = findField(mRules, 'add_preset');
	presetSelAfter.value = 'netflix';
	triggerEl(presetSelAfter, 'change');
	nav.win.Fss4ShuntRulesPage.getHandle('rules').render();
	assert.equal(findField(mRules, 'add_preset').value, 'netflix', 'add_preset must NOT snap back to previous pendingAddPresetId');

	/* Append direct google-cn via DOM controls -> lands at END (position 5), never index 0! */
	const presetSel = findField(mRules, 'add_preset');
	const actSel = findField(mRules, 'add_action');
	presetSel.value = 'google-cn';
	triggerEl(presetSel, 'change');
	actSel.value = 'direct';
	triggerEl(actSel, 'change');
	findActionBtn(mRules, 'append-rule').click();
	assert.equal(mgr.getRules().length, 5);
	assert.equal(mgr.getRules()[4].preset, 'google-cn');

	/* 2. REAL Fss4Nav navigation to #library, typing continuity (SAME input element!), and jump-existing -> #rules via real Fss4Nav.navigateHash! */
	nav.navCtrl.navigateHash('#library');
	assert.equal(nav.navCtrl.getDiagnostics().activePageId, 'shunt-rules');
	nav.win.Fss4ShuntRulesPage.getHandle('library').render();
	assert.ok(mPresets.textContent.includes('40 组'));

	const libSearchBefore = findField(mPresets, 'library_search');
	libSearchBefore.value = 'clau';
	triggerEl(libSearchBefore, 'input');
	libSearchBefore.value = 'claude';
	triggerEl(libSearchBefore, 'input');
	const libSearchAfter = findField(mPresets, 'library_search');
	assert.equal(libSearchBefore, libSearchAfter, 'typing in #library search must NEVER destroy/recreate input element (preserves focus & IME)');
	const libCards = findAll(mPresets, el => el.getAttribute && el.getAttribute('data-fss4-preset-id') !== null);
	assert.equal(libCards.length, 1);
	assert.equal(libCards[0].getAttribute('data-fss4-preset-id'), 'claude');

	/* Clicking already-added preset jumps via REAL Fss4Nav.navigateHash('#rules') without creating duplicate! */
	const countBeforeJump = mgr.getRules().length;
	findActionBtn(mPresets, 'jump-existing').click();
	assert.equal(mgr.getRules().length, countBeforeJump);
	assert.equal(nav.navCtrl.getDiagnostics().activePageId, 'shunt-rules', 'real Fss4Nav.navigateHash must switch activePageId to shunt-rules');
	assert.equal(mgr.getViewModel('rules').highlightedRuleId, 'r_claude');

	/* 3. #custom: live typing continuity (SAME input/textarea elements preserved!), rename/cancel, delete (cancel/replace_ref/cascade_delete), zero writes! */
	nav.navCtrl.navigateHash('#custom?edit=1');
	assert.equal(nav.navCtrl.getDiagnostics().activePageId, 'shunt-rules');
	nav.win.Fss4ShuntRulesPage.getHandle('custom').render();

	const customSel = findField(mCustom, 'custom_select');
	customSel.value = 'custom_team';
	triggerEl(customSel, 'change');

	const nameInp = findField(mCustom, 'custom_name');
	const domInp = findField(mCustom, 'custom_domains');
	nameInp.value = '<img src=x onerror=alert(1)>团队重命名';
	triggerEl(nameInp, 'input');
	domInp.value = 'team.invalid\nfull:git.team.invalid\nkeyword:intranet\nnew.team.invalid';
	triggerEl(domInp, 'input');
	assert.equal(findField(mCustom, 'custom_name'), nameInp, 'typing in #custom name must NEVER recreate input (preserves focus & IME)');
	assert.equal(findField(mCustom, 'custom_domains'), domInp, 'typing in #custom domains must NEVER recreate textarea (preserves focus & IME)');

	findActionBtn(mCustom, 'custom-save').click();
	assert.equal(mgr.getCustomPresets()[0].id, 'custom_team');
	assert.equal(findAll(mCustom, el => String(el.tagName || '').toLowerCase() === 'img').length, 0);
	assert.equal(nav.getLegacyWrites(), 0);

	/* Cancel rename -> restores original name, keeps unrelated #rules additions (openai + google-cn!) & unrelated #82 drafts intact, zero writes! */
	findActionBtn(mCustom, 'custom-cancel').click();
	assert.equal(mgr.getCustomPresets()[0].label, '团队常用');
	assert.equal(mgr.getRules().length, 5, 'cancel in #custom must NOT clobber unrelated #rules draft additions');
	assert.deepEqual(JSON.parse(JSON.stringify(mgr.getUnrelatedDrafts())), {ss_basic_dns_plan: {before: '1', after: '2'}});

	findActionBtn(mCustom, 'custom-request-delete').click();
	assert.ok(mCustom.textContent.includes('草稿删除确认'));
	findActionBtn(mCustom, 'custom-delete-cancel').click();
	assert.equal(mgr.getCustomPresets().length, 1);

	findActionBtn(mCustom, 'custom-request-delete').click();
	findActionBtn(mCustom, 'custom-delete-replace').click();
	assert.equal(mgr.getCustomPresets().length, 0);
	assert.equal(nav.getLegacyWrites(), 0);
	assert.equal(JSON.stringify(nav.win.db_ss), nav.dbBefore);
	nav.navCtrl.stop();

	/* 4. Cascade-delete last effective rule under DIRECT fallback -> EMPTY_DIRECT_FALLBACK block in DOM! */
	const solo = makeRealAspSandbox({
		navEnabled: true,
		hash: '#custom',
		rules: [{id: 'r_only', enabled: '1', source: 'builtin', preset: 'custom_team', target_node_id: '1', target_node_identity: 'u1', ipv6_mode: 'inherit', remark: '团队常用'}],
	});
	solo.win.Fss4ShuntRulesPage.init({});
	const soloCustom = solo.doc.getElementById('fss4-shunt-custom-main');
	const soloSel = findField(soloCustom, 'custom_select');
	soloSel.value = 'custom_team';
	triggerEl(soloSel, 'change');
	findActionBtn(soloCustom, 'custom-request-delete').click();
	findActionBtn(soloCustom, 'custom-delete-cascade').click();
	assert.ok(soloCustom.textContent.includes('EMPTY_DIRECT_FALLBACK'));
	assert.equal(solo.win.Fss4ShuntRulesPage.getManager().precheck().canApply, false);
	assert.equal(solo.getLegacyWrites(), 0);
	solo.navCtrl.stop();

	/* 5. Standalone fallback mode (Fss4Nav off): query-hash support & hiding on leaving hash + multi-mount unique IDs. */
	const stand = makeRealAspSandbox({navEnabled: false, hash: ''});
	stand.win.Fss4ShuntRulesPage.init({});
	stand.win.location.hash = '#library?q=ai';
	stand.win.Fss4ShuntRulesPage.syncRoute();
	assert.equal(stand.doc.getElementById('fss4-shunt-rules-root').style.display, 'block');
	assert.equal(stand.doc.getElementById('fss4-shunt-presets-main').style.display, 'block');
	stand.win.location.hash = '#home';
	stand.win.Fss4ShuntRulesPage.syncRoute();
	assert.equal(stand.doc.getElementById('fss4-shunt-rules-root').style.display, 'none');

	const boxA = stand.doc.createElement('div');
	const boxB = stand.doc.createElement('div');
	const mA = stand.win.Fss4ShuntRules.mountShuntRules(boxA, {document: stand.doc, route: 'custom', manager: stand.win.Fss4ShuntRulesPage.getManager()});
	const mB = stand.win.Fss4ShuntRules.mountShuntRules(boxB, {document: stand.doc, route: 'custom', manager: stand.win.Fss4ShuntRulesPage.getManager()});
	const idsA = findAll(boxA, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	const idsB = findAll(boxB, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	assert.ok(idsA.length >= 4 && idsB.length >= 4);
	for (const idA of idsA) assert.ok(!idsB.includes(idA), 'duplicate mount element ID: ' + idA);
	mA.unmount();
	mB.unmount();

	/* Verify history.pushState/replaceState wrapper triggers syncRoute and unmount() restores originals cleanly! */
	let pushCalls = 0;
	let replaceCalls = 0;
	const origPush = function(_s, _t, url) { pushCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	const origReplace = function(_s, _t, url) { replaceCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	assert.equal(stand.win.Fss4ShuntRulesPage.unmount(), true);
	stand.win.history.pushState = origPush;
	stand.win.history.replaceState = origReplace;
	stand.win.Fss4ShuntRulesPage.init({});
	assert.notEqual(stand.win.history.pushState, origPush, 'init must wrap history.pushState');
	assert.notEqual(stand.win.history.replaceState, origReplace, 'init must wrap history.replaceState');
	stand.win.history.pushState({}, '', '#custom');
	assert.equal(pushCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-shunt-custom-main').style.display, 'block');
	stand.win.history.replaceState({}, '', '#home');
	assert.equal(replaceCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-shunt-rules-root').style.display, 'none');
	assert.equal(stand.win.Fss4ShuntRulesPage.unmount(), true);
	assert.equal(stand.win.history.pushState, origPush, 'unmount must restore original history.pushState');
	assert.equal(stand.win.history.replaceState, origReplace, 'unmount must restore original history.replaceState');
	assert.equal(stand.getLegacyWrites(), 0);

	/* 6. Live readSystemRefFromDbus identity mismatch (0 matches) AND duplicate identity (>1 matches) -> NEVER hijack locator occupant! */
	const misBox = makeRealAspSandbox({navEnabled: true, hash: '#rules'});
	misBox.win.db_fss.fss_node_current = '1';
	misBox.win.db_fss.fss_node_current_identity = 'u_gone_identity';
	misBox.win.Fss4ShuntRulesPage.init({});
	const misSysRef = misBox.win.Fss4ShuntRulesPage.getManager().buildRoutesSnapshot({view: 'draft'}).snapshot.refs.find(r => r.role === 'system');
	assert.ok(misSysRef, 'system ref emitted with mismatch metadata');
	assert.equal(misSysRef.locator, null, 'identity mismatch must emit locator: null (NEVER fall back to locator 1 occupant)');
	assert.equal(misSysRef.uid, null);
	assert.equal(misSysRef.mismatch, true);
	assert.equal(misSysRef.identity, 'u_gone_identity');
	misBox.navCtrl.stop();

	const dupBox = makeRealAspSandbox({navEnabled: true, hash: '#rules'});
	dupBox.win.db_fss.fss_node_1 = Buffer.from(JSON.stringify({name: 'DupA', type: 4, _identity: 'u_dup', _source: 'sub1', password: PW_SECRET})).toString('base64');
	dupBox.win.db_fss.fss_node_2 = Buffer.from(JSON.stringify({name: 'DupB', type: 4, _identity: 'u_dup', _source: 'sub2', password: PW_SECRET})).toString('base64');
	dupBox.win.db_fss.fss_node_current = '1';
	dupBox.win.db_fss.fss_node_current_identity = 'u_dup';
	dupBox.win.Fss4ShuntRulesPage.init({});
	const dupSysRef = dupBox.win.Fss4ShuntRulesPage.getManager().buildRoutesSnapshot({view: 'draft'}).snapshot.refs.find(r => r.role === 'system');
	assert.ok(dupSysRef);
	assert.equal(dupSysRef.locator, null, 'duplicate identity must emit locator: null (NEVER pick ambiguous match or rawId)');
	assert.equal(dupSysRef.uid, null);
	assert.equal(dupSysRef.mismatch, true);
	assert.equal(dupSysRef.ambiguous, true);
	dupBox.navCtrl.stop();

	/* 7. Live Schema 1 hydration: ignores residual db_fss.fss_node_99, discovers legacy SS node without ssconf_basic_type_N,
	 * reads canonical ssconf_basic__identity_*, and strictly filters ACL keys! */
	const s1Rules = [
		{id: 'r_s1_ai', enabled: '1', source: 'builtin', preset: 'ai', target_node_id: '2', target_node_identity: 's1_ident_xray', ipv6_mode: 'inherit', remark: 'S1 AI'},
	];
	const s1Box = makeRealAspSandbox({navEnabled: true, hash: '#rules', rules: s1Rules});
	s1Box.win.db_ss.fss_data_schema = '1';
	s1Box.win.db_ss.ssconf_basic_node = '1';
	s1Box.win.db_ss.ss_basic_proxy_ipv6_node = '2';
	s1Box.win.db_ss.ss_basic_proxy_ipv6_node_identity = 's1_ident_xray';
	s1Box.win.db_ss.ssconf_basic_name_1 = 'Legacy-SS-NoType';
	s1Box.win.db_ss.ssconf_basic_server_1 = 'legacy-ss.secret.invalid';
	s1Box.win.db_ss.ssconf_basic__identity_1 = 's1_ident_legacy';
	s1Box.win.db_ss.ssconf_basic__source_1 = 'manual';
	s1Box.win.db_ss.ssconf_basic_name_2 = 'Schema1-Xray';
	s1Box.win.db_ss.ssconf_basic_type_2 = '4';
	s1Box.win.db_ss.ssconf_basic__identity_2 = 's1_ident_xray';
	s1Box.win.db_acl = {};
	s1Box.win.db_ss.ss_acl_default_mode = '7';
	s1Box.win.db_ss.ss_acl_default_mode_format = '2';
	s1Box.win.db_ss.ss_acl_default_ports = 'all';
	s1Box.win.db_ss.ss_acl_match_1 = 'mac';
	s1Box.win.db_ss.ss_acl_name_1 = 'LivingRoom';
	s1Box.win.db_ss.ss_acl_mac_1 = 'aa:bb:cc:dd:ee:01';
	s1Box.win.db_ss.ss_acl_mode_1 = '7';
	s1Box.win.db_ss.ss_acl_port_1 = 'all';
	s1Box.win.db_ss.ss_acl_secret_token_1 = 'SHOULD_NOT_ENTER_ACL_KV';
	s1Box.win.db_fss = {
		fss_data_schema: '2',
		fss_node_order: '99',
		fss_node_99: Buffer.from(JSON.stringify({name: 'Residual-Schema2-Ghost', type: 4, _identity: 'ghost99'})).toString('base64'),
	};
	s1Box.win.Fss4ShuntRulesPage.init({});
	const s1Mgr = s1Box.win.Fss4ShuntRulesPage.getManager();
	const s1Snap = s1Mgr.buildRoutesSnapshot({view: 'draft'}).snapshot;
	assert.equal(s1Snap.schema, 1);
	const s1NodeLocs = Array.from(s1Snap.nodes).map(n => n.locator);
	assert.deepEqual(s1NodeLocs, [1, 2], 'Schema 1 must hydrate strictly from ssconf_basic_* and ignore residual fss_node_99');
	assert.equal(s1Snap.nodes[0].name, 'Legacy-SS-NoType', 'legacy SS node omitting ssconf_basic_type_N must NOT be dropped');
	assert.equal(s1Snap.nodes[0].identity, 's1_ident_legacy');
	assert.equal(s1Snap.nodes[0].uid, 'manual:s1_ident_legacy');
	assert.equal(s1Snap.nodes[1].identity, 's1_ident_xray');
	assert.equal(s1Snap.acl.kv.ss_acl_match_1, 'mac', 'ss_acl_match_N must be preserved for 3-match-mode ACL hydration');
	assert.equal(s1Snap.acl.kv.ss_acl_default_mode_format, '2', 'ss_acl_default_mode_format must be preserved');
	assert.equal(s1Snap.acl.kv.ss_acl_default_ports, 'all', 'ss_acl_default_ports must be preserved');
	assert.equal(s1Snap.acl.kv.ss_acl_name_1, 'LivingRoom');
	assert.equal(s1Snap.acl.kv.ss_acl_secret_token_1, undefined, 'strict ACL key regex must exclude unknown ss_acl_* keys');
	const s1Compiled = s1Mgr.compileRoutes({view: 'draft'});
	assert.ok(s1Compiled.available && s1Compiled.data, 'Schema 1 with MAC ACL must compile cleanly');
	const aclIssues = (s1Compiled.data && s1Compiled.data.issues) || [];
	assert.ok(!aclIssues.some(i => i.code === 'ACL_INVALID'), 'MAC ACL row must not fail with ACL_INVALID when ss_acl_match_1 is preserved: ' + JSON.stringify(aclIssues));
	assert.ok(Array.isArray(s1Compiled.data.acl4) && s1Compiled.data.acl4.length >= 1, 'compiled acl4 must include MAC row');
	assert.ok(!JSON.stringify(s1Snap).includes('Residual-Schema2-Ghost'));
	assert.ok(!JSON.stringify(s1Snap).includes('legacy-ss.secret.invalid'));
	assert.ok(!JSON.stringify(s1Snap).includes('SHOULD_NOT_ENTER_ACL_KV'));
	s1Box.navCtrl.stop();
}

runPageTests();
console.log('tests/fss4_page_shunt_rules.js: all checks passed');
