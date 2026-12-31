#!/usr/bin/env node
/* Comprehensive unit & Phase 0 (#106/#107) integration tests for Issue #98
 * (fancyss/res/fss4-subscribe.js: #profiles, #defaults, schedules, sync preview & redaction).
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const SUB_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-subscribe.js');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const SUB_SRC = fs.readFileSync(SUB_PATH, 'utf8');
const ASP_SRC = fs.readFileSync(ASP_PATH, 'utf8');

const Sub = require(SUB_PATH);
const Refs = require(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Txn = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/* 1. Static Pure ES5 & Security Hygiene Check on fss4-subscribe.js + ASP bootstrap */
function stripCommentsAndStrings(code) {
	return code
		.replace(/\/\*[\s\S]*?\*\//g, ' ')
		.replace(/\/\/[^\n]*/g, ' ')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function assertPureEs5(code, label) {
	const stripped = stripCommentsAndStrings(code);
	assert.equal(/\blet\s+[A-Za-z_$]/.test(stripped), false, label + ' must not use ES6 let');
	assert.equal(/\bconst\s+[A-Za-z_$]/.test(stripped), false, label + ' must not use ES6 const');
	assert.equal(/=>/.test(stripped), false, label + ' must not use arrow functions');
	assert.equal(/`/.test(code), false, label + ' must not use template literals');
	assert.equal(/\bObject\.assign\b/.test(stripped), false, label + ' must not use ES6 Object.assign');
	assert.equal(/\bclass\s+[A-Za-z_$]/.test(stripped), false, label + ' must not use ES6 class');
	assert.equal(/\bfor\s*\(\s*(?:var|let|const)?\s*[A-Za-z_$][\w$]*\s+of\b/.test(stripped), false, label + ' must not use for..of');
	assert.equal(/\.innerHTML\b|insertAdjacentHTML\b|localStorage\b|sessionStorage\b|dummy_script\.sh/.test(code), false, label + ' violates DOM/storage/dummy_script hygiene');
	assert.equal(/\bonclick\s*=(?!=)/i.test(code), false, label + ' must not use inline onclick');
	new vm.Script(code, {filename: label});
}

assertPureEs5(SUB_SRC, 'fancyss/res/fss4-subscribe.js');
const bootMatch = ASP_SRC.match(/<script type="text\/javascript" id="fss4-subscribe-page-script">([\s\S]*?)<\/script>/);
assert.ok(bootMatch, '#fss4-subscribe-page-script missing');
assertPureEs5(bootMatch[1], 'fss4-subscribe-page-script');

/* 2. Complete 49-item 3.6.10 Catalog Parity Check */
assert.equal(Sub.LEGACY_DEFAULTS_19.length, 19, '#defaults must cover all 19 3.6.10 items');
assert.equal(Sub.LEGACY_PROFILES_30.length, 30, '#profiles must cover all 30 3.6.10 items');
assert.equal(Sub.LEGACY_CONTROLS_49.length, 49, 'total 3.6.10 catalog must be exactly 49 items');
assert.deepEqual(Sub.LEGACY_ONLY_DEFAULT_KEYS, ['ss_basic_sub_node_log', 'ss_basic_sub_keep_info_node']);

/* 3. Schema 1 (ssconf_basic__identity_*, fss_data_schema='1' precedence) & Schema 2 (Base64 UTF-8 JSON) Hydration */
(function testSchemaHydrationZeroDownloads() {
	const s1Kv = {
		fss_data_schema: '1',
		fss_node_order: '99',
		fss_node_99: b64Json({_id: '99', name: 'Residual-S2-Must-Ignore', type: '4', _identity: 'res99'}),
		ssconf_basic_name_2: 'S1-东京节点',
		ssconf_basic_type_2: '4',
		ssconf_basic_server_2: 's1.example.invalid',
		ssconf_basic_port_2: '443',
		ssconf_basic__identity_2: 'u2',
		ssconf_basic__profile_id_2: 'profA',
		ss_basic_sub_ai: '1',
		ss_online_links: Buffer.from('https://legacy.secret.invalid/sub?token=OLDTOK11\n# comment line\n', 'utf8').toString('base64')
	};
	assert.equal(Sub.detectStorageSchema(s1Kv), 1, 'fss_data_schema="1" must take precedence over residual fss_node_*');
	const s1Nodes = Sub.extractNodesFromKv(s1Kv);
	assert.equal(s1Nodes.length, 1);
	assert.equal(s1Nodes[0].locator, 2);
	assert.equal(s1Nodes[0].identity, 'u2');
	assert.equal(s1Nodes[0].source, 'profA');
	assert.equal(s1Nodes[0].uid, 'profA:u2');

	const s2Kv = {
		fss_data_schema: '2',
		fss_node_order: '2,8',
		fss_node_2: b64Json({_id: '2', name: 'S2-中文节点', type: '4', _identity: 'u2', _profile_id: 'profA', xray_uuid: '11111111-2222-3333-4444-555555555555'}),
		fss_node_8: b64Json({_id: '8', name: 'S2-HY2', type: '8', _identity: 'u8', _source: 'manual', hy2_pass: 'SuperSecretHy2!'}),
		ss_subprof_ids: 'profA',
		ss_subprof_profA: b64Json({
			id: 'profA',
			name: '主力订阅',
			url: 'https://user1:pass99@sub.example.invalid/link?token=TOK7788',
			enabled: true,
			filter: {exclude: ''},
			flags: {allow_insecure: false}
		}),
		ss_subprof_profA_state: b64Json({last_ok_ts: 1766700100, last_error: ''})
	};
	const c = Sub.createSubscribeCenter({kv: s2Kv});
	const vmProf = c.getViewModel('profiles');
	assert.equal(vmProf.storageSchema, 2);
	assert.equal(vmProf.accounting.downloads, 0, 'reading legacy config triggers ZERO downloads');
	assert.equal(vmProf.accounting.writes, 0, 'reading legacy config triggers ZERO writes');
	assert.equal(vmProf.profiles.length, 1);
	assert.equal(vmProf.profiles[0].nodeCount, 1);
	/* 3a. Schema 1 stray keys without node-defining fields must be ignored; Schema 2 missing type -> type:null, state:'invalid' (never SS 0!) */
	const s1StrayKv = Object.assign({}, s1Kv, {
		ssconf_basic_stray_meta_77: 'orphan-value',
		ssconf_basic_note_88: 'not-a-node'
	});
	const s1Filtered = Sub.extractNodesFromKv(s1StrayKv);
	assert.equal(s1Filtered.length, 1, 'Schema 1 must ignore stray ssconf_basic_*_<n> keys without node-defining fields');

	const s2MissingTypeKv = {
		fss_data_schema: '2',
		fss_node_order: '5',
		fss_node_5: b64Json({_id: '5', name: 'MissingTypeNode', _identity: 'm5', server: 'm5.example.invalid'})
	};
	const s2BadNodes = Sub.extractNodesFromKv(s2MissingTypeKv);
	assert.equal(s2BadNodes.length, 1);
	assert.equal(s2BadNodes[0].type, null, 'Schema 2 missing type must NOT be coerced to 0 (SS)');
	assert.equal(s2BadNodes[0].state, 'invalid');
})();

/* 4. Provenance Separation (profile vs legacy_default vs current_edit; explicit empty / disabled / inherit) + #defaults isolation */
(function testProvenanceAndDefaultsIsolation() {
	const c = Sub.createSubscribeCenter({
		kv: {
			ssr_subscribe_mode: '2',
			ss_basic_online_ua: '2',
			ss_basic_online_links_proxy: '1',
			ss_basic_sub_ai: '1',
			ss_basic_sub_node_log: '1',
			ss_basic_sub_keep_info_node: '1',
			ss_basic_exclude: '到期,剩余',
			ss_online_links: 'https://legacy.example.invalid/s?token=LEGTOK1'
		},
		profiles: [
			{
				id: 'pExplicit',
				name: '显式配置档案',
				url: 'https://a.example.invalid/s?token=ATOK',
				enabled: true,
				subscribe_mode: '5',
				exclude: '',            // explicit EMPTY overrides legacy '到期,剩余'
				allow_insecure: false,  // explicit DISABLED overrides legacy '1'
				ua_mode: 'fixed',
				ua_preset: 'shadowrocket'
			},
			{
				id: 'pInherit',
				name: '继承默认档案',
				url: 'https://b.example.invalid/s?token=BTOK',
				enabled: true
				// omits subscribe_mode, exclude, allow_insecure, ua_preset -> inherits from legacy defaults!
			}
		]
	});

	const provExp = c.getProfileProvenance('pExplicit');
	assert.equal(provExp.exclude.provenance, 'profile');
	assert.equal(provExp.exclude.valueState, 'explicit_empty');
	assert.equal(provExp.exclude.value, '', 'explicit empty must override legacy default exclude');
	assert.equal(provExp.allow_insecure.provenance, 'profile');
	assert.equal(provExp.allow_insecure.valueState, 'explicit_disabled');
	assert.equal(provExp.allow_insecure.value, false, 'explicit false must override legacy default allow_insecure=1');

	const provInh = c.getProfileProvenance('pInherit');
	assert.equal(provInh.exclude.provenance, 'legacy_default');
	assert.equal(provInh.exclude.value, '到期,剩余');
	assert.equal(provInh.subscribe_mode.provenance, 'legacy_default');
	assert.equal(provInh.subscribe_mode.value, '2');
	assert.equal(provInh.ua_preset.provenance, 'legacy_default');
	assert.equal(provInh.ua_preset.value, 'v2rayn');

	/* Current edit provenance while editing pInherit, and verifying editing ONLY name/include preserves ALL other inherited fields! */
	c.openProfileEditor('pInherit');
	c.setProfileEditorField('exclude', '测试');
	const edVm = c.getViewModel('profiles').editor;
	assert.equal(edVm.provenance.exclude.provenance, 'current_edit');
	assert.equal(edVm.provenance.exclude.value, '测试');
	c.cancelProfileEditor();

	/* Cluster 1 Fix: Editing ONLY name & include on pInherit keeps ALL other inheritable fields at provenance='legacy_default' with ZERO fake diffs! */
	c.openProfileEditor('pInherit');
	c.setProfileEditorField('name', '继承档案-改名');
	c.setProfileEditorField('include', '东京');
	const pKeepInh = c.previewSaveProfile('pInherit');
	assert.equal(pKeepInh.ok, true);
	assert.deepEqual(pKeepInh.changes.map(ch => ch.field).sort(), ['submgr_profile_include', 'submgr_profile_name'],
		'editing only name/include must emit ZERO fake diffs on inherited fields');
	const rKeepInh = c.confirmSaveProfile(pKeepInh.planId, {requestId: 'U_KEEP_INH_1'});
	assert.equal(rKeepInh.ok, true);
	assert.equal(rKeepInh.downloads, 0);
	const provAfterEdit = c.getProfileProvenance('pInherit');
	assert.equal(provAfterEdit.include.provenance, 'profile');
	assert.equal(provAfterEdit.include.value, '东京');
	for (const k of ['exclude', 'subscribe_mode', 'download_policy', 'ua_mode', 'ua_preset', 'allow_insecure', 'hy2_up', 'hy2_dl', 'hy2_tfo_switch', 'hy2_cg_opt']) {
		assert.equal(provAfterEdit[k].provenance, 'legacy_default', 'untouched field ' + k + ' must stay inherited (legacy_default)');
	}

	/* Setting an explicit field on pExplicit back to 'inherit' reverts provenance to legacy_default! */
	const pRevert = c.previewSaveProfile('pExplicit', {hy2_cg_opt: 'bbr'});
	assert.equal(c.confirmSaveProfile(pRevert.planId, {requestId: 'U_REV_SET'}).ok, true);
	assert.equal(c.getProfileProvenance('pExplicit').hy2_cg_opt.provenance, 'profile');
	const pBackInh = c.previewSaveProfile('pExplicit', {hy2_cg_opt: 'inherit'});
	assert.equal(c.confirmSaveProfile(pBackInh.planId, {requestId: 'U_REV_INH'}).ok, true);
	assert.equal(c.getProfileProvenance('pExplicit').hy2_cg_opt.provenance, 'legacy_default', 'setting field to inherit must revert provenance to legacy_default');

	/* Modify legacy defaults: preview lists affectedSources (legacy links + pInherit) and unaffectedExplicitProfiles (pExplicit) */
	c.setDefaultsField('ss_basic_exclude', '广告,倍率');
	c.setDefaultsField('ss_basic_sub_node_log', '0');
	c.setDefaultsField('ss_basic_sub_keep_info_node', '0');
	const defPrev = c.previewSaveDefaults({mode: 'save_only'});
	assert.equal(defPrev.ok, true);
	assert.equal(defPrev.legacyActionAnchor, 'get_online_nodes(2)');
	assert.equal(defPrev.cannotHijackSyncAll, true);
	assert.equal(defPrev.overwritesExplicitProfiles, false);
	assert.equal(defPrev.downloads, 0);
	assert.ok(defPrev.affectedSources.some(s => s.sourceType === 'legacy_links'));
	assert.ok(defPrev.affectedSources.some(s => s.id === 'pInherit'));
	assert.ok(defPrev.unaffectedExplicitProfiles.some(u => u.id === 'pExplicit'));
	assert.ok(defPrev.legacyOnlyNotice.includes('ss_basic_sub_node_log') && defPrev.legacyOnlyNotice.includes('ss_basic_sub_keep_info_node'));

	const defRes = c.confirmSaveDefaults(defPrev.planId, {requestId: 'U_DEF_1'});
	assert.equal(defRes.ok, true);
	assert.equal(defRes.downloads, 0);
	assert.equal(defRes.profileSyncAllTriggered, false);
	assert.equal(defRes.explicitProfilesOverwritten, 0);
	/* Explicit profile remains untouched; inheriting profile sees updated default! */
	assert.equal(c.getProfileProvenance('pExplicit').exclude.value, '');
	assert.equal(c.getProfileProvenance('pInherit').exclude.value, '广告,倍率');
})();

/* 5. All 5 Schedule Modes + Legacy Weekly + 23/24/30 Hours + Short Month + Validation Locators + Registration Failure + Double-Click */
(function testSchedulesAndEdgeCases() {
	/* 5a. All 5 modes + short-month Feb 29/30/31 */
	const baseFeb1 = Date.UTC(2026, 1, 1, 0, 0, 0); // 2026-02-01 (non-leap year, Feb has 28 days)
	const rDaily = Sub.computeNextRun({enabled: true, type: '1', hour: '3', minute: '15'}, baseFeb1);
	assert.equal(rDaily.cronExpr, '15 3 * * *');
	assert.equal(rDaily.nextRunAt, '2026-02-01T03:15:00Z');

	const rWeekly = Sub.computeNextRun({enabled: true, type: '2', week: '7', hour: '4', minute: '30'}, baseFeb1); // 2026-02-01 is Sunday!
	assert.equal(rWeekly.cronExpr, '30 4 * * 0');
	assert.equal(rWeekly.nextRunAt, '2026-02-01T04:30:00Z');

	const rMon30 = Sub.computeNextRun({enabled: true, type: '3', day: '30', hour: '2', minute: '0'}, baseFeb1);
	assert.equal(rMon30.cronExpr, '0 2 30 * *');
	assert.equal(rMon30.shortMonthSkipped, true);
	assert.equal(rMon30.shortMonthBehavior, 'skip_missing_day');
	assert.equal(rMon30.nextRunAt, '2026-03-30T02:00:00Z', 'Feb 30 skips February -> Mar 30');
	assert.ok(rMon30.shortMonthExplanation.includes('跳过 2 月'));

	const rMon31 = Sub.computeNextRun({enabled: true, type: '3', day: '31', hour: '2', minute: '0'}, Date.UTC(2026, 3, 1, 0, 0, 0)); // Apr 1 -> Apr has 30 days
	assert.equal(rMon31.shortMonthSkipped, true);
	assert.equal(rMon31.nextRunAt, '2026-05-31T02:00:00Z', 'Apr 31 skips April -> May 31');

	const rIntMin = Sub.computeNextRun({enabled: true, type: '4', interval_unit: '1', interval_value: '15'}, baseFeb1);
	assert.equal(rIntMin.cronExpr, '*/15 * * * *');
	const rIntHr23 = Sub.computeNextRun({enabled: true, type: '4', interval_unit: '2', interval_value: '23', minute: '10'}, baseFeb1);
	assert.equal(rIntHr23.cronExpr, '10 */23 * * *');
	assert.equal(rIntHr23.scheduled, true);
	const rIntDay = Sub.computeNextRun({enabled: true, type: '4', interval_unit: '3', interval_value: '30', hour: '5', minute: '20'}, baseFeb1);
	assert.equal(rIntDay.cronExpr, '20 5 */30 * *');
	const rCustom = Sub.computeNextRun({enabled: true, type: '5', custom_hours: '0,8,23', minute: '45'}, baseFeb1);
	assert.equal(rCustom.cronExpr, '45 0,8,23 * * *');

	/* 5b. Legacy 24 and 30 hours MUST display legacy effective 23 and require explicit fix without silent truncation!
	 * Cluster 6 Fix: When schedule_enabled === false, disabling/saving a legacy 24-30h profile MUST NOT deadlock (advisory warning only)! */
	for (const legacyHr of ['24', '30']) {
		const chk = Sub.validateSchedule({enabled: true, type: '4', interval_unit: '2', interval_value: legacyHr, minute: '10'});
		assert.equal(chk.ok, false, legacyHr + ' hours must fail validation while enabled until explicitly fixed');
		assert.equal(chk.legacyOverflowHours, true);
		assert.equal(chk.legacyEffectiveHours, 23);
		assert.equal(chk.requiresExplicitFix, true);
		assert.equal(chk.errors[0].code, 'LEGACY_INTERVAL_HOURS_OVERFLOW');
		assert.equal(chk.errors[0].field, 'submgr_profile_schedule_interval_value');

		const chkDisabled = Sub.validateSchedule({enabled: false, type: '4', interval_unit: '2', interval_value: legacyHr, minute: '10'});
		assert.equal(chkDisabled.ok, true, 'disabled legacy ' + legacyHr + 'h schedule must be saveable without deadlock');
		assert.equal(chkDisabled.legacyOverflowHours, true);
		assert.equal(chkDisabled.legacyEffectiveHours, 23);
		assert.equal(chkDisabled.warnings[0].code, 'LEGACY_INTERVAL_HOURS_OVERFLOW');
	}
	const cDis24 = Sub.createSubscribeCenter({
		profiles: [{
			id: 'p24', name: '旧24h档案', url: 'https://p24.example.invalid/s', enabled: true,
			schedule_enabled: true, schedule_type: '4', schedule_interval_unit: '2', schedule_interval_value: '24', schedule_minute: '10'
		}]
	});
	const pDis24 = cDis24.previewSaveProfile('p24', {schedule_enabled: false});
	assert.equal(pDis24.ok, true, 'turning off schedule_enabled on legacy 24h profile must pass preview without deadlock');
	assert.equal(pDis24.warnings[0].code, 'LEGACY_INTERVAL_HOURS_OVERFLOW');
	assert.equal(cDis24.confirmSaveProfile(pDis24.planId, {requestId: 'U_DIS24'}).ok, true);
	/* Blank URL on existing profile keeps existing URL; non-empty invalid URL still fails INVALID_URL! */
	cDis24.openProfileEditor('p24');
	cDis24.setProfileEditorField('name', '旧24h档案-改名');
	assert.equal(cDis24.previewSaveProfile('p24').ok, true, 'blank url in editor on existing profile keeps existing URL');
	cDis24.setProfileEditorField('url', 'not-a-valid-url');
	const badUrlPrev = cDis24.previewSaveProfile('p24');
	assert.equal(badUrlPrev.ok, false);
	assert.equal(badUrlPrev.code, 'INVALID_URL');
	assert.equal(badUrlPrev.field, 'submgr_profile_url');
	cDis24.cancelProfileEditor();

	/* 5c. Validation field locator hints (illegal hours, empty custom UA, invalid URL, empty alias) */
	assert.equal(Sub.validateProfileDraft({name: '', url: 'https://ok.invalid/s'}).errors[0].field, 'submgr_profile_name');
	assert.equal(Sub.validateProfileDraft({name: 'A', url: 'ftp://bad.invalid'}).errors[0].field, 'submgr_profile_url');
	assert.equal(Sub.validateProfileDraft({name: 'A', url: 'https://ok.invalid/s', ua_mode: 'custom', ua_custom: ''}).errors[0].field, 'submgr_profile_ua_custom');
	assert.equal(Sub.validateProfileDraft({name: 'A', url: 'https://ok.invalid/s', schedule_enabled: true, schedule_type: '5', schedule_custom_hours: '3,24'}).errors[0].field, 'submgr_profile_schedule_custom_hours');

	/* 5d. Legacy weekly schedule validation & readback */
	const legSch = Sub.computeLegacyScheduleInfo({ss_basic_node_update: '1', ss_basic_node_update_day: '6', ss_basic_node_update_hr: '4'}, baseFeb1);
	assert.equal(legSch.ok, true);
	assert.equal(legSch.cronExpr, '0 4 * * 6');
	assert.ok(legSch.nextRunAt);
	for (const [day,cron] of [['0','*'],['7','0']]) {
		const v=Sub.computeLegacyScheduleInfo({ss_basic_node_update:'1',ss_basic_node_update_day:day,ss_basic_node_update_hr:'4'},baseFeb1);
		assert.equal(v.cronExpr,'0 4 * * '+cron);
	}
	require('./fss4_subscription_lock');

	/* 5e. Schedule registration failure preserves old schedule, marks saved_unscheduled, NEVER auto-retries on reenter! */
	let failNextReg = true;
	let regCalls = 0;
	const c = Sub.createSubscribeCenter({
		profiles: [{
			id: 'pSch', name: '计划档案', url: 'https://sch.example.invalid/sub', enabled: true,
			schedule_enabled: true, schedule_type: '1', schedule_hour: '2', schedule_minute: '0'
		}],
		scheduleRegistrar: () => {
			regCalls += 1;
			if (failNextReg) return {ok: false, code: 'CRU_REGISTER_FAILED', reason: 'cru 写入失败'};
			return {ok: true};
		}
	});
	const oldCron = c.getViewModel('profiles').profiles[0].activeSchedule.cronExpr;
	assert.equal(oldCron, '0 2 * * *');

	const pSave = c.previewSaveProfile('pSch', {schedule_type: '4', schedule_interval_unit: '2', schedule_interval_value: '23', schedule_minute: '15'});
	assert.equal(pSave.ok, true);
	const rFail = c.confirmSaveProfile(pSave.planId, {requestId: 'U_SCH_1'});
	assert.equal(rFail.state, 'saved_unscheduled');
	assert.equal(rFail.preservedOldSchedule, true);
	assert.equal(rFail.activeSchedule.cronExpr, '0 2 * * *', 'failed schedule registration must preserve old active schedule');
	assert.equal(rFail.nextAction, 'retry_schedule');
	assert.equal(rFail.downloads, 0);
	assert.equal(regCalls, 1);

	/* Double-click / duplicate confirmation with same requestId -> idempotent replay (NO double scheduling!) */
	const rReplay = c.confirmSaveProfile(pSave.planId, {requestId: 'U_SCH_1'});
	assert.equal(rReplay.idempotentReplay, true);
	assert.equal(regCalls, 1, 'double-click confirmation must NOT register schedule twice');

	/* Same planId with different requestId -> PLAN_USED; same requestId with different digest -> ID_REUSED */
	assert.equal(c.confirmSaveProfile(pSave.planId, {requestId: 'U_SCH_2'}).code, 'PLAN_USED');
	assert.equal(c.confirmSaveProfile(pSave.planId, {requestId: 'U_SCH_1', inputDigest: 'd_tampered'}).code, 'ID_REUSED');

	/* Re-entering page NEVER auto-retries failed schedule! */
	const re = c.reenter();
	assert.equal(re.autoScheduleRetries, 0);
	assert.equal(re.downloads, 0);
	assert.equal(regCalls, 1, 're-entering page must NOT auto-retry failed schedule');

	/* Explicit manual retry succeeds when registrar recovers */
	failNextReg = false;
	const retryRes = c.retryProfileSchedule('pSch');
	assert.equal(retryRes.ok, true);
	assert.equal(retryRes.status, 'scheduled');
	assert.equal(retryRes.cronExpr, '15 */23 * * *');
	assert.equal(regCalls, 2);
})();

/* 6. Two Same-Name Profiles with Different UA/Proxy Policy + Manual Node Isolation + Full Redaction */
(function testSameNameProfilesAndRedaction() {
	const secUrl1 = 'https://userA:PassA!99@sub1.example.invalid/api/v1?token=TOKEN_ALPHA_99';
	const secUrl2 = 'https://userB:PassB!88@sub2.example.invalid/api/v1?token=TOKEN_BETA_88';
	const c = Sub.createSubscribeCenter({
		profiles: [
			{id: 'prof_1', name: '主力机场', url: secUrl1, enabled: true, download_policy: 'proxy', ua_mode: 'fixed', ua_preset: 'v2rayn', exclude: '测试', schedule_enabled: true, schedule_type: '1', schedule_hour: '3', schedule_minute: '0'},
			{id: 'prof_2', name: '主力机场', url: secUrl2, enabled: true, download_policy: 'direct', ua_mode: 'custom', ua_custom: 'ClashMeta/1.18', exclude: '过期', schedule_enabled: true, schedule_type: '2', schedule_week: '5', schedule_hour: '6', schedule_minute: '10'}
		],
		nodes: [
			{locator: 1, uid: 'prof_1:n1', source: 'prof_1', identity: 'n1', name: 'HK-1', type: 4},
			{locator: 2, uid: 'prof_2:n2', source: 'prof_2', identity: 'n2', name: 'US-2', type: 4},
			{locator: 9, uid: 'local:manual_9', source: 'local', identity: 'manual_9', name: '手工节点-9', type: 5}
		],
		secrets: ['Authorization: Bearer SuperJwtToken123456', 'SecretObfsPwd#9']
	});
	const prof2Before = JSON.stringify(c.getRawProfileForTest('prof_2'));
	const manualBefore = JSON.stringify(c.getNodes().find(n => n.uid === 'local:manual_9'));

	/* Edit ONLY prof_1 filter and schedule -> prof_2 & manual node 100% unchanged! */
	const p = c.previewSaveProfile('prof_1', {exclude: '测试,低速', schedule_hour: '5'});
	assert.equal(p.ok, true);
	const r = c.confirmSaveProfile(p.planId, {requestId: 'U_SAME_NAME_1'});
	assert.equal(r.ok, true);
	assert.equal(r.downloads, 0);
	assert.equal(JSON.stringify(c.getRawProfileForTest('prof_2')), prof2Before, 'same-name profile #2 must remain untouched');
	assert.equal(JSON.stringify(c.getNodes().find(n => n.uid === 'local:manual_9')), manualBefore, 'manual node must remain untouched');

	/* Check logs & ViewModel never leak URLs, tokens, or auth headers + Cluster 5 strict redaction checks */
	const textTest = Sub.redactText('GET ' + secUrl1 + ' Authorization: Bearer abcdef123456 {"password":"P@ss#1!"}', [secUrl1]);
	assert.ok(!textTest.includes('PassA!99') && !textTest.includes('TOKEN_ALPHA_99') && !textTest.includes('abcdef123456') && !textTest.includes('P@ss#1!'));
	/* Mid-path /[redacted]/secret MUST NOT bypass redaction, while exact host/[redacted] IS preserved! */
	const midBypass = Sub.redactText('https://evil.invalid/[redacted]/secret-path?token=LEAK99');
	assert.ok(!midBypass.includes('secret-path') && !midBypass.includes('LEAK99'), 'mid-path /[redacted]/ must not skip redaction');
	assert.equal(Sub.redactText('https://ok.invalid/[redacted]'), 'https://ok.invalid/[redacted]');
	/* pbk/sid/pwd/pw/api_key redacted in redactTree, and opts.nodes credentials collected in activeSecrets()! */
	const redTree = Sub.redactTree({pbk: 'pubKey123', sid: 'shortId99', pwd: 'p1', pw: 'p2', api_key: 'ak_secret_77', safe: 'ok'});
	for (const rk of ['pbk', 'sid', 'pwd', 'pw', 'api_key']) assert.equal(redTree[rk], '[redacted]', rk + ' must be redacted');
	assert.equal(redTree.safe, 'ok');
	const cNodeSec = Sub.createSubscribeCenter({
		profiles: [{id: 'p1', name: 'P1', url: 'https://u1:PW_IN_URL_99@host.invalid/sub/PATH_SECRET_88?token=QTOK_77', enabled: true}],
		nodes: [{locator: 1, uid: 'p1:n1', source: 'p1', identity: 'n1', name: 'LeakCheck PW_IN_URL_99 NODE_HY2_PW_66', type: 8, hy2_pass: 'NODE_HY2_PW_66'}]
	});
	const nodeSecVm = JSON.stringify(cNodeSec.getViewModel('profiles'));
	for (const lk of ['PW_IN_URL_99', 'PATH_SECRET_88', 'QTOK_77', 'NODE_HY2_PW_66']) {
		assert.ok(!nodeSecVm.includes(lk), 'activeSecrets must redact ' + lk);
	}
	const logsJson = JSON.stringify(c.getLogHistory());
	const vmJson = JSON.stringify(c.getViewModel('profiles'));
	for (const leak of ['PassA!99', 'TOKEN_ALPHA_99', 'PassB!88', 'TOKEN_BETA_88', 'SuperJwtToken123456']) {
		assert.ok(!logsJson.includes(leak) && !vmJson.includes(leak), 'secret leaked: ' + leak);
	}
})();

/* 7. Fingerprint Re-Parse, Protocol Diffs (XHTTP/HY2/Special-Char Creds), Identical Zero-Writes, Cancel Zero-Cache, Sync-All & Retry-Failed + Log History After Close */
(function testFingerprintProtocolDiffsSyncAllAndLogs() {
	const ep = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
	const initNodes = [
		{
			locator: 2, uid: 'profA:xhttp1', source: 'profA', identity: 'xhttp1', name: 'Tokyo-XHTTP', type: 4,
			server: 'jp.example.invalid', port: '443', xray_network: 'xhttp', xray_xhttp_mode: 'auto', xray_xhttp_downlink: 'none',
			xray_uuid: '11111111-2222-3333-4444-555555555555'
		},
		{
			locator: 3, uid: 'profA:hy2_1', source: 'profA', identity: 'hy2_1', name: 'SG-HY2', type: 8,
			hy2_server: 'sg.example.invalid', hy2_port: '443', hy2_mport: '20000-20100', hy2_obfs: '0',
			hy2_pass: 'Init!Pass#1'
		},
		{
			locator: 4, uid: 'profB:b1', source: 'profB', identity: 'b1', name: 'HK-B', type: 4,
			server: 'hk.example.invalid', port: '443'
		},
		{
			locator: 5, uid: 'profC:c1', source: 'profC', identity: 'c1', name: 'Disabled-C', type: 4,
			server: 'us.example.invalid', port: '443'
		}
	];
	const c = Sub.createSubscribeCenter({
		epoch: ep,
		nodes: initNodes,
		loadedNodes: initNodes,
		loadedEvidence: {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: 'kv12'},
		loadedKvDigest: 'kv12',
		profiles: [
			{id: 'profA', name: '来源A', url: 'https://a.example.invalid/sub?token=A1', enabled: true},
			{id: 'profB', name: '来源B', url: 'https://b.example.invalid/sub?token=B1', enabled: true},
			{id: 'profC', name: '来源C停用', url: 'https://c.example.invalid/sub?token=C1', enabled: false}
		]
	});

	/* 7a. Identical content -> added=0, updated=0, writes=0! */
	const pSame = c.previewSyncProfile('profA', {status: 'ok', nodes: [initNodes[0], initNodes[1]]});
	assert.equal(pSame.sourcePreview.summary.added, 0);
	assert.equal(pSame.sourcePreview.summary.updated, 0);
	assert.equal(pSame.sourcePreview.summary.unchanged, 2);
	assert.equal(pSame.sourcePreview.summary.totalWritesEstimated, 0);
	const rSame = c.confirmSyncProfile(pSame.planId, {requestId: 'U_SAME_1'});
	assert.equal(rSame.ok, true);
	assert.equal(rSame.writes, 0);
	assert.equal(rSame.cachePublished, false);

	/* 7a-2. Cluster 2 Fix: Saving filter-only edit preserves last_filter_digest/last_policy_digest;
	 * previewSyncProfile(unchanged, nodes:[]) sets reparseRequired + reparseInputPending WITHOUT falsely marking nodes missing or SUBSCRIPTION_EMPTY_RESULT! */
	const pFltSave = c.previewSaveProfile('profA', {exclude: '低速测试'});
	assert.equal(c.confirmSaveProfile(pFltSave.planId, {requestId: 'U_FLT_SAVE'}).ok, true);
	const pReparsePend = c.previewSyncProfile('profA', {status: 'unchanged', nodes: []});
	assert.equal(pReparsePend.ok, true);
	assert.equal(pReparsePend.sourcePreview.reparseRequired, true);
	assert.deepEqual(pReparsePend.sourcePreview.reparseReasons, ['filter_changed'], 'filter-only change must report filter_changed accurately');
	assert.equal(pReparsePend.sourcePreview.reparseInputPending, true);
	assert.equal(pReparsePend.sourcePreview.summary.missing, 0, 'reparseInputPending must NOT falsely mark existing nodes missing');
	assert.equal(pReparsePend.sourcePreview.summary.unchanged, 2);
	assert.equal(pReparsePend.sourcePreview.refsPlan.allowed, true, 'must NOT trigger bogus SUBSCRIPTION_EMPTY_RESULT');
	const rReparseBlock = c.confirmSyncProfile(pReparsePend.planId, {requestId: 'U_REPARSE_BLK'});
	assert.equal(rReparseBlock.ok, false);
	assert.equal(rReparseBlock.code, 'REPARSE_INPUT_REQUIRED');
	assert.equal(rReparseBlock.cachePublished, false);
	assert.equal(c.getNodes().filter(n => n.source === 'profA').length, 2, 'existing profA nodes preserved on REPARSE_INPUT_REQUIRED');

	/* 7b. URL unchanged + parserVersion upgraded -> reparseRequired=true; XHTTP downlink, HY2 port/obfs, special-char cred diff; CANCEL publishes zero cache! */
	const upgradedNodes = [
		Object.assign({}, initNodes[0], {xray_xhttp_downlink: 'h2-stream', xray_xhttp_mode: 'stream-up'}),
		Object.assign({}, initNodes[1], {hy2_port: '8443', hy2_mport: '30000-40000', hy2_obfs: 'salamander', hy2_pass: 'Sp3c!al@P#ss$%^&*()', hy2_obfs_pass: 'Obfs!#Pass'})
	];
	const pUp = c.previewSyncProfile('profA', {status: 'ok', nodes: upgradedNodes}, {parserVersion: 'v4.0-parser-2'});
	assert.equal(pUp.sourcePreview.reparseRequired, true, 'URL unchanged + parser upgrade must trigger reparseRequired');
	assert.ok(pUp.sourcePreview.reparseReasons.includes('parser_version_changed'));
	assert.equal(pUp.sourcePreview.summary.updated, 2);
	const xhttpDiff = pUp.sourcePreview.items.updated.find(u => u.uid === 'profA:xhttp1');
	const hy2Diff = pUp.sourcePreview.items.updated.find(u => u.uid === 'profA:hy2_1');
	assert.ok(xhttpDiff.diffs.some(d => d.field === 'xray_xhttp_downlink' && d.before === 'none' && d.after === 'h2-stream'));
	assert.ok(hy2Diff.diffs.some(d => d.field === 'port' && d.before === '443' && d.after === '8443'));
	assert.ok(hy2Diff.diffs.some(d => d.field === 'hy2_obfs' && d.before === '0' && d.after === 'salamander'));
	const credDiff = hy2Diff.diffs.find(d => d.field === 'credential');
	assert.ok(credDiff && credDiff.before === '[redacted]' && credDiff.after === '[redacted]' && credDiff.specialCharsDetected === true);
	assert.ok(!JSON.stringify(pUp).includes('Sp3c!al@P#ss') && !JSON.stringify(pUp).includes('Obfs!#Pass'), 'special-char credentials redacted in preview');

	const cancelRes = c.cancelPreview();
	assert.equal(cancelRes.cancelled, true);
	assert.equal(cancelRes.cachePublished, false);
	assert.equal(c.getAccounting().cachePublishes, 0, 'cancelling preview publishes ZERO cache');

	/* 7c. Sync All: 2 enabled + 1 disabled -> dispatches strictly 2; profB fails -> preserves profB old nodes; retryFailedOnly dispatches ONLY profB! */
	const pAll = c.previewSyncAll({
		profA: {status: 'ok', nodes: [upgradedNodes[0], initNodes[1]]},
		profB: {status: 'failed', nodes: []},
		profC: {status: 'ok', nodes: []}
	});
	assert.equal(pAll.dispatchCount, 2, 'must dispatch only 2 enabled profiles');
	assert.equal(pAll.skippedDisabled.length, 1);
	assert.equal(pAll.skippedDisabled[0].profileId, 'profC');

	const rAll = c.confirmSyncAll(pAll.planId, {requestId: 'U_ALL_1'});
	assert.equal(rAll.partialSuccess, true);
	assert.equal(rAll.dispatchedCount, 2);
	assert.deepEqual(rAll.succeededProfileIds, ['profA']);
	assert.deepEqual(rAll.failedProfileIds, ['profB']);
	assert.equal(rAll.canRetryFailedOnly, true);
	assert.ok(c.getNodes().some(n => n.uid === 'profB:b1'), 'failed profB must preserve its old nodes');
	assert.equal(c.getNodes().find(n => n.uid === 'profA:xhttp1').xray_xhttp_downlink, 'h2-stream', 'succeeded profA updated');

	const pRetry = c.previewRetryFailedOnly({
		profB: {status: 'ok', nodes: [Object.assign({}, initNodes[2], {port: '8443'})]}
	});
	assert.equal(pRetry.dispatchCount, 1, 'retryFailedOnly dispatches ONLY profB');
	assert.deepEqual(pRetry.enabledProfileIds, ['profB']);
	const rRetry = c.confirmRetryFailedOnly(pRetry.planId, {requestId: 'U_RETRY_1'});
	assert.equal(rRetry.ok, true);
	assert.equal(c.getNodes().find(n => n.uid === 'profB:b1').port, '8443');

	/* 7d. Live log viewer close & history retrieval after close */
	c.openLogViewer(rAll.taskId);
	assert.equal(c.getViewModel('profiles').liveLog.open, true);
	c.closeLogViewer();
	assert.equal(c.getViewModel('profiles').liveLog.open, false);
	const hist = c.getLogHistory({taskId: rAll.taskId});
	assert.equal(hist.length, 1);
	const reopened = c.reopenLogFromHistory(rAll.taskId);
	assert.equal(reopened.ok, true);
	assert.ok(reopened.record.entries.length >= 2);
})();

/* 8. Phase 0 Integration Cases via REAL Fss4Refs, Fss4Drafts & Fss4Txn: S106-05/06/11/17/20 & S107-04/10 + Tokyo/Netflix */
(function testPhase0CasesRealIntegration() {
	const baseEp = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
	const validEv = {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: 'kv12'};

	/* S106-05: Cross-source same-locator conflict (#8 owned by A:u8, source B tries locator 8) -> IDENTITY_MISMATCH, autoBind:false */
	const nodes05 = [
		{locator: 8, uid: 'A:u8', source: 'A', identity: 'u8', name: 'A-Node8', type: 4},
		{locator: 2, uid: 'B:u2', source: 'B', identity: 'u2', name: 'B-Node2', type: 4}
	];
	const refs05 = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u8', locator: 8, front: 'inherit', frontUid: null}];
	const c05 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes05, refs: refs05, loadedNodes: nodes05, loadedRefs: refs05, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}, {id: 'B', name: 'B', url: 'https://b.invalid/s', enabled: true}]
	});
	const p05 = c05.previewSyncProfile('B', {status: 'ok', nodes: [
		{locator: 2, uid: 'B:u2', source: 'B', identity: 'u2', name: 'B-Node2', type: 4},
		{locator: 8, uid: 'B:u8', source: 'B', identity: 'u8', name: 'B-Hijack8', type: 4}
	]});
	assert.equal(p05.sourcePreview.refsPlan.allowed, false, 'S106-05 must block via real Fss4Refs');
	assert.ok(p05.sourcePreview.refsPlan.issues.some(i => i.code === 'IDENTITY_MISMATCH'));
	assert.ok(p05.sourcePreview.items.pendingRepair.some(pr => pr.code === 'IDENTITY_MISMATCH'));

	/* S106-06: Same identity A:u8 reordered to #9 with local alias override -> uid kept, locator 9, aliasKept:true */
	const nodes06 = [{locator: 8, uid: 'A:u8', source: 'A', identity: 'u8', name: '本地重命名-日本', localAliasOverride: true, type: 4}];
	const c06 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes06, loadedNodes: nodes06, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}]
	});
	const p06 = c06.previewSyncProfile('A', {status: 'ok', nodes: [{locator: 9, source: 'A', identity: 'u8', name: 'Remote-New-Name', type: 4}]});
	assert.equal(p06.sourcePreview.summary.updated, 1);
	assert.equal(p06.sourcePreview.items.updated[0].uid, 'A:u8');
	assert.equal(p06.sourcePreview.items.updated[0].locatorAfter, 9);
	assert.equal(p06.sourcePreview.items.updated[0].aliasKept, true);
	const r06 = c06.confirmSyncProfile(p06.planId, {requestId: 'U_S106_06'});
	assert.equal(r06.ok, true);
	assert.equal(c06.getNodes()[0].name, '本地重命名-日本');
	assert.equal(c06.getNodes()[0].locator, 9);

	/* S106-11: Duplicate identity A:u2 -> AMBIGUOUS, writes=0 */
	const nodes11 = [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'SameAlias', type: 4}];
	const c11 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes11, loadedNodes: nodes11, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}]
	});
	const p11 = c11.previewSyncProfile('A', {status: 'ok', nodes: [
		{locator: 2, source: 'A', identity: 'u2', name: 'SameAlias', type: 4},
		{locator: 3, source: 'A', identity: 'u2', name: 'SameAlias', type: 4}
	]});
	assert.equal(p11.sourcePreview.refsPlan.allowed, false);
	assert.ok(p11.sourcePreview.refsPlan.issues.some(i => i.code === 'AMBIGUOUS'));
	const r11 = c11.confirmSyncProfile(p11.planId, {requestId: 'U_S106_11'});
	assert.equal(r11.ok, false);
	assert.equal(r11.writes, 0);

	/* S106-17: Delete profile A with shared front #41 (2 consumers) -> default retains uid & cancels schedule; cleanup:true -> IN_USE (2 consumers) */
	const nodes17 = [
		{locator: 2, uid: 'local:n2', source: 'local', identity: 'n2', name: 'Land2', type: 4, dialerRaw: '41', dialerIdent: 'u41'},
		{locator: 8, uid: 'local:n8', source: 'local', identity: 'n8', name: 'Land8', type: 4, dialerRaw: '41', dialerIdent: 'u41'},
		{locator: 41, uid: 'A:u41', source: 'A', identity: 'u41', name: 'SharedFront41', type: 4}
	];
	const refs17 = [
		{owner: 'video', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'local:n2', locator: 2, front: 'inherit', frontUid: null},
		{owner: 'music', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'local:n8', locator: 8, front: 'inherit', frontUid: null}
	];
	const c17 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes17, refs: refs17, loadedNodes: nodes17, loadedRefs: refs17, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: '来源A', url: 'https://a.invalid/s', enabled: true, schedule_enabled: true, schedule_type: '1', schedule_hour: '3', schedule_minute: '0'}]
	});
	/* Explicit cleanup path first -> blocked IN_USE with 2 consumers! */
	const pPurge17 = c17.previewDeleteProfile('A', {cleanupNodes: true});
	assert.equal(pPurge17.allowed, false);
	assert.equal(pPurge17.delegatedTo89, true);
	assert.ok(pPurge17.refsPlan.issues.some(i => i.code === 'IN_USE'));
	const savedConsumers = pPurge17.refsPlan.impacts.filter(im => im.view === 'saved' && im.reason === 'IN_USE');
	assert.equal(savedConsumers.length, 2, 'S106-17 must list both consumers of shared front #41');
	const rPurge17 = c17.confirmDeleteProfile(pPurge17.planId, {requestId: 'U_PURGE_17'});
	assert.equal(rPurge17.ok, false);
	assert.equal(rPurge17.code, 'IN_USE');

	/* Default safe delete path -> converts to local keeping stable uid & cancels schedule! */
	const pDel17 = c17.previewDeleteProfile('A', {cleanupNodes: false});
	assert.equal(pDel17.allowed, true);
	assert.equal(pDel17.retainedUid, true);
	const rDel17 = c17.confirmDeleteProfile(pDel17.planId, {requestId: 'U_DEL_17'});
	assert.equal(rDel17.ok, true);
	assert.equal(rDel17.retainedUid, true);
	assert.equal(rDel17.scheduleCancelled, true);
	assert.deepEqual(rDel17.convertedToLocalUids, ['A:u41']);
	const retainedNode = c17.getNodes().find(n => n.uid === 'A:u41');
	assert.equal(retainedNode.source, 'local', 'node converted to local manual while keeping stable uid A:u41');

	/* S106-20: Protocol downgrade VLESS(4) -> TUIC(7) on active shunt -> CAPABILITY_LOSS; write fault across Schema 1/2 & native/shell -> restore_or_protect, cachePublished:false */
	const nodes20 = [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'VLESS-2', type: 4}];
	const refs20 = [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}];
	const c20Cap = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes20, refs: refs20, loadedNodes: nodes20, loadedRefs: refs20, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}]
	});
	const p20Cap = c20Cap.previewSyncProfile('A', {status: 'ok', nodes: [{locator: 2, source: 'A', identity: 'u2', name: 'TUIC-2', type: 7}]});
	assert.equal(p20Cap.sourcePreview.refsPlan.allowed, false);
	assert.ok(p20Cap.sourcePreview.refsPlan.losses.some(l => l.reason === 'CAPABILITY_LOSS'));
	const r20Cap = c20Cap.confirmSyncProfile(p20Cap.planId, {requestId: 'U_S106_20_CAP'});
	assert.equal(r20Cap.ok, false);
	assert.equal(r20Cap.cachePublished, false);

	for (const sc of [1, 2]) {
		for (const eng of ['native', 'shell']) {
			const cFault = Sub.createSubscribeCenter({
				schema: sc, epoch: baseEp, nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Old', type: 4, port: '443'}],
				loadedNodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Old', type: 4, port: '443'}],
				loadedEvidence: validEv, loadedKvDigest: 'kv12',
				profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}],
				writeExecutor: () => ({ok: false, code: 'MID_WRITE_FAULT', undoVerified: eng === 'native'})
			});
			const pf = cFault.previewSyncProfile('A', {status: 'ok', nodes: [{locator: 2, source: 'A', identity: 'u2', name: 'New', type: 4, port: '8443'}]});
			const rf = cFault.confirmSyncProfile(pf.planId, {requestId: 'U_FLT_' + sc + '_' + eng, engine: eng});
			assert.equal(rf.ok, false);
			assert.equal(rf.onWriteFault, 'restore_or_protect');
			assert.equal(rf.cachePublished, false);
			assert.equal(cFault.getNodes()[0].port, '443', 'write fault must preserve old node on schema ' + sc + ' / ' + eng);
		}
	}

	/* S107-04 + S107-10 + Tokyo missing lists Netflix branch (no same-name replacement) + REAL Fss4Drafts IPv6 isolation */
	const draftKv = {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '0', ss_basic_proxy_ipv6_node: ''};
	const realDraftSess = Drafts.createDraftSession({kv: draftKv, savedKv: draftKv, loadedKv: draftKv, savedRevision: 12, loadedRevision: 12});
	realDraftSess.setFieldDraft('ss_basic_proxy_ipv6', '1');
	realDraftSess.setFieldDraft('ss_basic_proxy_ipv6_node', '41');
	const draftBeforeJson = JSON.stringify({hasUnsaved: realDraftSess.hasUnsaved(), items: realDraftSess.getDiffModel().items});

	const nodes10 = [
		{locator: 2, uid: 'A:tokyo', source: 'A', identity: 'tokyo', name: '东京节点', type: 4},
		{locator: 8, uid: 'B:hk', source: 'B', identity: 'hk', name: '香港节点', type: 4}
	];
	const refs10 = [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:tokyo', locator: 2, front: 'inherit', frontUid: null}];
	const c10 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes10, refs: refs10, loadedNodes: nodes10, loadedRefs: refs10, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		draftSession: realDraftSess,
		profiles: [
			{id: 'A', name: '档案A', url: 'https://a.invalid/sub?token=A10', enabled: true, schedule_enabled: true, schedule_type: '1', schedule_hour: '3', schedule_minute: '0'},
			{id: 'B', name: '档案B', url: 'https://b.invalid/sub?token=B10', enabled: true, schedule_enabled: true, schedule_type: '1', schedule_hour: '4', schedule_minute: '0'}
		]
	});

	/* Tokyo disappears while remote sends a DIFFERENT identity with same name '东京节点' -> MUST NOT replace by name; lists Netflix branch! */
	const pTokyo = c10.previewSyncProfile('A', {status: 'ok', nodes: [
		{locator: 12, source: 'A', identity: 'tokyo_new_diff_id', name: '东京节点', type: 4}
	]});
	assert.equal(pTokyo.sourcePreview.summary.missing, 1);
	assert.equal(pTokyo.sourcePreview.items.missing[0].uid, 'A:tokyo');
	assert.equal(pTokyo.sourcePreview.items.missing[0].sameNamePresentNotBound, true, 'must NEVER replace missing node by same name');
	assert.equal(pTokyo.sourcePreview.refsPlan.allowed, false);
	assert.ok(pTokyo.sourcePreview.refsPlan.impacts.some(im => im.owner === 'netflix' && im.status === 'blocked' && im.reason === 'IN_USE'), 'must list affected Netflix branch via real Fss4Refs');
	c10.cancelPreview();

	/* S107-10: Save A only (0 downloads) & Sync A (1 job) -> IPv6 draft 41 still pending, B unscheduled/untouched! */
	const pSaveA = c10.previewSaveProfile('A', {exclude: '低速'});
	const rSaveA = c10.confirmSaveProfile(pSaveA.planId, {requestId: 'U_S107_10_SAVE'});
	assert.equal(rSaveA.ok, true);
	assert.equal(rSaveA.downloads, 0);
	assert.equal(rSaveA.unrelatedDraftWrites, 0);
	assert.equal(rSaveA.otherProfilesScheduled, 0);
	assert.equal(JSON.stringify({hasUnsaved: realDraftSess.hasUnsaved(), items: realDraftSess.getDiffModel().items}), draftBeforeJson, 'IPv6 draft 41 must stay pending in Fss4Drafts');

	/* S107-04: Background edit bumps revision while plan pending -> CONFLICT, writes:0, draftKept:true */
	c10.openProfileEditor('A');
	c10.setProfileEditorField('include', '东京');
	const pStale = c10.previewSaveProfile('A');
	c10.simulateExternalRevisionBump(14, 'background_sync');
	const rConf = c10.confirmSaveProfile(pStale.planId, {requestId: 'U_S107_04'});
	assert.equal(rConf.ok, false);
	assert.equal(rConf.code, 'CONFLICT');
	assert.equal(rConf.writes, 0);
	assert.equal(rConf.draftKept, true);
	assert.equal(c10.getViewModel('profiles').editor.open, true, 'editor draft preserved on CONFLICT');

	/* Real Fss4Txn receiptViewModel projection emitted DIRECTLY by Fss4Subscribe on task receipts! */
	assert.ok(rSaveA.txnReceiptView, 'confirmSaveProfile must emit real Fss4Txn.receiptViewModel');
	assert.equal(rSaveA.txnReceiptView.state, 'saved_only');
	assert.equal(rSaveA.txnReceiptView.loadedVerified, false);

	/* 8b. Cluster 3/4/5 Extended Integration Tests:
	 * - Live DBus refs hydration (no explicit opts.refs)
	 * - Real Fss4Drafts overlay via getDiffModel() (no getDraftRefs())
	 * - Non-blocking runScheduledSync + valid Fss4Nav handoffTarget
	 * - Fail-closed confirmDeleteProfile when loadedEvidence missing
	 * - pendingRepair > 0 commit blocker (duplicate NEW incoming identities)
	 * - save_and_subscribe legacySyncPreview & atomic confirmSyncProfile + new-profile save_and_sync + schedule failure surfacing
	 * - No locator >= 1000 sentinel (real node at locator 1005 participates in IDENTITY_MISMATCH; new node uses locator:null)
	 */
	const liveDbKv = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		fss_node_current: '2',
		fss_node_current_identity: 'tokyo',
		fss_node_order: '2,8,41',
		fss_node_2: b64Json({_id: '2', name: '东京节点', type: '4', _identity: 'tokyo', _profile_id: 'profA'}),
		fss_node_8: b64Json({_id: '8', name: '香港节点', type: '4', _identity: 'hk', _profile_id: 'profB'}),
		fss_node_41: b64Json({_id: '41', name: '新加坡41', type: '4', _identity: 'sg41', _profile_id: 'profA'}),
		ss_basic_shunt_rules: b64Json([{id: 'netflix', enabled: 1, target_node_id: '2', target_node_identity: 'tokyo'}]),
		ss_basic_block_webrtc: '1',
		ss_basic_block_webrtc_action: 'proxy',
		ss_basic_block_webrtc_node: '',
		ss_subprof_ids: 'profA',
		ss_subprof_profA: b64Json({
			id: 'profA', name: '档案A', url: 'https://a.invalid/sub?token=LIVEA', enabled: true,
			schedule: {enabled: true, type: '1', hour: '3', minute: '0'}
		})
	};
	const liveNodes = Sub.extractNodesFromKv(liveDbKv);
	const liveRefs = Sub.extractRefsFromKv(liveDbKv, liveNodes);
	assert.ok(liveRefs.some(r => r.owner === 'sys' && r.uid === 'profA:tokyo'), 'extractRefsFromKv must hydrate system ref');
	assert.ok(liveRefs.some(r => r.owner === 'netflix' && r.uid === 'profA:tokyo'), 'extractRefsFromKv must hydrate shunt rule ref');
	assert.ok(liveRefs.some(r => r.owner === 'rtc' && r.binding === 'follow'), 'extractRefsFromKv must hydrate WebRTC ref');

	const draftKv2 = {ss_basic_proxy_ipv6: '0', ss_basic_proxy_ipv6_node: ''};
	const realDraft2 = Drafts.createDraftSession({kv: draftKv2, savedKv: draftKv2, loadedKv: draftKv2, savedRevision: 12, loadedRevision: 12});
	realDraft2.setFieldDraft('ss_basic_proxy_ipv6', '1');
	realDraft2.setFieldDraft('ss_basic_proxy_ipv6_node', '41');
	let recompareHandoffs = [];
	const cLive = Sub.createSubscribeCenter({
		epoch: baseEp,
		kv: liveDbKv,
		loadedNodes: liveNodes,
		loadedRefs: liveRefs,
		loadedEvidence: validEv,
		loadedKvDigest: 'kv12',
		draftSession: realDraft2,
		onDraftConflictRecompare: h => recompareHandoffs.push(h)
	});
	/* Without opts.refs, Tokyo disappearing blocks via live-hydrated netflix ref, AND #41 disappearing surfaces real Fss4Drafts v6 draft ref! */
	const pLiveMiss = cLive.previewSyncProfile('profA', {status: 'ok', nodes: []});
	assert.equal(pLiveMiss.sourcePreview.refsPlan.allowed, false);
	assert.ok(pLiveMiss.sourcePreview.refsPlan.impacts.some(im => im.view === 'saved' && im.owner === 'netflix'));
	assert.ok(pLiveMiss.sourcePreview.refsPlan.impacts.some(im => im.view === 'draft' && im.owner === 'v6'),
		'real Fss4Drafts getDiffModel() must feed draftRefs into Fss4Refs without nonexistent getDraftRefs()');
	cLive.cancelPreview();

	/* Non-blocking runScheduledSync runs against SAVED revision, preserves open editor, emits valid Fss4Nav handoffTarget (NOT #main)! */
	cLive.openProfileEditor('profA');
	cLive.setProfileEditorField('name', '未保存编辑名称');
	const schedRes = cLive.runScheduledSync('profA', {status: 'ok', nodes: []});
	assert.equal(schedRes.ok, false);
	assert.equal(schedRes.versionSource, 'saved');
	assert.equal(schedRes.blockingModal, false);
	assert.equal(schedRes.editorPreserved, true);
	assert.equal(cLive.getViewModel('profiles').editor.open, true, 'scheduled sync must NOT disrupt open editor');
	assert.equal(schedRes.conflictWithDrafts, true);
	assert.notEqual(schedRes.handoffTarget.hash, '#main');
	assert.equal(schedRes.handoffTarget.params.source, 'profiles');
	assert.equal(schedRes.handoffTarget.params.notice, 'scheduled_sync_conflict');
	const hc = cLive.handoffConflictToDrafts({reason: 'test'});
	assert.notEqual(hc.targetHash, '#main');
	assert.equal(hc.params.notice, 'draft_conflict');
	assert.equal(recompareHandoffs.length, 1);
	cLive.cancelProfileEditor();

	/* Fail-closed confirmDeleteProfile: missing loadedEvidence MUST block BOTH cleanupNodes:false AND cleanupNodes:true! */
	const cNoEv = Sub.createSubscribeCenter({
		epoch: baseEp,
		nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'N2', type: 4}],
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}]
	});
	const pDelNoEv = cNoEv.previewDeleteProfile('A', {cleanupNodes: false});
	assert.equal(pDelNoEv.allowed, false, 'profile.remove must fail closed when loadedEvidence is missing');
	const rDelNoEv = cNoEv.confirmDeleteProfile(pDelNoEv.planId, {requestId: 'U_DEL_NOEV'});
	assert.equal(rDelNoEv.ok, false);
	assert.equal(rDelNoEv.code, 'LOADED_EVIDENCE_MISSING');
	assert.equal(rDelNoEv.preservedProfile, true);
	assert.equal(cNoEv.getViewModel('profiles').profiles.length, 1);

	/* pendingRepair > 0 commit blocker (duplicate NEW incoming identities on single source) */
	const cDupNew = Sub.createSubscribeCenter({
		epoch: baseEp,
		nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Keep2', type: 4}],
		loadedNodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Keep2', type: 4}],
		loadedEvidence: validEv,
		loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}]
	});
	const pDupNew = cDupNew.previewSyncProfile('A', {status: 'ok', nodes: [
		{locator: 2, source: 'A', identity: 'u2', name: 'Keep2', type: 4},
		{source: 'A', identity: 'dup_new', name: 'Dup1', type: 4},
		{source: 'A', identity: 'dup_new', name: 'Dup2', type: 4}
	]});
	assert.equal(pDupNew.sourcePreview.summary.pendingRepair, 2);
	const rDupNew = cDupNew.confirmSyncProfile(pDupNew.planId, {requestId: 'U_DUP_NEW'});
	assert.equal(rDupNew.ok, false);
	assert.equal(rDupNew.blockedByPendingRepair, true);
	assert.equal(rDupNew.writes, 0);
	assert.equal(rDupNew.cachePublished, false);

	/* Cluster 4: save_and_subscribe includes legacySyncPreview + atomic block; new profile save_and_sync; atomic confirmSyncProfile rollback & schedule failure surfacing */
	const legNodes = [{locator: 2, uid: 'legacy:l2', source: 'legacy', identity: 'l2', name: 'LegacyTokyo', type: 4}];
	const legRefs = [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'legacy:l2', locator: 2, front: 'inherit', frontUid: null}];
	const cLeg = Sub.createSubscribeCenter({
		epoch: baseEp,
		kv: {ss_online_links: 'https://leg.invalid/sub?token=L1', ss_basic_exclude: '旧过滤'},
		nodes: legNodes, refs: legRefs, loadedNodes: legNodes, loadedRefs: legRefs, loadedEvidence: validEv, loadedKvDigest: 'kv12'
	});
	cLeg.setDefaultsField('ss_basic_exclude', '新过滤');
	const pLegBlk = cLeg.previewSaveDefaults({mode: 'save_and_subscribe', incomingLegacySpec: {status: 'ok', nodes: []}});
	assert.ok(pLegBlk.legacySyncPreview, 'save_and_subscribe preview MUST include legacySyncPreview');
	assert.equal(pLegBlk.legacySyncPreview.refsPlan.allowed, false);
	const rLegBlk = cLeg.confirmSaveDefaults(pLegBlk.planId, {requestId: 'U_LEG_BLK'});
	assert.equal(rLegBlk.ok, false);
	assert.equal(cLeg.getViewModel('defaults').savedRevision, 12, 'blocked save_and_subscribe must not advance savedRevision');

	let failSchedSync = false;
	const cAtom = Sub.createSubscribeCenter({
		epoch: baseEp,
		nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Node2', type: 4}],
		refs: [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}],
		loadedNodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Node2', type: 4}],
		loadedRefs: [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}],
		loadedEvidence: validEv,
		loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: '原名A', url: 'https://a.invalid/s', enabled: true, schedule_enabled: true, schedule_type: '1', schedule_hour: '2', schedule_minute: '0'}],
		scheduleRegistrar: () => failSchedSync ? {ok: false, code: 'CRU_LOCKED', reason: 'cru locked'} : {ok: true}
	});
	/* Atomic failure: edit name & schedule_hour, then save_and_sync fails IN_USE -> saved profile, activeSchedule, savedRevision, editor ALL untouched! */
	cAtom.openProfileEditor('A');
	cAtom.setProfileEditorField('name', '不应落盘的新名');
	cAtom.setProfileEditorField('schedule_hour', '9');
	const pAtomFail = cAtom.previewSyncProfile('A', {status: 'ok', nodes: []}, {saveAndSync: true});
	assert.equal(pAtomFail.ok, true);
	assert.ok(pAtomFail.profileChanges.some(ch => ch.field === 'submgr_profile_name'));
	const rAtomFail = cAtom.confirmSyncProfile(pAtomFail.planId, {requestId: 'U_ATOM_FAIL'});
	assert.equal(rAtomFail.ok, false);
	assert.equal(cAtom.getRawProfileForTest('A').name, '原名A', 'atomic confirmSyncProfile must NOT mutate saved profile on sync failure');
	assert.equal(cAtom.getRawProfileForTest('A').activeSchedule.cronExpr, '0 2 * * *');
	assert.equal(cAtom.getViewModel('profiles').savedRevision, 12);
	assert.equal(cAtom.getViewModel('profiles').editor.open, true, 'open editor preserved on failed save_and_sync');
	/* Schedule failure surfaced on successful save_and_sync! */
	failSchedSync = true;
	const pAtomSchFail = cAtom.previewSyncProfile('A', {status: 'ok', nodes: [{locator: 2, source: 'A', identity: 'u2', name: 'Node2', type: 4}]}, {saveAndSync: true});
	const rAtomSchFail = cAtom.confirmSyncProfile(pAtomSchFail.planId, {requestId: 'U_ATOM_SCH'});
	assert.equal(rAtomSchFail.ok, true);
	assert.equal(rAtomSchFail.state, 'saved_unscheduled', 'schedule failure in confirmSyncProfile must surface saved_unscheduled');
	assert.equal(rAtomSchFail.nextAction, 'retry_schedule');
	assert.equal(rAtomSchFail.preservedOldSchedule, true);
	/* Brand-new profile save_and_sync works too! */
	failSchedSync = false;
	cAtom.openProfileEditor(null);
	cAtom.setProfileEditorField('name', '新档案C');
	cAtom.setProfileEditorField('url', 'https://c.invalid/sub');
	const pNewSync = cAtom.previewSyncProfile(null, {status: 'ok', nodes: [{identity: 'c1', name: 'NewC1', type: 4}]}, {saveAndSync: true});
	assert.equal(pNewSync.ok, true);
	assert.equal(pNewSync.isNew, true);
	assert.equal(pNewSync.sourcePreview.items.added[0].locator, null, 'unsaved incoming node must use locator:null (no 1000 sentinel)');
	const rNewSync = cAtom.confirmSyncProfile(pNewSync.planId, {requestId: 'U_NEW_SYNC'});
	assert.equal(rNewSync.ok, true);
	assert.ok(cAtom.getViewModel('profiles').profiles.some(p => p.name === '新档案C'));

	/* Cluster 5: No locator >= 1000 sentinel — real node at locator 1005 catches IDENTITY_MISMATCH and is never reassigned! */
	const nodes1005 = [
		{locator: 1005, uid: 'A:u1005', source: 'A', identity: 'u1005', name: 'Real1005', type: 4},
		{locator: 2, uid: 'B:u2', source: 'B', identity: 'u2', name: 'B2', type: 4}
	];
	const c1005 = Sub.createSubscribeCenter({
		epoch: baseEp, nodes: nodes1005, loadedNodes: nodes1005, loadedEvidence: validEv, loadedKvDigest: 'kv12',
		profiles: [{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true}, {id: 'B', name: 'B', url: 'https://b.invalid/s', enabled: true}]
	});
	const pHijack1005 = c1005.previewSyncProfile('B', {status: 'ok', nodes: [
		{locator: 2, source: 'B', identity: 'u2', name: 'B2', type: 4},
		{locator: 1005, source: 'B', identity: 'evil_b', name: 'Hijack1005', type: 4}
	]});
	assert.ok(pHijack1005.sourcePreview.items.pendingRepair.some(pr => pr.code === 'IDENTITY_MISMATCH' && pr.locator === 1005),
		'real node at locator 1005 must trigger IDENTITY_MISMATCH (no locator>=1000 sentinel!)');
	c1005.cancelPreview();
	const pAdd1006 = c1005.previewSyncProfile('B', {status: 'ok', nodes: [
		{locator: 2, source: 'B', identity: 'u2', name: 'B2', type: 4},
		{source: 'B', identity: 'b_new', name: 'BNew', type: 4}
	]});
	assert.equal(pAdd1006.sourcePreview.items.added[0].locator, null);
	assert.equal(c1005.confirmSyncProfile(pAdd1006.planId, {requestId: 'U_ADD_1006'}).ok, true);
	assert.equal(c1005.getNodes().find(n => n.uid === 'A:u1005').locator, 1005, 'A:u1005 must keep locator 1005');
	assert.equal(c1005.getNodes().find(n => n.uid === 'B:b_new').locator, 1006, 'new node gets next free locator 1006');

	/* Round 2 Regression 1: save_and_sync_profile + MID_WRITE_FAULT MUST keep saved profile verbatim (never overwrite with staged draft!) */
	const cWriteAtom = Sub.createSubscribeCenter({
		epoch: baseEp,
		nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'OldNode', type: 4, port: '443'}],
		loadedNodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'OldNode', type: 4, port: '443'}],
		loadedEvidence: validEv,
		loadedKvDigest: 'kv12',
		profiles: [{
			id: 'A', name: '已保存原名', url: 'https://a.invalid/sub', enabled: true, exclude: '原过滤',
			schedule_enabled: true, schedule_type: '1', schedule_hour: '2', schedule_minute: '0'
		}],
		writeExecutor: () => ({ok: false, code: 'MID_WRITE_FAULT', undoVerified: true})
	});
	cWriteAtom.openProfileEditor('A');
	cWriteAtom.setProfileEditorField('name', '未落盘草稿新名');
	cWriteAtom.setProfileEditorField('exclude', '未落盘草稿过滤');
	cWriteAtom.setProfileEditorField('schedule_hour', '11');
	const pWriteAtom = cWriteAtom.previewSyncProfile('A', {
		status: 'ok',
		nodes: [{locator: 2, source: 'A', identity: 'u2', name: 'NewNode', type: 4, port: '8443'}]
	}, {saveAndSync: true});
	assert.equal(pWriteAtom.ok, true);
	const rWriteAtom = cWriteAtom.confirmSyncProfile(pWriteAtom.planId, {requestId: 'U_R2_WRITE_ATOM'});
	assert.equal(rWriteAtom.ok, false);
	assert.equal(rWriteAtom.code, 'MID_WRITE_FAULT');
	assert.equal(rWriteAtom.cachePublished, false);
	const savedAfterFault = cWriteAtom.getRawProfileForTest('A');
	assert.equal(savedAfterFault.name, '已保存原名', 'MID_WRITE_FAULT on save_and_sync_profile must NOT overwrite saved profile name with draft');
	assert.equal(savedAfterFault.exclude, '原过滤', 'MID_WRITE_FAULT on save_and_sync_profile must NOT overwrite saved profile settings with draft');
	assert.equal(savedAfterFault.schedule_hour, '2', 'MID_WRITE_FAULT must keep saved schedule_hour verbatim');
	assert.equal(savedAfterFault.activeSchedule.cronExpr, '0 2 * * *');
	assert.equal(cWriteAtom.getNodes()[0].port, '443');
	assert.equal(cWriteAtom.getViewModel('profiles').savedRevision, 12);
	assert.equal(cWriteAtom.getViewModel('profiles').editor.open, true);

	/* Round 2 Regression 2: Fail-closed refs.plan gate on error envelope (refsApi: {}) for confirmSyncProfile, runScheduledSync & deleteProfile */
	const cBadRefs = Sub.createSubscribeCenter({
		epoch: baseEp,
		refsApi: {},
		nodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Protected2', type: 4}],
		refs: [{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}],
		loadedNodes: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2', name: 'Protected2', type: 4}],
		loadedEvidence: validEv,
		loadedKvDigest: 'kv12',
		profiles: [
			{id: 'A', name: 'A', url: 'https://a.invalid/s', enabled: true, schedule_enabled: true, schedule_type: '1', schedule_hour: '3', schedule_minute: '0'},
			{id: 'EmptyP', name: 'EmptyP', url: 'https://e.invalid/s', enabled: true}
		]
	});
	const pBadRefsSync = cBadRefs.previewSyncProfile('A', {status: 'ok', nodes: []});
	assert.equal(pBadRefsSync.sourcePreview.refsPlan, null);
	assert.equal(pBadRefsSync.sourcePreview.refsPlanEnvelope.kind, 'error');
	assert.equal(pBadRefsSync.sourcePreview.refsPlanEnvelope.data.code, 'DEPENDENCY_MISSING');
	const rBadRefsSync = cBadRefs.confirmSyncProfile(pBadRefsSync.planId, {requestId: 'U_R2_BAD_REFS_SYNC'});
	assert.equal(rBadRefsSync.ok, false, 'confirmSyncProfile must fail closed when refs.plan returns error envelope');
	assert.equal(rBadRefsSync.code, 'DEPENDENCY_MISSING');
	assert.equal(rBadRefsSync.cachePublished, false);
	assert.equal(rBadRefsSync.writes, 0);
	assert.equal(cBadRefs.getNodes().length, 1, 'fail-closed confirmSyncProfile must delete ZERO nodes');

	const rBadRefsCron = cBadRefs.runScheduledSync('A', {status: 'ok', nodes: []});
	assert.equal(rBadRefsCron.ok, false, 'runScheduledSync must fail closed when refs.plan returns error envelope');
	assert.equal(rBadRefsCron.code, 'DEPENDENCY_MISSING');
	assert.equal(rBadRefsCron.cachePublished, false);
	assert.equal(rBadRefsCron.writes, 0);
	assert.equal(cBadRefs.getNodes().length, 1, 'fail-closed runScheduledSync must delete ZERO nodes');

	const pBadRefsDel = cBadRefs.previewDeleteProfile('EmptyP', {cleanupNodes: false});
	assert.equal(pBadRefsDel.allowed, false, '0-bound-node profile.remove must also fail closed on refs.plan error envelope');
	const rBadRefsDel = cBadRefs.confirmDeleteProfile(pBadRefsDel.planId, {requestId: 'U_R2_BAD_REFS_DEL'});
	assert.equal(rBadRefsDel.ok, false);
	assert.equal(rBadRefsDel.code, 'DEPENDENCY_MISSING');
	assert.equal(rBadRefsDel.preservedProfile, true);

	/* Round 2 Regression 2b: runScheduledSync with reparseInputPending returns REPARSE_INPUT_REQUIRED (not SUBSCRIPTION_SYNC_FAILED)! */
	const pFltLive = cLive.previewSaveProfile('profA', {exclude: '仅定时重解析测试'});
	assert.equal(cLive.confirmSaveProfile(pFltLive.planId, {requestId: 'U_R2_CRON_FLT'}).ok, true);
	const rCronReparse = cLive.runScheduledSync('profA', {status: 'unchanged', nodes: []});
	assert.equal(rCronReparse.ok, false);
	assert.equal(rCronReparse.code, 'REPARSE_INPUT_REQUIRED');
	assert.equal(rCronReparse.cachePublished, false);
	assert.equal(rCronReparse.writes, 0);
})();

console.log('tests/fss4_subscribe.js: all checks passed');
