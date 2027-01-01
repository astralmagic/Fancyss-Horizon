#!/usr/bin/env node
/* Unit + Real Shell Parity + Real #82 Fss4Drafts Isolation + Redaction Tests
 * for Issue #105 (fancyss/res/fss4-cron-core.js).
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MOD_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-cron-core.js');
const REBOOT_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_reboot_job.sh');
const MOD_SRC = fs.readFileSync(MOD_PATH, 'utf8');

const CC = require(MOD_PATH);
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Nav = require(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'));

function stripCommentsAndStrings(src) {
	return src
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/(^|[^:\\])\/\/[^\n]*/g, '$1')
		.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, '""');
}

/* 1. Pure ES5 & Zero-Unsafe-API Hygiene */
(function testStaticHygiene() {
	assert.equal(MOD_SRC.includes('\r\n'), false, 'fss4-cron-core.js must use LF line endings');
	const stripped = stripCommentsAndStrings(MOD_SRC);
	const forbidden = [
		/\b(let|const)\s+[A-Za-z_$]/,
		/=>/,
		/`/,
		/\bObject\.(assign|entries|values)\b/,
		/\bArray\.from\b/,
		/\.(includes|startsWith|endsWith|find|findIndex|flat)\s*\(/,
		/\bclass\s+[A-Za-z_$]/,
		/\.\.\.[A-Za-z_$]/,
		/\binnerHTML\b/,
		/\bouterHTML\b/,
		/\binsertAdjacentHTML\b/,
		/\blocalStorage\b/,
		/\bsessionStorage\b/,
		/\bdummy_script\b/,
		/\bpush_data\b/,
		/\bpush_data_ws\b/
	];
	for (const re of forbidden) {
		assert.equal(re.test(stripped), false, 'forbidden ES6/unsafe pattern in fss4-cron-core.js: ' + re);
	}
	assert.equal(CC.LEGACY_CONTROLS_18.length, 18, 'must track all 18 3.6.10 controls');
	assert.equal(CC.LEGACY_CONTROLS_18.filter(c => c.route === 'cron').length, 11);
	assert.equal(CC.LEGACY_CONTROLS_18.filter(c => c.route === 'core').length, 7);
	assert.equal(CC.INTERNAL_OPT_KEYS.length, 5);
})();

/* 2. All 6 Cron Modes, Field Visibility & Hidden Input Preservation */
(function testCronModesAndVisibility() {
	const base = {
		ss_reboot_check: '0',
		ss_basic_week: '3',
		ss_basic_day: '15',
		ss_basic_inter_min: '15',
		ss_basic_inter_hour: '6',
		ss_basic_inter_day: '5',
		ss_basic_inter_pre: '1',
		ss_basic_custom: '8,10,15',
		ss_basic_time_hour: '4',
		ss_basic_time_min: '30'
	};
	assert.deepEqual(CC.getVisibleCronFields(base), ['ss_reboot_check']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '1'})),
		['ss_reboot_check', 'ss_basic_time_hour', 'ss_basic_time_min']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '2'})),
		['ss_reboot_check', 'ss_basic_week', 'ss_basic_time_hour', 'ss_basic_time_min']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '3'})),
		['ss_reboot_check', 'ss_basic_day', 'ss_basic_time_hour', 'ss_basic_time_min']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '1'})),
		['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_min']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '2'})),
		['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_hour']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '3'})),
		['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_day', 'ss_basic_time_hour', 'ss_basic_time_min']);
	assert.deepEqual(CC.getVisibleCronFields(Object.assign({}, base, {ss_reboot_check: '5'})),
		['ss_reboot_check', 'ss_basic_custom', 'ss_basic_time_min']);

	assert.equal(CC.buildCronExpression(base).expression, null);
	assert.equal(CC.buildCronExpression(base).jobCount, 0);
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '1'})).expression, '30 4 * * *');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '2'})).expression, '30 4 * * 3');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '3'})).expression, '30 4 15 * *');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '1'})).expression, '*/15 * * * *');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '2'})).expression, '0 */6 * * *');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '4', ss_basic_inter_pre: '3'})).expression, '30 4 */5 * *');
	assert.equal(CC.buildCronExpression(Object.assign({}, base, {ss_reboot_check: '5'})).expression, '30 8,10,15 * * *');

	/* Switching modes preserves ALL hidden inputs verbatim */
	const center = CC.createCronCoreCenter({kv: base});
	center.setCronMode('5');
	center.setCronField('ss_basic_custom', '2,14,22');
	center.setCronMode('4');
	center.setIntervalUnit('1');
	center.setCronField('ss_basic_inter_min', '25');
	center.setCronMode('1');
	const vm = center.getCronViewModel();
	assert.equal(vm.draft.ss_basic_custom, '2,14,22', 'hidden custom hours preserved across mode switch');
	assert.equal(vm.draft.ss_basic_inter_min, '25', 'hidden interval min preserved across mode switch');
	assert.equal(vm.draft.ss_basic_week, '3', 'hidden week preserved');
	assert.equal(vm.draft.ss_basic_day, '15', 'hidden day preserved');
})();

/* 3. Real fancyss/scripts/ss_reboot_job.sh Expression & Validator Parity (POSIX Linux) */
(function testRealRebootJobShellParity() {
	if (process.platform === 'win32') return;
	const shText = fs.readFileSync(REBOOT_SH, 'utf8');
	const startIdx = shText.indexOf('remove_ss_reboot_job(){');
	const endIdx = shText.indexOf('__get_type_abbr_name()');
	assert.ok(startIdx > 0 && endIdx > startIdx, 'ss_reboot_job.sh functions missing');
	const fnBody = shText.slice(startIdx, endIdx);
	const shellCmd = process.env.FSS_TEST_BUSYBOX ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['bash'];

	function runRealShell(schedule) {
		const b64Custom = CC.encodeCustomHoursField(schedule.ss_basic_custom || '');
		const envLines = [
			'ss_reboot_check=' + JSON.stringify(String(schedule.ss_reboot_check || '0')),
			'ss_basic_week=' + JSON.stringify(String(schedule.ss_basic_week || '1')),
			'ss_basic_day=' + JSON.stringify(String(schedule.ss_basic_day || '1')),
			'ss_basic_inter_min=' + JSON.stringify(String(schedule.ss_basic_inter_min || '1')),
			'ss_basic_inter_hour=' + JSON.stringify(String(schedule.ss_basic_inter_hour || '1')),
			'ss_basic_inter_day=' + JSON.stringify(String(schedule.ss_basic_inter_day || '1')),
			'ss_basic_inter_pre=' + JSON.stringify(String(schedule.ss_basic_inter_pre || '1')),
			'ss_basic_time_hour=' + JSON.stringify(String(schedule.ss_basic_time_hour || '0')),
			'ss_basic_time_min=' + JSON.stringify(String(schedule.ss_basic_time_min || '0')),
			'CUSTOM_B64=' + JSON.stringify(b64Custom)
		].join('\n');
		const script = [
			envLines,
			'echo_date() { :; }',
			'base64_decode() { base64 -d; }',
			'dbus() { [ "$1" = "get" ] && [ "$2" = "ss_basic_custom" ] && printf "%s" "$CUSTOM_B64"; }',
			'cru() { if [ "$1" = "l" ]; then :; elif [ "$1" = "a" ]; then printf "CRU:%s|%s\\n" "$2" "$3"; fi; }',
			fnBody,
			'set_ss_reboot_job'
		].join('\n');
		const r = spawnSync(shellCmd[0], [...shellCmd.slice(1), '-c', script], {encoding: 'utf8', timeout: 15000});
		const m = /^CRU:([^|]+)\|(.+)$/m.exec(r.stdout || '');
		return {rc: r.status, jobId: m ? m[1] : null, fullSpec: m ? m[2] : null};
	}

	const validCases = [
		{ss_reboot_check: '0'},
		{ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '15'},
		{ss_reboot_check: '2', ss_basic_week: '7', ss_basic_time_hour: '4', ss_basic_time_min: '0'},
		{ss_reboot_check: '2', ss_basic_week: '0', ss_basic_time_hour: '4', ss_basic_time_min: '5'},
		{ss_reboot_check: '3', ss_basic_day: '31', ss_basic_time_hour: '2', ss_basic_time_min: '45'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '1', ss_basic_inter_min: '25'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '5'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '3', ss_basic_inter_day: '10', ss_basic_time_hour: '3', ss_basic_time_min: '20'},
		{ss_reboot_check: '5', ss_basic_custom: '0,8,15,23', ss_basic_time_min: '10'}
	];
	for (const sc of validCases) {
		const js = CC.buildCronExpression(sc);
		const sh = runRealShell(sc);
		assert.equal(js.ok, true, JSON.stringify(sc));
		assert.equal(sh.rc, 0, JSON.stringify(sc));
		if (sc.ss_reboot_check === '0') {
			assert.equal(js.expression, null);
			assert.equal(sh.fullSpec, null);
		} else {
			assert.equal(sh.jobId, 'ss_reboot');
			assert.equal(sh.fullSpec, js.expression + ' ' + CC.REBOOT_CRON_CMD, 'exact shell parity for ' + JSON.stringify(sc));
		}
	}

	const invalidCases = [
		{ss_reboot_check: '1', ss_basic_time_hour: '24', ss_basic_time_min: '0'},
		{ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '60'},
		{ss_reboot_check: '1', ss_basic_time_hour: '3 * * * * /bin/sh', ss_basic_time_min: '0'},
		{ss_reboot_check: '2', ss_basic_week: '8', ss_basic_time_hour: '3', ss_basic_time_min: '0'},
		{ss_reboot_check: '3', ss_basic_day: '32', ss_basic_time_hour: '3', ss_basic_time_min: '0'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '1', ss_basic_inter_min: '0'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '24'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '3', ss_basic_inter_day: '32', ss_basic_time_hour: '3', ss_basic_time_min: '0'},
		{ss_reboot_check: '5', ss_basic_custom: '', ss_basic_time_min: '0'},
		{ss_reboot_check: '5', ss_basic_custom: '3,8;id', ss_basic_time_min: '0'},
		{ss_reboot_check: '5', ss_basic_custom: '25', ss_basic_time_min: '0'}
	];
	for (const sc of invalidCases) {
		const js = CC.buildCronExpression(sc);
		const sh = runRealShell(sc);
		assert.equal(js.ok, false, 'JS must reject: ' + JSON.stringify(sc));
		assert.notEqual(sh.rc, 0, 'Shell must reject: ' + JSON.stringify(sc));
		assert.equal(sh.fullSpec, null, 'Shell must not install cru job on invalid input');
	}
})();

/* 4. Validation Errors, Duplicate Custom Hours, Injection & Legacy Preservation */
(function testValidationAndLegacyPreservation() {
	/* Duplicate custom hours rejected by JS even when numeric range is 0..23 */
	const dup1 = CC.validateCronSchedule({ss_reboot_check: '5', ss_basic_custom: '8,10,8', ss_basic_time_min: '15'});
	assert.equal(dup1.ok, false);
	assert.equal(dup1.errors[0].code, 'DUPLICATE_CUSTOM_HOUR');
	assert.equal(dup1.errors[0].field, 'ss_basic_custom');

	const dup2 = CC.validateCronSchedule({ss_reboot_check: '5', ss_basic_custom: '08,8', ss_basic_time_min: '15'});
	assert.equal(dup2.ok, false);
	assert.equal(dup2.errors[0].code, 'DUPLICATE_CUSTOM_HOUR');

	/* Legacy 60-minute value & out-of-preset values preserved verbatim without silent overwrite */
	const legacyCenter = CC.createCronCoreCenter({
		kv: {
			ss_reboot_check: '1',
			ss_basic_time_hour: '4',
			ss_basic_time_min: '60',
			ss_basic_week: '0',
			ss_basic_inter_min: '45',
			ss_basic_inter_hour: '18',
			ss_basic_inter_day: '31',
			ss_basic_custom: CC.encodeCustomHoursField('8,25')
		}
	});
	const vm0 = legacyCenter.getCronViewModel();
	assert.equal(vm0.draft.ss_basic_time_min, '60', 'legacy minute 60 preserved verbatim');
	assert.equal(vm0.draft.ss_basic_week, '0', 'legacy week 0 preserved verbatim');
	assert.equal(vm0.draft.ss_basic_inter_min, '45', 'legacy inter_min 45 preserved verbatim');
	assert.equal(vm0.draft.ss_basic_inter_hour, '18', 'legacy inter_hour 18 preserved verbatim');
	assert.equal(vm0.draft.ss_basic_inter_day, '31', 'legacy inter_day 31 preserved verbatim');
	assert.equal(vm0.draft.ss_basic_custom, '8,25', 'legacy base64 custom decoded and preserved verbatim');
	assert.equal(vm0.validation.ok, false);
	assert.ok(vm0.validation.fieldErrors.ss_basic_time_min, 'exact field error pinpoints ss_basic_time_min');
	assert.ok(vm0.validation.legacyNotes.length >= 5, 'all legacy anomalies annotated');

	/* Out-of-preset backend-valid values (week=0, inter_min=45, inter_hour=18, inter_day=31) still generate valid cron */
	assert.equal(CC.buildCronExpression({ss_reboot_check: '2', ss_basic_week: '0', ss_basic_time_hour: '3', ss_basic_time_min: '0'}).expression, '0 3 * * 0');
	assert.equal(CC.buildCronExpression({ss_reboot_check: '4', ss_basic_inter_pre: '1', ss_basic_inter_min: '45'}).expression, '*/45 * * * *');
	assert.equal(CC.buildCronExpression({ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '18'}).expression, '0 */18 * * *');
	assert.equal(CC.buildCronExpression({ss_reboot_check: '4', ss_basic_inter_pre: '3', ss_basic_inter_day: '31', ss_basic_time_hour: '2', ss_basic_time_min: '0'}).expression, '0 2 */31 * *');

	/* Saving invalid schedule must NOT overwrite saved schedule */
	const c2 = CC.createCronCoreCenter({
		kv: {ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '15'}
	});
	c2.setCronMode('5');
	c2.setCronField('ss_basic_custom', '');
	const badSave = c2.saveSchedule();
	assert.equal(badSave.ok, false);
	assert.equal(badSave.savedScheduleUnchanged, true);
	assert.equal(c2.getCronViewModel().savedSummary.cronExpression, '15 3 * * *');
	assert.equal(c2.getCronViewModel().cronJobs.rebootJobCount, 1);
})();

/* 5. Router-Calendar Next-Run Preview (Cross-Day, Cross-Month, Short-Month Skip, TZ) */
(function testRouterCalendarNextRun() {
	/* Cross-day in CST-8 (UTC+08:00): 2026-01-10 23:40 CST-8 -> next daily 03:15 is 2026-01-11 03:15 */
	const daily = CC.computeNextRun('2026-01-10T23:40:00+08:00', 'CST-8', {
		ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '15'
	});
	assert.equal(daily.ok, true);
	assert.equal(daily.routerTimezone, 'CST-8 (UTC+08:00)');
	assert.equal(daily.nextRun.formatted, '2026-01-11 03:15');
	assert.equal(daily.nextRun.crossesDay, true);
	assert.equal(daily.nextRun.crossesMonth, false);

	/* Monthly day 31: from 2026-01-31 04:00+08:00 (past 03:00) -> MUST skip Feb (no Feb 31!) -> 2026-03-31 03:00,
	 * then skip Apr (no Apr 31!) -> 2026-05-31 03:00 */
	const m31 = CC.computeNextRun('2026-01-31T04:00:00+08:00', 'UTC+08:00', {
		ss_reboot_check: '3', ss_basic_day: '31', ss_basic_time_hour: '3', ss_basic_time_min: '0'
	});
	assert.equal(m31.nextRun.formatted, '2026-03-31 03:00', 'must skip February and NEVER promise Feb 30/31');
	assert.equal(m31.nextRun.crossesMonth, true);
	assert.ok(m31.nextRun.skippedShortMonths.includes('2026-02'));
	assert.equal(m31.upcomingRuns[1].formatted, '2026-05-31 03:00', 'must skip April 30-day month');
	assert.equal(m31.upcomingRuns[2].formatted, '2026-07-31 03:00', 'must skip June 30-day month');

	/* Monthly day 29: non-leap 2026 skips Feb; leap 2028 hits Feb 29 */
	const m29NonLeap = CC.computeNextRun('2026-01-30T00:00:00+08:00', 'CST-8', {
		ss_reboot_check: '3', ss_basic_day: '29', ss_basic_time_hour: '2', ss_basic_time_min: '0'
	});
	assert.equal(m29NonLeap.nextRun.formatted, '2026-03-29 02:00');
	const m29Leap = CC.computeNextRun('2028-02-01T00:00:00+08:00', 'CST-8', {
		ss_reboot_check: '3', ss_basic_day: '29', ss_basic_time_hour: '2', ss_basic_time_min: '0'
	});
	assert.equal(m29Leap.nextRun.formatted, '2028-02-29 02:00');

	/* Interval min 25: 10:50 -> next is 11:00 (10-min gap at hour alignment, NOT 11:15) */
	const im25 = CC.computeNextRun('2026-03-10T10:50:00+08:00', 'CST-8', {
		ss_reboot_check: '4', ss_basic_inter_pre: '1', ss_basic_inter_min: '25'
	});
	assert.equal(im25.nextRun.formatted, '2026-03-10 11:00');
	assert.equal(im25.upcomingRuns[1].formatted, '2026-03-10 11:25');
	assert.equal(im25.upcomingRuns[2].formatted, '2026-03-10 11:50');

	/* Interval hour 5: 20:00 -> next is 00:00 next day (4h cross-day gap!) */
	const ih5 = CC.computeNextRun('2026-03-10T20:00:00+08:00', 'CST-8', {
		ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '5'
	});
	assert.equal(ih5.nextRun.formatted, '2026-03-11 00:00');
	assert.equal(ih5.nextRun.crossesDay, true);

	// Interval day 10 (BusyBox step 10 -> days 10, 20, 30): in Feb 2026 after Feb 20 04:00 -> skips missing Feb 30 -> Mar 10
	const id10 = CC.computeNextRun('2026-02-20T04:00:00+08:00', 'CST-8', {
		ss_reboot_check: '4', ss_basic_inter_pre: '3', ss_basic_inter_day: '10',
		ss_basic_time_hour: '3', ss_basic_time_min: '0'
	});
	assert.equal(id10.nextRun.formatted, '2026-03-10 03:00');
	assert.equal(id10.nextRun.crossesMonth, true);

	/* Custom hours across day wrap & negative router timezone UTC-05:00 */
	const cust = CC.computeNextRun('2026-05-01T15:30:00-05:00', 'UTC-05:00', {
		ss_reboot_check: '5', ss_basic_custom: '8,10,15', ss_basic_time_min: '30'
	});
	assert.equal(cust.routerTimezone, 'UTC-05:00');
	assert.equal(cust.nextRun.formatted, '2026-05-02 08:30');
	assert.equal(cust.upcomingRuns[1].formatted, '2026-05-02 10:30');
	assert.equal(cust.upcomingRuns[2].formatted, '2026-05-02 15:30');

	/* DST summer offset: America/New_York (EDT = UTC-04:00) & Europe/London (BST = UTC+01:00 vs GMT = UTC+00:00) */
	const nySummer = CC.computeNextRun('2026-07-10T12:00:00Z', 'America/New_York', {
		ss_reboot_check: '1', ss_basic_time_hour: '9', ss_basic_time_min: '0'
	});
	assert.equal(nySummer.tzKnown, true);
	assert.equal(nySummer.nextRunConfidence, 'exact');
	assert.equal(nySummer.tzOffsetMinutes, -240, 'NY summer offset must be EDT -240');
	assert.equal(nySummer.nowFormatted, '2026-07-10 08:00');
	assert.equal(nySummer.nextRun.formatted, '2026-07-10 09:00');
	assert.equal(nySummer.nextRun.iso, '2026-07-10T09:00:00-04:00');
	assert.equal(nySummer.nextRun.isDst, true);

	const lonSummer = CC.computeNextRun('2026-07-10T12:00:00Z', 'Europe/London', {
		ss_reboot_check: '1', ss_basic_time_hour: '14', ss_basic_time_min: '0'
	});
	assert.equal(lonSummer.tzOffsetMinutes, 60, 'London summer offset must be BST +60');
	assert.equal(lonSummer.nextRun.iso, '2026-07-10T14:00:00+01:00');
	const lonWinter = CC.computeNextRun('2026-01-10T12:00:00Z', 'Europe/London', {
		ss_reboot_check: '1', ss_basic_time_hour: '14', ss_basic_time_min: '0'
	});
	assert.equal(lonWinter.tzOffsetMinutes, 0, 'London winter offset must be GMT 0');
	assert.equal(lonWinter.nextRun.iso, '2026-01-10T14:00:00+00:00');

	/* POSIX DST rule spring-forward gap: 2026-03-08 02:30 DOES NOT EXIST in EST5EDT! Must skip to 2026-03-09 02:30! */
	for (const tzArg of ['America/New_York', 'EST5EDT,M3.2.0/2,M11.1.0/2', 'EST5EDT']) {
		const springGap = CC.computeNextRun('2026-03-08T06:30:00Z', tzArg, {
			ss_reboot_check: '1', ss_basic_time_hour: '2', ss_basic_time_min: '30'
		});
		assert.equal(springGap.tzKnown, true, tzArg);
		assert.equal(springGap.nextRun.formatted, '2026-03-09 02:30', tzArg + ' must NEVER promise spring-forward nonexistent 02:30');
		assert.equal(springGap.nextRun.iso, '2026-03-09T02:30:00-04:00', tzArg);
		assert.ok(springGap.nextRun.skippedDstGaps.includes('2026-03-08 02:30'), tzArg);
	}

	/* Unknown/unlisted timezone MUST NOT silently fabricate UTC+08:00! */
	for (const badTz of ['Mars/Olympus', 'Pacific/Chatham', 'FOO3BAR']) {
		const unk = CC.computeNextRun('2026-05-01T12:00:00Z', badTz, {
			ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '0'
		});
		assert.equal(unk.tzKnown, false, badTz + ' must be marked tzKnown=false');
		assert.equal(unk.nextRunConfidence, 'unconfirmed', badTz);
		assert.equal(unk.tzOffsetMinutes, null, badTz + ' must NOT fabricate +480');
		assert.equal(unk.nextRun, null, badTz + ' must NOT fabricate nextRun');
		assert.deepEqual(unk.upcomingRuns, [], badTz);
		assert.ok(unk.calendarNotes.some(n => n.includes('拒绝按 UTC+08:00')), badTz);
	}
})();

/* 6. Single-Job Invariant Across All 6 Modes & Zero Cross-Mutation */
(function testSingleJobInvariantAndIsolation() {
	const draftSession = Drafts.createDraftSession({
		savedKv: {ss_basic_dns_plan: '1', ss_basic_tfo: '0'},
		savedRevision: 12,
		loadedRevision: 12
	});
	draftSession.setIntent({
		field: 'ss_basic_dns_plan',
		before: '1',
		after: '2',
		page: '#dns',
		scope: 'dns.plan'
	});
	assert.equal(draftSession.getDiffModel().items.length, 1);

	const center = CC.createCronCoreCenter({
		kv: {
			ss_basic_enable: '1',
			ss_basic_status: '1',
			ss_basic_node_update: '1',
			ss_basic_node_update_day: '6',
			ss_basic_node_update_hr: '3',
			ss_basic_rule_update: '1',
			ss_basic_rule_update_time: '4',
			ss_basic_fw_batch_restore: '1',
			ss_basic_fp_reuse_xray: '0'
		},
		savedRevision: 12,
		loadedRevision: 12,
		activeOutbound: 'node-2',
		draftSession: draftSession
	});

	const modesToSave = [
		{ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '10'},
		{ss_reboot_check: '2', ss_basic_week: '6', ss_basic_time_hour: '4', ss_basic_time_min: '20'},
		{ss_reboot_check: '3', ss_basic_day: '15', ss_basic_time_hour: '5', ss_basic_time_min: '30'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '1', ss_basic_inter_min: '30'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '6'},
		{ss_reboot_check: '4', ss_basic_inter_pre: '3', ss_basic_inter_day: '7', ss_basic_time_hour: '2', ss_basic_time_min: '5'},
		{ss_reboot_check: '5', ss_basic_custom: '2,14', ss_basic_time_min: '45'},
		{ss_reboot_check: '5', ss_basic_custom: '2,14', ss_basic_time_min: '45'} /* repeated save */
	];

	for (const step of modesToSave) {
		for (const k of Object.keys(step)) center.setCronField(k, step[k]);
		const r = center.saveSchedule();
		assert.equal(r.ok, true);
		assert.equal(r.rebootJobCount, 1, 'at most 1 reboot job after saving ' + JSON.stringify(step));
		assert.equal(r.otherCronJobsCount, 2, 'subscribe & rule_update cron jobs preserved');
		assert.equal(r.unrelatedDraftsSubmitted, false);
		assert.equal(r.rebootTriggered, false);
		assert.equal(r.planRevisionUnchanged, true);
		assert.equal(r.activeOutboundUnchanged, true);
		assert.equal(r.internalOptKeysUnchanged, true);
	}

	/* Turn off -> 0 reboot jobs, 2 other jobs still intact */
	center.setCronMode('0');
	const offRes = center.saveSchedule();
	assert.equal(offRes.ok, true);
	assert.equal(offRes.rebootJobCount, 0);
	assert.equal(offRes.otherCronJobsCount, 2);

	/* Unrelated #82 draft untouched, plan revision, active outbound, and internal opt keys untouched! */
	assert.equal(draftSession.getDiffModel().items.length, 1);
	assert.equal(draftSession.getDiffModel().items[0].field, 'ss_basic_dns_plan');
	assert.equal(center.getCronViewModel().savedRevision, 12);
	assert.equal(center.getCronViewModel().activeOutbound, 'node-2');
	assert.equal(center.getCoreViewModel().internalOptimizations.rows[0].rawValue, '1');
	/* Empty DBus MUST NOT fabricate fake savedRevision 12 / loadedRevision 12! */
	const emptyCenter = CC.createCronCoreCenter({kv: {}});
	assert.equal(emptyCenter.getCronViewModel().savedRevision, 0);
	assert.equal(emptyCenter.getCronViewModel().loadedRevision, null);

	/* fresh_install & post_clear reset stale cron KV to defaults; upgrade preserves them */
	const staleCronKv = {ss_reboot_check: '3', ss_basic_day: '28', ss_basic_time_hour: '5', ss_basic_time_min: '40'};
	const freshCron = CC.createCronCoreCenter({kv: staleCronKv, lifecycle: 'fresh_install'});
	assert.equal(freshCron.getCronViewModel().saved.ss_reboot_check, '0');
	assert.equal(freshCron.getCronViewModel().saved.ss_basic_day, '1');
	const clearCron = CC.createCronCoreCenter({kv: staleCronKv, lifecycle: 'post_clear'});
	assert.equal(clearCron.getCronViewModel().saved.ss_reboot_check, '0');
	assert.equal(clearCron.getCronViewModel().saved.ss_basic_time_hour, '0');
	const upgCron = CC.createCronCoreCenter({kv: staleCronKv, lifecycle: 'upgrade'});
	assert.equal(upgCron.getCronViewModel().saved.ss_reboot_check, '3');
	assert.equal(upgCron.getCronViewModel().saved.ss_basic_day, '28');

	/* saveSchedule(): requestId dedup, in-flight/disconnect dedup, and executor failure rollback */
	let schedExecCalls = 0;
	let schedShouldFail = true;
	const schedCenter = CC.createCronCoreCenter({
		kv: {ss_reboot_check: '1', ss_basic_time_hour: '3', ss_basic_time_min: '15'},
		scheduleExecutor: (req) => {
			schedExecCalls += 1;
			if (schedShouldFail) return {ok: false, code: 'CRON_WRITE_IO_ERR', message: 'disk full'};
			return {ok: true, requestId: req.requestId};
		}
	});
	schedCenter.setCronField('ss_basic_time_hour', '6');
	const failSave = schedCenter.saveSchedule({requestId: 'cs_fail_1'});
	assert.equal(failSave.ok, false);
	assert.equal(failSave.code, 'CRON_WRITE_IO_ERR');
	assert.equal(failSave.savedScheduleUnchanged, true);
	assert.equal(schedCenter.getCronViewModel().savedSummary.cronExpression, '15 3 * * *', 'failed executor must keep old schedule');
	assert.equal(schedCenter.getCronViewModel().cronJobs.rebootJobCount, 1);

	schedShouldFail = false;
	const okSave1 = schedCenter.saveSchedule({requestId: 'cs_ok_1'});
	assert.equal(okSave1.ok, true);
	assert.equal(okSave1.saved, true);
	assert.equal(schedExecCalls, 2);
	/* Replaying same requestId deduplicates without calling scheduleExecutor again */
	const okSaveDup = schedCenter.saveSchedule({requestId: 'cs_ok_1'});
	assert.equal(okSaveDup.ok, true);
	assert.equal(okSaveDup.deduplicated, true);
	assert.equal(schedExecCalls, 2, 'duplicate requestId must NOT double-write');

	/* Disconnected saveSchedule deduplicates concurrent save & settles via queryScheduleSaveTask */
	schedCenter.setCronField('ss_basic_time_hour', '7');
	const discSave = schedCenter.saveSchedule({requestId: 'cs_disc_1', simulateDisconnect: true});
	assert.equal(discSave.state, 'disconnected_pending_query');
	const dupActiveSave = schedCenter.saveSchedule({requestId: 'cs_disc_other'});
	assert.equal(dupActiveSave.deduplicated, true);
	assert.equal(dupActiveSave.code, 'SCHEDULE_SAVE_ALREADY_ACTIVE');
	assert.equal(schedExecCalls, 2);
	const settledSave = schedCenter.queryScheduleSaveTask('cs_disc_1', {ok: true});
	assert.equal(settledSave.ok, true);
	assert.equal(settledSave.reExecuted, false);
	assert.equal(schedCenter.getCronViewModel().savedSummary.cronExpression, '15 7 * * *');
})();

/* 7. Immediate Reboot Separation, Guards, Collision Queue/Reject, Dedup & WS Reconnect */
(function testImmediateRebootGuardsAndReconnect() {
	/* 7a. Stopped service blocks immediate reboot */
	let execCountStopped = 0;
	const stoppedCenter = CC.createCronCoreCenter({
		kv: {ss_basic_enable: '0', ss_basic_status: '0'},
		rebootExecutor: () => { execCountStopped++; return {ok: true}; }
	});
	const blockedReq = stoppedCenter.requestImmediateReboot();
	assert.equal(blockedReq.ok, false);
	assert.equal(blockedReq.code, 'SERVICE_STOPPED_CANNOT_REBOOT');
	const blockedConf = stoppedCenter.confirmImmediateReboot({confirmed: true});
	assert.equal(blockedConf.ok, false);
	assert.equal(blockedConf.code, 'SERVICE_STOPPED_CANNOT_REBOOT');
	assert.equal(execCountStopped, 0);

	/* 7b. Cancel confirmation + saved-revision-only + dedup + WS disconnect/reconnect */
	let execCalls = [];
	const liveCenter = CC.createCronCoreCenter({
		kv: {ss_basic_enable: '1', ss_basic_status: '1', ss_basic_mode: '7'},
		savedRevision: 15,
		loadedRevision: 15,
		activeOutbound: 'node-2',
		unrelatedDrafts: [{field: 'ss_basic_shunt_rules', page: '#rules'}],
		rebootExecutor: (req) => {
			execCalls.push(req);
			return {ok: true, readback: {processStatus: {running: true, core: 'xray'}}};
		}
	});
	const req1 = liveCenter.requestImmediateReboot({requestId: 'rb_cancel_1'});
	assert.equal(req1.confirmationRequired, true);
	assert.equal(req1.pendingConfirm.uncommittedDraftsPresent, true);
	assert.equal(liveCenter.cancelImmediateReboot().cancelled, true);
	assert.equal(execCalls.length, 0);

	/* Confirm without explicit confirmed:true blocked */
	assert.equal(liveCenter.confirmImmediateReboot({confirmed: false}).code, 'CONFIRMATION_REQUIRED');
	assert.equal(execCalls.length, 0);

	/* Confirm with WS disconnect -> runs executor once (simulated cut), duplicate clicks AND requestImmediateReboot() deduplicated, reconnect queries by original ID without re-executing! */
	const reqOpen1 = liveCenter.requestImmediateReboot({requestId: 'rb_ws_cut_1'});
	const reqOpenDup = liveCenter.requestImmediateReboot();
	assert.equal(reqOpenDup.deduplicated, true, 'repeated requestImmediateReboot while confirmation open must reuse handle');
	assert.equal(reqOpenDup.pendingConfirm.requestId, reqOpen1.pendingConfirm.requestId);
	const cutRes = liveCenter.confirmImmediateReboot({confirmed: true, requestId: 'rb_ws_cut_1', simulateDisconnect: true});
	assert.equal(cutRes.task.state, 'disconnected_pending_query');
	assert.equal(cutRes.executions, 1);

	/* Calling requestImmediateReboot() while active/disconnected MUST deduplicate against activeRebootId! */
	const reqWhileActive = liveCenter.requestImmediateReboot({requestId: 'rb_brand_new_id'});
	assert.equal(reqWhileActive.deduplicated, true);
	assert.equal(reqWhileActive.code, 'REBOOT_ALREADY_ACTIVE');
	assert.equal(reqWhileActive.task.requestId, 'rb_ws_cut_1');
	assert.equal(liveCenter.getCronViewModel().pendingRebootConfirm, null, 'must NOT open duplicate confirmation while active');

	/* Repeated click with same requestId OR new click while disconnected/active -> deduplicated! */
	const dupClick1 = liveCenter.confirmImmediateReboot({confirmed: true, requestId: 'rb_ws_cut_1'});
	assert.equal(dupClick1.deduplicated, true);
	assert.equal(dupClick1.executions, 1);
	const dupClick2 = liveCenter.confirmImmediateReboot({confirmed: true, requestId: 'rb_second_try'});
	assert.equal(dupClick2.deduplicated, true);
	assert.equal(dupClick2.code, 'REBOOT_ALREADY_ACTIVE');
	assert.equal(dupClick2.executions, 1);

	/* Reconnect queries original requestId -> settles with readback & recoveryLink, zero re-execution! */
	const recon = liveCenter.reconnectRebootTask('rb_ws_cut_1', {
		ok: true,
		readback: {
			processStatus: {running: true, core: 'xray'},
			actualPath: {mode: '7', activeOutbound: 'node-2', dnsPlan: '1', fullRestart: true}
		}
	});
	assert.equal(recon.ok, true);
	assert.equal(recon.reExecuted, false);
	assert.equal(recon.executions, 1);
	assert.equal(recon.task.state, 'succeeded');
	assert.equal(recon.task.readback.executedSavedRevision, 15);
	assert.equal(recon.task.readback.uncommittedDraftsApplied, false);
	assert.equal(recon.task.readback.recoveryLink.hash, '#main');
	/* Verify recoveryLink params are valid Fss4Nav allowedKeys */
	for (const k of Object.keys(recon.task.readback.recoveryLink.params)) {
		assert.ok(CC.NAV_ALLOWED_KEYS.includes(k), 'invalid Nav param: ' + k);
	}

	/* 7c. Collision with active sync/update task: reject vs queue */
	let colExec = 0;
	const colCenter = CC.createCronCoreCenter({
		kv: {ss_basic_enable: '1', ss_basic_status: '1'},
		activeTasks: [{id: 'sub_1', type: 'subscribe_sync', label: '订阅同步', state: 'running'}],
		rebootExecutor: () => { colExec++; return {ok: true}; }
	});
	colCenter.requestImmediateReboot({requestId: 'rb_col_rej', collisionPolicy: 'reject'});
	const rej = colCenter.confirmImmediateReboot({confirmed: true, requestId: 'rb_col_rej', collisionPolicy: 'reject'});
	assert.equal(rej.ok, false);
	assert.equal(rej.code, 'TASK_COLLISION_REJECTED');
	assert.equal(colExec, 0);

	colCenter.requestImmediateReboot({requestId: 'rb_col_q', collisionPolicy: 'queue'});
	const qd = colCenter.confirmImmediateReboot({confirmed: true, requestId: 'rb_col_q', collisionPolicy: 'queue'});
	assert.equal(qd.ok, true);
	assert.equal(qd.queued, true);
	assert.equal(qd.code, 'TASK_COLLISION_QUEUED');
	assert.equal(colExec, 0);
	assert.equal(colCenter.advanceRebootQueue().code, 'STILL_COLLIDING');
	colCenter.setActiveExternalTasks([]);
	const adv = colCenter.advanceRebootQueue();
	assert.equal(adv.ok, true);
	assert.equal(adv.task.state, 'succeeded');
	assert.equal(colExec, 1);
})();

/* 8. Performance Options, Hot-Reload Downgrade Matrix, Startup Check Skips & Mandatory Guards */
(function testPerformanceAndStartupChecks() {
	/* Hot reload downgrade matrix (full ss_node_shunt.sh + ss_shunt_hot_reload.sh IPv6 parity) */
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', serviceRunning: true}).effectiveAction, 'hot_reload');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '0', mode: '7', serviceRunning: true}).downgradeCode, 'PREF_DISABLED');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '2', serviceRunning: true}).downgradeCode, 'NON_SHUNT_MODE');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', ipv6Outbound: 'node'}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', ipv6Outbound: 'reject'}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', ipv6Outbound: 'direct'}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', runningDedicatedV6: true}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', hasRejectIpv6Rule: true}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', hasNodeIpv6Rule: true}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', rules: [{enabled: '1', ipv6_mode: 'node'}]}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', rules: [{enabled: '1', ipv6_mode: 'reject'}]}).downgradeCode, 'DEDICATED_IPV6_INGRESS');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', rules: [{enabled: '0', ipv6_mode: 'node'}]}).effectiveAction, 'hot_reload', 'disabled rule must not force downgrade');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', proxyIpv6: '1', ipv6WaitState: 'waiting'}).downgradeCode, 'IPV6_WAITING_RECOVERY');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', helperNodeRequired: true}).downgradeCode, 'HELPER_NODE_REQUIRED');
	assert.equal(CC.evaluateHotReloadState({hotReloadPref: '1', mode: '7', xrayApiReady: false}).downgradeCode, 'XRAY_API_UNAVAILABLE');

	/* ss_basic_tfo runtimeConditionNote accurately reflects mismatch on arm or non-applicable protocols (HY2/Trojan/SSR) */
	const tfoHy2 = CC.createCronCoreCenter({kv: {ss_basic_tfo: '1', ss_basic_mode: '2', ss_basic_type: '8', ss_basic_hy2_tfo_switch: '1'}, arch: 'hnd_v8'});
	const tfoHy2Item = tfoHy2.getCoreViewModel().performance.items.find(x => x.field === 'ss_basic_tfo');
	assert.equal(tfoHy2Item.activeOnCurrentProtocol, false);
	assert.ok(tfoHy2Item.runtimeConditionNote.includes('不适用') && tfoHy2Item.runtimeConditionNote.includes('已保留用户偏好'));

	const tfoArm = CC.createCronCoreCenter({kv: {ss_basic_tfo: '1', ss_basic_mode: '7'}, arch: 'arm'});
	const tfoArmItem = tfoArm.getCoreViewModel().performance.items.find(x => x.field === 'ss_basic_tfo');
	assert.equal(tfoArmItem.activeOnCurrentProtocol, false);
	assert.ok(tfoArmItem.runtimeConditionNote.includes('arm') && tfoArmItem.runtimeConditionNote.includes('不适用'));

	/* Startup check skip toggles NEVER fabricate pass samples & NEVER bypass mandatory checks */
	const fakeStaleProbes = {
		ss_basic_nonetcheck: {executed: true, ok: true, summary: 'stale pass'},
		ss_basic_nochnipcheck: {executed: true, ok: true, summary: 'stale pass'},
		ss_basic_nofrnipcheck: {executed: true, ok: true, summary: 'stale pass'},
		ss_basic_noruncheck: {executed: true, ok: true, summary: 'stale pass'}
	};
	for (const f of CC.STARTUP_SKIP_FIELDS) {
		const cfg = {ss_basic_nonetcheck: '0', ss_basic_nochnipcheck: '0', ss_basic_nofrnipcheck: '0', ss_basic_noruncheck: '0'};
		cfg[f] = '1';
		const ev = CC.evaluateStartupChecks(cfg, {probes: fakeStaleProbes, statusMode: 'serve'});
		assert.equal(ev.fabricatedPassSampleCount, 0);
		const row = ev.items.find(x => x.field === f);
		assert.equal(row.status, 'skipped_by_user');
		assert.equal(row.passed, false, 'skipped check must NEVER be marked passed');
		assert.equal(row.sample, null, 'skipped check must NEVER produce a passing sample');
		assert.equal(row.fabricatedSample, false);
		assert.ok(row.lostEvidence.length > 5);
		for (const mc of ev.mandatoryChecks) {
			assert.equal(mc.bypassable, false);
			assert.equal(mc.skipToggleIgnored, true);
		}
	}
	/* All 4 skipped -> 0 passed, all 4 mandatory checks still enforced */
	const allSkip = CC.evaluateStartupChecks(
		{ss_basic_nonetcheck: '1', ss_basic_nochnipcheck: '1', ss_basic_nofrnipcheck: '1', ss_basic_noruncheck: '1'},
		{probes: fakeStaleProbes, statusMode: 'legacy'}
	);
	assert.equal(allSkip.skippedCount, 4);
	assert.equal(allSkip.items.every(x => x.status === 'skipped_by_user' && x.passed === false && x.sample === null), true);
	assert.equal(allSkip.checksLink.hash, '#checks');
	const navResolved = Nav.resolveRoute(allSkip.checksLink.hash + '?field=' + allSkip.checksLink.params.field + '&return=' + allSkip.checksLink.params.return);
	assert.equal(navResolved.pageId, 'protection');
	assert.equal(navResolved.canonicalHash, '#protection');
	assert.equal(navResolved.params.focus, 'ss_basic_status_mode');
	assert.equal(allSkip.checksLink.params.field, 'ss_basic_status_mode');
	assert.equal(allSkip.checksLink.params.return, 'core');

	/* Global TFO vs per-node/HY2 protocol TFO separation & #82 Fss4Drafts staging/cancel isolation */
	const draftSession = Drafts.createDraftSession({
		savedKv: {ss_basic_dns_plan: '1', ss_basic_tfo: '0', ss_basic_mcore: '0', ss_basic_nonetcheck: '0'},
		savedRevision: 12,
		loadedRevision: 12
	});
	draftSession.setIntent({field: 'ss_basic_dns_plan', before: '1', after: '2', page: '#dns', scope: 'dns.plan'});

	const coreCenter = CC.createCronCoreCenter({
		kv: {ss_basic_tfo: '0', ss_basic_mcore: '0', ss_basic_hy2_tfo_switch: '1', ss_basic_mode: '2', ss_basic_type: '4'},
		draftSession: draftSession
	});
	coreCenter.setCoreField('ss_basic_tfo', '1');
	coreCenter.setCoreField('ss_basic_nonetcheck', '1');
	const staged = coreCenter.stageCoreToDraft();
	assert.equal(staged.ok, true);
	assert.deepEqual(staged.stagedFields.sort(), ['ss_basic_nonetcheck', 'ss_basic_tfo']);
	assert.equal(coreCenter.getCoreViewModel().perNodeProtocolTfo.hy2Switch, '1', 'per-node/HY2 TFO untouched');
	assert.equal(draftSession.getDiffModel().items.length, 3, 'dns_plan + 2 core prefs in unified #82 draft session');

	/* Cancel #core draft reverts ONLY #core fields, keeping unrelated #dns draft intact! */
	const cancelled = coreCenter.cancelCoreDraft();
	assert.equal(cancelled.ok, true);
	assert.equal(cancelled.dirty, false);
	assert.equal(draftSession.getDiffModel().items.length, 1);
	assert.equal(draftSession.getDiffModel().items[0].field, 'ss_basic_dns_plan');
})();

/* 9. Five Internal Optimization Keys: Defaults, Upgrade Preservation, Combinations & Read-Only Enforcement */
(function testInternalOptimizationDiagnostics() {
	/* Fresh install & post-clear share exact default table -> all 5 keys = '0' */
	const fresh = CC.buildFreshInstallDefaults();
	const cleared = CC.buildPostClearDefaults();
	assert.deepEqual(fresh, cleared, 'fresh install and post-clear must share identical default table');
	for (const k of CC.INTERNAL_OPT_KEYS) {
		assert.equal(fresh[k], '0', 'fresh default must be 0 for ' + k);
		assert.equal(cleared[k], '0', 'post-clear default must be 0 for ' + k);
	}

	/* Upgrade preserves explicit values verbatim; missing keys default to off ('0') */
	const upg = CC.resolveInternalOptKeys({
		ss_basic_fw_batch_restore: '1',
		ss_basic_fp_reuse_xray: '0'
	}, {lifecycle: 'upgrade'});
	assert.equal(upg.values.ss_basic_fw_batch_restore, '1');
	assert.equal(upg.sources.ss_basic_fw_batch_restore, 'preserved_upgrade_kv');
	assert.equal(upg.values.ss_basic_fp_reuse_xray, '0');
	assert.equal(upg.values.ss_basic_fp_reuse_dnsmasq, '0');
	assert.equal(upg.sources.ss_basic_fp_reuse_dnsmasq, 'missing_interpreted_off');

	/* All-off, single-on, combined-on + WAN redial / config change / process failure rebuild reasons */
	const allOff = CC.evaluateInternalOptimizations(CC.resolveInternalOptKeys({}, {lifecycle: 'fresh_install'}), {});
	assert.equal(allOff.combinationMode, 'all_off');
	assert.equal(allOff.enabledCount, 0);
	assert.equal(allOff.rows.every(r => r.status === 'disabled' && r.readOnly === true && r.oneClickToggleAllowed === false), true);

	const singleOn = CC.evaluateInternalOptimizations(
		CC.resolveInternalOptKeys({ss_basic_fp_reuse_xray: '1'}, {lifecycle: 'upgrade'}),
		{ss_basic_fp_reuse_xray: {status: 'invalidated_rebuild', reason: 'process_failed'}}
	);
	assert.equal(singleOn.combinationMode, 'single_on');
	assert.deepEqual(singleOn.rebuiltKeys, ['ss_basic_fp_reuse_xray']);
	assert.equal(singleOn.rows.find(r => r.key === 'ss_basic_fp_reuse_xray').rebuildReason, 'process_failed');

	const combinedOn = CC.evaluateInternalOptimizations(
		CC.resolveInternalOptKeys({
			ss_basic_fw_batch_restore: '1',
			ss_basic_fp_reuse_dnsmasq: '1',
			ss_basic_fp_reuse_chnroute: '1',
			ss_basic_fp_reuse_xray: '1',
			ss_basic_fp_reuse_airport_dns: '1'
		}, {lifecycle: 'upgrade'}),
		{
			ss_basic_fw_batch_restore: {status: 'hit'},
			ss_basic_fp_reuse_dnsmasq: {status: 'invalidated_rebuild', reason: 'wan_redial'},
			ss_basic_fp_reuse_chnroute: {status: 'hit'},
			ss_basic_fp_reuse_xray: {status: 'invalidated_rebuild', reason: 'config_changed'},
			ss_basic_fp_reuse_airport_dns: {status: 'invalidated_rebuild', reason: 'process_failed'}
		}
	);
	assert.equal(combinedOn.combinationMode, 'combined_on');
	assert.deepEqual(combinedOn.hitKeys.sort(), ['ss_basic_fp_reuse_chnroute', 'ss_basic_fw_batch_restore']);
	assert.deepEqual(combinedOn.rebuiltKeys.sort(), ['ss_basic_fp_reuse_airport_dns', 'ss_basic_fp_reuse_dnsmasq', 'ss_basic_fp_reuse_xray']);

	/* Read-only enforcement: setCoreField MUST reject any attempt to toggle the 5 keys */
	const c = CC.createCronCoreCenter({kv: {}});
	for (const k of CC.INTERNAL_OPT_KEYS) {
		const res = c.setCoreField(k, '1');
		assert.equal(res.ok, false);
		assert.equal(res.blocked, true);
		assert.equal(res.code, 'INTERNAL_OPT_READ_ONLY');
	}
})();

/* 10. Complete Secret Redaction Across All Exports, ViewModels, KV & Errors */
(function testCompleteRedaction() {
	const SEC_PW = 'UltraSecretPass-105!';
	const SEC_UUID = '11112222-3333-4444-5555-666677778888';
	const SEC_TOK = 'TOK_CRON_CORE_998877';
	const SEC_URL = 'https://sub.secret.invalid/api/v1/sub?token=' + SEC_TOK;
	const SEC_URI = 'vless://' + SEC_UUID + '@node.secret.invalid:443#LeakNode';

	const c = CC.createCronCoreCenter({
		kv: {
			ss_basic_enable: '1',
			ss_basic_status: '1',
			ss_basic_password: SEC_PW,
			ss_online_links: Buffer.from(SEC_URL, 'utf8').toString('base64'),
			fss_node_1: Buffer.from(JSON.stringify({_id: '1', password: SEC_PW, xray_uuid: SEC_UUID}), 'utf8').toString('base64'),
			ss_reboot_check: '5',
			ss_basic_custom: '8,' + SEC_PW
		},
		activeOutbound: 'node-1 (' + SEC_URI + ')',
		secrets: [SEC_PW, SEC_TOK],
		rebootExecutor: () => ({ok: false, failureReason: 'failed auth Bearer ' + SEC_TOK + ' ' + SEC_URL})
	});

	c.requestImmediateReboot({requestId: 'rb_sec_1'});
	const rbOut = c.confirmImmediateReboot({confirmed: true, requestId: 'rb_sec_1'});
	/* Also test mode '1' (valid!) while hidden ss_basic_custom carries SEC_PW -> Base64 of SEC_PW must NEVER leak! */
	c.setCronMode('1');
	c.setCronField('ss_basic_time_hour', '3');
	c.setCronField('ss_basic_time_min', '15');
	const prevMode1 = c.previewScheduleSave();
	const saveMode1 = c.saveSchedule({requestId: 'cs_sec_m1'});
	assert.equal(saveMode1.ok, true);
	assert.equal(saveMode1.nextCronKv.ss_basic_custom, '[redacted]', 'secret-bearing custom hours must NOT be base64-encoded');

	/* Direct public export redaction: parseRouterTimezone & resolveInternalOptKeys */
	const tzSec = CC.parseRouterTimezone('Bearer ' + SEC_TOK + ' password=' + SEC_PW, [SEC_PW, SEC_TOK]);
	const optSec = CC.resolveInternalOptKeys(
		{ss_basic_fw_batch_restore: 'Bearer ' + SEC_TOK, ss_basic_password: SEC_PW},
		{lifecycle: 'upgrade?token=' + SEC_TOK, secrets: [SEC_PW, SEC_TOK]}
	);

	const b64Pw = Buffer.from(SEC_PW, 'utf8').toString('base64');
	const b64Custom = Buffer.from('8,' + SEC_PW, 'utf8').toString('base64');
	const dump = JSON.stringify({
		cronVm: c.getCronViewModel(),
		coreVm: c.getCoreViewModel(),
		sanitizedKv: c.getSanitizedKv(),
		savePrev: prevMode1,
		saveMode1: saveMode1,
		rbOut: rbOut,
		tzSec: tzSec,
		optSec: optSec
	});
	for (const marker of [SEC_PW, SEC_UUID, SEC_TOK, SEC_URL, SEC_URI, b64Pw, b64Custom]) {
		assert.equal(dump.includes(marker), false, 'secret/base64 leaked in output: ' + marker);
	}
})();

// The extra preference is separate from the historical 18 controls and #67 flags.
{
	const key = 'ss_basic_xray_node_hot_switch';
	const draftSession = Drafts.createDraftSession({savedKv: {ss_basic_dns_plan:'1'}});
	draftSession.setIntent({field:'ss_basic_dns_plan', before:'1', after:'2', page:'#dns', scope:'dns.plan'});
	const center = CC.createCronCoreCenter({kv:{ss_basic_mode:'2', ss_basic_type:'4'}, draftSession});
	assert.equal(center.getCoreViewModel().draft[key], '0');
	assert.equal(center.setCoreField(key, '1').diff.restartScope, 'full_restart');
	assert.deepEqual(center.stageCoreToDraft().stagedFields, [key]);
	const vm = center.getCoreViewModel();
	assert.equal(vm.saved[key], '0');
	assert.equal(vm.draft.ss_basic_shunt_hot_reload, '0');
	assert.equal(vm.internalOptimizations.rows.length, 5);
	assert.equal(draftSession.getDraftCount(), 2);
	center.cancelCoreDraft();
	assert.deepEqual(draftSession.getDiffModel().items.map(i=>i.field), ['ss_basic_dns_plan']);
	for (const lifecycle of ['upgrade','post_clear','fresh_install']) {
		const c = CC.createCronCoreCenter({kv:{[key]:'1', ss_basic_mode:'7'}, lifecycle});
		const state = c.getCoreViewModel();
		assert.equal(state.draft[key], lifecycle === 'fresh_install' ? '0' : '1');
		assert.match(state.performance.items.find(x=>x.field === key).runtimeConditionNote, /分流模式/);
	}
}

console.log('fss4_cron_core.js: ALL TESTS PASSED');
