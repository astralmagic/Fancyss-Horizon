#!/usr/bin/env node
/* Comprehensive unit, real Fss4Acl/Fss4Routes/Fss4Drafts integration, and real ss_fss4_acl.sh parity tests for Issue #100.
 * Covers:
 * - Pure ES5 static check (zero let/const/=>/template literals/Object.assign/padStart/includes/class/spread/for..of)
 * - Zero .innerHTML / insertAdjacentHTML / inline onclick / web storage / dummy_script.sh / push_data
 * - Fail-closed DEPENDENCY_MISSING when Fss4Acl is absent
 * - Real ss_fss4_acl.sh parity across default, BusyBox, and BusyBox applets shell modes
 * - Stage 0 cases: S108-01, S108-02, S108-03, S108-04, S108-13, S108-14, S108-15
 * - Three explicit match modes (mac empty IP, ip CIDR + MAC clear, ip_mac reject CIDR HOST_REQUIRED) + legacy auto + pending_repair
 * - Match-mode switch edit snapshot (ip_mac -> ip warning, cancel restores original fields, confirm clears MAC) + ordered overlap analysis
 * - Default row: 0 exceptions forced follow + dormant bypass 0, 0->1 restores dormant bypass, 1->0 dual-device expansion (default cancel, 0 writes)
 * - Exact 3.6.10 keys: ss_acl_default_ports (plural) vs ss_acl_port_N (singular), device modes 0/1/2/3/5/7 only (never follow!)
 * - UDP/QUIC capability lock matrix & round-trip (normal / game / bypass / Naive / AnyTLS no-UDP / AnyTLS UDP),
 *   two distinct QUIC disable prompts + cancel restore, UDP-off auto-reverting QUIC block with explanation
 * - Schema 2 Base64 JSON & canonical Schema 1 (ssconf_basic__identity_*, fss_data_schema==='1' precedence) active node lookup (NEVER nodes[0]!)
 * - Real Fss4Routes (routes.compile + routes.trace) TV bypass vs Phone inclusion & Real Fss4Drafts unrelated draft preservation
 * - Full redactText & recursive redactTree secret redaction
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const EDITOR_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-acl-editor.js');
const ACL_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const ROUTES_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js');
const REFS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');
const DRAFTS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const CHANGE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-change.js');
const TXN_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const ACL_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_acl.sh');

/* Ensure requiring module never invokes legacy writers */
global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.push_data_ws = () => { throw new Error('legacy push_data_ws invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const Ed = require(EDITOR_PATH);
const Acl = require(ACL_PATH);
const Routes = require(ROUTES_PATH);
const Refs = require(REFS_PATH);
const Drafts = require(DRAFTS_PATH);
const Change = require(CHANGE_PATH);
const Txn = require(TXN_PATH);
delete global.push_data;
delete global.push_data_ws;
delete global.dummy_script;

const EDITOR_SRC = fs.readFileSync(EDITOR_PATH, 'utf8');

/* 1. Static ES5 + Security / Hygiene enforcement */
function stripCommentsAndStrings(src) {
	return src
		.replace(/\/\*[\s\S]*?\*\//g, ' ')
		.replace(/\/\/[^\n]*/g, ' ')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function testStaticEs5AndHygiene() {
	assert.equal(EDITOR_SRC.includes('\r\n'), false, 'fss4-acl-editor.js must use LF line endings');
	assert.ok(!EDITOR_SRC.includes('.innerHTML'), 'must never use .innerHTML');
	assert.ok(!EDITOR_SRC.includes('insertAdjacentHTML'), 'must never use insertAdjacentHTML');
	assert.ok(!EDITOR_SRC.includes('outerHTML'), 'must never use outerHTML');
	assert.ok(!/\bon(?:click|change|input)\s*=/.test(EDITOR_SRC), 'must never use inline event handlers');
	assert.ok(!/\b(localStorage|sessionStorage|indexedDB|dummy_script|push_data|push_data_ws)\b/.test(EDITOR_SRC),
		'must never reference web storage or legacy write helpers');

	const stripped = stripCommentsAndStrings(EDITOR_SRC);
	assert.ok(!/\bconst\b/.test(stripped), 'ES5 violation: found const');
	assert.ok(!/\blet\b/.test(stripped), 'ES5 violation: found let');
	assert.ok(!/=>/.test(stripped), 'ES5 violation: found arrow function =>');
	assert.ok(!/`/.test(EDITOR_SRC), 'ES5 violation: found template literal backtick');
	assert.ok(!/\bObject\.assign\b/.test(stripped), 'ES5 violation: found Object.assign');
	assert.ok(!/\.padStart\b/.test(stripped), 'ES5 violation: found .padStart');
	assert.ok(!/\.includes\b/.test(stripped), 'ES5 violation: found .includes');
	assert.ok(!/\bclass\s+[A-Za-z_]/.test(stripped), 'ES5 violation: found class declaration');
	assert.ok(!/\.\.\./.test(stripped), 'ES5 violation: found spread/rest ...');
	assert.ok(!/\bfor\s*\([^)]*\bof\b/.test(stripped), 'ES5 violation: found for..of');
	new vm.Script(EDITOR_SRC, {filename: 'fss4-acl-editor.js'});
}

function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }
function posix(p) { return String(p).replace(/\\/g, '/'); }
function which(cmd) {
	const r = spawnSync('sh', ['-c', `command -v ${cmd}`], {encoding: 'utf8'});
	return r.status === 0 ? r.stdout.trim() : '';
}

const SHELL_MODE = (process.env.FSS4_TEST_SHELL_MODE || '').toLowerCase();
const USE_BB = SHELL_MODE === 'busybox' || SHELL_MODE === 'applets' || process.env.FSS4_ACL_EDITOR_JS_BUSYBOX === '1';
const USE_APPLETS = SHELL_MODE === 'applets' || process.env.FSS4_BUSYBOX_APPLETS === '1';
const BB = process.env.FSS_TEST_BUSYBOX || which('busybox');
const JQ = process.env.FSS4_TEST_JQ || which('jq');

function shellPrefix() {
	if ((USE_BB || USE_APPLETS) && BB) return [BB, 'ash'];
	return ['sh'];
}

function makeAppletDir(tmpDir) {
	if (!USE_APPLETS) return null;
	assert.ok(BB, 'FSS4_BUSYBOX_APPLETS=1 requires busybox');
	const dir = path.join(tmpDir, 'applets');
	fs.mkdirSync(dir, {recursive: true, mode: 0o700});
	for (const cmd of ['cat', 'sha256sum', 'awk', 'mktemp', 'rm', 'chmod', 'mkdir', 'mv']) {
		const dst = path.join(dir, cmd);
		if (!fs.existsSync(dst)) fs.symlinkSync(BB, dst);
	}
	return dir;
}

function makeRealAclAdapter(tmpDir) {
	if (process.platform === 'win32' || !JQ) return null;
	const bin = path.join(tmpDir, 'trapbin');
	const spyLog = path.join(tmpDir, 'spy.log');
	fs.mkdirSync(bin, {recursive: true, mode: 0o700});
	fs.writeFileSync(spyLog, '', {mode: 0o600});
	for (const name of ['dbus', 'arp', 'ip', 'iptables', 'ip6tables', 'service', 'crontab', 'cru', 'dummy_script.sh', 'systemctl']) {
		const fp = path.join(bin, name);
		if (!fs.existsSync(fp)) {
			fs.writeFileSync(fp, `#!/bin/sh\nprintf '%s %s\\n' "${name}" "$*" >> "${posix(spyLog)}"\nexit 97\n`, {mode: 0o755});
		}
	}
	const appDir = makeAppletDir(tmpDir);
	const scratch = path.join(tmpDir, 'acl_scratch');
	fs.mkdirSync(scratch, {recursive: true, mode: 0o700});
	const env = Object.assign({}, process.env, {
		PATH: (appDir ? posix(appDir) + ':' : '') + posix(bin) + ':' + (process.env.PATH || '/usr/bin:/bin'),
		TMPDIR: posix(scratch),
		FSS4_JQ_BIN: JQ,
		LC_ALL: 'C',
	});
	return Acl.createAclAdapter({
		capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true},
		send(rawJson) {
			const prefix = shellPrefix();
			const p = spawnSync(prefix[0], [...prefix.slice(1), posix(ACL_SH), 'acl.normalize'], {
				input: rawJson, encoding: 'utf8', env, timeout: 60000, cwd: ROOT,
			});
			assert.equal(p.status, 0, `ss_fss4_acl.sh rc=${p.status} stderr=${p.stderr}`);
			assert.equal(p.stderr, '', `ss_fss4_acl.sh stderr=${p.stderr}`);
			assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'ss_fss4_acl.sh called forbidden command');
			return p.stdout;
		},
	});
}

const TV_IP = '192.0.2.26';
const TV_MAC = '02:00:00:00:00:26';
const PHONE_IP = '192.0.2.27';
const PHONE_MAC = '02:00:00:00:00:27';

/* 2. Fail-Closed when Fss4Acl is absent */
function testFailClosedMissingFss4Acl() {
	const ed = Ed.createAclEditor({acl: null, kv: {ss_basic_mode: '7'}});
	const vmOut = ed.getViewModel();
	assert.equal(vmOut.ok, false);
	assert.equal(vmOut.dependencyMissing, true);
	assert.equal(vmOut.dependencyError.code, 'DEPENDENCY_MISSING');
	assert.equal(vmOut.dependencyError.path, 'Fss4Acl');
	assert.equal(vmOut.evidence, 'unknown');
	assert.equal(ed.setDefaultMode('0').code, 'DEPENDENCY_MISSING');
	assert.equal(ed.requestAddRow({match: 'mac', mac: TV_MAC, mode: '7', port: '443'}).code, 'DEPENDENCY_MISSING');
	assert.equal(ed.requestDeleteRow(1).code, 'DEPENDENCY_MISSING');
	const mat = Ed.computeUdpQuicPolicyMatrix({mode: 7}, {acl: null});
	assert.equal(mat.ok, false);
	assert.equal(mat.dependencyMissing, true);
	assert.equal(mat.error.code, 'DEPENDENCY_MISSING');
}

/* 3. S108-01, S108-02, S108-03, S108-04 + Three Match Modes + Legacy Auto + Shell Parity */
function testS108MatchModesAndShellParity(aclAdapter) {
	// S108-01: legacy empty auto (host+MAC, host no MAC, CIDR, missing) read-only without backfilling ss_acl_match_N
	const kv01 = {
		ss_basic_mode: '7',
		ss_basic_proxy_ipv6: '1',
		ss_acl_ip_1: TV_IP, ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: 'all', ss_acl_name_1: 'AutoHostMac',
		ss_acl_ip_2: '192.0.2.30', ss_acl_mac_2: '', ss_acl_mode_2: '2', ss_acl_port_2: 'all', ss_acl_name_2: 'AutoNoMac',
		ss_acl_ip_3: '192.0.2.0/24', ss_acl_mac_3: TV_MAC, ss_acl_mode_3: '1', ss_acl_port_3: '443', ss_acl_name_3: 'AutoCidr',
		ss_acl_ip_4: '', ss_acl_mac_4: '', ss_acl_mode_4: '2', ss_acl_port_4: 'all', ss_acl_name_4: 'AutoMissing',
	};
	const ed01 = Ed.createAclEditor({kv: kv01, aclAdapter});
	const vm01 = ed01.getViewModel();
	assert.equal(vm01.ok, true);
	assert.deepEqual(vm01.acl4.filter(x => x.kind === 'row').map(x => x.label), ['mac', 'ip', 'cidr', 'invalid']);
	assert.deepEqual(vm01.acl6.filter(x => x.kind === 'row').map(x => x.label), ['mac', null, null, null]);
	assert.equal(vm01.rows[1].effective.ipv6NotEnteredReason, 'MAC_UNAVAILABLE');
	assert.ok(vm01.rows[1].ipv6FallbackNote.includes('缺少 MAC'), 'auto row lacking MAC must explicitly show IPv6 fallback');
	assert.equal(vm01.rows[3].status, 'pending_repair');
	assert.equal(vm01.rows[3].errorCode, 'ACL_INVALID');
	// Adding a brand new row #5 MUST NOT silently backfill ss_acl_match_1..4!
	const add5 = ed01.requestAddRow({match: 'mac', ip: '', mac: '02:00:00:00:00:55', name: 'NewMac', mode: '2', port: '80,443'});
	assert.equal(add5.ok, true);
	const diff01 = ed01.getDraftDiff();
	for (const k of ['ss_acl_match_1', 'ss_acl_match_2', 'ss_acl_match_3', 'ss_acl_match_4']) {
		assert.equal(Object.prototype.hasOwnProperty.call(diff01.patch, k), false, 'must NOT backfill legacy ' + k);
	}
	assert.equal(diff01.patch.ss_acl_match_5, 'mac');
	assert.equal(diff01.patch.ss_acl_ip_5, '', 'mac mode allows empty IP and preserves it');
	assert.equal(diff01.patch.ss_acl_port_5, '80,443', 'per-device row uses singular ss_acl_port_N');
	assert.equal(Object.prototype.hasOwnProperty.call(diff01.patch, 'ss_acl_ports_5'), false);

	// S108-02: mac mode with empty IP survives save/reload/upgrade/restore, DHCP renew, no EXT!
	const ed02 = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_proxy_ipv6: '1',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '443', ss_acl_name_1: 'MacOnlyTV',
		},
		probes: [
			{id: 'before', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC},
			{id: 'renewed', source4: '192.0.2.88', source6: '2001:db8::88', mac: TV_MAC.toUpperCase()},
		],
		previewTargets: ['before', 'renewed'],
		aclAdapter,
	});
	const vm02 = ed02.getViewModel();
	assert.equal(vm02.rows.length, 1);
	assert.equal(vm02.rows[0].valid, true);
	assert.equal(vm02.rows[0].raw.ip, '');
	assert.equal(vm02.rows[0].effective.sourceRule4, '-m mac --mac-source ' + TV_MAC);
	assert.equal(vm02.rows[0].effective.sourceRule6, '-m mac --mac-source ' + TV_MAC);
	assert.equal(vm02.rows[0].effective.extApplicable, false, 'mac mode must NOT write router EXT path');
	// Parity check directly against local Fss4Acl AND real ss_fss4_acl.sh
	const local02 = Ed.runAclNormalize({kv: null, rows: ed02.getViewModel().rows.map(r => Object.assign({index: r.index, id: r.id}, r.raw)), defaults: {mode: '', format: '', udp: '', quic: '', ports: '', udpAll: '', blockQuic: ''}, mainMode: 7, entry6: true, dnsHijack: true}, {});
	if (aclAdapter) {
		const shell02 = Ed.runAclNormalize({kv: null, rows: ed02.getViewModel().rows.map(r => Object.assign({index: r.index, id: r.id}, r.raw)), defaults: {mode: '', format: '', udp: '', quic: '', ports: '', udpAll: '', blockQuic: ''}, mainMode: 7, entry6: true, dnsHijack: true}, {}, {aclAdapter});
		assert.deepEqual(shell02.envelope, local02.envelope, 'S108-02 JS model must match real ss_fss4_acl.sh');
	}
	// Reload / restore simulation with mac empty IP
	const patch02 = ed02.getViewModel().rows[0].submitted;
	const reloaded = Ed.createAclEditor({kv: Object.assign({ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'}, patch02), aclAdapter});
	assert.equal(reloaded.getViewModel().rows.length, 1, 'mac empty IP row must NOT be deleted on reload/restore');
	assert.equal(reloaded.getViewModel().rows[0].raw.ip, '');
	assert.equal(reloaded.getViewModel().rows[0].raw.mac, TV_MAC);

	// S108-03: explicit ip (CIDR + clears MAC) & ip_mac (requires single IPv4 + valid MAC, rejects CIDR HOST_REQUIRED)
	const ed03 = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_proxy_ipv6: '1',
			ss_acl_match_1: 'ip', ss_acl_ip_1: '192.0.2.0/24', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '443',
			ss_acl_match_2: 'ip_mac', ss_acl_ip_2: TV_IP, ss_acl_mac_2: TV_MAC, ss_acl_mode_2: '2', ss_acl_port_2: '443',
			ss_acl_match_3: 'ip_mac', ss_acl_ip_3: '192.0.2.0/24', ss_acl_mac_3: TV_MAC, ss_acl_mode_3: '7', ss_acl_port_3: 'all',
		},
		aclAdapter,
	});
	const vm03 = ed03.getViewModel();
	assert.deepEqual(vm03.acl4.filter(x => x.kind === 'row').map(x => x.label), ['cidr', 'ip+mac', 'HOST_REQUIRED']);
	assert.deepEqual(vm03.acl6.filter(x => x.kind === 'row').map(x => x.label), [null, null, null]);
	assert.equal(vm03.rows[0].effective.mac, '', 'explicit ip clears MAC in effective');
	assert.equal(vm03.rows[0].submitted.ss_acl_mac_1, '', 'explicit ip clears MAC on commit');
	assert.equal(vm03.rows[0].effective.ipv6Applicable, false);
	assert.equal(vm03.rows[1].effective.ipv6Applicable, false);
	assert.equal(vm03.rows[1].effective.extApplicable, false, 'ip_mac must NOT write EXT');
	assert.equal(vm03.rows[2].valid, false);
	assert.equal(vm03.rows[2].errorCode, 'HOST_REQUIRED');
	assert.equal(vm03.rows[2].status, 'pending_repair');
	// Adding ip_mac with CIDR is strictly rejected
	const badCidrAdd = ed03.requestAddRow({match: 'ip_mac', ip: '192.0.2.0/24', mac: TV_MAC, mode: '2', port: '80,443'});
	assert.equal(badCidrAdd.ok, false);
	assert.equal(badCidrAdd.code, 'HOST_REQUIRED');
	// Adding ip_mac without MAC is strictly rejected
	const badNoMacAdd = ed03.requestAddRow({match: 'ip_mac', ip: TV_IP, mac: '', mode: '2', port: '80,443'});
	assert.equal(badNoMacAdd.ok, false);
	assert.equal(badNoMacAdd.code, 'ACL_INVALID');
	// Adding explicit ip clears MAC on commit (never auto-backfills from neighbors!)
	const edIpClean = Ed.createAclEditor({
		kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
		neighbors: {'192.0.2.50': '02:00:00:00:00:50'},
		aclAdapter,
	});
	const addIpOk = edIpClean.requestAddRow({match: 'ip', ip: '192.0.2.50', mac: '02:00:00:00:00:50', mode: '2', port: '80,443'});
	assert.equal(addIpOk.ok, true);
	assert.equal(edIpClean.getDraftDiff().patch.ss_acl_mac_1, '', 'ip mode commit clears MAC and does not backfill from neighbors');

	// S108-04: overlap order & invalid unknown enum preserved as pending_repair with ZERO wildcards
	const ed04 = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '0', ss_acl_port_1: 'all',
			ss_acl_match_2: 'ip', ss_acl_ip_2: '192.0.2.0/24', ss_acl_mac_2: '', ss_acl_mode_2: '7', ss_acl_port_2: '80,443',
			ss_acl_match_3: 'bad_enum', ss_acl_ip_3: '192.0.2.99', ss_acl_mac_3: '02:00:00:00:00:99', ss_acl_mode_3: '2', ss_acl_port_3: 'all',
			ss_acl_match_4: 'mac', ss_acl_ip_4: '', ss_acl_mac_4: 'not-a-mac', ss_acl_mode_4: '2', ss_acl_port_4: 'all',
		},
		aclAdapter,
	});
	const vm04 = ed04.getViewModel();
	assert.equal(vm04.rows[2].status, 'pending_repair');
	assert.equal(vm04.rows[2].raw.match, 'bad_enum', 'unknown match preserved');
	assert.equal(vm04.rows[2].effective, null, 'unknown match NEVER compiled into wildcard');
	assert.equal(vm04.rows[3].status, 'pending_repair');
	assert.equal(vm04.rows[3].effective, null);
	assert.equal(vm04.acl4.filter(x => !x.valid && x.effective !== null).length, 0, 'zero wildcard compilations');
	assert.ok(vm04.overlaps.some(w => w.kind === 'pending_repair'));
}

/* 4. Edit snapshot, ip_mac -> ip warning & cancel/confirm, and Ordered Overlap Analysis */
function testMatchModeSwitchSnapshotAndOverlaps() {
	const ed = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_proxy_ipv6: '1',
			ss_acl_match_1: 'ip_mac', ss_acl_ip_1: TV_IP, ss_acl_mac_1: TV_MAC, ss_acl_name_1: 'TV', ss_acl_mode_1: '7', ss_acl_port_1: '80,443', ss_acl_udp_1: '0', ss_acl_quic_1: '1',
			ss_acl_match_2: 'ip', ss_acl_ip_2: '192.0.2.0/24', ss_acl_mac_2: '', ss_acl_name_2: 'Subnet', ss_acl_mode_2: '2', ss_acl_port_2: '80,443',
			ss_acl_match_3: 'ip', ss_acl_ip_3: '192.0.2.50', ss_acl_mac_3: '', ss_acl_name_3: 'ShadowedHost', ss_acl_mode_3: '1', ss_acl_port_3: '80,443',
			ss_acl_match_4: 'ip', ss_acl_ip_4: '192.0.2.28', ss_acl_mac_4: '', ss_acl_name_4: 'PhoneIP2', ss_acl_mode_4: '3', ss_acl_port_4: 'all',
		},
		neighbors: {'192.0.2.28': TV_MAC},
	});
	const vmInit = ed.getViewModel();
	assert.ok(vmInit.overlaps.some(w => w.kind === 'cidr_ordered_override'), 'TV host before /24 is ordered override');
	assert.ok(vmInit.overlaps.some(w => w.kind === 'cidr_shadowed'), '/24 before .50 shadows .50');
	assert.ok(vmInit.overlaps.some(w => w.kind === 'same_mac_multi_ip'), 'same MAC multi-IP detected via neighbor');
	assert.ok(vmInit.overlaps.some(w => w.kind === 'dhcp_ip_change'), 'DHCP IP change advisory emitted');

	// Switch ip_mac -> ip: warns, requires unbind confirm; cancel restores EXACT original fields including MAC!
	ed.beginEditRow(1);
	const sw = ed.setEditField('match', 'ip');
	assert.ok(sw.matchSwitchWarning.includes('清空并解除 MAC 绑定'));
	const needConf = ed.commitEditRow();
	assert.equal(needConf.confirmMacUnbindRequired, true);
	assert.equal(needConf.defaultAction, 'cancel');
	assert.equal(ed.getViewModel().rows[0].raw.match, 'ip_mac', 'row not mutated before confirm');
	assert.equal(ed.getViewModel().rows[0].raw.mac, TV_MAC);

	// Cancel unbind -> exact original restored!
	const canc = ed.cancelMacUnbind();
	assert.equal(canc.cancelled, true);
	assert.equal(ed.getViewModel().rows[0].raw.match, 'ip_mac');
	assert.equal(ed.getViewModel().rows[0].raw.mac, TV_MAC);
	assert.equal(ed.getDraftDiff().dirty, false);

	// Now repeat and confirm -> clears MAC on commit!
	ed.beginEditRow(1);
	ed.setEditField('match', 'ip');
	assert.equal(ed.commitEditRow().confirmMacUnbindRequired, true);
	const okUnbind = ed.confirmMacUnbind();
	assert.equal(okUnbind.updated, true);
	assert.equal(ed.getViewModel().rows[0].raw.match, 'ip');
	assert.equal(ed.getViewModel().rows[0].raw.mac, '');
	assert.equal(ed.getDraftDiff().patch.ss_acl_match_1, 'ip');
	assert.equal(ed.getDraftDiff().patch.ss_acl_mac_1, '');
}

/* 5. Decision F (S108-13): 0 -> 1 -> 0 dual-device scope expansion & default cancel */
function testDecisionFZeroOneZero(aclAdapter) {
	for (const mainMode of [7, 2]) {
		const ed = Ed.createAclEditor({
			kv: {
				ss_basic_mode: String(mainMode),
				ss_basic_proxy_ipv6: '1',
				ss_acl_default_mode: '0',
				ss_acl_default_mode_format: '2',
				ss_acl_default_ports: 'all',
				ss_acl_default_udp: '0',
				ss_acl_default_quic: '1',
			},
			probes: [
				{id: 'tv', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC},
				{id: 'phone', source4: PHONE_IP, source6: '2001:db8::27', mac: PHONE_MAC},
			],
			previewTargets: ['tv', 'phone'],
			aclAdapter,
		});
		// Step 0: 0 exceptions -> effective default forced follow (mainMode), stored 0 dormant!
		const vm0 = ed.getViewModel();
		assert.equal(vm0.defaultRow.hasExceptions, false);
		assert.equal(vm0.defaultRow.dormantBypass, true);
		assert.equal(vm0.defaultRow.effective.mode, mainMode);
		assert.equal(vm0.defaultRow.raw.mode, '0', 'dormant bypass 0 preserved');

		// Step 0 -> 1: adding TV triggers dual-device scope confirmation (default cancel, 0 writes)!
		const reqAdd = ed.requestAddRow({match: 'mac', ip: '', mac: TV_MAC, name: 'TV', mode: '1', port: 'all'});
		assert.equal(reqAdd.confirmRequired, true);
		assert.equal(reqAdd.defaultAction, 'cancel');
		assert.equal(reqAdd.writes, 0);
		assert.equal(ed.getViewModel().rows.length, 0, 'unconfirmed add must NOT modify rows');
		// Cancel add -> still 0 rows
		ed.cancelPendingScopeAction();
		assert.equal(ed.getViewModel().rows.length, 0);
		assert.equal(ed.getDraftDiff().dirty, false);

		// Re-request & explicitly confirm 0 -> 1 -> dormant bypass 0 restored for Phone!
		ed.requestAddRow({match: 'mac', ip: '', mac: TV_MAC, name: 'TV', mode: '1', port: 'all'});
		const confAdd = ed.confirmPendingScopeAction();
		assert.equal(confAdd.ok, true);
		assert.equal(confAdd.confirmed, true);
		assert.equal(confAdd.writes, 0);
		const vm1 = ed.getViewModel();
		assert.equal(vm1.rows.length, 1);
		assert.equal(vm1.defaultRow.hasExceptions, true);
		assert.equal(vm1.defaultRow.dormantBypass, false);
		assert.equal(vm1.defaultRow.effective.mode, 0, 'dormant bypass 0 restored on 1st exception!');

		// Step 1 -> 0: deleting TV previews Phone expanding 0 -> mainMode, default cancel!
		const reqDel = ed.requestDeleteRow(1);
		assert.equal(reqDel.confirmRequired, true);
		assert.equal(reqDel.defaultAction, 'cancel');
		assert.equal(reqDel.scopeExpanded, true);
		assert.equal(reqDel.reason, 'IMPACT_EXPANDED');
		assert.equal(reqDel.writes, 0);
		const phoneSub = reqDel.preview.subjects.find(s => s.target === 'phone');
		assert.equal(phoneSub.before.family4.effective.mode, 0);
		assert.equal(phoneSub.after.family4.effective.mode, mainMode);

		// Cancel delete -> TV still present, Phone still bypassed (0)!
		ed.cancelPendingScopeAction();
		assert.equal(ed.getViewModel().rows.length, 1);
		assert.equal(ed.getViewModel().defaultRow.effective.mode, 0);

		// Confirm delete -> TV removed from draft, Phone follows mainMode, raw default 0 stays dormant!
		ed.requestDeleteRow(1);
		const confDel = ed.confirmPendingScopeAction();
		assert.equal(confDel.ok, true);
		assert.equal(confDel.writes, 0);
		const vmBack0 = ed.getViewModel();
		assert.equal(vmBack0.rows.length, 0);
		assert.equal(vmBack0.defaultRow.effective.mode, mainMode);
		assert.equal(vmBack0.defaultRow.dormantBypass, true);
		assert.equal(vmBack0.defaultRow.raw.mode, '0');
	}
}

/* 6. S108-14 (Legacy Follow vs Format 2), Exact Keys & Device Mode Narrowing */
function testS108Format1Vs2AndExactKeys(aclAdapter) {
	const results = [1, 2].map(fmt => {
		const ed = Ed.createAclEditor({
			kv: {
				ss_basic_mode: '7',
				ss_acl_default_mode: 'follow',
				ss_acl_default_mode_format: String(fmt),
				ss_acl_default_udp: '1',
				ss_acl_default_quic: '1',
				ss_acl_default_ports: '443',
				ss_acl_match_1: 'ip', ss_acl_ip_1: '198.51.100.5', ss_acl_mode_1: '2', ss_acl_port_1: '22',
			},
			aclAdapter,
		});
		const def = ed.getViewModel().defaultRow;
		return {
			legacyFollow: def.legacyFollow,
			udp: def.effective.udp ? 1 : 0,
			ports: def.effective.ports,
			quic: def.effective.blockQuic ? 1 : 0,
			submittedKeys: Object.keys(def.submitted),
		};
	});
	assert.equal(results[0].legacyFollow, true);
	assert.equal(results[1].legacyFollow, false);
	assert.deepEqual(results.map(x => x.udp), [0, 1]);
	assert.deepEqual(results.map(x => x.ports), ['22,80,443,8080,8443', '443']);
	assert.deepEqual(results.map(x => x.quic), [1, 1]);
	for (const r of results) {
		assert.ok(r.submittedKeys.includes('ss_acl_default_ports'), 'must use plural ss_acl_default_ports');
		assert.ok(!r.submittedKeys.includes('ss_acl_default_port'), 'must NEVER emit singular ss_acl_default_port');
	}

	// Never allow writing 'follow' to a device row!
	const ed = Ed.createAclEditor({kv: {ss_basic_mode: '7'}});
	assert.equal(ed.setAddFormField('mode', 'follow').code, 'INVALID_DEVICE_MODE');
	assert.equal(ed.requestAddRow({match: 'mac', mac: TV_MAC, mode: 'follow', port: '443'}).code, 'INVALID_DEVICE_MODE');
	assert.ok(!ed.getViewModel().deviceModeCandidates.some(c => c.value === 'follow'));
	assert.deepEqual(ed.getViewModel().deviceModeCandidates.map(c => c.value), ['0', '1', '2', '3', '5', '7']);

	// Editing default ports emits plural ss_acl_default_ports and format '2'
	ed.setDefaultPort('80,443');
	const patch = ed.getDraftDiff().patch;
	assert.equal(patch.ss_acl_default_ports, '80,443');
	assert.equal(patch.ss_acl_default_mode_format, '2');
	assert.equal(Object.prototype.hasOwnProperty.call(patch, 'ss_acl_default_port'), false);
}

/* 7. S108-15 + Full UDP/QUIC Capability Lock Matrix, Round-Trip, Two QUIC Prompts & UDP-off Auto-Revert */
function testUdpQuicMatrixAndInteractivePrompts(aclAdapter) {
	// Round-trip across normal(7), game(3), bypass(0), Naive(6), AnyTLS no-UDP(9,0), AnyTLS with-UDP(9,1)
	const nodes = [
		{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, name: 'VLESS-2'},
		{locator: 6, uid: 'A:u6', identity: 'u6', source: 'A', type: 6, name: 'Naive-6'},
		{locator: 9, uid: 'A:u9', identity: 'u9', source: 'A', type: 9, name: 'AnyTLS-9'},
	];
	const ed = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_current: '2', ss_basic_mode: '7', ss_basic_anytls_udp: '0',
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443', ss_acl_default_udp: '1', ss_acl_default_quic: '0',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '80,443', ss_acl_udp_1: '1', ss_acl_quic_1: '0',
			ss_acl_match_2: 'mac', ss_acl_ip_2: '', ss_acl_mac_2: PHONE_MAC, ss_acl_mode_2: '3', ss_acl_port_2: '80,443', ss_acl_udp_2: '0', ss_acl_quic_2: '0',
			ss_acl_match_3: 'mac', ss_acl_ip_3: '', ss_acl_mac_3: '02:00:00:00:00:33', ss_acl_mode_3: '0', ss_acl_port_3: '80,443', ss_acl_udp_3: '1', ss_acl_quic_3: '1',
		},
		nodes,
		aclAdapter,
	});
	// Normal VLESS node (UDP capable):
	let vm1 = ed.getViewModel();
	assert.equal(vm1.capabilities.udp, true);
	// Row 1 (mode 7, raw udp=1, quic=0): effective udp=true, blockQuic=false, ports='80,443'
	assert.equal(vm1.rows[0].effective.udp, true);
	assert.equal(vm1.rows[0].effective.blockQuic, false);
	assert.equal(vm1.rows[0].effective.ports, '80,443');
	// Row 2 (game mode 3, raw udp=0, quic=0, port='80,443'): effective forces udp=true & ports='all', QUIC selectable (false)!
	assert.equal(vm1.rows[1].raw.udp, '0');
	assert.equal(vm1.rows[1].raw.port, '80,443');
	assert.equal(vm1.rows[1].effective.udp, true);
	assert.equal(vm1.rows[1].effective.udpLocked, true);
	assert.equal(vm1.rows[1].effective.ports, 'all');
	assert.equal(vm1.rows[1].effective.portForced, true);
	assert.equal(vm1.rows[1].effective.blockQuic, false);
	assert.equal(vm1.rows[1].effective.quicLocked, false);
	assert.equal(vm1.rows[1].submitted.ss_acl_udp_2, '0', 'submitted preserves raw udp');
	assert.equal(vm1.rows[1].submitted.ss_acl_port_2, '80,443', 'submitted preserves raw port');
	// Row 3 (bypass mode 0, raw udp=1, quic=1): both inactive (false/false), raw & submitted preserved!
	assert.equal(vm1.rows[2].effective.udp, false);
	assert.equal(vm1.rows[2].effective.blockQuic, false);
	assert.equal(vm1.rows[2].effective.bypassInactive, true);
	assert.equal(vm1.rows[2].submitted.ss_acl_udp_3, '1');
	assert.equal(vm1.rows[2].submitted.ss_acl_quic_3, '1');

	// Switch active node to NaiveProxy (type 6): locks UDP off + QUIC blocked, preserves raw!
	ed.setRuntimeContext({systemLocator: '6'});
	let vmNaive = ed.getViewModel();
	assert.equal(vmNaive.capabilities.udp, false);
	assert.equal(vmNaive.capabilities.udpReason, 'naive_no_udp');
	assert.equal(vmNaive.rows[0].effective.udp, false);
	assert.equal(vmNaive.rows[0].effective.blockQuic, true);
	assert.equal(vmNaive.rows[0].effective.udpLocked, true);
	assert.equal(vmNaive.rows[0].effective.quicLocked, true);
	assert.equal(vmNaive.rows[0].raw.udp, '1', 'raw udp preserved under Naive');
	assert.equal(vmNaive.rows[0].raw.quic, '0', 'raw quic preserved under Naive');
	assert.equal(vmNaive.rows[0].submitted.ss_acl_udp_1, '1');
	assert.equal(vmNaive.rows[0].submitted.ss_acl_quic_1, '0');
	// Bypass row 3 stays false/false even under Naive
	assert.equal(vmNaive.rows[2].effective.udp, false);
	assert.equal(vmNaive.rows[2].effective.blockQuic, false);

	// Switch active node to AnyTLS without UDP (type 9, ss_basic_anytls_udp='0'): locks UDP off + QUIC blocked!
	ed.setRuntimeContext({systemLocator: '9', anytlsUdp: '0'});
	let vmAnyNo = ed.getViewModel();
	assert.equal(vmAnyNo.capabilities.udp, false);
	assert.equal(vmAnyNo.capabilities.udpReason, 'anytls_udp_disabled');
	assert.equal(vmAnyNo.rows[0].effective.udp, false);
	assert.equal(vmAnyNo.rows[0].effective.blockQuic, true);
	assert.equal(vmAnyNo.rows[0].raw.udp, '1');

	// Enable AnyTLS UDP capability (ss_basic_anytls_udp='1'): unlocks and restores preserved raw preferences!
	ed.setRuntimeContext({systemLocator: '9', anytlsUdp: '1'});
	let vmAnyYes = ed.getViewModel();
	assert.equal(vmAnyYes.capabilities.udp, true);
	assert.equal(vmAnyYes.capabilities.udpReason, 'anytls_udp_enabled');
	assert.equal(vmAnyYes.rows[0].effective.udp, true);
	assert.equal(vmAnyYes.rows[0].effective.blockQuic, false);
	assert.equal(vmAnyYes.rows[0].effective.udpLocked, false);
	assert.equal(vmAnyYes.rows[0].effective.quicLocked, false);

	// Two distinct QUIC disable prompts + Cancel restoring QUIC block + UDP-off auto-reverting QUIC block!
	const edP = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7',
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443', ss_acl_default_udp: '0', ss_acl_default_quic: '1',
		},
	});
	// Case A: UDP is OFF -> disabling QUIC shows udpOff prompt (HTTP/3 direct warning)
	const qOff = edP.requestDefaultQuicToggle(false);
	assert.equal(qOff.confirmRequired, true);
	assert.equal(qOff.promptKind, 'udpOff');
	assert.ok(qOff.message.includes('直连'));
	// Cancel restores QUIC block ('1')
	const qOffCancel = edP.cancelQuicToggle();
	assert.equal(qOffCancel.restored, true);
	assert.equal(edP.getViewModel().defaultRow.raw.quic, '1');

	// Turn UDP ON -> disabling QUIC shows DIFFERENT udpOn prompt (QUIC via proxy warning)!
	edP.toggleDefaultUdp(true);
	const qOn = edP.requestDefaultQuicToggle(false);
	assert.equal(qOn.confirmRequired, true);
	assert.equal(qOn.promptKind, 'udpOn');
	assert.notEqual(qOn.message, qOff.message, 'UDP-on and UDP-off QUIC prompts MUST differ');
	assert.ok(qOn.message.includes('代理转发'));
	// Cancel restores QUIC block
	edP.cancelQuicToggle();
	assert.equal(edP.getViewModel().defaultRow.raw.quic, '1');
	// Confirm disables QUIC block
	edP.requestDefaultQuicToggle(false);
	edP.confirmQuicToggle();
	assert.equal(edP.getViewModel().defaultRow.raw.quic, '0');
	assert.equal(edP.getViewModel().defaultRow.effective.blockQuic, false);

	// Now disable UDP while QUIC block is OFF -> MUST auto-revert QUIC to blocked ('1') with explicit explanation!
	const udpOffRes = edP.toggleDefaultUdp(false);
	assert.equal(udpOffRes.ok, true);
	assert.equal(udpOffRes.quicAutoReverted, true);
	assert.equal(udpOffRes.quic, '1');
	assert.ok(udpOffRes.notice.includes('自动恢复“屏蔽 QUIC”'));
	assert.equal(edP.getViewModel().defaultRow.raw.quic, '1');
	assert.equal(edP.getViewModel().defaultRow.effective.blockQuic, true);
}

/* 8. Schema 2 Base64 JSON & Canonical Schema 1 (ssconf_basic__identity_*, fss_data_schema==='1' precedence), NEVER nodes[0]! */
function testSchema1And2NodeLookupNeverFallbackNodes0() {
	// Schema 1 precedence even if stray fss_node_1 exists, using canonical ssconf_basic__identity_*!
	const kvS1 = {
		fss_data_schema: '1',
		ss_basic_mode: '7',
		ssconf_basic_node: '2',
		fss_node_current_identity: 'u_naive_2',
		ssconf_basic_type_1: '4',
		ssconf_basic_name_1: 'VLESS-First',
		ssconf_basic__identity_1: 'u_vless_1',
		ssconf_basic_type_2: '6',
		ssconf_basic_name_2: 'Naive-Active',
		ssconf_basic__identity_2: 'u_naive_2',
		// Stray Schema 2 key must be ignored when fss_data_schema === '1'!
		fss_node_order: '1',
		fss_node_1: b64(JSON.stringify({_id: '1', type: '4', name: 'StrayS2', _identity: 'u_vless_1'})),
	};
	const edS1 = Ed.createAclEditor({kv: kvS1});
	const vmS1 = edS1.getViewModel();
	assert.equal(vmS1.schema, 1, 'fss_data_schema==="1" must take precedence');
	assert.equal(vmS1.capabilities.systemNode.locator, 2);
	assert.equal(vmS1.capabilities.systemNode.identity, 'u_naive_2');
	assert.equal(vmS1.capabilities.udp, false, 'active Schema 1 Naive node locks UDP off');

	// Missing active node locator/identity MUST NEVER fall back to nodes[0] (which is Naive type 6)!
	const kvNoFallback = {
		fss_data_schema: '2',
		fss_node_order: '1,2',
		fss_node_current: '99',
		fss_node_1: b64(JSON.stringify({_id: '1', type: '6', name: 'FirstIsNaive', _identity: 'u_first_naive'})),
		fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'SecondIsVless', _identity: 'u_second_vless'})),
	};
	const edMissing = Ed.createAclEditor({kv: kvNoFallback});
	const vmMissing = edMissing.getViewModel();
	assert.equal(vmMissing.schema, 2);
	assert.equal(vmMissing.capabilities.nodeResolved, false, 'missing active node 99 must not resolve to nodes[0]');
	assert.equal(vmMissing.capabilities.systemNode, null, 'NEVER fall back to nodes[0]');
	assert.equal(vmMissing.capabilities.udp, true, 'must not inherit nodes[0] Naive UDP lock');
}

/* 9. Real Fss4Routes (TV bypass vs Phone inclusion) + Real Fss4Drafts Preservation + Secret Redaction */
function testRealRoutesDraftsAndSecretRedaction() {
	const SECRET_PW = 'UltraSecretACL!2026';
	const SECRET_SUB = 'https://sub.example.invalid/acl?token=sec_tok_9911';
	const SECRET_NAME = 'SecretHostToken!55';

	// Real Fss4Drafts session with unrelated unsaved drafts (DNS + IPv6)
	const draftKv = {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '0'};
	const draftSess = Drafts.createDraftSession({
		baseRevision: 12,
		savedRevision: 12,
		loadedRevision: 12,
		kv: draftKv,
		savedKv: draftKv,
		loadedKv: draftKv,
	});
	draftSess.setFieldDraft('ss_basic_dns_plan', '2');
	draftSess.setFieldDraft('ss_basic_proxy_ipv6', '1');
	const draftBefore = JSON.stringify({
		hasUnsaved: draftSess.hasUnsaved(),
		writeSet: draftSess.buildWriteSet(),
		diff: draftSess.getDiffModel().items.map(i => [i.field, i.modifiedValue]),
	});

	const ed = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2',
			fss_node_current: '2',
			fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'Node-2', password: SECRET_PW, _identity: 'u2', _profile_id: 'A'})),
			ss_basic_mode: '7',
			ss_basic_proxy_ipv6: '1',
			ss_basic_subscription_url: SECRET_SUB,
			ss_acl_default_mode: 'follow',
			ss_acl_default_mode_format: '2',
			ss_acl_default_ports: '80,443',
			ss_acl_match_1: 'mac', ss_acl_ip_1: TV_IP, ss_acl_mac_1: TV_MAC, ss_acl_name_1: `TV ${SECRET_NAME} ${SECRET_SUB}`, ss_acl_mode_1: '0', ss_acl_port_1: 'all',
			ss_acl_match_2: 'mac', ss_acl_ip_2: PHONE_IP, ss_acl_mac_2: PHONE_MAC, ss_acl_name_2: 'Phone', ss_acl_mode_2: '7', ss_acl_port_2: '80,443',
		},
		lanClients: [{ip: '192.0.2.40', mac: '02:00:00:00:00:40', name: `Laptop ${SECRET_PW} ${SECRET_NAME}`}],
		secrets: [SECRET_NAME],
		rules: [{id: 'video', enabled: 1, domains: ['video.invalid'], action: 'proxy', target_node_id: '2', ipv6_mode: 'inherit'}],
	});

	// Real Fss4Routes trace: TV bypass stops at entry (entered=false), Phone enters & continues to video rule!
	const routeEval = ed.evaluateWithRoutes([
		{entry: 'lan', source4: TV_IP, mac: TV_MAC, family: '4', transport: 'tcp', port: 443, domain: 'video.invalid'},
		{entry: 'lan', source4: PHONE_IP, mac: PHONE_MAC, family: '4', transport: 'tcp', port: 443, domain: 'video.invalid'},
	]);
	assert.equal(routeEval.ok, true);
	assert.equal(routeEval.traces[0].trace.entered, false, 'TV bypass must stop at entry');
	assert.equal(routeEval.traces[0].trace.reason, 'MODE_0_BYPASS');
	assert.equal(routeEval.traces[1].trace.entered, true, 'Phone must enter and continue matching');
	assert.equal(routeEval.traces[1].trace.ruleId, 'video');

	// Exercise add / edit / cancel / delete / cancel / reset -> Fss4Drafts stays 100% untouched!
	ed.selectLanClient(0, 'add');
	ed.requestAddRow({match: 'mac', mode: '2', port: '80,443'});
	ed.beginEditRow(2);
	ed.setEditField('name', 'Phone-Edited');
	ed.cancelEditRow();
	ed.requestDeleteRow(1);
	ed.cancelPendingScopeAction();
	ed.resetDraft();
	assert.equal(JSON.stringify({
		hasUnsaved: draftSess.hasUnsaved(),
		writeSet: draftSess.buildWriteSet(),
		diff: draftSess.getDiffModel().items.map(i => [i.field, i.modifiedValue]),
	}), draftBefore, 'unrelated Fss4Drafts session MUST NOT be disturbed');

	// Full secret redaction across ViewModel, LAN clients, scopeSummary, diagHandoff!
	const serialized = JSON.stringify({
		vm: ed.getViewModel(),
		summary: ed.getScopeSummary(),
		diag: ed.buildDiagHandoff(ed.getViewModel().rows[0], '4'),
	});
	for (const sec of [SECRET_PW, SECRET_SUB, SECRET_NAME]) {
		assert.ok(!serialized.includes(sec), 'secret leaked in ACL editor output: ' + sec);
	}
}

/* 10. Round-1 Review Fixes Regression Suite (Clusters 1-8) */
function testReviewFixesRegression(aclAdapter) {
	// Cluster 1: cancelQuicToggle zero-diff invariance + udpOff confirm & toggle-back + programmatic lock guards
	const edQ1 = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7',
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '1', ss_acl_default_ports: '443', ss_acl_default_udp: '1', ss_acl_default_quic: '1',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '80,443', ss_acl_udp_1: '0', ss_acl_quic_1: '1',
		},
		aclAdapter,
	});
	assert.equal(edQ1.requestDefaultQuicToggle(false).promptKind, 'udpOff');
	assert.equal(edQ1.cancelQuicToggle().restored, true);
	assert.equal(edQ1.getDraftDiff().dirty, false, 'cancelQuicToggle on format-1 default MUST NOT dirty draft');
	assert.equal(edQ1.getViewModel().defaultRow.raw.format, '1', 'format-1 preserved after Cancel');

	assert.equal(edQ1.requestRowQuicToggle(1, false).promptKind, 'udpOff');
	assert.equal(edQ1.cancelQuicToggle().restored, true);
	assert.equal(edQ1.getDraftDiff().dirty, false, 'cancelQuicToggle on device row MUST NOT dirty draft');

	// Confirm udpOff QUIC disable -> raw.quic='0', effective.blockQuic=true (quicLinkedFix=true), then toggle cleanly back to '1'
	assert.equal(edQ1.requestRowQuicToggle(1, false).confirmRequired, true);
	assert.equal(edQ1.confirmQuicToggle().quic, '0');
	const rowAfterUdpOff = edQ1.getViewModel().rows[0];
	assert.equal(rowAfterUdpOff.raw.quic, '0', 'raw QUIC preference recorded as 0');
	assert.equal(rowAfterUdpOff.effective.blockQuic, true, 'Fss4Acl enforces quicLinkedFix when udp=0');
	assert.equal(rowAfterUdpOff.effective.quicLinkedFix, true);
	assert.equal(edQ1.requestRowQuicToggle(1, true).quic, '1', 'must allow toggling QUIC back to blocked');
	assert.equal(edQ1.getViewModel().rows[0].raw.quic, '1');

	// Cluster 2: S108-14 legacy format-1 NEVER activates hidden stale udp=1 / ports=443 on unrelated edit!
	const defBefore14 = edQ1.getViewModel().defaultRow;
	assert.equal(defBefore14.legacyFollow, true);
	assert.equal(defBefore14.submitted.ss_acl_default_mode_format, '1');
	assert.equal(defBefore14.submitted.ss_acl_default_udp, '0', 'untouched format-1 submitted must NOT activate stale udp=1');
	assert.equal(defBefore14.submitted.ss_acl_default_ports, '22,80,443,8080,8443', 'untouched format-1 submitted must NOT activate stale ports=443');
	edQ1.requestDefaultQuicToggle(false);
	edQ1.confirmQuicToggle();
	const patch14 = edQ1.getDraftDiff().patch;
	assert.equal(patch14.ss_acl_default_mode_format, '2');
	assert.equal(patch14.ss_acl_default_quic, '0');
	assert.equal(patch14.ss_acl_default_udp, '0', 'upgrading format-1 on QUIC edit MUST keep effective udp=0 (not stale 1!)');
	assert.equal(patch14.ss_acl_default_ports, '22,80,443,8080,8443', 'upgrading format-1 on QUIC edit MUST keep effective ports (not stale 443!)');

	// Cluster 2: Legacy row omitting udp/quic preserves null when editing only name (does NOT coerce to 0/1!)
	const edNullRow = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_udpall: '1', ss_basic_block_quic: '0',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_name_1: 'LegacyRow', ss_acl_mode_1: '7', ss_acl_port_1: '80,443',
		},
		aclAdapter,
	});
	assert.equal(edNullRow.getViewModel().rows[0].raw.udp, null);
	assert.equal(edNullRow.getViewModel().rows[0].raw.quic, null);
	assert.equal(edNullRow.getViewModel().rows[0].effective.udp, true, 'inherits ss_basic_udpall=1');
	assert.equal(edNullRow.getViewModel().rows[0].effective.blockQuic, false, 'inherits ss_basic_block_quic=0');
	edNullRow.beginEditRow(1);
	edNullRow.setEditField('name', 'LegacyRowRenamed');
	assert.equal(edNullRow.commitEditRow().updated, true);
	assert.equal(edNullRow.getViewModel().rows[0].raw.udp, null, 'editing name MUST preserve omitted udp=null');
	assert.equal(edNullRow.getViewModel().rows[0].raw.quic, null, 'editing name MUST preserve omitted quic=null');
	const nullPatch = edNullRow.getDraftDiff().patch;
	assert.equal(Object.prototype.hasOwnProperty.call(nullPatch, 'ss_acl_udp_1'), false, 'must not write ss_acl_udp_1 when untouched');
	assert.equal(Object.prototype.hasOwnProperty.call(nullPatch, 'ss_acl_quic_1'), false, 'must not write ss_acl_quic_1 when untouched');

	// Cluster 1 + 4: Programmatic lock guards & mainMode === 6 candidate narrowing
	const edLock = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_current: '6', ss_basic_mode: '6',
			fss_node_6: b64(JSON.stringify({_id: '6', type: '6', name: 'Naive-Lock', _identity: 'u6'})),
		},
	});
	assert.equal(edLock.setDefaultMode('0').locked, true, 'setDefaultMode must block at 0 exceptions');
	assert.equal(edLock.setAddFormField('udp', '1').locked, true, 'setAddFormField(udp) must block when Naive locks UDP');
	assert.deepEqual(edLock.getViewModel().deviceModeCandidates.map(c => c.value), ['0'], 'mainMode=6 narrows device candidates to [0]');

	const edGame = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '3',
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '3', ss_acl_port_1: '80,443',
		},
	});
	assert.equal(edGame.setDefaultPort('443').locked, true, 'setDefaultPort must block when game mode forces all');
	edGame.beginEditRow(1);
	assert.equal(edGame.setEditField('udp', '0').locked, true, 'setEditField(udp) must block in game mode');
	edGame.cancelEditRow();

	// Cluster 3: commitEditRow routed through Fss4Acl: repairing sole pending_repair row (0 -> 1) triggers Decision F gate + rejects bad port!
	const edRepair = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_proxy_ipv6: '1',
			ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
			ss_acl_match_1: 'bad_enum', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_name_1: 'BrokenTV', ss_acl_mode_1: '1', ss_acl_port_1: 'all',
		},
		probes: [
			{id: 'tv', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC},
			{id: 'phone', source4: PHONE_IP, source6: '2001:db8::27', mac: PHONE_MAC},
		],
		previewTargets: ['tv', 'phone'],
		aclAdapter,
	});
	assert.equal(edRepair.getViewModel().defaultRow.validRowCount, 0);
	assert.equal(edRepair.getViewModel().defaultRow.dormantBypass, true);
	edRepair.beginEditRow(1);
	edRepair.setEditField('match', 'mac');
	edRepair.setEditField('port', '99999');
	assert.equal(edRepair.commitEditRow().code, 'ACL_INVALID', 'invalid port 99999 rejected in commitEditRow');
	edRepair.setEditField('port', 'all');
	const repGate = edRepair.commitEditRow();
	assert.equal(repGate.confirmRequired, true, 'repairing sole broken row (valid 0 -> 1) MUST trigger Decision F gate');
	assert.equal(repGate.defaultAction, 'cancel');
	assert.equal(repGate.writes, 0);
	assert.equal(edRepair.getViewModel().rows[0].status, 'pending_repair', 'unconfirmed repair does not mutate draft');
	edRepair.cancelPendingScopeAction();
	assert.equal(edRepair.getViewModel().rows[0].status, 'pending_repair', 'Cancel keeps broken row');
	assert.equal(edRepair.commitEditRow().confirmRequired, true);
	const repConf = edRepair.confirmPendingScopeAction();
	assert.equal(repConf.confirmed, true);
	assert.equal(edRepair.getViewModel().rows.length, 1, 'confirmed repair replaces row in-place (not duplicated)');
	assert.equal(edRepair.getViewModel().rows[0].status, 'valid');
	assert.equal(edRepair.getViewModel().defaultRow.effective.mode, 0, 'dormant bypass 0 activated after repair');

	// Cluster 3: IMPACT_UNKNOWN blocked without opening confirm dialog (in both requestAddRow & commitEditRow)!
	const edUnk = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
		},
		probes: [
			{id: 'tv', source4: '', source6: '', mac: ''},
			{id: 'phone', source4: '', source6: '', mac: ''},
		],
		previewTargets: ['tv', 'phone'],
	});
	const unkAdd = edUnk.requestAddRow({match: 'mac', ip: '', mac: TV_MAC, mode: '1', port: 'all'});
	assert.equal(unkAdd.ok, false);
	assert.equal(unkAdd.blocked, true);
	assert.equal(unkAdd.confirmRequired, false, 'IMPACT_UNKNOWN must block without offering confirm dialog');
	assert.equal(unkAdd.code, 'IMPACT_UNKNOWN');
	assert.equal(edUnk.getViewModel().pendingScopeConfirm, null);

	// Also verify IMPACT_UNKNOWN blocked in commitEditRow (when repairing sole pending_repair row)!
	const edUnkEdit = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
			ss_acl_match_1: 'bad_enum', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '1', ss_acl_port_1: 'all',
		},
		probes: [
			{id: 'tv', source4: '', source6: '', mac: ''},
			{id: 'phone', source4: '', source6: '', mac: ''},
		],
		previewTargets: ['tv', 'phone'],
	});
	edUnkEdit.beginEditRow(1);
	edUnkEdit.setEditField('match', 'mac');
	const unkEdit = edUnkEdit.commitEditRow();
	assert.equal(unkEdit.ok, false);
	assert.equal(unkEdit.blocked, true);
	assert.equal(unkEdit.confirmRequired, false, 'IMPACT_UNKNOWN in commitEditRow must block without offering confirm dialog');
	assert.equal(unkEdit.code, 'IMPACT_UNKNOWN');
	assert.equal(edUnkEdit.getViewModel().pendingScopeConfirm, null);

	// Cluster 3: Auto-row lacking MAC -> completing MAC via commitEditRow enables IPv6 without backfilling ss_acl_match_1!
	const edAutoMac = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_proxy_ipv6: '1',
			ss_acl_ip_1: '192.0.2.30', ss_acl_mac_1: '', ss_acl_mode_1: '2', ss_acl_port_1: 'all', ss_acl_name_1: 'AutoNoMac',
		},
		aclAdapter,
	});
	assert.equal(edAutoMac.getViewModel().rows[0].effective.ipv6Applicable, false);
	edAutoMac.beginEditRow(1);
	edAutoMac.setEditField('mac', '02:00:00:00:00:30');
	assert.equal(edAutoMac.commitEditRow().updated, true);
	assert.equal(edAutoMac.getViewModel().rows[0].effective.ipv6Applicable, true, 'completing MAC on auto row enables IPv6');
	assert.equal(Object.prototype.hasOwnProperty.call(edAutoMac.getDraftDiff().patch, 'ss_acl_match_1'), false, 'must NOT backfill ss_acl_match_1');

	// Cluster 5: Real Asuswrt-Merlin Array + MAC properties clientList (/client_function.js shape)
	const merlinClientList = [];
	merlinClientList[0] = '02:00:00:00:00:44';
	merlinClientList['02:00:00:00:00:44'] = {ip: '192.0.2.44', mac: '02:00:00:00:00:44', nickName: 'MerlinBox'};
	const edCl = Ed.createAclEditor({kv: {ss_basic_mode: '7'}, clientList: merlinClientList});
	assert.equal(edCl.getViewModel().lanClients.length, 1, 'must parse real Asuswrt-Merlin Array+MAC clientList');
	assert.equal(edCl.getViewModel().lanClients[0].ip, '192.0.2.44');
	assert.equal(edCl.getViewModel().lanClients[0].mac, '02:00:00:00:00:44');
	assert.equal(edCl.getViewModel().lanClients[0].name, 'MerlinBox');

	// Cluster 6: Identity mismatch & duplicate identity -> unresolved (NEVER rebind, NEVER nodes[0] in evaluateWithRoutes!)
	const edMismatch = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '2,6',
			fss_node_current: '2', fss_node_current_identity: 'u6',
			fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'VLESS-2', _identity: 'u2'})),
			fss_node_6: b64(JSON.stringify({_id: '6', type: '6', name: 'Naive-6', _identity: 'u6'})),
		},
	});
	const vmMis = edMismatch.getViewModel();
	assert.equal(vmMis.capabilities.systemNode, null, 'locator/identity mismatch must NOT silently rebind');
	assert.equal(vmMis.capabilities.identityMismatch, true);
	assert.equal(vmMis.capabilities.nodeResolved, false);
	const routeFail = edMismatch.evaluateWithRoutes([{entry: 'lan', source4: TV_IP, mac: TV_MAC}]);
	assert.equal(routeFail.ok, false);
	assert.equal(routeFail.code, 'SYSTEM_NODE_UNRESOLVED', 'evaluateWithRoutes must fail closed (NEVER fallback to nodes[0]!)');

	const edDup = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '2,3',
			fss_node_current_identity: 'u_dup',
			fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'Dup-A', _identity: 'u_dup'})),
			fss_node_3: b64(JSON.stringify({_id: '3', type: '4', name: 'Dup-B', _identity: 'u_dup'})),
		},
	});
	assert.equal(edDup.getViewModel().capabilities.systemNode, null, 'duplicate _identity must fail unresolved');
	assert.equal(edDup.getViewModel().capabilities.identityMismatch, true);

	// Cluster 6: Schema 2 legacy SS omitting type defaults to 0; unknown protocol fails closed (udp: false) when Fss4Refs absent
	const edS2Ss = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '1', fss_node_current: '1',
			fss_node_1: b64(JSON.stringify({_id: '1', name: 'LegacyS2SS', _identity: 'u_ss'})),
		},
	});
	assert.equal(edS2Ss.getViewModel().capabilities.systemNode.type, 0, 'Schema 2 omitted type defaults to legacy SS (0)');
	assert.equal(edS2Ss.getViewModel().capabilities.udp, true);

	const edUnkProto = Ed.createAclEditor({
		refs: null,
		kv: {
			fss_data_schema: '2', fss_node_order: '1', fss_node_current: '1',
			fss_node_1: b64(JSON.stringify({_id: '1', type: '99', name: 'FutureProto', _identity: 'u_99'})),
		},
	});
	assert.equal(edUnkProto.getViewModel().capabilities.udp, false, 'unknown protocol must fail closed (udp=false) when Fss4Refs absent');

	// Cluster 7: Complete secret redaction (Authorization Bearer, inline password/token, UUID, nested xray_json, ss_subprof, setRuntimeContext, direct returns)
	const BEARER_TOK = 'eyJ_SuperBearerSecret999';
	const INLINE_PW = 'InlinePass!8877';
	const XRAY_UUID = '123e4567-e89b-12d3-a456-426614174000';
	const XRAY_PW = 'NestedXrayOutPw!42';
	const SUBPROF_URL = 'https://subprof.example.invalid/feed?key=subprof_sec_11';
	const RUNTIME_PW = 'RuntimeRefreshedSec!77';
	const nestedXray = JSON.stringify({
		outbounds: [{settings: {vnext: [{users: [{id: XRAY_UUID, password: XRAY_PW}]}]}}],
	});
	const edSec = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '1', fss_node_current: '1',
			fss_node_1: b64(JSON.stringify({_id: '1', type: '4', name: 'XrayNode', xray_json: b64(nestedXray), _identity: 'u1'})),
			ssconf_basic_xray_json_1: b64(nestedXray),
			ss_subprof_1: b64(JSON.stringify({name: 'Prof1', url: SUBPROF_URL})),
			ss_basic_mode: '7',
		},
	});
	edSec.setRuntimeContext({kv: {ss_basic_password: RUNTIME_PW}});
	const addSecRes = edSec.requestAddRow({
		match: 'mac', ip: '', mac: TV_MAC, mode: '2', port: '80,443',
		name: `Dev Authorization: Bearer ${BEARER_TOK} password=${INLINE_PW} ${XRAY_UUID} ${XRAY_PW} ${SUBPROF_URL} ${RUNTIME_PW}`,
	});
	const diffSecRes = edSec.getDraftDiff();
	edSec.beginEditRow(1);
	edSec.setEditField('name', `Edited token=${INLINE_PW} ${XRAY_PW} ${RUNTIME_PW}`);
	const editSecRes = edSec.commitEditRow();
	const allSecBlob = JSON.stringify({addSecRes, diffSecRes, editSecRes, vm: edSec.getViewModel()});
	for (const leak of [BEARER_TOK, INLINE_PW, XRAY_UUID, XRAY_PW, SUBPROF_URL, RUNTIME_PW]) {
		assert.ok(!allSecBlob.includes(leak), 'secret leaked after Cluster 7 hardening: ' + leak);
	}

	// Round-2 Surgical Item 1: Redact confirmPendingScopeAction, error/blocked requestAddRow/commitEditRow, and evaluateWithRoutes!
	const edSecRoutes = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '2', fss_node_current: '2',
			fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'SecRouteNode', password: RUNTIME_PW, _identity: 'u2'})),
			ss_basic_mode: '7',
			ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
			ss_acl_match_1: 'mac', ss_acl_ip_1: TV_IP, ss_acl_mac_1: TV_MAC,
			ss_acl_name_1: `SecretRow Authorization: Bearer ${BEARER_TOK} ${RUNTIME_PW}`,
			ss_acl_mode_1: '7', ss_acl_port_1: '80,443',
		},
		probes: [
			{id: 'tv', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC},
			{id: 'phone', source4: PHONE_IP, source6: '2001:db8::27', mac: PHONE_MAC},
		],
		previewTargets: ['tv', 'phone'],
	});
	const routesSecRes = edSecRoutes.evaluateWithRoutes([
		{entry: 'lan', source4: TV_IP, mac: TV_MAC, family: '4', transport: 'tcp', port: 443, domain: 'video.invalid'},
	]);
	assert.equal(routesSecRes.ok, true);
	const delReqSec = edSecRoutes.requestDeleteRow(1);
	assert.equal(delReqSec.confirmRequired, true);
	const delConfSec = edSecRoutes.confirmPendingScopeAction();
	assert.equal(delConfSec.confirmed, true);

	// Error / blocked requestAddRow & commitEditRow returns must also redact secrets
	const edSecErr = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_password: RUNTIME_PW,
			ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
			ss_acl_match_1: 'bad_enum', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC,
			ss_acl_name_1: `ErrSecret Authorization: Bearer ${BEARER_TOK} ${RUNTIME_PW}`, ss_acl_mode_1: '1', ss_acl_port_1: 'all',
		},
		probes: [
			{id: 'tv', source4: '', source6: '', mac: ''},
			{id: 'phone', source4: '', source6: '', mac: ''},
		],
		previewTargets: ['tv', 'phone'],
	});
	const secUnkAdd = edSecErr.requestAddRow({
		match: 'mac', ip: '', mac: PHONE_MAC, mode: '1', port: 'all',
		name: `BlockedAdd Authorization: Bearer ${BEARER_TOK} ${RUNTIME_PW}`,
	});
	assert.equal(secUnkAdd.blocked, true);
	const secBadPortAdd = edSecErr.requestAddRow({
		match: 'mac', ip: '', mac: PHONE_MAC, mode: '1', port: '99999',
		name: `BadPortAdd Authorization: Bearer ${BEARER_TOK} ${RUNTIME_PW}`,
	});
	assert.equal(secBadPortAdd.ok, false);
	edSecErr.beginEditRow(1);
	edSecErr.setEditField('match', 'mac');
	const secUnkEdit = edSecErr.commitEditRow();
	assert.equal(secUnkEdit.blocked, true);
	const r2SecBlob = JSON.stringify({routesSecRes, delConfSec, secUnkAdd, secBadPortAdd, secUnkEdit});
	for (const leak of [BEARER_TOK, RUNTIME_PW]) {
		assert.ok(!r2SecBlob.includes(leak), 'Round-2 direct return leaked secret: ' + leak);
	}

	// Round-2 Surgical Item 2: Format-1 explicit toggleDefaultUdp(true) & setDefaultPort('443') consistent across effective/submitted/patch!
	const edFmt1Explicit = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7',
			ss_acl_default_mode: 'follow', ss_acl_default_mode_format: '1',
			ss_acl_default_ports: '443', ss_acl_default_udp: '1', ss_acl_default_quic: '1',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '2', ss_acl_port_1: '80,443',
		},
		aclAdapter,
	});
	assert.equal(edFmt1Explicit.toggleDefaultUdp(true).ok, true);
	assert.equal(edFmt1Explicit.setDefaultPort('443').ok, true);
	const vmFmt1Exp = edFmt1Explicit.getViewModel().defaultRow;
	const patchFmt1Exp = edFmt1Explicit.getDraftDiff().patch;
	assert.equal(vmFmt1Exp.effective.udp, true, 'format-1 explicit toggleDefaultUdp(true) effective udp=true');
	assert.equal(vmFmt1Exp.effective.ports, '443', 'format-1 explicit setDefaultPort(443) effective ports=443');
	assert.equal(vmFmt1Exp.submitted.ss_acl_default_mode_format, '2');
	assert.equal(vmFmt1Exp.submitted.ss_acl_default_udp, '1');
	assert.equal(vmFmt1Exp.submitted.ss_acl_default_ports, '443');
	assert.equal(patchFmt1Exp.ss_acl_default_mode_format, '2');
	assert.equal(patchFmt1Exp.ss_acl_default_udp, '1', 'getDraftDiff().patch MUST match explicit toggleDefaultUdp(true)');
	assert.equal(patchFmt1Exp.ss_acl_default_ports, '443', 'getDraftDiff().patch MUST match explicit setDefaultPort(443)');

	// Round-2 Surgical Item 3: Programmatic lock guards for quic (when quicLocked) & port (when portForced) in setAddFormField & setEditField!
	const edLockFull = Ed.createAclEditor({
		kv: {
			fss_data_schema: '2', fss_node_order: '2,6', fss_node_current: '2', ss_basic_mode: '7',
			fss_node_2: b64(JSON.stringify({_id: '2', type: '4', name: 'VLESS-2', _identity: 'u2'})),
			fss_node_6: b64(JSON.stringify({_id: '6', type: '6', name: 'Naive-6', _identity: 'u6'})),
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '3', ss_acl_port_1: '80,443', ss_acl_udp_1: '1', ss_acl_quic_1: '0',
		},
	});
	// Game mode 3 forces port='all' on Add & Edit
	edLockFull.setAddFormField('mode', '3');
	assert.equal(edLockFull.setAddFormField('port', '443').locked, true, 'setAddFormField(port) must block when portForced in game mode');
	edLockFull.setAddFormField('mode', '2');
	edLockFull.setAddFormField('udp', '1');
	edLockFull.setAddFormField('quic', '0');
	edLockFull.confirmQuicToggle();
	assert.equal(edLockFull.getViewModel().addForm.quic, '0');
	// Switch to Naive (quicLocked=true): programmatic setAddFormField('quic', '1') & setEditField('quic', '1') MUST NOT overwrite raw '0'!
	edLockFull.setRuntimeContext({systemLocator: '6'});
	assert.equal(edLockFull.setAddFormField('quic', '1').locked, true, 'setAddFormField(quic) must block when Naive locks QUIC');
	assert.equal(edLockFull.getViewModel().addForm.quic, '0', 'preserved raw addForm.quic=0 must stay untouched');
	edLockFull.beginEditRow(1);
	assert.equal(edLockFull.setEditField('port', '443').locked, true, 'setEditField(port) must block when portForced in game mode');
	assert.equal(edLockFull.setEditField('quic', '1').locked, true, 'setEditField(quic) must block when Naive locks QUIC');
	assert.equal(edLockFull.getViewModel().editSession.working.quic, '0', 'preserved raw editSession.working.quic=0 must stay untouched');
	edLockFull.cancelEditRow();

	// Round-2 Surgical Item 4: mainMode === 6 initializes addForm.mode='0' & validates narrowed candidates ['0']!
	const edReturn6 = Ed.createAclEditor({kv: {ss_basic_mode: '6'}});
	assert.equal(edReturn6.getViewModel().addForm.mode, '0', 'mainMode=6 must default addForm.mode to 0');
	assert.equal(edReturn6.setAddFormField('mode', '2').code, 'INVALID_DEVICE_MODE', 'mainMode=6 must reject non-0 addForm mode');
	assert.equal(edReturn6.requestAddRow({match: 'mac', mac: TV_MAC, mode: '2', port: '80,443'}).code, 'INVALID_DEVICE_MODE',
		'mainMode=6 must reject non-0 requestAddRow mode');
	assert.equal(edReturn6.requestAddRow({match: 'mac', mac: TV_MAC, mode: '0', port: 'all'}).ok, true);
	// Switching mainMode -> 6 via setRuntimeContext narrows addForm.mode to '0'
	const edSwitch6 = Ed.createAclEditor({kv: {ss_basic_mode: '7'}});
	assert.equal(edSwitch6.getViewModel().addForm.mode, '2');
	edSwitch6.setRuntimeContext({mainMode: 6});
	assert.equal(edSwitch6.getViewModel().addForm.mode, '0', 'switching mainMode to 6 must narrow addForm.mode to 0');

	// Round-2 Surgical Item 5: editPolicyPreview inherits udpAll/blockQuic when legacy row omits udp/quic!
	const edInheritEdit = Ed.createAclEditor({
		kv: {
			ss_basic_mode: '7', ss_basic_udpall: '1', ss_basic_block_quic: '0',
			ss_acl_match_1: 'mac', ss_acl_ip_1: '', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '80,443',
		},
	});
	edInheritEdit.beginEditRow(1);
	const editPolPrev = edInheritEdit.getViewModel().editSession.policyPreview;
	assert.equal(editPolPrev.effective.udp, true, 'editPolicyPreview must inherit ss_basic_udpall=1 when row udp is null');
	assert.equal(editPolPrev.effective.blockQuic, false, 'editPolicyPreview must inherit ss_basic_block_quic=0 when row quic is null');
	edInheritEdit.cancelEditRow();
}

function main() {
	testStaticEs5AndHygiene();
	testFailClosedMissingFss4Acl();
	const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4_acl_ed_'));
	try {
		const aclAdapter = makeRealAclAdapter(tmpDir);
		testS108MatchModesAndShellParity(aclAdapter);
		testMatchModeSwitchSnapshotAndOverlaps();
		testDecisionFZeroOneZero(aclAdapter);
		testS108Format1Vs2AndExactKeys(aclAdapter);
		testUdpQuicMatrixAndInteractivePrompts(aclAdapter);
		testSchema1And2NodeLookupNeverFallbackNodes0();
		testRealRoutesDraftsAndSecretRedaction();
		testReviewFixesRegression(aclAdapter);
	} finally {
		fs.rmSync(tmpDir, {recursive: true, force: true});
	}
	console.log('tests/fss4_acl_editor.js: all checks passed' + (USE_APPLETS ? ' [busybox-applets]' : (USE_BB ? ' [busybox]' : ' [default]')));
}

main();
