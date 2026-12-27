#!/usr/bin/env node
/* Comprehensive Unit + Real Fss4Backup/Fss4Roles/Fss4Reference/Fss4Refs/Fss4Drafts +
 * Real Shell (ss_fss4_txn.sh + ss_fss4_backup.sh) Parity Tests for Issue #104 (fancyss/res/fss4-backup-ui.js).
 *
 * Covers:
 * - Pure ES5 hygiene, LF-only, zero innerHTML/Web Storage/dummy_script, 6-item 3.6.10 parity catalog
 * - Complete secret redaction: getSanitizedKv (j1:<b64>, Base64 ss_dnsmasq, ss_subprof_*, Schema 1 B64 secrets,
 *   JSON strings, preserving ss_subprof_ids), INLINE_SECRET_RE (naive_user, rss_protocol_param, pre_shared_key/
 *   preSharedKey/pre-shared-key, psk, privateKey, apiKey, Authorization Bearer in key=val & JSON), parseBackupContent
 *   redacted public export, safe returnOrigin allowlist
 * - Export & Package: legacy (download_route_file(1), default NO_SNAPSHOT on lossy export, specialTarget/follow/
 *   identityMetadata/customNodeOrder detection, ss_node_common.sh parity stripping _* & base64-encoding passwords/json),
 *   native JSON (download_route_file(12)), package plugin (download_route_file(2) -> restorableAsConfig=false)
 * - Restore Preflight: content-only format detection, strict parser rejecting plugin archives/truncated/injection/
 *   corrupt base64, strict 3.6.10 ACL classification aligned with fss4-acl.js, pure-AAAA & 2/8/41 order audit,
 *   5 hidden internal optimization keys never auto-enabled, honest & blocking #81/#89/#106 checks
 * - Conflicts, dual-upload isolation & digest guard (S107-19), unapplied-draft diff & UNAPPLIED_DRAFT_CONFLICT gate,
 *   sanitized incoming candidateKv passed to #82 createRecoveryComparisonDraft, confirmRestore lossy-confirm enforcement,
 *   real post-restore reference recheck (incl. escalation to Fail-Closed protected on unresolved refs)
 * - Clear protection: subscriptions checking rules/WebRTC/local _dialer_proxy, protectedGuard blocking clear,
 *   2-step confirm -> cancellable staged draft, confirmed clear-all manifest readback (savedNodeCount === 0)
 * - ALL 12 indexed Stage 0 cases: S106-02, 03, 04, 10, 12, 14, 15 and S107-13, 17, 18, 19, 20
 * - Real shell ss_fss4_txn.sh / ss_fss4_backup.sh bridge parity across default / BusyBox / BusyBox applets
 */
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const UI_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-backup-ui.js');
const UI_SRC = fs.readFileSync(UI_PATH, 'utf8');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
global.download_route_file = () => { throw new Error('legacy download_route_file invoked'); };
global.upload_ss_backup = () => { throw new Error('legacy upload_ss_backup invoked'); };
global.restore_ss_conf = () => { throw new Error('legacy restore_ss_conf invoked'); };
global.remove_SS_node = () => { throw new Error('legacy remove_SS_node invoked'); };

const BackupUi = require(UI_PATH);
const Backup = require(path.join(ROOT, 'fancyss', 'res', 'fss4-backup.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));

delete global.push_data;
delete global.dummy_script;
delete global.download_route_file;
delete global.upload_ss_backup;
delete global.restore_ss_conf;
delete global.remove_SS_node;

const SECRET_PW = 'S3cr3t-Backup-Pass!9941';
const SECRET_UUID = '11223344-5566-7788-99aa-bbccddeeff00';
const SECRET_URL = 'https://sub.secret.invalid/api/v1/client?token=TOK_SECRET_8821';
const SECRET_GRANT = 'GrantSecret-Token-7731';
const SECRET_UPLOAD_ONLY = 'UploadOnlySecret!6620';
const SECRET_NAIVE_USER = 'NaiveUser-Sec-3310';
const SECRET_RSS_PARAM = 'RssProtoParam-Sec-4410';
const SECRET_PSK = 'PskValue-Sec-5510';
const SECRET_PRIV_KEY = 'PrivKeyVal-Sec-6610';
const SECRET_API_KEY = 'ApiKeyVal-Sec-7710';
const SECRET_BEARER = 'BearerTok-Sec-8810';
const SECRET_J1 = 'SmartDns-Token-9910';
const SECRET_DNSMASQ = 'Dnsmasq-Secret-1010';
const ALL_SECRETS = [
	SECRET_PW, SECRET_UUID, SECRET_URL, 'TOK_SECRET_8821', SECRET_GRANT, SECRET_UPLOAD_ONLY,
	SECRET_NAIVE_USER, SECRET_RSS_PARAM, SECRET_PSK, SECRET_PRIV_KEY, SECRET_API_KEY,
	SECRET_BEARER, SECRET_J1, SECRET_DNSMASQ
];

const EPOCH_R12 = {
	bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
	resourceDigest: 'rules1', capabilityDigest: 'cap1'
};
const T0 = 1790000000;

function b64(s) { return Buffer.from(String(s), 'utf8').toString('base64'); }

function assertNoSecrets(objOrText, label) {
	const text = typeof objOrText === 'string' ? objOrText : JSON.stringify(objOrText);
	for (const sec of ALL_SECRETS) {
		assert.equal(text.includes(sec), false, `${label} leaked secret ${sec}`);
	}
}

function makeNode(id, type, extra) {
	return Object.assign({
		_id: String(id),
		type: String(type),
		name: 'node-' + id,
		server: 'n' + id + '.example.invalid',
		port: '443',
		password: SECRET_PW,
		_identity: 'A:u' + id,
		_source: 'local'
	}, extra || {});
}

/* Aligned with fancyss/res/fss4-acl.js:
 * - Row 1: explicit match='mac' + empty IP + valid MAC -> valid emptyIpMacOnly
 * - Row 2 & 3: explicit match='ip' + same MAC + distinct IPs -> valid sameMacDualIpOnly
 * - Row 4: explicit match='ip_mac' + single IP + valid MAC -> valid singleIpCombo
 * - Row 5: legacy empty match='' + single IP + valid MAC -> valid auto singleIpCombo (emptyMatchCount=1) */
function makeFull3610Kv(schema) {
	const kv = {
		ss_basic_enable: '1',
		ss_basic_mode: '7',
		ss_basic_dns_plan: '2',
		ss_basic_password: SECRET_PW,
		ss_basic_subscription_url: SECRET_URL,
		ss_basic_version_local: '3.6.10',
		ss_basic_shunt_default_node: '41',
		ss_basic_shunt_default_dialer_node: '',
		ss_basic_proxy_ipv6: '1',
		ss_basic_proxy_ipv6_node: '8',
		ss_basic_node_ipv4_only: '0',
		ss_basic_block_webrtc: '1',
		ss_basic_block_webrtc_action: 'proxy',
		ss_basic_block_webrtc_node: '41',
		ss_basic_block_webrtc_ipv6: '1',
		ss_subprof_ids: 'subA',
		ss_basic_rule_update: '1',
		ss_reboot_check: '0',
		ss_acl_default_mode: '2',
		ss_acl_default_ports: '80,443',
		ss_acl_ip_1: '',
		ss_acl_mac_1: '02:00:00:00:00:01',
		ss_acl_match_1: 'mac',
		ss_acl_mode_1: '7',
		ss_acl_ip_2: '192.0.2.21',
		ss_acl_mac_2: '02:00:00:00:00:02',
		ss_acl_match_2: 'ip',
		ss_acl_mode_2: '2',
		ss_acl_ip_3: '192.0.2.22',
		ss_acl_mac_3: '02:00:00:00:00:02',
		ss_acl_match_3: 'ip',
		ss_acl_mode_3: '1',
		ss_acl_ip_4: '192.0.2.40',
		ss_acl_mac_4: '02:00:00:00:00:04',
		ss_acl_match_4: 'ip_mac',
		ss_acl_mode_4: '7',
		ss_acl_ip_5: '192.0.2.50',
		ss_acl_mac_5: '02:00:00:00:00:05',
		ss_acl_match_5: '',
		ss_acl_mode_5: '2',
		ss_basic_shunt_rules: JSON.stringify([
			{id: 'r_video', enabled: true, target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41'},
			{id: 'r_web', enabled: true, target_node_id: '8', ipv6_mode: 'inherit'}
		])
	};
	const nodes = {
		41: makeNode(41, 8, {server: '2001:db8::41', _addr_family: 'aaaa_only', hy2_pass: SECRET_PW}),
		2: makeNode(2, 4, {xray_uuid: SECRET_UUID}),
		8: makeNode(8, 3, {v2ray_uuid: SECRET_UUID, _source: 'subscribe', _profile_id: 'subA'})
	};
	if (schema === 2) {
		kv.fss_data_schema = '2';
		kv.fss_node_order = '41,2,8';
		kv.fss_node_current = '2';
		kv.fss_node_failover_backup = '8';
		kv.fss_node_next_id = '42';
		for (const id of ['41', '2', '8']) {
			kv['fss_node_' + id] = JSON.stringify(nodes[id]);
		}
	} else {
		kv.ssconf_basic_node = '2';
		kv.ss_failover_s4_3 = '8';
		for (const id of ['41', '2', '8']) {
			for (const [f, v] of Object.entries(nodes[id])) {
				if (f === '_id') continue;
				kv['ssconf_basic_' + f + '_' + id] = String(v);
			}
		}
	}
	return kv;
}

/* ---------------- Shell Bridge Harness (Linux POSIX) ---------------- */

const IS_POSIX = process.platform !== 'win32';
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB = Boolean(BB && process.env.FSS4_BACKUP_UI_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

let tmpRoot = null;
let appletDir = '';
let appletShaBin = '';
let bridgeSeq = 0;

function which(cmd) {
	const p = spawnSync('sh', ['-c', `type ${cmd} >/dev/null 2>&1 && which ${cmd} 2>/dev/null || true`], {encoding: 'utf8'});
	const out = (p.stdout || '').trim().split(/\r?\n/)[0] || '';
	if (out && fs.existsSync(out)) return out;
	for (const d of (process.env.PATH || '/usr/bin:/bin').split(':')) {
		const cand = path.join(d, cmd);
		if (fs.existsSync(cand)) return cand;
	}
	throw new Error('missing command: ' + cmd);
}

function initShellTemp() {
	if (!IS_POSIX || tmpRoot) return;
	tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-backup-ui-'));
	if (USE_APPLETS) {
		assert.ok(BB, 'FSS4_BUSYBOX_APPLETS=1 requires FSS_TEST_BUSYBOX');
		appletDir = path.join(tmpRoot, 'applets');
		fs.mkdirSync(appletDir, {recursive: true});
		const listed = spawnSync(BB, ['--list'], {encoding: 'utf8'});
		assert.equal(listed.status, 0);
		const avail = new Set((listed.stdout || '').split(/\s+/).filter(Boolean));
		for (const name of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'stat', 'sync', 'flock', 'sleep', 'head', 'df', 'wc', 'grep', 'tail', 'cut', 'tr', 'sort', 'date']) {
			if (avail.has(name)) fs.symlinkSync(BB, path.join(appletDir, name));
		}
		if (avail.has('sha256sum')) appletShaBin = path.join(appletDir, 'sha256sum');
	}
}

function setupShellSandbox(opts = {}) {
	initShellTemp();
	const dir = path.join(tmpRoot, 'sb_' + (++bridgeSeq));
	fs.mkdirSync(path.join(dir, 'up'), {recursive: true, mode: 0o700});
	fs.mkdirSync(path.join(dir, 'lock'), {recursive: true, mode: 0o700});
	const storePath = path.join(dir, 'store.json');
	const opPath = path.join(dir, 'op.json');
	const grantPath = path.join(dir, 'grant.json');
	const schema = opts.schema || 2;
	const storeKv = opts.kv || makeFull3610Kv(schema);
	const storeDoc = {
		schema,
		snapshotId: 'R12',
		savedRevision: 12,
		loadedRevision: 12,
		epoch: structuredClone(EPOCH_R12),
		kv: storeKv,
		loadedKv: {ss_basic_dns_plan: storeKv.ss_basic_dns_plan || '1'}
	};
	fs.writeFileSync(storePath, JSON.stringify(storeDoc), {mode: 0o600});
	fs.writeFileSync(opPath, JSON.stringify({operatorId: 'backup-ui-op'}), {mode: 0o600});
	fs.chmodSync(opPath, 0o600);
	if (opts.grantScope) {
		fs.writeFileSync(grantPath, JSON.stringify({grantId: SECRET_GRANT, scope: opts.grantScope}), {mode: 0o600});
		fs.chmodSync(grantPath, 0o600);
	}
	const basePath = process.env.PATH || '/usr/bin:/bin';
	const env = Object.assign({}, process.env, {
		PATH: USE_APPLETS ? `${appletDir}:${basePath}` : basePath,
		LC_ALL: 'C',
		TMPDIR: dir,
		FSS4_JQ_BIN: process.env.FSS4_JQ_BIN || which('jq'),
		FSS4_SHA256SUM_BIN: appletShaBin || process.env.FSS4_SHA256SUM_BIN || which('sha256sum'),
		FSS4_MOCK_STORE_FILE: storePath,
		FSS4_TXN_DIR: path.join(dir, 'txn'),
		FSS4_LOCK_FILE: path.join(dir, 'lock', 'fss4.writer'),
		FSS4_OPERATOR_FILE: opPath,
		FSS4_UPLOAD_DIR: path.join(dir, 'up'),
		FSS4_PREVIEW_NOW_EPOCH: String(T0),
		FSS4_TEST_MODE: '1',
		FSS4_LEGACY_LOCK_FILES: ''
	}, opts.extraEnv || {});
	if (opts.grantScope) env.FSS4_GRANT_FILE = grantPath;
	return {dir, storePath, env, calls: []};
}

function runShellMethod(sb, method, rawJson, extraEnv) {
	const prefix = USE_BB ? [BB, 'ash'] : ['sh'];
	const env = extraEnv ? Object.assign({}, sb.env, extraEnv) : sb.env;
	const proc = spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, method], {
		input: rawJson, encoding: 'utf8', env, timeout: 60000
	});
	assert.equal(proc.status, 0, `shell ${method} rc=${proc.status} stderr=${proc.stderr} stdout=${proc.stdout}`);
	assert.equal(proc.stderr, '', `unexpected stderr on ${method}: ${proc.stderr}`);
	return proc.stdout;
}

function makeLiveAdapter(sb, extraEnvFn) {
	return Backup.createBackupAdapter({
		transport: 'ws',
		capabilities: {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true},
		send: (rawJson, meta) => {
			sb.calls.push({method: meta.method});
			const extra = typeof extraEnvFn === 'function' ? extraEnvFn(meta) : null;
			return runShellMethod(sb, meta.method, rawJson, extra);
		}
	});
}

let passed = 0;
function test(name, fn) {
	fn();
	passed += 1;
	console.log('PASS:', name);
}

/* 1. Pure ES5, Zero innerHTML/Web Storage/dummy_script, LF-only, 6-Item 3.6.10 Catalog */
test('1. Pure ES5 hygiene, LF-only, zero innerHTML/storage, 6-item 3.6.10 parity', () => {
	assert.equal(UI_SRC.includes('\r\n'), false, 'fss4-backup-ui.js must use LF line endings');
	const stripped = UI_SRC
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
	for (const re of [
		/\blet\s+[A-Za-z_$]/,
		/\bconst\s+[A-Za-z_$]/,
		/=>/,
		/`/,
		/\bObject\.assign\b/,
		/\bArray\.from\b/,
		/\.startsWith\s*\(/,
		/\.endsWith\s*\(/,
		/\.includes\s*\(/,
		/\.find\s*\(/,
		/\.findIndex\s*\(/,
		/\bnew\s+Set\b/,
		/\bnew\s+Map\b/,
		/\bclass\s+[A-Za-z_$]/,
		/\.innerHTML\b/,
		/\.outerHTML\b/,
		/insertAdjacentHTML/,
		/document\.write\b/,
		/\blocalStorage\b/,
		/\bsessionStorage\b/,
		/dummy_script/
	]) {
		assert.equal(re.test(stripped), false, 'forbidden ES6/unsafe pattern in fss4-backup-ui.js: ' + re);
	}
	assert.equal(BackupUi.LEGACY_CONTROLS_6.length, 6);
	const ids = BackupUi.LEGACY_CONTROLS_6.map(x => x.id);
	for (const reqId of ['ss_file', 'download_route_file(1)', 'download_route_file(12)', 'remove_SS_node', 'download_route_file(2)', 'upload_ss_backup']) {
		assert.ok(ids.includes(reqId), 'missing 3.6.10 parity item: ' + reqId);
	}
	for (const sample of ['', 'abc', 'fancyss-4.0-中文-测试-🚀']) {
		assert.equal(BackupUi.sha256Hex(sample), crypto.createHash('sha256').update(sample, 'utf8').digest('hex'));
	}
});

/* 2. Complete Redaction Regression (Standards #1, #2, #3): j1:<b64>, Base64, ss_subprof_*, INLINE_SECRET_RE, parseBackupContent */
test('2. Complete redaction: j1:<b64>, B64, ss_subprof_*, INLINE_SECRET_RE, redacted parseBackupContent & safe returnHash', () => {
	const multiLineB64 = b64('server=1.1.1.1\npassword=' + SECRET_DNSMASQ + '\n').replace(/(.{12})/g, '$1\n');
	const nestedJ1B64 = 'j1:' + b64(JSON.stringify({
		wrapped: b64(JSON.stringify({api_key: SECRET_API_KEY, note: 'token=' + SECRET_J1})),
		multi: multiLineB64
	}));
	const rawKv = {
		ss_basic_mode: '7',
		ss_subprof_ids: 'subA,subB',
		ss_subprof_subA: b64(JSON.stringify({id: 'subA', url: SECRET_URL, token: SECRET_BEARER})),
		ss_basic_smrt_chn_dns: 'j1:' + b64(JSON.stringify({upstream: 'https://dns.invalid/q?token=' + SECRET_J1, api_key: SECRET_API_KEY})),
		ss_dnsmasq: b64('server=/example.com/1.1.1.1\n# password=' + SECRET_DNSMASQ + '\n'),
		ss_basic_custom_multiline: multiLineB64,
		ss_basic_custom_nested: nestedJ1B64,
		sslinks_login_result: JSON.stringify({ok: true, cookie: SECRET_BEARER, token: SECRET_API_KEY}),
		ssconf_basic_password_1: b64(SECRET_PW),
		ssconf_basic_naive_pass_1: b64(SECRET_UPLOAD_ONLY),
		ssconf_basic_xray_json_1: b64(JSON.stringify({outbounds: [{settings: {password: SECRET_PW, privateKey: SECRET_PRIV_KEY}}]})),
		ss_basic_note: 'echoed ' + SECRET_PW + ' and ' + SECRET_J1 + ' and ' + SECRET_BEARER,
		ss_basic_raw_json_cfg: JSON.stringify({naive_user: SECRET_NAIVE_USER, preSharedKey: SECRET_PSK, psk: SECRET_PSK})
	};
	const collected = BackupUi.collectSecretsFromKv(rawKv);
	assert.ok(collected.includes(SECRET_PW), 'Schema 1 B64 password decoded into secrets');
	assert.ok(collected.includes(SECRET_UPLOAD_ONLY), 'Schema 1 B64 naive_pass decoded into secrets');
	assert.ok(collected.includes(SECRET_BEARER), 'ss_subprof_* B64 JSON token decoded into secrets');
	assert.ok(collected.includes(SECRET_API_KEY), 'j1:<b64> api_key decoded into secrets');
	assert.ok(collected.includes(SECRET_DNSMASQ), 'multi-line B64 password decoded into secrets');

	const san = BackupUi.getSanitizedKv(rawKv);
	assert.equal(san.ss_subprof_ids, 'subA,subB', 'ss_subprof_ids must be preserved');
	assert.equal(san.ss_subprof_subA, '[redacted]');
	assert.equal(san.sslinks_login_result, '[redacted]', 'sslinks_login_result must be treated as sensitive');
	assert.equal(san.ssconf_basic_password_1, '[redacted]');
	assert.equal(san.ssconf_basic_naive_pass_1, '[redacted]');
	assert.equal(san.ssconf_basic_xray_json_1, '[redacted]');
	assertNoSecrets(san, 'getSanitizedKv(j1/B64/multiline/nested/subprof/json)');
	assertNoSecrets(BackupUi.redactTree({a: multiLineB64, b: nestedJ1B64}), 'redactTree(multiline/nested)');

	/* Standards #2: INLINE_SECRET_RE in both key=val / key: val and JSON "key": "val" forms */
	const inlineSamples = [
		`naive_user=${SECRET_NAIVE_USER} rss_protocol_param=${SECRET_RSS_PARAM}`,
		`pre_shared_key=${SECRET_PSK} preSharedKey=${SECRET_PSK} pre-shared-key=${SECRET_PSK} psk=${SECRET_PSK}`,
		`privateKey=${SECRET_PRIV_KEY} private_key=${SECRET_PRIV_KEY} apiKey=${SECRET_API_KEY} api_key=${SECRET_API_KEY}`,
		`Authorization: Bearer ${SECRET_BEARER}`,
		JSON.stringify({
			Authorization: 'Bearer ' + SECRET_BEARER,
			naive_user: SECRET_NAIVE_USER,
			rss_protocol_param: SECRET_RSS_PARAM,
			pre_shared_key: SECRET_PSK,
			preSharedKey: SECRET_PSK,
			'pre-shared-key': SECRET_PSK,
			psk: SECRET_PSK,
			privateKey: SECRET_PRIV_KEY,
			private_key: SECRET_PRIV_KEY,
			apiKey: SECRET_API_KEY,
			api_key: SECRET_API_KEY,
			password: SECRET_PW
		})
	];
	for (const sample of inlineSamples) {
		const red = BackupUi.redactText(sample);
		assertNoSecrets(red, 'redactText inline/JSON sample');
	}

	/* Standards #3 + Round 2: public parseBackupContent must NEVER return plaintext or B64/j1 nested secrets in node fields */
	const docWithNested = JSON.parse(BackupUi.serializeNativeJsonExport(makeFull3610Kv(2)));
	docWithNested.nodes[0].extra_cfg = nestedJ1B64;
	docWithNested.nodes[0].custom_blob = multiLineB64;
	const parsedPub = BackupUi.parseBackupContent(JSON.stringify(docWithNested));
	assert.equal(parsedPub.ok, true);
	assertNoSecrets(parsedPub, 'public parseBackupContent(with nested B64/j1 node fields)');

	/* Round 2 Standards #1: unapplied #82 drafts carrying j1:<b64> or Base64 ss_dnsmasq must NEVER leak into VM or preview! */
	const draftSecCenter = BackupUi.createBackupCenter({
		kv: makeFull3610Kv(2),
		unappliedDrafts: [
			{field: 'ss_basic_smrt_chn_dns', label: 'SmartDNS', after: rawKv.ss_basic_smrt_chn_dns, before: ''},
			{field: 'ss_dnsmasq', label: 'Dnsmasq', after: rawKv.ss_dnsmasq, before: ''},
			{field: 'ss_basic_custom_multiline', label: 'Multi', after: multiLineB64, before: ''}
		]
	});
	const stSec = draftSecCenter.stageUpload({name: 'ok.json', content: BackupUi.serializeNativeJsonExport(makeFull3610Kv(2))});
	assert.equal(stSec.ok, true);
	const pvSecBlocked = draftSecCenter.buildRestorePreview({grantId: SECRET_GRANT});
	assert.equal(pvSecBlocked.code, 'UNAPPLIED_DRAFT_CONFLICT');
	assertNoSecrets(pvSecBlocked, 'buildRestorePreview unappliedDraftDiff(j1/B64/multiline)');
	assertNoSecrets(draftSecCenter.getViewModel(), 'getViewModel unappliedDrafts(j1/B64/multiline)');

	/* Standards #3: resolveUnappliedDraftConflict('return') sanitizes returnHash to valid Fss4Nav hash only */
	const hostileCenter = BackupUi.createBackupCenter({
		kv: makeFull3610Kv(2),
		returnOrigin: 'evil?token=' + SECRET_BEARER
	});
	const rSafe = hostileCenter.resolveUnappliedDraftConflict('return');
	assert.equal(rSafe.returnHash, '#home');
	assertNoSecrets(rSafe, 'safe returnHash');
});

/* 3. Export & Package: Default S106-04 NO_SNAPSHOT Guard, All Lossy Detections, Legacy Serializer Parity (Spec #4 & #8) */
test('3. Export & package: default S106-04 NO_SNAPSHOT, lossy detection, legacy serializer parity & saved-only task', () => {
	const draftSess = Drafts.createDraftSession({
		savedRevision: 12,
		loadedRevision: 12,
		savedKv: {ss_basic_dns_plan: '1', ss_basic_password: SECRET_PW},
		loadedKv: {ss_basic_dns_plan: '1'}
	});
	draftSess.setFieldDraft('ss_basic_dns_plan', '2');
	assert.equal(draftSess.hasUnsaved(), true);
	assert.equal(draftSess.getDraftCount(), 1);

	const savedKv = makeFull3610Kv(2);
	savedKv.ss_basic_shunt_default_dialer_node = 'NONE';
	savedKv.ss_basic_shunt_rules = JSON.stringify([
		{id: 'r_follow', enabled: true, binding: 'follow', target_node_id: 'follow', ipv6_mode: 'inherit'},
		{id: 'r_direct', enabled: true, target_node_id: 'direct', ipv6_mode: 'inherit'}
	]);

	const center = BackupUi.createBackupCenter({
		edition: 'full',
		schema: 2,
		kv: savedKv,
		savedRevision: 12,
		loadedRevision: 12,
		draftSession: draftSess,
		recoveryPoint: {verified: false, snapshotId: null},
		secrets: ALL_SECRETS
	});

	const cards = center.getExportCards();
	assert.equal(cards.length, 3);
	const pkgCard = cards.find(c => c.kind === 'package');
	assert.equal(pkgCard.restorableAsConfig, false, 'plugin package MUST NEVER be marked restorableAsConfig');
	assert.equal(pkgCard.containsSecrets, false);
	assert.equal(pkgCard.actionAnchor, 'download_route_file(2)');
	assert.ok(pkgCard.warning.includes('不可用于配置恢复'));

	/* Spec #4: Default S106-04 NO_SNAPSHOT WITHOUT passing requireSnapshot:true! */
	const legCard = cards.find(c => c.kind === 'legacy');
	assert.equal(legCard.exportAllowed, false);
	assert.equal(legCard.blockCode, 'NO_SNAPSHOT');
	for (const loss of ['explicitFollow', 'specialTargetBinding', 'identityMetadata', 'customNodeOrder']) {
		assert.ok(legCard.losses.includes(loss), 'missing detected legacy loss: ' + loss);
	}
	const s10604Default = center.runExport('legacy');
	assert.equal(s10604Default.ok, false);
	assert.equal(s10604Default.code, 'NO_SNAPSHOT');
	assert.equal(s10604Default.export, false);
	assert.equal(s10604Default.writes, 0);

	/* With verified snapshot, legacy export is allowed */
	center.setRecoveryPoint({verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536});
	const legOk = center.runExport('legacy');
	assert.equal(legOk.ok, true);
	assert.equal(legOk.writes, 0);

	/* JSON & package exports remain independent and never commit unapplied drafts */
	const jsonRes = center.runExport('json');
	assert.equal(jsonRes.ok, true);
	assert.equal(jsonRes.onlySavedRevision, true);
	assert.equal(jsonRes.otherDraftsCommitted, false);
	assert.equal(jsonRes.writes, 0);
	assert.equal(draftSess.getDraftCount(), 1, 'export must NOT commit or clear other unapplied drafts');

	const pkgRes = center.runExport('package');
	assert.equal(pkgRes.ok, true);
	assert.equal(pkgRes.restorableAsConfig, false);
	assert.equal(pkgRes.writes, 0);

	/* Spec #8 + Round 2 Spec #3: serializeLegacyShExport parity (Schema 2 base64-encodes; Schema 1 MUST NOT double-encode!) */
	const legSh = BackupUi.serializeLegacyShExport(makeFull3610Kv(2));
	assert.equal(legSh.includes('_identity'), false, 'legacy .sh must strip internal _identity');
	assert.equal(legSh.includes('_addr_family'), false, 'legacy .sh must strip internal _addr_family');
	assert.equal(legSh.includes('_profile_id'), false, 'legacy .sh must strip internal _profile_id');
	assert.ok(legSh.includes("ssconf_basic_password_2='" + b64(SECRET_PW) + "'"), 'Schema 2 legacy .sh must base64-encode password field');

	const s1Kv = {
		ss_basic_mode: '2',
		ss_basic_dns_plan: '1',
		ssconf_basic_node: '1',
		ssconf_basic_type_1: '0',
		ssconf_basic_server_1: 's1.invalid',
		ssconf_basic_port_1: '443',
		ssconf_basic_password_1: b64(SECRET_PW),
		ssconf_basic_xray_json_1: b64('{"tag":"s1"}')
	};
	const s1LegSh = BackupUi.serializeLegacyShExport(s1Kv);
	assert.ok(s1LegSh.includes("ssconf_basic_password_1='" + b64(SECRET_PW) + "'"), 'Schema 1 legacy .sh must NOT double-Base64 password');
	assert.equal(s1LegSh.includes(b64(b64(SECRET_PW))), false, 'Schema 1 password must never be double-encoded');
	assert.ok(s1LegSh.includes("ssconf_basic_xray_json_1='" + b64('{"tag":"s1"}') + "'"), 'Schema 1 legacy .sh must NOT double-Base64 xray_json');
	const s1Roundtrip = BackupUi.inspectBackupPreflight(s1LegSh, {currentKv: s1Kv, pkgType: 'full', storeSchema: 1});
	assert.equal(s1Roundtrip.ok, true);
	assert.equal(s1Roundtrip.allowed, true);

	/* Round 2 Spec #4: Uppercase S106-04 tokens ('FOLLOW'/'DIRECT'/'REJECT'/'NONE') trigger lossy detection & default NO_SNAPSHOT! */
	const upperLossKv = {
		ss_basic_mode: '7',
		ss_basic_dns_plan: '1',
		ss_basic_shunt_default_node: 'DIRECT',
		ss_basic_proxy_ipv6_node: 'FOLLOW',
		ss_basic_block_webrtc_node: 'REJECT',
		ssconf_basic_node: '1',
		ssconf_basic_type_1: '4',
		ssconf_basic_server_1: 'u1.invalid'
	};
	const upperPrev = BackupUi.buildExportPreview('legacy', {
		savedKv: upperLossKv,
		schema: 1,
		recoveryPoint: {verified: false}
	});
	assert.equal(upperPrev.ok, false);
	assert.equal(upperPrev.exportAllowed, false, 'uppercase FOLLOW/DIRECT/REJECT without snapshot must trigger NO_SNAPSHOT');
	assert.equal(upperPrev.code, 'NO_SNAPSHOT');
	assert.ok(upperPrev.losses.includes('explicitFollow'), 'uppercase FOLLOW must detect explicitFollow');
	assert.ok(upperPrev.losses.includes('specialTargetBinding'), 'uppercase DIRECT/REJECT must detect specialTargetBinding');
	assertNoSecrets(center.getViewModel(), 'export ViewModel');
});

/* 4. Content-Only Format Detection, Malicious/Truncated/Package Rejection, S106-12 & S107-18 */
test('4. Content-only parsing, plugin archive/truncated/injection rejection (S106-12, S107-18)', () => {
	const kv = makeFull3610Kv(2);
	const jsonRaw = BackupUi.serializeNativeJsonExport(kv, {timestamp: '2026-12-27T00:00:00Z'});
	const shRaw = BackupUi.serializeLegacyShExport(kv);

	const pfJson = BackupUi.inspectBackupPreflight(jsonRaw, {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.equal(pfJson.ok, true);
	assert.equal(pfJson.format, 'json');
	assert.equal(pfJson.writes, 0);
	const pfSh = BackupUi.inspectBackupPreflight(shRaw, {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.equal(pfSh.ok, true);
	assert.equal(pfSh.format, 'legacy');
	assert.equal(pfSh.writes, 0);
	/* Legacy .sh stripped _identity -> IDENTITY_MISSING warning (real loss!) */
	assert.ok(pfSh.issues.some(i => i.code === 'IDENTITY_MISSING'));
	assert.equal(pfSh.state, 'needs_review');
	assert.equal(pfSh.allowed, true);

	assert.equal(Backup.validatePreflightDataOut(BackupUi.toStrictPreflightData(pfJson)), true);
	assert.equal(Backup.validatePreflightDataOut(BackupUi.toStrictPreflightData(pfSh)), true);

	const pfPkgBin = BackupUi.inspectBackupPreflight([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef], {currentKv: kv});
	assert.equal(pfPkgBin.ok, false);
	assert.equal(pfPkgBin.code, 'PLUGIN_PACKAGE_NOT_CONFIG');
	assert.equal(pfPkgBin.shellCode, 'INVALID_INPUT');
	assert.equal(pfPkgBin.writes, 0);

	const pfPkgJson = BackupUi.inspectBackupPreflight(JSON.stringify({format: 'fancyss-package', schema_version: 2}), {currentKv: kv});
	assert.equal(pfPkgJson.ok, false);
	assert.equal(pfPkgJson.code, 'PLUGIN_PACKAGE_NOT_CONFIG');

	for (const bad of [
		jsonRaw.slice(0, 60),
		'{"format":"fancyss-backup","format":"fancyss-backup","schema_version":2,"global":{},"nodes":[],"node_order":[]}',
		'dbus set ss_basic_mode=7\nrm -rf /tmp/x\n',
		'dbus set ss_basic_mode=\'7\'; touch /tmp/pwn\n',
		'dbus set ss_basic_mode="$(id)"\n',
		'dbus set PATH=/bin/sh\n',
		'dbus set ss_basic_password="' + SECRET_UPLOAD_ONLY + '"\n{broken',
		'# comments only\n\n'
	]) {
		const res = BackupUi.inspectBackupPreflight(bad, {currentKv: kv, secrets: ALL_SECRETS});
		assert.equal(res.ok, false);
		assert.equal(res.state, 'invalid');
		assert.equal(res.writes, 0);
		assert.equal(res.clears, 0);
		assertNoSecrets(res, 'rejected bad payload');
	}

	/* S106-12: corrupt base64, duplicate node_order, missing node */
	const dupOrderDoc = JSON.parse(jsonRaw);
	dupOrderDoc.node_order = ['41', '41', '2', '8'];
	assert.equal(BackupUi.inspectBackupPreflight(JSON.stringify(dupOrderDoc), {currentKv: kv}).state, 'invalid');
	const missingNodeDoc = JSON.parse(jsonRaw);
	missingNodeDoc.nodes = missingNodeDoc.nodes.slice(0, 2);
	assert.equal(BackupUi.inspectBackupPreflight(JSON.stringify(missingNodeDoc), {currentKv: kv}).state, 'invalid');
	const badB64Doc = JSON.parse(jsonRaw);
	badB64Doc.nodes[0]._raw_b64 = '!!!NOT_BASE64!!!';
	const pfBadB64 = BackupUi.inspectBackupPreflight(JSON.stringify(badB64Doc), {currentKv: kv});
	assert.equal(pfBadB64.state, 'invalid');
	assert.equal(pfBadB64.autoRepair, false);
	assert.equal(pfBadB64.writes, 0);
});

/* 5. Strict 3.6.10 ACL Classification (Spec #5), Pure-AAAA, 2/8/41, Honest #81/#89/#106 (Spec #6), S106-02 & S106-03 */
test('5. Strict 3.6.10 ACL (fss4-acl.js parity), AAAA, 2/8/41, honest loadedKnown=false & S106-02/S106-03', () => {
	const kv = makeFull3610Kv(2);
	const jsonRaw = BackupUi.serializeNativeJsonExport(kv);
	const shRaw = BackupUi.serializeLegacyShExport(kv);

	const pfJson = BackupUi.inspectBackupPreflight(jsonRaw, {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.equal(pfJson.ok, true);
	assert.equal(pfJson.allowed, true);
	assert.deepEqual(pfJson.summary.order, ['41', '2', '8']);
	assert.equal(pfJson.diff.nodes.reorder2841Audited, true);
	assert.deepEqual(pfJson.diff.nodes.pureAaaaNodes, ['41']);
	assert.deepEqual(pfJson.diff.acl.emptyIpMacOnlyRows, ['1']);
	assert.deepEqual(pfJson.diff.acl.sameMacDualIpOnlyRows, ['2', '3']);
	assert.deepEqual(pfJson.diff.acl.singleIpComboRows, ['4', '5']);
	assert.deepEqual(pfJson.diff.acl.invalidRows, []);
	assert.equal(pfJson.summary.acl.emptyMatchCount, 1);
	assert.equal(pfJson.diff.preferences.hiddenFromNormalSettings, true);
	assert.equal(pfJson.diff.preferences.autoEnabledOnBackfill, false);
	assert.equal(pfJson.diff.preferences.flagsAfter, '00000');
	assert.equal(pfJson.diff.planMode.autoStart, false);
	/* Spec #6 + Round 2 Spec #2: NEVER fabricate loadedKnown=true; valid Schema 2 backup MUST have healthy roleMigrationCheck (NO CORRUPT_BASE64!) */
	assert.equal(pfJson.referenceCheck.available, true);
	assert.equal(pfJson.referenceCheck.loadedKnown, false, 'must NOT fabricate loadedKnown=true without verified loadedEvidence');
	assert.equal(pfJson.roleMigrationCheck.available, true);
	assert.equal(pfJson.roleMigrationCheck.roleModelIssueCodes.includes('CORRUPT_BASE64'), false,
		'valid Schema 2 backup passed to Fss4Roles must be Base64-encoded (NO false CORRUPT_BASE64)');
	assert.notEqual(pfJson.roleMigrationCheck.state, 'invalid', 'valid Schema 2 roleModel must not be invalid');
	assertNoSecrets(pfJson, '3.6.10 JSON preflight');

	/* Round 2 Spec #1a: Valid legacy .sh backup with fixed front (no _identity) passes preflight cleanly (NO false FRONT_DANGLING!) */
	const fixedFrontKv = makeFull3610Kv(2);
	fixedFrontKv.ss_basic_shunt_default_dialer_node = '2';
	fixedFrontKv.ss_basic_shunt_rules = JSON.stringify([
		{id: 'r_video', enabled: true, target_node_id: '8', dialer_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41'}
	]);
	const fixedFrontSh = BackupUi.serializeLegacyShExport(fixedFrontKv);
	const pfFixedFrontSh = BackupUi.inspectBackupPreflight(fixedFrontSh, {currentKv: fixedFrontKv, pkgType: 'full', storeSchema: 2});
	assert.equal(pfFixedFrontSh.ok, true);
	assert.equal(pfFixedFrontSh.allowed, true, 'valid legacy .sh with fixed front must NOT be blocked: ' + JSON.stringify(pfFixedFrontSh.issues));
	assert.equal(pfFixedFrontSh.issues.some(i => i.code === 'FRONT_DANGLING'), false, 'must NOT falsely emit FRONT_DANGLING on valid legacy fixed front');

	/* Round 2 Spec #1b: Shunt rule referencing shunt-incapable node (SSR type 1) caught via 'service' role -> CAPABILITY_LOSS! */
	const badCapDoc = JSON.parse(jsonRaw);
	badCapDoc.nodes.push(makeNode(55, 1));
	badCapDoc.node_order.push('55');
	badCapDoc.global.ss_basic_shunt_rules = JSON.stringify([
		{id: 'r_ssr', enabled: true, target_node_id: '55', ipv6_mode: 'inherit'}
	]);
	const pfBadCap = BackupUi.inspectBackupPreflight(JSON.stringify(badCapDoc), {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.equal(pfBadCap.allowed, false, 'shunt rule targeting shunt-incapable SSR node must block via CAPABILITY_LOSS');
	assert.ok(pfBadCap.issues.some(i => i.code === 'CAPABILITY_LOSS'), 'expected CAPABILITY_LOSS from Fss4Refs service role');

	/* Spec #5 negative ACL checks aligned with fss4-acl.js:336,343,407:
	 * (a) match='' (auto) + empty IP -> INVALID (ACL_INVALID/missing_ip), NOT emptyIpMacOnly!
	 * (b) match='ip_mac' + CIDR -> INVALID (HOST_REQUIRED/cidr_not_allowed), NOT singleIpCombo! */
	const badAclDoc = JSON.parse(jsonRaw);
	badAclDoc.acl = {
		ss_acl_ip_1: '', ss_acl_mac_1: '02:00:00:00:00:01', ss_acl_match_1: '', ss_acl_mode_1: '7',
		ss_acl_ip_2: '192.0.2.0/24', ss_acl_mac_2: '02:00:00:00:00:02', ss_acl_match_2: 'ip_mac', ss_acl_mode_2: '7'
	};
	const pfBadAcl = BackupUi.inspectBackupPreflight(JSON.stringify(badAclDoc), {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.deepEqual(pfBadAcl.diff.acl.emptyIpMacOnlyRows, [], 'match="" + empty IP must NOT be valid emptyIpMacOnly');
	assert.deepEqual(pfBadAcl.diff.acl.singleIpComboRows, [], 'match="ip_mac" + CIDR must NOT be valid singleIpCombo');
	assert.equal(pfBadAcl.diff.acl.invalidRows.length, 2);
	assert.equal(pfBadAcl.diff.acl.invalidRows[0].code, 'ACL_INVALID');
	assert.equal(pfBadAcl.diff.acl.invalidRows[0].detail, 'missing_ip');
	assert.equal(pfBadAcl.diff.acl.invalidRows[1].code, 'HOST_REQUIRED');
	assert.equal(pfBadAcl.diff.acl.invalidRows[1].detail, 'cidr_not_allowed');

	/* Legacy SH preflight preserves ACL + pure-AAAA IPv6 literal detection while surfacing order loss */
	const pfSh = BackupUi.inspectBackupPreflight(shRaw, {currentKv: kv, pkgType: 'full', storeSchema: 2});
	assert.deepEqual(pfSh.summary.order, ['2', '8', '41']);
	assert.deepEqual(pfSh.diff.nodes.legacySourceOrder, ['41', '2', '8']);
	assert.equal(pfSh.diff.nodes.legacyLineOrderDiffers, true);
	assert.deepEqual(pfSh.diff.acl.emptyIpMacOnlyRows, ['1']);
	assert.deepEqual(pfSh.diff.acl.sameMacDualIpOnlyRows, ['2', '3']);
	assert.deepEqual(pfSh.diff.acl.singleIpComboRows, ['4', '5']);
	assert.deepEqual(pfSh.diff.nodes.pureAaaaNodes, ['41']);

	/* S106-02 & S106-03 */
	const kv369 = {
		ss_basic_mode: '3',
		ss_basic_dns_plan: '1',
		ss_acl_ip_1: '192.0.2.10',
		ss_acl_mac_1: '02:00:00:00:00:10',
		ss_acl_mode_1: '2',
		ssconf_basic_node: '2',
		ssconf_basic_type_2: '4', ssconf_basic_server_2: 's2.invalid',
		ssconf_basic_type_8: '3', ssconf_basic_server_8: 's8.invalid',
		ssconf_basic_type_41: '8', ssconf_basic_server_41: 's41.invalid'
	};
	const pf369 = BackupUi.inspectBackupPreflight(BackupUi.serializeLegacyShExport(kv369), {currentKv: kv369, pkgType: 'full', storeSchema: 1});
	assert.equal(pf369.summary.preferences.ipv4Only.present, false);
	assert.equal(pf369.summary.preferences.ipv4Only.effective, '0');
	assert.equal(pf369.diff.acl.after.rows[0].effectiveMatch, 'auto');
	assert.equal(pf369.diff.preferences.flagsAfter, '00000');
	assert.equal(pf369.businessWrites, 0);
	assert.deepEqual(pf369.summary.order, ['2', '8', '41']);
	assert.equal(pf369.summary.mode, '3');
	assert.equal(pf369.diff.planMode.autoStart, false);
});

/* 6. Conflicts: Identity Clash, Full-into-Lite Quarantine (S106-14), Return-to-Full (S106-15), Front Cycle & #81/#106 Blocking */
test('6. Identity clash, Full-into-Lite (S106-14), Return-to-Full MERGE_CONFLICT (S106-15) & #81/#106 blocking', () => {
	const baseKv = makeFull3610Kv(2);
	const baseDoc = JSON.parse(BackupUi.serializeNativeJsonExport(baseKv));

	/* S106-14: inactive Full-only types 6, 7, 9 into Lite */
	const liteDoc = structuredClone(baseDoc);
	liteDoc.nodes.push(makeNode(60, 6), makeNode(70, 7), makeNode(90, 9));
	liteDoc.node_order.push('60', '70', '90');
	const pfLiteQ = BackupUi.inspectBackupPreflight(JSON.stringify(liteDoc), {currentKv: baseKv, pkgType: 'lite', storeSchema: 2});
	assert.equal(pfLiteQ.allowed, true);
	assert.equal(pfLiteQ.state, 'needs_review');
	assert.deepEqual(pfLiteQ.quarantinedNodeIds, ['60', '70', '90']);
	assert.ok(pfLiteQ.losses.includes('liteCapabilityIsolation'));
	assert.equal(pfLiteQ.diff.planMode.enableAfter, '0');
	assert.equal(pfLiteQ.roleMigrationCheck.editionSummary.quarantineCount, 3, 'real Fss4Roles editionSummary.quarantine must report 3 quarantined nodes');
	assert.equal(pfLiteQ.roleMigrationCheck.editionSummary.activeUnsupportedCount, 0);

	/* Full-only active ref into Lite -> blocked via real Fss4Roles editionSummary.activeUnsupported, zero silent fallback! */
	const liteActDoc = structuredClone(liteDoc);
	liteActDoc.node_current = '90';
	const pfLiteBlock = BackupUi.inspectBackupPreflight(JSON.stringify(liteActDoc), {currentKv: baseKv, pkgType: 'lite', storeSchema: 2});
	assert.equal(pfLiteBlock.allowed, false);
	assert.equal(pfLiteBlock.silentFallback, false);
	assert.ok(pfLiteBlock.issues.some(i => i.code === 'FULL_ONLY_ACTIVE_REF'));
	assert.ok(pfLiteBlock.roleMigrationCheck.editionSummary.activeUnsupportedCount >= 1, 'real Fss4Roles editionSummary.activeUnsupported must report blocked active node');
	assert.ok(pfLiteBlock.repairTargets.some(r => r.targetHash === '#nodes'));

	/* S106-15: Return to Full with local occupant B:u41 on hidden A:u41 locator 41 */
	const occDoc = structuredClone(baseDoc);
	occDoc.nodes.find(n => n._id === '41')._identity = 'B:u41';
	const pfMerge = BackupUi.inspectBackupPreflight(JSON.stringify(occDoc), {
		currentKv: baseKv, pkgType: 'full', storeSchema: 2,
		hiddenQuarantined: [{locator: 41, identity: 'A:u41'}]
	});
	assert.equal(pfMerge.allowed, false);
	assert.equal(pfMerge.writes, 0);
	assert.ok(pfMerge.issues.some(i => i.code === 'MERGE_CONFLICT'));

	/* Same-locator different identity via uidMap + front cycle -> blocked with exact repair links */
	const cycDoc = structuredClone(baseDoc);
	cycDoc.nodes.find(n => n._id === '2')._dialer_proxy = '8';
	cycDoc.nodes.find(n => n._id === '8')._dialer_proxy = '2';
	const pfCyc = BackupUi.inspectBackupPreflight(JSON.stringify(cycDoc), {
		currentKv: baseKv, pkgType: 'full', storeSchema: 2,
		uidMap: [{locator: 2, identity: 'OTHER:u2'}]
	});
	assert.equal(pfCyc.allowed, false);
	assert.ok(pfCyc.issues.some(i => i.code === 'FRONT_CHAIN_CYCLE'));
	assert.ok(pfCyc.issues.some(i => i.code === 'IDENTITY_CONFLICT'));
	assert.ok(pfCyc.repairTargets.some(r => r.targetHash === '#config'));
});

/* 7. Dual-Upload (S107-19), Unapplied-Draft Gating & Diff (Spec #1), Real Comparison Draft (Spec #3), Lossy Confirm Gate (Spec #7) */
test('7. Dual-upload (S107-19), unapplied-draft gate & diff, comparison draft on incoming candidateKv & lossy gate', () => {
	const kv = makeFull3610Kv(2);
	kv.ss_basic_dns_plan = '1';
	kv.ss_basic_password = SECRET_PW;
	const doc1 = JSON.parse(BackupUi.serializeNativeJsonExport(kv));
	doc1.global.ss_basic_dns_plan = '2';
	const raw1 = JSON.stringify(doc1);
	const doc2 = structuredClone(doc1);
	doc2.global.ss_basic_dns_plan = '1';
	doc2.nodes[0].password = SECRET_UPLOAD_ONLY;
	const raw2 = JSON.stringify(doc2);

	const draftSess = Drafts.createDraftSession({
		savedRevision: 12, loadedRevision: 12,
		savedKv: {ss_basic_dns_plan: '1', ss_basic_password: SECRET_PW},
		loadedKv: {ss_basic_dns_plan: '1'}
	});
	draftSess.setFieldDraft('ss_basic_dns_plan', '2');

	const center = BackupUi.createBackupCenter({
		edition: 'full',
		schema: 2,
		kv,
		savedRevision: 12,
		loadedRevision: 12,
		draftSession: draftSess,
		recoveryPoint: {verified: true, snapshotId: 'R12', preimageDigest: 'a'.repeat(64), savedRevision: 12, freeBytes: 8388608, requiredBudgetBytes: 65536},
		oldProgram: {oldBinaryRecoverable: true, oldDependencies: true},
		secrets: ALL_SECRETS
	});

	/* Upload F1 & concurrent F2 (select:false -> F1 stays active) */
	const st1 = center.stageUpload({name: 'f1.json', content: raw1});
	assert.equal(st1.ok, true);
	const st2 = center.stageUpload({name: 'f2.json', content: raw2}, {select: false});
	assert.equal(st2.selected, false);
	assert.equal(center.getViewModel().upload.activeFileDigest, st1.fileDigest);

	/* Spec #1: Unapplied draft MUST block buildRestorePreview until explicitly resolved! */
	const blockedDraft = center.buildRestorePreview({grantId: SECRET_GRANT});
	assert.equal(blockedDraft.ok, false);
	assert.equal(blockedDraft.code, 'UNAPPLIED_DRAFT_CONFLICT');
	assert.ok(Array.isArray(blockedDraft.unappliedDraftDiff) && blockedDraft.unappliedDraftDiff.length === 1);
	assert.equal(blockedDraft.unappliedDraftDiff[0].field, 'ss_basic_dns_plan');
	assert.equal(blockedDraft.writes, 0);

	/* Spec #3: Establish restore draft passes sanitized incoming candidateKv (NOT savedKv against itself!) */
	const rEst = center.resolveUnappliedDraftConflict('establish_restore_draft');
	assert.equal(rEst.ok, true);
	assert.equal(rEst.clearFirst, false);
	const cmpDraft = draftSess.getComparisonDraft();
	assert.ok(cmpDraft && cmpDraft.count > 0, 'comparison draft must diff incoming backup candidateKv against savedKv');
	assert.ok(cmpDraft.items.some(it => it.field === 'ss_basic_dns_plan' && it.currentValue === '1' && it.modifiedValue === '2'),
		'comparison draft items must include real incoming backup dns_plan diff 1 -> 2');
	assert.ok(cmpDraft.intents.some(it => it.field === 'ss_basic_dns_plan' && it.before === '1' && it.after === '2'),
		'comparison draft intents must include real incoming backup dns_plan diff 1 -> 2');
	assert.equal(cmpDraft.items.some(it => it.field === 'ss_basic_password'), false,
		'unchanged sensitive key must NOT create false redaction diff');
	assertNoSecrets(cmpDraft, 'draftSession.getComparisonDraft()');

	/* Now preview succeeds & confirm rejects stale digest F2 */
	const pv1 = center.buildRestorePreview({grantId: SECRET_GRANT});
	assert.equal(pv1.ok, true);
	const badCf = center.confirmRestore({expectedFileDigest: st2.fileDigest});
	assert.equal(badCf.ok, false);
	assert.equal(badCf.code, 'DIGEST_MISMATCH');
	assert.equal(badCf.shellCode, 'INPUT_CHANGED');
	assert.equal(badCf.writes, 0);

	/* Spec #7: confirmRestore MUST NOT hardcode confirmLossy:true — revoking lossy confirmation blocks confirm! */
	const legRaw = BackupUi.serializeLegacyShExport(kv);
	const stLeg = center.stageUpload({name: 'lossy.sh', content: legRaw}, {replaceActive: true});
	assert.equal(stLeg.ok, true);
	assert.equal(center.resolveUnappliedDraftConflict('establish_restore_draft', {confirmLossy: true}).ok, true);
	center.acknowledgeLosses(true);
	assert.equal(center.buildRestorePreview({grantId: SECRET_GRANT}).ok, true);
	/* User revokes loss confirmation before confirm -> MUST block with LOSSY_CONFIRM_REQUIRED! */
	center.acknowledgeLosses(false);
	const revBlock = center.confirmRestore({expectedFileDigest: stLeg.fileDigest});
	assert.equal(revBlock.ok, false);
	assert.equal(revBlock.code, 'LOSSY_CONFIRM_REQUIRED');
	assert.equal(revBlock.writes, 0);

	/* Keep current cancels cleanly */
	assert.equal(center.resolveUnappliedDraftConflict('keep_current').cancelled, true);
});

/* 8. Clear Protection (Spec #7): Subscriptions Checking Rules/WebRTC/Local Dialers, Protected Guard & 2-Step Cancel */
test('8. Clear protection: subscriptions checks rules/WebRTC/local dialer, protected guard blocks clear, 2-step cancel', () => {
	const kv = makeFull3610Kv(2);
	const kvBefore = JSON.stringify(kv);

	/* Spec #7: Isolate each subscription blocker separately (active rule, active WebRTC, local _dialer_proxy) */
	const subOnlyRuleKv = {
		fss_data_schema: '2', fss_node_order: '2,8', fss_node_current: '2', fss_node_failover_backup: '',
		ss_basic_shunt_default_node: '2', ss_basic_proxy_ipv6_node: '2',
		ss_basic_block_webrtc: '0',
		ss_basic_shunt_rules: JSON.stringify([{id: 'r1', enabled: true, target_node_id: '8', ipv6_mode: 'inherit'}]),
		fss_node_2: JSON.stringify(makeNode(2, 4, {_source: 'local'})),
		fss_node_8: JSON.stringify(makeNode(8, 3, {_source: 'subscribe', _profile_id: 'subA'}))
	};
	const evSubRule = BackupUi.evaluateClearProtection('subscriptions', subOnlyRuleKv, {recoveryPoint: {verified: true}});
	assert.equal(evSubRule.allowed, false);
	assert.ok(evSubRule.blockers.some(b => b.code === 'DANGLING_RULE_REF'));

	const subOnlyRtcKv = structuredClone(subOnlyRuleKv);
	subOnlyRtcKv.ss_basic_shunt_rules = '[]';
	subOnlyRtcKv.ss_basic_block_webrtc = '1';
	subOnlyRtcKv.ss_basic_block_webrtc_action = 'proxy';
	subOnlyRtcKv.ss_basic_block_webrtc_node = '8';
	const evSubRtc = BackupUi.evaluateClearProtection('subscriptions', subOnlyRtcKv, {recoveryPoint: {verified: true}});
	assert.equal(evSubRtc.allowed, false);
	assert.ok(evSubRtc.blockers.some(b => b.code === 'DANGLING_NODE_REF' && b.path === 'ss_basic_block_webrtc_node'));

	const subOnlyDialerKv = structuredClone(subOnlyRuleKv);
	subOnlyDialerKv.ss_basic_shunt_rules = '[]';
	subOnlyDialerKv.fss_node_2 = JSON.stringify(makeNode(2, 4, {_source: 'local', _dialer_proxy: '8'}));
	const evSubDialer = BackupUi.evaluateClearProtection('subscriptions', subOnlyDialerKv, {recoveryPoint: {verified: true}});
	assert.equal(evSubDialer.allowed, false);
	assert.ok(evSubDialer.blockers.some(b => b.code === 'DANGLING_DIALER_REF'));

	/* Protected guard MUST block beginClearScope / confirmClearStep2 / buildClearPreview / confirmClear! */
	const center = BackupUi.createBackupCenter({
		edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12,
		recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
		secrets: ALL_SECRETS
	});
	/* Spec #2: Real post-restore reference recheck detects unresolved active ref -> escalates to protected! */
	const brokenKv = structuredClone(kv);
	brokenKv.ss_basic_shunt_default_node = '999';
	const rcEsc = center.applyReceipt({
		requestId: 'U_BROKEN_POST', state: 'loaded', savedRevision: 13, loadedRevision: 13,
		bootId: 'B1', wanEpoch: 4, runEpoch: 8, components: {config: 'verified'}, guardState: 'unchanged',
		rollback: 'not_required', nextAction: 'none', failure: null
	}, {scope: 'backup.restore', candidateKv: brokenKv});
	assert.equal(rcEsc.postRestoreRefCheck.ok, false);
	assert.ok(rcEsc.postRestoreRefCheck.unresolvedActiveRefs > 0);
	assert.equal(rcEsc.protectedGuard, true, 'unresolved post-restore ref must escalate to Fail-Closed protected');
	assert.equal(rcEsc.repairLink.targetHash, '#main');

	/* While protectedGuard is active, clear MUST be blocked! */
	const clearBlocked = center.beginClearScope('all');
	assert.equal(clearBlocked.ok, false);
	assert.equal(clearBlocked.code, 'PROTECTED_RECONCILE_REQUIRED');
	assert.equal(clearBlocked.clears, 0);

	/* Normal clear 2-step confirm -> cancel preserves config */
	const center2 = BackupUi.createBackupCenter({
		edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12,
		recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
		secrets: ALL_SECRETS
	});
	assert.equal(center2.beginClearScope('all').allowed, true);
	assert.equal(center2.confirmClearStep2({confirmed: true, ackScope: false}).code, 'CONFIRMATION_REQUIRED');
	assert.equal(center2.confirmClearStep2({confirmed: true, ackScope: true}).phase, 'draft_staged');
	const cancelled = center2.cancelClearDraft();
	assert.equal(cancelled.cancelled, true);
	assert.equal(cancelled.writes, 0);
	assert.equal(JSON.stringify(kv), kvBefore);
});

/* 9. Real Shell Parity (ss_fss4_txn.sh + ss_fss4_backup.sh): S106-10, S107-13, S107-17, S107-18, S107-19, S107-20 */
test('9. Real Shell ss_fss4_backup.sh parity: JSON/legacy restore, clear manifest readback, S106-10 & S107-13/17/18/19/20', () => {
	if (!IS_POSIX) {
		console.log('SKIP: real shell bridge tests require Linux/POSIX');
		return;
	}

	/* 9a. S107-17: Real JSON & Legacy restore end-to-end + real post-restore ref recheck (incl. valid fixed front on legacy!) */
	for (const fmt of ['json', 'legacy']) {
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.restore'});
		const kv3610 = makeFull3610Kv(2);
		kv3610.ss_basic_shunt_default_dialer_node = '2';
		const payload = fmt === 'json' ? BackupUi.serializeNativeJsonExport(kv3610) : BackupUi.serializeLegacyShExport(kv3610);
		const uploadId = 'u_s107_17_' + fmt;
		fs.writeFileSync(path.join(sb.env.FSS4_UPLOAD_DIR, uploadId), payload, 'utf8');

		const adapter = makeLiveAdapter(sb);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv: kv3610, savedRevision: 12, loadedRevision: 12,
			epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});

		const st = center.stageUpload({uploadId, name: fmt === 'json' ? 'confusing.sh' : 'confusing.json', content: payload});
		assert.equal(st.ok, true, JSON.stringify(st));
		assert.equal(st.format, fmt);
		assert.ok(st.remotePreflight, 'remote shell preflight must succeed');
		assert.equal(st.remotePreflight.format, st.preflight.format);
		assert.deepEqual(st.remotePreflight.summary.order, st.preflight.summary.order);
		assert.equal(st.remotePreflight.summary.acl.emptyMatchCount, st.preflight.summary.acl.emptyMatchCount);
		assert.equal(st.remotePreflight.summary.preferences.ipv4Only.effective, st.preflight.summary.preferences.ipv4Only.effective);
		assert.equal(st.remotePreflight.businessWrites, 0);

		if (fmt === 'legacy') center.acknowledgeLosses(true);
		const pv = center.buildRestorePreview({grantId: SECRET_GRANT});
		assert.equal(pv.ok, true, JSON.stringify(pv));
		assert.equal(pv.clearFirst, false);

		const cf = center.confirmRestore({requestId: 'U_UI_17_' + fmt, expectedFileDigest: st.fileDigest});
		assert.equal(cf.ok, true, JSON.stringify(cf));
		assert.equal(cf.receipt.state, 'loaded');
		assert.equal(cf.receipt.savedRevision, 13);
		assert.equal(cf.receipt.loadedRevision, 13);
		assert.equal(cf.receiptState.postRestoreRefCheck.recheckedAfterRestore, true);
		assert.equal(cf.receiptState.postRestoreRefCheck.ok, true);
		assert.equal(cf.receiptState.postRestoreRefCheck.unresolvedActiveRefs, 0);
		assert.equal(center.getAccounting().writes, 1);
		assertNoSecrets(cf, 'S107-17 confirm result ' + fmt);

		const q = center.queryOriginal('U_UI_17_' + fmt);
		assert.equal(q.ok, true);
		assert.equal(q.receipt.state, 'loaded');
		assertNoSecrets(center.getViewModel(), 'S107-17 final VM ' + fmt);
	}

	/* 9b. S107-13 & S106-10: pre_write fault -> failed, writes=0, replay=false, active=old */
	{
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.restore'});
		const kv = makeFull3610Kv(2);
		const payload = BackupUi.serializeNativeJsonExport(kv);
		fs.writeFileSync(path.join(sb.env.FSS4_UPLOAD_DIR, 'u_pre'), payload, 'utf8');
		const beforeStore = fs.readFileSync(sb.storePath);

		const adapter = makeLiveAdapter(sb, meta => meta.method === 'change.confirm' ? {FSS4_FAULT: 'pre_write'} : null);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});
		const st = center.stageUpload({uploadId: 'u_pre', name: 'b.json', content: payload});
		assert.equal(center.buildRestorePreview({grantId: SECRET_GRANT}).ok, true);
		const cf = center.confirmRestore({requestId: 'U_S107_13', expectedFileDigest: st.fileDigest});
		assert.equal(cf.ok, false);
		assert.equal(cf.receipt.state, 'failed');
		assert.deepEqual(fs.readFileSync(sb.storePath), beforeStore);
		assert.equal(sb.calls.filter(c => c.method === 'change.confirm').length, 1);
	}

	/* 9c. Mid-write rollback verified -> old_running */
	{
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.restore'});
		const kv = makeFull3610Kv(2);
		const payload = BackupUi.serializeNativeJsonExport(kv);
		fs.writeFileSync(path.join(sb.env.FSS4_UPLOAD_DIR, 'u_mid'), payload, 'utf8');
		const adapter = makeLiveAdapter(sb, meta => meta.method === 'change.confirm' ? {FSS4_FAULT: 'mid_write'} : null);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});
		const st = center.stageUpload({uploadId: 'u_mid', name: 'b.json', content: payload});
		assert.equal(center.buildRestorePreview({grantId: SECRET_GRANT}).ok, true);
		const cf = center.confirmRestore({requestId: 'U_MID_RB', expectedFileDigest: st.fileDigest});
		assert.equal(cf.receipt.state, 'old_running');
		assert.equal(cf.receipt.loadedRevision, 12);
		assert.equal(cf.receipt.rollback, 'restored');
	}

	/* 9d. S107-20: Clear rollback failure -> protected, guard active, retainSnapshot=true, repair link #main */
	{
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.clear'});
		const kv = makeFull3610Kv(2);
		const adapter = makeLiveAdapter(sb, meta => meta.method === 'change.confirm'
			? {FSS4_FAULT: 'rollback_fail', FSS4_FAULT_SPEC: '{"readback":false,"undo":false}'}
			: null);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});
		assert.equal(center.beginClearScope('all').allowed, true);
		assert.equal(center.confirmClearStep2({confirmed: true, ackScope: true}).ok, true);
		const clrPv = center.buildClearPreview({grantId: SECRET_GRANT});
		assert.equal(clrPv.ok, true);
		const cf = center.confirmClear({requestId: 'U_S107_20'});
		assert.equal(cf.ok, false);
		assert.equal(cf.receipt.state, 'protected');
		assert.equal(cf.receipt.guardState, 'active');
		assert.equal(cf.receipt.rollback, 'failed');
		assert.equal(cf.receipt.loadedRevision, null);
		assert.equal(cf.receiptState.protectedGuard, true);
		assert.equal(cf.receiptState.retainSnapshot, true);
		assert.equal(cf.receiptState.repairLink.targetHash, '#main');
		assert.equal(cf.serviceStopped, true);
		const recMeta = JSON.parse(fs.readFileSync(path.join(sb.env.FSS4_TXN_DIR, 'recovery', clrPv.plan.planId + '.json'), 'utf8'));
		assert.equal(fs.existsSync(path.join(sb.env.FSS4_TXN_DIR, 'recovery', recMeta.preimageDataFile)), true);
		assertNoSecrets(center.getViewModel(), 'S107-20 protected VM');
	}

	/* 9e. Confirmed Clear All happy path -> loaded, savedNodeCount === 0 & manifest readback matches 4.0 defaults (Spec #2)! */
	{
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.clear'});
		const kv = makeFull3610Kv(2);
		const adapter = makeLiveAdapter(sb);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});
		assert.equal(center.getViewModel().savedNodeCount, 3);
		assert.equal(center.beginClearScope('all').allowed, true);
		assert.equal(center.confirmClearStep2({confirmed: true, ackScope: true}).ok, true);
		assert.equal(center.buildClearPreview({grantId: SECRET_GRANT}).ok, true);
		const cf = center.confirmClear({requestId: 'U_CLEAR_OK'});
		assert.equal(cf.ok, true, JSON.stringify(cf));
		assert.equal(cf.receipt.state, 'loaded');
		assert.equal(cf.serviceStopped, true);
		assert.equal(cf.enableAfter, '0');
		assert.equal(cf.savedNodeCountAfter, 0, 'Spec #2: cleared manifest must update savedNodeCount to 0');
		assert.equal(center.getViewModel().savedNodeCount, 0, 'Spec #2: ViewModel savedNodeCount reflects cleared manifest');
		const sanCleared = center.getSanitizedKv();
		assert.equal(sanCleared.ss_basic_enable, '0');
		assert.equal(sanCleared.ss_basic_dns_plan, '1');
		assert.equal(sanCleared.ss_basic_fw_batch_restore, '0');
		assert.equal(sanCleared.fss_node_41, undefined);
		const storeAfter = JSON.parse(fs.readFileSync(sb.storePath, 'utf8'));
		assert.equal(storeAfter.kv.ss_basic_enable, '0');
		assert.equal(storeAfter.kv.ss_basic_dns_plan, '1');
		assert.equal(storeAfter.kv.fss_node_41, undefined);
	}

	/* 9f. S107-18 shell low_space */
	{
		const sb = setupShellSandbox({schema: 2, grantScope: 'backup.restore', extraEnv: {FSS4_FREE_BYTES: '512'}});
		const kv = makeFull3610Kv(2);
		const payload = BackupUi.serializeNativeJsonExport(kv);
		fs.writeFileSync(path.join(sb.env.FSS4_UPLOAD_DIR, 'u_low'), payload, 'utf8');
		const adapter = makeLiveAdapter(sb);
		const center = BackupUi.createBackupCenter({
			edition: 'full', schema: 2, kv, savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH_R12),
			recoveryPoint: {verified: true, snapshotId: 'R12', freeBytes: 8388608, requiredBudgetBytes: 65536},
			backupAdapter: adapter, secrets: ALL_SECRETS
		});
		const st = center.stageUpload({uploadId: 'u_low', name: 'b.json', content: payload});
		assert.equal(st.ok, false);
		assert.equal(st.code, 'NO_SPACE');
		assert.equal(st.clears, 0);
		assert.equal(st.writes, 0);
	}
});

try {
	console.log(`ALL ${passed} fss4_backup_ui tests passed (busybox=${USE_BB}, applets=${USE_APPLETS}).`);
} finally {
	if (tmpRoot) fs.rmSync(tmpRoot, {recursive: true, force: true});
}
