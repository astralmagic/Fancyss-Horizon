/* Fancyss Horizon 4.0 Legacy & JSON Backup, Restore Preflight & Clear Protection (Issue #104).
 *
 * Pure ES5 UMD module (window.Fss4BackupUi / module.exports):
 * - Four distinct sections inside #backup (#fss4-page-backup-restore):
 *   1) export    : Legacy Compatible Export (download_route_file(1)), Native JSON Export (download_route_file(12)),
 *                  and Package Plugin Archive (download_route_file(2), strictly non-restorable as config).
 *                  Exports ONLY saved revision as an independent task (zero other drafts committed).
 *                  Lossy legacy export defaults to NO_SNAPSHOT guard when no verified recovery point exists.
 *   2) preflight : Read-only content-based format detection & strict parser (never trusts filename/extension),
 *                  full categorized diff (plan/mode, nodes & 2/8/41 order, system/failover/fallback/front/rules/
 *                  dual-stack/WebRTC, ACL strict 3.6.10 classification matching fss4-acl.js,
 *                  ss_basic_node_ipv4_only + pure-AAAA audit, DNS, subscriptions/schedules, 5 hidden internal
 *                  optimization flags never auto-enabled, and lossy legacy fields).
 *   3) conflicts : Isolated dual-upload handles bound to (uploadId, inputHandle, sha256 fileDigest, baselineRevision),
 *                  honest & blocking #81/#89/#106 migration/reference/capability checks (never fabricates
 *                  loaded:known=true, zero silent fallback), unapplied-draft diff & gating (Return / Keep Current /
 *                  Establish Restore Draft), independent recovery point + disk budget + old-program precheck
 *                  (never clears first), real post-restore reference recheck, protected Fail-Closed link to #main.
 *   4) danger    : Clear protection (remove_SS_node) separating Delete Nodes Only (#89 -> #nodes),
 *                  Delete Subscription Nodes Only (#89 -> #profiles, checking rules/WebRTC/local dialers),
 *                  and Clear All Config (6-category impact, 4.0 fresh-install defaults ONLY on confirmed clear,
 *                  retained restricted recovery point, two-step confirmation -> cancellable staged draft -> readback).
 * - Strict DOM safety: createElement/textContent/addEventListener only (zero innerHTML, zero inline handlers,
 *   zero localStorage/sessionStorage, zero dummy_script.sh, zero legacy DBus writes, full recursive redaction).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-backup.js'),
			tryReq('./fss4-roles.js'),
			tryReq('./fss4-reference.js'),
			tryReq('./fss4-refs.js'),
			tryReq('./fss4-drafts.js'),
			tryReq('./fss4-txn.js')
		);
	} else {
		root.Fss4BackupUi = factory(
			root,
			root.Fss4Backup || null,
			root.Fss4Roles || null,
			root.Fss4Reference || null,
			root.Fss4Refs || null,
			root.Fss4Drafts || null,
			root.Fss4Txn || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Backup, Roles, Reference, Refs, Drafts, Txn) {
	'use strict';

	var ROUTE = 'backup';
	var PAGE_ID = 'backup-restore';
	var SECTIONS = ['export', 'preflight', 'conflicts', 'danger'];
	var EXPORT_KINDS = ['legacy', 'json', 'package'];
	var CLEAR_MODES = ['nodes', 'subscriptions', 'all'];
	var MAX_FILE_BYTES = 16777216;
	var MAX_NODES = 512;
	var NAV_ALLOWED_KEYS = ['field', 'focus', 'anchor', 'q', 'limitation', 'return', 'notice', 'editor', 'source'];
	var VALID_NAV_HASHES = [
		'home', 'status', 'welcome', 'help', 'rules', 'library', 'custom', 'flow',
		'nodes', 'config', 'profiles', 'imports', 'defaults', 'speed', 'prefs',
		'devices', 'acl', 'wan', 'dns', 'china', 'smart', 'dual', 'rtc',
		'diag', 'fail', 'checks', 'dig', 'logs', 'main', 'update', 'backup', 'cron', 'core'
	];

	var OPT_KEYS = [
		'ss_basic_fw_batch_restore',
		'ss_basic_fp_reuse_dnsmasq',
		'ss_basic_fp_reuse_chnroute',
		'ss_basic_fp_reuse_xray',
		'ss_basic_fp_reuse_airport_dns'
	];
	var PREF_KEYS = ['ss_basic_node_ipv4_only'].concat(OPT_KEYS);
	var INTERNAL_DROP_KEYS = [
		'ss_basic_enable',
		'ss_basic_version_local',
		'ss_basic_version_online',
		'ss_basic_version',
		'ss_basic_anytls_udp',
		'fss_data_migrating',
		'fss_data_migrated',
		'fss_data_migration_notice',
		'fss_data_migration_time',
		'fss_data_legacy_snapshot'
	];
	var VERSION_KEEP_KEYS = [
		'ss_basic_version_local',
		'ss_basic_version_online',
		'ss_basic_version'
	];
	var JSON_ALLOWED_TOP = [
		'acl', 'created_at', 'format', 'global', 'node_current', 'node_failover_backup',
		'node_next_id', 'node_order', 'nodes', 'plugin_version', 'schema_version', 'storage_schema'
	];
	var LEGACY_NODE_RUNTIME_KEYS = ['server_ip', 'latency', 'ping'];
	var LEGACY_NODE_BOOL_KEYS = [
		'v2ray_use_json', 'v2ray_mux_enable', 'v2ray_network_security_ai',
		'v2ray_network_security_alpn_h2', 'v2ray_network_security_alpn_http',
		'xray_use_json', 'xray_network_security_ai', 'xray_network_security_alpn_h2',
		'xray_network_security_alpn_h3', 'xray_network_security_alpn_http',
		'xray_show', 'trojan_ai', 'trojan_tfo', 'hy2_ai', 'hy2_tfo', 'anytls_ai'
	];
	var LEGACY_NODE_B64_KEYS = ['password', 'naive_pass', 'v2ray_json', 'xray_json', 'tuic_json', 'l3_finalmask_json', 'wg_secret_key', 'wg_preshared_key', 'wg_fm_pass', 'masque_pass', 'masque_warp_privkey'];
	var LEGACY_NODE_JSON_KEYS = ['v2ray_json', 'xray_json', 'tuic_json', 'l3_finalmask_json'];
	var DEFAULT_CLEAR_ALL_DEFAULTS = {
		ss_basic_enable: '0',
		ss_basic_dns_plan: '1',
		ss_basic_node_ipv4_only: '0',
		ss_basic_fw_batch_restore: '0',
		ss_basic_fp_reuse_dnsmasq: '0',
		ss_basic_fp_reuse_chnroute: '0',
		ss_basic_fp_reuse_xray: '0',
		ss_basic_fp_reuse_airport_dns: '0'
	};
	var FULL_SUPPORTED_TYPES = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
	var LITE_SUPPORTED_TYPES = [0, 1, 3, 4, 5, 8, 10];
	var FULL_ONLY_TYPES = [6, 7, 9];

	/* Authoritative 3.6.10 6-item control & action parity catalog for Issue #104 (#backup). */
	var LEGACY_CONTROLS_6 = [
		{id: 'ss_file', kind: 'control', section: 'preflight', label: '恢复配置文件', note: '按内容只读解析，不依赖文件名后缀'},
		{id: 'download_route_file(1)', kind: 'action', section: 'export', exportKind: 'legacy', label: '导出旧版兼容配置', restorableAsConfig: true},
		{id: 'download_route_file(12)', kind: 'action', section: 'export', exportKind: 'json', label: '导出新版JSON配置', restorableAsConfig: true},
		{id: 'remove_SS_node', kind: 'action', section: 'danger', label: '清空配置', clearProtected: true},
		{id: 'download_route_file(2)', kind: 'action', section: 'export', exportKind: 'package', label: '打包插件', restorableAsConfig: false},
		{id: 'upload_ss_backup', aliasId: 'restore_ss_conf', kind: 'action', section: 'conflicts', label: '恢复配置', digestBound: true}
	];

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ssconf_basic_.*_(?:json|password|passwd|pass|uuid|user|secret|token|param|privkey|preshared_key|fm_pass|secret_key)_\d+$|^ss_basic_.*_(?:pass|privkey|preshared_key|secret_key)$|^ss_basic_password$|^ss_basic_subscription_url$|^sslinks_login_password$|^sslinks_login_result$|ss_subscribe_profile_payload|password|passwd|passphrase|secret|token|cookie|authorization|auth_data|uuid|publickey|public[_-]?key|private[_-]?key|privateKey|privkey|shortid|short[_-]?id|psk|preshared|pre[_-]?shared[_-]?key|preSharedKey|api[_-]?key|apiKey|subscribe[_-]?url|sub[_-]?url|sub_bak_url|naive_user|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|rss_protocol_param|trojan_uuid|xray_uuid|v2ray_uuid|v2ray_json|xray_json|tuic_json|naive_json|grantId|grant_id|credential|rawContent|raw_content|rawPayload|raw_payload|rawText|raw_text|rawLine|raw_line|rawBackup|raw_backup|rawUrl|raw_url|(^|[_.-])(pass|passwd|pwd|pw|auth|private|privkey|secret|token|uuid|grant|psk|fm_pass|fmpass)($|[_.-]))/i;
	var B64_TEXT_CONFIG_KEY_RE = /^(ss_dnsmasq|ss_basic_smrt_|ss_basic_chng_|ss_basic_shunt_rules$|ss_wan_|ss_black_|ss_white_)/i;
	var SAFE_DIGEST_OR_META_KEYS = [
		'fileDigest', 'candidateDigest', 'inputDigest', 'preimageDigest', 'storageDigest', 'resourceDigest',
		'capabilityDigest', 'planId', 'snapshotId', 'requestId', 'uploadId', 'inputHandle',
		'containsSecrets', 'secretsRedacted', 'secretCount', 'hasSecrets', 'redacted',
		'targetHash', 'returnHash', 'repairHash', 'sourceVersion', 'timestamp', 'createdAt',
		'ss_subprof_ids', 'ss_basic_online_links_proxy', 'hasLegacyLinks', 'grantRequired',
		'grantBound', 'passwordPersisted', 'hasIdentity', 'identifiableCount',
		'legacySourceOrder', 'lossyConfirmed', 'requiresLossyConfirm', 'loadedKnown'
	];
	var AUTH_HEADER_RE = /(["']?Authorization["']?\s*[:=]\s*["']?)(?:Bearer|Basic|Token|Digest)\s+[^\s"',;}]+/gi;
	var BEARER_BARE_RE = /\b(Bearer|Basic|Token)\s+[^\s,;"'<>}]+/gi;
	var SHARE_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|naive\+https|naive\+quic|tuic|hysteria2|hy2|anytls|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var CRED_HTTP_RE = /\b(https?:\/\/)([^@\s/]+)@/gi;
	var HTTP_URI_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
	var MASKED_HTTP_URI_RE = /^https?:\/\/[^/\s:?#@]+(?::\d+)?\/\[redacted\]$/i;
	var QUERY_SECRET_RE = /([?&](?:token|access_token|auth|key|api[_-]?key|apiKey|private[_-]?key|privateKey|privkey|secretkey|pass|password|passwd|secret|sig|signature|uuid|pwd|sub|obfs-password|pbk|sid|psk|presharedkey|pre[_-]?shared[_-]?key|preSharedKey|fmpass|fm_pass|naive_user|rss_protocol_param|grant|grantId)=)([^&#\s"'<>]+)/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|passphrase|pass|hy2_pass|hy2_obfs_pass|naive_user|naive_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|secretKey|preSharedKey|privkey|fmpass|fm_pass|rss_protocol_param|secret|token|access_token|auth_data|uuid|xray_uuid|v2ray_uuid|trojan_uuid|authorization|auth|cookie|publicKey|publickey|public[_-]?key|shortId|shortid|short[_-]?id|private[_-]?key|privateKey|api[_-]?key|apiKey|pbk|sid|psk|pre[_-]?shared[_-]?key|pwd|pw|grantId|grant_id|subscribe[_-]?url|sub[_-]?url|sub_bak_url|ss_basic_subscription_url|ss_basic_password|rawUrl|raw_url)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,&;\s}"']+)/gi;
	var UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
	var SHA256_RE = /^[0-9a-f]{64}$/;
	var CANON_ID_RE = /^[1-9][0-9]{0,8}$/;
	var ID_KEY_RE = /^(ss|ssconf|fss)_[A-Za-z0-9_]{1,124}$/;
	function profileKey(k) {
		return /^ss_subprof_[A-Za-z0-9_.-]{1,64}$/.test(k) && !/_state$/.test(k);
	}
	var NODE_FIELD_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,120}$/;
	var LEGACY_SAFE_UNQUOTED = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/,+%@=-';
	var IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
	var IPV6_LITERAL_RE = /^\[?[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*\]?$/;
	var MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
	var REFS_BLOCKING_CODES = [
		'ACTIVE_UNSUPPORTED', 'CAPABILITY_LOSS', 'REFERENCE_DANGLING', 'REFERENCE_PENDING', 'FRONT_DANGLING',
		'FRONT_PENDING', 'INVALID_FRONT_TARGET', 'CHAIN_CYCLE', 'CHAIN_DEPTH',
		'IDENTITY_MISMATCH', 'MERGE_CONFLICT', 'TOMBSTONE_REUSED', 'SNAPSHOT_INVALID'
	];

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	/* ---------------- Pure ES5 Helpers ---------------- */

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function trimStr(v) { return nstr(v).replace(/^\s+|\s+$/g, ''); }
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }

	function deepClone(v) {
		var i, out, ks;
		if (Array.isArray(v)) {
			out = [];
			for (i = 0; i < v.length; i++) out.push(deepClone(v[i]));
			return out;
		}
		if (isObj(v)) {
			out = {};
			ks = Object.keys(v);
			for (i = 0; i < ks.length; i++) out[ks[i]] = deepClone(v[ks[i]]);
			return out;
		}
		return v;
	}

	function mergeObj(a, b) {
		var out = {}, k;
		a = isObj(a) ? a : {};
		b = isObj(b) ? b : {};
		for (k in a) if (own(a, k)) out[k] = deepClone(a[k]);
		for (k in b) if (own(b, k) && b[k] !== undefined) out[k] = deepClone(b[k]);
		return out;
	}

	function uniqStr(arr) {
		var out = [], seen = {}, i, s;
		for (i = 0; i < (arr || []).length; i++) {
			s = nstr(arr[i]);
			if (s && !own(seen, s)) {
				seen[s] = true;
				out.push(s);
			}
		}
		return out;
	}

	function sortUniqueStr(arr) {
		return uniqStr(arr).sort();
	}

	function sanitizeReturnOrigin(raw) {
		var s = trimStr(raw).replace(/^#/, '').split('?')[0].toLowerCase();
		if (includes(VALID_NAV_HASHES, s)) return s;
		return '';
	}

	function safeReturnHash(origin) {
		var clean = sanitizeReturnOrigin(origin);
		return '#' + (clean || 'home');
	}

	function filterNavParams(params) {
		var out = {}, i, k;
		if (!isObj(params)) return out;
		for (i = 0; i < NAV_ALLOWED_KEYS.length; i++) {
			k = NAV_ALLOWED_KEYS[i];
			if (own(params, k) && params[k] !== null && params[k] !== undefined && String(params[k]) !== '') {
				out[k] = String(params[k]);
			}
		}
		return out;
	}

	function formatUtcIso(ms) {
		var d = new Date(typeof ms === 'number' && isFinite(ms) ? ms : Date.now());
		function pad(n) { return n < 10 ? '0' + String(n) : String(n); }
		return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) +
			'T' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + 'Z';
	}

	/* ---------------- Pure ES5 UTF-8, Base64 & SHA-256 ---------------- */

	function utf8ToBytes(str) {
		var s = nstr(str);
		var bytes = [];
		var i, cp, lo;
		for (i = 0; i < s.length; i++) {
			cp = s.charCodeAt(i);
			if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.length) {
				lo = s.charCodeAt(i + 1);
				if (lo >= 0xDC00 && lo <= 0xDFFF) {
					cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
					i += 1;
				}
			}
			if (cp < 0x80) {
				bytes.push(cp);
			} else if (cp < 0x800) {
				bytes.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
			} else if (cp < 0x10000) {
				bytes.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
			} else {
				bytes.push(
					0xF0 | (cp >> 18),
					0x80 | ((cp >> 12) & 0x3F),
					0x80 | ((cp >> 6) & 0x3F),
					0x80 | (cp & 0x3F)
				);
			}
		}
		return bytes;
	}

	function bytesToUtf8(bytes) {
		var out = '', i = 0, b0, b1, c1, c2, d1, d2, d3, cp2, cp3, cp4;
		while (i < bytes.length) {
			b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if ((b0 & 0xE0) === 0xC0 && i < bytes.length && (bytes[i] & 0xC0) === 0x80) {
				b1 = bytes[i++];
				cp2 = ((b0 & 0x1F) << 6) | (b1 & 0x3F);
				out += String.fromCharCode(cp2);
			} else if ((b0 & 0xF0) === 0xE0 && i + 1 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80) {
				c1 = bytes[i++];
				c2 = bytes[i++];
				cp3 = ((b0 & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
				out += String.fromCharCode(cp3);
			} else if ((b0 & 0xF8) === 0xF0 && i + 2 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80 && (bytes[i + 2] & 0xC0) === 0x80) {
				d1 = bytes[i++];
				d2 = bytes[i++];
				d3 = bytes[i++];
				cp4 = ((b0 & 0x07) << 18) | ((d1 & 0x3F) << 12) | ((d2 & 0x3F) << 6) | (d3 & 0x3F);
				cp4 -= 0x10000;
				out += String.fromCharCode(0xD800 + (cp4 >> 10), 0xDC00 + (cp4 & 0x3FF));
			} else {
				out += String.fromCharCode(b0);
			}
		}
		return out;
	}

	function utf8ByteLength(str) {
		if (Array.isArray(str)) return str.length;
		return utf8ToBytes(str).length;
	}

	var B64_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

	function b64DecodeStrict(raw) {
		var s = nstr(raw).replace(/\s+/g, '');
		if (!s) return {ok: false, text: ''};
		if ((s.length % 4) !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return {ok: false, text: ''};
		var bytes = [], i, a, b, c, d, n;
		for (i = 0; i < s.length; i += 4) {
			a = B64_ALPHA.indexOf(s.charAt(i));
			b = B64_ALPHA.indexOf(s.charAt(i + 1));
			c = s.charAt(i + 2) === '=' ? -1 : B64_ALPHA.indexOf(s.charAt(i + 2));
			d = s.charAt(i + 3) === '=' ? -1 : B64_ALPHA.indexOf(s.charAt(i + 3));
			if (a < 0 || b < 0 || (c < 0 && s.charAt(i + 2) !== '=') || (d < 0 && s.charAt(i + 3) !== '=')) {
				return {ok: false, text: ''};
			}
			n = (a << 18) | (b << 12) | ((c < 0 ? 0 : c) << 6) | (d < 0 ? 0 : d);
			bytes.push((n >> 16) & 255);
			if (c >= 0) bytes.push((n >> 8) & 255);
			if (d >= 0) bytes.push(n & 255);
		}
		return {ok: true, text: bytesToUtf8(bytes)};
	}

	function b64EncodeUtf8(str) {
		var bytes = utf8ToBytes(str);
		var out = '', i, a, b, c, n;
		for (i = 0; i < bytes.length; i += 3) {
			a = bytes[i];
			b = i + 1 < bytes.length ? bytes[i + 1] : -1;
			c = i + 2 < bytes.length ? bytes[i + 2] : -1;
			n = (a << 16) | ((b < 0 ? 0 : b) << 8) | (c < 0 ? 0 : c);
			out += B64_ALPHA.charAt((n >> 18) & 63);
			out += B64_ALPHA.charAt((n >> 12) & 63);
			out += b < 0 ? '=' : B64_ALPHA.charAt((n >> 6) & 63);
			out += c < 0 ? '=' : B64_ALPHA.charAt(n & 63);
		}
		return out;
	}

	var SHA256_K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	];

	function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

	function sha256Hex(input) {
		var msg = Array.isArray(input) ? input.slice() : utf8ToBytes(nstr(input));
		var bitLen = msg.length * 8;
		msg.push(0x80);
		while ((msg.length % 64) !== 56) msg.push(0);
		var hiLen = Math.floor(bitLen / 4294967296);
		var loLen = bitLen >>> 0;
		msg.push((hiLen >>> 24) & 255, (hiLen >>> 16) & 255, (hiLen >>> 8) & 255, hiLen & 255);
		msg.push((loLen >>> 24) & 255, (loLen >>> 16) & 255, (loLen >>> 8) & 255, loLen & 255);

		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		var offset, i, p, s0, s1, a, b, c, d, e, f, g, h, S1, ch, temp1, S0, maj, temp2;

		for (offset = 0; offset < msg.length; offset += 64) {
			for (i = 0; i < 16; i++) {
				p = offset + i * 4;
				w[i] = ((msg[p] << 24) | (msg[p + 1] << 16) | (msg[p + 2] << 8) | msg[p + 3]) >>> 0;
			}
			for (i = 16; i < 64; i++) {
				s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
				s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
				w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
			}
			a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; h = h7;
			for (i = 0; i < 64; i++) {
				S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
				ch = ((e & f) ^ ((~e) & g)) >>> 0;
				temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
				S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
				maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				temp2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e;
				e = (d + temp1) >>> 0;
				d = c; c = b; b = a;
				a = (temp1 + temp2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var hs = [h0, h1, h2, h3, h4, h5, h6, h7];
		var hex = '', x;
		for (i = 0; i < hs.length; i++) {
			x = hs[i].toString(16);
			while (x.length < 8) x = '0' + x;
			hex += x;
		}
		return hex;
	}

	function canonicalJson(v) {
		var i, ks, parts;
		if (Array.isArray(v)) {
			parts = [];
			for (i = 0; i < v.length; i++) parts.push(canonicalJson(v[i]));
			return '[' + parts.join(',') + ']';
		}
		if (isObj(v)) {
			ks = Object.keys(v).sort();
			parts = [];
			for (i = 0; i < ks.length; i++) {
				if (v[ks[i]] === undefined) continue;
				parts.push(JSON.stringify(ks[i]) + ':' + canonicalJson(v[ks[i]]));
			}
			return '{' + parts.join(',') + '}';
		}
		return JSON.stringify(v);
	}

	function hasDuplicateJsonKeyLocal(raw) {
		if (Txn && typeof Txn.hasDuplicateJsonKey === 'function') {
			return Txn.hasDuplicateJsonKey(raw);
		}
		var s = nstr(raw), len = s.length, pos = 0;
		function ws() {
			while (pos < len) {
				var ch = s.charCodeAt(pos);
				if (ch === 32 || ch === 9 || ch === 10 || ch === 13) pos++;
				else break;
			}
		}
		function readStr() {
			if (s.charAt(pos) !== '"') return null;
			var start = pos;
			pos++;
			while (pos < len) {
				var ch = s.charAt(pos);
				if (ch === '\\') { pos += 2; continue; }
				if (ch === '"') {
					pos++;
					try { return JSON.parse(s.slice(start, pos)); } catch (e) { return null; }
				}
				pos++;
			}
			return null;
		}
		function parseVal() {
			ws();
			if (pos >= len) return true;
			var ch = s.charAt(pos);
			if (ch === '{') {
				pos++;
				ws();
				var seen = {};
				if (pos < len && s.charAt(pos) === '}') { pos++; return false; }
				while (pos < len) {
					ws();
					var k = readStr();
					if (k === null) return true;
					if (own(seen, k)) return true;
					seen[k] = true;
					ws();
					if (s.charAt(pos) !== ':') return true;
					pos++;
					if (parseVal()) return true;
					ws();
					if (s.charAt(pos) === ',') { pos++; continue; }
					if (s.charAt(pos) === '}') { pos++; return false; }
					return true;
				}
				return true;
			}
			if (ch === '[') {
				pos++;
				ws();
				if (pos < len && s.charAt(pos) === ']') { pos++; return false; }
				while (pos < len) {
					if (parseVal()) return true;
					ws();
					if (s.charAt(pos) === ',') { pos++; continue; }
					if (s.charAt(pos) === ']') { pos++; return false; }
					return true;
				}
				return true;
			}
			if (ch === '"') return readStr() === null;
			if (s.slice(pos, pos + 4) === 'true') { pos += 4; return false; }
			if (s.slice(pos, pos + 5) === 'false') { pos += 5; return false; }
			if (s.slice(pos, pos + 4) === 'null') { pos += 4; return false; }
			var m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(s.slice(pos));
			if (!m) return true;
			pos += m[0].length;
			return false;
		}
		if (parseVal()) return true;
		ws();
		return pos !== len;
	}

	/* ---------------- Complete Secret Redaction ---------------- */

	function isSensitiveKeyName(k) {
		var key = nstr(k);
		if (!key) return false;
		if (includes(SAFE_DIGEST_OR_META_KEYS, key)) return false;
		return SENSITIVE_KEY_RE.test(key);
	}

	function pushSecret(val, out, seen) {
		var s = nstr(val);
		if (s.length >= 4 && s !== '[redacted]' && s !== '[redacted-url]' && s !== '[redacted-uri]' && s !== '[redacted-uuid]' && !own(seen, s)) {
			seen[s] = true;
			out.push(s);
		}
	}

	function extractInlineSecretsFromString(s, out, seen) {
		if (!s || typeof s !== 'string') return;
		var m, tok;
		QUERY_SECRET_RE.lastIndex = 0;
		while ((m = QUERY_SECRET_RE.exec(s)) !== null) {
			if (m[2]) pushSecret(m[2], out, seen);
		}
		QUERY_SECRET_RE.lastIndex = 0;

		INLINE_SECRET_RE.lastIndex = 0;
		while ((m = INLINE_SECRET_RE.exec(s)) !== null) {
			tok = m[2] || '';
			if ((tok.charAt(0) === '"' && tok.charAt(tok.length - 1) === '"') ||
				(tok.charAt(0) === '\'' && tok.charAt(tok.length - 1) === '\'')) {
				tok = tok.slice(1, -1);
			}
			if (tok) pushSecret(tok, out, seen);
		}
		INLINE_SECRET_RE.lastIndex = 0;

		CRED_HTTP_RE.lastIndex = 0;
		while ((m = CRED_HTTP_RE.exec(s)) !== null) {
			if (m[2]) pushSecret(m[2], out, seen);
		}
		CRED_HTTP_RE.lastIndex = 0;

		var bearerRe = /\b(?:Bearer|Basic|Token|Digest)\s+([^\s,;"'<>}]+)/gi;
		while ((m = bearerRe.exec(s)) !== null) {
			if (m[1]) pushSecret(m[1], out, seen);
		}
	}

	function isMostlyPrintableUtf8(s) {
		if (!s) return false;
		var i, ch;
		for (i = 0; i < s.length; i++) {
			ch = s.charCodeAt(i);
			if (ch === 0 || (ch < 32 && ch !== 9 && ch !== 10 && ch !== 13) || ch === 127) return false;
		}
		return true;
	}

	function looksLikeB64Payload(str) {
		var compact = nstr(str).replace(/\s+/g, '');
		if (compact.length < 16 || (compact.length % 4) !== 0) return false;
		if (SHA256_RE.test(compact)) return false;
		return /^[A-Za-z0-9+/]+={0,2}$/.test(compact);
	}

	function collectSecretsFromStringLeaf(v, isSens, out, seen, depth) {
		var d = depth || 0;
		if (d > 12 || typeof v !== 'string' || !v) return;
		UUID_RE.lastIndex = 0;
		var hasUuid = UUID_RE.test(v);
		UUID_RE.lastIndex = 0;
		if (isSens || v.indexOf('://') !== -1 || hasUuid) {
			pushSecret(v, out, seen);
		}
		extractInlineSecretsFromString(v, out, seen);
		var tv = trimStr(v);
		if (tv.indexOf('j1:') === 0) {
			var jw = decodeWrappedPayload(tv);
			if (jw && jw.parsed !== null) collectSecretsFromTree(jw.parsed, out, seen, d + 1);
			else if (jw && jw.text) collectSecretsFromStringLeaf(jw.text, isSens, out, seen, d + 1);
			return;
		}
		if ((tv.charAt(0) === '{' && tv.charAt(tv.length - 1) === '}') || (tv.charAt(0) === '[' && tv.charAt(tv.length - 1) === ']')) {
			try {
				var jp = JSON.parse(tv);
				if (isObj(jp) || Array.isArray(jp)) collectSecretsFromTree(jp, out, seen, d + 1);
			} catch (eJ) {}
			return;
		}
		if (isSens || looksLikeB64Payload(v)) {
			var nestedDec = b64DecodeStrict(v);
			if (nestedDec.ok && nestedDec.text && isMostlyPrintableUtf8(nestedDec.text)) {
				if (isSens) pushSecret(nestedDec.text, out, seen);
				extractInlineSecretsFromString(nestedDec.text, out, seen);
				try {
					var np = JSON.parse(nestedDec.text);
					if (isObj(np) || Array.isArray(np)) {
						collectSecretsFromTree(np, out, seen, d + 1);
						return;
					}
				} catch (eN) {}
				if (nestedDec.text !== v && (nestedDec.text.indexOf('j1:') === 0 || looksLikeB64Payload(nestedDec.text))) {
					collectSecretsFromStringLeaf(nestedDec.text, isSens, out, seen, d + 1);
				}
			}
		}
	}

	function collectSecretsFromTree(val, out, seen, depth) {
		var d = depth || 0;
		if (d > 12 || val === null || val === undefined) return;
		var i, ks, k, v;
		if (typeof val === 'string') {
			collectSecretsFromStringLeaf(val, false, out, seen, d);
			return;
		}
		if (Array.isArray(val)) {
			for (i = 0; i < val.length; i++) collectSecretsFromTree(val[i], out, seen, d + 1);
			return;
		}
		if (isObj(val)) {
			ks = Object.keys(val);
			for (i = 0; i < ks.length; i++) {
				k = ks[i];
				v = val[k];
				if (typeof v === 'string' && v) {
					var isSens = isSensitiveKeyName(k) || /^url$/i.test(k);
					collectSecretsFromStringLeaf(v, isSens, out, seen, d + 1);
				} else if (isObj(v) || Array.isArray(v)) {
					collectSecretsFromTree(v, out, seen, d + 1);
				}
			}
		}
	}

	function collectSecretsFromNodeDoc(doc, out, seen) {
		if (!isObj(doc)) return;
		collectSecretsFromTree(doc, out, seen, 0);
	}

	function decodeWrappedPayload(raw) {
		var s = nstr(raw);
		if (!s) return null;
		if (s.indexOf('j1:') === 0) {
			var jd = b64DecodeStrict(s.slice(3));
			if (jd.ok && isMostlyPrintableUtf8(jd.text)) {
				try { return {kind: 'j1_json', text: jd.text, parsed: JSON.parse(jd.text)}; }
				catch (e1) { return {kind: 'j1_text', text: jd.text, parsed: null}; }
			}
			return null;
		}
		var ts = trimStr(s);
		if (ts.charAt(0) === '{' || ts.charAt(0) === '[') {
			try { return {kind: 'json', text: ts, parsed: JSON.parse(ts)}; } catch (e2) {}
		}
		var bd = b64DecodeStrict(s);
		if (bd.ok && bd.text && isMostlyPrintableUtf8(bd.text)) {
			try {
				var p = JSON.parse(bd.text);
				if (isObj(p) || Array.isArray(p)) return {kind: 'b64_json', text: bd.text, parsed: p};
			} catch (e3) {}
			return {kind: 'b64_text', text: bd.text, parsed: null};
		}
		return null;
	}

	function collectSecretsFromKv(kv) {
		var out = [], seen = {};
		if (!isObj(kv)) return out;
		var ks = Object.keys(kv), i, k, v, w, lines, j, ln;
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			v = kv[k];
			if (k === 'ss_subprof_ids') continue;
			if (isObj(v) || Array.isArray(v)) {
				collectSecretsFromTree(v, out, seen, 0);
				continue;
			}
			if (typeof v !== 'string' || !v) continue;

			var isSensKey = isSensitiveKeyName(k);
			if (/^fss_node_\d+$/.test(k)) {
				if (v.length >= 8) pushSecret(v, out, seen);
				w = decodeWrappedPayload(v);
				if (w && w.parsed) collectSecretsFromTree(w.parsed, out, seen, 0);
				continue;
			}
			if (/^ss_subprof_/.test(k)) {
				pushSecret(v, out, seen);
				w = decodeWrappedPayload(v);
				if (w) {
					if (w.parsed) collectSecretsFromTree(w.parsed, out, seen, 0);
					else if (w.text) pushSecret(w.text, out, seen);
				}
				continue;
			}
			if (isSensKey) {
				pushSecret(v, out, seen);
				w = decodeWrappedPayload(v);
				if (w) {
					if (w.parsed) collectSecretsFromTree(w.parsed, out, seen, 0);
					else if (w.text) {
						pushSecret(w.text, out, seen);
						if (k === 'ss_online_links' || k === 'ss_base64_links') {
							lines = w.text.split(/\r?\n/);
							for (j = 0; j < lines.length; j++) {
								ln = trimStr(lines[j]);
								if (ln.length >= 6) pushSecret(ln, out, seen);
							}
						}
					}
				}
				continue;
			}
			/* Non-sensitive key may still embed j1:<b64>, JSON, URL, or single/multi-line base64 text with secrets */
			if (v.indexOf('://') !== -1) pushSecret(v, out, seen);
			extractInlineSecretsFromString(v, out, seen);
			if (trimStr(v).indexOf('j1:') === 0 || B64_TEXT_CONFIG_KEY_RE.test(k) || trimStr(v).charAt(0) === '{' || trimStr(v).charAt(0) === '[' || looksLikeB64Payload(v)) {
				w = decodeWrappedPayload(v);
				if (w && w.parsed) collectSecretsFromTree(w.parsed, out, seen, 0);
				else if (w && w.text) {
					collectSecretsFromStringLeaf(w.text, false, out, seen, 1);
					if (w.text.indexOf('://') !== -1 || /password|passwd|secret|token|authorization|naive_user|rss_protocol_param|pre_shared_key|private_key|api_key/i.test(w.text)) {
						/* Extract inline secrets/URLs from decoded config text */
						var mUrl = w.text.match(HTTP_URI_RE) || [];
						for (j = 0; j < mUrl.length; j++) pushSecret(mUrl[j], out, seen);
						var mShare = w.text.match(SHARE_URI_RE) || [];
						for (j = 0; j < mShare.length; j++) pushSecret(mShare[j], out, seen);
					}
				}
			}
		}
		return out;
	}

	function replaceAllLiteral(haystack, needle, replacement) {
		if (!needle || haystack.indexOf(needle) === -1) return haystack;
		return haystack.split(needle).join(replacement);
	}

	function maskHttpUrl(url) {
		if (MASKED_HTTP_URI_RE.test(url)) return url;
		var m = /^(https?:\/\/)([^/\s:?#@]+(?::\d+)?)/i.exec(url);
		if (!m) return '[redacted-url]';
		return m[1] + m[2] + '/[redacted]';
	}

	function redactText(input, extraSecrets) {
		var s = nstr(input);
		if (!s) return '';
		var list = Array.isArray(extraSecrets) ? extraSecrets.slice() : [];
		var i, sec, encSec;
		list.sort(function(a, b) { return nstr(b).length - nstr(a).length; });
		for (i = 0; i < list.length; i++) {
			sec = nstr(list[i]);
			if (sec.length < 3) continue;
			s = replaceAllLiteral(s, sec, '[redacted]');
			try {
				encSec = encodeURIComponent(sec);
				if (encSec && encSec !== sec && encSec.length >= 4) {
					s = replaceAllLiteral(s, encSec, '[redacted]');
				}
			} catch (eEnc) {}
		}
		s = s.replace(AUTH_HEADER_RE, '$1[redacted]');
		s = s.replace(BEARER_BARE_RE, '$1 [redacted]');
		s = s.replace(SHARE_URI_RE, '[redacted-uri]');
		s = s.replace(CRED_HTTP_RE, '$1[redacted]@');
		s = s.replace(QUERY_SECRET_RE, '$1[redacted]');
		s = s.replace(HTTP_URI_RE, function(u) { return maskHttpUrl(u); });
		s = s.replace(INLINE_SECRET_RE, function(m, prefix, val) {
			var q = val.charAt(0);
			if ((q === '"' || q === "'") && val.charAt(val.length - 1) === q) {
				return prefix + q + '[redacted]' + q;
			}
			return prefix + '[redacted]';
		});
		s = s.replace(UUID_RE, '[redacted-uuid]');
		return s;
	}

	function sanitizeStringLeaf(str, secrets, depth, forceDecodeB64Text) {
		var s = nstr(str);
		if (!s) return '';
		var d = depth || 0;
		if (d > 12) return redactText(s, secrets);
		var ts = trimStr(s);
		if (ts.indexOf('j1:') === 0) {
			var jw = decodeWrappedPayload(ts);
			if (jw && jw.parsed !== null) return 'j1-redacted:' + JSON.stringify(redactTree(jw.parsed, secrets, d + 1));
			if (jw && jw.text) return 'j1-redacted:' + sanitizeStringLeaf(jw.text, secrets, d + 1, false);
			return '[redacted]';
		}
		if ((ts.charAt(0) === '{' && ts.charAt(ts.length - 1) === '}') || (ts.charAt(0) === '[' && ts.charAt(ts.length - 1) === ']')) {
			try {
				var jp = JSON.parse(ts);
				if (isObj(jp) || Array.isArray(jp)) return JSON.stringify(redactTree(jp, secrets, d + 1));
			} catch (eJ) {}
		}
		if (forceDecodeB64Text || looksLikeB64Payload(s)) {
			var bw = decodeWrappedPayload(s);
			if (bw && bw.parsed !== null) return JSON.stringify(redactTree(bw.parsed, secrets, d + 1));
			if (bw && bw.text) {
				var innerSan = sanitizeStringLeaf(bw.text, secrets, d + 1, false);
				if (forceDecodeB64Text || innerSan !== bw.text) return innerSan;
			}
		}
		return redactText(s, secrets);
	}

	function redactTree(value, extraSecrets, _depth) {
		var depth = _depth || 0;
		if (depth > 24) return '[max-depth]';
		if (value === null || value === undefined) return value;
		if (typeof value === 'boolean' || typeof value === 'number') return value;
		if (typeof value === 'string') return sanitizeStringLeaf(value, extraSecrets, depth, false);
		if (Array.isArray(value)) {
			var arr = [], i;
			for (i = 0; i < value.length; i++) arr.push(redactTree(value[i], extraSecrets, depth + 1));
			return arr;
		}
		if (isObj(value)) {
			var out = {}, ks = Object.keys(value), j, k, v;
			for (j = 0; j < ks.length; j++) {
				k = ks[j];
				v = value[k];
				if (isSensitiveKeyName(k)) {
					out[k] = '[redacted]';
				} else if (includes(SAFE_DIGEST_OR_META_KEYS, k) && typeof v === 'string' && SHA256_RE.test(v)) {
					out[k] = v;
				} else {
					out[k] = redactTree(v, extraSecrets, depth + 1);
				}
			}
			return out;
		}
		return redactText(String(value), extraSecrets);
	}

	function sanitizeKvValue(key, val, secrets) {
		if (key === 'ss_subprof_ids') return redactText(nstr(val), secrets);
		if (isSensitiveKeyName(key)) return '[redacted]';
		if (val === null || val === undefined || typeof val === 'boolean' || typeof val === 'number') return val;
		if (isObj(val) || Array.isArray(val)) return redactTree(val, secrets, 0);
		var s = nstr(val);
		if (!s) return '';
		return sanitizeStringLeaf(s, secrets, 0, B64_TEXT_CONFIG_KEY_RE.test(key));
	}

	function getSanitizedKv(kv, extraSecrets) {
		var out = {}, ks, i, k;
		if (!isObj(kv)) return out;
		var secrets = collectSecretsFromKv(kv).concat(Array.isArray(extraSecrets) ? extraSecrets : []);
		ks = Object.keys(kv).sort();
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			out[k] = sanitizeKvValue(k, kv[k], secrets);
		}
		return out;
	}

	/* ---------------- Storage Schema & KV Decoding ---------------- */

	function detectStorageSchema(kv) {
		kv = isObj(kv) ? kv : {};
		if (String(kv.fss_data_schema || '') === '2') return 2;
		var ks = Object.keys(kv), i;
		for (i = 0; i < ks.length; i++) {
			if (/^fss_node_\d+$/.test(ks[i])) return 2;
		}
		return 1;
	}

	function parseJsonOrB64Json(raw) {
		var s = nstr(raw);
		if (!s) return {ok: true, value: null, empty: true};
		try {
			return {ok: true, value: JSON.parse(s), empty: false};
		} catch (e1) {
			var dec = b64DecodeStrict(s);
			if (!dec.ok) return {ok: false, value: null, empty: false, corruptBase64: true};
			try {
				return {ok: true, value: JSON.parse(dec.text), empty: false};
			} catch (e2) {
				return {ok: false, value: null, empty: false, corruptJson: true};
			}
		}
	}

	function parseRulesRaw(raw) {
		var s = nstr(raw);
		if (s === '') return {ok: true, rules: [], corrupt: false};
		var r = parseJsonOrB64Json(s);
		if (r.ok && Array.isArray(r.value)) return {ok: true, rules: r.value, corrupt: false};
		return {ok: false, rules: null, corrupt: true};
	}

	function extractNodesFromKv(kv) {
		kv = isObj(kv) ? kv : {};
		var schema = detectStorageSchema(kv);
		var nodesById = {};
		var order = [];
		var issues = [];
		var ks = Object.keys(kv), i, k, m, id, parsed, doc, ordRaw, parts, seenOrd;

		if (schema === 2) {
			for (i = 0; i < ks.length; i++) {
				k = ks[i];
				m = /^fss_node_([0-9]+)$/.exec(k);
				if (!m) continue;
				id = m[1];
				if (!CANON_ID_RE.test(id)) {
					issues.push({code: 'INVALID_NODE_ID', path: 'nodes.' + id, severity: 'error'});
					continue;
				}
				parsed = parseJsonOrB64Json(kv[k]);
				if (!parsed.ok || !isObj(parsed.value)) {
					issues.push({code: parsed.corruptBase64 ? 'CORRUPT_BASE64' : 'CORRUPT_NODE_JSON', path: 'nodes.' + id, severity: 'error'});
					continue;
				}
				doc = deepClone(parsed.value);
				doc._id = id;
				doc.type = nstr(doc.type !== undefined && doc.type !== null && doc.type !== '' ? doc.type : '0');
				nodesById[id] = doc;
			}
			ordRaw = trimStr(kv.fss_node_order || '');
			seenOrd = {};
			if (ordRaw) {
				parts = ordRaw.split(',');
				for (i = 0; i < parts.length; i++) {
					id = trimStr(parts[i]);
					if (!id) continue;
					if (own(seenOrd, id)) {
						issues.push({code: 'DUPLICATE_NODE_ORDER', path: 'node_order', severity: 'error'});
					} else {
						seenOrd[id] = true;
						order.push(id);
					}
					if (!own(nodesById, id)) {
						issues.push({code: 'MISSING_NODE_FOR_ORDER', path: 'nodes.' + id, severity: 'error'});
					}
				}
			}
			ks = Object.keys(nodesById).sort(function(a, b) { return Number(a) - Number(b); });
			for (i = 0; i < ks.length; i++) {
				if (!own(seenOrd, ks[i])) order.push(ks[i]);
			}
		} else {
			for (i = 0; i < ks.length; i++) {
				k = ks[i];
				m = /^ssconf_basic_(.+)_([0-9]{1,9})$/.exec(k);
				if (!m) continue;
				id = m[2];
				if (!CANON_ID_RE.test(id)) continue;
				if (!own(nodesById, id)) nodesById[id] = {_id: id};
				nodesById[id][m[1]] = nstr(kv[k]);
			}
			order = Object.keys(nodesById).sort(function(a, b) { return Number(a) - Number(b); });
			for (i = 0; i < order.length; i++) {
				id = order[i];
				nodesById[id].type = nstr(nodesById[id].type || '0');
			}
		}
		return {
			schema: schema,
			order: order,
			nodesById: nodesById,
			current: schema === 2 ? nstr(kv.fss_node_current || kv.ssconf_basic_node || '') : nstr(kv.ssconf_basic_node || ''),
			failover: schema === 2 ? nstr(kv.fss_node_failover_backup || kv.ss_failover_s4_3 || '') : nstr(kv.ss_failover_s4_3 || ''),
			issues: issues
		};
	}

	/* ---------------- Strict Content-Only Backup Parser ---------------- */

	function hasControlChars(s, allowTab) {
		var i, ch;
		for (i = 0; i < s.length; i++) {
			ch = s.charCodeAt(i);
			if (ch === 0 || ch === 127) return true;
			if (ch < 32) {
				if (allowTab && ch === 9) continue;
				return true;
			}
		}
		return false;
	}

	function isBinaryOrGzip(raw) {
		var s = nstr(raw);
		if (!s) return false;
		if (s.charCodeAt(0) === 0x1f && s.length > 1 && s.charCodeAt(1) === 0x8b) return true;
		if (s.indexOf('\u0000') !== -1) return true;
		if (s.length > 262 && s.slice(257, 262) === 'ustar') return true;
		return false;
	}

	function detectBackupFormat(rawContent) {
		if (Array.isArray(rawContent)) {
			if (rawContent.length >= 2 && rawContent[0] === 0x1f && rawContent[1] === 0x8b) return 'package';
			var hasNul = false, bi;
			for (bi = 0; bi < rawContent.length; bi++) if (rawContent[bi] === 0) { hasNul = true; break; }
			if (hasNul) return 'package';
			rawContent = bytesToUtf8(rawContent);
		}
		var s = nstr(rawContent);
		if (!s) return 'unknown';
		if (isBinaryOrGzip(s)) return 'package';
		var trimmed = s.replace(/^\uFEFF/, '').replace(/^[ \t\r\n]+/, '');
		if (!trimmed) return 'unknown';
		var ch = trimmed.charAt(0);
		if (ch === '{' || ch === '[') {
			if (/"format"\s*:\s*"fancyss-package"/.test(trimmed)) return 'package';
			return 'json';
		}
		return 'legacy';
	}

	function decodeLegacyToken(raw) {
		var n = raw.length, c, inner, pos, ch, nx, out = '', i;
		if (raw === '') return {ok: true, value: ''};
		c = raw.charAt(0);
		if (c === "'") {
			if (n < 2 || raw.charAt(n - 1) !== "'") return {ok: false, value: ''};
			inner = raw.slice(1, n - 1);
			pos = 0;
			while (pos < inner.length) {
				if (inner.slice(pos, pos + 4) === "'\\''") {
					out += "'";
					pos += 4;
				} else {
					ch = inner.charAt(pos);
					if (ch === "'") return {ok: false, value: ''};
					out += ch;
					pos += 1;
				}
			}
			if (hasControlChars(out, true)) return {ok: false, value: ''};
			return {ok: true, value: out};
		}
		if (c === '"') {
			if (n < 2 || raw.charAt(n - 1) !== '"') return {ok: false, value: ''};
			inner = raw.slice(1, n - 1);
			i = 0;
			while (i < inner.length) {
				ch = inner.charAt(i);
				if (ch === '\\') {
					if (i + 1 >= inner.length) return {ok: false, value: ''};
					nx = inner.charAt(i + 1);
					if (nx !== '"' && nx !== '\\') return {ok: false, value: ''};
					out += nx;
					i += 2;
				} else {
					if (ch === '"' || ch === '$' || ch === '\x60') return {ok: false, value: ''};
					out += ch;
					i += 1;
				}
			}
			if (hasControlChars(out, true)) return {ok: false, value: ''};
			return {ok: true, value: out};
		}
		for (i = 0; i < n; i++) {
			if (LEGACY_SAFE_UNQUOTED.indexOf(raw.charAt(i)) === -1) return {ok: false, value: ''};
		}
		return {ok: true, value: raw};
	}

	function parseLegacyScriptStrict(rawText) {
		var lines = nstr(rawText).split('\n');
		var pairs = {};
		var seen = {};
		var legacySourceOrder = [];
		var seenLineNode = {};
		var count = 0;
		var i, line, rest, eq, key, valRaw, dec, nm;

		for (i = 0; i < lines.length; i++) {
			line = lines[i].replace(/\r$/, '');
			if (hasControlChars(line, true)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'control_char'};
			}
			line = line.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
			if (line === '' || line.charAt(0) === '#' || line === 'source /koolshare/scripts/base.sh') {
				continue;
			}
			if (!/^dbus[ \t]+set[ \t]+/.test(line)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'non_data_statement'};
			}
			rest = line.replace(/^dbus[ \t]+set[ \t]+/, '');
			eq = rest.indexOf('=');
			if (eq <= 0) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'missing_equals'};
			}
			key = rest.slice(0, eq);
			if ((!/^(ss|ssconf|fss)_[A-Za-z0-9_]+$/.test(key) && !profileKey(key)) || key.length > 128) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'invalid_key'};
			}
			if (own(seen, key)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'duplicate_key'};
			}
			seen[key] = true;
			valRaw = rest.slice(eq + 1).replace(/[ \t]+$/, '');
			dec = decodeLegacyToken(valRaw);
			if (!dec.ok) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'unsafe_or_malformed_value'};
			}
			pairs[key] = dec.value;
			count += 1;
			nm = /^ssconf_basic_.+_([0-9]{1,9})$/.exec(key);
			if (nm && CANON_ID_RE.test(nm[1]) && !own(seenLineNode, nm[1])) {
				seenLineNode[nm[1]] = true;
				legacySourceOrder.push(nm[1]);
			}
		}
		if (count === 0) {
			return {ok: false, code: 'INVALID_INPUT', path: 'format', reason: 'empty_script'};
		}
		return {ok: true, pairs: pairs, legacySourceOrder: legacySourceOrder};
	}

	function isJsonScalarGlobal(v) {
		var t = typeof v;
		return v !== null && (t === 'string' || t === 'number' || t === 'boolean');
	}

	function isJsonScalarNode(v) {
		var t = typeof v;
		return v === null || t === 'string' || t === 'number' || t === 'boolean';
	}

	function hasNulDeep(v) {
		var i, ks;
		if (typeof v === 'string') return v.indexOf('\u0000') !== -1;
		if (Array.isArray(v)) {
			for (i = 0; i < v.length; i++) if (hasNulDeep(v[i])) return true;
			return false;
		}
		if (isObj(v)) {
			ks = Object.keys(v);
			for (i = 0; i < ks.length; i++) if (hasNulDeep(v[ks[i]])) return true;
		}
		return false;
	}

	function parseBackupContentInternal(rawContent, opts) {
		opts = isObj(opts) ? opts : {};
		var maxBytes = isUint(opts.maxBytes) ? opts.maxBytes : MAX_FILE_BYTES;
		var maxNodes = isUint(opts.maxNodes) ? opts.maxNodes : MAX_NODES;
		var bytes = Array.isArray(rawContent) ? rawContent : utf8ToBytes(nstr(rawContent));
		var byteCount = bytes.length;
		var fileDigest = sha256Hex(bytes);

		if (byteCount <= 0 || byteCount > maxBytes) {
			return {ok: false, code: 'INVALID_INPUT', path: 'byteCount', format: 'unknown', byteCount: byteCount, fileDigest: fileDigest, reason: 'size_out_of_range', writes: 0};
		}

		var detected = detectBackupFormat(Array.isArray(rawContent) ? rawContent : nstr(rawContent));
		if (detected === 'package') {
			return {ok: false, code: 'PLUGIN_PACKAGE_NOT_CONFIG', shellCode: 'INVALID_INPUT', path: 'format', format: 'package', byteCount: byteCount, fileDigest: fileDigest, reason: 'plugin_package_archive_rejected', writes: 0};
		}
		if (detected === 'unknown') {
			return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'unknown', byteCount: byteCount, fileDigest: fileDigest, reason: 'empty_or_unsupported', writes: 0};
		}

		var rawStr = Array.isArray(rawContent) ? bytesToUtf8(rawContent) : nstr(rawContent);
		var i, j, k, ks, gkv, nodesById, order, id, nraw, fks, curId, fbId, nextId, maxId;

		if (detected === 'json') {
			var cleanJson = rawStr.replace(/^\uFEFF/, '');
			if (hasDuplicateJsonKeyLocal(cleanJson)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'duplicate_json_key_or_syntax', writes: 0};
			}
			var doc;
			try {
				doc = JSON.parse(cleanJson);
			} catch (eParse) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'malformed_or_truncated_json', writes: 0};
			}
			if (!isObj(doc)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'root_not_object', writes: 0};
			}
			if (doc.format === 'fancyss-package') {
				return {ok: false, code: 'PLUGIN_PACKAGE_NOT_CONFIG', shellCode: 'INVALID_INPUT', path: 'format', format: 'package', byteCount: byteCount, fileDigest: fileDigest, reason: 'plugin_package_archive_rejected', writes: 0};
			}
			if (doc.format !== 'fancyss-backup' || String(doc.schema_version) !== '2') {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'unsupported_format_or_schema', writes: 0};
			}
			ks = Object.keys(doc);
			for (i = 0; i < ks.length; i++) {
				if (!includes(JSON_ALLOWED_TOP, ks[i])) {
					return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'unexpected_top_key', writes: 0};
				}
			}
			if (!isObj(doc.global)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'global', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'global_not_object', writes: 0};
			}
			var aclObj = doc.acl === undefined ? {} : doc.acl;
			if (!isObj(aclObj)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'global', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'acl_not_object', writes: 0};
			}
			if (hasNulDeep(doc)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'format', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'nul_byte', writes: 0};
			}
			var ss = nstr(doc.storage_schema !== undefined && doc.storage_schema !== null ? doc.storage_schema : '2');
			if (ss !== '1' && ss !== '2') {
				return {ok: false, code: 'INVALID_INPUT', path: 'storage_schema', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'bad_storage_schema', writes: 0};
			}
			if (!Array.isArray(doc.nodes) || doc.nodes.length > maxNodes) {
				return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_nodes_array', writes: 0};
			}
			if (!Array.isArray(doc.node_order)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'node_order', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_node_order', writes: 0};
			}
			gkv = {};
			ks = Object.keys(doc.global);
			for (i = 0; i < ks.length; i++) {
				k = ks[i];
				if ((!ID_KEY_RE.test(k) && !profileKey(k)) || !isJsonScalarGlobal(doc.global[k])) {
					return {ok: false, code: 'INVALID_INPUT', path: 'global', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_global_entry', writes: 0};
				}
				gkv[k] = String(doc.global[k]);
			}
			ks = Object.keys(aclObj);
			for (i = 0; i < ks.length; i++) {
				k = ks[i];
				if (!ID_KEY_RE.test(k) || !isJsonScalarGlobal(aclObj[k])) {
					return {ok: false, code: 'INVALID_INPUT', path: 'global', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_acl_entry', writes: 0};
				}
				gkv[k] = String(aclObj[k]);
			}

			nodesById = {};
			var ids = [], seenIds = {};
			for (i = 0; i < doc.nodes.length; i++) {
				nraw = doc.nodes[i];
				if (!isObj(nraw)) {
					return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'node_not_object', writes: 0};
				}
				fks = Object.keys(nraw);
				var cleanNode = {};
				for (j = 0; j < fks.length; j++) {
					k = fks[j];
					if (!NODE_FIELD_KEY_RE.test(k) || !isJsonScalarNode(nraw[k])) {
						return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_node_field', writes: 0};
					}
					if (nraw[k] !== null) cleanNode[k] = String(nraw[k]);
				}
				id = nstr(cleanNode._id);
				var typ = cleanNode.type !== undefined ? String(cleanNode.type) : '0';
				if (!CANON_ID_RE.test(id) || !/^[0-9]{1,2}$/.test(typ) || own(seenIds, id)) {
					return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'invalid_or_dup_node_id', writes: 0};
				}
				seenIds[id] = true;
				ids.push(id);
				cleanNode._id = id;
				cleanNode.type = typ;
				nodesById[id] = cleanNode;
			}
			order = [];
			var seenOrd = {};
			for (i = 0; i < doc.node_order.length; i++) {
				id = String(doc.node_order[i]);
				if (!CANON_ID_RE.test(id) || own(seenOrd, id)) {
					return {ok: false, code: 'INVALID_INPUT', path: 'node_order', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'duplicate_or_bad_order', writes: 0};
				}
				seenOrd[id] = true;
				order.push(id);
			}
			var sortedOrd = order.slice().sort(function(a, b) { return Number(a) - Number(b); });
			var sortedIds = ids.slice().sort(function(a, b) { return Number(a) - Number(b); });
			if (sortedOrd.length !== sortedIds.length) {
				return {ok: false, code: 'INVALID_INPUT', path: 'node_order', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'order_node_mismatch', writes: 0};
			}
			for (i = 0; i < sortedOrd.length; i++) {
				if (sortedOrd[i] !== sortedIds[i]) {
					return {ok: false, code: 'INVALID_INPUT', path: 'node_order', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'order_node_mismatch', writes: 0};
				}
			}
			curId = nstr(doc.node_current);
			fbId = nstr(doc.node_failover_backup);
			if (hasControlChars(curId, false) || hasControlChars(fbId, false)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'node_current', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'control_char_in_current', writes: 0};
			}
			maxId = 0;
			for (i = 0; i < order.length; i++) if (Number(order[i]) > maxId) maxId = Number(order[i]);
			nextId = doc.node_next_id !== undefined && doc.node_next_id !== null ? String(doc.node_next_id) : String(maxId + 1);
			if (!/^[0-9]{1,10}$/.test(nextId)) {
				return {ok: false, code: 'INVALID_INPUT', path: 'node_next_id', format: 'json', byteCount: byteCount, fileDigest: fileDigest, reason: 'bad_next_id', writes: 0};
			}

			return {
				ok: true,
				format: 'json',
				sourceKind: 'json',
				storageSchema: ss,
				pluginVersion: nstr(doc.plugin_version || ''),
				createdAt: nstr(doc.created_at || ''),
				byteCount: byteCount,
				fileDigest: fileDigest,
				globalKv: gkv,
				order: order,
				legacySourceOrder: order.slice(),
				nodesById: nodesById,
				current: curId,
				failover: fbId,
				nextId: nextId
			};
		}

		/* Legacy .sh script parsing */
		var leg = parseLegacyScriptStrict(rawStr);
		if (!leg.ok) {
			return {
				ok: false, code: leg.code, path: leg.path, format: 'legacy',
				byteCount: byteCount, fileDigest: fileDigest, reason: leg.reason, writes: 0
			};
		}
		var pairs = leg.pairs;
		var pKeys = Object.keys(pairs);
		nodesById = {};
		gkv = {};
		var nm, field;
		for (i = 0; i < pKeys.length; i++) {
			k = pKeys[i];
			nm = /^ssconf_basic_(.+)_([0-9]{1,9})$/.exec(k);
			if (nm) {
				field = nm[1];
				id = nm[2];
				if (!CANON_ID_RE.test(id) || !NODE_FIELD_KEY_RE.test(field)) {
					return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'legacy', byteCount: byteCount, fileDigest: fileDigest, reason: 'bad_legacy_node_key', writes: 0};
				}
				if (!own(nodesById, id)) nodesById[id] = {};
				nodesById[id][field] = pairs[k];
			} else {
				gkv[k] = pairs[k];
			}
		}
		order = Object.keys(nodesById).sort(function(a, b) { return Number(a) - Number(b); });
		if (order.length > maxNodes) {
			return {ok: false, code: 'INVALID_INPUT', path: 'nodes', format: 'legacy', byteCount: byteCount, fileDigest: fileDigest, reason: 'too_many_nodes', writes: 0};
		}
		maxId = 0;
		for (i = 0; i < order.length; i++) {
			id = order[i];
			nodesById[id]._id = id;
			nodesById[id].type = nstr(nodesById[id].type || '0');
			if (Number(id) > maxId) maxId = Number(id);
		}
		return {
			ok: true,
			format: 'legacy',
			sourceKind: 'legacy',
			storageSchema: '1',
			pluginVersion: nstr(gkv.ss_basic_version_local || gkv.ss_basic_version || ''),
			createdAt: '',
			byteCount: byteCount,
			fileDigest: fileDigest,
			globalKv: gkv,
			order: order,
			legacySourceOrder: leg.legacySourceOrder.slice(),
			nodesById: nodesById,
			current: nstr(gkv.ssconf_basic_node || ''),
			failover: nstr(gkv.ss_failover_s4_3 || ''),
			nextId: String(maxId + 1)
		};
	}

	/* Strictly redacted public parser wrapper — NEVER returns plaintext secrets! */
	function parseBackupContent(rawContent, opts) {
		var raw = parseBackupContentInternal(rawContent, opts);
		if (!raw.ok) return redactTree(raw, isObj(opts) && Array.isArray(opts.secrets) ? opts.secrets : []);
		var secrets = collectSecretsFromKv(raw.globalKv);
		var seen = {}, i, id;
		for (i = 0; i < raw.order.length; i++) collectSecretsFromNodeDoc(raw.nodesById[raw.order[i]], secrets, seen);
		if (isObj(opts) && Array.isArray(opts.secrets)) secrets = secrets.concat(opts.secrets);
		var safeNodes = {};
		for (i = 0; i < raw.order.length; i++) {
			id = raw.order[i];
			safeNodes[id] = redactTree(raw.nodesById[id], secrets);
		}
		return redactTree({
			ok: true,
			format: raw.format,
			sourceKind: raw.sourceKind,
			storageSchema: raw.storageSchema,
			pluginVersion: raw.pluginVersion,
			createdAt: raw.createdAt,
			byteCount: raw.byteCount,
			fileDigest: raw.fileDigest,
			globalKv: getSanitizedKv(raw.globalKv, secrets),
			order: raw.order.slice(),
			legacySourceOrder: raw.legacySourceOrder.slice(),
			nodesById: safeNodes,
			current: raw.current,
			failover: raw.failover,
			nextId: raw.nextId
		}, secrets);
	}

	/* ---------------- Preflight Inspection & Diff Engine ---------------- */

	function bindingFor(val, kind) {
		var v = nstr(val);
		if (v === '') return kind === 'front' ? 'inherit' : 'empty';
		if (CANON_ID_RE.test(v)) return 'fixed';
		if (v === 'follow') return 'follow';
		if (v === 'inherit') return 'inherit';
		if (v === 'NONE' || v === 'none') return 'none';
		if (v === 'direct') return 'direct';
		if (v === 'reject') return 'reject';
		return 'invalid';
	}

	function makeRefObj(val, kind) {
		var s = nstr(val);
		return {value: s, binding: bindingFor(s, kind)};
	}

	function walkDialerChain(nodesById, cur, seen, depth) {
		if (typeof cur !== 'string' || !CANON_ID_RE.test(cur)) return 'ok';
		if (includes(seen, cur)) return 'cycle';
		if (depth >= 8) return 'deep';
		var next = (own(nodesById, cur) && nodesById[cur]._dialer_proxy) ? String(nodesById[cur]._dialer_proxy) : '';
		return walkDialerChain(nodesById, next, seen.concat([cur]), depth + 1);
	}

	function isPureAaaaNode(nodeDoc) {
		if (!isObj(nodeDoc)) return false;
		if (String(nodeDoc._addr_family || '').toLowerCase() === 'aaaa_only') return true;
		if (String(nodeDoc.nodeA || '') === '0' && Number(nodeDoc.nodeAAAA || 0) > 0) return true;
		var srv = trimStr(nodeDoc.server || nodeDoc.hy2_server || nodeDoc.anytls_server || nodeDoc.naive_server || '');
		if (srv && !IPV4_RE.test(srv) && IPV6_LITERAL_RE.test(srv) && srv.indexOf(':') !== -1) return true;
		return false;
	}

	function parseIpv4OrCidr(raw) {
		var s = trimStr(raw);
		if (!s) return null;
		var slash = s.indexOf('/');
		if (slash === -1) {
			return IPV4_RE.test(s) ? {ip: s, cidr: false} : null;
		}
		var ipPart = s.slice(0, slash);
		var prefixPart = s.slice(slash + 1);
		if (!IPV4_RE.test(ipPart) || !/^[0-9]{1,2}$/.test(prefixPart)) return null;
		var pNum = parseInt(prefixPart, 10);
		if (pNum < 0 || pNum > 32) return null;
		return {ip: ipPart, cidr: true, prefix: pNum};
	}

	function normMac(raw) {
		var s = trimStr(raw).replace(/-/g, ':').toLowerCase();
		return MAC_RE.test(s) ? s : '';
	}

	/* Strict 3.6.10 ss_acl_match classification aligned with fancyss/res/fss4-acl.js:320-415 */
	function analyzeAclRows(kv) {
		kv = isObj(kv) ? kv : {};
		var indices = {}, ks = Object.keys(kv), i, m, idx, rows = [];
		for (i = 0; i < ks.length; i++) {
			m = /^ss_acl_(ip|mac|name|mode|port|match)_([0-9]+)$/.exec(ks[i]);
			if (m) indices[m[2]] = true;
		}
		var idxList = Object.keys(indices).sort(function(a, b) { return Number(a) - Number(b); });
		var matchCount = 0, emptyMatchCount = 0;
		var macIpOnlyCounts = {};
		var emptyIpMacOnlyRows = [], singleIpComboRows = [], sameMacDualIpOnlyRows = [], invalidRows = [];

		for (i = 0; i < idxList.length; i++) {
			idx = idxList[i];
			var hasMatchKey = own(kv, 'ss_acl_match_' + idx);
			var matchVal = hasMatchKey ? nstr(kv['ss_acl_match_' + idx]) : '';
			var ipVal = trimStr(kv['ss_acl_ip_' + idx] || '');
			var macRaw = trimStr(kv['ss_acl_mac_' + idx] || '');
			var macVal = normMac(macRaw);
			var ipP = parseIpv4OrCidr(ipVal);
			var modeVal = trimStr(kv['ss_acl_mode_' + idx] || '');
			var portVal = trimStr(kv['ss_acl_port_' + idx] || '');
			if (hasMatchKey) {
				matchCount += 1;
				if (matchVal === '') emptyMatchCount += 1;
			}
			var effMatch = matchVal === '' ? 'auto' : matchVal;
			var rowValid = true, errCode = null, errDetail = null;

			if (!includes(['', 'mac', 'ip', 'ip_mac'], matchVal)) {
				rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_match_mode';
			} else if (matchVal === 'mac') {
				if (macRaw !== '' && macVal === '') { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_mac'; }
				else if (ipVal !== '' && ipP === null) { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_optional_ip'; }
				else if (macVal === '' && (ipP === null || ipP.cidr)) { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'missing_mac'; }
			} else if (matchVal === 'ip') {
				if (ipP === null) { rowValid = false; errCode = 'ACL_INVALID'; errDetail = ipVal === '' ? 'missing_ip' : 'invalid_ip'; }
			} else if (matchVal === 'ip_mac') {
				if (ipVal === '') { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'missing_ip'; }
				else if (ipVal.indexOf('/') !== -1) { rowValid = false; errCode = 'HOST_REQUIRED'; errDetail = 'cidr_not_allowed'; }
				else if (ipP === null) { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_ip'; }
				else if (macRaw === '') { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'missing_mac'; }
				else if (macVal === '') { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_mac'; }
			} else {
				/* matchVal === '' (auto): empty IP is INVALID (missing_ip), NEVER valid emptyIpMacOnly! */
				if (ipP === null) { rowValid = false; errCode = 'ACL_INVALID'; errDetail = ipVal === '' ? 'missing_ip' : 'invalid_ip'; }
				else if (!ipP.cidr && macRaw !== '' && macVal === '') { rowValid = false; errCode = 'ACL_INVALID'; errDetail = 'invalid_mac'; }
			}

			var emptyIpMacOnly = rowValid && matchVal === 'mac' && ipVal === '' && macVal !== '';
			var singleIpCombo = rowValid && ipP !== null && !ipP.cidr && macVal !== '' && (matchVal === 'ip_mac' || matchVal === '');
			if (!rowValid) invalidRows.push({index: idx, code: errCode, detail: errDetail});
			if (emptyIpMacOnly) emptyIpMacOnlyRows.push(idx);
			if (singleIpCombo) singleIpComboRows.push(idx);
			if (rowValid && matchVal === 'ip' && macVal !== '' && ipP !== null) {
				if (!own(macIpOnlyCounts, macVal)) macIpOnlyCounts[macVal] = [];
				macIpOnlyCounts[macVal].push(idx);
			}
			rows.push({
				index: idx,
				match: matchVal,
				effectiveMatch: effMatch,
				hasMatchKey: hasMatchKey,
				hasIp: ipVal !== '',
				isCidr: Boolean(ipP && ipP.cidr),
				hasMac: macVal !== '',
				mode: modeVal,
				ports: portVal,
				valid: rowValid,
				errorCode: errCode,
				errorDetail: errDetail,
				emptyIpMacOnly: emptyIpMacOnly,
				singleIpCombo: singleIpCombo,
				sameMacDualIpOnly: false
			});
		}
		var mk, mks = Object.keys(macIpOnlyCounts);
		for (i = 0; i < mks.length; i++) {
			mk = mks[i];
			if (macIpOnlyCounts[mk].length >= 2) {
				for (var r = 0; r < rows.length; r++) {
					if (includes(macIpOnlyCounts[mk], rows[r].index)) {
						rows[r].sameMacDualIpOnly = true;
						sameMacDualIpOnlyRows.push(rows[r].index);
					}
				}
			}
		}
		return {
			matchCount: matchCount,
			emptyMatchCount: emptyMatchCount,
			defaultMode: nstr(kv.ss_acl_default_mode || ''),
			defaultPorts: nstr(kv.ss_acl_default_ports || kv.ss_acl_default_port || ''),
			legacyDefaultPortAlias: !own(kv, 'ss_acl_default_ports') && own(kv, 'ss_acl_default_port'),
			rowCount: rows.length,
			emptyIpMacOnlyRows: emptyIpMacOnlyRows,
			sameMacDualIpOnlyRows: sameMacDualIpOnlyRows,
			singleIpComboRows: singleIpComboRows,
			invalidRows: invalidRows,
			rows: rows
		};
	}

	function analyzeSubscriptions(kv) {
		kv = isObj(kv) ? kv : {};
		var idsRaw = trimStr(kv.ss_subprof_ids || '');
		var profileIds = idsRaw ? uniqStr(idsRaw.split(',')) : [];
		var schedKeys = [], ks = Object.keys(kv).sort(), i, k;
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			if (/^(ss_basic_rule_update|ss_reboot_check|ss_basic_online_links_gfw|ss_basic_lt_cru|ss_subprof_.*_schedule|submgr_profile_schedule)/.test(k)) {
				schedKeys.push(k);
			}
		}
		return {
			profileIds: profileIds,
			profileCount: profileIds.length,
			hasLegacyLinks: Boolean(trimStr(kv.ss_online_links || '') || trimStr(kv.ss_basic_subscription_url || '')),
			scheduleKeys: schedKeys,
			cronRebootEnabled: nstr(kv.ss_reboot_check || '0') !== '0',
			ruleUpdateEnabled: nstr(kv.ss_basic_rule_update || '0') === '1',
			secretsRedacted: true
		};
	}

	function repairTargetForIssue(code, path) {
		if (code === 'OLD_PROGRAM_UNAVAILABLE') return {targetHash: '#update', field: 'plugin_version', label: '版本与规则（确认旧程序与依赖）'};
		if (code === 'NO_SPACE') return {targetHash: '#main', field: 'space', label: '记录与回退（清理磁盘空间后重试）'};
		if (code === 'FULL_ONLY_ACTIVE_REF' || code === 'FULL_ONLY_QUARANTINED' || code === 'UNSUPPORTED_PROTOCOL_TYPE' || code === 'ACTIVE_UNSUPPORTED') {
			return {targetHash: '#nodes', field: 'nodes', label: '节点库（查看受限协议并替换活动引用）'};
		}
		if (code === 'IDENTITY_CONFLICT' || code === 'IDENTITY_MISSING' || code === 'IDENTITY_MISMATCH' || code === 'MERGE_CONFLICT' || code === 'TOMBSTONE_REUSED') {
			return {targetHash: '#nodes', field: 'identity', label: '节点库（确认节点身份与冲突项）'};
		}
		if (code === 'FRONT_CHAIN_CYCLE' || code === 'FRONT_CHAIN_TOO_DEEP' || code === 'CHAIN_CYCLE' || code === 'CHAIN_DEPTH' || code === 'FRONT_DANGLING' || code === 'INVALID_FRONT_TARGET') {
			return {targetHash: '#config', field: '_dialer_proxy', label: '节点配置（断开或修复前置代理链）'};
		}
		if (code === 'INVALID_DNS_PLAN') return {targetHash: '#dns', field: 'ss_basic_dns_plan', label: 'DNS 方案（修正主方案）'};
		if (code === 'ACL_INVALID' || code === 'HOST_REQUIRED') return {targetHash: '#acl', field: path || 'ss_acl_match', label: '访问控制（修正设备匹配方式或 IP/MAC）'};
		if (path === 'ss_basic_proxy_ipv6_node') return {targetHash: '#dual', field: 'ss_basic_proxy_ipv6_node', label: 'IPv6（重新选择 IPv6 出口）'};
		if (path === 'ss_basic_block_webrtc_node') return {targetHash: '#rtc', field: 'ss_basic_block_webrtc_node', label: 'WebRTC（重新选择转发节点）'};
		if (code === 'DANGLING_RULE_REF' || code === 'INVALID_SHUNT_RULES' || code === 'CAPABILITY_LOSS' || path === 'ss_basic_shunt_default_node' || path === 'ss_basic_shunt_default_dialer_node') {
			return {targetHash: '#rules', field: path || 'ss_basic_shunt_rules', label: '规则与出口（修复失效或不支持分流的节点引用）'};
		}
		return {targetHash: '#nodes', field: path || 'nodes', label: '节点库（核对当前与备用节点）'};
	}

	function buildRefsViewFromKv(kv, pkgType, uidMap) {
		kv = isObj(kv) ? kv : {};
		var nInfo = extractNodesFromKv(kv);
		var order = nInfo.order;
		var nb = nInfo.nodesById;
		var nodes = [], extras = {}, fronts = {}, slots = [], i, id, nd;

		function uidOf(locStr) {
			if (!locStr || !CANON_ID_RE.test(locStr) || !own(nb, locStr)) return null;
			var lNum = Number(locStr);
			var docIdent = nstr(nb[locStr]._identity || '');
			if (Array.isArray(uidMap)) {
				for (var u = 0; u < uidMap.length; u++) {
					var um = uidMap[u];
					if (!isObj(um) || Number(um.locator) !== lNum || !um.uid) continue;
					if (um.identity && docIdent && String(um.identity) !== docIdent) continue;
					return String(um.uid);
				}
			}
			return 'loc:' + locStr;
		}
		function identOf(locStr) {
			return (locStr && own(nb, locStr) && nb[locStr]._identity) ? String(nb[locStr]._identity) : '';
		}
		function pushSlot(owner, role, family, active, valStr, frontStr, kind) {
			var b = bindingFor(valStr, kind);
			if (b === 'empty') return;
			var fMode = bindingFor(frontStr || '', 'front');
			var fNorm = fMode === 'fixed' ? 'fixed' : (fMode === 'none' ? 'none' : 'inherit');
			slots.push({
				owner: owner,
				role: role,
				family: family,
				active: Boolean(active),
				binding: b === 'invalid' ? 'fixed' : b,
				uid: CANON_ID_RE.test(valStr) ? uidOf(valStr) : null,
				locator: CANON_ID_RE.test(valStr) ? Number(valStr) : null,
				front: fNorm,
				frontUid: CANON_ID_RE.test(frontStr || '') ? uidOf(frontStr) : null
			});
			if (fNorm === 'fixed' && CANON_ID_RE.test(frontStr || '')) {
				fronts[owner + '|' + role + '|' + family] = {
					mode: 'fixed',
					loc: Number(frontStr),
					ident: identOf(frontStr)
				};
			}
		}

		for (i = 0; i < order.length; i++) {
			id = order[i];
			nd = nb[id];
			var tStr = nstr(nd.type || '0');
			nodes.push({
				uid: uidOf(id),
				locator: Number(id),
				source: (nstr(nd._source) === 'subscribe' || nstr(nd._profile_id) !== '') ? 'subscribe' : 'local',
				identity: nstr(nd._identity || '') || null,
				type: Number(tStr),
				state: 'ready'
			});
			extras[id] = {
				ssObfs: nstr(nd.ss_obfs || ''),
				dialerRaw: nstr(nd._dialer_proxy || ''),
				dialerIdent: nstr(nd._dialer_proxy_identity || '')
			};
		}

		var defNode = nstr(kv.ss_basic_shunt_default_node || '');
		var defFront = nstr(kv.ss_basic_shunt_default_dialer_node || '');
		var v6Node = nstr(kv.ss_basic_proxy_ipv6_node || '');
		var rtcOn = nstr(kv.ss_basic_block_webrtc || '0') === '1' && nstr(kv.ss_basic_block_webrtc_action || 'reject') === 'proxy';
		var rtcNode = nstr(kv.ss_basic_block_webrtc_node || '');

		pushSlot('sys', 'system', 'both', true, nInfo.current, '', 'system');
		pushSlot('bk', 'backup', 'both', Boolean(nInfo.failover), nInfo.failover, '', 'failover');
		pushSlot('def', 'fallback', 'both', Boolean(defNode), defNode, defFront, 'fallback');
		pushSlot('sys', 'ipv6', '6', nstr(kv.ss_basic_proxy_ipv6 || '0') === '1', v6Node, '', 'ipv6Node');
		pushSlot('rtc', 'webrtc', 'both', rtcOn, rtcNode, '', 'webrtc');

		var rulesRes = parseRulesRaw(kv.ss_basic_shunt_rules || '');
		if (rulesRes.ok && Array.isArray(rulesRes.rules)) {
			for (i = 0; i < rulesRes.rules.length; i++) {
				var rObj = rulesRes.rules[i];
				if (!isObj(rObj)) continue;
				var rOwner = nstr(rObj.id || ('rule_' + i)).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 48) || ('rule_' + i);
				var rActive = rObj.enabled !== false && nstr(rObj.enabled !== undefined ? rObj.enabled : 1) !== '0';
				if (rObj.target_node_id !== undefined && rObj.target_node_id !== null && String(rObj.target_node_id) !== '') {
					pushSlot(rOwner, 'service', '4', rActive, String(rObj.target_node_id), nstr(rObj.dialer_node_id || ''), 'rule');
				}
				if (nstr(rObj.ipv6_mode || 'inherit') === 'node' && rObj.ipv6_node_id !== undefined && rObj.ipv6_node_id !== null && String(rObj.ipv6_node_id) !== '') {
					pushSlot(rOwner, 'service', '6', rActive, String(rObj.ipv6_node_id), nstr(rObj.ipv6_dialer_node_id || ''), 'rule');
				}
			}
		}

		return {
			nodes: nodes,
			refs: slots,
			extras: extras,
			fronts: fronts,
			kvFlags: {mode: nstr(kv.ss_basic_mode || '')},
			state: nInfo.issues.length > 0 ? 'invalid' : 'ok'
		};
	}

	function runPostRestoreReferenceRecheck(postKv, edition, uidMap, loadedEvidenceOpt, epochOpt) {
		var nInfo = extractNodesFromKv(postKv);
		var nb = nInfo.nodesById;
		var idSet = {}, i, id, nd;
		for (i = 0; i < nInfo.order.length; i++) idSet[nInfo.order[i]] = true;
		var supTypes = edition === 'lite' ? ['0', '1', '3', '4', '5', '8', '10'] : ['0', '1', '3', '4', '5', '6', '7', '8', '9', '10'];
		var issues = [];
		function addRecheckIssue(code, path) {
			var rep = repairTargetForIssue(code, path);
			issues.push({code: code, path: path, severity: 'error', repairTarget: rep.label, repairHash: rep.targetHash});
		}
		if (nInfo.current !== '' && !own(idSet, nInfo.current)) addRecheckIssue('DANGLING_CURRENT_REF', 'node_current');
		if (nInfo.failover !== '' && !own(idSet, nInfo.failover)) addRecheckIssue('DANGLING_FAILOVER_REF', 'node_failover_backup');
		var ptrFields = [
			{f: 'ss_basic_shunt_default_node', k: 'fallback'},
			{f: 'ss_basic_shunt_default_dialer_node', k: 'front'},
			{f: 'ss_basic_proxy_ipv6_node', k: 'ipv6Node'}
		];
		for (i = 0; i < ptrFields.length; i++) {
			var pv = nstr(postKv[ptrFields[i].f] || '');
			if (bindingFor(pv, ptrFields[i].k) === 'fixed' && !own(idSet, pv)) addRecheckIssue('DANGLING_NODE_REF', ptrFields[i].f);
		}
		if (nstr(postKv.ss_basic_block_webrtc || '0') === '1' && nstr(postKv.ss_basic_block_webrtc_action || 'reject') === 'proxy') {
			var wv = nstr(postKv.ss_basic_block_webrtc_node || '');
			if (CANON_ID_RE.test(wv) && !own(idSet, wv)) addRecheckIssue('DANGLING_NODE_REF', 'ss_basic_block_webrtc_node');
		}
		var rr = parseRulesRaw(postKv.ss_basic_shunt_rules || '');
		var activeRuleTargets = [];
		if (!rr.ok) {
			addRecheckIssue('INVALID_SHUNT_RULES', 'ss_basic_shunt_rules');
		} else {
			for (i = 0; i < rr.rules.length; i++) {
				var ro = rr.rules[i];
				if (!isObj(ro)) continue;
				var act = ro.enabled !== false && nstr(ro.enabled !== undefined ? ro.enabled : 1) !== '0';
				if (!act) continue;
				var rks = ['target_node_id', 'dialer_node_id', 'ipv6_dialer_node_id'];
				if (nstr(ro.ipv6_mode || 'inherit') === 'node') rks.push('ipv6_node_id');
				for (var j = 0; j < rks.length; j++) {
					var tv = nstr(ro[rks[j]] || '');
					if (CANON_ID_RE.test(tv)) {
						activeRuleTargets.push(tv);
						if (!own(idSet, tv)) addRecheckIssue('DANGLING_RULE_REF', 'ss_basic_shunt_rules');
					}
				}
			}
		}
		var activeIds = uniqStr([nInfo.current, nInfo.failover, nstr(postKv.ss_basic_shunt_default_node || ''),
			nstr(postKv.ss_basic_shunt_default_dialer_node || ''), nstr(postKv.ss_basic_proxy_ipv6_node || ''),
			(nstr(postKv.ss_basic_block_webrtc || '0') === '1' && nstr(postKv.ss_basic_block_webrtc_action || 'reject') === 'proxy') ? nstr(postKv.ss_basic_block_webrtc_node || '') : ''
		].concat(activeRuleTargets));
		for (i = 0; i < nInfo.order.length; i++) {
			id = nInfo.order[i];
			nd = nb[id];
			if (!includes(supTypes, nstr(nd.type || '0')) && includes(activeIds, id)) {
				addRecheckIssue('FULL_ONLY_ACTIVE_REF', 'nodes.' + id);
			}
			var cw = walkDialerChain(nb, nstr(nd._dialer_proxy || ''), [id], 1);
			if (cw === 'cycle') addRecheckIssue('FRONT_CHAIN_CYCLE', 'dialer');
			if (cw === 'deep') addRecheckIssue('FRONT_CHAIN_TOO_DEEP', 'dialer');
		}
		if (Refs && typeof Refs.computeRefsPlanModel === 'function') {
			try {
				var pView = buildRefsViewFromKv(postKv, edition, uidMap);
				var loadedArg = (isObj(loadedEvidenceOpt) && loadedEvidenceOpt.verified === true)
					? {kvProvided: true, view: pView, evidence: loadedEvidenceOpt, kvDigest: sha256Hex(canonicalJson(postKv))}
					: {kvProvided: false, view: null, evidence: null};
				var rp = Refs.computeRefsPlanModel({
					req: {op: 'restore', subjects: [], nextEdition: edition, draftRefs: [], epoch: epochOpt || {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 0, loadedRevision: 0, resourceDigest: 'r0', capabilityDigest: 'c0'}},
					sim: {restoreNodes: pView.nodes},
					saved: pView,
					loaded: loadedArg,
					edition: edition,
					anytlsUdp: '0',
					roleBindings: {},
					metaUidMap: Array.isArray(uidMap) ? uidMap : []
				});
				if (rp && Array.isArray(rp.issues)) {
					for (i = 0; i < rp.issues.length; i++) {
						var rCode = nstr(rp.issues[i] && rp.issues[i].code);
						if (includes(REFS_BLOCKING_CODES, rCode)) {
							addRecheckIssue(rCode, nstr(rp.issues[i].path || 'refs'));
						}
					}
				}
			} catch (eRc) {}
		}
		var repTargets = [], rSeen = {};
		for (i = 0; i < issues.length; i++) {
			var rk = issues[i].repairHash + '|' + issues[i].code;
			if (!own(rSeen, rk)) {
				rSeen[rk] = true;
				repTargets.push({code: issues[i].code, path: issues[i].path, targetHash: issues[i].repairHash, label: issues[i].repairTarget});
			}
		}
		return {
			checked: true,
			ok: issues.length === 0,
			recheckedAfterRestore: true,
			unresolvedActiveRefs: issues.length,
			issues: issues,
			repairTargets: repTargets
		};
	}

	function inspectBackupPreflightInternal(rawContent, opts) {
		opts = isObj(opts) ? opts : {};
		var currentKv = isObj(opts.currentKv) ? opts.currentKv : {};
		var pkgType = String(opts.pkgType || opts.edition || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var storeSchema = opts.storeSchema !== undefined ? Number(opts.storeSchema) : detectStorageSchema(currentKv);
		var uidMap = Array.isArray(opts.uidMap) ? opts.uidMap : [];
		var hiddenQuarantined = Array.isArray(opts.hiddenQuarantined) ? opts.hiddenQuarantined : [];
		var oldProgramOpt = isObj(opts.oldProgram) ? opts.oldProgram : {};
		var oldBinaryRecoverable = oldProgramOpt.oldBinaryRecoverable === undefined ? true : Boolean(oldProgramOpt.oldBinaryRecoverable);
		var oldDependencies = oldProgramOpt.oldDependencies === undefined ? true : Boolean(oldProgramOpt.oldDependencies);
		var extraSecrets = collectSecretsFromKv(currentKv).concat(Array.isArray(opts.secrets) ? opts.secrets : []);

		var parsed = parseBackupContentInternal(rawContent, opts);
		if (!parsed.ok) {
			var errRepair = parsed.code === 'PLUGIN_PACKAGE_NOT_CONFIG'
				? {targetHash: '#backup', field: 'ss_file', label: '插件打包归档不是配置备份，请选择 JSON 或旧版 SH 配置文件'}
				: {targetHash: '#backup', field: 'ss_file', label: '文件解析失败，请重新导出或检查文件完整性'};
			return {
				candidateKv: null,
				uploadSecrets: [],
				publicResult: redactTree({
					ok: false,
					state: 'invalid',
					allowed: false,
					autoRepair: false,
					silentFallback: false,
					readable: false,
					format: parsed.format || 'unknown',
					byteCount: parsed.byteCount || 0,
					fileDigest: parsed.fileDigest || '',
					candidateDigest: null,
					pkgType: pkgType,
					sourceVersion: '',
					createdAt: '',
					storageSchema: String(storeSchema),
					containsSecrets: false,
					businessWrites: 0,
					writes: 0,
					clears: 0,
					code: parsed.code,
					shellCode: parsed.shellCode || parsed.code,
					path: parsed.path || 'format',
					reason: parsed.reason || 'invalid_input',
					summary: null,
					diff: null,
					issues: [{code: parsed.code, path: parsed.path || 'format', severity: 'error', repairTarget: errRepair.label, repairHash: errRepair.targetHash}],
					losses: [],
					lossDetails: [],
					quarantinedNodeIds: [],
					filteredKeys: [],
					defaultsApplied: [],
					repairTargets: [errRepair],
					roleMigrationCheck: null,
					referenceCheck: null
				}, extraSecrets)
			};
		}

		var g0 = parsed.globalKv || {};
		var order = parsed.order || [];
		var nb = parsed.nodesById || {};
		var idSet = {}, i, k, id, nd;
		for (i = 0; i < order.length; i++) idSet[order[i]] = true;

		/* Collect secrets from parsed backup once (no re-parse!) */
		var uploadSecrets = collectSecretsFromKv(g0);
		var nodeSecSeen = {};
		for (i = 0; i < order.length; i++) collectSecretsFromNodeDoc(nb[order[i]], uploadSecrets, nodeSecSeen);
		var parsedSecrets = extraSecrets.concat(uploadSecrets);

		/* Build clean global KV + candidate KV mirroring ss_fss4_backup.sh FSS4_BAK_JQ_REPORT */
		var gKeys = Object.keys(g0);
		var filteredKeys = [];
		var gClean = {};
		for (i = 0; i < gKeys.length; i++) {
			k = gKeys[i];
			var isDrop = /^fss_node_[0-9]+$/.test(k) || k === 'fss_node_order' || k === 'fss_node_next_id' ||
				includes(INTERNAL_DROP_KEYS, k) || k === 'ss_acl_default_port' ||
				(storeSchema === 2 ? (k === 'ssconf_basic_node' || k === 'ss_failover_s4_3') : (k === 'fss_node_current' || k === 'fss_node_failover_backup'));
			if (includes(INTERNAL_DROP_KEYS, k) || k === 'ss_acl_default_port') filteredKeys.push(k);
			if (!isDrop) gClean[k] = g0[k];
		}
		filteredKeys = sortUniqueStr(filteredKeys);
		if (!own(gClean, 'ss_acl_default_ports') && own(g0, 'ss_acl_default_port')) {
			gClean.ss_acl_default_ports = g0.ss_acl_default_port;
		}

		var prefDefaults = {};
		var defaultsApplied = [];
		for (i = 0; i < PREF_KEYS.length; i++) {
			k = PREF_KEYS[i];
			prefDefaults[k] = gClean[k] === '1' ? '1' : '0';
			if (!own(gClean, k)) defaultsApplied.push(k);
		}
		var dnsMissing = !own(gClean, 'ss_basic_dns_plan');
		if (dnsMissing) defaultsApplied.push('ss_basic_dns_plan');
		var dnsRaw = own(gClean, 'ss_basic_dns_plan') ? nstr(gClean.ss_basic_dns_plan) : '1';
		var dnsSafe = (dnsRaw === '1' || dnsRaw === '2') ? dnsRaw : '1';

		var candidateKv = mergeObj(gClean, prefDefaults);
		candidateKv.ss_basic_dns_plan = dnsSafe;
		for (i = 0; i < VERSION_KEEP_KEYS.length; i++) {
			k = VERSION_KEEP_KEYS[i];
			if (own(currentKv, k)) candidateKv[k] = nstr(currentKv[k]);
		}
		candidateKv.ss_basic_enable = '0';
		if (storeSchema === 2) {
			candidateKv.fss_data_schema = '2';
			candidateKv.fss_node_order = order.join(',');
			candidateKv.fss_node_current = parsed.current;
			candidateKv.fss_node_failover_backup = parsed.failover;
			candidateKv.fss_node_next_id = parsed.nextId;
			for (i = 0; i < order.length; i++) {
				id = order[i];
				candidateKv['fss_node_' + id] = JSON.stringify(nb[id]);
			}
		} else {
			candidateKv.ssconf_basic_node = parsed.current;
			candidateKv.ss_failover_s4_3 = parsed.failover;
			for (i = 0; i < order.length; i++) {
				id = order[i];
				var nks = Object.keys(nb[id]);
				for (var f = 0; f < nks.length; f++) {
					if (nks[f] === '_id') continue;
					candidateKv['ssconf_basic_' + nks[f] + '_' + id] = nstr(nb[id][nks[f]]);
				}
			}
		}
		var candidateDigest = sha256Hex(canonicalJson(candidateKv));

		/* Check references, identities, cycles, capabilities, rules, ACL & preferences */
		var defNode = nstr(gClean.ss_basic_shunt_default_node || '');
		var dialerNode = nstr(gClean.ss_basic_shunt_default_dialer_node || '');
		var v6Node = nstr(gClean.ss_basic_proxy_ipv6_node || '');
		var rtcNode = nstr(gClean.ss_basic_block_webrtc_node || '');
		var rtcActive = nstr(gClean.ss_basic_block_webrtc || '0') === '1' && nstr(gClean.ss_basic_block_webrtc_action || 'reject') === 'proxy';
		var rulesRes = parseRulesRaw(gClean.ss_basic_shunt_rules || '');
		var rules = rulesRes.ok ? rulesRes.rules : null;

		var ruleTargets = [], activeRuleTargets = [], ipv6ModeCounts = {}, ruleOrderIds = [];
		var rFields = ['target_node_id', 'dialer_node_id', 'ipv6_node_id', 'ipv6_dialer_node_id'];
		if (rules !== null) {
			for (i = 0; i < rules.length; i++) {
				var rObj = rules[i];
				if (!isObj(rObj)) continue;
				ruleOrderIds.push(nstr(rObj.id || rObj.name || ('rule_' + i)));
				var m6 = nstr(rObj.ipv6_mode || 'inherit');
				ipv6ModeCounts[m6] = (ipv6ModeCounts[m6] || 0) + 1;
				var rActive = rObj.enabled !== false && nstr(rObj.enabled !== undefined ? rObj.enabled : 1) !== '0';
				for (var rf = 0; rf < rFields.length; rf++) {
					var rv = rObj[rFields[rf]];
					if (rv !== null && rv !== undefined && String(rv) !== '') {
						ruleTargets.push(String(rv));
						if (rActive) activeRuleTargets.push(String(rv));
					}
				}
			}
		}

		var rawActiveRefs = [parsed.current, parsed.failover, defNode, dialerNode, v6Node, rtcActive ? rtcNode : ''].concat(activeRuleTargets);
		var activeRefs = [];
		for (i = 0; i < rawActiveRefs.length; i++) {
			if (CANON_ID_RE.test(nstr(rawActiveRefs[i])) && !includes(activeRefs, nstr(rawActiveRefs[i]))) {
				activeRefs.push(nstr(rawActiveRefs[i]));
			}
		}

		var issues = [];
		var issueDedupe = {};
		function addIssue(code, path, severity) {
			var dk = code + '|' + path + '|' + severity;
			if (own(issueDedupe, dk)) return;
			issueDedupe[dk] = true;
			var rep = repairTargetForIssue(code, path);
			issues.push({code: code, path: path, severity: severity, repairTarget: rep.label, repairHash: rep.targetHash});
		}

		if (parsed.current !== '' && !own(idSet, parsed.current)) addIssue('DANGLING_CURRENT_REF', 'node_current', 'error');
		else if (parsed.current === '' && order.length > 0) addIssue('MISSING_CURRENT_REF', 'node_current', 'error');
		if (parsed.failover !== '' && !own(idSet, parsed.failover)) addIssue('DANGLING_FAILOVER_REF', 'node_failover_backup', 'error');

		var refFieldsCheck = [
			{field: 'ss_basic_shunt_default_node', v: defNode, kind: 'fallback'},
			{field: 'ss_basic_shunt_default_dialer_node', v: dialerNode, kind: 'front'},
			{field: 'ss_basic_proxy_ipv6_node', v: v6Node, kind: 'ipv6'}
		];
		for (i = 0; i < refFieldsCheck.length; i++) {
			var bnd = bindingFor(refFieldsCheck[i].v, refFieldsCheck[i].kind);
			if (bnd === 'invalid') addIssue('INVALID_REF_VALUE', refFieldsCheck[i].field, 'error');
			else if (bnd === 'fixed' && !own(idSet, refFieldsCheck[i].v)) addIssue('DANGLING_NODE_REF', refFieldsCheck[i].field, 'error');
		}
		if (rtcActive && rtcNode !== '') {
			if (!CANON_ID_RE.test(rtcNode)) addIssue('INVALID_REF_VALUE', 'ss_basic_block_webrtc_node', 'error');
			else if (!own(idSet, rtcNode)) addIssue('DANGLING_NODE_REF', 'ss_basic_block_webrtc_node', 'error');
		}
		var ruleDangCount = 0;
		for (i = 0; i < ruleTargets.length; i++) {
			if (CANON_ID_RE.test(ruleTargets[i]) && !own(idSet, ruleTargets[i])) ruleDangCount += 1;
		}
		if (rules === null) addIssue('INVALID_SHUNT_RULES', 'ss_basic_shunt_rules', 'error');
		else if (ruleDangCount > 0) addIssue('DANGLING_RULE_REF', 'ss_basic_shunt_rules', 'error');

		/* Identity, capability, chain & base64 audits */
		var identSeen = {}, dupIdentFound = false, missingIdentLocators = [], identConflicts = [], mergeConflicts = [];
		var unsupportedIds = [], activeUnsupportedIds = [], badProtoFound = false;
		var supTypeStrs = pkgType === 'lite' ? ['0', '1', '3', '4', '5', '8', '10'] : ['0', '1', '3', '4', '5', '6', '7', '8', '9', '10'];
		var fullTypeStrs = ['0', '1', '3', '4', '5', '6', '7', '8', '9', '10'];
		var cycleFound = false, deepFound = false, corruptB64Found = false;
		var pureAaaaNodes = [];

		for (i = 0; i < order.length; i++) {
			id = order[i];
			nd = nb[id];
			var ident = nstr(nd._identity || '');
			if (ident === '') {
				missingIdentLocators.push(id);
			} else {
				if (own(identSeen, ident)) {
					dupIdentFound = true;
					identConflicts.push({locator: Number(id), kind: 'duplicate_identity', existingLocator: Number(identSeen[ident])});
				} else {
					identSeen[ident] = id;
				}
			}
			var tStr = nstr(nd.type || '0');
			if (!includes(fullTypeStrs, tStr)) badProtoFound = true;
			if (!includes(supTypeStrs, tStr)) {
				unsupportedIds.push(id);
				if (includes(activeRefs, id)) activeUnsupportedIds.push(id);
			}
			var chRes = walkDialerChain(nb, nstr(nd._dialer_proxy || ''), [id], 1);
			if (chRes === 'cycle') cycleFound = true;
			if (chRes === 'deep') deepFound = true;
			if (isPureAaaaNode(nd)) pureAaaaNodes.push(id);
			if (own(nd, '_raw_b64') && nd._raw_b64 !== '' && !b64DecodeStrict(nd._raw_b64).ok) {
				corruptB64Found = true;
			}
		}

		/* Check uidMap clash (same locator, different identity) */
		var umClash = false;
		for (i = 0; i < uidMap.length; i++) {
			var um = uidMap[i];
			if (!isObj(um)) continue;
			var uLoc = nstr(um.locator);
			var uIdent = nstr(um.identity || '');
			if (uLoc && own(nb, uLoc) && nstr(nb[uLoc]._identity || '') !== '' && uIdent !== nstr(nb[uLoc]._identity || '')) {
				umClash = true;
				identConflicts.push({locator: Number(uLoc), kind: 'same_locator_identity_conflict'});
			}
		}

		/* S106-15: Return to Full with local occupant on hidden quarantined locator -> MERGE_CONFLICT (overwrites: 0) */
		if (pkgType === 'full' && hiddenQuarantined.length > 0) {
			for (i = 0; i < hiddenQuarantined.length; i++) {
				var hq = hiddenQuarantined[i];
				if (!isObj(hq)) continue;
				var hLoc = nstr(hq.locator || hq.id || '');
				var hIdent = nstr(hq.identity || hq._identity || '');
				if (hLoc && own(nb, hLoc)) {
					var occIdent = nstr(nb[hLoc]._identity || '');
					if (hIdent && occIdent && hIdent !== occIdent) {
						mergeConflicts.push({locator: Number(hLoc), code: 'MERGE_CONFLICT'});
					}
				}
			}
		}

		if (dupIdentFound) addIssue('IDENTITY_CONFLICT', 'nodes', 'error');
		if (missingIdentLocators.length > 0) addIssue('IDENTITY_MISSING', 'nodes', 'warning');
		if (corruptB64Found) addIssue('CORRUPT_BASE64', 'nodes', 'error');

		/* Preference & DNS validation */
		var badPref = false;
		for (i = 0; i < PREF_KEYS.length; i++) {
			k = PREF_KEYS[i];
			if (own(gClean, k) && gClean[k] !== '0' && gClean[k] !== '1') badPref = true;
		}
		if (badPref) addIssue('INVALID_PREFERENCE_VALUE', 'preferences', 'error');
		if (dnsRaw !== '1' && dnsRaw !== '2') addIssue('INVALID_DNS_PLAN', 'ss_basic_dns_plan', 'error');

		var legacyCross = false;
		for (i = 0; i < gKeys.length; i++) if (gKeys[i].indexOf('fss_node_') === 0) legacyCross = true;
		if (parsed.sourceKind === 'legacy' && (legacyCross || parsed.storageSchema === '2')) {
			addIssue('CROSS_FORMAT_RESIDUAL', 'format', 'warning');
		} else if (parsed.sourceKind === 'json' && parsed.storageSchema !== String(storeSchema)) {
			addIssue('CROSS_FORMAT_SCHEMA', 'storage_schema', 'warning');
		}

		if (badProtoFound) addIssue('UNSUPPORTED_PROTOCOL_TYPE', 'nodes', 'error');
		if (activeUnsupportedIds.length > 0) addIssue('FULL_ONLY_ACTIVE_REF', 'scope', 'error');
		if (pkgType === 'lite' && unsupportedIds.length > 0) {
			addIssue('FULL_ONLY_QUARANTINED', 'nodes', activeUnsupportedIds.length > 0 ? 'error' : 'warning');
		}
		if (cycleFound) addIssue('FRONT_CHAIN_CYCLE', 'dialer', 'error');
		if (deepFound) addIssue('FRONT_CHAIN_TOO_DEEP', 'dialer', 'error');
		if (umClash) addIssue('IDENTITY_CONFLICT', 'uidMap', 'error');
		if (mergeConflicts.length > 0) addIssue('MERGE_CONFLICT', 'nodes', 'error');
		if (!oldBinaryRecoverable || !oldDependencies) {
			addIssue('OLD_PROGRAM_UNAVAILABLE', 'recovery', 'error');
		}

		var aclAfter = analyzeAclRows(gClean);
		var aclBefore = analyzeAclRows(currentKv);
		for (i = 0; i < aclAfter.invalidRows.length; i++) {
			addIssue(aclAfter.invalidRows[i].code, 'ss_acl_match_' + aclAfter.invalidRows[i].index, 'warning');
		}

		/* Check pure-AAAA vs ss_basic_node_ipv4_only conflict */
		var ipv4OnlyEff = gClean.ss_basic_node_ipv4_only === '1' ? '1' : '0';
		if (pureAaaaNodes.length > 0 && ipv4OnlyEff === '1') {
			addIssue('PURE_AAAA_IPV4_ONLY_CONFLICT', 'ss_basic_node_ipv4_only', 'warning');
		}

		/* Real #106 Fss4Refs & #89 Fss4Reference checks (HONEST loaded state, full slots/fronts, blocking!) */
		var refsPlanRes = null;
		var edRefsPlanRes = null;
		var referenceCheck = null;
		var loadedKnown = false;
		var candView = null;
		var loadedArg = {kvProvided: false, view: null, evidence: null};
		var epochObj = isObj(opts.epoch) ? opts.epoch : {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: isUint(opts.savedRevision) ? opts.savedRevision : 0, loadedRevision: opts.loadedRevision === null ? null : (isUint(opts.loadedRevision) ? opts.loadedRevision : null), resourceDigest: 'r0', capabilityDigest: 'c0'};
		if (Refs || Reference) {
			try {
				var capMat = (Refs && typeof Refs.capabilityMatrix === 'function') ? Refs.capabilityMatrix(pkgType, '0') : null;
				candView = buildRefsViewFromKv(candidateKv, pkgType, uidMap);
				var hasVerifiedLoaded = Boolean(isObj(opts.loadedKv) && isObj(opts.loadedEvidence) && opts.loadedEvidence.verified === true);
				if (hasVerifiedLoaded) {
					loadedKnown = true;
					loadedArg = {
						kvProvided: true,
						view: buildRefsViewFromKv(opts.loadedKv, pkgType, uidMap),
						evidence: deepClone(opts.loadedEvidence),
						kvDigest: sha256Hex(canonicalJson(opts.loadedKv))
					};
				} else {
					loadedKnown = false;
					loadedArg = {kvProvided: false, view: null, evidence: null};
				}
				if (Refs && typeof Refs.computeRefsPlanModel === 'function') {
					refsPlanRes = Refs.computeRefsPlanModel({
						req: {op: 'restore', subjects: [], nextEdition: pkgType, draftRefs: [], epoch: epochObj},
						sim: {restoreNodes: candView.nodes},
						saved: candView,
						loaded: loadedArg,
						edition: pkgType,
						anytlsUdp: '0',
						roleBindings: {},
						metaUidMap: uidMap
					});
					if (refsPlanRes && Array.isArray(refsPlanRes.issues)) {
						for (i = 0; i < refsPlanRes.issues.length; i++) {
							var rIss = refsPlanRes.issues[i];
							var rCode = nstr(rIss && rIss.code);
							if (includes(REFS_BLOCKING_CODES, rCode)) {
								addIssue(rCode, nstr(rIss.path || 'refs'), 'error');
							}
						}
					}
					if (pkgType === 'lite') {
						edRefsPlanRes = Refs.computeRefsPlanModel({
							req: {op: 'edition.change', subjects: [], nextEdition: 'lite', draftRefs: [], epoch: epochObj},
							sim: {},
							saved: candView,
							loaded: loadedArg,
							edition: 'full',
							anytlsUdp: '0',
							roleBindings: {},
							metaUidMap: uidMap
						});
					} else {
						edRefsPlanRes = refsPlanRes;
					}
				}
				var legacyFields = (Reference && typeof Reference.buildLegacyPrecheckFields === 'function')
					? Reference.buildLegacyPrecheckFields('restore', {kv: currentKv, subjects: []})
					: null;
				referenceCheck = {
					available: true,
					capabilityMatrixLoaded: Boolean(capMat),
					loadedKnown: loadedKnown,
					legacyRestoreOp: legacyFields ? nstr(legacyFields.op || 'restore') : 'restore',
					allowed: refsPlanRes ? Boolean(refsPlanRes.allowed) : true,
					issueCount: refsPlanRes && Array.isArray(refsPlanRes.issues) ? refsPlanRes.issues.length : 0,
					impactCount: refsPlanRes && Array.isArray(refsPlanRes.impacts) ? refsPlanRes.impacts.length : 0,
					lossCount: refsPlanRes && Array.isArray(refsPlanRes.losses) ? refsPlanRes.losses.length : 0,
					realWriteOpen: false
				};
			} catch (eRef) {
				referenceCheck = {available: false, loadedKnown: false, errorCode: 'REF_CHECK_UNAVAILABLE', realWriteOpen: false};
			}
		}

		/* Real #81 Fss4Roles migration & edition check — Schema 2 fss_node_* Base64-encoded for parseBlob + real editionSummary fields! */
		var roleMigrationCheck = null;
		if (Roles && typeof Roles.roleModelFromInput === 'function') {
			try {
				var roleKv = deepClone(candidateKv);
				if (storeSchema === 2) {
					for (i = 0; i < order.length; i++) {
						id = order[i];
						roleKv['fss_node_' + id] = b64EncodeUtf8(JSON.stringify(nb[id]));
					}
				}
				var roleModel = Roles.roleModelFromInput({
					kv: roleKv,
					edition: pkgType,
					savedRevision: isUint(opts.savedRevision) ? opts.savedRevision : 0,
					metaRaw: {uidMap: uidMap}
				});
				var migPrev = typeof Roles.migrationPreview === 'function' ? Roles.migrationPreview({model: roleModel, selections: {}}) : null;
				var edSum = typeof Roles.editionSummary === 'function' ? Roles.editionSummary({
					model: roleModel,
					refsPlan: edRefsPlanRes || refsPlanRes || {},
					nextEdition: pkgType,
					quarantineIndex: pkgType === 'full' ? hiddenQuarantined : []
				}) : null;
				if (edSum && Array.isArray(edSum.activeUnsupported) && edSum.activeUnsupported.length > 0) {
					addIssue('FULL_ONLY_ACTIVE_REF', 'scope', 'error');
				}
				if (edSum && Array.isArray(edSum.conflicts) && edSum.conflicts.length > 0) {
					addIssue('MERGE_CONFLICT', 'nodes', 'error');
				}
				var rmIssueCodes = [];
				if (roleModel && Array.isArray(roleModel.issues)) {
					for (i = 0; i < roleModel.issues.length; i++) {
						if (roleModel.issues[i] && roleModel.issues[i].code) rmIssueCodes.push(nstr(roleModel.issues[i].code));
					}
				}
				roleMigrationCheck = {
					available: true,
					state: roleModel ? nstr(roleModel.state || '') : '',
					roleModelIssueCodes: uniqStr(rmIssueCodes),
					migrationState: migPrev ? nstr(migPrev.migrationState || '') : '',
					confirmBlockers: migPrev && Array.isArray(migPrev.confirmBlockers) ? migPrev.confirmBlockers.slice() : [],
					editionSummary: edSum ? {
						nextEdition: pkgType,
						allowed: edSum.allowed === true,
						code: edSum.code || null,
						activeUnsupportedCount: Array.isArray(edSum.activeUnsupported) ? edSum.activeUnsupported.length : 0,
						quarantineCount: Array.isArray(edSum.quarantine) ? edSum.quarantine.length : 0,
						conflictCount: Array.isArray(edSum.conflicts) ? edSum.conflicts.length : 0
					} : null
				};
			} catch (eRole) {
				roleMigrationCheck = {available: false, errorCode: 'ROLE_CHECK_UNAVAILABLE'};
			}
		}

		/* Build losses & loss details */
		var losses = [];
		var lossDetails = [];
		function addLoss(code, label, irreversible) {
			if (!includes(losses, code)) {
				losses.push(code);
				lossDetails.push({code: code, label: label, irreversible: Boolean(irreversible), requiresConfirm: true});
			}
		}
		if (parsed.sourceKind === 'legacy') {
			addLoss('legacyFixedBindingOnly', '旧版兼容格式仅保存位置序号与固定节点，无法无损表达显式跟随、稳定 UID 身份或自定义节点顺序', true);
		}
		if (unsupportedIds.length > 0) {
			addLoss('liteCapabilityIsolation', '当前为 Lite 包，NaïveProxy / TUIC / AnyTLS 节点将被隔离保留（不删除数据，不启用运行）', false);
		}
		if (!own(g0, 'ss_acl_default_ports') && own(g0, 'ss_acl_default_port')) {
			addLoss('aclDefaultPortLegacyAlias', '旧键 ss_acl_default_port 将映射为 ss_acl_default_ports', false);
		}
		if (pureAaaaNodes.length > 0 && ipv4OnlyEff === '1') {
			addLoss('pureAaaaIpv4OnlyConflict', '包含纯 IPv6/AAAA 节点且启用了“节点域名仅解析 IPv4”，恢复后需确认解析策略', false);
		}

		/* Compute error/warning counts for state/allowed consistency matching Fss4Backup */
		var errCount = 0, warnCount = 0;
		for (i = 0; i < issues.length; i++) {
			if (issues[i].severity === 'error') errCount += 1;
			else warnCount += 1;
		}
		var allowed = errCount === 0;
		var state = errCount > 0 ? 'invalid' : (warnCount > 0 ? 'needs_review' : 'ready');

		/* Strict summary (100% exactKeys compliant with Fss4Backup.validatePreflightDataOut!) */
		var nodeSummaries = [];
		var extendedNodes = [];
		for (i = 0; i < order.length; i++) {
			id = order[i];
			nd = nb[id];
			var srcKind = (nstr(nd._source) === 'subscribe' || nstr(nd._profile_id) !== '') ? 'subscribe'
				: ((nstr(nd._source) === '' || nstr(nd._source) === 'local' || nstr(nd._source) === 'restore') ? 'local' : 'other');
			var hasIdent = nstr(nd._identity || '') !== '';
			var tNum = Number(nd.type || '0');
			nodeSummaries.push({
				locator: Number(id),
				id: id,
				type: nstr(nd.type || '0'),
				hasIdentity: hasIdent,
				sourceKind: srcKind
			});
			extendedNodes.push({
				locator: Number(id),
				id: id,
				type: nstr(nd.type || '0'),
				hasIdentity: hasIdent,
				sourceKind: srcKind,
				fullOnly: includes(FULL_ONLY_TYPES, tNum),
				quarantined: includes(unsupportedIds, id),
				pureAaaa: includes(pureAaaaNodes, id)
			});
		}

		var optObj = {};
		var flagsStr = '';
		for (i = 0; i < OPT_KEYS.length; i++) {
			k = OPT_KEYS[i];
			var eff = gClean[k] === '1' ? '1' : '0';
			optObj[k] = {present: own(gClean, k), effective: eff};
			flagsStr += eff;
		}

		var strictSummary = {
			format: parsed.sourceKind,
			storageSchema: parsed.storageSchema,
			nodeCount: order.length,
			order: order.slice(),
			nodes: nodeSummaries,
			current: parsed.current,
			failover: parsed.failover,
			mode: nstr(gClean.ss_basic_mode || ''),
			dns: dnsRaw,
			fallback: defNode,
			front: dialerNode,
			ipv6Node: v6Node,
			acl: {
				matchCount: aclAfter.matchCount,
				emptyMatchCount: aclAfter.emptyMatchCount,
				defaultMode: aclAfter.defaultMode,
				defaultPorts: aclAfter.defaultPorts
			},
			references: {
				system: makeRefObj(parsed.current, 'system'),
				failover: makeRefObj(parsed.failover, 'failover'),
				fallback: makeRefObj(defNode, 'fallback'),
				front: makeRefObj(dialerNode, 'front'),
				ipv6Node: makeRefObj(v6Node, 'ipv6Node'),
				webrtc: {
					enabled: nstr(gClean.ss_basic_block_webrtc || '0'),
					action: nstr(gClean.ss_basic_block_webrtc_action || ''),
					node: makeRefObj(rtcNode, 'webrtc'),
					ipv6: nstr(gClean.ss_basic_block_webrtc_ipv6 || '')
				},
				rules: {
					count: rules === null ? 0 : rules.length,
					ipv6Modes: ipv6ModeCounts
				}
			},
			preferences: {
				ipv4Only: {present: own(gClean, 'ss_basic_node_ipv4_only'), effective: ipv4OnlyEff},
				optimization: optObj
			},
			capabilities: {
				pkgType: pkgType,
				supportedTypes: pkgType === 'lite' ? LITE_SUPPORTED_TYPES.slice() : FULL_SUPPORTED_TYPES.slice(),
				fullOnlyTypes: FULL_ONLY_TYPES.slice()
			},
			oldProgram: {
				oldBinaryRecoverable: oldBinaryRecoverable,
				oldDependencies: oldDependencies
			}
		};

		/* Full categorized diff against current saved config */
		var curNodesInfo = extractNodesFromKv(currentKv);
		var curOrder = curNodesInfo.order;
		var curIdSet = {};
		for (i = 0; i < curOrder.length; i++) curIdSet[curOrder[i]] = true;
		var addedIds = [], removedIds = [];
		for (i = 0; i < order.length; i++) if (!own(curIdSet, order[i])) addedIds.push(order[i]);
		for (i = 0; i < curOrder.length; i++) if (!own(idSet, curOrder[i])) removedIds.push(curOrder[i]);
		var orderChanged = curOrder.join(',') !== order.join(',');
		var legacyLineOrderDiffers = parsed.sourceKind === 'legacy' && parsed.legacySourceOrder.join(',') !== order.join(',');
		var reorder2841 = (includes(order, '2') && includes(order, '8') && includes(order, '41')) &&
			(orderChanged || legacyLineOrderDiffers || order.join(',') === '41,2,8');

		var curRulesRes = parseRulesRaw(currentKv.ss_basic_shunt_rules || '');
		var curRuleOrder = [];
		if (curRulesRes.ok && curRulesRes.rules) {
			for (i = 0; i < curRulesRes.rules.length; i++) {
				if (isObj(curRulesRes.rules[i])) curRuleOrder.push(nstr(curRulesRes.rules[i].id || curRulesRes.rules[i].name || ('rule_' + i)));
			}
		}

		var subsBefore = analyzeSubscriptions(currentKv);
		var subsAfter = analyzeSubscriptions(gClean);

		var diff = {
			planMode: {
				modeBefore: nstr(currentKv.ss_basic_mode || ''),
				modeAfter: nstr(gClean.ss_basic_mode || ''),
				schemaBefore: String(curNodesInfo.schema),
				schemaAfter: String(storeSchema),
				sourceSchema: parsed.storageSchema,
				enableAfter: '0',
				autoStart: false
			},
			nodes: {
				countBefore: curOrder.length,
				countAfter: order.length,
				orderBefore: curOrder.slice(),
				orderAfter: order.slice(),
				legacySourceOrder: parsed.legacySourceOrder.slice(),
				orderChanged: orderChanged,
				legacyLineOrderDiffers: legacyLineOrderDiffers,
				reorder2841Audited: reorder2841,
				addedIds: addedIds,
				removedIds: removedIds,
				quarantinedIds: unsupportedIds.slice(),
				pureAaaaNodes: pureAaaaNodes.slice(),
				extendedNodes: extendedNodes
			},
			rolesAndRouting: {
				systemBefore: makeRefObj(curNodesInfo.current, 'system'),
				systemAfter: strictSummary.references.system,
				failoverBefore: makeRefObj(curNodesInfo.failover, 'failover'),
				failoverAfter: strictSummary.references.failover,
				fallbackBefore: makeRefObj(currentKv.ss_basic_shunt_default_node || '', 'fallback'),
				fallbackAfter: strictSummary.references.fallback,
				frontBefore: makeRefObj(currentKv.ss_basic_shunt_default_dialer_node || '', 'front'),
				frontAfter: strictSummary.references.front,
				ipv6NodeBefore: makeRefObj(currentKv.ss_basic_proxy_ipv6_node || '', 'ipv6Node'),
				ipv6NodeAfter: strictSummary.references.ipv6Node,
				ipv6EnabledBefore: nstr(currentKv.ss_basic_proxy_ipv6 || '0'),
				ipv6EnabledAfter: nstr(gClean.ss_basic_proxy_ipv6 || '0'),
				webrtcBefore: {
					enabled: nstr(currentKv.ss_basic_block_webrtc || '0'),
					action: nstr(currentKv.ss_basic_block_webrtc_action || ''),
					node: makeRefObj(currentKv.ss_basic_block_webrtc_node || '', 'webrtc'),
					ipv6: nstr(currentKv.ss_basic_block_webrtc_ipv6 || '')
				},
				webrtcAfter: strictSummary.references.webrtc,
				rulesOrderBefore: curRuleOrder,
				rulesOrderAfter: ruleOrderIds,
				rulesCountBefore: curRuleOrder.length,
				rulesCountAfter: ruleOrderIds.length,
				rulesIpv6ModesAfter: deepClone(ipv6ModeCounts)
			},
			acl: {
				before: aclBefore,
				after: aclAfter,
				emptyIpMacOnlyRows: aclAfter.emptyIpMacOnlyRows.slice(),
				sameMacDualIpOnlyRows: aclAfter.sameMacDualIpOnlyRows.slice(),
				singleIpComboRows: aclAfter.singleIpComboRows.slice(),
				invalidRows: deepClone(aclAfter.invalidRows)
			},
			nodeIpv4Only: {
				beforePresent: own(currentKv, 'ss_basic_node_ipv4_only'),
				beforeEffective: nstr(currentKv.ss_basic_node_ipv4_only) === '1' ? '1' : '0',
				afterPresent: own(gClean, 'ss_basic_node_ipv4_only'),
				afterEffective: ipv4OnlyEff,
				pureAaaaNodes: pureAaaaNodes.slice()
			},
			dns: {
				planBefore: nstr(currentKv.ss_basic_dns_plan || '1'),
				planAfter: dnsRaw,
				planMissingDefaulted: dnsMissing
			},
			subscriptions: {
				before: subsBefore,
				after: subsAfter
			},
			preferences: {
				hiddenFromNormalSettings: true,
				autoEnabledOnBackfill: false,
				flagsAfter: flagsStr,
				optimization: deepClone(optObj),
				defaultsApplied: defaultsApplied.slice()
			},
			losses: losses.slice(),
			irreversibleDiffs: lossDetails.filter(function(ld) { return ld.irreversible; })
		};

		/* Deduplicated repair targets */
		var repairTargets = [], repSeen = {};
		for (i = 0; i < issues.length; i++) {
			var rk = issues[i].repairHash + '|' + issues[i].code;
			if (!own(repSeen, rk)) {
				repSeen[rk] = true;
				repairTargets.push({
					code: issues[i].code,
					path: issues[i].path,
					severity: issues[i].severity,
					targetHash: issues[i].repairHash,
					label: issues[i].repairTarget
				});
			}
		}

		var strictIssues = [];
		var shellIssueCodes = [
			'DANGLING_CURRENT_REF', 'MISSING_CURRENT_REF', 'DANGLING_FAILOVER_REF',
			'INVALID_REF_VALUE', 'DANGLING_NODE_REF', 'INVALID_SHUNT_RULES', 'DANGLING_RULE_REF',
			'IDENTITY_CONFLICT', 'IDENTITY_MISSING', 'INVALID_PREFERENCE_VALUE', 'INVALID_DNS_PLAN',
			'CROSS_FORMAT_RESIDUAL', 'CROSS_FORMAT_SCHEMA', 'UNSUPPORTED_PROTOCOL_TYPE',
			'FULL_ONLY_QUARANTINED', 'FULL_ONLY_ACTIVE_REF', 'FRONT_CHAIN_CYCLE',
			'FRONT_CHAIN_TOO_DEEP', 'OLD_PROGRAM_UNAVAILABLE'
		];
		for (i = 0; i < issues.length; i++) {
			if (includes(shellIssueCodes, issues[i].code)) {
				strictIssues.push({code: issues[i].code, path: issues[i].path, severity: issues[i].severity});
			}
		}

		var result = {
			ok: true,
			state: state,
			allowed: allowed,
			autoRepair: false,
			silentFallback: false,
			readable: true,
			format: parsed.sourceKind,
			byteCount: parsed.byteCount,
			fileDigest: parsed.fileDigest,
			candidateDigest: candidateDigest,
			pkgType: pkgType,
			sourceVersion: parsed.pluginVersion || 'unknown',
			createdAt: parsed.createdAt || '',
			storageSchema: parsed.storageSchema,
			containsSecrets: true,
			businessWrites: 0,
			writes: 0,
			clears: 0,
			summary: strictSummary,
			strictIssues: strictIssues,
			diff: diff,
			identities: {
				identifiableCount: order.length - missingIdentLocators.length,
				missingCount: missingIdentLocators.length,
				missingLocators: missingIdentLocators,
				conflictCount: identConflicts.length,
				conflicts: identConflicts,
				mergeConflicts: mergeConflicts,
				quarantinedNodeIds: unsupportedIds.slice()
			},
			issues: issues,
			losses: losses,
			lossDetails: lossDetails,
			quarantinedNodeIds: unsupportedIds,
			filteredKeys: filteredKeys,
			defaultsApplied: defaultsApplied,
			repairTargets: repairTargets,
			roleMigrationCheck: roleMigrationCheck,
			referenceCheck: referenceCheck
		};
		return {
			candidateKv: candidateKv,
			uploadSecrets: uploadSecrets,
			publicResult: redactTree(result, parsedSecrets)
		};
	}

	function inspectBackupPreflight(rawContent, opts) {
		return inspectBackupPreflightInternal(rawContent, opts).publicResult;
	}

	function toStrictPreflightData(pf, inputHandle) {
		if (!isObj(pf) || !pf.ok || !isObj(pf.summary)) return null;
		var sIssues = Array.isArray(pf.strictIssues) ? deepClone(pf.strictIssues) : [];
		var eCnt = 0, wCnt = 0, i;
		for (i = 0; i < sIssues.length; i++) {
			if (sIssues[i].severity === 'error') eCnt += 1;
			else wCnt += 1;
		}
		var strictLosses = [];
		for (i = 0; i < (pf.losses || []).length; i++) {
			if (pf.losses[i] === 'legacyFixedBindingOnly' || pf.losses[i] === 'liteCapabilityIsolation') {
				strictLosses.push(pf.losses[i]);
			}
		}
		return {
			inputHandle: nstr(inputHandle || ('F' + (pf.fileDigest || sha256Hex('empty')))),
			fileDigest: nstr(pf.fileDigest),
			format: pf.format === 'legacy' ? 'legacy' : 'json',
			byteCount: isUint(pf.byteCount) ? pf.byteCount : 0,
			pkgType: pf.pkgType === 'lite' ? 'lite' : 'full',
			state: eCnt > 0 ? 'invalid' : (wCnt > 0 ? 'needs_review' : 'ready'),
			allowed: eCnt === 0,
			summary: deepClone(pf.summary),
			issues: sIssues,
			losses: strictLosses,
			quarantinedNodeIds: deepClone(pf.quarantinedNodeIds || []),
			filteredKeys: deepClone(pf.filteredKeys || []),
			defaultsApplied: deepClone(pf.defaultsApplied || []),
			businessWrites: 0
		};
	}

	/* ---------------- Export Payload Serializers (Saved Revision Only) ---------------- */

	function shellSingleQuote(s) {
		return "'" + nstr(s).replace(/'/g, "'\\''") + "'";
	}

	function serializeNativeJsonExport(savedKv, opts) {
		opts = isObj(opts) ? opts : {};
		savedKv = isObj(savedKv) ? savedKv : {};
		var nodesInfo = extractNodesFromKv(savedKv);
		var globalOut = {}, aclOut = {}, ks = Object.keys(savedKv).sort(), i, k;
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			if (/^fss_node_/.test(k) || k === 'fss_data_schema' || /^ssconf_basic_/.test(k) || k === 'ss_basic_enable' || k === 'ss_failover_s4_3' || k === 'ss_basic_anytls_udp') {
				continue;
			}
			if (k.indexOf('ss_acl_') === 0) aclOut[k] = nstr(savedKv[k]);
			else if (ID_KEY_RE.test(k) || profileKey(k)) globalOut[k] = nstr(savedKv[k]);
		}
		var nodesArr = [], maxId = 0, id;
		for (i = 0; i < nodesInfo.order.length; i++) {
			id = nodesInfo.order[i];
			if (Number(id) > maxId) maxId = Number(id);
			nodesArr.push(deepClone(nodesInfo.nodesById[id]));
		}
		var doc = {
			format: 'fancyss-backup',
			schema_version: 2,
			storage_schema: String(nodesInfo.schema),
			created_at: nstr(opts.timestamp || formatUtcIso(opts.nowMs)),
			plugin_version: nstr(opts.sourceVersion || savedKv.ss_basic_version_local || '3.6.10'),
			global: globalOut,
			acl: aclOut,
			nodes: nodesArr,
			node_order: nodesInfo.order.slice(),
			node_current: nodesInfo.current,
			node_failover_backup: nodesInfo.failover,
			node_next_id: nstr(savedKv.fss_node_next_id || String(maxId + 1))
		};
		return JSON.stringify(doc, null, 2) + '\n';
	}

	/* Aligned with fancyss/scripts/ss_node_common.sh:2677-2694 & 4445-4494:
	 * strips internal _* keys & runtime keys, drops false bools/empties, base64-encodes legacy b64 fields. */
	function serializeLegacyShExport(savedKv, opts) {
		opts = isObj(opts) ? opts : {};
		savedKv = isObj(savedKv) ? savedKv : {};
		var nodesInfo = extractNodesFromKv(savedKv);
		var lines = ['#!/bin/sh', 'source /koolshare/scripts/base.sh', '# fancyss legacy compatible export'];
		var ks = Object.keys(savedKv).sort(), i, j, k, id, nd, nks, fld, v0, vOut;
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			if (/^fss_node_/.test(k) || k === 'fss_data_schema' || /^ssconf_basic_/.test(k) || k === 'ss_basic_enable' || k === 'ss_failover_s4_3' || k === 'ss_basic_anytls_udp') {
				continue;
			}
			if (!/^(ss|ssconf|fss)_[A-Za-z0-9_]+$/.test(k) && !profileKey(k)) continue;
			lines.push('dbus set ' + k + '=' + shellSingleQuote(savedKv[k]));
		}
		if (nodesInfo.current) lines.push('dbus set ssconf_basic_node=' + shellSingleQuote(nodesInfo.current));
		if (nodesInfo.failover) lines.push('dbus set ss_failover_s4_3=' + shellSingleQuote(nodesInfo.failover));
		for (i = 0; i < nodesInfo.order.length; i++) {
			id = nodesInfo.order[i];
			nd = nodesInfo.nodesById[id];
			nks = Object.keys(nd).sort();
			for (j = 0; j < nks.length; j++) {
				fld = nks[j];
				if (fld.charAt(0) === '_' || includes(LEGACY_NODE_RUNTIME_KEYS, fld)) continue;
				if (!NODE_FIELD_KEY_RE.test(fld)) continue;
				v0 = nstr(nd[fld]);
				if (v0 === '') continue;
				if (includes(LEGACY_NODE_BOOL_KEYS, fld) && v0 !== '1') continue;
				if (nodesInfo.schema === 2 && includes(LEGACY_NODE_B64_KEYS, fld)) {
					if (includes(LEGACY_NODE_JSON_KEYS, fld)) {
						try { v0 = JSON.stringify(JSON.parse(v0)); } catch (eC) {}
					}
					vOut = b64EncodeUtf8(v0);
				} else {
					vOut = v0;
				}
				lines.push('dbus set ssconf_basic_' + fld + '_' + id + '=' + shellSingleQuote(vOut));
			}
		}
		return lines.join('\n') + '\n';
	}

	/* ---------------- Export & Package Preview Builder ---------------- */

	function detectLegacyExportLosses(savedKv, nodesInfo, schema, extraLossyFields) {
		var losses = [], i, k, nd;
		function addL(code) { if (code && !includes(losses, code)) losses.push(code); }
		for (i = 0; i < (extraLossyFields || []).length; i++) addL(nstr(extraLossyFields[i]));

		/* 1. Explicit follow & special target bindings (case-insensitive: follow/FOLLOW, direct/DIRECT, reject/REJECT, none/NONE) */
		var refKeys = ['ss_basic_shunt_default_node', 'ss_basic_proxy_ipv6_node', 'ss_basic_block_webrtc_node'];
		var specialToks = ['direct', 'reject', 'none'];
		for (i = 0; i < refKeys.length; i++) {
			k = nstr(savedKv[refKeys[i]] || '').toLowerCase();
			if (k === 'follow') addL('explicitFollow');
			if (includes(specialToks, k)) addL('specialTargetBinding');
		}
		var defDialerLow = nstr(savedKv.ss_basic_shunt_default_dialer_node || '').toLowerCase();
		if (defDialerLow === 'follow') addL('explicitFollow');
		if (includes(specialToks, defDialerLow)) {
			addL('specialTargetBinding');
		}
		var rr = parseRulesRaw(savedKv.ss_basic_shunt_rules || '');
		if (rr.ok && Array.isArray(rr.rules)) {
			for (i = 0; i < rr.rules.length; i++) {
				var r = rr.rules[i];
				if (!isObj(r)) continue;
				var rBindLow = nstr(r.binding || '').toLowerCase();
				var rTgtLow = nstr(r.target_node_id || '').toLowerCase();
				var rDialLow = nstr(r.dialer_node_id || '').toLowerCase();
				var rV6Low = nstr(r.ipv6_node_id || '').toLowerCase();
				var rV6DialLow = nstr(r.ipv6_dialer_node_id || '').toLowerCase();
				var rV6ModeLow = nstr(r.ipv6_mode || '').toLowerCase();
				if (r.follow === true || rBindLow === 'follow' || rTgtLow === 'follow' || rV6Low === 'follow' || rV6ModeLow === 'follow') {
					addL('explicitFollow');
				}
				if (includes(specialToks, rTgtLow) || includes(specialToks, rDialLow) ||
					includes(specialToks, rV6Low) || includes(specialToks, rV6DialLow) ||
					includes(specialToks, rBindLow) || includes(specialToks, rV6ModeLow)) {
					addL('specialTargetBinding');
				}
			}
		}

		/* 2. Node identity / UID / source / dialer_proxy metadata stripped by 3.6.10 legacy serializer */
		for (i = 0; i < nodesInfo.order.length; i++) {
			nd = nodesInfo.nodesById[nodesInfo.order[i]];
			if (!isObj(nd)) continue;
			if (nstr(nd._identity || '') !== '' || nstr(nd._uid || '') !== '' || nstr(nd._profile_id || '') !== '' || nstr(nd._dialer_proxy || '') !== '') {
				addL('identityMetadata');
				break;
			}
		}

		/* 3. Custom Schema 2 node_order (e.g. 41,2,8 vs ascending 2,8,41) */
		if (schema === 2 && nodesInfo.order.length > 1) {
			var sortedOrd = nodesInfo.order.slice().sort(function(a, b) { return Number(a) - Number(b); });
			if (sortedOrd.join(',') !== nodesInfo.order.join(',')) addL('customNodeOrder');
		}
		return losses;
	}

	function buildExportPreview(kind, opts) {
		opts = isObj(opts) ? opts : {};
		if (!includes(EXPORT_KINDS, kind)) {
			return {ok: false, code: 'INVALID_EXPORT_KIND', writes: 0};
		}
		var savedKv = isObj(opts.savedKv) ? opts.savedKv : {};
		var schema = opts.schema !== undefined ? Number(opts.schema) : detectStorageSchema(savedKv);
		var sourceVersion = nstr(opts.sourceVersion || savedKv.ss_basic_version_local || savedKv.ss_basic_version || '3.6.10');
		var savedRevision = isUint(opts.savedRevision) ? opts.savedRevision : 0;
		var ts = nstr(opts.timestamp || formatUtcIso(opts.nowMs));
		var extraSecrets = collectSecretsFromKv(savedKv).concat(Array.isArray(opts.secrets) ? opts.secrets : []);
		var nodesInfo = extractNodesFromKv(savedKv);

		if (kind === 'package') {
			return redactTree({
				ok: true,
				kind: 'package',
				actionAnchor: 'download_route_file(2)',
				title: '打包插件',
				artifactKind: 'plugin_package_archive',
				restorableAsConfig: false,
				containsSecrets: false,
				onlySavedRevision: true,
				otherDraftsCommitted: false,
				sourceVersion: sourceVersion,
				storageSchema: String(schema),
				savedRevision: savedRevision,
				timestamp: ts,
				scopeSummary: '导出程序安装包归档（.tar.gz），仅用于重新安装或迁移程序文件，不可作为配置备份上传恢复。',
				warning: '不可用于配置恢复：请勿将插件打包归档上传至“恢复配置文件”控件。',
				losses: [],
				exportAllowed: true,
				writes: 0
			}, extraSecrets);
		}

		if (kind === 'legacy') {
			var legacyLosses = detectLegacyExportLosses(savedKv, nodesInfo, schema, opts.lossyNewFields);
			var rp = isObj(opts.recoveryPoint) ? opts.recoveryPoint : null;
			var hasVerifiedSnapshot = Boolean(rp && rp.verified === true);
			/* S106-04: active by default whenever lossy 4.0 semantics exist without a verified recovery point! */
			var requireSnap = opts.requireSnapshot !== false;
			if (requireSnap && legacyLosses.length > 0 && !hasVerifiedSnapshot && opts.acknowledgeLossWithoutSnapshot !== true) {
				return redactTree({
					ok: false,
					code: 'NO_SNAPSHOT',
					kind: 'legacy',
					actionAnchor: 'download_route_file(1)',
					title: '导出旧版兼容配置',
					artifactKind: 'legacy_sh_config',
					restorableAsConfig: true,
					containsSecrets: true,
					onlySavedRevision: true,
					otherDraftsCommitted: false,
					sourceVersion: sourceVersion,
					storageSchema: String(schema),
					savedRevision: savedRevision,
					timestamp: ts,
					scopeSummary: '仅导出已保存版本（R' + savedRevision + '）为 3.6.x 兼容 SH 脚本；检测到 4.0 有损项且缺少已验证恢复点，已默认阻止导出。',
					losses: legacyLosses,
					lossCount: legacyLosses.length,
					exportAllowed: false,
					export: false,
					writes: 0
				}, extraSecrets);
			}
			return redactTree({
				ok: true,
				kind: 'legacy',
				actionAnchor: 'download_route_file(1)',
				title: '导出旧版兼容配置',
				artifactKind: 'legacy_sh_config',
				restorableAsConfig: true,
				containsSecrets: true,
				secretsNote: '导出文件包含节点凭据与订阅地址，请妥善保管；页面预览与日志均已脱敏。',
				onlySavedRevision: true,
				otherDraftsCommitted: false,
				sourceVersion: sourceVersion,
				storageSchema: String(schema),
				savedRevision: savedRevision,
				nodeCount: nodesInfo.order.length,
				timestamp: ts,
				scopeSummary: '仅导出已保存版本（R' + savedRevision + '）为 3.6.x 兼容 SH 脚本，用于回退旧版恢复；不提交其他未应用草稿。',
				losses: legacyLosses,
				lossCount: legacyLosses.length,
				exportAllowed: true,
				export: true,
				writes: 0
			}, extraSecrets);
		}

		/* Native JSON export */
		return redactTree({
			ok: true,
			kind: 'json',
			actionAnchor: 'download_route_file(12)',
			title: '导出新版 JSON 配置',
			artifactKind: 'native_json_config',
			restorableAsConfig: true,
			containsSecrets: true,
			secretsNote: '导出文件包含节点凭据与订阅地址，请妥善保管；页面预览与日志均已脱敏。',
			onlySavedRevision: true,
			otherDraftsCommitted: false,
			sourceVersion: sourceVersion,
			storageSchema: String(schema),
			savedRevision: savedRevision,
			nodeCount: nodesInfo.order.length,
			nodeOrder: nodesInfo.order.slice(),
			timestamp: ts,
			scopeSummary: '仅导出已保存版本（R' + savedRevision + '）为原生 JSON（schema_version=2），无损保留节点顺序、身份与双栈/ACL 语义；不提交其他未应用草稿。',
			losses: [],
			lossCount: 0,
			exportAllowed: true,
			export: true,
			writes: 0
		}, extraSecrets);
	}

	/* ---------------- Clear Protection Analyzer ---------------- */

	function isSubscriptionNodeDoc(doc) {
		if (!isObj(doc)) return false;
		if (Reference && typeof Reference.isSubscriptionNodeDoc === 'function') {
			return Reference.isSubscriptionNodeDoc(doc);
		}
		var src = nstr(doc._source || '');
		var scope = nstr(doc._source_scope || '');
		return src === 'subscribe' || nstr(doc._profile_id || '') !== '' ||
			(src !== '' && src !== 'local' && src !== 'restore') ||
			(scope !== '' && scope !== 'local');
	}

	function computeClearedKv(mode, kv) {
		kv = isObj(kv) ? kv : {};
		var nodesInfo = extractNodesFromKv(kv);
		var allIds = nodesInfo.order.slice();
		var subIds = [], i, k, id, out = {};
		for (i = 0; i < allIds.length; i++) {
			id = allIds[i];
			if (isSubscriptionNodeDoc(nodesInfo.nodesById[id])) subIds.push(id);
		}
		var removeIds = mode === 'subscriptions' ? subIds : allIds;
		var ks = Object.keys(kv);
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			if (mode === 'all') {
				if (/^ss_basic_version/.test(k) || k === 'fss_node_next_id' || k === 'fss_data_schema') {
					out[k] = nstr(kv[k]);
				}
			} else if (mode === 'nodes') {
				if (/^fss_node_[0-9]+$/.test(k) || /^ssconf_basic_.+_[0-9]{1,9}$/.test(k) ||
					includes(['fss_node_order', 'fss_node_current', 'fss_node_failover_backup', 'ssconf_basic_node', 'ss_failover_s4_3',
						'ss_basic_shunt_default_node', 'ss_basic_shunt_default_dialer_node', 'ss_basic_proxy_ipv6_node', 'ss_basic_block_webrtc_node'], k)) {
					continue;
				}
				out[k] = nstr(kv[k]);
			} else {
				var m2 = /^fss_node_([0-9]+)$/.exec(k);
				var m1 = /^ssconf_basic_.+_([0-9]{1,9})$/.exec(k);
				var nid = m2 ? m2[1] : (m1 ? m1[1] : '');
				if (nid && includes(removeIds, nid)) continue;
				out[k] = nstr(kv[k]);
			}
		}
		if (mode === 'all') {
			out = mergeObj(out, DEFAULT_CLEAR_ALL_DEFAULTS);
		} else if (mode === 'nodes') {
			out.fss_node_order = '';
			out.fss_node_current = '';
			out.fss_node_failover_backup = '';
			out.ss_basic_shunt_default_node = 'NONE';
			out.ss_basic_shunt_default_dialer_node = '';
			out.ss_basic_proxy_ipv6_node = 'NONE';
			out.ss_basic_block_webrtc_node = '';
			if (own(kv, 'ssconf_basic_node')) out.ssconf_basic_node = '';
			if (own(kv, 'ss_failover_s4_3')) out.ss_failover_s4_3 = '';
		} else if (mode === 'subscriptions') {
			if (own(kv, 'fss_node_order')) {
				var kept = [];
				for (i = 0; i < allIds.length; i++) if (!includes(removeIds, allIds[i])) kept.push(allIds[i]);
				out.fss_node_order = kept.join(',');
			}
		}
		return out;
	}

	function evaluateClearProtection(mode, kv, opts) {
		opts = isObj(opts) ? opts : {};
		if (!includes(CLEAR_MODES, mode)) {
			return {ok: false, code: 'INVALID_CLEAR_MODE', allowed: false, clears: 0, writes: 0};
		}
		kv = isObj(kv) ? kv : {};
		var extraSecrets = collectSecretsFromKv(kv).concat(Array.isArray(opts.secrets) ? opts.secrets : []);
		var nodesInfo = extractNodesFromKv(kv);
		var allIds = nodesInfo.order.slice();
		var subIds = [], localIds = [], i, id;
		for (i = 0; i < allIds.length; i++) {
			id = allIds[i];
			if (isSubscriptionNodeDoc(nodesInfo.nodesById[id])) subIds.push(id);
			else localIds.push(id);
		}

		var rp = isObj(opts.recoveryPoint) ? opts.recoveryPoint : null;
		var rpVerified = Boolean(rp && rp.verified === true);
		var freeBytes = rp && isUint(rp.freeBytes) ? rp.freeBytes : (isUint(opts.freeBytes) ? opts.freeBytes : 8388608);
		var reqBytes = rp && isUint(rp.requiredBudgetBytes) ? rp.requiredBudgetBytes : (isUint(opts.requiredBudgetBytes) ? opts.requiredBudgetBytes : 65536);
		var spaceOk = freeBytes >= reqBytes;

		var blockers = [];
		if (!rpVerified) {
			blockers.push({code: 'NO_RECOVERY_POINT', path: 'recovery', label: '缺少已验证独立恢复点，禁止执行清空', targetHash: '#main'});
		}
		if (!spaceOk) {
			blockers.push({code: 'NO_SPACE', path: 'space', label: '磁盘可用空间不足，无法保留恢复点，禁止执行清空', targetHash: '#main'});
		}

		var rulesRaw = nstr(kv.ss_basic_shunt_rules || '');
		var rulesRes = parseRulesRaw(rulesRaw);
		var rulesCount = (rulesRes.ok && rulesRes.rules) ? rulesRes.rules.length : 0;

		/* Full parity with ss_fss4_backup.sh:445-465 for subscriptions clear mode:
		 * check top-level pointers, active WebRTC, active shunt rules, and remaining local nodes' _dialer_proxy! */
		if (mode === 'subscriptions') {
			if (rulesRaw !== '' && !rulesRes.ok) {
				blockers.push({code: 'INVALID_SHUNT_RULES', path: 'ss_basic_shunt_rules', label: '分流规则损坏，无法安全校验订阅节点引用', targetHash: '#rules'});
			}
			if (subIds.length > 0) {
				var checkSlots = [
					{field: 'node_current', val: nodesInfo.current, code: 'DANGLING_CURRENT_REF'},
					{field: 'node_failover_backup', val: nodesInfo.failover, code: 'DANGLING_FAILOVER_REF'},
					{field: 'ss_basic_shunt_default_node', val: nstr(kv.ss_basic_shunt_default_node || ''), code: 'DANGLING_NODE_REF'},
					{field: 'ss_basic_shunt_default_dialer_node', val: nstr(kv.ss_basic_shunt_default_dialer_node || ''), code: 'DANGLING_NODE_REF'},
					{field: 'ss_basic_proxy_ipv6_node', val: nstr(kv.ss_basic_proxy_ipv6_node || ''), code: 'DANGLING_NODE_REF'}
				];
				for (i = 0; i < checkSlots.length; i++) {
					if (includes(subIds, checkSlots[i].val)) {
						blockers.push({code: checkSlots[i].code, path: checkSlots[i].field, label: '活动引用指向待删除的订阅节点 #' + checkSlots[i].val, targetHash: '#profiles'});
					}
				}
				var wActive = nstr(kv.ss_basic_block_webrtc || '0') === '1' && nstr(kv.ss_basic_block_webrtc_action || 'reject') === 'proxy';
				var wVal = nstr(kv.ss_basic_block_webrtc_node || '');
				if (wActive && includes(subIds, wVal)) {
					blockers.push({code: 'DANGLING_NODE_REF', path: 'ss_basic_block_webrtc_node', label: '活动 WebRTC 转发指向待删除订阅节点 #' + wVal, targetHash: '#rtc'});
				}
				if (rulesRes.ok && Array.isArray(rulesRes.rules)) {
					var activeRuleDang = false;
					for (i = 0; i < rulesRes.rules.length; i++) {
						var ro = rulesRes.rules[i];
						if (!isObj(ro)) continue;
						var rAct = ro.enabled !== false && nstr(ro.enabled !== undefined ? ro.enabled : 1) !== '0';
						if (!rAct) continue;
						if (includes(subIds, nstr(ro.target_node_id || '')) ||
							includes(subIds, nstr(ro.dialer_node_id || '')) ||
							includes(subIds, nstr(ro.ipv6_dialer_node_id || '')) ||
							(nstr(ro.ipv6_mode || 'inherit') === 'node' && includes(subIds, nstr(ro.ipv6_node_id || '')))) {
							activeRuleDang = true;
							break;
						}
					}
					if (activeRuleDang) {
						blockers.push({code: 'DANGLING_RULE_REF', path: 'ss_basic_shunt_rules', label: '活动分流规则引用了待删除的订阅节点', targetHash: '#rules'});
					}
				}
				for (i = 0; i < localIds.length; i++) {
					var locNd = nodesInfo.nodesById[localIds[i]];
					var dp = nstr(locNd && locNd._dialer_proxy || '');
					if (dp && includes(subIds, dp)) {
						blockers.push({code: 'DANGLING_DIALER_REF', path: '_dialer_proxy', label: '本地节点 #' + localIds[i] + ' 的前置代理指向待删除订阅节点 #' + dp, targetHash: '#config'});
						break;
					}
				}
			}
		}

		var aclInfo = analyzeAclRows(kv);
		var subsInfo = analyzeSubscriptions(kv);
		var categories;
		var entryLink = null;
		if (mode === 'nodes') {
			entryLink = {targetHash: '#nodes', issue: 89, label: '前往节点库（#89 节点删除入口）'};
			categories = [
				{key: 'nodes', label: '节点清单', affected: true, summary: '将移除全部 ' + allIds.length + ' 个节点并检查活动引用'},
				{key: 'rules', label: '分流规则', affected: false, summary: '保留规则条目（若存在活动引用需先替换）'},
				{key: 'subscriptions', label: '订阅档案', affected: false, summary: '保留订阅档案定义（' + subsInfo.profileCount + ' 个）'},
				{key: 'acl', label: '访问控制例外', affected: false, summary: '保留 ' + aclInfo.rowCount + ' 条设备规则'},
				{key: 'globalSettings', label: '全局与 DNS 设置', affected: false, summary: '保留全局模式与 DNS 方案'},
				{key: 'serviceStop', label: '停用影响', affected: true, summary: '删除活动节点前需处理运行引用'}
			];
		} else if (mode === 'subscriptions') {
			entryLink = {targetHash: '#profiles', issue: 89, label: '前往订阅档案（#89 订阅节点清理入口）'};
			categories = [
				{key: 'nodes', label: '订阅节点', affected: true, summary: '仅移除 ' + subIds.length + ' 个订阅节点，保留 ' + localIds.length + ' 个本地节点'},
				{key: 'rules', label: '分流规则', affected: false, summary: '活动规则受保护；仅清理停用项中的失效指针'},
				{key: 'subscriptions', label: '订阅档案', affected: false, summary: '保留订阅配置与计划'},
				{key: 'acl', label: '访问控制例外', affected: false, summary: '保留 ' + aclInfo.rowCount + ' 条设备规则'},
				{key: 'globalSettings', label: '全局与 DNS 设置', affected: false, summary: '保留全局设置'},
				{key: 'serviceStop', label: '停用影响', affected: false, summary: '不直接清空全局业务配置'}
			];
		} else {
			categories = [
				{key: 'nodes', label: '节点清单', affected: true, summary: '清空全部 ' + allIds.length + ' 个节点（本地 ' + localIds.length + ' / 订阅 ' + subIds.length + '）'},
				{key: 'rules', label: '分流规则', affected: true, summary: '清空全部 ' + rulesCount + ' 条分流规则与兜底/前置绑定'},
				{key: 'subscriptions', label: '订阅与计划', affected: true, summary: '清空 ' + subsInfo.profileCount + ' 个订阅档案与旧订阅链接'},
				{key: 'acl', label: '设备与例外', affected: true, summary: '清空全部 ' + aclInfo.rowCount + ' 条访问控制与黑白名单例外'},
				{key: 'globalSettings', label: '全局设置', affected: true, summary: '重置为 4.0 新装默认值（仅清空生效，旧版升级绝不套用）；保留版本键与存储格式键'},
				{key: 'serviceStop', label: '停用影响', affected: true, summary: '服务将停用（ss_basic_enable=0），并保留受限的最后可用恢复点'}
			];
		}

		return redactTree({
			ok: true,
			mode: mode,
			allowed: blockers.length === 0,
			blockers: blockers,
			recoveryPointVerified: rpVerified,
			retainRecoveryPoint: true,
			spaceOk: spaceOk,
			appliesFresh40DefaultsOnlyOnClear: mode === 'all',
			freshDefaults: mode === 'all' ? deepClone(DEFAULT_CLEAR_ALL_DEFAULTS) : {},
			nodeCountBefore: allIds.length,
			subscriptionNodeCount: subIds.length,
			localNodeCount: localIds.length,
			rulesCountBefore: rulesCount,
			aclRowCountBefore: aclInfo.rowCount,
			profileCountBefore: subsInfo.profileCount,
			categories: categories,
			delegatedEntry: entryLink,
			clears: 0,
			writes: 0
		}, extraSecrets);
	}

	/* ---------------- Stateful Backup & Restore Center ---------------- */

	function createBackupCenter(options) {
		options = isObj(options) ? options : {};
		var edition = String(options.edition || options.pkgType || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var savedKv = isObj(options.kv) ? deepClone(options.kv) : {};
		var loadedKv = isObj(options.loadedKv) ? deepClone(options.loadedKv) : null;
		var loadedEvidence = isObj(options.loadedEvidence) ? deepClone(options.loadedEvidence) : null;
		var schema = options.schema !== undefined ? Number(options.schema) : detectStorageSchema(savedKv);
		var savedRevision = isUint(options.savedRevision) ? options.savedRevision : 0;
		var loadedRevision = options.loadedRevision === null ? null : (isUint(options.loadedRevision) ? options.loadedRevision : savedRevision);
		var snapshotId = nstr(options.snapshotId || ('R' + savedRevision));
		var epoch = isObj(options.epoch) ? deepClone(options.epoch) : {
			bootId: 'B1',
			wanEpoch: 1,
			runEpoch: 1,
			savedRevision: savedRevision,
			loadedRevision: loadedRevision,
			resourceDigest: 'r0',
			capabilityDigest: 'c0'
		};
		var uidMap = Array.isArray(options.uidMap) ? deepClone(options.uidMap) : [];
		var hiddenQuarantined = Array.isArray(options.hiddenQuarantined) ? deepClone(options.hiddenQuarantined) : [];
		var recoveryPoint = isObj(options.recoveryPoint) ? deepClone(options.recoveryPoint) : {
			verified: false,
			snapshotId: null,
			preimageDigest: null,
			savedRevision: savedRevision,
			freeBytes: 8388608,
			requiredBudgetBytes: 65536
		};
		var oldProgram = isObj(options.oldProgram) ? deepClone(options.oldProgram) : {
			oldBinaryRecoverable: true,
			oldDependencies: true
		};
		var draftSession = options.draftSession || null;
		var injectedUnappliedDrafts = Array.isArray(options.unappliedDrafts) ? deepClone(options.unappliedDrafts) : [];
		var backupAdapter = options.backupAdapter || null;
		var exportExecutor = typeof options.exportExecutor === 'function' ? options.exportExecutor : null;
		var onNavigate = typeof options.onNavigate === 'function' ? options.onNavigate : null;
		var serviceRunning = options.serviceRunning !== undefined ? Boolean(options.serviceRunning) : nstr(savedKv.ss_basic_enable || '0') === '1';
		var nowMsFn = typeof options.nowMs === 'function' ? options.nowMs : function() { return Date.now(); };
		var baseSecrets = Array.isArray(options.secrets) ? options.secrets.slice() : [];
		var backupDraft = (Backup && typeof Backup.createDraftSession === 'function') ? Backup.createDraftSession() : null;

		var uploadSeq = 0;
		var stagedUploads = {};
		var stagedOrder = [];
		var activeUploadHandle = null;
		var pendingRead = null;
		var activePreflight = null;
		var lossyConfirmed = false;
		var draftConflictChoice = null;
		var restoreDraft = null;
		var restorePlan = null;
		var clearState = {
			mode: null,
			phase: 'idle',
			evaluation: null,
			ackScope: false,
			plan: null,
			lastCancelResult: null
		};
		var exportStates = {
			legacy: {status: 'idle', lastResult: null, lastTimestamp: ''},
			json: {status: 'idle', lastResult: null, lastTimestamp: ''},
			package: {status: 'idle', lastResult: null, lastTimestamp: ''}
		};
		var pendingOperation = null;
		var receiptState = {
			latest: null,
			viewModel: null,
			postRestoreRefCheck: null,
			protectedGuard: false,
			needsReconcile: false,
			retainSnapshot: false
		};
		var lastError = null;
		var lastNotice = '';
		var returnOrigin = sanitizeReturnOrigin(options.returnOrigin || '');
		var accounting = {
			writes: 0,
			clears: 0,
			exportRuns: 0,
			preflightRuns: 0,
			confirmCalls: 0,
			queryCalls: 0
		};
		var listeners = [];

		function allSecrets() {
			var list = baseSecrets.concat(collectSecretsFromKv(savedKv), loadedKv ? collectSecretsFromKv(loadedKv) : []);
			var ks = Object.keys(stagedUploads), i;
			for (i = 0; i < ks.length; i++) {
				if (Array.isArray(stagedUploads[ks[i]]._secrets)) {
					list = list.concat(stagedUploads[ks[i]]._secrets);
				}
			}
			return list;
		}

		function emit() {
			var i;
			for (i = 0; i < listeners.length; i++) {
				try { listeners[i](); } catch (e) {}
			}
		}

		function sanitizeDraftItem(rawIt, sec) {
			if (!isObj(rawIt)) return redactTree(rawIt, sec);
			var copy = deepClone(rawIt);
			var f = nstr(copy.field || copy.key || copy.id || '');
			var sens = copy.sensitive === true || (f && isSensitiveKeyName(f));
			var itemSec = sec.slice();
			var seen = {};
			if (copy.after !== undefined && copy.after !== null) collectSecretsFromStringLeaf(nstr(copy.after), sens, itemSec, seen, 0);
			if (copy.before !== undefined && copy.before !== null) collectSecretsFromStringLeaf(nstr(copy.before), sens, itemSec, seen, 0);
			if (own(copy, 'after')) copy.after = sens ? '[redacted]' : sanitizeKvValue(f, copy.after, itemSec);
			if (own(copy, 'before')) copy.before = sens ? '[redacted]' : sanitizeKvValue(f, copy.before, itemSec);
			if (own(copy, 'currentValue')) copy.currentValue = sens ? '[redacted]' : sanitizeKvValue(f, copy.currentValue, itemSec);
			if (own(copy, 'modifiedValue')) copy.modifiedValue = sens ? '[redacted]' : sanitizeKvValue(f, copy.modifiedValue, itemSec);
			if (own(copy, 'currentText')) copy.currentText = sens ? '[redacted]' : sanitizeKvValue(f, copy.currentText, itemSec);
			if (own(copy, 'modifiedText')) copy.modifiedText = sens ? '[redacted]' : sanitizeKvValue(f, copy.modifiedText, itemSec);
			return redactTree(copy, itemSec);
		}

		function currentUnappliedDrafts() {
			var out = [];
			var sec = allSecrets();
			if (draftSession) {
				try {
					var intents = null;
					if (typeof draftSession.listDrafts === 'function') intents = draftSession.listDrafts();
					else if (typeof draftSession.getIntents === 'function') intents = draftSession.getIntents();
					if (Array.isArray(intents)) {
						for (var i = 0; i < intents.length; i++) {
							out.push(sanitizeDraftItem(intents[i], sec));
						}
					}
				} catch (e) {}
			}
			for (var j = 0; j < injectedUnappliedDrafts.length; j++) {
				out.push(sanitizeDraftItem(injectedUnappliedDrafts[j], sec));
			}
			return out;
		}

		function computeUnappliedDraftDiff(unappliedList, candKv) {
			if (!Array.isArray(unappliedList) || unappliedList.length === 0) return [];
			var out = [], i, it, f, sens, hasCand, dBefore, dAfter, bAfter, rel;
			var sec = allSecrets();
			for (i = 0; i < unappliedList.length; i++) {
				it = unappliedList[i];
				if (!isObj(it)) continue;
				f = nstr(it.field || it.key || it.id || '');
				if (!f) continue;
				sens = it.sensitive === true || isSensitiveKeyName(f);
				var rowSec = sec.slice();
				var seen = {};
				if (it.after !== undefined && it.after !== null) collectSecretsFromStringLeaf(nstr(it.after), sens, rowSec, seen, 0);
				if (it.before !== undefined && it.before !== null) collectSecretsFromStringLeaf(nstr(it.before), sens, rowSec, seen, 0);
				dBefore = own(it, 'before') ? (sens ? '[redacted]' : sanitizeKvValue(f, it.before, rowSec)) : undefined;
				dAfter = sens ? '[redacted]' : sanitizeKvValue(f, it.after !== undefined ? it.after : '', rowSec);
				hasCand = isObj(candKv) && own(candKv, f);
				bAfter = hasCand ? (sens ? '[redacted]' : sanitizeKvValue(f, candKv[f], rowSec)) : '';
				if (!isObj(candKv)) rel = 'pending_backup';
				else if (!hasCand) rel = 'removed_by_backup';
				else if (!sens && dAfter === bAfter) rel = 'same_as_backup';
				else rel = 'overwritten_by_backup';
				var rowObj = {
					field: f,
					label: redactText(nstr(it.label || f), rowSec),
					page: nstr(it.page || ''),
					draftAfter: dAfter,
					backupAfter: hasCand ? bAfter : '（备份中缺省）',
					relation: rel,
					sensitive: sens
				};
				if (dBefore !== undefined) rowObj.draftBefore = dBefore;
				out.push(rowObj);
			}
			return out;
		}

		function setError(code, path, message, repairHash) {
			lastError = redactTree({
				code: nstr(code || 'ERROR'),
				path: nstr(path || 'backup'),
				message: nstr(message || code || '操作失败'),
				repairHash: nstr(repairHash || '')
			}, allSecrets());
			return deepClone(lastError);
		}

		function clearError() { lastError = null; }

		/* ---- Section 1: Export & Package ---- */

		function getExportCards() {
			var kinds = EXPORT_KINDS, out = [], i, k, prev, st;
			for (i = 0; i < kinds.length; i++) {
				k = kinds[i];
				prev = buildExportPreview(k, {
					savedKv: savedKv,
					schema: schema,
					savedRevision: savedRevision,
					recoveryPoint: recoveryPoint,
					timestamp: exportStates[k].lastTimestamp || formatUtcIso(nowMsFn()),
					secrets: allSecrets()
				});
				st = exportStates[k];
				out.push(redactTree({
					kind: k,
					title: prev.title,
					actionAnchor: prev.actionAnchor,
					artifactKind: prev.artifactKind,
					restorableAsConfig: prev.restorableAsConfig,
					containsSecrets: prev.containsSecrets,
					secretsNote: prev.secretsNote || '',
					warning: prev.warning || '',
					scopeSummary: prev.scopeSummary || '',
					sourceVersion: prev.sourceVersion,
					storageSchema: prev.storageSchema,
					savedRevision: savedRevision,
					onlySavedRevision: true,
					otherDraftsCommitted: false,
					timestamp: st.lastTimestamp || prev.timestamp,
					status: prev.ok ? st.status : (st.status === 'idle' ? 'blocked_no_snapshot' : st.status),
					exportAllowed: prev.exportAllowed !== false,
					blockCode: prev.ok ? null : prev.code,
					losses: prev.losses || []
				}, allSecrets()));
			}
			return out;
		}

		function runExport(kind, runOpts) {
			runOpts = isObj(runOpts) ? runOpts : {};
			clearError();
			if (!includes(EXPORT_KINDS, kind)) {
				setError('INVALID_EXPORT_KIND', 'export', '未知导出类型');
				emit();
				return {ok: false, code: 'INVALID_EXPORT_KIND', writes: 0};
			}
			var ts = nstr(runOpts.timestamp || formatUtcIso(nowMsFn()));
			var prev = buildExportPreview(kind, mergeObj({
				savedKv: savedKv,
				schema: schema,
				savedRevision: savedRevision,
				recoveryPoint: recoveryPoint,
				timestamp: ts,
				secrets: allSecrets()
			}, runOpts));
			accounting.exportRuns += 1;
			if (!prev.ok) {
				exportStates[kind] = {status: 'blocked', lastResult: prev, lastTimestamp: ts};
				setError(prev.code, 'export.' + kind, prev.code === 'NO_SNAPSHOT' ? '旧版兼容导出存在有损项且缺少已验证恢复点，已默认阻止导出' : '导出预检未通过', '#main');
				emit();
				return redactTree(prev, allSecrets());
			}

			var taskMeta = null;
			if (draftSession && typeof draftSession.buildIndependentTask === 'function') {
				try {
					taskMeta = draftSession.buildIndependentTask({
						kind: 'backup.export.' + kind,
						scope: 'backup.export.' + kind,
						label: prev.title
					});
				} catch (eTask) {
					taskMeta = null;
				}
			}

			var execOk = true;
			var execStatus = 'completed';
			if (exportExecutor) {
				try {
					var exRes = exportExecutor(kind, {
						savedRevision: savedRevision,
						schema: schema,
						sourceVersion: prev.sourceVersion,
						restorableAsConfig: prev.restorableAsConfig,
						onlySavedRevision: true
					});
					if (exRes === false || (isObj(exRes) && exRes.ok === false)) {
						execOk = false;
						execStatus = 'failed';
					}
				} catch (eExec) {
					execOk = false;
					execStatus = 'failed';
				}
			}

			var out = redactTree(mergeObj(prev, {
				ok: execOk,
				status: execStatus,
				timestamp: ts,
				independentTask: taskMeta ? {scope: nstr(taskMeta.scope || ''), commitsOtherDrafts: false} : {scope: 'backup.export.' + kind, commitsOtherDrafts: false},
				unappliedDraftsUntouched: currentUnappliedDrafts().length,
				writes: 0,
				businessWrites: 0
			}), allSecrets());
			exportStates[kind] = {status: execStatus, lastResult: out, lastTimestamp: ts};
			lastNotice = execOk
				? (kind === 'package' ? '已完成插件打包归档（仅程序包，不可作为配置恢复）' : ('已完成' + prev.title + '（仅包含已保存版本 R' + savedRevision + '）'))
				: (prev.title + '执行失败，未改动当前配置');
			if (!execOk) setError('EXPORT_FAILED', 'export.' + kind, lastNotice);
			emit();
			return out;
		}

		/* ---- Section 2 & 3: Upload Isolation, Preflight & Conflicts ---- */

		function invalidateRestoreDraftAndPlan() {
			restoreDraft = null;
			restorePlan = null;
			draftConflictChoice = null;
			lossyConfirmed = false;
		}

		function retireSelection() {
			pendingRead = null;
			invalidateRestoreDraftAndPlan();
			activeUploadHandle = null;
			activePreflight = null;
			if (backupDraft) backupDraft.cancel();
		}

		function beginFileRead() {
			retireSelection();
			clearError();
			var token = {};
			pendingRead = token;
			lastNotice = '正在读取新文件，原恢复计划已失效。';
			emit();
			return function(file) {
				if (pendingRead !== token) return;
				stageUpload(file, {replaceActive: true});
			};
		}

		function rejectInput() {
			setError('INPUT_CHANGED', 'fileDigest', '文件与暂存或预检记录不一致，请重新选择。', '#backup');
			emit();
			return {ok: false, code: 'INPUT_CHANGED', path: 'fileDigest', writes: 0, clears: 0};
		}

		function stageUpload(fileSpec, stageOpts) {
			stageOpts = isObj(stageOpts) ? stageOpts : {};
			var previous = activeUploadHandle;
			if (stageOpts.replaceActive === true || stageOpts.select === true) retireSelection();
			clearError();
			fileSpec = isObj(fileSpec) ? fileSpec : {};
			var filename = nstr(fileSpec.filename || fileSpec.name || 'backup.dat');
			var rawContent = fileSpec.content !== undefined ? fileSpec.content : '';
			var bytes = Array.isArray(rawContent) ? rawContent : utf8ToBytes(nstr(rawContent));
			var byteCount = isUint(fileSpec.byteCount) ? fileSpec.byteCount : bytes.length;
			if (byteCount !== bytes.length) return rejectInput();
			var fileDigest = sha256Hex(bytes);
			uploadSeq += 1;
			var uploadId = nstr(fileSpec.uploadId || ('up_' + uploadSeq + '_' + fileDigest.slice(0, 8)));

			var freeBytes = isUint(stageOpts.freeBytes) ? stageOpts.freeBytes : (isUint(recoveryPoint.freeBytes) ? recoveryPoint.freeBytes : 8388608);
			var stageNeed = Math.max(byteCount * 3, 65536);
			if (freeBytes < stageNeed) {
				setError('NO_SPACE', 'space', '磁盘空间不足，拒绝暂存备份文件（现有数据未改动）', '#main');
				emit();
				return {ok: false, code: 'NO_SPACE', path: 'space', writes: 0, clears: 0, uploadOnlyIsNotComplete: true};
			}

			var remoteStage = null;
			var remotePreflight = null;
			if (backupAdapter && stageOpts.useAdapter !== false && typeof backupAdapter.stage === 'function') {
				var stReq = {
					uploadId: uploadId,
					format: nstr(stageOpts.declaredFormat || 'auto'),
					byteCount: byteCount
				};
				if (filename && filename.indexOf('/') === -1 && filename.indexOf('\\') === -1 && filename.indexOf('..') === -1 && filename !== '.') {
					stReq.filename = filename;
				}
				remoteStage = backupAdapter.stage(stReq);
				if (remoteStage && remoteStage.kind === 'error') {
					setError(remoteStage.data.code, remoteStage.data.path, '备份文件校验被拒绝（' + remoteStage.data.code + '），现有配置未清空', '#backup');
					emit();
					return redactTree({
						ok: false,
						code: remoteStage.data.code,
						path: remoteStage.data.path,
						writes: 0,
						clears: 0,
						fault: remoteStage.data,
						uploadOnlyIsNotComplete: true
					}, allSecrets());
				}
				if (!remoteStage || remoteStage.kind !== 'response' || !Backup.validateStageDataOut(remoteStage.data) ||
					remoteStage.data.fileDigest !== fileDigest || remoteStage.data.byteCount !== byteCount) return rejectInput();
				if (typeof backupAdapter.preflight === 'function') {
					remotePreflight = backupAdapter.preflight(remoteStage.data.inputHandle);
					if (!remotePreflight || remotePreflight.kind !== 'response' || !Backup.validatePreflightDataOut(remotePreflight.data) ||
						remotePreflight.data.inputHandle !== remoteStage.data.inputHandle || remotePreflight.data.fileDigest !== fileDigest ||
						remotePreflight.data.byteCount !== byteCount || remotePreflight.data.format !== remoteStage.data.format) return rejectInput();
				}
			}

			/* Single-pass parse + preflight (no duplicated parseBackupContent!) */
			accounting.preflightRuns += 1;
			var pfInt = inspectBackupPreflightInternal(rawContent, {
				currentKv: savedKv,
				loadedKv: loadedKv,
				loadedEvidence: loadedEvidence,
				pkgType: edition,
				storeSchema: schema,
				uidMap: uidMap,
				hiddenQuarantined: hiddenQuarantined,
				oldProgram: oldProgram,
				savedRevision: savedRevision,
				loadedRevision: loadedRevision,
				snapshotId: snapshotId,
				epoch: epoch,
				secrets: allSecrets()
			});
			var pf = pfInt.publicResult;

			if (!pf.ok) {
				setError(pf.code, pf.path, pf.code === 'PLUGIN_PACKAGE_NOT_CONFIG' ? '检测到插件打包归档而非配置文件，已拒绝导入（写入 0）' : ('备份文件内容校验失败（' + pf.code + '），写入 0'), '#backup');
				emit();
				return redactTree({
					ok: false,
					code: pf.code,
					shellCode: pf.shellCode,
					path: pf.path,
					format: pf.format,
					fileDigest: pf.fileDigest,
					preflight: pf,
					writes: 0,
					businessWrites: 0,
					clears: 0,
					uploadOnlyIsNotComplete: true
				}, allSecrets());
			}

			if (remoteStage && remoteStage.data.format !== pf.format) return rejectInput();
			var inputHandle = (remoteStage && remoteStage.kind === 'response')
				? remoteStage.data.inputHandle
				: ('F' + sha256Hex(uploadId + ':' + fileDigest + ':' + String(savedRevision)));
			var actualDigest = (remoteStage && remoteStage.kind === 'response') ? remoteStage.data.fileDigest : pf.fileDigest;
			var stageRecord = {
				uploadId: uploadId,
				inputHandle: inputHandle,
				fileDigest: actualDigest,
				format: pf.format,
				byteCount: pf.byteCount,
				filename: redactText(filename, allSecrets().concat(pfInt.uploadSecrets)),
				baselineRevision: savedRevision,
				seq: uploadSeq,
				expiresAt: (remoteStage && remoteStage.kind === 'response') ? remoteStage.data.expiresAt : null,
				preflight: pf,
				remotePreflight: (remotePreflight && remotePreflight.kind === 'response') ? remotePreflight.data : null,
				_candidateKv: pfInt.candidateKv,
				_secrets: pfInt.uploadSecrets
			};

			if (backupDraft) {
				backupDraft.addStage({
					inputHandle: inputHandle,
					fileDigest: actualDigest,
					format: pf.format,
					byteCount: pf.byteCount,
					expiresAt: stageRecord.expiresAt
				});
			}

			stagedUploads[inputHandle] = stageRecord;
			if (!includes(stagedOrder, inputHandle)) stagedOrder.push(inputHandle);

			var shouldSelect = (activeUploadHandle === null && stageOpts.select !== false) || stageOpts.replaceActive === true || stageOpts.select === true;
			var replacedPrevious = false;
			if (shouldSelect) {
				pendingRead = null;
				replacedPrevious = previous !== null && previous !== inputHandle;
				if (replacedPrevious) invalidateRestoreDraftAndPlan();
				activeUploadHandle = inputHandle;
				activePreflight = pf;
				if (backupDraft) backupDraft.selectInput(inputHandle, actualDigest);
			}

			lastNotice = replacedPrevious
				? ('已替换为新文件（摘要 ' + actualDigest.slice(0, 12) + '），旧预览计划已失效，请重新预检确认。')
				: ('已完成只读预检（格式 ' + pf.format + '，写入 0）；仅上传不会自动完成恢复。');
			emit();

			return redactTree({
				ok: true,
				uploadId: uploadId,
				inputHandle: inputHandle,
				fileDigest: actualDigest,
				format: pf.format,
				byteCount: pf.byteCount,
				baselineRevision: savedRevision,
				selected: activeUploadHandle === inputHandle,
				activeInputHandle: activeUploadHandle,
				replacedPrevious: replacedPrevious,
				uploadOnlyIsNotComplete: true,
				preflight: pf,
				remotePreflight: stageRecord.remotePreflight,
				writes: 0,
				businessWrites: 0,
				clears: 0
			}, allSecrets());
		}

		function selectUpload(inputHandle, expectedFileDigest) {
			clearError();
			if (!own(stagedUploads, inputHandle)) {
				setError('INPUT_CHANGED', 'inputHandle', '指定的上传句柄不存在或已失效', '#backup');
				emit();
				return {ok: false, code: 'INPUT_CHANGED', writes: 0};
			}
			var rec = stagedUploads[inputHandle];
			if (expectedFileDigest !== undefined && expectedFileDigest !== null && expectedFileDigest !== rec.fileDigest) {
				setError('DIGEST_MISMATCH', 'fileDigest', '所选文件摘要不匹配，已拒绝切换（写入 0）', '#backup');
				emit();
				return {ok: false, code: 'DIGEST_MISMATCH', shellCode: 'INPUT_CHANGED', writes: 0};
			}
			pendingRead = null;
			if (activeUploadHandle !== inputHandle) {
				invalidateRestoreDraftAndPlan();
			}
			activeUploadHandle = inputHandle;
			activePreflight = rec.preflight;
			if (backupDraft) backupDraft.selectInput(inputHandle, rec.fileDigest);
			lastNotice = '已切换当前恢复候选文件（摘要 ' + rec.fileDigest.slice(0, 12) + '）。';
			emit();
			return redactTree({
				ok: true,
				inputHandle: rec.inputHandle,
				fileDigest: rec.fileDigest,
				baselineRevision: rec.baselineRevision,
				writes: 0
			}, allSecrets());
		}

		function acknowledgeLosses(val) {
			lossyConfirmed = Boolean(val);
			emit();
			return {ok: true, lossyConfirmed: lossyConfirmed, writes: 0};
		}

		function checkRestorePreconditions(optsCheck) {
			optsCheck = isObj(optsCheck) ? optsCheck : {};
			if (receiptState.protectedGuard || receiptState.needsReconcile) {
				return {ok: false, code: 'PROTECTED_RECONCILE_REQUIRED', path: 'guard', repairHash: '#main', message: '当前处于保护/未知状态，请先前往记录与回退页人工对账'};
			}
			if (!activeUploadHandle || !own(stagedUploads, activeUploadHandle)) {
				return {ok: false, code: 'INPUT_REQUIRED', path: 'inputHandle', repairHash: '#backup', message: '尚未选择有效的备份文件'};
			}
			var active = stagedUploads[activeUploadHandle];
			if (optsCheck.inputHandle && optsCheck.inputHandle !== active.inputHandle) {
				return {ok: false, code: 'INPUT_CHANGED', path: 'inputHandle', repairHash: '#backup', message: '确认句柄与当前选中文件不一致，已拒绝执行（写入 0）'};
			}
			if (optsCheck.expectedFileDigest && optsCheck.expectedFileDigest !== active.fileDigest) {
				return {ok: false, code: 'DIGEST_MISMATCH', shellCode: 'INPUT_CHANGED', path: 'fileDigest', repairHash: '#backup', message: '文件摘要已变更，仅当前选中文件摘要允许执行（写入 0）'};
			}
			if (active.remotePreflight && !active.remotePreflight.allowed) {
				return {ok: false, code: 'PREFLIGHT_DENIED', path: 'inputHandle', repairHash: '#backup', message: '服务端恢复预检未通过，请核对文件和当前环境。'};
			}
			if (active.baselineRevision !== savedRevision) {
				return {ok: false, code: 'CONFLICT', path: 'baseRevision', repairHash: '#backup', message: '当前已保存版本已变化，请重新预检'};
			}
			var unapplied = currentUnappliedDrafts();
			if (unapplied.length > 0 && draftConflictChoice !== 'establish_restore_draft' && optsCheck.resolvingDraftConflict !== true) {
				return {
					ok: false,
					code: 'UNAPPLIED_DRAFT_CONFLICT',
					path: 'conflicts.unappliedDrafts',
					repairHash: '#backup',
					message: '检测到未应用草稿，请先选择“返回处理现有草稿 / 保留现有版本 / 确认以备份建立恢复草稿”',
					unappliedDraftDiff: computeUnappliedDraftDiff(unapplied, active._candidateKv)
				};
			}
			var pf = active.preflight;
			if (!pf || !pf.allowed) {
				var firstErr = (pf && pf.issues && pf.issues.length) ? pf.issues[0] : {code: 'INVALID_INPUT', path: 'inputHandle', repairHash: '#backup', repairTarget: '存在阻塞问题'};
				for (var i = 0; i < ((pf && pf.issues) || []).length; i++) {
					if (pf.issues[i].severity === 'error') { firstErr = pf.issues[i]; break; }
				}
				return {ok: false, code: firstErr.code, path: firstErr.path, repairHash: firstErr.repairHash || '#nodes', message: firstErr.repairTarget || '存在未解决冲突，禁止静默降级'};
			}
			var needsLossConfirm = pf.losses && pf.losses.length > 0;
			var lossAck = optsCheck.confirmLossy === true || (optsCheck.confirmLossy !== false && lossyConfirmed === true);
			if (needsLossConfirm && !lossAck) {
				return {ok: false, code: 'LOSSY_CONFIRM_REQUIRED', path: 'losses', repairHash: '#backup', message: '存在不可无损还原或需确认的差异项，请先勾选确认'};
			}
			if (!recoveryPoint || recoveryPoint.verified !== true) {
				return {ok: false, code: 'NO_RECOVERY_POINT', path: 'recovery', repairHash: '#main', message: '缺少已验证独立恢复点，禁止覆盖或清空现有配置'};
			}
			var freeBytes = isUint(optsCheck.freeBytes) ? optsCheck.freeBytes : (isUint(recoveryPoint.freeBytes) ? recoveryPoint.freeBytes : 8388608);
			var reqBytes = Math.max(active.byteCount * 3, isUint(recoveryPoint.requiredBudgetBytes) ? recoveryPoint.requiredBudgetBytes : 65536);
			if (freeBytes < reqBytes) {
				return {ok: false, code: 'NO_SPACE', path: 'space', repairHash: '#main', message: '磁盘可用空间不足，无法完成恢复点留存与写入'};
			}
			if (!oldProgram.oldBinaryRecoverable || !oldProgram.oldDependencies) {
				return {ok: false, code: 'OLD_PROGRAM_UNAVAILABLE', path: 'recovery', repairHash: '#update', message: '旧程序或依赖不可恢复，请先检查版本与规则页'};
			}
			return {ok: true, active: active, preflight: pf};
		}

		/* Build a strictly sanitized target KV + onlyFields list for #82 createRecoveryComparisonDraft:
		 * compares real incoming backup candidateKv against draftSession's savedKv without leaking secrets or creating false redaction diffs. */
		function buildSanitizedComparisonTarget(curKv, candKv, draftSavedKv) {
			var sec = allSecrets();
			var candSan = getSanitizedKv(candKv || {}, sec);
			var out = {}, metaByField = {}, onlyFields = [];
			var keys = uniqStr(Object.keys(candSan).concat(Object.keys(draftSavedKv || {}))).sort();
			var i, k, sens, curRaw, candRaw;
			for (i = 0; i < keys.length; i++) {
				k = keys[i];
				sens = isSensitiveKeyName(k);
				if (sens) {
					metaByField[k] = {sensitive: true};
					curRaw = own(curKv, k) ? nstr(curKv[k]) : '';
					candRaw = isObj(candKv) && own(candKv, k) ? nstr(candKv[k]) : '';
					if (curRaw === candRaw) {
						/* Unchanged secret: exclude from onlyFields so zero plaintext passed AND zero false diff! */
						continue;
					}
					onlyFields.push(k);
					if (isObj(candKv) && own(candKv, k)) out[k] = '[redacted-changed]';
				} else {
					onlyFields.push(k);
					if (own(candSan, k)) out[k] = candSan[k];
				}
			}
			return {recoveryKv: out, metaByField: metaByField, onlyFields: onlyFields};
		}

		function resolveUnappliedDraftConflict(choice, optsChoice) {
			optsChoice = isObj(optsChoice) ? optsChoice : {};
			clearError();
			if (choice !== 'return' && choice !== 'keep_current' && choice !== 'establish_restore_draft') {
				setError('INVALID_CHOICE', 'conflicts', '无效的冲突处理选项');
				emit();
				return {ok: false, code: 'INVALID_CHOICE', writes: 0};
			}
			if (choice === 'return') {
				draftConflictChoice = choice;
				lastNotice = '已保留未应用草稿，请先返回处理现有修改。';
				emit();
				return {ok: true, choice: 'return', writes: 0, clears: 0, draftsPreserved: true, returnHash: safeReturnHash(returnOrigin)};
			}
			if (choice === 'keep_current') {
				retireSelection();
				draftConflictChoice = choice;
				lastNotice = '已保留现有版本并放弃本次导入（写入 0）。';
				emit();
				return {ok: true, choice: 'keep_current', cancelled: true, writes: 0, clears: 0, draftsPreserved: true};
			}
			/* establish_restore_draft */
			var chk = checkRestorePreconditions(mergeObj(optsChoice, {resolvingDraftConflict: true}));
			if (!chk.ok) {
				setError(chk.code, chk.path, chk.message, chk.repairHash);
				emit();
				return {ok: false, code: chk.code, shellCode: chk.shellCode || chk.code, path: chk.path, repairHash: chk.repairHash, writes: 0, clears: 0};
			}
			draftConflictChoice = 'establish_restore_draft';
			var active = chk.active;
			if (backupDraft) {
				backupDraft.selectInput(active.inputHandle, active.fileDigest);
				backupDraft.setScope(Backup.RESTORE_SCOPE);
			}
			var comparison = null;
			if (draftSession && typeof draftSession.createRecoveryComparisonDraft === 'function') {
				try {
					var dsSaved = typeof draftSession.getSavedKv === 'function' ? draftSession.getSavedKv() : {};
					var cmpPack = buildSanitizedComparisonTarget(savedKv, active._candidateKv, dsSaved);
					comparison = draftSession.createRecoveryComparisonDraft(cmpPack.recoveryKv, {
						source: 'backup.restore',
						fileDigest: active.fileDigest,
						metaByField: cmpPack.metaByField,
						onlyFields: cmpPack.onlyFields
					});
				} catch (eCmp) {
					comparison = null;
				}
			}
			restoreDraft = {
				scope: 'backup.restore',
				uploadId: active.uploadId,
				inputHandle: active.inputHandle,
				fileDigest: active.fileDigest,
				candidateDigest: chk.preflight.candidateDigest,
				baselineRevision: savedRevision,
				recoverySnapshotId: recoveryPoint.snapshotId || snapshotId,
				lossyConfirmed: Boolean(lossyConfirmed || optsChoice.confirmLossy === true),
				clearFirst: false,
				comparisonCount: comparison && isUint(comparison.count) ? comparison.count : 0,
				createdAt: formatUtcIso(nowMsFn())
			};
			lastNotice = '已基于当前文件建立恢复草稿（摘要 ' + active.fileDigest.slice(0, 12) + '），尚未写入配置。';
			emit();
			return redactTree({
				ok: true,
				choice: 'establish_restore_draft',
				draft: restoreDraft,
				clearFirst: false,
				writes: 0,
				businessWrites: 0,
				clears: 0
			}, allSecrets());
		}

		function matchesPreview(reply, scope, field, expected) {
			var plan = reply && reply.data;
			return Boolean(reply && reply.kind === 'response' && Backup.validatePlanDataOut(plan) &&
				plan.scope[0] === scope && plan.baseRevision === savedRevision &&
				canonicalJson(plan.epoch) === canonicalJson(epoch) &&
				plan.changes.some(function(change) { return change.field === field && change.after === expected; }));
		}

		function buildRestorePreview(pvOpts) {
			pvOpts = isObj(pvOpts) ? pvOpts : {};
			clearError();
			var chk = checkRestorePreconditions(pvOpts);
			if (!chk.ok) {
				setError(chk.code, chk.path, chk.message, chk.repairHash);
				emit();
				return redactTree({
					ok: false, code: chk.code, shellCode: chk.shellCode || chk.code,
					path: chk.path, repairHash: chk.repairHash,
					unappliedDraftDiff: chk.unappliedDraftDiff || undefined,
					writes: 0, clears: 0
				}, allSecrets());
			}
			var active = chk.active;
			var grantId = nstr(pvOpts.grantId || '');
			if (!grantId) {
				setError('GRANT_REQUIRED', 'grantId', '需要二次确认授权后方可生成恢复计划', '#backup');
				emit();
				return {ok: false, code: 'GRANT_REQUIRED', path: 'grantId', writes: 0, clears: 0};
			}

			if (backupAdapter && typeof backupAdapter.preview === 'function' && pvOpts.useAdapter !== false) {
				var reqData = Backup.makeRestorePreviewData({baseRevision: savedRevision, epoch: epoch}, active.inputHandle, grantId);
				restorePlan = null;
				var pvResp = backupAdapter.preview(reqData);
				if (pvResp && pvResp.kind === 'error') {
					setError(pvResp.data.code, pvResp.data.path, '恢复计划预检失败（' + pvResp.data.code + '）', pvResp.data.code === 'OLD_PROGRAM_UNAVAILABLE' ? '#update' : '#main');
					emit();
					return redactTree({ok: false, code: pvResp.data.code, path: pvResp.data.path, fault: pvResp.data, writes: 0, clears: 0}, allSecrets());
				}
				if (!matchesPreview(pvResp, 'backup.restore', 'backup.fileDigest', active.fileDigest)) return rejectInput();
				restorePlan = mergeObj(pvResp.data, {
					boundInputHandle: active.inputHandle,
					boundFileDigest: active.fileDigest,
					boundBaselineRevision: savedRevision,
					_candidateKv: active._candidateKv
				});
				lastNotice = '已生成恢复执行计划（绑定文件摘要 ' + active.fileDigest.slice(0, 12) + '），写入 0。';
				emit();
				return redactTree({ok: true, plan: pvResp.data, fileDigest: active.fileDigest, clearFirst: false, writes: 0, clears: 0}, allSecrets());
			}

			var planDigest = sha256Hex(canonicalJson({
				baseRevision: savedRevision,
				scope: 'backup.restore',
				fileDigest: active.fileDigest,
				candidateDigest: chk.preflight.candidateDigest,
				snapshotId: recoveryPoint.snapshotId || snapshotId
			}));
			restorePlan = {
				baseRevision: savedRevision,
				epoch: deepClone(epoch),
				op: 'apply',
				scope: ['backup.restore'],
				changes: [
					{field: 'backup.fileDigest', before: sha256Hex(canonicalJson(savedKv)), after: active.fileDigest},
					{field: 'backup.candidateDigest', before: sha256Hex(canonicalJson(savedKv)), after: chk.preflight.candidateDigest}
				],
				effects: ['verify_recovery', 'verify_budget', 'verify_old_program', 'write_candidate', 'readback_candidate', 'load_candidate', 'verify_loaded_refs'],
				untouched: ['binaryVersion', 'packageArchive', 'pluginVersion', 'otherDrafts'],
				snapshotId: recoveryPoint.snapshotId || snapshotId,
				planId: 'P' + planDigest,
				inputDigest: planDigest,
				expiresAt: null,
				ttlSec: 300,
				boundInputHandle: active.inputHandle,
				boundFileDigest: active.fileDigest,
				boundBaselineRevision: savedRevision,
				_candidateKv: active._candidateKv
			};
			lastNotice = '已生成本地恢复预检计划（绑定摘要 ' + active.fileDigest.slice(0, 12) + '），未执行写入。';
			emit();
			return redactTree({
				ok: true,
				plan: {
					baseRevision: restorePlan.baseRevision, epoch: restorePlan.epoch, op: restorePlan.op,
					scope: restorePlan.scope, changes: restorePlan.changes, effects: restorePlan.effects,
					untouched: restorePlan.untouched, snapshotId: restorePlan.snapshotId,
					planId: restorePlan.planId, inputDigest: restorePlan.inputDigest,
					expiresAt: restorePlan.expiresAt, ttlSec: restorePlan.ttlSec
				},
				fileDigest: active.fileDigest,
				clearFirst: false,
				writes: 0,
				clears: 0
			}, allSecrets());
		}

		function applyReceipt(envelopeOrData, meta) {
			meta = isObj(meta) ? meta : {};
			var data = (isObj(envelopeOrData) && own(envelopeOrData, 'kind')) ? envelopeOrData.data : envelopeOrData;
			if (!isObj(data)) return null;
			var vm = (Txn && typeof Txn.receiptViewModel === 'function')
				? Txn.receiptViewModel({v: 1, method: 'change.confirm', kind: 'response', data: data})
				: {
					state: nstr(data.state || 'unknown'),
					loadedVerified: data.state === 'loaded',
					savedRevision: data.savedRevision,
					loadedRevision: data.loadedRevision
				};

			var prevSavedRev = savedRevision;
			if (isUint(data.savedRevision)) {
				if (data.savedRevision > prevSavedRev) accounting.writes += 1;
				savedRevision = data.savedRevision;
			}
			var postRefCheck = null;
			var refEscalatedProtected = false;

			if (data.state === 'loaded' && isUint(data.loadedRevision)) {
				loadedRevision = data.loadedRevision;
				epoch.savedRevision = savedRevision;
				epoch.loadedRevision = loadedRevision;
				if (isUint(data.runEpoch)) epoch.runEpoch = data.runEpoch;
				if (meta.scope === 'backup.restore') {
					var restoredKv = isObj(meta.candidateKv) ? deepClone(meta.candidateKv)
						: (restorePlan && isObj(restorePlan._candidateKv) ? deepClone(restorePlan._candidateKv) : null);
					if (restoredKv) {
						savedKv = restoredKv;
						loadedKv = deepClone(restoredKv);
						schema = detectStorageSchema(savedKv);
						serviceRunning = nstr(savedKv.ss_basic_enable || '0') === '1';
					}
					postRefCheck = runPostRestoreReferenceRecheck(savedKv, edition, uidMap, loadedEvidence, epoch);
					postRefCheck.savedRevision = savedRevision;
					postRefCheck.loadedRevision = loadedRevision;
					if (!postRefCheck.ok) {
						refEscalatedProtected = true;
						loadedRevision = null;
						serviceRunning = false;
					}
				} else if (meta.scope === 'backup.clear') {
					var cm = meta.clearMode || clearState.mode || 'all';
					savedKv = computeClearedKv(cm, savedKv);
					loadedKv = deepClone(savedKv);
					if (cm === 'all') {
						serviceRunning = false;
						savedKv.ss_basic_enable = '0';
					}
				}
			} else if (data.state === 'old_running' && isUint(data.loadedRevision)) {
				loadedRevision = data.loadedRevision;
			} else if (data.state === 'protected' || data.state === 'unknown') {
				loadedRevision = null;
				if (data.state === 'protected') serviceRunning = false;
			}

			var isProt = data.state === 'protected' || data.guardState === 'active' || refEscalatedProtected;
			var isUnk = needsOriginalQuery(data);

			receiptState = {
				latest: deepClone(data),
				viewModel: deepClone(vm),
				postRestoreRefCheck: postRefCheck,
				protectedGuard: isProt,
				needsReconcile: isProt || isUnk,
				retainSnapshot: isProt || isUnk || data.state === 'old_running' || data.state === 'failed',
				repairLink: (isProt || isUnk) ? {targetHash: '#main', label: '前往 #92 记录与回退（人工对账与回退）'} : null
			};
			if (refEscalatedProtected) {
				setError('POST_RESTORE_REF_UNRESOLVED', 'refs', '恢复后引用重检发现 ' + postRefCheck.unresolvedActiveRefs + ' 项未解决活动引用，已进入保护状态，请前往记录与回退或节点/规则页修复', '#main');
			} else if (isProt) {
				setError((data.failure && data.failure.code) || 'PROTECTED', (data.failure && data.failure.path) || 'guard', '已进入 Fail-Closed 保护状态，恢复点已保留，请前往记录与回退页人工修复', '#main');
			} else if (isUnk) {
				setError((data.failure && data.failure.code) || 'UNKNOWN', (data.failure && data.failure.path) || 'runtime', '运行状态未知，禁止重复提交，请按原任务号对账', '#main');
			} else if (data.state === 'old_running') {
				lastNotice = '已回退并保持旧运行版本（loadedRevision=' + String(loadedRevision) + '）。';
			} else if (data.state === 'loaded') {
				lastNotice = '操作已完成并回读验证（savedRevision=' + String(savedRevision) + ' / loadedRevision=' + String(loadedRevision) + '）。';
			}
			emit();
			return redactTree(receiptState, allSecrets());
		}

		/* Keep private restore material out of the public receipt, even after a lost reply. */
		function needsOriginalQuery(data) {
			return includes(['accepted', 'saved', 'loading', 'unknown'], data.state) || data.nextAction === 'reconcile';
		}

		function validReply(data, requestId) {
			return isObj(data) && data.requestId === requestId &&
				(!Txn || typeof Txn.validateReceipt !== 'function' || Txn.validateReceipt(data, requestId));
		}

		function sendConfirmation(plan, requestId, meta) {
			accounting.confirmCalls += 1;
			var response;
			try {
				response = backupAdapter.confirm({planId: plan.planId, requestId: requestId, inputDigest: plan.inputDigest});
			} catch (ignore) { response = null; }
			if (response && isObj(response.data)) {
				if (response.kind === 'error' && response.data.retry !== 'query') return response;
				if (response.kind === 'response' && validReply(response.data, requestId)) {
					if (needsOriginalQuery(response.data)) {
						pendingOperation = {requestId: requestId, meta: meta};
					}
					return response;
				}
			}
			pendingOperation = {requestId: requestId, meta: meta};
			applyReceipt({state: 'unknown', requestId: requestId, nextAction: 'reconcile'}, meta);
			return {kind: 'error', data: {code: 'UNKNOWN', path: 'requestId', requestId: requestId, retry: 'query'}};
		}

		function confirmRestore(cfOpts) {
			cfOpts = isObj(cfOpts) ? cfOpts : {};
			clearError();
			if (!restorePlan) {
				setError('REPLAN', 'planId', '请先生成绑定当前文件摘要的恢复计划', '#backup');
				emit();
				return {ok: false, code: 'REPLAN', writes: 0, clears: 0};
			}
			/* Strictly enforce loss confirmation and unapplied-draft resolution (NEVER hardcode confirmLossy: true!) */
			var chk = checkRestorePreconditions(cfOpts);
			if (!chk.ok) {
				setError(chk.code, chk.path, chk.message, chk.repairHash);
				emit();
				return redactTree({
					ok: false, code: chk.code, shellCode: chk.shellCode || chk.code,
					path: chk.path, repairHash: chk.repairHash,
					unappliedDraftDiff: chk.unappliedDraftDiff || undefined,
					writes: 0, clears: 0
				}, allSecrets());
			}
			if (chk.active.fileDigest !== restorePlan.boundFileDigest || chk.active.inputHandle !== restorePlan.boundInputHandle) {
				setError('DIGEST_MISMATCH', 'fileDigest', '确认时选中文件已变更，旧计划拒绝执行（写入 0）', '#backup');
				emit();
				return {ok: false, code: 'DIGEST_MISMATCH', shellCode: 'INPUT_CHANGED', path: 'fileDigest', writes: 0, clears: 0};
			}
			if (cfOpts.expectedFileDigest && cfOpts.expectedFileDigest !== restorePlan.boundFileDigest) {
				setError('DIGEST_MISMATCH', 'fileDigest', '传入文件摘要与计划不符，已拒绝执行（写入 0）', '#backup');
				emit();
				return {ok: false, code: 'DIGEST_MISMATCH', shellCode: 'INPUT_CHANGED', path: 'fileDigest', writes: 0, clears: 0};
			}
			if (!backupAdapter || typeof backupAdapter.confirm !== 'function') {
				setError('REAL_WRITE_CLOSED', 'transport', '当前浏览器会话仅开放只读预检与草稿建立，真实提交需通过受控内部执行通道', '#main');
				emit();
				return {ok: false, code: 'REAL_WRITE_CLOSED', path: 'transport', writes: 0, clears: 0};
			}
			var reqId = nstr(cfOpts.requestId || ('U_BAK_' + String(nowMsFn())));
			var resp = sendConfirmation(restorePlan, reqId, {scope: 'backup.restore', candidateKv: restorePlan._candidateKv});
			if (resp && resp.kind === 'error') {
				setError(resp.data.code, resp.data.path, '恢复确认未执行（' + resp.data.code + '）', resp.data.retry === 'query' ? '#main' : '#backup');
				emit();
				return redactTree({ok: false, code: resp.data.code, path: resp.data.path, retry: resp.data.retry, requestId: resp.data.requestId, fault: resp.data, writes: resp.data.writes}, allSecrets());
			}
			if (resp && resp.kind === 'response') {
				var applied = applyReceipt(resp, {scope: 'backup.restore', candidateKv: restorePlan._candidateKv});
				var fullyOk = resp.data.state === 'loaded' && !applied.protectedGuard;
				return redactTree({ok: fullyOk, receipt: resp.data, receiptState: applied}, allSecrets());
			}
			setError('INVALID_RESPONSE', 'response', '收到无效回执响应', '#main');
			emit();
			return {ok: false, code: 'INVALID_RESPONSE', writes: 0};
		}

		function cancelRestore() {
			clearError();
			retireSelection();
			lastNotice = '已取消恢复草稿，当前节点与配置均未改动（写入 0）。';
			emit();
			return {ok: true, cancelled: true, writes: 0, businessWrites: 0, clears: 0};
		}

		/* ---- Section 4: Clear Protection (remove_SS_node) ---- */

		function guardClearState() {
			if (receiptState.protectedGuard || receiptState.needsReconcile) {
				setError('PROTECTED_RECONCILE_REQUIRED', 'guard', '当前处于保护/未知状态，禁止执行清空，请先前往 #92 记录与回退对账', '#main');
				emit();
				return {ok: false, code: 'PROTECTED_RECONCILE_REQUIRED', path: 'guard', repairHash: '#main', allowed: false, writes: 0, clears: 0};
			}
			return null;
		}

		function beginClearScope(mode) {
			clearError();
			var gErr = guardClearState();
			if (gErr) return gErr;
			var ev = evaluateClearProtection(mode, savedKv, {
				recoveryPoint: recoveryPoint,
				secrets: allSecrets()
			});
			if (!ev.ok) {
				setError(ev.code, 'clear', '未知清空范围');
				emit();
				return ev;
			}
			clearState = {
				mode: mode,
				phase: ev.allowed ? 'scope_reviewed' : 'blocked',
				evaluation: ev,
				ackScope: false,
				plan: null,
				lastCancelResult: null
			};
			if (!ev.allowed && ev.blockers.length > 0) {
				setError(ev.blockers[0].code, ev.blockers[0].path, ev.blockers[0].label, ev.blockers[0].targetHash);
			} else {
				lastNotice = mode === 'all'
					? '已生成清空全部配置影响范围提示；需完成二次确认进入待应用草稿（仍可取消）。'
					: ('已查看' + (mode === 'nodes' ? '仅删节点' : '仅删订阅节点') + '范围，建议使用 #89 专用节点管理入口。');
			}
			emit();
			return redactTree(mergeObj(ev, {phase: clearState.phase}), allSecrets());
		}

		function confirmClearStep2(stepOpts) {
			stepOpts = isObj(stepOpts) ? stepOpts : {};
			clearError();
			var gErr = guardClearState();
			if (gErr) return gErr;
			if (!clearState.mode || clearState.phase === 'idle') {
				setError('SCOPE_REVIEW_REQUIRED', 'clear', '请先查看清空范围说明再进行二次确认');
				emit();
				return {ok: false, code: 'SCOPE_REVIEW_REQUIRED', writes: 0, clears: 0};
			}
			var ev = evaluateClearProtection(clearState.mode, savedKv, {
				recoveryPoint: recoveryPoint,
				secrets: allSecrets()
			});
			clearState.evaluation = ev;
			if (!ev.allowed) {
				clearState.phase = 'blocked';
				setError(ev.blockers[0].code, ev.blockers[0].path, ev.blockers[0].label, ev.blockers[0].targetHash);
				emit();
				return {ok: false, code: ev.blockers[0].code, path: ev.blockers[0].path, repairHash: ev.blockers[0].targetHash, writes: 0, clears: 0};
			}
			if (stepOpts.confirmed !== true || stepOpts.ackScope !== true) {
				setError('CONFIRMATION_REQUIRED', 'clear', '必须勾选影响范围确认并执行二次确认');
				emit();
				return {ok: false, code: 'CONFIRMATION_REQUIRED', writes: 0, clears: 0};
			}
			if (backupDraft) backupDraft.setScope(Backup.CLEAR_SCOPE, clearState.mode);
			clearState.ackScope = true;
			clearState.phase = 'draft_staged';
			lastNotice = '清空操作已进入待应用草稿（写入 0），节点与设置仍保持原样，可随时放弃。';
			emit();
			return redactTree({
				ok: true,
				mode: clearState.mode,
				phase: 'draft_staged',
				cancellable: true,
				retainRecoveryPoint: true,
				appliesFresh40DefaultsOnlyOnClear: clearState.mode === 'all',
				writes: 0,
				businessWrites: 0,
				clears: 0
			}, allSecrets());
		}

		function cancelClearDraft() {
			clearError();
			if (backupDraft) backupDraft.cancel();
			clearState = {
				mode: null,
				phase: 'idle',
				evaluation: null,
				ackScope: false,
				plan: null,
				lastCancelResult: {cancelled: true, writes: 0, businessWrites: 0, clears: 0, configIntact: true}
			};
			lastNotice = '已放弃清空草稿，全部节点与其他设置保持不变（写入 0）。';
			emit();
			return deepClone(clearState.lastCancelResult);
		}

		function buildClearPreview(pvOpts) {
			pvOpts = isObj(pvOpts) ? pvOpts : {};
			clearError();
			var gErr = guardClearState();
			if (gErr) return gErr;
			if (clearState.phase !== 'draft_staged' || !clearState.mode) {
				setError('STAGED_DRAFT_REQUIRED', 'clear', '请先完成范围提示与二次确认进入清空待应用草稿');
				emit();
				return {ok: false, code: 'STAGED_DRAFT_REQUIRED', writes: 0, clears: 0};
			}
			var ev = evaluateClearProtection(clearState.mode, savedKv, {
				recoveryPoint: recoveryPoint,
				secrets: allSecrets()
			});
			if (!ev.allowed) {
				setError(ev.blockers[0].code, ev.blockers[0].path, ev.blockers[0].label, ev.blockers[0].targetHash);
				emit();
				return {ok: false, code: ev.blockers[0].code, path: ev.blockers[0].path, writes: 0, clears: 0};
			}
			var grantId = nstr(pvOpts.grantId || '');
			if (!grantId) {
				setError('GRANT_REQUIRED', 'grantId', '清空计划需要二次确认授权');
				emit();
				return {ok: false, code: 'GRANT_REQUIRED', path: 'grantId', writes: 0, clears: 0};
			}
			if (backupAdapter && typeof backupAdapter.preview === 'function' && pvOpts.useAdapter !== false) {
				var cReq = Backup.makeClearPreviewData({baseRevision: savedRevision, epoch: epoch}, grantId, clearState.mode);
				clearState.plan = null;
				var cResp = backupAdapter.preview(cReq);
				if (cResp && cResp.kind === 'error') {
					setError(cResp.data.code, cResp.data.path, '清空计划被拒绝（' + cResp.data.code + '）', '#main');
					emit();
					return redactTree({ok: false, code: cResp.data.code, path: cResp.data.path, fault: cResp.data, writes: 0, clears: 0}, allSecrets());
				}
				if (!matchesPreview(cResp, 'backup.clear', 'backup.clearMode', clearState.mode)) return rejectInput();
				clearState.plan = deepClone(cResp.data);
				lastNotice = '已生成清空执行计划（保留恢复点 ' + nstr(cResp.data.snapshotId) + '），写入 0。';
				emit();
				return redactTree({ok: true, plan: cResp.data, writes: 0, clears: 0}, allSecrets());
			}
			var cd = sha256Hex(canonicalJson({mode: clearState.mode, baseRevision: savedRevision, defaults: DEFAULT_CLEAR_ALL_DEFAULTS}));
			clearState.plan = {
				baseRevision: savedRevision,
				epoch: deepClone(epoch),
				op: 'apply',
				scope: ['backup.clear'],
				changes: [
					{field: 'backup.clearMode', before: 'none', after: clearState.mode},
					{field: 'backup.candidateDigest', before: sha256Hex(canonicalJson(savedKv)), after: cd}
				],
				effects: ['verify_recovery', 'verify_budget', 'write_clear_candidate', 'readback_candidate', 'load_clear_candidate'],
				untouched: ['binaryVersion', 'pluginVersion', 'versionKeys', 'packageArchive'],
				snapshotId: recoveryPoint.snapshotId || snapshotId,
				planId: 'P' + cd,
				inputDigest: cd,
				expiresAt: null,
				ttlSec: 300
			};
			lastNotice = '已生成本地清空预检计划，尚未执行写入。';
			emit();
			return redactTree({ok: true, plan: clearState.plan, writes: 0, clears: 0}, allSecrets());
		}

		function confirmClear(cfOpts) {
			cfOpts = isObj(cfOpts) ? cfOpts : {};
			clearError();
			var gErr = guardClearState();
			if (gErr) return gErr;
			if (clearState.phase !== 'draft_staged' || !clearState.plan) {
				setError('REPLAN', 'clear', '请先进入清空草稿并生成清空计划');
				emit();
				return {ok: false, code: 'REPLAN', writes: 0, clears: 0};
			}
			if (!backupAdapter || typeof backupAdapter.confirm !== 'function') {
				setError('REAL_WRITE_CLOSED', 'transport', '当前浏览器会话未开放真实清空写入，需通过受控内部事务通道执行', '#main');
				emit();
				return {ok: false, code: 'REAL_WRITE_CLOSED', path: 'transport', writes: 0, clears: 0};
			}
			var reqId = nstr(cfOpts.requestId || ('U_CLR_' + String(nowMsFn())));
			var resp = sendConfirmation(clearState.plan, reqId, {scope: 'backup.clear', clearMode: clearState.mode});
			if (resp && resp.kind === 'error') {
				setError(resp.data.code, resp.data.path, '清空执行被拒绝（' + resp.data.code + '）', '#main');
				emit();
				return redactTree({ok: false, code: resp.data.code, path: resp.data.path, retry: resp.data.retry, requestId: reqId, fault: resp.data, writes: resp.data.writes, clears: 0}, allSecrets());
			}
			if (resp && resp.kind === 'response') {
				var applied = applyReceipt(resp, {scope: 'backup.clear', clearMode: clearState.mode});
				if (resp.data.state === 'loaded') {
					clearState.phase = 'completed';
					accounting.clears += 1;
				}
				return redactTree({
					ok: resp.data.state === 'loaded',
					receipt: resp.data,
					receiptState: applied,
					serviceStopped: !serviceRunning,
					enableAfter: nstr(savedKv.ss_basic_enable || '0'),
					savedNodeCountAfter: extractNodesFromKv(savedKv).order.length
				}, allSecrets());
			}
			setError('INVALID_RESPONSE', 'response', '收到无效清空回执', '#main');
			emit();
			return {ok: false, code: 'INVALID_RESPONSE', writes: 0, clears: 0};
		}

		/* ---- Reconnect Query (Original RequestId Only, Zero Replay) ---- */

		function queryOriginal(requestId) {
			clearError();
			var rid = trimStr(requestId || (receiptState.latest && receiptState.latest.requestId) || '');
			if (!rid) {
				setError('INVALID_REQUEST', 'requestId', '缺少原任务号，无法查单');
				emit();
				return {ok: false, code: 'INVALID_REQUEST', writes: 0};
			}
			if (!backupAdapter || typeof backupAdapter.query !== 'function') {
				setError('TRANSPORT_UNAVAILABLE', 'transport', '当前无可用内部查单通道，请前往 #92 记录与回退', '#main');
				emit();
				return {ok: false, code: 'TRANSPORT_UNAVAILABLE', writes: 0};
			}
			var expected = pendingOperation ? pendingOperation.requestId : (receiptState.latest && receiptState.latest.requestId);
			if (expected && rid !== expected) return {ok: false, code: 'REQUEST_MISMATCH', writes: 0};
			accounting.queryCalls += 1;
			var resp;
			try { resp = backupAdapter.query(rid); }
			catch (ignore) { return {ok: false, code: 'UNKNOWN', retry: 'query', requestId: rid, writes: 0}; }
			if (resp && resp.kind === 'error') {
				setError(resp.data.code, resp.data.path, '按原任务号查单失败（' + resp.data.code + '）', '#main');
				emit();
				return redactTree({ok: false, code: resp.data.code, path: resp.data.path, fault: resp.data, writes: 0}, allSecrets());
			}
			if (resp && resp.kind === 'response') {
				if (!validReply(resp.data, rid)) return {ok: false, code: 'REQUEST_MISMATCH', writes: 0};
				/* A duplicate terminal query must not erase a protected reference check or clear twice. */
				if (!pendingOperation && expected) {
					return redactTree({ok: true, receipt: receiptState.latest, receiptState: receiptState, writes: 0}, allSecrets());
				}
				var meta = pendingOperation ? pendingOperation.meta : {scope: 'query'};
				if (!needsOriginalQuery(resp.data)) pendingOperation = null;
				if (meta.scope === 'backup.clear' && resp.data.state === 'loaded') {
					clearState.phase = 'completed';
					accounting.clears += 1;
				}
				var applied = applyReceipt(resp, meta);
				return redactTree({ok: true, receipt: resp.data, receiptState: applied, writes: 0}, allSecrets());
			}
			return {ok: false, code: 'INVALID_RESPONSE', writes: 0};
		}

		function navigateTo(targetHash, params) {
			var filtered = filterNavParams(params || {});
			if (onNavigate) {
				onNavigate(targetHash, filtered);
				return true;
			}
			return false;
		}

		function isDirty() {
			return Boolean(
				pendingRead !== null ||
				activeUploadHandle !== null ||
				restoreDraft !== null ||
				restorePlan !== null ||
				(clearState.phase !== 'idle' && clearState.phase !== 'completed') ||
				receiptState.protectedGuard ||
				receiptState.needsReconcile
			);
		}

		function getViewModel() {
			var stagedList = [];
			for (var i = 0; i < stagedOrder.length; i++) {
				var h = stagedOrder[i];
				if (!own(stagedUploads, h)) continue;
				var r = stagedUploads[h];
				stagedList.push({
					uploadId: r.uploadId,
					inputHandle: r.inputHandle,
					fileDigest: r.fileDigest,
					shortDigest: r.fileDigest.slice(0, 12),
					format: r.format,
					byteCount: r.byteCount,
					filename: r.filename,
					baselineRevision: r.baselineRevision,
					active: h === activeUploadHandle,
					state: r.preflight ? r.preflight.state : 'invalid'
				});
			}
			var activeRec = (activeUploadHandle && own(stagedUploads, activeUploadHandle)) ? stagedUploads[activeUploadHandle] : null;
			var unapplied = currentUnappliedDrafts();
			var unappliedDiff = computeUnappliedDraftDiff(unapplied, activeRec ? activeRec._candidateKv : null);
			var freeBytes = isUint(recoveryPoint.freeBytes) ? recoveryPoint.freeBytes : 8388608;
			var reqBytes = isUint(recoveryPoint.requiredBudgetBytes) ? recoveryPoint.requiredBudgetBytes : 65536;
			var nodesInfo = extractNodesFromKv(savedKv);

			return redactTree({
				route: ROUTE,
				pageId: PAGE_ID,
				edition: edition,
				storageSchema: schema,
				savedRevision: savedRevision,
				loadedRevision: loadedRevision,
				snapshotId: snapshotId,
				serviceRunning: serviceRunning,
				savedNodeCount: nodesInfo.order.length,
				returnOrigin: returnOrigin,
				legacyControls6: LEGACY_CONTROLS_6,
				exports: getExportCards(),
				upload: {
					activeInputHandle: activeUploadHandle,
					activeFileDigest: activeRec ? activeRec.fileDigest : null,
					activeUploadId: activeRec ? activeRec.uploadId : null,
					activeFilename: activeRec ? activeRec.filename : '',
					stagedCount: stagedList.length,
					staged: stagedList,
					uploadOnlyIsNotComplete: true
				},
				preflight: activePreflight,
				conflicts: {
					hasUnappliedDrafts: unapplied.length > 0,
					unappliedDrafts: unapplied,
					unappliedDraftDiff: unappliedDiff,
					draftConflictChoice: draftConflictChoice,
					lossyConfirmed: lossyConfirmed,
					requiresLossyConfirm: Boolean(activePreflight && activePreflight.losses && activePreflight.losses.length > 0),
					restoreDraft: restoreDraft,
					restorePlan: restorePlan ? {
						planId: restorePlan.planId,
						inputDigest: restorePlan.inputDigest,
						snapshotId: restorePlan.snapshotId,
						boundFileDigest: restorePlan.boundFileDigest,
						boundInputHandle: restorePlan.boundInputHandle
					} : null,
					recoveryPoint: {
						verified: Boolean(recoveryPoint && recoveryPoint.verified === true),
						snapshotId: recoveryPoint.snapshotId || null,
						savedRevision: isUint(recoveryPoint.savedRevision) ? recoveryPoint.savedRevision : savedRevision,
						freeBytes: freeBytes,
						requiredBudgetBytes: reqBytes,
						spaceOk: freeBytes >= reqBytes
					},
					oldProgram: {
						oldBinaryRecoverable: Boolean(oldProgram.oldBinaryRecoverable),
						oldDependencies: Boolean(oldProgram.oldDependencies),
						ok: Boolean(oldProgram.oldBinaryRecoverable && oldProgram.oldDependencies)
					}
				},
				danger: {
					clearMode: clearState.mode,
					phase: clearState.phase,
					ackScope: clearState.ackScope,
					evaluation: clearState.evaluation || evaluateClearProtection('all', savedKv, {recoveryPoint: recoveryPoint, secrets: allSecrets()}),
					nodesEntry: {targetHash: '#nodes', issue: 89, label: '仅删除节点（前往 #89 节点库）'},
					subscriptionsEntry: {targetHash: '#profiles', issue: 89, label: '仅删除订阅节点（前往 #89 订阅档案）'},
					hasPlan: Boolean(clearState.plan),
					lastCancelResult: clearState.lastCancelResult
				},
				receipt: receiptState,
				lastError: lastError,
				lastNotice: lastNotice,
				dirty: isDirty(),
				accounting: deepClone(accounting)
			}, allSecrets());
		}

		return {
			getViewModel: getViewModel,
			getExportCards: getExportCards,
			runExport: runExport,
			beginFileRead: beginFileRead,
			stageUpload: stageUpload,
			selectUpload: selectUpload,
			getPreflight: function() { return activePreflight ? redactTree(activePreflight, allSecrets()) : null; },
			acknowledgeLosses: acknowledgeLosses,
			resolveUnappliedDraftConflict: resolveUnappliedDraftConflict,
			buildRestorePreview: buildRestorePreview,
			confirmRestore: confirmRestore,
			cancelRestore: cancelRestore,
			beginClearScope: beginClearScope,
			confirmClearStep2: confirmClearStep2,
			cancelClearDraft: cancelClearDraft,
			buildClearPreview: buildClearPreview,
			confirmClear: confirmClear,
			queryOriginal: queryOriginal,
			applyReceipt: applyReceipt,
			navigateTo: navigateTo,
			setReturnOrigin: function(o) { returnOrigin = sanitizeReturnOrigin(o); emit(); },
			isDirty: isDirty,
			getSanitizedKv: function() { return getSanitizedKv(savedKv, allSecrets()); },
			getAccounting: function() { return deepClone(accounting); },
			setRecoveryPoint: function(rp) {
				recoveryPoint = isObj(rp) ? deepClone(rp) : {verified: false};
				restorePlan = clearState.plan = null;
				emit();
			},
			setOldProgram: function(op) {
				oldProgram = isObj(op) ? deepClone(op) : {oldBinaryRecoverable: false, oldDependencies: false};
				restorePlan = clearState.plan = null;
				emit();
			},
			subscribe: function(fn) {
				if (typeof fn === 'function') listeners.push(fn);
				return function() {
					var ix = listeners.indexOf(fn);
					if (ix !== -1) listeners.splice(ix, 1);
				};
			}
		};
	}

	/* ---------------- Strict No-innerHTML DOM Mount ---------------- */

	function mountBackupUi(container, options) {
		options = isObj(options) ? options : {};
		var doc = options.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!container || !doc) throw new Error('mountBackupUi requires container and document');
		var center = options.center || createBackupCenter(options.centerOptions || {});
		var uidPrefix = 'fss4-bk-m' + String(++mountSeq) + '-';
		var mounted = true;
		var visible = false;

		function clearNode(el) {
			while (el && el.firstChild) el.removeChild(el.firstChild);
		}
		function mk(tag, cls, text, attrs) {
			var el = doc.createElement(tag);
			if (cls) el.className = cls;
			if (text !== undefined && text !== null) el.textContent = String(text);
			if (isObj(attrs)) {
				var ks = Object.keys(attrs), i;
				for (i = 0; i < ks.length; i++) el.setAttribute(ks[i], String(attrs[ks[i]]));
			}
			return el;
		}

		function handleFileObject(fileObj) {
			if (!fileObj) return;
			var complete = center.beginFileRead();
			var fname = nstr(fileObj.name || 'backup.dat');
			var fsize = isUint(fileObj.size) ? fileObj.size : undefined;
			if (typeof fileObj.content === 'string' || Array.isArray(fileObj.content)) {
				complete({name: fname, size: fsize, content: fileObj.content});
				return;
			}
			var ReaderCtor = (options.FileReader || (typeof FileReader !== 'undefined' ? FileReader : (root && root.FileReader))) || null;
			function failed() {
				if (mounted) complete({name: fname, content: ''});
			}
			if (typeof ReaderCtor !== 'function') return failed();
			try {
				var reader = new ReaderCtor();
				reader.onload = function() {
					if (mounted) complete({name: fname, size: fsize, content: reader.result});
				};
				reader.onerror = reader.onabort = failed;
				reader.readAsText(fileObj);
			} catch (err) { failed(); }
		}

		function render() {
			if (!mounted) return;
			var vm = center.getViewModel();
			clearNode(container);

			var view = mk('div', 'fss4-bk-view');

			/* Header & Quick Navigation */
			var hdr = mk('div', 'fss4-bk-card');
			hdr.appendChild(mk('div', 'fss4-bk-heading', '维护 → 备份与恢复（#backup）'));
			hdr.appendChild(mk('div', 'fss4-bk-line',
				'版本能力：' + (vm.edition === 'lite' ? 'Lite（6 协议，Full 专属节点隔离保留）' : 'Full（9 协议）') +
				' ｜ 存储格式：Schema ' + vm.storageSchema +
				' ｜ 已保存版：R' + vm.savedRevision +
				' ｜ 已加载版：' + (vm.loadedRevision === null ? '未知' : ('R' + vm.loadedRevision)) +
				' ｜ 节点数：' + vm.savedNodeCount));
			var navBar = mk('div', 'fss4-bk-actions');
			var navItems = [
				{act: 'nav-main', hash: '#main', label: '记录与回退（#92）'},
				{act: 'nav-nodes', hash: '#nodes', label: '节点库（#89）'},
				{act: 'nav-profiles', hash: '#profiles', label: '订阅档案（#89）'},
				{act: 'nav-update', hash: '#update', label: '版本与规则'}
			];
			var ni;
			for (ni = 0; ni < navItems.length; ni++) {
				(function(item) {
					var b = mk('button', 'fss4-bk-btn', item.label, {type: 'button', 'data-fss4-bk-action': item.act});
					b.addEventListener('click', function() { center.navigateTo(item.hash, {source: 'backup'}); }, false);
					navBar.appendChild(b);
				}(navItems[ni]));
			}
			hdr.appendChild(navBar);
			if (vm.lastNotice) hdr.appendChild(mk('div', 'fss4-bk-notice', vm.lastNotice));
			if (vm.lastError) {
				var errBox = mk('div', 'fss4-bk-error', '[' + vm.lastError.code + '] ' + vm.lastError.message);
				if (vm.lastError.repairHash && vm.lastError.repairHash !== '#backup') {
					var repBtn = mk('button', 'fss4-bk-btn', '前往修复入口（' + vm.lastError.repairHash + '）', {type: 'button', 'data-fss4-bk-action': 'error-repair-nav'});
					repBtn.addEventListener('click', function() { center.navigateTo(vm.lastError.repairHash, {source: 'backup', notice: vm.lastError.code}); }, false);
					errBox.appendChild(repBtn);
				}
				hdr.appendChild(errBox);
			}
			view.appendChild(hdr);

			/* Section 1: Export & Package */
			var secExp = mk('div', 'fss4-bk-card', null, {'data-fss4-bk-section': 'export'});
			secExp.appendChild(mk('div', 'fss4-bk-subheading', '1. 导出与打包（仅导出已保存版本，不提交其他草稿）'));
			var expGrid = mk('div', 'fss4-bk-grid');
			for (var ei = 0; ei < vm.exports.length; ei++) {
				(function(card) {
					var cEl = mk('div', 'fss4-bk-subcard', null, {'data-fss4-bk-export': card.kind});
					cEl.appendChild(mk('div', 'fss4-bk-subheading', card.title + ' [' + card.actionAnchor + ']'));
					cEl.appendChild(mk('div', 'fss4-bk-line', card.scopeSummary));
					cEl.appendChild(mk('div', 'fss4-bk-line',
						'来源版本：' + card.sourceVersion + ' ｜ 时间：' + card.timestamp +
						' ｜ 含敏感资料：' + (card.containsSecrets ? '是（预览与日志已脱敏）' : '否（仅程序归档）') +
						' ｜ 可作为配置恢复：' + (card.restorableAsConfig ? '是' : '否（严禁上传恢复）')));
					cEl.appendChild(mk('div', 'fss4-bk-line', '完成状态：' + card.status + ' ｜ 仅导出已保存版本：是'));
					if (card.warning) cEl.appendChild(mk('div', 'fss4-bk-warn', card.warning));
					if (card.blockCode === 'NO_SNAPSHOT') {
						cEl.appendChild(mk('div', 'fss4-bk-warn', '缺少已验证恢复点（NO_SNAPSHOT）：存在 4.0 有损项，已默认阻止旧版兼容导出。'));
					}
					if (card.losses && card.losses.length > 0) {
						cEl.appendChild(mk('div', 'fss4-bk-warn', '旧格式有损/不可表达项：' + card.losses.join('、')));
					}
					var expBtn = mk('button', 'fss4-bk-btn', '执行' + card.title, {type: 'button', 'data-fss4-bk-action': 'export-' + card.kind});
					expBtn.addEventListener('click', function() { center.runExport(card.kind); }, false);
					cEl.appendChild(expBtn);
					expGrid.appendChild(cEl);
				}(vm.exports[ei]));
			}
			secExp.appendChild(expGrid);
			view.appendChild(secExp);

			/* Section 2: Restore Preflight */
			var secPf = mk('div', 'fss4-bk-card', null, {'data-fss4-bk-section': 'preflight'});
			secPf.appendChild(mk('div', 'fss4-bk-subheading', '2. 恢复预检（只读内容校验，文件名后缀不代替格式解析）'));
			var fileRow = mk('div', 'fss4-bk-field-row');
			var fileInp = mk('input', 'fss4-bk-file-input', null, {
				id: uidPrefix + 'backup-file',
				type: 'file',
				'data-fss4-bk-field': 'backup_file'
			});
			fileInp.addEventListener('change', function(ev) {
				var target = (ev && ev.target) ? ev.target : fileInp;
				var f = target.files && target.files[0] ? target.files[0] : null;
				if (f) handleFileObject(f);
			}, false);
			fileRow.appendChild(mk('label', 'fss4-bk-line', '选择备份文件（原生 JSON 或旧版 SH，自动按内容识别，拒绝插件包与非数据脚本）：'));
			fileRow.appendChild(fileInp);
			var dropZone = mk('div', 'fss4-bk-dropzone', '拖放备份文件至此执行只读预检（写入 0）', {'data-fss4-bk-dropzone': '1'});
			dropZone.addEventListener('drop', function(ev) {
				if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
				var dt = ev && ev.dataTransfer ? ev.dataTransfer : null;
				var f = dt && dt.files && dt.files[0] ? dt.files[0] : null;
				if (f) handleFileObject(f);
			}, false);
			fileRow.appendChild(dropZone);
			secPf.appendChild(fileRow);

			if (vm.preflight) {
				var pf = vm.preflight;
				secPf.appendChild(mk('div', 'fss4-bk-line',
					'格式：' + pf.format + ' ｜ 可读性：' + (pf.readable ? '可读' : '不可读') +
					' ｜ 来源版本：' + (pf.sourceVersion || '未知') +
					' ｜ 能力：' + pf.pkgType +
					' ｜ 状态：' + pf.state +
					' ｜ 文件摘要：' + (pf.fileDigest ? pf.fileDigest.slice(0, 16) : '-')));
				if (pf.identities) {
					secPf.appendChild(mk('div', 'fss4-bk-line',
						'可识别节点：' + pf.identities.identifiableCount +
						' ｜ 缺失身份：' + pf.identities.missingCount +
						' ｜ 身份冲突：' + pf.identities.conflictCount +
						' ｜ Lite 隔离节点：' + pf.identities.quarantinedNodeIds.length));
				}
				if (pf.diff) {
					var df = pf.diff;
					secPf.appendChild(mk('div', 'fss4-bk-row',
						'方案与模式：' + (df.planMode.modeBefore || '-') + ' -> ' + (df.planMode.modeAfter || '-') +
						' ｜ 节点数：' + df.nodes.countBefore + ' -> ' + df.nodes.countAfter +
						' ｜ 顺序：[' + df.nodes.orderBefore.join(',') + '] -> [' + df.nodes.orderAfter.join(',') + ']' +
						(df.nodes.pureAaaaNodes.length ? (' ｜ 纯 AAAA 节点：' + df.nodes.pureAaaaNodes.join(',')) : '')));
					secPf.appendChild(mk('div', 'fss4-bk-row',
						'出口与规则：系统=' + df.rolesAndRouting.systemAfter.value + '(' + df.rolesAndRouting.systemAfter.binding + ')' +
						' / 备用=' + df.rolesAndRouting.failoverAfter.value +
						' / 兜底=' + df.rolesAndRouting.fallbackAfter.value + '(' + df.rolesAndRouting.fallbackAfter.binding + ')' +
						' / 前置=' + df.rolesAndRouting.frontAfter.value + '(' + df.rolesAndRouting.frontAfter.binding + ')' +
						' / IPv6=' + df.rolesAndRouting.ipv6NodeAfter.value +
						' / 规则数=' + df.rolesAndRouting.rulesCountAfter));
					secPf.appendChild(mk('div', 'fss4-bk-row',
						'设备范围（ACL）：总行 ' + df.acl.after.rowCount +
						' ｜ ss_acl_match 空值=' + df.acl.after.emptyMatchCount +
						' ｜ 空 IP 仅 MAC=' + df.acl.emptyIpMacOnlyRows.length +
						' ｜ 同 MAC 双仅 IP=' + df.acl.sameMacDualIpOnlyRows.length +
						' ｜ 单 IP 组合=' + df.acl.singleIpComboRows.length +
						' ｜ 节点仅解析 IPv4=' + df.nodeIpv4Only.afterEffective));
					secPf.appendChild(mk('div', 'fss4-bk-row',
						'DNS 主方案：' + df.dns.planBefore + ' -> ' + df.dns.planAfter +
						' ｜ 订阅档案数：' + df.subscriptions.after.profileCount +
						' ｜ 内部优化项（默认隐藏且不因回填启用）：flags=' + df.preferences.flagsAfter));
				}
				if (pf.lossDetails && pf.lossDetails.length > 0) {
					var lossBox = mk('div', 'fss4-bk-warn');
					lossBox.appendChild(mk('div', 'fss4-bk-line', '有损 / 不可逆差异（必须确认后才能建立恢复草稿）：'));
					for (var li = 0; li < pf.lossDetails.length; li++) {
						lossBox.appendChild(mk('div', 'fss4-bk-line', '• [' + pf.lossDetails[li].code + '] ' + pf.lossDetails[li].label));
					}
					secPf.appendChild(lossBox);
				}
			} else {
				secPf.appendChild(mk('div', 'fss4-bk-line', '尚未选择备份文件；预检、取消与校验失败均保持业务配置写入为 0。'));
			}
			view.appendChild(secPf);

			/* Section 3: Conflicts, Dual-Upload Isolation & Recovery Point */
			var secCf = mk('div', 'fss4-bk-card', null, {'data-fss4-bk-section': 'conflicts'});
			secCf.appendChild(mk('div', 'fss4-bk-subheading', '3. 冲突、双上传隔离与独立恢复点'));
			secCf.appendChild(mk('div', 'fss4-bk-line',
				'独立恢复点：' + (vm.conflicts.recoveryPoint.verified ? ('已验证（' + (vm.conflicts.recoveryPoint.snapshotId || 'verified') + '）') : '未验证（禁止覆盖/清空）') +
				' ｜ 空间预算：' + (vm.conflicts.recoveryPoint.spaceOk ? '充足' : '空间不足') +
				' ｜ 旧程序与依赖：' + (vm.conflicts.oldProgram.ok ? '可用' : '缺失')));

			if (vm.upload.staged.length > 0) {
				var stWrap = mk('div', 'fss4-bk-row');
				stWrap.appendChild(mk('div', 'fss4-bk-line', '已隔离上传列表（仅当前选中摘要允许执行，不按最近文件隐式切换）：'));
				for (var si = 0; si < vm.upload.staged.length; si++) {
					(function(st) {
						var row = mk('div', 'fss4-bk-line');
						row.appendChild(mk('span', '', (st.active ? '[当前选中] ' : '[已隔离] ') + st.filename + ' (' + st.format + ', sha256=' + st.shortDigest + '…) '));
						if (!st.active) {
							var sw = mk('button', 'fss4-bk-btn', '切换到此文件', {type: 'button', 'data-fss4-bk-action': 'select-upload'});
							sw.addEventListener('click', function() { center.selectUpload(st.inputHandle, st.fileDigest); }, false);
							row.appendChild(sw);
						}
						stWrap.appendChild(row);
					}(vm.upload.staged[si]));
				}
				secCf.appendChild(stWrap);
			}

			if (vm.preflight && vm.preflight.repairTargets && vm.preflight.repairTargets.length > 0) {
				var repWrap = mk('div', 'fss4-bk-warn');
				repWrap.appendChild(mk('div', 'fss4-bk-line', '迁移与引用冲突修复位置（明确解决前禁止静默改用其他出口或直连）：'));
				for (var ri = 0; ri < vm.preflight.repairTargets.length; ri++) {
					(function(rt) {
						var rRow = mk('div', 'fss4-bk-line');
						rRow.appendChild(mk('span', '', '[' + rt.code + '] ' + rt.label + ' '));
						var rBtn = mk('button', 'fss4-bk-btn', '前往 ' + rt.targetHash, {type: 'button', 'data-fss4-bk-nav': rt.targetHash});
						rBtn.addEventListener('click', function() { center.navigateTo(rt.targetHash, {source: 'backup', notice: rt.code}); }, false);
						rRow.appendChild(rBtn);
						repWrap.appendChild(rRow);
					}(vm.preflight.repairTargets[ri]));
				}
				secCf.appendChild(repWrap);
			}

			if (vm.conflicts.hasUnappliedDrafts) {
				var draftBox = mk('div', 'fss4-bk-warn', null, {'data-fss4-bk-unapplied-diff': '1'});
				draftBox.appendChild(mk('div', 'fss4-bk-line', '检测到 ' + vm.conflicts.unappliedDrafts.length + ' 项未应用草稿与导入差异（请先明确处理，不会静默合并或丢弃）：'));
				for (var di = 0; di < vm.conflicts.unappliedDraftDiff.length; di++) {
					var dRow = vm.conflicts.unappliedDraftDiff[di];
					draftBox.appendChild(mk('div', 'fss4-bk-line',
						'• ' + dRow.label + '（' + dRow.field + '）：草稿=' + dRow.draftAfter + ' vs 导入=' + dRow.backupAfter + ' [' + dRow.relation + ']'));
				}
				secCf.appendChild(draftBox);
			}
			if (vm.conflicts.requiresLossyConfirm) {
				var lossLabel = mk('label', 'fss4-bk-line');
				var lossChk = mk('input', '', null, {id: uidPrefix + 'confirm-lossy', type: 'checkbox', 'data-fss4-bk-field': 'confirm_lossy'});
				lossChk.checked = vm.conflicts.lossyConfirmed;
				lossChk.addEventListener('change', function() { center.acknowledgeLosses(lossChk.checked); }, false);
				lossLabel.appendChild(lossChk);
				lossLabel.appendChild(mk('span', '', ' 我已确认上述有损或不可逆差异'));
				secCf.appendChild(lossLabel);
			}

			var cfActs = mk('div', 'fss4-bk-actions');
			var btnRet = mk('button', 'fss4-bk-btn', '返回处理现有草稿', {type: 'button', 'data-fss4-bk-action': 'resolve-draft-return'});
			btnRet.addEventListener('click', function() { center.resolveUnappliedDraftConflict('return'); }, false);
			var btnKeep = mk('button', 'fss4-bk-btn', '保留现有版本', {type: 'button', 'data-fss4-bk-action': 'resolve-draft-keep'});
			btnKeep.addEventListener('click', function() { center.resolveUnappliedDraftConflict('keep_current'); }, false);
			var btnEst = mk('button', 'fss4-bk-btn', '确认以备份建立恢复草稿', {type: 'button', 'data-fss4-bk-action': 'resolve-draft-establish'});
			btnEst.addEventListener('click', function() { center.resolveUnappliedDraftConflict('establish_restore_draft'); }, false);
			var btnCancel = mk('button', 'fss4-bk-btn', '取消恢复草稿', {type: 'button', 'data-fss4-bk-action': 'cancel-restore'});
			btnCancel.addEventListener('click', function() { center.cancelRestore(); }, false);
			cfActs.appendChild(btnRet);
			cfActs.appendChild(btnKeep);
			cfActs.appendChild(btnEst);
			cfActs.appendChild(btnCancel);
			secCf.appendChild(cfActs);

			if (vm.conflicts.restoreDraft) {
				secCf.appendChild(mk('div', 'fss4-bk-notice', '恢复草稿已建立（绑定摘要 ' + vm.conflicts.restoreDraft.fileDigest.slice(0, 12) + '，未清空现有数据，写入 0）。'));
			}
			if (vm.receipt && vm.receipt.latest) {
				var rc = vm.receipt.latest;
				var rcBox = mk('div', vm.receipt.protectedGuard ? 'fss4-bk-error' : 'fss4-bk-notice');
				rcBox.appendChild(mk('div', 'fss4-bk-line',
					'最近回执状态：' + rc.state +
					' ｜ 保存版：R' + rc.savedRevision +
					' ｜ 已加载版：' + (rc.loadedRevision === null ? '未知' : ('R' + rc.loadedRevision)) +
					' ｜ 保护状态：' + rc.guardState));
				if (vm.receipt.repairLink) {
					var mBtn = mk('button', 'fss4-bk-btn', vm.receipt.repairLink.label, {type: 'button', 'data-fss4-bk-action': 'receipt-nav-main'});
					mBtn.addEventListener('click', function() { center.navigateTo('#main', {source: 'backup', notice: rc.state}); }, false);
					rcBox.appendChild(mBtn);
				}
				secCf.appendChild(rcBox);
			}
			view.appendChild(secCf);

			/* Section 4: Dangerous Operations — Clear Protection */
			var secDg = mk('div', 'fss4-bk-card fss4-bk-danger', null, {'data-fss4-bk-section': 'danger'});
			secDg.appendChild(mk('div', 'fss4-bk-subheading', '4. 危险操作：清空配置保护（remove_SS_node）'));
			secDg.appendChild(mk('div', 'fss4-bk-line', '明确区分三类删除范围，后两类节点清理入口由 #89 定义；仅确认清空全部时才套用 4.0 新装默认值，并保留受限最后可用恢复点。'));
			var sepActs = mk('div', 'fss4-bk-actions');
			var btnNodes = mk('button', 'fss4-bk-btn', '仅删节点（前往 #89 节点库）', {type: 'button', 'data-fss4-bk-action': 'danger-nav-nodes'});
			btnNodes.addEventListener('click', function() { center.navigateTo('#nodes', {source: 'backup'}); }, false);
			var btnSubs = mk('button', 'fss4-bk-btn', '仅删订阅节点（前往 #89 订阅档案）', {type: 'button', 'data-fss4-bk-action': 'danger-nav-profiles'});
			btnSubs.addEventListener('click', function() { center.navigateTo('#profiles', {source: 'backup'}); }, false);
			var btnClearStep1 = mk('button', 'fss4-bk-btn', '清空全部配置（步骤 1：检查范围与恢复点）', {type: 'button', 'data-fss4-bk-action': 'begin-clear-all'});
			btnClearStep1.addEventListener('click', function() { center.beginClearScope('all'); }, false);
			sepActs.appendChild(btnNodes);
			sepActs.appendChild(btnSubs);
			sepActs.appendChild(btnClearStep1);
			secDg.appendChild(sepActs);

			if (vm.danger.evaluation && vm.danger.evaluation.categories) {
				for (var ci = 0; ci < vm.danger.evaluation.categories.length; ci++) {
					var cat = vm.danger.evaluation.categories[ci];
					secDg.appendChild(mk('div', 'fss4-bk-line', '• ' + cat.label + '：' + cat.summary));
				}
			}

			if (vm.danger.phase === 'scope_reviewed') {
				var ackLabel = mk('label', 'fss4-bk-line');
				var ackChk = mk('input', '', null, {id: uidPrefix + 'clear-ack', type: 'checkbox', 'data-fss4-bk-field': 'clear_ack_scope'});
				ackChk.checked = vm.danger.ackScope;
				ackLabel.appendChild(ackChk);
				ackLabel.appendChild(mk('span', '', ' 我已确认上述 6 类清空影响，且已知将停用服务并保留受限恢复点'));
				secDg.appendChild(ackLabel);
				var btnStep2 = mk('button', 'fss4-bk-btn', '步骤 2：二次确认并进入待应用清空草稿', {type: 'button', 'data-fss4-bk-action': 'confirm-clear-step2'});
				btnStep2.addEventListener('click', function() {
					center.confirmClearStep2({confirmed: true, ackScope: ackChk.checked});
				}, false);
				secDg.appendChild(btnStep2);
			} else if (vm.danger.phase === 'draft_staged') {
				secDg.appendChild(mk('div', 'fss4-bk-warn', '清空草稿已暂存（写入 0，所有节点与配置均保持完整），您可放弃或继续预检确认。'));
				var btnCancelClr = mk('button', 'fss4-bk-btn', '放弃清空草稿（保持现有配置）', {type: 'button', 'data-fss4-bk-action': 'cancel-clear-draft'});
				btnCancelClr.addEventListener('click', function() { center.cancelClearDraft(); }, false);
				secDg.appendChild(btnCancelClr);
			}
			view.appendChild(secDg);

			container.appendChild(view);
		}

		var unsub = center.subscribe(function() { if (visible) render(); });

		return {
			center: center,
			render: render,
			show: function() {
				visible = true;
				if (container.style) container.style.display = 'block';
				render();
			},
			hide: function() {
				visible = false;
				if (container.style) container.style.display = 'none';
			},
			unmount: function() {
				mounted = false;
				visible = false;
				unsub();
				clearNode(container);
				if (container.style) container.style.display = 'none';
			}
		};
	}

	return {
		ROUTE: ROUTE,
		PAGE_ID: PAGE_ID,
		SECTIONS: SECTIONS.slice(),
		EXPORT_KINDS: EXPORT_KINDS.slice(),
		CLEAR_MODES: CLEAR_MODES.slice(),
		OPT_KEYS: OPT_KEYS.slice(),
		DEFAULT_CLEAR_ALL_DEFAULTS: deepClone(DEFAULT_CLEAR_ALL_DEFAULTS),
		LEGACY_CONTROLS_6: deepClone(LEGACY_CONTROLS_6),
		MAX_FILE_BYTES: MAX_FILE_BYTES,
		MAX_NODES: MAX_NODES,
		NAV_ALLOWED_KEYS: NAV_ALLOWED_KEYS.slice(),
		sha256Hex: sha256Hex,
		utf8ByteLength: utf8ByteLength,
		b64DecodeStrict: b64DecodeStrict,
		b64EncodeUtf8: b64EncodeUtf8,
		detectStorageSchema: detectStorageSchema,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactTree: redactTree,
		getSanitizedKv: getSanitizedKv,
		detectBackupFormat: detectBackupFormat,
		parseBackupContent: parseBackupContent,
		inspectBackupPreflight: inspectBackupPreflight,
		toStrictPreflightData: toStrictPreflightData,
		serializeNativeJsonExport: serializeNativeJsonExport,
		serializeLegacyShExport: serializeLegacyShExport,
		buildExportPreview: buildExportPreview,
		evaluateClearProtection: evaluateClearProtection,
		createBackupCenter: createBackupCenter,
		mountBackupUi: mountBackupUi
	};
}));
