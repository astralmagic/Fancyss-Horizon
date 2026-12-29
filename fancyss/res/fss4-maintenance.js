/* Fancyss Horizon 4.0 maintenance task center, resource versions and recovery drafts (Issue #92 PR 1). */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(root, require('./fss4-txn.js'));
	} else {
		root.Fss4Maintenance = factory(root, root.Fss4Txn);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Txn) {
	'use strict';

	if (!Txn) throw new Error('Fss4Maintenance requires Fss4Txn');

	var RULE_KEYS = ['gfwlist', 'chnlist', 'chnroute'];
	var BASE_RULE_KEYS = RULE_KEYS;
	var SCHEDULE_FIELDS = [
		'ss_basic_rule_update', 'ss_basic_rule_update_time',
		'ss_basic_gfwlist_update', 'ss_basic_chnlist_update', 'ss_basic_chnroute_update'
	];
	var INTENT_META = {
		save_plan: {
			kind: 'save_plan',
			actionKind: 'save_plan',
			scope: 'update.rulePlan',
			defaultRestartMode: 'none',
			serviceRestart: false,
			restartLabel: '仅更新定时规则计划（0–23 时 cron 意图），不立即下载规则、不重启服务'
		},
		manual_rules: {
			kind: 'manual_rules',
			actionKind: 'manual_rules',
			scope: 'update.rules',
			defaultRestartMode: 'restart_service',
			serviceRestart: true,
			restartLabel: '规则写入后需要重启/重载代理服务（预计行为，尚未执行）'
		},
		plugin_update: {
			kind: 'plugin_update',
			actionKind: 'plugin_update',
			scope: 'update.package',
			defaultRestartMode: 'restart_service',
			serviceRestart: true,
			restartLabel: '预计停止原服务、交接通信并替换插件文件后重启；可能中断代理与 WS 连接',
			interruptRisk: '升级期间代理短暂不可用，管理连接（WS/HTTP）可能断开；断线后只能按原任务号查询'
		},
		core_update: {
			kind: 'core_update',
			actionKind: 'core_update',
			scope: 'update.core',
			defaultRestartMode: 'restart_core',
			serviceRestart: true,
			restartLabel: '预计仅替换 Xray 二进制并重启核心进程（预计中断现有代理连接）',
			interruptRisk: '核心替换期间代理中断；若新核心启动或端口/路径验证失败，需按 #126 阶段回执对账或回退'
		},
		registration_repair: {
			kind: 'registration_repair',
			actionKind: 'registration_repair',
			scope: 'update.registrationRepair',
			defaultRestartMode: 'none',
			serviceRestart: false,
			restartLabel: '仅针对已写入文件的原始登记失败任务执行登记修复（不重新下载或覆盖文件）',
			interruptRisk: '登记修复仅补齐版本元数据与运行核对，不自动重新安装插件包'
		}
	};
	var INTENT_KINDS = Object.keys(INTENT_META);
	var NONTERMINAL_STATES = ['accepted', 'saved', 'loading'];
	var RESOURCE_DEFS = [
		{key: 'plugin', label: '插件', category: 'plugin', independent: true},
		{key: 'xray', label: 'Xray 核心', category: 'core', independent: true},
		{key: 'gfwlist', label: 'GFWList', category: 'rule', independent: true},
		{key: 'chnlist', label: 'CHNList', category: 'rule', independent: true},
		{key: 'chnroute', label: 'CHNRoute', category: 'rule', independent: true},
		{key: 'shunt', label: '分流素材', category: 'shunt', independent: false}
	];
	/* Aligned with fss4-drafts.js SENSITIVE_RE plus Schema 2 node/subprof and maintenance credential keys. */
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|ss_subscribe_profile_payload|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|pre[_-]?shared[_-]?key|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|input[_-]?handle|grant[_-]?id|credential|(?:api|private|public|auth|secret|access|client|server|session|wg|wireguard|reality|tls|ss_basic_.*|ssconf_.*)[_-]?key|(^|[_.-])(pass|auth|private|privkey|psk|fm_pass|fmpass|rss|link|links|url|server)($|[_.-]))/i;
	var KV_EXTRA_SENSITIVE_RE = /(^|[_.-])(key|pbk|sid|pwd|pw|psk|privkey)($|[_.-])/i;
	var VIEW_STRUCTURAL_NON_SENSITIVE_KEYS = {
		key: 1, resourceKey: 1, contentChangedKeys: 1, missingKeysDefaulted: 1, field: 1,
		scopeOwner: 1, actionKind: 1, updateChannel: 1, updateLabel: 1, updatePolicy: 1,
		updateAvailable: 1, updateEntry: 1, independentUpdate: 1
	};
	var STRUCTURAL_ENUM_KEYS = {
		page: 1, route: 1, pkgType: 1, kind: 1, actionKind: 1, state: 1, badge: 1,
		guardState: 1, rollback: 1, nextAction: 1, method: 1, scope: 1, scopeLabel: 1,
		scopeOwner: 1, action: 1, key: 1, resourceKey: 1, category: 1, updatePolicy: 1,
		updateChannel: 1, status: 1, evidenceSource: 1, draftKind: 1, mode: 1, expected: 1,
		code: 1, path: 1, retry: 1, type: 1, owner: 1, previewMethod: 1, confirmMethod: 1,
		batchMode: 1, field: 1, requestId: 1, snapshotId: 1, intentId: 1, nodeId: 1,
		referenceTarget: 1, arch: 1, currentArch: 1, targetArch: 1, name: 1, id: 1
	};
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|secretKey|preSharedKey|privkey|fmpass|fm_pass|psk|secret|token|uuid|authorization|auth|cookie|grantId|grant_id|inputHandle|input_handle|subscription|subscribe|sub_url|publickey|shortid|private_key|api_key|url|server|rss|link)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,;\s}"']+)/gi;
	var DUAL_STACK_KEY_RE = /^(ss_basic_proxy_ipv6|ss_basic_node_ipv4_only|ss_basic_ipv6_.*|ss_basic_shunt_ipv6_.*|ss_basic_chng_ipv6_.*)$/;
	var DEVICE_ACL_KEY_RE = /^(ss_acl_default_mode|ss_acl_default_ports?|ss_acl_match|ss_acl_(node|ip|mac|mode|port|match)_\d+)$/;
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountIdCounter = 0;

	function own(o, k) { return hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isFiniteNum(n) { return typeof n === 'number' && isFinite(n); }
	function includes(arr, v) { return arr.indexOf(v) !== -1; }
	function isSafeId(v) { return typeof v === 'string' && ID_RE.test(v) && v !== '.' && v !== '..'; }
	function escapeRegExp(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

	function isSensitiveKey(k, opts) {
		var key = String(k);
		var kvCtx = Boolean(opts && opts.kvContext);
		if (!kvCtx && own(VIEW_STRUCTURAL_NON_SENSITIVE_KEYS, key)) return false;
		if (SENSITIVE_KEY_RE.test(key)) return true;
		if (kvCtx && KV_EXTRA_SENSITIVE_RE.test(key)) return true;
		return false;
	}

	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}

	function mergeObjects(base, patch, opts) {
		opts = opts || {};
		var cloneVals = opts.clone !== false;
		var skipUndef = opts.skipUndefined !== false;
		var out = {}, k;
		base = isObj(base) ? base : {};
		patch = isObj(patch) ? patch : {};
		for (k in base) if (own(base, k)) out[k] = cloneVals ? deepClone(base[k]) : base[k];
		for (k in patch) if (own(patch, k) && (!skipUndef || patch[k] !== undefined)) out[k] = cloneVals ? deepClone(patch[k]) : patch[k];
		return out;
	}

	function deepEqual(a, b) {
		if (a === b) return true;
		if (Array.isArray(a) || Array.isArray(b)) {
			if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
			for (var i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
			return true;
		}
		if (isObj(a) && isObj(b)) {
			var ka = Object.keys(a), kb = Object.keys(b);
			if (ka.length !== kb.length) return false;
			for (var j = 0; j < ka.length; j++) if (!own(b, ka[j]) || !deepEqual(a[ka[j]], b[ka[j]])) return false;
			return true;
		}
		return false;
	}

	/* Canonical compact key-sorted JSON matching doc/implementation/fss4-execution-adapters.md §3.3 (jq -cS). */
	function canonicalJson(val) {
		if (val === null || val === undefined) return 'null';
		if (typeof val === 'boolean') return val ? 'true' : 'false';
		if (typeof val === 'number') return isFinite(val) ? JSON.stringify(val) : 'null';
		if (typeof val === 'string') return JSON.stringify(val);
		if (Array.isArray(val)) {
			var arrParts = [];
			for (var i = 0; i < val.length; i++) arrParts.push(canonicalJson(val[i]));
			return '[' + arrParts.join(',') + ']';
		}
		if (isObj(val)) {
			var keys = Object.keys(val).sort();
			var objParts = [];
			for (var j = 0; j < keys.length; j++) {
				var k = keys[j];
				if (val[k] === undefined) continue;
				objParts.push(JSON.stringify(k) + ':' + canonicalJson(val[k]));
			}
			return '{' + objParts.join(',') + '}';
		}
		return 'null';
	}

	function parseSemverParts(v) {
		var s = String(v || '').replace(/^\s+|\s+$/g, '').replace(/^[vV]/, '').split(/[-+]/)[0];
		if (!s) return null;
		var parts = s.split('.');
		var out = [];
		for (var i = 0; i < parts.length; i++) {
			if (!/^\d+$/.test(parts[i])) return null;
			out.push(Number(parts[i]));
		}
		return out.length ? out : null;
	}

	function compareSemver(a, b) {
		var pa = parseSemverParts(a), pb = parseSemverParts(b);
		if (!pa || !pb) {
			var sa = String(a || ''), sb = String(b || '');
			return sa === sb ? 0 : (sa > sb ? 1 : -1);
		}
		var len = Math.max(pa.length, pb.length);
		for (var i = 0; i < len; i++) {
			var na = i < pa.length ? pa[i] : 0;
			var nb = i < pb.length ? pb[i] : 0;
			if (na !== nb) return na > nb ? 1 : -1;
		}
		return 0;
	}

	function decodeBase64Utf8(raw) {
		if (typeof raw !== 'string') return '';
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned || cleaned.length % 4 === 1 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return '';
		var std = cleaned.replace(/-/g, '+').replace(/_/g, '/');
		while (std.length % 4 !== 0) std += '=';
		try {
			if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
				return Buffer.from(std, 'base64').toString('utf8');
			}
			if (root && typeof root.atob === 'function') {
				var bin = root.atob(std), hex = [];
				for (var i = 0; i < bin.length; i++) hex.push('%' + ('0' + bin.charCodeAt(i).toString(16)).slice(-2));
				try { return decodeURIComponent(hex.join('')); } catch (e1) { return bin; }
			}
		} catch (e) {
			return '';
		}
		return '';
	}

	function parseJsonOrBase64Json(raw) {
		if (isObj(raw) || Array.isArray(raw)) return raw;
		if (typeof raw !== 'string') return null;
		var trimmed = raw.replace(/^\s+|\s+$/g, '');
		if (!trimmed) return null;
		if (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[') {
			try { return JSON.parse(trimmed); } catch (e1) { return null; }
		}
		var decoded = decodeBase64Utf8(trimmed);
		if (decoded && (decoded.charAt(0) === '{' || decoded.charAt(0) === '[')) {
			try { return JSON.parse(decoded); } catch (e2) { return null; }
		}
		return null;
	}

	function utf8Bytes(str) {
		var out = [], i, c, cp;
		for (i = 0; i < str.length; i++) {
			c = str.charCodeAt(i);
			if (c < 0x80) {
				out.push(c);
			} else if (c < 0x800) {
				out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
			} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length && str.charCodeAt(i + 1) >= 0xdc00 && str.charCodeAt(i + 1) <= 0xdfff) {
				cp = 0x10000 + ((c - 0xd800) << 10) + (str.charCodeAt(i + 1) - 0xdc00);
				i++;
				out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
			} else {
				out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
			}
		}
		return out;
	}

	var SHA_K = [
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
		var bytes = (typeof input === 'string') ? utf8Bytes(input) : Array.prototype.slice.call(input || []);
		var bitLenHi = Math.floor(bytes.length / 0x20000000);
		var bitLenLo = (bytes.length << 3) >>> 0;
		bytes.push(0x80);
		while (bytes.length % 64 !== 56) bytes.push(0);
		bytes.push((bitLenHi >>> 24) & 0xff, (bitLenHi >>> 16) & 0xff, (bitLenHi >>> 8) & 0xff, bitLenHi & 0xff);
		bytes.push((bitLenLo >>> 24) & 0xff, (bitLenLo >>> 16) & 0xff, (bitLenLo >>> 8) & 0xff, bitLenLo & 0xff);
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		for (var off = 0; off < bytes.length; off += 64) {
			var i;
			for (i = 0; i < 16; i++) {
				var p = off + i * 4;
				w[i] = ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0;
			}
			for (i = 16; i < 64; i++) {
				var s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
				var s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
				w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
			}
			var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
			for (i = 0; i < 64; i++) {
				var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
				var ch = ((e & f) ^ (~e & g)) >>> 0;
				var t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
				var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
				var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				var t2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		return [h0, h1, h2, h3, h4, h5, h6, h7].map(function(x) {
			return ('00000000' + x.toString(16)).slice(-8);
		}).join('');
	}

	function filterStructuralSecrets(secrets) {
		if (!Array.isArray(secrets) || !secrets.length) return [];
		var out = [];
		for (var i = 0; i < secrets.length; i++) {
			var s = secrets[i];
			if (typeof s !== 'string' || !s.length) continue;
			if (s.length >= 4 || /[^\x00-\x7f]/.test(s)) out.push(s);
		}
		return out;
	}

	function redactText(value, secrets) {
		var s = (value === undefined || value === null) ? '' : String(value);
		if (s.length > 8000) s = s.slice(0, 8000) + '…';
		s = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, '[redacted-url]');
		s = s.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '[redacted-uuid]');
		s = s.replace(/\bF[0-9a-f]{64}\b/g, '[redacted-handle]');
		s = s.replace(INLINE_SECRET_RE, function(match, prefix, val) {
			if (/^["']?\[redacted(?:-[a-z]+)?\]["']?$/.test(val)) return match;
			if (val.charAt(0) === '"') return prefix + '"[redacted]"';
			if (val.charAt(0) === "'") return prefix + "'[redacted]'";
			return prefix + '[redacted]';
		});
		if (Array.isArray(secrets) && secrets.length) {
			var uniq = [], seen = Object.create(null);
			for (var i = 0; i < secrets.length; i++) {
				var item = secrets[i];
				if (typeof item === 'string' && item.length > 0 && !seen[item]) {
					seen[item] = true;
					uniq.push(item);
				}
			}
			if (uniq.length) {
				uniq.sort(function(a, b) { return b.length - a.length; });
				var re = new RegExp('(\\[redacted(?:-[a-z]+)?\\])|(?:' + uniq.map(escapeRegExp).join('|') + ')', 'g');
				s = s.replace(re, function(m, already) {
					return already ? already : '[redacted]';
				});
			}
		}
		return s;
	}

	function redactStructural(value, secrets) {
		return redactText(value, filterStructuralSecrets(secrets));
	}

	function sanitizeValue(value, secrets, depth, seen) {
		depth = depth || 0;
		seen = seen || [];
		if (depth > 12) return '[truncated]';
		if (value === null || value === undefined) return value === undefined ? null : value;
		if (typeof value === 'string') return redactText(value, secrets);
		if (typeof value === 'number' || typeof value === 'boolean') return isFinite(value) ? value : null;
		if (Array.isArray(value)) {
			if (seen.indexOf(value) !== -1) return '[circular]';
			seen.push(value);
			var arr = value.map(function(v) { return sanitizeValue(v, secrets, depth + 1, seen); });
			seen.pop();
			return arr;
		}
		if (isObj(value)) {
			if (seen.indexOf(value) !== -1) return '[circular]';
			seen.push(value);
			var out = {};
			Object.keys(value).forEach(function(k) {
				if (isSensitiveKey(k)) {
					out[k] = '[redacted]';
				} else if (own(STRUCTURAL_ENUM_KEYS, k) && typeof value[k] === 'string') {
					out[k] = redactStructural(value[k], secrets);
				} else if (own(STRUCTURAL_ENUM_KEYS, k) && Array.isArray(value[k])) {
					out[k] = value[k].map(function(item) {
						return typeof item === 'string' ? redactStructural(item, secrets) : sanitizeValue(item, secrets, depth + 1, seen);
					});
				} else {
					out[k] = sanitizeValue(value[k], secrets, depth + 1, seen);
				}
			});
			seen.pop();
			return out;
		}
		return '[redacted]';
	}

	function sanitizeStepLog(stepLog, secrets) {
		if (!Array.isArray(stepLog)) return [];
		return stepLog.slice(0, 200).map(function(entry, idx) {
			if (typeof entry === 'string') return {seq: idx + 1, step: '', status: '', message: redactText(entry, secrets)};
			if (!isObj(entry)) return {seq: idx + 1, step: '', status: '', message: redactText(String(entry), secrets)};
			var rawStep = entry.step || entry.stage || entry.name || '';
			var rawStatus = entry.status || entry.state || entry.outcome || '';
			var rawMsg = entry.message !== undefined ? entry.message : (entry.detail !== undefined ? entry.detail : (entry.log !== undefined ? entry.log : (entry.reason !== undefined ? entry.reason : '')));
			if (isObj(rawMsg) || Array.isArray(rawMsg)) rawMsg = JSON.stringify(sanitizeValue(rawMsg, secrets));
			return {
				seq: isUint(entry.seq) ? entry.seq : (idx + 1),
				step: redactStructural(rawStep, secrets),
				status: redactStructural(rawStatus, secrets),
				message: redactText(rawMsg, secrets)
			};
		});
	}

	function collectSecretsFromKv(kv) {
		var out = [], seen = Object.create(null);
		function pushSecret(v) {
			if (typeof v === 'string' && v.length > 0 && !seen[v]) {
				seen[v] = true;
				out.push(v);
			}
		}
		function walkNested(obj, depth) {
			if (depth > 6 || !obj) return;
			if (Array.isArray(obj)) {
				for (var i = 0; i < obj.length; i++) walkNested(obj[i], depth + 1);
				return;
			}
			if (!isObj(obj)) return;
			Object.keys(obj).forEach(function(ik) {
				var iv = obj[ik];
				if (typeof iv === 'string' && iv.length > 0) {
					if (isSensitiveKey(ik, {kvContext: true})) pushSecret(iv);
				} else if (isObj(iv) || Array.isArray(iv)) {
					walkNested(iv, depth + 1);
				}
			});
		}
		if (!isObj(kv)) return out;
		Object.keys(kv).forEach(function(k) {
			var v = kv[k];
			if (typeof v === 'string' && v.length > 0) {
				if (isSensitiveKey(k, {kvContext: true}) || k === 'ss_basic_password') {
					pushSecret(v);
					if (/^(fss_node_\d+|ss_subprof_|ss_basic_.*_json|ss_subscribe_profile_payload)/.test(k) || v.charAt(0) === '{' || v.charAt(0) === '[') {
						var parsed = parseJsonOrBase64Json(v);
						if (parsed) walkNested(parsed, 0);
					}
				}
			} else if (isObj(v) && isSensitiveKey(k, {kvContext: true})) {
				walkNested(v, 0);
			}
		});
		return out;
	}

	function safeArrayStrings(arr, secrets, maxLen) {
		if (!Array.isArray(arr)) return [];
		var out = [];
		for (var i = 0; i < arr.length && out.length < (maxLen || 32); i++) {
			var v = arr[i];
			if (isObj(v) && typeof (v.label || v.step || v.name) === 'string') v = v.label || v.step || v.name;
			if (typeof v !== 'string' && typeof v !== 'number') continue;
			var s = redactText(v, secrets).trim();
			if (s) out.push(s.slice(0, 300));
		}
		return out;
	}

	function formatDuration(ms) {
		if (ms === null || ms === undefined || typeof ms !== 'number' || !isFinite(ms) || ms < 0) return '未知';
		if (ms < 1000) return Math.round(ms) + ' ms';
		if (ms < 60000) return (Math.round(ms / 100) / 10) + ' 秒';
		var sec = Math.round(ms / 1000);
		return Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒';
	}

	function toBool01(v) { return v === true || v === '1' || v === 1; }

	function parseHour(v, fallback) {
		if (typeof v === 'string' && /^\d{1,2}$/.test(v)) v = Number(v);
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 0 && v <= 23) return v;
		return fallback;
	}

	function normalizeRuleSelection(arr, fallback) {
		var src = Array.isArray(arr) ? arr : (fallback || []);
		var out = [];
		for (var i = 0; i < src.length; i++) {
			if (includes(BASE_RULE_KEYS, src[i]) && !includes(out, src[i])) out.push(src[i]);
		}
		return out;
	}

	function validateRawRuleSelection(rawSelected) {
		if (!Array.isArray(rawSelected)) return false;
		for (var i = 0; i < rawSelected.length; i++) {
			if (typeof rawSelected[i] !== 'string' || !includes(BASE_RULE_KEYS, rawSelected[i])) return false;
		}
		return true;
	}

	function getStorageSchema(kvOrOpts) {
		var v = kvOrOpts && (kvOrOpts.storageSchema !== undefined ? kvOrOpts.storageSchema : (kvOrOpts.fss_data_schema !== undefined ? kvOrOpts.fss_data_schema : (kvOrOpts.kv ? kvOrOpts.kv.fss_data_schema : undefined)));
		return String(v) === '2' ? 2 : 1;
	}

	function getPkgType(opts) {
		opts = opts || {};
		var v = opts.pkgType || opts.pkg_type || (opts.kv && opts.kv.ss_basic_pkg_type);
		return String(v).toLowerCase() === 'lite' ? 'lite' : 'full';
	}

	function extractSchedule(kv, opts) {
		kv = isObj(kv) ? kv : {};
		opts = opts || {};
		var enabled = toBool01(kv.ss_basic_rule_update);
		var hour = parseHour(kv.ss_basic_rule_update_time, 4);
		var selected = normalizeRuleSelection(null, RULE_KEYS).filter(function(k) {
			return toBool01(kv['ss_basic_' + k + '_update']);
		});
		var fullOnlyFields = Array.isArray(opts.fullOnlyFields) ? opts.fullOnlyFields.filter(function(f) { return includes(SCHEDULE_FIELDS, f); }) : [];
		var values = {
			ss_basic_rule_update: enabled ? '1' : '0',
			ss_basic_rule_update_time: String(hour),
			ss_basic_gfwlist_update: toBool01(kv.ss_basic_gfwlist_update) ? '1' : '0',
			ss_basic_chnlist_update: toBool01(kv.ss_basic_chnlist_update) ? '1' : '0',
			ss_basic_chnroute_update: toBool01(kv.ss_basic_chnroute_update) ? '1' : '0'
		};
		var hiddenValues = {};
		for (var i = 0; i < fullOnlyFields.length; i++) hiddenValues[fullOnlyFields[i]] = values[fullOnlyFields[i]];
		return {
			enabled: enabled,
			hour: hour,
			selected: selected,
			values: values,
			hiddenFields: fullOnlyFields,
			hiddenValues: hiddenValues,
			visibleFields: SCHEDULE_FIELDS.filter(function(f) { return !includes(fullOnlyFields, f); }),
			planControlsVisible: enabled,
			hourVisible: enabled && !includes(fullOnlyFields, 'ss_basic_rule_update_time'),
			choicesVisible: enabled,
			missingKeysDefaulted: SCHEDULE_FIELDS.filter(function(f) { return kv[f] === undefined || kv[f] === null || kv[f] === ''; })
		};
	}

	function versionTriple(text, digest) {
		var v = (text === undefined || text === null || text === '') ? null : redactText(text, []);
		var d = (digest === undefined || digest === null || digest === '') ? null : redactText(digest, []);
		return {
			version: v, digest: d,
			versionText: v === null ? '未知' : v,
			digestShort: d === null ? '—' : (d.length > 18 ? d.slice(0, 12) + '…' + d.slice(-6) : d)
		};
	}

	function layerFromSpec(spec, nestedKey, versionField, digestField) {
		spec = isObj(spec) ? spec : {};
		var nested = isObj(spec[nestedKey]) ? spec[nestedKey] : {};
		var v = nested.version !== undefined ? nested.version : spec[versionField];
		var d = nested.digest !== undefined ? nested.digest : spec[digestField];
		return {version: v === undefined ? null : v, digest: d === undefined ? null : d};
	}

	function findResourceDef(key) {
		for (var i = 0; i < RESOURCE_DEFS.length; i++) if (RESOURCE_DEFS[i].key === key) return RESOURCE_DEFS[i];
		return null;
	}

	function normalizeResourceEntry(key, spec, def) {
		spec = isObj(spec) ? spec : {};
		def = def || findResourceDef(key) || {key: key, label: spec.label || key, category: spec.category || 'shunt', independent: Boolean(spec.independentUpdate)};
		var independent = spec.independentUpdate !== undefined ? Boolean(spec.independentUpdate) : Boolean(def.independent);
		if (spec.updatePolicy === 'package' || spec.packageOnly === true || spec.bundled === true || spec.updateChannel === 'bundled') independent = false;
		var local = layerFromSpec(spec, 'local', 'localVersion', 'localDigest');
		if (local.version === null && spec.version !== undefined) local.version = spec.version;
		if (local.digest === null && spec.digest !== undefined) local.digest = spec.digest;
		if (spec.fileVersion !== undefined && spec.localVersion === undefined && !(isObj(spec.local) && spec.local.version !== undefined)) local.version = spec.fileVersion;
		if (spec.fileDigest !== undefined && spec.localDigest === undefined && !(isObj(spec.local) && spec.local.digest !== undefined)) local.digest = spec.fileDigest;
		var available = layerFromSpec(spec, 'available', 'availableVersion', 'availableDigest');
		if (available.version === null && spec.updatableVersion !== undefined) available.version = spec.updatableVersion;
		var downloaded = layerFromSpec(spec, 'downloaded', 'downloadedVersion', 'downloadedDigest');
		var loaded = layerFromSpec(spec, 'loaded', 'loadedVersion', 'loadedDigest');
		if (loaded.version === null && spec.runningVersion !== undefined) loaded.version = spec.runningVersion;
		if (loaded.digest === null && spec.runningDigest !== undefined) loaded.digest = spec.runningDigest;

		var countPrimary = null, countSecondary = null, countLabel = '';
		if (key === 'gfwlist' || key === 'chnlist') {
			countPrimary = (spec.domainCount !== undefined ? spec.domainCount : (spec.count !== undefined ? spec.count : (isObj(spec.counts) && spec.counts.domains !== undefined ? spec.counts.domains : null)));
			countLabel = '域名数';
		} else if (key === 'chnroute') {
			countPrimary = (spec.cidrCount !== undefined ? spec.cidrCount : (spec.lineCount !== undefined ? spec.lineCount : (spec.lines !== undefined && !Array.isArray(spec.lines) ? spec.lines : (spec.count !== undefined ? spec.count : (isObj(spec.counts) && spec.counts.cidrs !== undefined ? spec.counts.cidrs : null)))));
			countSecondary = (spec.ipCount !== undefined ? spec.ipCount : (isObj(spec.counts) && spec.counts.ips !== undefined ? spec.counts.ips : null));
			countLabel = '网段数';
		} else if (spec.count !== undefined || spec.entryCount !== undefined || spec.site_count !== undefined) {
			countPrimary = spec.count !== undefined ? spec.count : (spec.entryCount !== undefined ? spec.entryCount : spec.site_count);
			if (spec.ip_count !== undefined && Number(spec.ip_count) > 0) countSecondary = Number(spec.ip_count);
			countLabel = '条目数';
		}

		var bundled = spec.bundled !== undefined ? Boolean(spec.bundled) : !independent;
		var updateChannel = spec.updateChannel || (bundled ? 'bundled' : 'independent');

		return {
			key: key,
			label: String(spec.label || def.label),
			category: def.category,
			independentUpdate: independent,
			bundled: bundled,
			updateChannel: updateChannel,
			updatePolicy: independent ? 'independent' : 'package',
			fullOnly: spec.fullOnly === true,
			source: spec.source !== undefined ? String(spec.source) : (spec.file !== undefined ? String(spec.file) : ''),
			changelog: spec.changelog !== undefined ? String(spec.changelog) : (spec.description !== undefined ? String(spec.description) : ''),
			compatibility: spec.compatibility !== undefined ? spec.compatibility : (spec.compatNote !== undefined ? spec.compatNote : ''),
			interruptRisk: spec.interruptRisk !== undefined ? String(spec.interruptRisk) : (spec.interrupt !== undefined ? String(spec.interrupt) : ''),
			arch: spec.arch !== undefined ? String(spec.arch) : '',
			local: local,
			file: {version: local.version, digest: local.digest},
			available: available,
			downloaded: downloaded,
			loaded: loaded,
			countPrimary: (countPrimary === null || countPrimary === '') && spec.countPrimary !== undefined ? spec.countPrimary : (countPrimary === null || countPrimary === '' ? null : (isUint(Number(countPrimary)) ? Number(countPrimary) : String(countPrimary))),
			countSecondary: (countSecondary === null || countSecondary === '') && spec.countSecondary !== undefined ? spec.countSecondary : (countSecondary === null || countSecondary === '' ? null : Number(countSecondary)),
			countLabel: countLabel,
			status: spec.status || 'ok',
			restartOk: spec.restartOk !== false,
			failedSteps: Array.isArray(spec.failedSteps) ? spec.failedSteps.slice() : [],
			contentChanged: Boolean(spec.contentChanged),
			previousLocalDigest: spec.previousLocalDigest || null,
			lastChangeNote: spec.lastChangeNote || ''
		};
	}

	function loadShuntManifestResources(manifest, opts) {
		opts = opts || {};
		if (!Array.isArray(manifest) || !manifest.length) return null;
		var ver = opts.pluginVersion ? String(opts.pluginVersion) : 'bundled';
		var items = [];
		var totalCount = 0;
		for (var i = 0; i < manifest.length; i++) {
			var it = manifest[i];
			if (!isObj(it) || !it.id) continue;
			var cnt = isUint(Number(it.count)) ? Number(it.count) : null;
			if (cnt !== null) totalCount += cnt;
			items.push({
				id: String(it.id),
				label: String(it.label || it.id),
				independentUpdate: false,
				bundled: true,
				updateChannel: 'bundled',
				updatePolicy: 'package',
				localVersion: ver,
				localDigest: sha256Hex(canonicalJson(it)),
				loadedVersion: ver,
				loadedDigest: sha256Hex(canonicalJson(it)),
				count: cnt,
				ip_count: isUint(Number(it.ip_count)) ? Number(it.ip_count) : 0,
				source: String(it.file || ('rules_ng2/site/' + it.id + '.txt')),
				changelog: String(it.description || '随插件包更新，保留用户顺序与引用')
			});
		}
		var manifestDigest = sha256Hex(canonicalJson(manifest));
		return {
			localVersion: ver,
			localDigest: manifestDigest,
			loadedVersion: ver,
			loadedDigest: manifestDigest,
			count: totalCount || items.length,
			source: '安装包 shunt_manifest.json.js',
			changelog: '无独立更新途径，随包更新（共 ' + items.length + ' 项内置分流素材）',
			independentUpdate: false,
			bundled: true,
			updateChannel: 'bundled',
			updatePolicy: 'package',
			items: items
		};
	}

	function normalizeResourceMap(input, opts) {
		opts = opts || {};
		var out = {};
		var i, k;
		if (Array.isArray(input)) {
			for (i = 0; i < input.length; i++) {
				var item = input[i];
				if (isObj(item) && item.key) {
					if (item.key === 'shunt' && Array.isArray(item.items)) {
						out.shunt = normalizeResourceEntry('shunt', item);
						for (var j = 0; j < item.items.length; j++) {
							var sub = item.items[j];
							if (isObj(sub) && sub.id) {
								var sk = 'shunt:' + String(sub.id);
								out[sk] = normalizeResourceEntry(sk, sub, {key: sk, label: sub.label || sub.id, category: 'shunt', independent: false});
							}
						}
					} else {
						out[item.key] = normalizeResourceEntry(item.key, item);
					}
				}
			}
		} else if (isObj(input)) {
			for (k in input) if (own(input, k) && k !== '__normalizedMap') {
				out[k] = normalizeResourceEntry(k, input[k]);
				if (k === 'shunt' && isObj(input[k]) && Array.isArray(input[k].items)) {
					for (var s = 0; s < input[k].items.length; s++) {
						var si = input[k].items[s];
						if (isObj(si) && si.id) {
							var skey = 'shunt:' + String(si.id);
							out[skey] = normalizeResourceEntry(skey, si, {key: skey, label: si.label || si.id, category: 'shunt', independent: false});
						}
					}
				}
			}
		}
		if (Array.isArray(opts.shuntManifest) && opts.shuntManifest.length) {
			var manifestShunt = loadShuntManifestResources(opts.shuntManifest, opts);
			if (manifestShunt) {
				var existingShunt = isObj(out.shunt) ? out.shunt : null;
				if (!existingShunt || (existingShunt.local.version === null && existingShunt.local.digest === null)) {
					out.shunt = normalizeResourceEntry('shunt', manifestShunt);
				} else {
					out.shunt.bundled = true;
					out.shunt.updateChannel = 'bundled';
				}
				for (var mi = 0; mi < manifestShunt.items.length; mi++) {
					var mItem = manifestShunt.items[mi];
					var mKey = 'shunt:' + mItem.id;
					if (!own(out, mKey)) {
						out[mKey] = normalizeResourceEntry(mKey, mItem, {key: mKey, label: mItem.label, category: 'shunt', independent: false});
					}
				}
			}
		}
		for (i = 0; i < RESOURCE_DEFS.length; i++) {
			var dk = RESOURCE_DEFS[i].key;
			if (!own(out, dk)) out[dk] = normalizeResourceEntry(dk, {}, RESOURCE_DEFS[i]);
		}
		return out;
	}

	function resourceRowView(entry, opts, secrets) {
		opts = opts || {};
		var independent = entry.independentUpdate;
		var bundled = entry.bundled !== undefined ? Boolean(entry.bundled) : !independent;
		var updateChannel = entry.updateChannel || (bundled ? 'bundled' : 'independent');
		var status = entry.status;
		var statusText = '正常';
		if (!independent) statusText = '随包更新';
		if (status === 'restart_failed') statusText = '文件已更新，重启失败';
		else if (status === 'pending_verify') statusText = '文件已更新，运行证据待验证';
		else if (status === 'old_running') statusText = '运行版与文件版/摘要未一致（仍为旧版运行）';
		else if (status === 'file_only') statusText = '仅文件已更新，未加载';
		else if (status === 'pending_register') statusText = '文件已写入，待登记';
		else if (status === 'pending_restart') statusText = '文件已更新，待重启';
		else if (status === 'loaded') statusText = '已加载并验证（版本与摘要一致）';
		var restartFailure = status === 'restart_failed' || (status === 'ok' && entry.restartOk === false);
		var verifyPending = status === 'pending_verify' || status === 'old_running';
		var failedSteps = (entry.failedSteps || []).filter(function(s) { return typeof s === 'string' && !/^download/i.test(s); });
		if (restartFailure && failedSteps.length === 0) failedSteps = ['restart'];
		if (verifyPending && failedSteps.length === 0) failedSteps = ['verify'];

		var layers = {
			local: versionTriple(entry.local.version, entry.local.digest),
			available: versionTriple(entry.available.version, entry.available.digest),
			downloaded: versionTriple(entry.downloaded.version, entry.downloaded.digest),
			loaded: versionTriple(entry.loaded.version, entry.loaded.digest)
		};
		var compat = typeof entry.compatibility === 'string' ? entry.compatibility : JSON.stringify(sanitizeValue(entry.compatibility, secrets));
		var changeNote = entry.lastChangeNote || '';
		if (entry.contentChanged && !changeNote) {
			changeNote = (entry.countPrimary !== null && entry.previousLocalDigest !== null) ? '摘要变化，条数未变' : '内容摘要已变化';
		}
		return {
			key: entry.key,
			label: redactText(entry.label, secrets),
			category: entry.category,
			fullOnly: entry.fullOnly,
			independentUpdate: independent,
			bundled: bundled,
			updateChannel: updateChannel,
			updatePolicy: entry.updatePolicy,
			updateLabel: independent ? '支持独立更新' : '随包更新',
			status: status,
			statusText: redactText(statusText, secrets),
			layers: layers,
			localVersion: layers.local.version,
			localDigest: layers.local.digest,
			availableVersion: layers.available.version,
			availableDigest: layers.available.digest,
			downloadedVersion: layers.downloaded.version,
			downloadedDigest: layers.downloaded.digest,
			loadedVersion: layers.loaded.version,
			loadedDigest: layers.loaded.digest,
			fileVersion: layers.local.version,
			fileDigest: layers.local.digest,
			runningVersion: layers.loaded.version,
			runningDigest: layers.loaded.digest,
			layersText: '本地 ' + layers.local.versionText + ' / 可更新 ' + layers.available.versionText + ' / 已下载 ' + layers.downloaded.versionText + ' / 已加载 ' + layers.loaded.versionText,
			fileRunningText: '文件版 ' + layers.local.versionText + ' / 运行版 ' + layers.loaded.versionText,
			countPrimary: entry.countPrimary,
			countSecondary: entry.countSecondary,
			countLabel: entry.countLabel,
			source: redactText(entry.source, secrets),
			changelog: redactText(entry.changelog, secrets),
			compatibility: redactText(compat, secrets),
			interruptRisk: redactText(entry.interruptRisk, secrets),
			arch: redactStructural(entry.arch, secrets),
			contentChanged: Boolean(entry.contentChanged),
			updateAvailable: Boolean(layers.available.version && (layers.available.version !== layers.local.version || (layers.available.digest && layers.available.digest !== layers.local.digest))),
			changeNote: redactText(changeNote, secrets),
			runtimeVerified: status === 'loaded',
			retryEntry: {
				visible: restartFailure || failedSteps.length > 0,
				label: restartFailure ? '仅重试失败步骤（预览）' : (verifyPending ? '仅核对运行证据步骤（预览）' : '查看失败步骤重试'),
				failedSteps: failedSteps,
				downloads: [],
				fullBatchDownload: false
			},
			updateEntry: {
				visible: independent,
				enabled: independent,
				label: independent ? '手动更新' : '随包更新',
				reason: independent ? '' : '该素材没有独立更新途径，随插件包更新'
			}
		};
	}

	function buildResourceViewModel(input, opts) {
		opts = opts || {};
		var pkgType = getPkgType(opts);
		var map = input && input.__normalizedMap ? input : normalizeResourceMap(input, opts);
		var keys = [];
		RESOURCE_DEFS.forEach(function(d) { if (keys.indexOf(d.key) === -1) keys.push(d.key); });
		Object.keys(map).forEach(function(k) { if (k !== '__normalizedMap' && isObj(map[k]) && map[k].local && keys.indexOf(k) === -1) keys.push(k); });
		var rows = [], hiddenItems = [], preservedHidden = {};
		for (var i = 0; i < keys.length; i++) {
			var entry = map[keys[i]];
			if (!isObj(entry) || !entry.local) continue;
			var row = resourceRowView(entry, opts, opts.secrets || []);
			if (pkgType === 'lite' && entry.fullOnly) {
				hiddenItems.push(row);
				preservedHidden[entry.key] = {localVersion: row.localVersion, localDigest: row.localDigest, fullOnly: true};
			} else {
				rows.push(row);
			}
		}
		return sanitizeValue({pkgType: pkgType, rows: rows, hiddenItems: hiddenItems, preservedHiddenValues: preservedHidden}, opts.secrets || []);
	}

	function analyzeRuleContent(content, versionLabel) {
		var text = Array.isArray(content) ? (content.join('\n') + '\n') : String(content || '');
		var digest = sha256Hex(text);
		var lines = text.split(/\r?\n/), count = 0, ips = 0;
		for (var i = 0; i < lines.length; i++) {
			var l = lines[i].replace(/^\s+|\s+$/g, '');
			if (!l || l.charAt(0) === '#') continue;
			count++;
			if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(l)) {
				var mask = Number(l.split('/')[1]);
				if (mask >= 0 && mask <= 32) ips += Math.pow(2, 32 - mask);
			}
		}
		return {version: versionLabel === undefined ? null : String(versionLabel), digest: digest, count: count, lineCount: count, ipCount: ips > 0 ? ips : null};
	}

	function formatEpochUtc(sec) {
		if (!isUint(sec)) return '';
		try {
			return new Date(sec * 1000).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
		} catch (e) {
			return '';
		}
	}

	function layerValueText(v) {
		if (v === null || v === undefined || v === '') return '未知';
		return redactText(v, []);
	}

	/* Shared task-envelope / receipt / flat-record normalizer used by receiptTaskView & recordTask. */
	function normalizeTaskInput(input, meta) {
		var src = input;
		var m = isObj(meta) ? deepClone(meta) : {};
		if (isObj(input) && input.envelope) {
			src = input.envelope;
			var envMeta = {};
			if (isObj(input.meta)) envMeta = mergeObjects(input.meta, envMeta);
			Object.keys(input).forEach(function(k) { if (k !== 'envelope' && k !== 'meta') envMeta[k] = deepClone(input[k]); });
			m = mergeObjects(envMeta, m);
		} else if (isObj(input) && isObj(input.receipt)) {
			src = input.receipt;
			var recMeta = {};
			if (isObj(input.meta)) recMeta = mergeObjects(input.meta, recMeta);
			Object.keys(input).forEach(function(k) { if (k !== 'receipt' && k !== 'meta') recMeta[k] = deepClone(input[k]); });
			m = mergeObjects(recMeta, m);
		} else if (isObj(input) && !own(input, 'v') && own(input, 'requestId') && own(input, 'state') && !Txn.validateReceipt(input)) {
			src = {};
			Txn.RECEIPT_KEYS.forEach(function(k) { if (own(input, k)) src[k] = deepClone(input[k]); });
			var extraMeta = {};
			if (isObj(input.meta)) extraMeta = mergeObjects(input.meta, extraMeta);
			Object.keys(input).forEach(function(k) { if (!includes(Txn.RECEIPT_KEYS, k) && k !== 'meta') extraMeta[k] = deepClone(input[k]); });
			m = mergeObjects(extraMeta, m);
		}
		var metaOnly = isObj(input) && typeof input.requestId === 'string' && !input.state && !input.receipt && !input.envelope && input.kind !== 'response' && !own(input, 'v');
		return {source: src, meta: m, metaOnly: metaOnly};
	}

	function receiptTaskView(receiptOrEnvelope, meta, opts) {
		opts = opts || {};
		var norm = normalizeTaskInput(receiptOrEnvelope, meta);
		var src = norm.source;
		var m = norm.meta;
		var vm;
		try { vm = Txn.receiptViewModel(src); } catch (e) { vm = null; }
		if (!vm) return null;

		var secrets = (opts.secrets || []).concat(m.secrets || []);
		var isFault = vm.kind === 'fault';
		var state = isFault ? 'error' : vm.state;
		var isLoaded = !isFault && vm.loadedVerified === true;
		var savedRev = isFault ? null : vm.savedRevision;
		var loadedRev = isFault ? null : vm.loadedRevision;

		var epochSec = isUint(m.timeEpoch) ? m.timeEpoch : (isUint(m.createdAtEpoch) ? m.createdAtEpoch : (isUint(m.startedAtEpoch) ? m.startedAtEpoch : null));
		var timeText = m.time !== undefined ? redactText(m.time, secrets) : (m.timeText !== undefined ? redactText(m.timeText, secrets) : (epochSec !== null ? formatEpochUtc(epochSec) : '时间未记录'));
		var sortTime = isUint(m.sortTime) ? m.sortTime : (epochSec !== null ? epochSec : (isUint(m.endedAtEpoch) ? m.endedAtEpoch : 0));
		var durationMs = typeof m.durationMs === 'number' && isFinite(m.durationMs) && m.durationMs >= 0 ? m.durationMs : null;

		var expectedActions = safeArrayStrings(m.expectedActions, secrets, 32);
		var actualActions = safeArrayStrings(m.actualActions, secrets, 32);
		var stepLog = sanitizeStepLog(m.stepLog || m.steps, secrets);
		if (!stepLog.length && Array.isArray(m.stages)) stepLog = sanitizeStepLog(m.stages, secrets);
		var logText = m.log !== undefined ? redactText(m.log, secrets) : (m.logText !== undefined ? redactText(m.logText, secrets) : '');

		var vl = isObj(m.versionLayers) ? m.versionLayers : {};
		function safeVer(x) { return typeof x === 'string' ? redactText(x, secrets) : x; }
		var savedV = safeVer(vl.saved !== undefined ? vl.saved : (m.savedVersion !== undefined ? m.savedVersion : savedRev));
		var fileV = safeVer(vl.file !== undefined ? vl.file : (m.fileVersion !== undefined ? m.fileVersion : null));
		var regV = safeVer(vl.registered !== undefined ? vl.registered : (m.registeredVersion !== undefined ? m.registeredVersion : null));
		var runV = safeVer(vl.running !== undefined ? vl.running : (m.runningVersion !== undefined ? m.runningVersion : loadedRev));

		var failureReason = '';
		if (isFault && vm.code) {
			failureReason = redactStructural(vm.code, secrets) + (vm.path ? ' @ ' + redactStructural(vm.path, secrets) : '');
		} else if (vm.failure && vm.failure.code) {
			failureReason = redactStructural(vm.failure.code, secrets) + (vm.failure.path ? ' @ ' + redactStructural(vm.failure.path, secrets) : '');
		}
		var reason = m.reason !== undefined ? redactText(m.reason, secrets) : (m.reasonText !== undefined ? redactText(m.reasonText, secrets) : '');
		var fullReason = [failureReason, reason].filter(function(x) { return Boolean(x); }).join('：');
		if (!fullReason) fullReason = isLoaded ? '回读与运行证据完整' : '无附加失败说明';

		var originRaw = m.initiatedBy !== undefined ? m.initiatedBy : (m.origin !== undefined ? m.origin : (m.via !== undefined ? m.via : (isFault ? '查询回执' : '任务记录')));
		var initiatedBy = Array.isArray(originRaw) ? originRaw.map(function(x) { return redactText(x, secrets); }).join(' → ') : redactText(originRaw, secrets);
		var baseline = m.baseline !== undefined ? (isObj(m.baseline) ? JSON.stringify(sanitizeValue(m.baseline, secrets)) : redactText(m.baseline, secrets)) : (isUint(m.baseRevision) ? ('基线保存版 ' + m.baseRevision) : '未记录');

		var compList = (vm.componentList || []).map(function(c) {
			return {name: redactStructural(c.name, secrets), status: redactStructural(c.status, secrets), label: redactText(c.label, secrets)};
		});

		return {
			kind: isFault ? 'fault' : 'receipt',
			requestId: redactStructural(vm.requestId || m.requestId || '', secrets),
			state: state,
			badge: redactStructural(isFault ? (vm.code || 'error') : state, secrets),
			title: redactText(vm.title, secrets),
			stateLabel: redactText(vm.title, secrets),
			resultText: redactText(vm.title, secrets),
			isLoaded: isLoaded,
			loadedVerified: isLoaded,
			isSuccess: isLoaded,
			isFourState: includes(['saved_only', 'old_running', 'protected', 'unknown'], state),
			time: timeText,
			sortTime: sortTime,
			durationMs: durationMs,
			durationText: m.durationText !== undefined ? redactText(m.durationText, secrets) : formatDuration(durationMs),
			object: redactText(m.object !== undefined ? m.object : (m.target !== undefined ? m.target : (isFault ? '查单回执' : vm.requestId)), secrets),
			target: redactText(m.target !== undefined ? m.target : (m.object !== undefined ? m.object : vm.requestId), secrets),
			initiatedBy: initiatedBy || '未记录',
			origin: initiatedBy || '未记录',
			baseline: baseline,
			expectedActions: expectedActions,
			actualActions: actualActions,
			expectedActionsText: expectedActions.length ? expectedActions.join('；') : '未记录',
			actualActionsText: actualActions.length ? actualActions.join('；') : '未记录',
			reason: fullReason,
			components: compList,
			componentsText: compList.map(function(c) { return c.name + ':' + c.label; }).join('，'),
			savedRevision: savedRev,
			loadedRevision: loadedRev,
			versionsText: isFault ? '保存版 未知 / 已加载版 未知' : vm.versionsText,
			versionLayers: {saved: savedV, file: fileV, registered: regV, running: runV},
			versionLayersText: '保存 ' + layerValueText(savedV) + ' / 文件 ' + layerValueText(fileV) + ' / 登记 ' + layerValueText(regV) + ' / 运行 ' + layerValueText(runV),
			savedVersion: savedV,
			fileVersion: fileV,
			registeredVersion: regV,
			runningVersion: runV,
			bootId: isFault ? null : vm.bootId,
			wanEpoch: isFault ? null : vm.wanEpoch,
			runEpoch: isFault ? null : vm.runEpoch,
			guardState: isFault ? 'unknown' : vm.guardState,
			protection: isFault ? {state: 'unknown', active: false, label: '保护状态未随故障返回'} : sanitizeValue(vm.protection, secrets),
			rollback: isFault ? null : vm.rollback,
			compensation: isFault ? {action: null, label: '补偿状态未知（仅查询）'} : {action: vm.compensation.action, label: redactText(vm.compensation.label, secrets)},
			failure: isFault ? (vm.code ? {code: redactStructural(vm.code, secrets), path: redactStructural(vm.path || 'transport', secrets)} : null) : (vm.failure ? {code: redactStructural(vm.failure.code, secrets), path: redactStructural(vm.failure.path, secrets)} : null),
			nextAction: isFault ? redactStructural(vm.nextAction, secrets) : vm.nextAction,
			stepLog: stepLog,
			log: logText,
			logText: logText,
			autoApply: false,
			autoRetry: false,
			manualOnly: true,
			manualActions: Array.isArray(vm.manualActions) ? vm.manualActions.slice() : ['query'],
			queryEntry: {visible: true, method: Txn.QUERY_METHOD, requestId: vm.requestId || m.requestId || null, label: '按原任务号查单'},
			reconcileEntry: isFault ? {visible: false, method: Txn.QUERY_METHOD, requestId: vm.requestId || m.requestId || null, label: '人工对账', manual: true} : {visible: vm.reconcileEntry.visible, method: vm.reconcileEntry.method, requestId: vm.reconcileEntry.requestId, label: redactText(vm.reconcileEntry.label, secrets), manual: true},
			repairEntry: isFault ? {visible: false, manual: true, label: '修复入口'} : {visible: vm.repairEntry.visible, action: vm.repairEntry.action, manual: true, label: redactText(vm.repairEntry.label, secrets)},
			applyPreviewEntry: {visible: !isFault && (state === 'saved_only' || state === 'old_running'), action: 'preview_only', manual: true, executable: false, label: '应用仅可另行预览'},
			inFlight: !isFault && includes(NONTERMINAL_STATES, state),
			evidenceSource: redactStructural(m.evidenceSource || (isFault ? 'query-error' : 'receipt'), secrets),
			businessWrites: 0
		};
	}

	function checkPreExecutionGuards(params, context) {
		params = params || {};
		context = context || {};
		var storageReadable = params.storageReadable !== undefined ? params.storageReadable : context.storageReadable;
		if (storageReadable === false) {
			return {
				ok: false, code: 'STORAGE_READ_ERROR', path: 'storage',
				reason: '配置存储回读检查未通过，已阻断破坏性维护操作，未写入任何配置',
				readOnly: true, executable: false, currentUnchanged: true, draftCreated: false, businessWrites: 0
			};
		}
		var spaceObj = isObj(params.space) ? params.space : (isObj(context.space) ? context.space : {});
		var spaceOk = params.spaceOk !== undefined ? params.spaceOk : (spaceObj.spaceOk !== undefined ? spaceObj.spaceOk : context.spaceOk);
		var freeBytes = params.freeSpaceBytes !== undefined ? params.freeSpaceBytes : (spaceObj.freeSpaceBytes !== undefined ? spaceObj.freeSpaceBytes : context.freeSpaceBytes);
		var reqBytes = params.requiredSpaceBytes !== undefined ? params.requiredSpaceBytes : (spaceObj.requiredSpaceBytes !== undefined ? spaceObj.requiredSpaceBytes : context.requiredSpaceBytes);
		if (spaceOk === false || (isFiniteNum(freeBytes) && isFiniteNum(reqBytes) && freeBytes < reqBytes)) {
			return {
				ok: false, code: 'NO_SPACE', path: 'space',
				freeSpaceBytes: isFiniteNum(freeBytes) ? freeBytes : null,
				requiredSpaceBytes: isFiniteNum(reqBytes) ? reqBytes : null,
				reason: '目标分区剩余空间不足，已阻断破坏性维护操作并保留现有状态',
				readOnly: true, executable: false, currentUnchanged: true, draftCreated: false, businessWrites: 0
			};
		}
		return null;
	}

	function resolveArchCompatibility(params, context) {
		params = params || {}; context = context || {};
		var blockers = [], warnings = [];
		var curArch = params.currentArch || context.arch || '';
		var targetArch = params.targetArch || params.arch || curArch || '';
		if (curArch && targetArch && String(curArch) !== String(targetArch)) {
			blockers.push('目标架构 ' + targetArch + ' 与当前架构 ' + curArch + ' 不匹配');
		}
		if (Array.isArray(params.supportedArchs) && targetArch && params.supportedArchs.indexOf(targetArch) === -1) {
			blockers.push('候选版本不支持当前架构 ' + targetArch);
		}
		if (params.compatible === false) blockers.push('候选包兼容性检查未通过');
		if (params.minPluginVersion && context.pluginVersion && compareSemver(params.minPluginVersion, context.pluginVersion) > 0) {
			warnings.push('插件版本低于候选包建议基线 ' + params.minPluginVersion);
		}
		return {compatible: blockers.length === 0, blockers: blockers, warnings: warnings, currentArch: String(curArch || ''), targetArch: String(targetArch || '')};
	}

	function buildTaskIntent(kind, params, context) {
		params = params || {}; context = context || {};
		if (!own(INTENT_META, kind)) return {ok: false, code: 'UNKNOWN_INTENT', businessWrites: 0};
		if (context.activeIntent || context.busy) {
			return {ok: false, code: 'TASK_MUTEX_BUSY', busyWith: (context.activeIntent && context.activeIntent.kind) || 'in_flight_task', businessWrites: 0};
		}
		var guardFailure = checkPreExecutionGuards(params, context);
		if (guardFailure) return guardFailure;

		var metaDef = INTENT_META[kind];
		var kv = isObj(context.kv) ? context.kv : {};
		var schedule = context.schedule || extractSchedule(kv, {fullOnlyFields: context.fullOnlyFields});
		var resources = context.resources && context.resources.__normalizedMap ? context.resources : normalizeResourceMap(context.resources || {});
		resources.__normalizedMap = true;
		var preservedDrafts = ['未提交的路由草稿与其他页面未保存修改'];
		var seq = isUint(context.intentSeq) ? context.intentSeq : 1;
		var changes = [], downloads = [], downloadPlan = [], preserved = [], blockers = [], warnings = [];
		var scopeLabel = metaDef.scope;
		var restartMode = metaDef.defaultRestartMode;
		var serviceRestart = metaDef.serviceRestart;
		var restartLabel = metaDef.restartLabel;
		var compatibility = {compatible: true, blockers: [], warnings: [], currentArch: context.arch || '', targetArch: context.arch || ''};
		var extra = {};

		if (kind === 'save_plan') {
			var enabled = params.enabled !== undefined ? toBool01(params.enabled) : schedule.enabled;
			var hour = parseHour(params.hour !== undefined ? params.hour : schedule.hour, -1);
			if (enabled && hour < 0) return {ok: false, code: 'INVALID_SCHEDULE_HOUR', path: 'hour', businessWrites: 0};
			if (hour < 0) hour = schedule.hour;
			if (params.selected !== undefined && !validateRawRuleSelection(params.selected)) {
				return {ok: false, code: 'INVALID_RESOURCE_SELECTION', path: 'selected', businessWrites: 0};
			}
			var selectedPlan = params.selected !== undefined ? normalizeRuleSelection(params.selected, []) : schedule.selected.slice();
			var nextValues = {
				ss_basic_rule_update: enabled ? '1' : '0',
				ss_basic_rule_update_time: String(hour),
				ss_basic_gfwlist_update: includes(selectedPlan, 'gfwlist') ? '1' : '0',
				ss_basic_chnlist_update: includes(selectedPlan, 'chnlist') ? '1' : '0',
				ss_basic_chnroute_update: includes(selectedPlan, 'chnroute') ? '1' : '0'
			};
			var hiddenFields = Array.isArray(schedule.hiddenFields) ? schedule.hiddenFields : [];
			var explicitFields = Array.isArray(params.explicitFields) ? params.explicitFields : [];
			var preservedHiddenFields = [];
			for (var hi = 0; hi < hiddenFields.length; hi++) {
				var hf = hiddenFields[hi];
				if (own(schedule.values, hf) && !includes(explicitFields, hf) && params.editHiddenFields !== true) {
					nextValues[hf] = schedule.values[hf];
					preservedHiddenFields.push(hf);
				}
			}
			SCHEDULE_FIELDS.forEach(function(f) {
				if (schedule.values[f] !== nextValues[f]) changes.push({field: f, before: schedule.values[f], after: nextValues[f]});
			});
			downloads = [];
			preserved = ['未选择规则的现有版本与文件（' + RULE_KEYS.filter(function(k) { return !includes(selectedPlan, k); }).join('、') + '）', '分流素材版本与用户顺序', '插件与 Xray 版本'];
			if (preservedHiddenFields.length) preserved.push('Lite 隐藏字段原值保留（' + preservedHiddenFields.join('、') + '）');
			preserved = preserved.concat(preservedDrafts);
			extra.selectedResources = selectedPlan;
			extra.nextScheduleValues = nextValues;
			extra.preservedHiddenFields = preservedHiddenFields;
			extra.planControlsVisible = enabled;
		} else if (kind === 'manual_rules') {
			if (params.selected !== undefined && !validateRawRuleSelection(params.selected)) {
				return {ok: false, code: 'INVALID_RESOURCE_SELECTION', path: 'selected', businessWrites: 0};
			}
			var manualSelected = params.selected !== undefined ? normalizeRuleSelection(params.selected, []) : schedule.selected.slice();
			if (!Array.isArray(manualSelected) || manualSelected.length === 0) return {ok: false, code: 'RULE_SELECTION_EMPTY', path: 'selected', businessWrites: 0};
			downloads = manualSelected.slice();
			downloadPlan = manualSelected.map(function(k) { return {resource: k, mode: 'manual_rule_update'}; });
			restartMode = params.restartMode || metaDef.defaultRestartMode;
			serviceRestart = restartMode === 'restart_service' || restartMode === 'reload_service';
			restartLabel = params.restartLabel || (serviceRestart ? metaDef.restartLabel : '规则写入后仅重载规则文件（预计行为，尚未执行）');
			var unselected = RULE_KEYS.filter(function(k) { return !includes(manualSelected, k); });
			preserved = [
				'未选择的规则（' + (unselected.length ? unselected.join('、') : '无') + '）版本与文件不变',
				'分流素材版本与用户顺序不因基础规则更新而增加',
				'插件版本与 Xray 核心版本'
			].concat(preservedDrafts);
			manualSelected.forEach(function(k) {
				var r = resources[k] || {local: {version: null}};
				changes.push({field: 'resource.' + k, before: r.local.version === null ? '未知' : String(r.local.version), after: '待核对的目标版本/摘要'});
			});
			extra.selectedResources = manualSelected;
			extra.requestedResources = manualSelected.slice();
		} else if (kind === 'plugin_update') {
			var targetPlugin = params.targetVersion !== undefined ? String(params.targetVersion) : '';
			if (!targetPlugin || targetPlugin.length > 64) return {ok: false, code: 'INVALID_TARGET_VERSION', path: 'targetVersion', businessWrites: 0};
			compatibility = resolveArchCompatibility(params, context);
			blockers = compatibility.blockers.slice();
			warnings = compatibility.warnings.slice();
			downloads = ['plugin'];
			downloadPlan = [{resource: 'plugin', version: redactText(targetPlugin, context.secrets || [])}];
			preserved = ['基础规则本地摘要（本次插件意图不单独更新基础规则）', '分流素材用户顺序', 'Xray 独立更新意图不被夹带'].concat(preservedDrafts);
			changes.push({field: 'plugin.version', before: String((resources.plugin && resources.plugin.local.version) || kv.ss_basic_version_local || '未知'), after: redactText(targetPlugin, context.secrets || [])});
			extra.targetVersion = redactText(targetPlugin, context.secrets || []);
			extra.interruptRisk = metaDef.interruptRisk;
		} else if (kind === 'core_update') {
			var targetCore = params.targetVersion !== undefined ? String(params.targetVersion) : '';
			if (!targetCore || targetCore.length > 64) return {ok: false, code: 'INVALID_TARGET_VERSION', path: 'targetVersion', businessWrites: 0};
			compatibility = resolveArchCompatibility(params, context);
			blockers = compatibility.blockers.slice();
			warnings = compatibility.warnings.slice();
			downloads = ['xray'];
			downloadPlan = [{resource: 'xray', version: redactText(targetCore, context.secrets || [])}];
			preserved = ['插件脚本与非核心文件版本', '基础规则与分流素材版本', '节点顺序与配置身份'].concat(preservedDrafts);
			changes.push({field: 'xray.version', before: String((resources.xray && resources.xray.local.version) || '未知'), after: redactText(targetCore, context.secrets || [])});
			extra.targetVersion = redactText(targetCore, context.secrets || []);
			extra.interruptRisk = metaDef.interruptRisk;
		} else if (kind === 'registration_repair') {
			var origRid = params.originalRequestId !== undefined ? String(params.originalRequestId) : '';
			if (!isSafeId(origRid)) return {ok: false, code: 'INVALID_REQUEST_ID', path: 'originalRequestId', businessWrites: 0};
			downloads = [];
			preserved = ['已写入磁盘的插件/核心文件（不重新下载）', '基础规则与分流素材版本'].concat(preservedDrafts);
			changes.push({field: 'update.repairForRequestId', before: 'none', after: origRid});
			if (params.targetVersion) changes.push({field: 'update.repairTargetVersion', before: String((resources.plugin && resources.plugin.local.version) || '未知'), after: redactText(String(params.targetVersion), context.secrets || [])});
			extra.originalRequestId = origRid;
			extra.interruptRisk = metaDef.interruptRisk;
		}

		return {
			ok: true,
			intentId: 'MNT-' + kind + '-' + seq,
			kind: kind,
			actionKind: metaDef.actionKind,
			scope: [scopeLabel],
			scopeLabel: scopeLabel,
			changes: changes,
			preserved: preserved,
			untouched: preserved.slice(),
			downloads: downloads,
			downloadPlan: downloadPlan,
			expectedActions: downloads.length ? (kind === 'save_plan' ? [] : ['核对目标摘要'].concat(downloads.map(function(d) { return '准备资源 ' + d; }))) : (kind === 'registration_repair' ? ['核对原任务登记状态并补齐元数据'] : ['仅计算计划差异']),
			restart: {mode: restartMode, serviceRestart: serviceRestart, label: restartLabel, expected: restartMode, actual: null},
			restartBehavior: restartLabel,
			expectedRestart: restartLabel,
			actualRestart: null,
			compatibility: compatibility,
			blockers: blockers,
			warnings: warnings,
			allowed: compatibility.compatible && blockers.length === 0,
			interruptionRisk: extra.interruptRisk || '保存或更新前请核对重启影响；本预览不会执行',
			readOnly: true,
			executable: false,
			productionChannelRegistered: false,
			confirmation: {required: true, independent: true, granted: false, autoConfirm: false},
			autoApply: false,
			autoRetry: false,
			draftKept: true,
			routeDraftIncluded: false,
			routeDraftFieldsCopied: 0,
			businessWrites: 0,
			selectedResources: extra.selectedResources ? extra.selectedResources.slice() : null,
			extra: extra
		};
	}

	function buildRetryPreview(input, opts) {
		input = input || {}; opts = opts || {};
		var steps = [];
		if (Array.isArray(input.failedSteps)) steps = input.failedSteps.slice();
		else if (isObj(input.retryEntry) && Array.isArray(input.retryEntry.failedSteps)) steps = input.retryEntry.failedSteps.slice();
		else if (input.failure && input.failure.path) steps = [String(input.failure.path)];
		steps = steps.filter(function(s, i, arr) {
			return typeof s === 'string' && s.length > 0 && s.length <= 64 && !/^download/i.test(s) && arr.indexOf(s) === i;
		});
		return {
			ok: steps.length > 0,
			code: steps.length ? null : 'NO_RETRYABLE_FAILED_STEPS',
			kind: 'retry_failed_steps',
			steps: steps,
			failedSteps: steps.slice(),
			downloads: [],
			downloadCount: 0,
			fullBatchDownload: false,
			redownload: false,
			restart: {expected: steps.indexOf('restart') !== -1 ? 'restart_service' : 'none', actual: null},
			preserved: ['已成功完成的下载与写入步骤结果', '未提交的规则/路由草稿'],
			draftKept: true,
			readOnly: true,
			executable: false,
			businessWrites: 0
		};
	}

	function applyResourceUpdateOutcome(resourceInput, outcome, opts) {
		outcome = outcome || {}; opts = opts || {};
		var rawMap = (resourceInput && resourceInput.__normalizedMap) ? resourceInput : normalizeResourceMap(resourceInput);
		var next = {};
		Object.keys(rawMap).forEach(function(k) { next[k] = deepClone(rawMap[k]); });
		next.__normalizedMap = true;
		var key = outcome.resourceKey || outcome.key || outcome.resource;
		if (!next[key]) next[key] = normalizeResourceEntry(key, {label: outcome.label || key});
		var entry = next[key];
		var prevLocalDigest = entry.local.digest;
		var fileUpdated = outcome.fileUpdated !== false;
		if (fileUpdated && (outcome.fileVersion !== undefined || outcome.targetVersion !== undefined)) {
			entry.local.version = outcome.fileVersion !== undefined ? outcome.fileVersion : outcome.targetVersion;
			entry.file.version = entry.local.version;
		}
		if (fileUpdated && (outcome.fileDigest !== undefined || outcome.targetDigest !== undefined)) {
			entry.local.digest = outcome.fileDigest !== undefined ? outcome.fileDigest : outcome.targetDigest;
			entry.file.digest = entry.local.digest;
		}
		if (outcome.downloadedVersion !== undefined) entry.downloaded.version = outcome.downloadedVersion;
		if (outcome.downloadedDigest !== undefined) entry.downloaded.digest = outcome.downloadedDigest;

		var hasObservedVersion = outcome.runningVersion !== undefined && outcome.runningVersion !== null && outcome.runningVersion !== '';
		var hasObservedDigest = outcome.runningDigest !== undefined && outcome.runningDigest !== null && outcome.runningDigest !== '';
		var fullEvidence = outcome.runningVerified === true && hasObservedVersion && hasObservedDigest;
		var loadedAdvanced = false;
		entry.restartOk = outcome.restartOk === true;

		if (outcome.ok === false && !fileUpdated) {
			entry.status = outcome.status || 'failed';
			loadedAdvanced = false;
			entry.failedSteps = Array.isArray(outcome.failedSteps) && outcome.failedSteps.length ? outcome.failedSteps.slice() : [(outcome.failedStep || 'apply')];
		} else if (fullEvidence) {
			entry.loaded.version = outcome.runningVersion;
			entry.loaded.digest = outcome.runningDigest;
			var matchesFile = entry.local.version !== null && entry.local.version !== undefined && entry.local.digest !== null && entry.local.digest !== undefined &&
				String(outcome.runningVersion) === String(entry.local.version) && String(outcome.runningDigest) === String(entry.local.digest);
			if (matchesFile) {
				entry.status = 'loaded';
				loadedAdvanced = true;
				entry.failedSteps = [];
			} else {
				entry.status = outcome.status || 'old_running';
				loadedAdvanced = false;
				entry.failedSteps = Array.isArray(outcome.failedSteps) ? outcome.failedSteps.slice() : ['verify'];
				if (!entry.failedSteps.length) entry.failedSteps = ['verify'];
			}
		} else if (outcome.restartOk === true && fileUpdated) {
			entry.status = outcome.status || 'pending_verify';
			loadedAdvanced = false;
			entry.failedSteps = ['verify'];
		} else {
			entry.status = outcome.status || (outcome.registered === false ? 'pending_register' : 'restart_failed');
			loadedAdvanced = false;
			entry.failedSteps = Array.isArray(outcome.failedSteps) ? outcome.failedSteps.slice() : [(outcome.failedStep || 'restart')];
		}

		entry.contentChanged = Boolean(entry.local.digest && entry.loaded.digest && entry.local.digest !== entry.loaded.digest);
		entry.previousLocalDigest = outcome.previousLocalDigest || prevLocalDigest || entry.previousLocalDigest || null;
		if (entry.status === 'loaded' && loadedAdvanced) entry.lastChangeNote = '显式运行证据（版本与摘要）与文件核对一致';
		else if (fullEvidence) entry.lastChangeNote = '观察到运行版本/摘要与文件未一致，不能记为已加载';
		else if (entry.status === 'pending_verify') entry.lastChangeNote = '缺少完整运行证据，保留原已加载版本，待验证';
		else if (!fileUpdated) entry.lastChangeNote = '资源更新未落盘，保持原文件与运行版本';
		else entry.lastChangeNote = '文件版本与运行版本分离：文件已更新，服务重启/加载未完成';

		var retry = buildRetryPreview(entry, opts);
		return {
			resources: next,
			key: key,
			row: resourceRowView(entry, {pkgType: getPkgType(opts)}, opts.secrets || []),
			retryPreview: retry,
			loadedAdvanced: loadedAdvanced,
			runningEvidenceComplete: fullEvidence,
			digestChanged: Boolean(entry.local.digest && entry.local.digest !== prevLocalDigest),
			beforeDigest: prevLocalDigest,
			afterDigest: entry.local.digest,
			shuntTouched: key.indexOf('shunt') === 0,
			pluginVersionChanged: false
		};
	}

	/* Distinguish atomic base-rule batch commit failure (zero bump on all items) vs independent multi-task partial success. */
	function applyBatchResourceUpdateOutcome(resourceInput, batchOutcome, opts) {
		batchOutcome = batchOutcome || {};
		opts = opts || {};
		var batchMode = batchOutcome.batchMode === 'base_rules_atomic' ? 'base_rules_atomic' : 'multi_task';
		var items = Array.isArray(batchOutcome.items) ? batchOutcome.items : [];
		var baseMap = (resourceInput && resourceInput.__normalizedMap) ? resourceInput : normalizeResourceMap(resourceInput);
		var priorClone = {};
		Object.keys(baseMap).forEach(function(k) { priorClone[k] = deepClone(baseMap[k]); });
		priorClone.__normalizedMap = true;

		var workMap = {};
		Object.keys(baseMap).forEach(function(k) { workMap[k] = deepClone(baseMap[k]); });
		workMap.__normalizedMap = true;

		var succeededKeys = [], failedKeys = [], loadedAdvancedKeys = [], digestChangedKeys = [];
		var perItemResults = {}, perItemRetry = {};

		for (var i = 0; i < items.length; i++) {
			var it = items[i] || {};
			var key = it.resourceKey || it.key || it.resource;
			if (!key) continue;
			var r = applyResourceUpdateOutcome(workMap, it, opts);
			workMap = r.resources;
			perItemResults[key] = {
				key: key,
				row: r.row,
				loadedAdvanced: r.loadedAdvanced,
				runningEvidenceComplete: r.runningEvidenceComplete,
				digestChanged: r.digestChanged,
				beforeDigest: r.beforeDigest,
				afterDigest: r.afterDigest,
				retryPreview: r.retryPreview
			};
			var itemOk = it.ok !== false && r.loadedAdvanced === true;
			if (itemOk) {
				succeededKeys.push(key);
				loadedAdvancedKeys.push(key);
				if (r.digestChanged) digestChangedKeys.push(key);
			} else {
				failedKeys.push(key);
				if (r.digestChanged && batchMode === 'multi_task') digestChangedKeys.push(key);
				perItemRetry[key] = mergeObjects(r.retryPreview, {
					resourceKey: key,
					skippedSucceededKeys: [],
					redownloadSucceeded: false
				});
			}
		}

		if (batchMode === 'base_rules_atomic' && (batchOutcome.commitFailed === true || failedKeys.length > 0)) {
			var failedStepsAll = [];
			failedKeys.forEach(function(fk) {
				var rr = perItemRetry[fk];
				if (rr && Array.isArray(rr.steps)) {
					rr.steps.forEach(function(st) { if (!includes(failedStepsAll, st)) failedStepsAll.push(st); });
				}
			});
			if (!failedStepsAll.length) failedStepsAll = ['commit_batch'];
			return {
				ok: false,
				batchMode: 'base_rules_atomic',
				committed: false,
				atomicRollback: true,
				partialSuccess: false,
				succeededKeys: [],
				failedKeys: failedKeys.length ? failedKeys : items.map(function(x) { return x && (x.resourceKey || x.key || x.resource); }).filter(Boolean),
				loadedAdvancedKeys: [],
				digestChangedKeys: [],
				resources: priorClone,
				rows: buildResourceViewModel(priorClone, opts).rows,
				perItemResults: perItemResults,
				perItemRetry: {},
				retryPreview: buildRetryPreview({failedSteps: failedStepsAll}, opts),
				businessWrites: 0
			};
		}

		Object.keys(perItemRetry).forEach(function(fk) {
			perItemRetry[fk].skippedSucceededKeys = succeededKeys.slice();
			perItemRetry[fk].downloads = [];
			perItemRetry[fk].redownloadSucceeded = false;
			perItemRetry[fk].fullBatchDownload = false;
		});

		var aggSteps = [];
		Object.keys(perItemRetry).forEach(function(fk) {
			(perItemRetry[fk].steps || []).forEach(function(st) {
				var tagged = fk + ':' + st;
				if (!includes(aggSteps, tagged)) aggSteps.push(tagged);
			});
		});

		return {
			ok: failedKeys.length === 0,
			batchMode: batchMode,
			committed: failedKeys.length === 0 || batchMode === 'multi_task',
			atomicRollback: false,
			partialSuccess: batchMode === 'multi_task' && succeededKeys.length > 0 && failedKeys.length > 0,
			succeededKeys: succeededKeys,
			failedKeys: failedKeys,
			loadedAdvancedKeys: loadedAdvancedKeys,
			digestChangedKeys: digestChangedKeys,
			resources: workMap,
			rows: buildResourceViewModel(workMap, opts).rows,
			perItemResults: perItemResults,
			perItemRetry: perItemRetry,
			retryPreview: mergeObjects(buildRetryPreview({failedSteps: aggSteps}, opts), {
				failedKeys: failedKeys.slice(),
				skippedSucceededKeys: succeededKeys.slice(),
				redownloadSucceeded: false
			}),
			businessWrites: 0
		};
	}

	function normalizeNodeInventory(obj, kv, schema) {
		obj = isObj(obj) ? obj : {}; kv = isObj(kv) ? kv : {};
		var out = [];
		if (Array.isArray(obj.nodes)) {
			obj.nodes.forEach(function(n) {
				if (!isObj(n)) return;
				var loc = n.locator !== undefined ? n.locator : (n.id !== undefined ? n.id : n._id);
				if (loc === undefined || loc === null || loc === '') return;
				var ident = n.identity || n.uid || n._identity || null;
				if (n.hasIdentity === false) ident = null;
				out.push({locator: String(loc), identity: ident ? String(ident) : null, hasIdentity: Boolean(ident), type: n.type !== undefined ? String(n.type) : ''});
			});
			return out;
		}
		var seen = Object.create(null), keys = Object.keys(kv), i, m;
		function pushLoc(l) {
			l = String(l);
			if (!/^[1-9][0-9]{0,8}$/.test(l) || seen[l]) return;
			seen[l] = true;
			var ident = null, typ = '';
			if (schema === 2) {
				var raw = kv['fss_node_' + l];
				var nd = parseJsonOrBase64Json(raw);
				if (isObj(nd)) {
					ident = nd._identity || nd.uid || nd.identity || null;
					typ = nd.type !== undefined ? String(nd.type) : '';
				}
			} else {
				ident = kv['ssconf_basic_identity_' + l] || kv['ssconf_basic_uid_' + l] || kv['ssconf_basic__identity_' + l] || null;
				typ = kv['ssconf_basic_type_' + l] !== undefined ? String(kv['ssconf_basic_type_' + l]) : '';
			}
			out.push({locator: l, identity: ident ? String(ident) : null, hasIdentity: Boolean(ident), type: typ});
		}
		if (schema === 2 && typeof kv.fss_node_order === 'string') {
			kv.fss_node_order.split(',').forEach(function(x) { pushLoc(x.replace(/^\s+|\s+$/g, '')); });
		}
		for (i = 0; i < keys.length; i++) {
			m = schema === 2 ? /^fss_node_(\d+)$/.exec(keys[i]) : /^ssconf_basic_name_(\d+)$/.exec(keys[i]);
			if (m) pushLoc(m[1]);
		}
		return out;
	}

	function extractPointRefs(point, kv, schema) {
		point = isObj(point) ? point : {};
		kv = isObj(kv) ? kv : {};
		var refs = [];
		function add(v) {
			if (v === null || v === undefined) return;
			if (Array.isArray(v)) { v.forEach(add); return; }
			var s = String(v);
			if (/^[1-9][0-9]{0,8}$/.test(s) && refs.indexOf(s) === -1) refs.push(s);
		}
		if (isObj(point.references)) {
			var r = point.references;
			add(r.system); add(r.current); add(r.failover); add(r.front); add(r.ipv6Node); add(r.rules); add(r.acl); add(r.dialer);
		} else {
			add(kv[schema === 2 ? 'fss_node_current' : 'ssconf_basic_node']);
			add(kv.fss_node_failover_backup || kv.ss_failover_s4_3);
			add(kv.ss_basic_shunt_default_node);
			add(kv.ss_basic_shunt_fallback_node);
			add(kv.ss_basic_proxy_ipv6_node);
			add(kv.ss_basic_shunt_ipv6_default_node);
			add(kv.ss_basic_shunt_ipv6_fallback_node);
			Object.keys(kv).forEach(function(k) {
				if (/^ss_acl_node_\d+$/.test(k)) add(kv[k]);
			});
		}
		/* Parse ss_basic_shunt_rules (JSON or base64 JSON array) for node/dialer refs. */
		if (kv.ss_basic_shunt_rules) {
			var rules = parseJsonOrBase64Json(kv.ss_basic_shunt_rules);
			if (Array.isArray(rules)) {
				for (var ri = 0; ri < rules.length; ri++) {
					var rule = rules[ri];
					if (!isObj(rule)) continue;
					add(rule.target_node_id);
					add(rule.ipv6_node_id);
					add(rule.dialer_node_id);
					add(rule.ipv6_dialer_node_id);
				}
			}
		}
		/* Parse Schema 2 fss_node_<id> JSON for _dialer_proxy / dialer_proxy refs. */
		Object.keys(kv).forEach(function(k) {
			if (!/^fss_node_\d+$/.test(k)) return;
			var nd = parseJsonOrBase64Json(kv[k]);
			if (isObj(nd)) {
				add(nd._dialer_proxy);
				add(nd.dialer_proxy);
			}
		});
		return refs;
	}

	function diffDisplayValue(key, value, secrets) {
		if (value === undefined || value === null) return '(未设置)';
		if (isSensitiveKey(key, {kvContext: true})) return '[redacted]';
		if (typeof value === 'string') return redactText(value, secrets).slice(0, 160);
		if (typeof value === 'number' || typeof value === 'boolean') return String(value);
		return redactText(JSON.stringify(sanitizeValue(value, secrets)), secrets).slice(0, 160);
	}

	function recoveryPointDigest(point) {
		if (!isObj(point)) return null;
		if (typeof point.digest === 'string' && point.digest) return point.digest;
		if (typeof point.configDigest === 'string' && point.configDigest) return point.configDigest;
		var kv = isObj(point.kv) ? point.kv : (isObj(point.config) ? point.config : null);
		if (kv) return sha256Hex(canonicalJson(kv));
		return null;
	}

	function recoveryPointUsable(point, nowEpoch) {
		if (!isObj(point) || typeof point.snapshotId !== 'string' || !point.snapshotId) return {usable: false, reason: '恢复点缺少有效标识'};
		if (point.expired === true || (isUint(point.expiresAtEpoch) && isUint(nowEpoch) && point.expiresAtEpoch <= nowEpoch)) {
			return {usable: false, reason: '恢复点快照已过期清理'};
		}
		if (point.verified !== true && point.state !== 'verified') return {usable: false, reason: '恢复点未通过完整性校验或缺少验证标记'};
		return {usable: true, reason: ''};
	}

	function normalizeRecoveryPoints(input) {
		if (Array.isArray(input)) return input.slice();
		if (isObj(input) && Array.isArray(input.points)) return input.points.slice();
		if (isObj(input) && input.snapshotId) return [input];
		return [];
	}

	function buildRecoveryViewModel(input, opts) {
		opts = opts || {};
		var secrets = opts.secrets || [];
		var nowEpoch = isUint(opts.nowEpoch) ? opts.nowEpoch : undefined;
		var list = normalizeRecoveryPoints(input), summaries = [], usable = [];
		for (var i = 0; i < list.length; i++) {
			var p = list[i] || {};
			var u = recoveryPointUsable(p, nowEpoch);
			var dig = recoveryPointDigest(p);
			var loadedDig = (typeof p.loadedDigest === 'string' && p.loadedDigest) ? p.loadedDigest : (isObj(p.loadedKv) ? sha256Hex(canonicalJson(p.loadedKv)) : null);
			var vTri = versionTriple(p.version || (isUint(p.savedRevision) ? ('rev-' + p.savedRevision) : null), dig);
			var item = {
				category: 'recovery',
				snapshotId: redactStructural(p.snapshotId || '', secrets),
				verified: p.verified === true || p.state === 'verified',
				usable: u.usable,
				unusableReason: redactText(u.reason, secrets),
				version: vTri.version,
				digest: dig,
				digestShort: vTri.digestShort,
				localDigest: dig,
				loadedDigest: loadedDig,
				savedRevision: isUint(p.savedRevision) ? p.savedRevision : null,
				baseRevision: isUint(p.baseRevision) ? p.baseRevision : (isUint(p.savedRevision) ? p.savedRevision : null),
				createdAtEpoch: isUint(p.createdAtEpoch) ? p.createdAtEpoch : null,
				createdAtText: p.createdAtText ? redactText(p.createdAtText, secrets) : (isUint(p.createdAtEpoch) ? formatEpochUtc(p.createdAtEpoch) : '时间未记录'),
				verifiedLabel: u.usable ? '已验证恢复点' : redactText(u.reason, secrets)
			};
			summaries.push(item);
			if (u.usable) usable.push({point: p, index: i, summary: item});
		}
		usable.sort(function(a, b) {
			var ca = a.summary.createdAtEpoch || 0, cb = b.summary.createdAtEpoch || 0;
			if (cb !== ca) return cb - ca;
			return (b.summary.savedRevision || 0) - (a.summary.savedRevision || 0);
		});
		summaries.sort(function(a, b) { return (b.createdAtEpoch || 0) - (a.createdAtEpoch || 0); });
		var selected = null;
		if (opts.selectedSnapshotId) {
			for (var s = 0; s < usable.length; s++) if (usable[s].point.snapshotId === opts.selectedSnapshotId) selected = usable[s];
		}
		if (!selected && usable.length) selected = usable[0];
		var reason = '';
		if (!selected) {
			if (!list.length) reason = '当前没有可用恢复点（尚未生成已验证恢复点，或快照已被安全清理）';
			else {
				var reasons = [];
				summaries.forEach(function(it) { if (it.unusableReason && reasons.indexOf(it.unusableReason) === -1) reasons.push(it.unusableReason); });
				reason = '没有可用的已验证恢复点：' + reasons.join('；');
			}
		}
		var fallbackNotice = (selected && usable.length && selected.point.snapshotId !== usable[0].point.snapshotId) ? '已跳过过期/无效快照，使用最近有效恢复点' : ((usable.length && summaries.length > usable.length) ? '已跳过不可用快照，保留最近有效版本' : '');
		return {
			category: 'recovery',
			available: Boolean(selected),
			selectedSnapshotId: selected ? selected.point.snapshotId : null,
			selected: selected ? selected.summary : null,
			digest: selected ? selected.summary.digest : null,
			localDigest: selected ? selected.summary.localDigest : null,
			loadedDigest: selected ? selected.summary.loadedDigest : null,
			points: summaries,
			skippedCount: list.length - usable.length,
			fallbackNotice: fallbackNotice,
			reason: reason,
			restoreDraftEntry: {visible: Boolean(selected), enabled: Boolean(selected), label: '恢复到草稿', action: 'preview_only', executed: false},
			scope: 'backup.restore',
			scopeOwner: '#104',
			executed: false,
			businessWrites: 0
		};
	}

	function findUsablePoint(points, snapshotId, nowEpoch) {
		var list = normalizeRecoveryPoints(points), usable = [];
		for (var i = 0; i < list.length; i++) {
			if (snapshotId && list[i] && list[i].snapshotId !== snapshotId) continue;
			if (recoveryPointUsable(list[i], nowEpoch).usable) usable.push(list[i]);
		}
		usable.sort(function(a, b) {
			var ca = isUint(a.createdAtEpoch) ? a.createdAtEpoch : 0, cb = isUint(b.createdAtEpoch) ? b.createdAtEpoch : 0;
			if (cb !== ca) return cb - ca;
			return (b.savedRevision || 0) - (a.savedRevision || 0);
		});
		return usable[0] || null;
	}

	function buildAttachedComparisonDraft(curKv, pointKv, point, cur, context, sec) {
		var dm = context.draftManager || null;
		var dapi = context.draftsApi || (root && root.Fss4Drafts) || null;
		var rawDraft = null;
		var copts = {
			source: 'maintenance_recovery',
			snapshotId: point.snapshotId,
			baseSavedRevision: isUint(cur.savedRevision) ? cur.savedRevision : null
		};
		try {
			if (dm && typeof dm.createRecoveryComparisonDraft === 'function') {
				rawDraft = dm.createRecoveryComparisonDraft(deepClone(pointKv), copts);
			} else if (dapi && typeof dapi.createRecoveryComparisonDraft === 'function') {
				rawDraft = dapi.createRecoveryComparisonDraft(deepClone(pointKv), mergeObjects(copts, {currentKv: deepClone(curKv)}));
			} else if (dapi && typeof dapi.buildComparisonDraft === 'function') {
				rawDraft = dapi.buildComparisonDraft(deepClone(curKv), deepClone(pointKv), copts);
			}
		} catch (e) {
			rawDraft = null;
		}
		return rawDraft ? sanitizeValue(rawDraft, sec) : null;
	}

	function previewRecoveryDraft(pointOrId, context, allPoints) {
		context = context || {};
		var guardFailure = checkPreExecutionGuards(context, context);
		if (guardFailure) return guardFailure;

		var sec = context.secrets || [];
		var point = isObj(pointOrId) ? pointOrId : findUsablePoint(allPoints || context.recoveryPoints || context.points, pointOrId || (context.recovery && context.recovery.selectedSnapshotId) || null, context.nowEpoch);
		if (!point || !recoveryPointUsable(point, context.nowEpoch).usable) {
			var rv = buildRecoveryViewModel(allPoints || context.recoveryPoints || [], {secrets: sec, nowEpoch: context.nowEpoch});
			return {ok: false, code: 'NO_RECOVERY_POINT', reason: rv.reason || '指定恢复点不可用或未通过验证', businessWrites: 0, currentUnchanged: true, draftCreated: false};
		}

		var cur = isObj(context.currentConfig) ? context.currentConfig : (isObj(context.current) ? context.current : {kv: context.kv || {}, savedRevision: context.baseRevision});
		var curBeforeJson = canonicalJson(cur);
		var curKv = isObj(cur.kv) ? cur.kv : cur;
		var pointKv = isObj(point.kv) ? point.kv : (isObj(point.config) ? point.config : {});
		var curSchema = cur.storageSchema ? Number(cur.storageSchema) : getStorageSchema(curKv);
		var pointSchema = point.storageSchema ? Number(point.storageSchema) : (point.schema ? Number(point.schema) : getStorageSchema(pointKv));

		var mergedSecrets = sec.concat(collectSecretsFromKv(curKv), collectSecretsFromKv(pointKv));
		var changeKeys = {};
		Object.keys(pointKv).forEach(function(k) { changeKeys[k] = true; });
		Object.keys(curKv).forEach(function(k) { changeKeys[k] = true; });
		var changes = [], changeKeyList = Object.keys(changeKeys).sort();
		for (var i = 0; i < changeKeyList.length; i++) {
			var k = changeKeyList[i];
			if (deepEqual(curKv[k], pointKv[k])) continue;
			var sens = isSensitiveKey(k, {kvContext: true});
			changes.push({
				field: redactStructural(k, mergedSecrets),
				before: diffDisplayValue(k, curKv[k], mergedSecrets),
				after: diffDisplayValue(k, pointKv[k], mergedSecrets),
				sensitive: sens
			});
		}

		var curNodes = normalizeNodeInventory(cur, curKv, curSchema);
		var pointNodes = normalizeNodeInventory(point, pointKv, pointSchema);
		var curMap = Object.create(null), pointMap = Object.create(null), ci;
		for (ci = 0; ci < curNodes.length; ci++) curMap[curNodes[ci].locator] = curNodes[ci];
		for (ci = 0; ci < pointNodes.length; ci++) pointMap[pointNodes[ci].locator] = pointNodes[ci];

		var refs = extractPointRefs(point, pointKv, pointSchema), conflicts = [], conflictSeen = Object.create(null);
		function addConflict(type, loc, message, refExtra) {
			var ck = type + ':' + loc + ':' + (refExtra || '');
			if (conflictSeen[ck]) return;
			conflictSeen[ck] = true;
			conflicts.push({type: type, nodeId: String(loc), field: 'node.' + String(loc), message: redactText(message, mergedSecrets), referenceTarget: refExtra || null});
		}
		for (ci = 0; ci < pointNodes.length; ci++) {
			var pn = pointNodes[ci], cn = curMap[pn.locator];
			if (!cn) {
				addConflict('missing_node', pn.locator, '备份引用的节点在当前配置中不存在，不做首节点或同号替换');
			} else if (!pn.hasIdentity) {
				addConflict('identity_missing', pn.locator, '备份缺少节点稳定身份，不能仅凭编号确认同一节点');
			} else if (!cn.hasIdentity) {
				addConflict('identity_missing', pn.locator, '当前节点缺少稳定身份，不能仅凭同号匹配');
			} else if (pn.identity !== cn.identity) {
				addConflict('identity_changed', pn.locator, '同编号节点身份已变化（备份 ' + pn.identity + '，当前 ' + cn.identity + '）');
			}
		}
		for (ci = 0; ci < refs.length; ci++) {
			var rl = refs[ci];
			if (!pointMap[rl]) addConflict('dangling_reference', rl, '恢复点引用指向备份内不存在的节点', rl);
			if (!curMap[rl]) addConflict('missing_reference_target', rl, '恢复点引用目标在当前配置中缺失', rl);
		}

		var snapXray = point.xrayVersion || (point.binary && (point.binary.xrayVersion || point.binary.version)) || (point.program && point.program.xrayVersion) || null;
		var curXray = cur.xrayVersion || (cur.binary && (cur.binary.xrayVersion || cur.binary.version)) || (cur.program && cur.program.xrayVersion) || curKv.ss_basic_xray_version || null;
		var binaryUnrecoverable = point.binaryRecoverable === false || point.oldBinaryRecoverable === false || Boolean(point.oldProgram && point.oldProgram.oldBinaryRecoverable === false) || Boolean(point.binary && point.binary.binaryRecoverable === false);
		var irreversible = [];
		if (Array.isArray(point.irreversibleItems)) {
			point.irreversibleItems.forEach(function(it, idx) {
				if (typeof it === 'string') irreversible.push({id: 'custom-' + idx, label: redactText(it, mergedSecrets), detail: redactText(it, mergedSecrets), irreversible: true});
				else if (isObj(it)) irreversible.push({id: redactStructural(it.id || ('custom-' + idx), mergedSecrets), label: redactText(it.label || it.detail || '不可逆项', mergedSecrets), detail: redactText(it.detail || it.label || '', mergedSecrets), irreversible: true});
			});
		}
		if (binaryUnrecoverable || (snapXray && curXray && String(snapXray) !== String(curXray))) {
			irreversible.push({
				id: 'xray-binary',
				label: 'Xray 二进制版本不随配置恢复回退',
				detail: '配置恢复点 Xray ' + (snapXray || '未知') + ' / 当前运行 ' + (curXray || '未知') + (binaryUnrecoverable ? '；旧二进制不可恢复或依赖不完整' : '') + '。二进制回退必须另行单独处理。',
				irreversible: true
			});
		}

		/* Real dual-stack comparison beyond just ss_basic_proxy_ipv6. */
		var dualStackKeysMap = {};
		changeKeyList.forEach(function(ck) { if (DUAL_STACK_KEY_RE.test(ck)) dualStackKeysMap[ck] = true; });
		dualStackKeysMap.ss_basic_proxy_ipv6 = true;
		var dualChangedKeys = [], dualCurMap = {}, dualSnapMap = {};
		Object.keys(dualStackKeysMap).sort().forEach(function(dk) {
			var cv = curKv[dk] === undefined ? '' : String(curKv[dk]);
			var sv = pointKv[dk] === undefined ? '' : String(pointKv[dk]);
			if (curKv[dk] !== undefined) dualCurMap[dk] = redactText(cv, mergedSecrets);
			if (pointKv[dk] !== undefined) dualSnapMap[dk] = redactText(sv, mergedSecrets);
			if (cv !== sv) dualChangedKeys.push(dk);
		});

		/* Real device ACL scope comparison: default mode/port/match and actual per-device values, not just count. */
		var aclSnap = 0, aclCur = 0, aclKeySet = {};
		Object.keys(pointKv).forEach(function(k) {
			if (/^ss_acl_(ip|mac)_/.test(k)) aclSnap++;
			if (DEVICE_ACL_KEY_RE.test(k)) aclKeySet[k] = true;
		});
		Object.keys(curKv).forEach(function(k) {
			if (/^ss_acl_(ip|mac)_/.test(k)) aclCur++;
			if (DEVICE_ACL_KEY_RE.test(k)) aclKeySet[k] = true;
		});
		var aclChangedKeys = [];
		Object.keys(aclKeySet).sort().forEach(function(ak) {
			if (String(curKv[ak] === undefined ? '' : curKv[ak]) !== String(pointKv[ak] === undefined ? '' : pointKv[ak])) {
				aclChangedKeys.push(ak);
			}
		});

		var canonicalDigest = sha256Hex(canonicalJson(pointKv));
		var comparisonDraft = buildAttachedComparisonDraft(curKv, pointKv, point, cur, context, mergedSecrets);
		var curAfterJson = canonicalJson(cur);
		return {
			ok: true,
			kind: 'restore_draft_preview',
			snapshotId: point.snapshotId,
			savedRevision: isUint(point.savedRevision) ? point.savedRevision : null,
			baseRevision: isUint(point.savedRevision) ? point.savedRevision : (isUint(cur.savedRevision) ? cur.savedRevision : null),
			configDigest: canonicalDigest,
			digest: canonicalDigest,
			requiresConfirmation: true,
			confirmed: false,
			draftCreated: false,
			currentUnchanged: curBeforeJson === curAfterJson,
			currentRevisionUnchanged: true,
			changes: changes,
			changeCount: changes.length,
			conflicts: conflicts,
			identityConflicts: conflicts.filter(function(c) { return c.type === 'identity_changed' || c.type === 'identity_missing'; }),
			missingNodes: conflicts.filter(function(c) { return c.type === 'missing_node'; }).map(function(c) { return c.nodeId; }),
			needsReview: conflicts.length > 0 || irreversible.length > 0,
			autoRebind: false,
			fallbackToFirstNode: false,
			comparison: {
				snapshotSchema: pointSchema,
				currentSchema: curSchema,
				schemaDiffers: pointSchema !== curSchema,
				snapshotRevision: isUint(point.savedRevision) ? point.savedRevision : null,
				currentRevision: isUint(cur.savedRevision) ? cur.savedRevision : null,
				dualStack: {
					current: String(curKv.ss_basic_proxy_ipv6 || '0'),
					restore: String(pointKv.ss_basic_proxy_ipv6 || '0'),
					changedKeys: dualChangedKeys,
					currentValues: dualCurMap,
					restoreValues: dualSnapMap,
					differs: dualChangedKeys.length > 0
				},
				deviceScope: {
					currentRules: aclCur,
					snapshotRules: aclSnap,
					currentDefaultMode: curKv.ss_acl_default_mode !== undefined ? String(curKv.ss_acl_default_mode) : null,
					snapshotDefaultMode: pointKv.ss_acl_default_mode !== undefined ? String(pointKv.ss_acl_default_mode) : null,
					currentDefaultPort: curKv.ss_acl_default_port !== undefined ? String(curKv.ss_acl_default_port) : (curKv.ss_acl_default_ports !== undefined ? String(curKv.ss_acl_default_ports) : null),
					snapshotDefaultPort: pointKv.ss_acl_default_port !== undefined ? String(pointKv.ss_acl_default_port) : (pointKv.ss_acl_default_ports !== undefined ? String(pointKv.ss_acl_default_ports) : null),
					currentMatch: curKv.ss_acl_match !== undefined ? String(curKv.ss_acl_match) : null,
					snapshotMatch: pointKv.ss_acl_match !== undefined ? String(pointKv.ss_acl_match) : null,
					changedKeys: aclChangedKeys,
					differs: aclChangedKeys.length > 0 || aclCur !== aclSnap
				}
			},
			comparisonDraft: comparisonDraft,
			irreversibleItems: irreversible,
			requiresIrreversibleConfirmation: irreversible.length > 0,
			binaryNotice: irreversible.length ? '配置回退不还原二进制版本；以上不可逆二进制项需要独立确认，且不等于二进制已回退。' : '配置回退不承诺还原二进制版本。',
			routeDraftKept: true,
			routeDraftIncluded: false,
			handoff: {owner: '#104', scope: 'backup.restore', previewMethod: 'change.preview', confirmMethod: 'change.confirm', executable: false, executed: false, status: 'not_executed', requiresSeparateApplyConfirmation: true},
			businessWrites: 0
		};
	}

	function finalizeRecoveryDraft(preview, confirmation) {
		confirmation = confirmation || {};
		if (!preview || preview.ok !== true) return {ok: false, code: (preview && preview.code) || 'NO_RECOVERY_PREVIEW', businessWrites: 0, draftCreated: false, currentUnchanged: true};
		if (confirmation.confirmed !== true) {
			return {ok: false, code: 'CONFIRMATION_REQUIRED', businessWrites: 0, draftCreated: false, currentUnchanged: true, preview: preview};
		}
		if (preview.requiresIrreversibleConfirmation && confirmation.confirmIrreversible !== true) {
			return {ok: false, code: 'IRREVERSIBLE_CONFIRM_REQUIRED', businessWrites: 0, draftCreated: false, currentUnchanged: true, irreversibleItems: deepClone(preview.irreversibleItems), preview: preview};
		}
		return {
			ok: true,
			code: null,
			draftCreated: true,
			draftKind: 'session_recovery_draft',
			snapshotId: preview.snapshotId,
			savedRevision: preview.savedRevision,
			baseRevision: preview.baseRevision,
			configDigest: preview.configDigest,
			digest: preview.configDigest,
			changeCount: preview.changeCount,
			conflictCount: preview.conflicts.length,
			comparisonDraft: preview.comparisonDraft ? deepClone(preview.comparisonDraft) : null,
			irreversibleConfirmed: preview.requiresIrreversibleConfirmation ? true : null,
			irreversibleItems: deepClone(preview.irreversibleItems),
			currentUnchanged: true,
			currentRevisionUnchanged: true,
			persistentConfigOverwritten: false,
			routeDraftKept: true,
			routeDraftIncluded: false,
			handoff: {owner: '#104', scope: 'backup.restore', previewMethod: 'change.preview', executable: false, executed: false, status: 'ready_for_104_preview_only', requiresSeparateApplyConfirmation: true, snapshotId: preview.snapshotId},
			businessWrites: 0
		};
	}

	/* #126. Compare a restricted reader's evidence. Never open files or run an installer here. */
	function inspectUpdatePreflight(input, device) {
		var x = isObj(input) ? input : {};
		var before = isObj(x.current) ? x.current : {};
		var target = isObj(x.candidate) ? x.candidate : {};
		var recovery = isObj(x.recovery) ? x.recovery : {};
		var files = Array.isArray(target.files) ? target.files : [];
		var errors = [], inventory = [], seen = Object.create(null);
		var ledger = {}, mounts = ['/jffs', '/data', '/tmp'];
		var scope = x.scope === 'package' || x.scope === 'xray' || x.scope === 'rules' ? x.scope : null;
		var data = x.dataAvailable === true;
		var volumes = isObj(x.freeBytes) ? x.freeBytes : {};
		var i;
		function reject(code) { if (errors.indexOf(code) === -1) errors.push(code); }
		function digest(v) { return typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) ? v : null; }
		function version(v) { return typeof v === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$/.test(v) ? v : null; }
		function arch(v) { return v === 'hnd' || v === 'hnd_v8' ? v : null; }
		function edition(v) { return v === 'full' || v === 'lite' ? v : null; }
		function location(v) { return v === '/jffs' || v === '/data' ? v : null; }
		function running(v) { return typeof v === 'boolean' ? v : null; }
		function charge(path, field, size) {
			if (!isUint(size) || !size) { reject('SIZE_INVALID'); return; }
			var row = ledger[path];
			if (!row || !row.available) { reject('MOUNT_UNAVAILABLE'); return; }
			if (!isUint(row.peakBytes + size)) { reject('SIZE_OVERFLOW'); return; }
			row[field] += size;
			row.peakBytes += size;
		}
		for (i = 0; i < mounts.length; i++) {
			var path = mounts[i], available = path !== '/data' || data;
			var free = available && isUint(volumes[path]) ? volumes[path] : null;
			if (available && free === null) reject('CAPACITY_UNKNOWN');
			ledger[path] = {available: available, freeBytes: free, installBytes: 0, rollbackBytes: 0, peakBytes: 0};
		}
		var snapshot = {
			scope: scope, requestId: isSafeId(x.requestId) ? x.requestId : null,
			arch: arch(before.arch), edition: edition(before.edition), dataAvailable: running(x.dataAvailable),
			currentVersion: version(before.version), targetVersion: version(target.version),
			targetArch: arch(target.arch), targetEdition: edition(target.edition),
			enabled: running(before.enabled), serviceRunning: running(before.serviceRunning),
			websocketdRunning: running(before.websocketdRunning),
			configDigest: digest(before.configDigest), savedRevision: isUint(before.savedRevision) ? before.savedRevision : null,
			manifestDigest: digest(x.manifestDigest), archiveDigest: digest(target.sha256), expectedDigest: digest(target.expectedSha256),
			recoveryDigest: digest(recovery.sha256), archiveBytes: isUint(target.archiveBytes) ? target.archiveBytes : null,
			configBytes: isUint(recovery.configBytes) ? recovery.configBytes : null, files: inventory, volumes: ledger
		};
		if (!scope || !snapshot.requestId || !snapshot.currentVersion || !snapshot.targetVersion ||
			snapshot.dataAvailable === null) reject('INPUT_INCOMPLETE');
		if (!snapshot.arch || snapshot.arch !== snapshot.targetArch || (device && device.pkgArch && device.pkgArch !== snapshot.arch)) reject('ARCH_MISMATCH');
		if (!snapshot.edition || snapshot.edition !== snapshot.targetEdition || (device && device.pkgType && device.pkgType !== snapshot.edition)) reject('EDITION_MISMATCH');
		if (snapshot.enabled === null || snapshot.serviceRunning === null || snapshot.websocketdRunning === null) reject('PROCESS_UNKNOWN');
		if (!snapshot.configDigest || snapshot.savedRevision === null || before.configVerified !== true) reject('CONFIG_UNVERIFIED');
		if (!snapshot.archiveDigest || snapshot.archiveDigest !== snapshot.expectedDigest) reject('ARCHIVE_MISMATCH');
		if (!snapshot.recoveryDigest || recovery.verified !== true || recovery.version !== snapshot.currentVersion ||
			recovery.configDigest !== snapshot.configDigest || recovery.dependenciesVerified !== true) reject('RECOVERY_UNVERIFIED');
		/* No credit for future deletions. Keep archive, extracted files, destination copies and rollback together. */
		charge('/tmp', 'installBytes', target.archiveBytes);
		charge('/jffs', 'rollbackBytes', recovery.configBytes);
		for (i = 0; i < files.length; i++) {
			var file = isObj(files[i]) ? files[i] : {};
			var key = isSafeId(file.id) ? file.id : null;
			var source = location(file.currentMount), dest = location(file.installMount);
			if (!key || seen[key]) { reject('INVALID_FILE_ID'); continue; }
			seen[key] = true;
			if ((scope === 'xray' && key !== 'xray') || (scope === 'rules' && key !== 'rules')) reject('SCOPE_MISMATCH');
			if (file.present !== true || file.currentPresent !== true || !source || !dest) reject('FILE_MISSING');
			if (key === 'xray' && (file.arch !== snapshot.arch || file.executable !== true)) reject('CORE_INCOMPATIBLE');
			if (!digest(file.sha256) || file.sha256 !== file.expectedSha256) reject('FILE_MISMATCH');
			if (!digest(file.currentSha256) || file.currentSha256 !== file.rollbackSha256 || file.rollbackVerified !== true) reject('ROLLBACK_MISSING');
			charge('/tmp', 'installBytes', file.bytes);
			charge(dest, 'installBytes', file.bytes);
			charge(source, 'rollbackBytes', file.currentBytes);
			inventory.push({id: key, currentMount: source, installMount: dest, bytes: isUint(file.bytes) ? file.bytes : null,
				currentBytes: isUint(file.currentBytes) ? file.currentBytes : null, currentDigest: digest(file.currentSha256),
				rollbackDigest: digest(file.rollbackSha256), digest: digest(file.sha256), expectedDigest: digest(file.expectedSha256)});
		}
		if (target.manifestVerified !== true || target.fileCount !== files.length ||
			(scope === 'package' && (!seen.plugin || !seen.xray)) || (scope === 'xray' && !seen.xray) ||
			(scope === 'rules' && !seen.rules)) reject('MANIFEST_INCOMPLETE');
		for (i = 0; i < mounts.length; i++) {
			var budget = ledger[mounts[i]];
			if (budget.available && budget.peakBytes > budget.freeBytes) reject('NO_SPACE:' + mounts[i]);
		}
		return {ok: errors.length === 0, phase: 'preflight', readOnly: true, errors: errors, snapshot: snapshot,
			snapshotDigest: sha256Hex(canonicalJson({snapshot: snapshot, errors: errors})),
			nextAction: errors.length ? 'repair_and_recheck' : 'review', operations: [], businessWrites: 0};
	}

	function updateProgress(snapshot, task) {
		if (!snapshot || !isSafeId(snapshot.requestId)) return null;
		var rid = snapshot.requestId;
		var row = {requestId:rid, stage:'unknown', message:'状态未明，查询原任务', next:'query', components:{}, businessWrites:0};
		if (!task || task.requestId !== rid || task.kind !== 'receipt' || task.queryError) return row;
		var keys = ['files','registration','version','comm','service'], parts = row.components;
		if (!Array.isArray(task.components)) return row;
		for (var i = 0; i < task.components.length; i++) {
			var c = task.components[i];
			if (!isObj(c) || typeof c.name !== 'string' || typeof c.status !== 'string') return row;
			if (keys.indexOf(c.name) < 0) continue;
			// A duplicate cannot overwrite a failed phase, even if the final entry says verified.
			if (own(parts, c.name)) return row;
			parts[c.name] = c.status;
		}
		var serviceKnown = typeof snapshot.serviceRunning === 'boolean';
		var safeGuards = ['unchanged', 'restored'];
		var protectedNow = (own(task, 'guardState') && safeGuards.indexOf(task.guardState) < 0) ||
			(own(task, 'guardActive') && task.guardActive !== false) ||
			(own(task, 'protection') && (!isObj(task.protection) || task.protection.active !== false ||
				(own(task.protection, 'state') && safeGuards.indexOf(task.protection.state) < 0) ||
				(own(task, 'guardState') && own(task.protection, 'state') && task.guardState !== task.protection.state)));
		var originalMatches = (!own(task, 'serviceRunning') || task.serviceRunning === snapshot.serviceRunning) &&
			(!own(task, 'originalEnabled') || task.originalEnabled === snapshot.enabled);
		var versionsMatch = !own(task, 'savedRevision') && !own(task, 'loadedRevision') ||
			(isUint(task.savedRevision) && task.savedRevision === task.loadedRevision);
		function all(value) { return keys.every(function(k) { return parts[k] === value; }); }
		if (task.state === 'loaded' && task.loadedVerified === true && all('verified') &&
			serviceKnown && originalMatches && versionsMatch && !task.failure && !protectedNow &&
			(!own(task, 'rollback') || task.rollback === 'not_required')) {
			row.stage = 'complete';
			row.message = snapshot.serviceRunning === false ? '更新完成，原已停用' : '更新完成，五项回读一致';
			row.next = 'none';
		} else if (task.state === 'old_running' && task.rollback === 'restored' && all('restored') &&
			serviceKnown && originalMatches && !protectedNow) {
			row.stage = 'restored';
			row.message = snapshot.serviceRunning === false ? '已恢复原停用状态' : '已恢复原服务';
			row.next = 'review';
		} else if (task.state === 'protected') {
			row.stage = 'protected';
			row.message = parts.service === 'failed' ? '启动或恢复失败，请核对保护状态' : '保留保护，需人工核对';
			row.next = 'reconcile';
			if (task.failure && task.failure.code === 'REGISTRATION_UNRECOVERED' &&
				parts.files === 'verified' && parts.registration === 'failed') {
				row.message = '文件已更新，登记待修复。先核对原任务，再单独预览登记修复';
				row.next = 'update.registrationRepair';
			}
		} else if (task.state === 'failed') {
			row.stage = 'failed';
			row.message = '本次更新失败，请查询原任务并重新核验';
		} else if (task.state === 'saved' || task.state === 'loading') {
			row.stage = task.state;
			row.message = '尚未完成，等待通信与服务回读';
		}
		return row;
	}

	function createMaintenanceCenter(opts) {
		opts = opts || {};
		var kv = deepClone(isObj(opts.kv) ? opts.kv : ((isObj(opts.currentConfig) && isObj(opts.currentConfig.kv)) ? opts.currentConfig.kv : {}));
		var pkgType = getPkgType(opts);
		var updatePreflight = opts.updateEvidence ? inspectUpdatePreflight(opts.updateEvidence, {pkgType: pkgType, pkgArch: opts.pkgArch}) : null;
		var storageSchema = opts.storageSchema ? Number(opts.storageSchema) : getStorageSchema(kv);
		if (storageSchema !== 1 && storageSchema !== 2) storageSchema = 1;
		var fullOnlyFields = Array.isArray(opts.fullOnlyFields) ? opts.fullOnlyFields.slice() : [];
		var secrets = (opts.secrets || []).concat(collectSecretsFromKv(kv)).filter(function(s, i, a) { return typeof s === 'string' && s.length > 0 && a.indexOf(s) === i; });

		/* Fail-Closed transport capabilities: unproven transports default to {} -> TRANSPORT_UNAVAILABLE. */
		var adapter = opts.txnAdapter || null;
		if (!adapter && typeof opts.send === 'function') {
			var caps = isObj(opts.capabilities) ? opts.capabilities : {};
			adapter = Txn.createTxnAdapter({transport: opts.transport || 'http', capabilities: caps, send: opts.send});
		}
		if (adapter && typeof adapter.query !== 'function') adapter = null;

		var tasks = Object.create(null), rawMeta = Object.create(null), insertSeq = Object.create(null), seqCounter = 0;
		var pendingQueries = Object.create(null), queryErrors = Object.create(null);
		var stats = {queries: 0, reconnects: 0, confirms: 0, applies: 0, retries: 0, businessWrites: 0};
		var lastReconnectRequestIds = [];
		var selectedRequestId = null, notice = '';

		var baseSchedule = extractSchedule(kv, {fullOnlyFields: fullOnlyFields});
		var scheduleDraft = {
			enabled: baseSchedule.enabled,
			hour: baseSchedule.hour,
			selected: baseSchedule.selected.slice(),
			editedHidden: Object.create(null)
		};
		var shuntManifest = Array.isArray(opts.shuntManifest) ? opts.shuntManifest : (opts.useGlobalShuntManifest !== false && !opts.resources && root && Array.isArray(root.SHUNT_PRESET_MANIFEST) ? root.SHUNT_PRESET_MANIFEST : null);
		var resourceMap = normalizeResourceMap(opts.resources || opts.resourceState || null, {
			shuntManifest: shuntManifest,
			pluginVersion: kv.ss_basic_version_local || null
		});
		resourceMap.__normalizedMap = true;
		var recoveryPoints = normalizeRecoveryPoints(opts.recoveryPoints !== undefined ? opts.recoveryPoints : (opts.recovery || []));
		var selectedRecoverySnapshotId = opts.selectedSnapshotId || null;
		var activeIntent = null, retryPreview = null, pendingRecoveryPreview = null, sessionRecoveryDraft = null;
		var routeDraftRef = opts.routeDraft || null;
		var routeDraftInitialJson = routeDraftRef ? JSON.stringify(routeDraftRef) : '';

		function effectiveSchedule() {
			var s = extractSchedule(kv, {fullOnlyFields: fullOnlyFields});
			var baseValues = deepClone(s.values);
			s.enabled = scheduleDraft.enabled;
			s.hour = scheduleDraft.hour;
			s.selected = scheduleDraft.selected.slice();
			s.values = {
				ss_basic_rule_update: s.enabled ? '1' : '0',
				ss_basic_rule_update_time: String(s.hour),
				ss_basic_gfwlist_update: includes(s.selected, 'gfwlist') ? '1' : '0',
				ss_basic_chnlist_update: includes(s.selected, 'chnlist') ? '1' : '0',
				ss_basic_chnroute_update: includes(s.selected, 'chnroute') ? '1' : '0'
			};
			for (var i = 0; i < fullOnlyFields.length; i++) {
				var hf = fullOnlyFields[i];
				if (own(baseValues, hf) && !scheduleDraft.editedHidden[hf]) {
					s.values[hf] = baseValues[hf];
				}
				if (own(s.values, hf)) s.hiddenValues[hf] = s.values[hf];
			}
			s.planControlsVisible = s.enabled;
			s.hourVisible = s.enabled && !includes(fullOnlyFields, 'ss_basic_rule_update_time');
			s.choicesVisible = s.enabled;
			return s;
		}
		function resourceView() {
			return buildResourceViewModel(resourceMap, {pkgType: pkgType, secrets: secrets});
		}
		function sortTasks(arr) {
			return arr.sort(function(a, b) {
				if (a.sortTime !== b.sortTime) return b.sortTime - a.sortTime;
				return (insertSeq[b.requestId] || 0) - (insertSeq[a.requestId] || 0);
			});
		}
		function notifyDraftRevalidate(changedKeys, digestMap) {
			if (!changedKeys || !changedKeys.length) return {notified: false, results: []};
			var payload = {
				source: 'maintenance',
				changedKeys: changedKeys.slice(),
				digests: deepClone(digestMap || {}),
				routeDraftUntouched: !routeDraftRef || JSON.stringify(routeDraftRef) === routeDraftInitialJson,
				businessWrites: 0
			};
			var results = [], notified = false;
			if (typeof opts.onDraftRevalidate === 'function') {
				notified = true;
				results.push(opts.onDraftRevalidate(payload));
			}
			var dm = opts.draftManager || null;
			if (dm) {
				if (typeof dm.revalidate === 'function') { notified = true; results.push(dm.revalidate(payload)); }
				else if (typeof dm.revalidateResourceDigest === 'function') { notified = true; results.push(dm.revalidateResourceDigest(payload)); }
				else if (typeof dm.onResourceDigestChanged === 'function') { notified = true; results.push(dm.onResourceDigestChanged(payload)); }
			}
			var dapi = opts.draftsApi || (root && root.Fss4Drafts) || null;
			if (dapi && typeof dapi.onResourceDigestChanged === 'function') {
				notified = true;
				results.push(dapi.onResourceDigestChanged(payload));
			}
			return {notified: notified, results: results, payload: payload};
		}
		function notifyShuntAssetsChanged(changedKeys) {
			var shuntKeys = (changedKeys || []).filter(function(k) { return k === 'shunt' || k.indexOf('shunt:') === 0; });
			if (!shuntKeys.length || typeof opts.onShuntAssetsChanged !== 'function') return {notified: false, keys: []};
			var snap = {};
			shuntKeys.forEach(function(k) { if (resourceMap[k]) snap[k] = resourceRowView(resourceMap[k], {pkgType: pkgType}, secrets); });
			var event = {
				source: 'maintenance',
				changedKeys: shuntKeys,
				preserveUserRuleOrder: true,
				userRuleOrderPreserved: true,
				resources: snap,
				businessWrites: 0
			};
			opts.onShuntAssetsChanged(event);
			return {notified: true, keys: shuntKeys};
		}
		function recordTask(input, meta) {
			var norm = normalizeTaskInput(input, meta);
			var src = norm.source;
			var m = norm.meta;
			if (Array.isArray(m.secrets)) {
				m.secrets.forEach(function(s) { if (typeof s === 'string' && s.length > 0 && secrets.indexOf(s) === -1) secrets.push(s); });
			}
			if (norm.metaOnly) {
				var metaOnlyCopy = {};
				Object.keys(input).forEach(function(k) { if (k !== 'requestId') metaOnlyCopy[k] = deepClone(input[k]); });
				rawMeta[input.requestId] = mergeObjects(rawMeta[input.requestId] || {}, mergeObjects(metaOnlyCopy, m, {clone: false}), {clone: false});
				return {requestId: input.requestId, metaOnly: true, businessWrites: 0};
			}
			var ridHint = (src && src.data && src.data.requestId) || (src && src.requestId) || m.requestId || (isObj(meta) && meta.requestId) || '';
			var mergedMeta = mergeObjects(rawMeta[ridHint] || {}, m, {clone: false});
			var view = receiptTaskView(src, mergedMeta, {secrets: secrets});
			if (!view) return null;
			ridHint = view.requestId;
			if (!own(insertSeq, ridHint)) insertSeq[ridHint] = ++seqCounter;
			rawMeta[ridHint] = mergeObjects(rawMeta[ridHint] || {}, m, {clone: false});
			rawMeta[ridHint].evidenceSource = m.evidenceSource || rawMeta[ridHint].evidenceSource || 'receipt';
			tasks[ridHint] = view;
			return sanitizeValue(view, secrets);
		}

		function withQueryError(view) {
			if (!view) return view;
			var out = deepClone(view);
			var qe = queryErrors[out.requestId];
			out.queryError = qe ? deepClone(qe) : null;
			return sanitizeValue(out, secrets);
		}

		function listTasksView() {
			return sortTasks(Object.keys(tasks).map(function(k) { return withQueryError(tasks[k]); }));
		}

		function queryTask(rid, cb) {
			function finish(cbErr, val) {
				if (typeof cb === 'function') cb(cbErr || null, val);
				return val;
			}
			if (!isSafeId(rid)) return Promise.resolve(finish(null, {ok: false, code: 'INVALID_REQUEST_ID', requestId: null, businessWrites: 0}));
			if (pendingQueries[rid]) {
				return pendingQueries[rid].then(function(v) { return finish(null, v); }, function() { return finish(null, {ok: false, code: 'TXN_CHANNEL_UNAVAILABLE', requestId: rid, businessWrites: 0}); });
			}
			if (!adapter) {
				notice = '未接入生产查询通道：仅保留本地样例与脱敏视图，未发送任何请求。';
				return Promise.resolve(finish(null, {ok: false, code: 'TXN_CHANNEL_UNAVAILABLE', requestId: rid, readOnly: true, businessWrites: 0}));
			}

			function rejectResponse(code, path, message) {
				var prev = tasks[rid] || null;
				var qe = {
					code: redactStructural(code, secrets), path: redactStructural(path, secrets), retry: 'query',
					requestId: rid, businessWrites: 0, message: redactText(message, secrets)
				};
				queryErrors[rid] = qe;
				notice = qe.message;
				return {
					ok: false, code: qe.code, path: qe.path, requestId: rid, businessWrites: 0,
					preservedExisting: Boolean(prev && prev.kind !== 'fault'),
					queryError: sanitizeValue(qe, secrets),
					task: prev ? withQueryError(prev) : null
				};
			}

			function handleQueryFault(faultEnv) {
				var fdata = (faultEnv && isObj(faultEnv.data)) ? faultEnv.data : {};
				var code = redactStructural(fdata.code || 'TRANSPORT_UNAVAILABLE', secrets);
				var fpath = redactStructural(fdata.path || 'transport', secrets);
				var prev = tasks[rid] || null;
				queryErrors[rid] = {
					code: code, path: fpath, retry: redactStructural(fdata.retry || 'query', secrets),
					requestId: rid, businessWrites: 0,
					message: '最近一次原号查单失败（' + code + '），保留最后可信回执，未重放执行或应用。'
				};
				if (prev && prev.kind !== 'fault') {
					notice = '原号 ' + rid + ' 查询失败（' + code + '），历史仍保持 ' + prev.state + '；本次查询故障仅作提示，不覆盖回执与日志。';
					return withQueryError(prev);
				}
				var cleanMeta = {
					object: prev ? prev.object : rid,
					initiatedBy: '原号查单',
					evidenceSource: 'query-error',
					stepLog: [],
					log: ''
				};
				var fview = receiptTaskView(faultEnv, cleanMeta, {secrets: secrets});
				if (fview) {
					if (!own(insertSeq, rid)) insertSeq[rid] = ++seqCounter;
					rawMeta[rid] = cleanMeta;
					tasks[rid] = fview;
					notice = '原号 ' + rid + ' 查询失败（' + code + '），当前无历史可信回执，仅记录本次只读查单故障。';
					return withQueryError(fview);
				}
				notice = '原号 ' + rid + ' 查询失败（' + code + '），未产生可验证回执，未写入任务列表。';
				return {ok: false, code: code, requestId: rid, businessWrites: 0, queryError: sanitizeValue(queryErrors[rid], secrets)};
			}

			stats.queries++;
			var run = Promise.resolve().then(function() {
				try { return adapter.query(rid); } catch (e) { return null; }
			}).then(function(reply) {
				var env = reply;
				if (!env) return handleQueryFault(Txn.faultEnvelope(Txn.QUERY_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, rid, null, null));

				if (isObj(env) && own(env, 'v')) {
					if (env.method !== Txn.QUERY_METHOD || (env.kind !== 'response' && env.kind !== 'error')) {
						return rejectResponse('INVALID_RESPONSE', 'method', '按原号 ' + rid + ' 查单返回非 change.query 合法消息，已拒绝记录且未改动现有回执。');
					}
					if (isObj(env.data) && env.data.requestId !== undefined && env.data.requestId !== null && env.data.requestId !== rid) {
						return rejectResponse('INVALID_RESPONSE', 'requestId', '按原号 ' + rid + ' 查单收到任务号不匹配的响应，已拒绝写入，原任务记录、版本与元数据保持不变。');
					}
				} else if (isObj(env) && typeof env.requestId === 'string' && env.requestId !== rid) {
					return rejectResponse('INVALID_RESPONSE', 'requestId', '按原号 ' + rid + ' 查单收到任务号不匹配的回执，已拒绝写入，原任务记录保持不变。');
				}

				if (isObj(env) && env.kind === 'error') return handleQueryFault(env);

				var prevMeta = rawMeta[rid] || {};
				var v = recordTask(env, mergeObjects(prevMeta, {requestId: rid, evidenceSource: 'query'}, {clone: false}));
				if (!v) {
					return rejectResponse('INVALID_RESPONSE', 'response', '原号查单返回了无法验证的回执格式，未更新任务状态、版本或日志。');
				}
				delete queryErrors[rid];
				notice = '';
				return withQueryError(tasks[rid]) || v;
			}, function() {
				return handleQueryFault(Txn.faultEnvelope(Txn.QUERY_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, rid, null, null));
			}).then(function(val) {
				delete pendingQueries[rid];
				return finish(null, val);
			}, function() {
				delete pendingQueries[rid];
				return finish(null, {ok: false, code: 'TXN_CHANNEL_UNAVAILABLE', requestId: rid, businessWrites: 0});
			});
			pendingQueries[rid] = run;
			return run;
		}

		function reconnect(ridsOrOpts, cb) {
			stats.reconnects++;
			var rids = [];
			if (Array.isArray(ridsOrOpts)) rids = ridsOrOpts.slice();
			else if (typeof ridsOrOpts === 'string') rids = [ridsOrOpts];
			else if (isObj(ridsOrOpts) && Array.isArray(ridsOrOpts.requestIds)) rids = ridsOrOpts.requestIds.slice();
			else rids = Object.keys(tasks).concat(Object.keys(rawMeta).filter(function(k) { return !own(tasks, k); }));
			var clean = [];
			rids.forEach(function(r) { if (isSafeId(r) && clean.indexOf(r) === -1) clean.push(r); });
			lastReconnectRequestIds = clean.slice();
			notice = '断线重连：仅对 ' + clean.length + ' 个原任务号执行 change.query，不重新 confirm、不自动 apply/retry。';
			return Promise.all(clean.map(function(r) { return queryTask(r); })).then(function() {
				var list = listTasksView();
				if (typeof cb === 'function') cb(null, list);
				return list;
			});
		}

		function hasInFlight() {
			return Object.keys(tasks).some(function(k) { return tasks[k] && tasks[k].inFlight === true; });
		}

		function previewIntent(kind, params) {
			params = mergeObjects(params || {}, {}, {clone: false});
			if ((kind === 'plugin_update' || kind === 'core_update') && !params.targetVersion) {
				var rkey = kind === 'plugin_update' ? 'plugin' : 'xray';
				if (resourceMap[rkey] && resourceMap[rkey].available.version) params.targetVersion = resourceMap[rkey].available.version;
			}
			var intent = buildTaskIntent(kind, params, {
				kv: kv, schedule: effectiveSchedule(), resources: resourceMap, pkgType: pkgType,
				fullOnlyFields: fullOnlyFields, storageSchema: storageSchema, arch: opts.arch || '',
				pluginVersion: (resourceMap.plugin && resourceMap.plugin.local.version) || kv.ss_basic_version_local || '',
				space: opts.space, spaceOk: opts.spaceOk, freeSpaceBytes: opts.freeSpaceBytes,
				requiredSpaceBytes: opts.requiredSpaceBytes, storageReadable: opts.storageReadable,
				activeIntent: activeIntent, busy: hasInFlight(), intentSeq: (++seqCounter), secrets: secrets
			});
			if (intent.ok) {
				activeIntent = intent;
				retryPreview = null;
				notice = '';
			} else {
				notice = intent.code === 'TASK_MUTEX_BUSY' ? '已有维护意图/任务进行中，已阻止重复触发（互斥保护）。' : ('意图预览未生成：' + (intent.code || '参数无效'));
			}
			return sanitizeValue(intent, secrets);
		}

		function previewRetry(source) {
			if (activeIntent || hasInFlight()) {
				notice = '已有维护任务/意图进行中，不能同时发起重试预览。';
				return {ok: false, code: 'TASK_MUTEX_BUSY', businessWrites: 0};
			}
			var p = buildRetryPreview(source, {secrets: secrets});
			if (p.ok) {
				var hasRestartStep = p.steps.indexOf('restart') !== -1;
				var retryRestartText = hasRestartStep ? '仅重试失败步骤，不重新下载整批资源' : '仅核对/验证待确认步骤，不重新下载、不主动重启';
				activeIntent = {ok: true, kind: 'retry_failed_steps', actionKind: 'retry_failed_steps', intentId: 'MNT-retry-' + (++seqCounter), scope: ['maintenance.retryFailedSteps'], scopeLabel: 'maintenance.retryFailedSteps', steps: p.steps, failedSteps: p.failedSteps, changes: [], preserved: p.preserved, untouched: p.preserved.slice(), downloads: [], downloadPlan: [], restart: p.restart, restartBehavior: retryRestartText, compatibility: {compatible: true, blockers: [], warnings: []}, allowed: false, readOnly: true, executable: false, productionChannelRegistered: false, confirmation: {required: true, independent: true, granted: false}, draftKept: true, routeDraftIncluded: false, businessWrites: 0};
				retryPreview = p;
				notice = '';
			} else notice = '没有可单独重试的失败步骤。';
			return sanitizeValue(p, secrets);
		}

		function refreshResources(incoming) {
			incoming = incoming || {};
			var beforePluginV = resourceMap.plugin && resourceMap.plugin.local.version;
			var changes = [], digestMap = {}, next = {};
			Object.keys(resourceMap).forEach(function(k) { if (k !== '__normalizedMap' && isObj(resourceMap[k]) && resourceMap[k].local) next[k] = deepClone(resourceMap[k]); });
			next.__normalizedMap = true;

			var entries = [];
			if (Array.isArray(incoming)) entries = incoming.map(function(e) { return {key: e && e.key, spec: e}; });
			else Object.keys(incoming).forEach(function(k) { if (k !== '__normalizedMap') entries.push({key: k, spec: incoming[k]}); });

			entries.forEach(function(pair) {
				var key = pair.key, spec = pair.spec;
				if (!key || !isObj(spec)) return;
				var prev = next[key] || normalizeResourceEntry(key, {});
				var normSpec = mergeObjects(spec, {}, {clone: true});
				var contentHash = null, contentCount = null, contentIps = null;
				if (spec.content !== undefined || Array.isArray(spec.lines)) {
					var a = analyzeRuleContent(spec.content !== undefined ? spec.content : spec.lines, spec.version || (spec.local && spec.local.version));
					contentHash = a.digest;
					contentCount = a.count;
					contentIps = a.ipCount;
				}
				if (normSpec.localVersion === undefined && spec.version !== undefined) normSpec.localVersion = spec.version;
				if (normSpec.localDigest === undefined) {
					if (contentHash) normSpec.localDigest = contentHash;
					else if (spec.digest !== undefined) normSpec.localDigest = spec.digest;
				}
				/* Preserve prior metadata (available, downloaded, source, changelog, compatibility, interruptRisk, fullOnly, etc.). */
				var prevMeta = {
					label: prev.label,
					category: prev.category,
					independentUpdate: prev.independentUpdate,
					bundled: prev.bundled,
					updateChannel: prev.updateChannel,
					updatePolicy: prev.updatePolicy,
					fullOnly: prev.fullOnly,
					source: prev.source,
					changelog: prev.changelog,
					compatibility: prev.compatibility,
					interruptRisk: prev.interruptRisk,
					arch: prev.arch,
					available: deepClone(prev.available),
					downloaded: deepClone(prev.downloaded),
					loaded: deepClone(prev.loaded),
					countPrimary: prev.countPrimary,
					countSecondary: prev.countSecondary,
					countLabel: prev.countLabel
				};
				var combinedSpec = mergeObjects(prevMeta, normSpec, {clone: true});
				var entry = normalizeResourceEntry(key, combinedSpec);
				if (normSpec.localVersion === undefined && !(isObj(normSpec.local) && normSpec.local.version !== undefined) && normSpec.fileVersion === undefined) {
					entry.local.version = prev.local.version;
				}
				if (contentHash) {
					entry.local.digest = contentHash;
				} else if (normSpec.localDigest === undefined && !(isObj(normSpec.local) && normSpec.local.digest !== undefined) && normSpec.fileDigest === undefined) {
					entry.local.digest = prev.local.digest;
				}
				entry.file.version = entry.local.version;
				entry.file.digest = entry.local.digest;
				if (!(isObj(spec.available) || spec.availableVersion !== undefined || spec.availableDigest !== undefined || spec.updatableVersion !== undefined)) {
					entry.available = deepClone(prev.available);
				}
				if (!(isObj(spec.downloaded) || spec.downloadedVersion !== undefined || spec.downloadedDigest !== undefined)) {
					entry.downloaded = deepClone(prev.downloaded);
				}
				if (!(isObj(spec.loaded) || spec.loadedVersion !== undefined || spec.loadedDigest !== undefined || spec.runningVersion !== undefined || spec.runningDigest !== undefined)) {
					entry.loaded = deepClone(prev.loaded);
				}
				if (contentCount !== null && (key === 'gfwlist' || key === 'chnlist' || key === 'chnroute' || entry.category === 'rule')) {
					entry.countPrimary = contentCount;
				}
				if (contentIps !== null && key === 'chnroute') entry.countSecondary = contentIps;
				entry.countLabel = prev.countLabel || entry.countLabel;
				if (spec.status === undefined) { entry.status = prev.status; entry.restartOk = prev.restartOk; entry.failedSteps = prev.failedSteps; }
				var beforeDigest = prev.local.digest, afterDigest = entry.local.digest;
				var digestChanged = Boolean(afterDigest && afterDigest !== beforeDigest);
				var sameCountDiff = digestChanged && prev.countPrimary !== null && prev.countPrimary === entry.countPrimary;
				entry.contentChanged = digestChanged;
				entry.previousLocalDigest = beforeDigest;
				entry.lastChangeNote = digestChanged ? (sameCountDiff ? '条数相同但内容摘要已变化' : '本地内容摘要已变化') : '';
				if (digestChanged) {
					digestMap[key] = {before: beforeDigest, after: afterDigest, versionBefore: prev.local.version, versionAfter: entry.local.version};
					changes.push({
						key: key, label: redactText(entry.label, secrets),
						beforeDigest: beforeDigest, afterDigest: afterDigest,
						versionBefore: prev.local.version, versionAfter: entry.local.version,
						countBefore: prev.countPrimary, countAfter: entry.countPrimary,
						contentChanged: true, sameCountDifferentDigest: sameCountDiff,
						pluginVersionUnchanged: key !== 'plugin' || prev.local.version === entry.local.version
					});
				}
				next[key] = entry;
			});
			resourceMap = next;
			resourceMap.__normalizedMap = true;
			var changedKeys = changes.map(function(c) { return c.key; });
			var reval = notifyDraftRevalidate(changedKeys, digestMap);
			var shuntRecalc = notifyShuntAssetsChanged(changedKeys);
			var pluginVersionUnchanged = (resourceMap.plugin && resourceMap.plugin.local.version) === beforePluginV;
			return sanitizeValue({
				ok: true, resources: resourceView(), changes: changes,
				contentChangedKeys: changedKeys,
				draftRevalidateNotified: reval.notified,
				shuntRecalcNotified: shuntRecalc.notified,
				userRuleOrderPreserved: true,
				routeDraftIntact: !routeDraftRef || JSON.stringify(routeDraftRef) === routeDraftInitialJson,
				pluginVersionUnchanged: pluginVersionUnchanged,
				businessWrites: 0
			}, secrets);
		}

		function applyResourceOutcome(outcome) {
			var shuntBefore = {};
			Object.keys(resourceMap).forEach(function(k) { if (k.indexOf('shunt') === 0) shuntBefore[k] = canonicalJson(resourceMap[k]); });
			var pluginBefore = resourceMap.plugin && resourceMap.plugin.local.version;
			var res = applyResourceUpdateOutcome(resourceMap, outcome, {pkgType: pkgType, secrets: secrets});
			delete res.resources.__normalizedMap;
			resourceMap = res.resources;
			resourceMap.__normalizedMap = true;
			var shuntUnchanged = Object.keys(shuntBefore).every(function(k) { return canonicalJson(resourceMap[k]) === shuntBefore[k]; });
			res.shuntVersionsUnchanged = shuntUnchanged;
			res.pluginVersionUnchanged = (resourceMap.plugin && resourceMap.plugin.local.version) === pluginBefore;
			var changedKeys = res.digestChanged ? [res.key] : [];
			var digestMap = {};
			if (res.digestChanged) digestMap[res.key] = {before: res.beforeDigest, after: res.afterDigest};
			var reval = notifyDraftRevalidate(changedKeys, digestMap);
			var shuntRecalc = notifyShuntAssetsChanged(res.shuntTouched ? [res.key] : []);
			res.draftRevalidateNotified = reval.notified;
			res.shuntRecalcNotified = shuntRecalc.notified;
			res.userRuleOrderPreserved = true;
			res.routeDraftIntact = !routeDraftRef || JSON.stringify(routeDraftRef) === routeDraftInitialJson;
			if (res.retryPreview.ok) {
				retryPreview = res.retryPreview;
			}
			return sanitizeValue(res, secrets);
		}

		function applyBatchResourceOutcome(batchOutcome) {
			var res = applyBatchResourceUpdateOutcome(resourceMap, batchOutcome, {pkgType: pkgType, secrets: secrets});
			delete res.resources.__normalizedMap;
			resourceMap = res.resources;
			resourceMap.__normalizedMap = true;
			var digestMap = {};
			(res.digestChangedKeys || []).forEach(function(k) {
				var it = res.perItemResults[k];
				if (it) digestMap[k] = {before: it.beforeDigest, after: it.afterDigest};
			});
			var reval = notifyDraftRevalidate(res.digestChangedKeys || [], digestMap);
			var shuntRecalc = notifyShuntAssetsChanged(res.digestChangedKeys || []);
			res.draftRevalidateNotified = reval.notified;
			res.shuntRecalcNotified = shuntRecalc.notified;
			res.userRuleOrderPreserved = true;
			res.routeDraftIntact = !routeDraftRef || JSON.stringify(routeDraftRef) === routeDraftInitialJson;
			if (res.retryPreview && res.retryPreview.ok) retryPreview = res.retryPreview;
			return sanitizeValue(res, secrets);
		}

		function buildRecoveryContext(extraOpts) {
			extraOpts = isObj(extraOpts) ? extraOpts : {};
			return {
				recoveryPoints: recoveryPoints,
				currentConfig: opts.currentConfig || {kv: kv, storageSchema: storageSchema},
				secrets: secrets,
				nowEpoch: opts.nowEpoch,
				draftManager: extraOpts.draftManager || opts.draftManager || null,
				draftsApi: extraOpts.draftsApi || opts.draftsApi || null,
				space: extraOpts.space !== undefined ? extraOpts.space : opts.space,
				spaceOk: extraOpts.spaceOk !== undefined ? extraOpts.spaceOk : opts.spaceOk,
				freeSpaceBytes: extraOpts.freeSpaceBytes !== undefined ? extraOpts.freeSpaceBytes : opts.freeSpaceBytes,
				requiredSpaceBytes: extraOpts.requiredSpaceBytes !== undefined ? extraOpts.requiredSpaceBytes : opts.requiredSpaceBytes,
				storageReadable: extraOpts.storageReadable !== undefined ? extraOpts.storageReadable : opts.storageReadable
			};
		}

		var api = {
			queryTask: queryTask,
			queryOriginal: queryTask,
			reconnect: reconnect,
			reconnectQuery: reconnect,
			recordTask: recordTask,
			ingestEnvelope: function(env, meta) { return recordTask(env, meta); },
			listTasks: listTasksView,
			getTask: function(rid) { return tasks[rid] ? withQueryError(tasks[rid]) : null; },
			selectTask: function(rid) { selectedRequestId = (rid && tasks[rid]) ? rid : null; return selectedRequestId; },
			getSelectedTask: function() { return selectedRequestId && tasks[selectedRequestId] ? withQueryError(tasks[selectedRequestId]) : null; },
			getStats: function() { return deepClone(stats); },
			getNotice: function() { return notice; },
			setNotice: function(s) { notice = redactText(s, secrets); },
			lastReconnectRequestIds: function() { return lastReconnectRequestIds.slice(); },
			isRouteDraftIntact: function() { return !routeDraftRef || JSON.stringify(routeDraftRef) === routeDraftInitialJson; },
			getSchedule: effectiveSchedule,
			getScheduleDraft: function() { return {enabled: scheduleDraft.enabled, hour: scheduleDraft.hour, selected: scheduleDraft.selected.slice()}; },
			setScheduleDraft: function(patch) {
				patch = patch || {};
				if (patch.enabled !== undefined) scheduleDraft.enabled = toBool01(patch.enabled);
				if (patch.hour !== undefined) {
					var h = parseHour(patch.hour, -1);
					if (h < 0) return {ok: false, code: 'INVALID_SCHEDULE_HOUR', businessWrites: 0};
					scheduleDraft.hour = h;
					if (includes(fullOnlyFields, 'ss_basic_rule_update_time')) scheduleDraft.editedHidden.ss_basic_rule_update_time = true;
				}
				if (patch.selected !== undefined) {
					scheduleDraft.selected = normalizeRuleSelection(patch.selected, scheduleDraft.selected);
					if (Array.isArray(patch.explicitFields)) {
						patch.explicitFields.forEach(function(f) { scheduleDraft.editedHidden[f] = true; });
					}
				}
				return {ok: true, draft: api.getScheduleDraft(), persisted: false, businessWrites: 0};
			},
			previewIntent: previewIntent,
			buildIntent: previewIntent,
			cancelIntent: function() {
				var had = Boolean(activeIntent);
				activeIntent = null;
				retryPreview = null;
				return {cancelled: had, businessWrites: 0, draftKept: true, routeDraftKept: api.isRouteDraftIntact()};
			},
			getActiveIntent: function() { return activeIntent ? sanitizeValue(activeIntent, secrets) : null; },
			previewRetry: previewRetry,
			refreshResources: refreshResources,
			applyResourceOutcome: applyResourceOutcome,
			applyBatchResourceOutcome: applyBatchResourceOutcome,
			getResources: resourceView,
			getRawResourceSnapshot: function() { return sanitizeValue(resourceMap, secrets); },
			getRecovery: function() {
				return buildRecoveryViewModel(recoveryPoints, {secrets: secrets, nowEpoch: opts.nowEpoch, selectedSnapshotId: selectedRecoverySnapshotId});
			},
			selectRecoveryPoint: function(snapshotId) { selectedRecoverySnapshotId = snapshotId || null; return api.getRecovery(); },
			previewRecoveryDraft: function(pointId, previewOpts) {
				pendingRecoveryPreview = previewRecoveryDraft(pointId || selectedRecoverySnapshotId || null, buildRecoveryContext(previewOpts));
				return sanitizeValue(pendingRecoveryPreview, secrets);
			},
			confirmRecoveryDraft: function(pointIdOrOpts, maybeOpts) {
				var pointId = typeof pointIdOrOpts === 'string' ? pointIdOrOpts : null;
				var conf = isObj(pointIdOrOpts) ? pointIdOrOpts : (isObj(maybeOpts) ? maybeOpts : {});
				var preview = pointId ? previewRecoveryDraft(pointId, buildRecoveryContext(conf)) : pendingRecoveryPreview;
				var res = finalizeRecoveryDraft(preview, conf);
				if (res.ok) {
					sessionRecoveryDraft = res;
					pendingRecoveryPreview = null;
					notice = '已在会话内建立恢复草稿（未覆写当前已保存配置）；正式恢复仍须交由 #104 backup.restore 预览与确认，本页未执行。';
				} else if (res.code === 'IRREVERSIBLE_CONFIRM_REQUIRED') {
					notice = '存在不可逆二进制项，需使用独立确认后才能建立恢复草稿。';
				} else if (res.code && res.code !== 'NO_RECOVERY_PREVIEW') {
					notice = '未建立恢复草稿：' + res.code;
				}
				return sanitizeValue(res, secrets);
			},
			createRecoveryDraft: function(pointIdOrOpts, maybeOpts) {
				return api.confirmRecoveryDraft(pointIdOrOpts, maybeOpts);
			},
			cancelRecoveryPreview: function() { pendingRecoveryPreview = null; return {cancelled: true, businessWrites: 0, draftCreated: false}; },
			discardRecoveryDraft: function() { sessionRecoveryDraft = null; return {discarded: true, businessWrites: 0, currentUnchanged: true}; },
			getRecoveryDraft: function() { return sessionRecoveryDraft ? sanitizeValue(sessionRecoveryDraft, secrets) : null; },
			getRecoveryPreview: function() { return pendingRecoveryPreview ? sanitizeValue(pendingRecoveryPreview, secrets) : null; },
			cancelAll: function() {
				activeIntent = null; retryPreview = null; pendingRecoveryPreview = null; selectedRequestId = null;
				return {cancelled: true, businessWrites: 0, routeDraftKept: api.isRouteDraftIntact(), currentConfigUnchanged: true};
			},
			getViewModel: function(page) {
				var p = String(page || '').replace(/^#/, '');
				if (p !== 'main' && p !== 'update') p = 'main';
				return sanitizeValue({
					page: p,
					route: '#' + p,
					title: p === 'main' ? '维护 · 记录与回退' : '维护 · 版本与规则',
					pkgType: pkgType,
					storageSchema: storageSchema,
					readOnly: true,
					productionChannelRegistered: false,
					modeLabel: adapter ? '查询通道已注入（仅 change.query 只读）' : '只读预览（未接生产写通道）',
					notice: notice,
					businessWrites: 0,
					stats: stats,
					taskList: api.listTasks(),
					queryErrors: Object.keys(queryErrors).map(function(k) { return deepClone(queryErrors[k]); }),
					selectedTask: api.getSelectedTask(),
					recovery: api.getRecovery(),
					recoveryPreview: api.getRecoveryPreview(),
					recoveryDraft: api.getRecoveryDraft(),
					resources: resourceView(),
					updatePreflight: p === 'update' ? updatePreflight : null,
				updateProgress: p === 'update' && updatePreflight ? updateProgress(updatePreflight.snapshot, api.getTask(updatePreflight.snapshot.requestId)) : null,
					schedule: effectiveSchedule(),
					activeIntent: activeIntent ? activeIntent : null,
					retryPreview: retryPreview
				}, secrets);
			}
		};

		var initialHistory = opts.history || opts.tasks || [];
		for (var hi = 0; hi < initialHistory.length; hi++) recordTask(initialHistory[hi]);
		return api;
	}

	function createSampleFixtures(pkgType) {
		pkgType = pkgType === 'lite' ? 'lite' : 'full';
		var t0 = 1790000000;
		var dPluginOld = sha256Hex('plugin-3.6.10-sample'), dPluginNew = sha256Hex('plugin-4.0.0-sample');
		var dCoreOld = sha256Hex('xray-25.1.1-sample'), dCoreNew = sha256Hex('xray-25.3.6-sample');
		var dGfw = sha256Hex('gfwlist-sample'), dChn = sha256Hex('chnlist-sample');
		var dRouteOld = '532c9d16eeb8dfb26dc5bc64d5ed5f47346c8f339995ead4944da3fd24a1377f';
		var dRouteNew = 'f51210bdd1e6815dd9769fe3b0dda6fb8b0abd3b94a9ae350fd5429e13383c05';

		function sampleRec(rid, state, saved, loaded, extraMeta, over) {
			var receipt = {
				requestId: rid, state: state, savedRevision: saved, loadedRevision: loaded,
				bootId: 'B-SAMPLE', wanEpoch: 4, runEpoch: 7 + (state === 'loaded' ? 1 : 0),
				components: (over && over.components) || {config: state === 'loaded' ? 'verified' : 'pending', dns: state === 'protected' ? 'unknown' : 'unchanged'},
				guardState: (over && over.guardState) || (state === 'protected' ? 'active' : (state === 'unknown' ? 'unknown' : 'unchanged')),
				rollback: (over && over.rollback) || (state === 'protected' ? 'unavailable' : 'not_required'),
				nextAction: (over && over.nextAction) || (state === 'loaded' ? 'none' : (state === 'unknown' || state === 'protected' ? 'reconcile' : (state === 'failed' ? 'preview' : 'apply'))),
				failure: (over && over.failure !== undefined) ? over.failure : (state === 'old_running' ? {code: 'LOAD_NOT_COMPLETED', path: 'loading'} : null)
			};
			var meta = {
				evidenceSource: 'sample',
				createdAtEpoch: t0 + saved,
				object: (extraMeta && extraMeta.object) || 'DNS 方案 / 维护配置',
				initiatedBy: (extraMeta && extraMeta.initiatedBy) || '手动保存（模拟样例）',
				baseline: (extraMeta && extraMeta.baseline) || ('保存版 ' + (saved - 1) + ' / 已加载版 ' + (loaded === null ? '未知' : loaded)),
				expectedActions: (extraMeta && extraMeta.expectedActions) || ['写入目标字段', '回读保存结果'],
				actualActions: (extraMeta && extraMeta.actualActions) || (state === 'loaded' ? ['写入保存配置', '加载并回读验证'] : ['写入保存配置', '未完成运行加载']),
				durationMs: (extraMeta && extraMeta.durationMs) || 1840,
				stepLog: (extraMeta && extraMeta.stepLog) || [{stage: 'intent', outcome: 'ok'}, {stage: state, outcome: state === 'loaded' ? 'ok' : 'failed'}]
			};
			return {receipt: receipt, meta: mergeObjects(meta, extraMeta || {})};
		}

		return {
			history: [
				sampleRec('U-SAMPLE-UNKNOWN', 'unknown', 16, null, {object: '插件规则登记 / 文件已写入', initiatedBy: 'WS 中断后重连查单（样例）', reason: '文件已更新而版本登记结果未明'}, {components: {files: 'verified', registration: 'unknown'}, rollback: 'unavailable'}),
				sampleRec('U-SAMPLE-PROTECTED', 'protected', 15, null, {object: 'DNS UDP/TCP 验证（样例）', initiatedBy: '手动应用（样例）', reason: '运行证明丢失，保护已激活'}, {components: {dns: 'unknown'}, rollback: 'failed'}),
				sampleRec('U-SAMPLE-OLD', 'old_running', 14, 13, {object: 'DNS 方案仅加载（样例）', initiatedBy: '自动任务（样例）'}, {components: {dns: 'pending'}}),
				sampleRec('U-SAMPLE-SAVED', 'saved_only', 13, 12, {object: 'DNS 方案保存（样例）', initiatedBy: '仅保存（样例）', actualActions: ['写入保存配置（1 个键）']}, {components: {dns: 'pending'}})
			],
			kv: {
				ss_basic_rule_update: '1', ss_basic_rule_update_time: '4',
				ss_basic_gfwlist_update: '1', ss_basic_chnroute_update: '1', ss_basic_chnlist_update: '0',
				ss_basic_version_local: '3.6.10', fss_data_schema: '2', ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '0',
				ss_acl_ip_1: '192.0.2.10'
			},
			resources: {
				plugin: {localVersion: '3.6.10', localDigest: dPluginOld, availableVersion: '4.0.0-beta', availableDigest: dPluginNew, downloadedVersion: null, loadedVersion: '3.6.10', loadedDigest: dPluginOld, source: '软件中心（模拟来源）', changelog: '变更记录：维护中心任务反馈与恢复草稿预览', arch: 'hnd', compatibility: '当前模拟架构 hnd，候选架构 hnd；升级前仍需核对完整包清单', interruptRisk: '插件更新会交接通信进程并重启服务，期间 WS 可能断开'},
				xray: {localVersion: '25.1.1', localDigest: dCoreOld, availableVersion: '25.3.6', availableDigest: dCoreNew, downloadedVersion: null, loadedVersion: '25.1.1', loadedDigest: dCoreOld, source: 'Xray 官方发行渠道（模拟来源）', changelog: '变更记录：核心版本独立更新预览', arch: 'arm64', compatibility: '需核对路由器 CPU 架构与二进制路径；不兼容时禁止确认', interruptRisk: '替换核心会重启 Xray，代理连接短暂中断'},
				gfwlist: {localVersion: '20261201', localDigest: dGfw, availableVersion: '20261224', availableDigest: sha256Hex('gfwlist-new'), domainCount: 5642, source: '规则仓库 gfwlist.gz（模拟）', changelog: '基础域名黑名单例行更新'},
				chnlist: {localVersion: '20261201', localDigest: dChn, availableVersion: '20261224', availableDigest: sha256Hex('chnlist-new'), domainCount: 103211, source: '规则仓库 chnlist.gz（模拟）', changelog: '大陆域名列表例行更新'},
				chnroute: {localVersion: '3.6.10', localDigest: dRouteOld, availableVersion: 'b37e84e', availableDigest: dRouteNew, downloadedVersion: null, loadedVersion: '3.6.10', loadedDigest: dRouteOld, cidrCount: 5728, ipCount: 108000000, source: '规则仓库 chnroute.txt（模拟）', changelog: '与 3.6.10 条数同为 5728，但内容摘要不同'},
				shunt: {
					localVersion: pkgType === 'lite' ? '3.6.10-lite' : '3.6.10', localDigest: sha256Hex('shunt-' + pkgType), availableVersion: '3.6.10', downloadedVersion: null,
					loadedVersion: pkgType === 'lite' ? '3.6.10-lite' : '3.6.10', source: '安装包 shunt_manifest.json.js', changelog: '无独立更新途径，随插件包更新',
					independentUpdate: false, bundled: true, updateChannel: 'bundled',
					items: [
						{id: 'ai', label: 'AI 分流素材', independentUpdate: false, bundled: true, updateChannel: 'bundled', localVersion: '包内 3.6.10', loadedVersion: '包内 3.6.10', source: 'rules_ng2/site/ai.txt', changelog: '保留用户排序与引用，不随基础规则手动更新虚增'},
						{id: 'telegram', label: 'Telegram 分流素材', independentUpdate: false, bundled: true, updateChannel: 'bundled', localVersion: '包内 3.6.10', loadedVersion: '包内 3.6.10', source: 'rules_ng2/site/telegram.txt', changelog: '随包更新'}
					]
				}
			},
			recoveryPoints: [
				{
					snapshotId: 'R-SNAP-EXPIRED', verified: true, expired: true, savedRevision: 11, createdAtEpoch: t0 - 200,
					kv: {ss_basic_dns_plan: '2', ss_basic_mode: '7'}
				},
				{
					snapshotId: 'R-SNAP-VALID', verified: true, savedRevision: 10, createdAtEpoch: t0 - 600,
					storageSchema: 2, xrayVersion: '25.1.0',
					kv: {ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_proxy_ipv6: '0', ss_basic_password: '[restricted-sample-value]'},
					nodes: [{locator: 2, identity: 'u-node-2-sample'}, {locator: 41, identity: 'u-node-41-sample'}],
					references: {system: '2', rules: ['41']},
					oldProgram: {oldBinaryRecoverable: false}
				}
			],
			currentConfig: {
				savedRevision: 12, storageSchema: 2, xrayVersion: '25.1.1',
				kv: {ss_basic_dns_plan: '2', ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_password: '[restricted-current-sample]'},
				nodes: [{locator: 2, identity: 'u-node-2-new-identity'}]
			}
		};
	}

	function domDoc(opts) {
		if (opts && opts.document) return opts.document;
		if (typeof document !== 'undefined' && document) return document;
		return null;
	}

	function clearNode(el) {
		while (el.firstChild) el.removeChild(el.firstChild);
	}

	function renderMaintenance(rootEl, model, actions, opts) {
		opts = opts || {}; actions = actions || {};
		var doc = opts.document || rootEl.ownerDocument || domDoc(opts);
		if (!doc || !rootEl) throw new Error('renderMaintenance requires document and root element');
		var idPrefix = opts.idPrefix || ('fss4-maint-m' + (++mountIdCounter));

		function el(tag, cls, text) {
			var n = doc.createElement(tag);
			if (cls) n.className = cls;
			if (text !== undefined && text !== null) n.textContent = String(text);
			return n;
		}
		function btn(label, onClick, disabled, cls) {
			var b = el('button', cls || 'fss4-maint-btn', label);
			b.type = 'button';
			b.disabled = Boolean(disabled);
			if (onClick) {
				if (typeof b.addEventListener === 'function') b.addEventListener('click', onClick, false);
				else b.onclick = onClick;
			}
			return b;
		}
		function line(parent, label, value, cls) {
			var row = el('div', cls || 'fss4-maint-line');
			var k = el('span', 'fss4-maint-k', label + '：');
			var v = el('span', 'fss4-maint-v', value === null || value === undefined || value === '' ? '未记录' : value);
			row.appendChild(k); row.appendChild(v); parent.appendChild(row);
			return row;
		}
		function card(parent, titleText, cls) {
			var c = el('section', 'fss4-maint-card ' + (cls || ''));
			c.style.border = '1px solid rgba(107,143,163,0.45)';
			c.style.borderRadius = '6px';
			c.style.padding = '10px';
			c.style.marginBottom = '10px';
			c.style.minWidth = '0';
			c.style.boxSizing = 'border-box';
			var h = el('h4', 'fss4-maint-card-title', titleText);
			h.style.margin = '0 0 8px 0';
			h.style.wordBreak = 'break-word';
			c.appendChild(h); parent.appendChild(c);
			return c;
		}
		function preBox(parent, text, cls) {
			var p = el('pre', cls || 'fss4-maint-pre', text || '');
			p.style.whiteSpace = 'pre-wrap';
			p.style.wordBreak = 'break-all';
			p.style.overflowWrap = 'anywhere';
			p.style.maxWidth = '100%';
			p.style.margin = '4px 0';
			p.style.fontSize = '12px';
			parent.appendChild(p);
			return p;
		}

		clearNode(rootEl);
		var wrap = el('div', 'fss4-maint-view fss4-maint-route-' + model.page);
		wrap.setAttribute('data-fss4-route', model.route);
		wrap.style.maxWidth = '100%';
		wrap.style.width = '100%';
		wrap.style.boxSizing = 'border-box';
		wrap.style.overflowX = 'hidden';

		var head = card(wrap, model.title, 'fss4-maint-header');
		line(head, '模式', model.modeLabel);
		line(head, '只读约束', '只读预览 · 业务写入 ' + model.businessWrites + ' · 不自动 confirm/apply/retry/重启');
		if (model.notice) line(head, '提示', model.notice, 'fss4-maint-line fss4-maint-notice');

		if (model.page === 'main') {
			var tbar = el('div', 'fss4-maint-toolbar');
			tbar.style.margin = '8px 0';
			tbar.appendChild(btn('按原任务号刷新全部记录', actions.onQueryAll, false, 'fss4-maint-btn fss4-maint-refresh'));
			tbar.appendChild(btn('清空临时预览（保留记录与草稿）', actions.onCancelAll, false, 'fss4-maint-btn fss4-maint-cancel-all'));
			wrap.appendChild(tbar);

			var bridgeState = isObj(model.bridgePanel) ? model.bridgePanel : {};
			var bp = isObj(bridgeState.probe) ? bridgeState.probe : null;
			var br = isObj(bridgeState.reconcile) ? bridgeState.reconcile : null;
			var guardNeedsReconcile = Boolean(bp && bp.ok === true && typeof bp.guardState === 'string' && bp.guardState !== 'unchanged');
			var bc = card(wrap, '4.0 受控路由桥与保护态对账（Beta 实机）', 'fss4-maint-bridge');
			line(bc, '交互约束', '仅在手动点击下方按钮时发起受控桥探测、启用本会话 DNS 事务桥或解除保护态；打开页面不自动请求，不泄露凭据。');
			if (bridgeState.busy) {
				line(bc, '操作状态', redactText(bridgeState.busyText || '执行中…', []));
			}
			if (bp) {
				if (bp.ok) {
					var revText = (bp.savedRevision === null || bp.savedRevision === undefined ? '未知' : String(bp.savedRevision)) +
						' / ' + (bp.loadedRevision === null || bp.loadedRevision === undefined ? '未知' : String(bp.loadedRevision));
					var scopeText = (Array.isArray(bp.allowedScopes) && bp.allowedScopes.length) ? bp.allowedScopes.join(', ') : '无';
					line(bc, '受控桥探测', '可用 · wsAvailable=' + (bp.wsAvailable ? 'true' : 'false') + (bp.legacyLockBusy ? ' · 旧锁占用' : ''));
					line(bc, '保存版 / 已加载版', revText);
					line(bc, '保护态 (guardState)', (bp.guardState || 'unknown') + (bp.guardState === 'unchanged' ? '（正常，无需解除）' : '（需人工核对并解除）'));
					line(bc, '允许写入范围 (allowedScopes)', redactText(scopeText, []));
				} else {
					line(bc, '受控桥探测', '探测失败：' + redactText(bp.code || 'TRANSPORT_UNAVAILABLE', []) + '（writes=0）', 'fss4-maint-line fss4-maint-bridge-error');
				}
			} else {
				line(bc, '受控桥探测', '尚未探测（点击“探测受控桥状态”手动读取，writes=0）');
			}
			if (bridgeState.dnsBridgeStatus) {
				line(bc, 'DNS 受控事务桥', redactText(bridgeState.dnsBridgeStatus, []), 'fss4-maint-line fss4-maint-bridge-dns');
			}
			if (br) {
				if (br.ok) {
					var clearedText = Array.isArray(br.clearedTasks)
						? (br.clearedTasks.length ? (br.clearedTasks.length + ' 项（' + br.clearedTasks.join(', ') + '）') : '0 项')
						: String(br.clearedTasks || 0);
					line(bc, '对账结果 (Reconcile)', '已解除保护态 · requestId=' + redactText(br.requestId || '—', []) +
						' · guardState=' + redactText(br.guardState || 'unchanged', []) +
						' · 保存版 ' + (br.savedRevision === null || br.savedRevision === undefined ? '未知' : String(br.savedRevision)) +
						' / 已加载版 ' + (br.loadedRevision === null || br.loadedRevision === undefined ? '未知' : String(br.loadedRevision)) +
						' · 归档阻塞任务 ' + redactText(clearedText, []) + ' · writes=' + String(br.writes || 0),
						'fss4-maint-line fss4-maint-reconcile-ok');
				} else {
					line(bc, '对账结果 (Reconcile)', '未解除（Fail-Closed）：' + redactText(br.code || 'TRANSPORT_UNAVAILABLE', []) +
						(br.path ? (' [' + redactText(br.path, []) + ']') : '') +
						(br.observed ? (' · ' + redactText(br.observed, [])) : '') +
						' · writes=' + String(br.writes === null || br.writes === undefined ? 0 : br.writes),
						'fss4-maint-line fss4-maint-reconcile-error');
				}
			}
			var bops = el('div', 'fss4-maint-row-actions');
			bops.style.marginTop = '6px';
			bops.appendChild(btn('探测受控桥状态', function() { actions.onProbeBridge && actions.onProbeBridge(); }, Boolean(bridgeState.busy), 'fss4-maint-btn fss4-maint-bridge-probe'));
			bops.appendChild(btn('启用本会话 DNS 受控事务桥', function() { actions.onEnableRealDnsBridge && actions.onEnableRealDnsBridge(); }, Boolean(bridgeState.busy), 'fss4-maint-btn fss4-maint-bridge-enable-dns'));
			bops.appendChild(btn('核对并解除保护态 (Reconcile)', function() { actions.onReconcileBridge && actions.onReconcileBridge(); }, Boolean(bridgeState.busy) || !guardNeedsReconcile, 'fss4-maint-btn fss4-maint-bridge-reconcile'));
			bc.appendChild(bops);

			if (!model.taskList.length) {
				var empty = card(wrap, '暂无维护任务记录');
				empty.appendChild(el('div', '', '当前没有可展示的原号查单回执或历史记录；查询不会自动触发执行。'));
			}
			model.taskList.forEach(function(t) {
				var c = card(wrap, '[' + t.badge + '] ' + t.object + ' · ' + t.requestId, 'fss4-maint-task fss4-maint-state-' + t.state);
				c.setAttribute('data-request-id', t.requestId);
				line(c, '时间 / 耗时', t.time + ' / ' + t.durationText);
				line(c, '任务 / 发起方式', t.object + ' / ' + t.initiatedBy);
				line(c, '基线', t.baseline);
				line(c, '预计动作', t.expectedActionsText);
				line(c, '实际动作', t.actualActionsText);
				line(c, '结果', t.resultText + '（' + t.versionsText + '）');
				line(c, '版本分层', t.versionLayersText);
				line(c, '原因', t.reason);
				line(c, '组件', t.componentsText || '未列出');
				line(c, '保护 / 补偿', t.protection.label + ' / ' + t.compensation.label);
				if (t.queryError) line(c, '最近查单状态（不覆盖上方回执）', t.queryError.message + ' [' + t.queryError.code + ']', 'fss4-maint-line fss4-maint-query-error');
				var ops = el('div', 'fss4-maint-row-actions');
				ops.style.marginTop = '6px';
				ops.appendChild(btn('详情 / 脱敏日志', function() { actions.onSelect && actions.onSelect(t.requestId); }, false));
				ops.appendChild(btn('按原任务号查单', function() { actions.onQuery && actions.onQuery(t.requestId); }, false, 'fss4-maint-btn fss4-maint-query'));
				if (t.reconcileEntry.visible) ops.appendChild(btn('人工对账入口', function() { actions.onReconcile && actions.onReconcile(t.requestId); }, false, 'fss4-maint-btn fss4-maint-reconcile'));
				c.appendChild(ops);
			});

			if (model.selectedTask) {
				var st = model.selectedTask;
				var dc = card(wrap, '任务详情（脱敏）：' + st.requestId + ' · ' + st.title, 'fss4-maint-detail');
				line(dc, '回执来源', st.evidenceSource + ' / nextAction=' + st.nextAction + ' / autoRetry=false / autoApply=false');
				if (st.queryError) line(dc, '最近查单提示（非回执失败）', st.queryError.message + '；下方日志仍为该可信回执原记录。', 'fss4-maint-line fss4-maint-query-error');
				line(dc, '人工对账', st.reconcileEntry.visible ? st.reconcileEntry.label + '（仅人工处理入口，不自动执行）' : '当前回执状态未要求人工对账');
				preBox(dc, st.stepLog.map(function(s) { return '#' + s.seq + ' [' + s.status + '] ' + s.step + ' ' + s.message; }).join('\n') || '（无 stepLog）', 'fss4-maint-pre fss4-maint-steplog');
				preBox(dc, st.logText || '（无附加日志）', 'fss4-maint-pre fss4-maint-log');
				dc.appendChild(btn('关闭详情', actions.onCloseTask, false));
			}

			var rc = card(wrap, '恢复点与回退草稿（交由 #104 scope）', 'fss4-maint-recovery');
			line(rc, '恢复范围说明', '仅创建会话内恢复草稿；不覆写当前保存版本，不直接执行备份恢复，不承诺二进制回退。');
			if (!model.recovery.available) {
				line(rc, '无可用恢复点原因', model.recovery.reason, 'fss4-maint-line fss4-maint-no-recovery');
			} else {
				if (model.recovery.fallbackNotice) line(rc, '快照筛选', model.recovery.fallbackNotice);
				model.recovery.points.forEach(function(p) {
					var row = el('div', 'fss4-maint-recovery-point');
					row.setAttribute('data-snapshot-id', p.snapshotId);
					line(row, p.usable ? '可用恢复点' : '不可用恢复点', p.snapshotId + ' · 保存版 ' + (p.savedRevision === null ? '未知' : p.savedRevision) + ' · 摘要 ' + (p.digestShort || '—') + ' · ' + p.createdAtText + ' · ' + (p.usable ? p.verifiedLabel : p.unusableReason));
					if (p.usable) row.appendChild(btn('恢复到草稿（先预览）', function() { actions.onRecoveryPreview && actions.onRecoveryPreview(p.snapshotId); }, false, 'fss4-maint-btn fss4-maint-restore-preview'));
					rc.appendChild(row);
				});
			}

			if (model.recoveryPreview && model.recoveryPreview.ok) {
				var rp = model.recoveryPreview;
				var pc = card(wrap, '恢复草稿预览（未确认前不改动任何配置）：' + rp.snapshotId, 'fss4-maint-recovery-preview');
				line(pc, '配置变化项数', String(rp.changeCount) + '；未提交路由草稿保持原处：' + (rp.routeDraftKept ? '是' : '否'));
				line(pc, 'Schema / 双栈 / 设备范围', 'schema ' + rp.comparison.currentSchema + '→' + rp.comparison.snapshotSchema + '；IPv6 ' + rp.comparison.dualStack.current + '→' + rp.comparison.dualStack.restore + '；设备规则 ' + rp.comparison.deviceScope.currentRules + '→' + rp.comparison.deviceScope.snapshotRules);
				rp.changes.forEach(function(ch) {
					line(pc, ch.field, ch.before + ' → ' + ch.after, 'fss4-maint-line fss4-maint-change');
				});
				if (rp.conflicts.length) {
					rp.conflicts.forEach(function(cf) {
						line(pc, '身份/缺失冲突 (' + cf.type + ')', cf.nodeId + '：' + cf.message, 'fss4-maint-line fss4-maint-conflict');
					});
				} else {
					line(pc, '节点身份冲突', '未检出缺失节点或身份冲突');
				}
				line(pc, '二进制与不可逆提示', rp.binaryNotice);
				rp.irreversibleItems.forEach(function(it) {
					line(pc, '不可逆二进制项', it.label + '：' + it.detail, 'fss4-maint-line fss4-maint-irreversible');
				});
				var popts = el('div', 'fss4-maint-row-actions');
				popts.style.marginTop = '8px';
				popts.appendChild(btn('确认建立恢复草稿', function() { actions.onRecoveryConfirm && actions.onRecoveryConfirm(false); }, rp.requiresIrreversibleConfirmation, 'fss4-maint-btn fss4-maint-restore-confirm'));
				if (rp.requiresIrreversibleConfirmation) {
					popts.appendChild(btn('独立确认不可逆二进制项并建立草稿', function() { actions.onRecoveryConfirm && actions.onRecoveryConfirm(true); }, false, 'fss4-maint-btn fss4-maint-restore-confirm-irreversible'));
				}
				popts.appendChild(btn('取消恢复预览', actions.onRecoveryCancel, false, 'fss4-maint-btn fss4-maint-restore-cancel'));
				pc.appendChild(popts);
			}

			if (model.recoveryDraft) {
				var rd = card(wrap, '已建立的会话内恢复草稿（未应用到运行环境）', 'fss4-maint-recovery-draft');
				line(rd, '来源恢复点', model.recoveryDraft.snapshotId + ' / 配置摘要 ' + model.recoveryDraft.configDigest);
				line(rd, '当前保存版未被覆写', model.recoveryDraft.currentUnchanged ? '是（businessWrites=' + model.recoveryDraft.businessWrites + '）' : '否');
				line(rd, '#104 交接状态', model.recoveryDraft.handoff.scope + ' / ' + model.recoveryDraft.handoff.status + ' / executed=' + model.recoveryDraft.handoff.executed);
				rd.appendChild(btn('放弃会话恢复草稿', actions.onRecoveryDiscard, false));
			}
		} else {
			var check = model.updatePreflight;
			var pre = card(wrap, '安装前只读核验', 'fss4-maint-preflight');
			if (!check) {
				line(pre, '核验状态', '尚未接入设备读取，未核验。');
			} else {
				var snap = check.snapshot;
				line(pre, '任务 / 范围', (snap.requestId || '未知') + ' / ' + (snap.scope || '未知'));
				line(pre, '版本', (snap.currentVersion || '未知') + ' → ' + (snap.targetVersion || '未知'));
				line(pre, '原服务进程', snap.serviceRunning === null ? '未知' : (snap.serviceRunning ? '运行' : '已停'));
				var progress = model.updateProgress;
				if (progress) {
					line(pre, '任务阶段', progress.message);
					var labels = {files:'程序文件', registration:'软件中心登记', version:'插件版本', comm:'管理通信', service:'服务状态'};
					Object.keys(labels).forEach(function(k) { line(pre, labels[k], progress.components[k] || '待核对'); });
					pre.appendChild(btn('查询原安装任务', function() { actions.onQuery(progress.requestId); }, false));
				}
				line(pre, '原启停', snap.enabled === null ? '未知' : (snap.enabled ? '启用' : '停用'));
				['/jffs', '/data', '/tmp'].forEach(function(path) {
					var v = snap.volumes[path];
					line(pre, path + ' 峰值 / 回退预留 / 可用（字节）', v.available ?
						[v.peakBytes, v.rollbackBytes, v.freeBytes === null ? '未知' : v.freeBytes].join(' / ') : '不可用');
				});
				line(pre, '核验结果', check.ok ? '只读证据一致，安装状态以原任务回读为准。' : '暂停，修复后重查 · ' + check.errors.join(' / '));
			}
			var rSec = card(wrap, '资源版本与内容摘要（本地 / 可更新 / 已下载 / 已加载）', 'fss4-maint-resources');
			rSec.appendChild(btn('按本地内容摘要刷新预览（不联网）', actions.onRefreshResources, false, 'fss4-maint-btn fss4-maint-resource-refresh'));
			if (model.resourceChanges && model.resourceChanges.length) {
				model.resourceChanges.forEach(function(ch) {
					line(rSec, '刷新识别变化：' + ch.label, '版本 ' + (ch.versionBefore || '未知') + ' → ' + (ch.versionAfter || '未知') + '；条数 ' + ch.countBefore + ' → ' + ch.countAfter + '；' + (ch.sameCountDifferentDigest ? '条数未变但摘要不同' : '摘要变化'), 'fss4-maint-line fss4-maint-resource-change');
				});
			}

			var grid = el('div', 'fss4-maint-resource-grid');
			grid.style.display = 'grid';
			grid.style.gridTemplateColumns = 'repeat(auto-fit, minmax(240px, 1fr))';
			grid.style.gap = '8px';
			wrap.appendChild(grid);
			model.resources.rows.forEach(function(r) {
				if (r.key.indexOf('shunt:') === 0) return;
				var rcCard = card(grid, r.label + ' · ' + r.updateLabel + ' · ' + r.statusText, 'fss4-maint-resource');
				rcCard.setAttribute('data-resource-key', r.key);
				line(rcCard, '本地版本 / 摘要', r.layers.local.versionText + ' / ' + r.layers.local.digestShort);
				line(rcCard, '可更新版本 / 摘要', r.layers.available.versionText + ' / ' + r.layers.available.digestShort);
				line(rcCard, '已下载版本 / 摘要', r.layers.downloaded.versionText + ' / ' + r.layers.downloaded.digestShort);
				line(rcCard, '已加载版本 / 摘要', r.layers.loaded.versionText + ' / ' + r.layers.loaded.digestShort);
				line(rcCard, '文件版 / 运行版', r.fileRunningText);
				if (r.countPrimary !== null && r.countLabel) line(rcCard, r.countLabel, String(r.countPrimary) + (r.countSecondary !== null ? (' / IP 数 ' + r.countSecondary) : ''));
				if (r.contentChanged) line(rcCard, '内容变化', r.changeNote || '内容摘要已变化', 'fss4-maint-line fss4-maint-content-changed');
				if (r.source) line(rcCard, '来源', r.source);
				if (r.changelog) line(rcCard, '变更记录', r.changelog);
				if (r.compatibility) line(rcCard, '兼容性提示', r.compatibility);
				if (r.interruptRisk) line(rcCard, '中断风险', r.interruptRisk);
				var rops = el('div', 'fss4-maint-row-actions');
				rops.style.marginTop = '6px';
				if (r.updateEntry.visible) {
					if (r.key === 'plugin') rops.appendChild(btn('插件更新（独立意图预览）', function() { actions.onIntent && actions.onIntent('plugin_update'); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-intent-plugin'));
					else if (r.key === 'xray') rops.appendChild(btn('Xray 更新（独立意图预览）', function() { actions.onIntent && actions.onIntent('core_update'); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-intent-core'));
					else if (r.category === 'rule') rops.appendChild(btn('更新 ' + r.label + '（仅所选资源预览）', function() { actions.onManualResource && actions.onManualResource(r.key); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-intent-rule'));
					else if (r.independentUpdate) rops.appendChild(btn('更新 ' + r.label + '（意图预览）', function() { actions.onManualResource && actions.onManualResource(r.key); }, Boolean(model.activeIntent)));
				} else {
					rops.appendChild(el('span', 'fss4-maint-package-only', '随包更新（无独立更新途径）'));
				}
				if (r.retryEntry.visible) rops.appendChild(btn(r.retryEntry.label, function() { actions.onRetry && actions.onRetry(r.key); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-retry-preview'));
				rcCard.appendChild(rops);
			});

			var shuntSub = model.resources.rows.filter(function(r) { return r.key.indexOf('shunt:') === 0; });
			if (shuntSub.length) {
				var sc = card(wrap, '分流素材安装清单与可更新范围（保留用户顺序）');
				shuntSub.forEach(function(sr) {
					line(sc, sr.label, sr.layersText + ' / ' + sr.updateLabel + ' / 来源：' + (sr.source || '安装清单') + ' / 顺序保留');
				});
			}

			var sk = card(wrap, '基础规则定时更新计划（独立意图，不夹带其他页草稿）', 'fss4-maint-schedule');
			var enLabel = el('label', 'fss4-maint-sched-label');
			var en = el('input', 'fss4-maint-sched-enabled');
			en.type = 'checkbox';
			en.checked = model.schedule.enabled;
			en.setAttribute('id', idPrefix + '-sched-enabled');
			en.setAttribute('data-fss4-maint-field', 'ss_basic_rule_update');
			en.setAttribute('data-sched-field', 'ss_basic_rule_update');
			if (typeof en.addEventListener === 'function') en.addEventListener('change', function() { actions.onScheduleChange && actions.onScheduleChange({enabled: Boolean(en.checked)}); }, false);
			else en.onchange = function() { actions.onScheduleChange && actions.onScheduleChange({enabled: Boolean(en.checked)}); };
			enLabel.appendChild(en);
			enLabel.appendChild(el('span', '', ' 开启规则定时更新任务（ss_basic_rule_update）'));
			sk.appendChild(enLabel);

			var planWrap = el('div', 'fss4-maint-sched-plan');
			planWrap.style.display = model.schedule.enabled ? '' : 'none';
			planWrap.setAttribute('data-controls-visible', model.schedule.enabled ? '1' : '0');
			if (model.schedule.hourVisible) {
				var hourLabel = el('label', 'fss4-maint-hour-label');
				hourLabel.appendChild(el('span', '', '更新时刻（0–23 时）：'));
				var sel = el('select', 'fss4-maint-hour-select');
				sel.setAttribute('id', idPrefix + '-sched-hour');
				sel.setAttribute('data-fss4-maint-field', 'ss_basic_rule_update_time');
				for (var hh = 0; hh < 24; hh++) {
					var op = el('option', '', (hh < 10 ? '0' : '') + hh + ':00 时');
					op.value = String(hh);
					sel.appendChild(op);
				}
				sel.value = String(model.schedule.hour);
				sel.disabled = !model.schedule.enabled;
				if (typeof sel.addEventListener === 'function') sel.addEventListener('change', function() { actions.onScheduleChange && actions.onScheduleChange({hour: sel.value}); }, false);
				else sel.onchange = function() { actions.onScheduleChange && actions.onScheduleChange({hour: sel.value}); };
				hourLabel.appendChild(sel);
				planWrap.appendChild(hourLabel);
			}
			if (model.schedule.choicesVisible) {
				var choices = el('div', 'fss4-maint-rule-choices');
				RULE_KEYS.forEach(function(rk) {
					var fkey = 'ss_basic_' + rk + '_update';
					if (includes(model.schedule.hiddenFields, fkey)) return;
					var cl = el('label', 'fss4-maint-rule-choice');
					var cb = el('input', '');
					cb.type = 'checkbox';
					cb.checked = includes(model.schedule.selected, rk);
					cb.setAttribute('data-fss4-maint-field', fkey);
					cb.setAttribute('data-sched-field', fkey);
					(function(k2, box) {
						var handler = function() {
							var nextSel = model.schedule.selected.slice(), idx = nextSel.indexOf(k2);
							if (box.checked && idx === -1) nextSel.push(k2);
							if (!box.checked && idx !== -1) nextSel.splice(idx, 1);
							actions.onScheduleChange && actions.onScheduleChange({selected: nextSel});
						};
						if (typeof box.addEventListener === 'function') box.addEventListener('change', handler, false);
						else box.onchange = handler;
					})(rk, cb);
					cl.appendChild(cb);
					cl.appendChild(el('span', '', ' ' + (rk === 'gfwlist' ? 'gfwlist' : (rk === 'chnroute' ? 'chnroute' : 'chnlist'))));
					choices.appendChild(cl);
				});
				planWrap.appendChild(choices);
			}
			sk.appendChild(planWrap);
			line(sk, '当前计划值（含隐藏字段保留数据）', JSON.stringify(model.schedule.values));
			var sops = el('div', 'fss4-maint-row-actions');
			sops.style.marginTop = '8px';
			sops.appendChild(btn('保存规则更新计划（独立预览）', function() { actions.onIntent && actions.onIntent('save_plan'); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-intent-save-plan'));
			sops.appendChild(btn('手动更新所选规则（独立预览）', function() { actions.onIntent && actions.onIntent('manual_rules'); }, Boolean(model.activeIntent), 'fss4-maint-btn fss4-maint-intent-manual-rules'));
			sk.appendChild(sops);

			if (model.activeIntent) {
				var ai = model.activeIntent;
				var ic = card(wrap, '独立任务意图预览（互斥，未注册生产写通道）：' + (ai.kind || '') + ' [' + (ai.scopeLabel || '') + ']', 'fss4-maint-intent-preview');
				ic.setAttribute('data-intent-kind', ai.kind || '');
				if (ai.kind === 'retry_failed_steps') {
					line(ic, '保留的失败/待验证步骤', (ai.steps || []).join('、') || '无');
					line(ic, '重新下载范围', '0 项（不触发整批下载，downloads=' + (ai.downloads || []).length + '）', 'fss4-maint-line fss4-maint-retry-downloads');
					line(ic, '预计重启行为', ai.restartBehavior || (ai.restart && ai.restart.label));
				} else {
					if (ai.changes.length) ai.changes.forEach(function(ch) { line(ic, '将改变项 ' + ch.field, String(ch.before) + ' → ' + String(ch.after)); });
					else line(ic, '将改变项', '当前字段值与目标计划一致（无字段差异）');
					line(ic, '预计下载范围', ai.downloads.length ? ai.downloads.join('、') : '无（0 项下载）');
					line(ic, '预计重启行为', ai.restart ? ai.restart.label : ai.restartBehavior);
					line(ic, '实际重启 / 执行', '未执行（actual=null，executable=false）');
					line(ic, '兼容性判定', ai.compatibility && ai.compatibility.compatible ? '模拟架构/兼容性检查通过' : ('未通过：' + ((ai.blockers || []).join('；') || '存在阻断项')), ai.allowed ? 'fss4-maint-line' : 'fss4-maint-line fss4-maint-blocked');
					if (ai.interruptionRisk) line(ic, '中断风险', ai.interruptionRisk);
				}
				(ai.preserved || ai.untouched || []).forEach(function(p) { line(ic, '将保留项', p); });
				line(ic, '未提交草稿', 'routeDraftIncluded=' + (ai.routeDraftIncluded ? 'true' : 'false') + '，草稿保留；后续正式执行须走 #107 预览与原任务号确认');
				ic.appendChild(btn('取消意图预览（不写入任何配置）', actions.onCancelIntent, false, 'fss4-maint-btn fss4-maint-intent-cancel'));
			}
		}

		rootEl.appendChild(wrap);
		return rootEl;
	}

	function normalizeRoute(route) {
		var r = String(route || '').replace(/^#/, '');
		return r === 'update' ? 'update' : 'main';
	}

	function mountMaintenance(target, opts) {
		opts = opts || {};
		var doc = domDoc(opts);
		if (!doc) throw new Error('mountMaintenance requires a document');
		var elTarget = target;
		if (typeof target === 'string') {
			var id = target;
			if (target === 'main' || target === '#main') id = 'fss4-maint-main';
			else if (target === 'update' || target === '#update') id = 'fss4-maint-update';
			elTarget = doc.getElementById(id);
		}
		if (!elTarget) throw new Error('mountMaintenance target element not found');

		var center = opts.center || createMaintenanceCenter(opts.centerOptions || opts);
		var routeAttr = elTarget.getAttribute ? (elTarget.getAttribute('data-fss4-maint-route') || elTarget.getAttribute('data-fss4-hash')) : '';
		var route = normalizeRoute(opts.route || (typeof target === 'string' ? target : routeAttr));
		var idPrefix = opts.idPrefix || ('fss4-maint-m' + (++mountIdCounter));
		var resourceChanges = [], handle;
		var bridgePanel = {probe: null, reconcile: null, dnsBridgeStatus: '', busy: false, busyText: ''};

		function pickTransportApi() {
			if (isObj(opts.transport)) return opts.transport;
			return (root && isObj(root.Fss4Transport)) ? root.Fss4Transport : null;
		}
		function pickEnableRealDnsBridgeFn() {
			if (typeof opts.enableRealDnsBridge === 'function') return opts.enableRealDnsBridge;
			return (root && typeof root.fss4_draft_enable_real_dns_bridge === 'function') ? root.fss4_draft_enable_real_dns_bridge : null;
		}
		function redactBridgeProbe(res) {
			if (!isObj(res) || res.ok !== true) {
				return {
					ok: false,
					code: (isObj(res) && typeof res.code === 'string' && res.code) ? redactText(res.code, []) : 'TRANSPORT_UNAVAILABLE',
					savedRevision: null,
					loadedRevision: null,
					guardState: 'unknown',
					wsAvailable: false,
					legacyLockBusy: false,
					allowedScopes: []
				};
			}
			return {
				ok: true,
				code: null,
				savedRevision: isUint(res.savedRevision) ? res.savedRevision : null,
				loadedRevision: isUint(res.loadedRevision) ? res.loadedRevision : null,
				guardState: typeof res.guardState === 'string' ? redactText(res.guardState, []) : 'unknown',
				wsAvailable: res.wsAvailable === true,
				legacyLockBusy: res.legacyLockBusy === true,
				allowedScopes: Array.isArray(res.allowedScopes) ? res.allowedScopes.map(function(s) { return redactText(s, []); }) : []
			};
		}
		function redactReconcileResult(res) {
			if (!isObj(res) || res.ok !== true) {
				return {
					ok: false,
					code: (isObj(res) && typeof res.code === 'string' && res.code) ? redactText(res.code, []) : 'TRANSPORT_UNAVAILABLE',
					path: (isObj(res) && typeof res.path === 'string') ? redactText(res.path, []) : null,
					observed: (isObj(res) && typeof res.observed === 'string') ? redactText(res.observed, []) : null,
					writes: (isObj(res) && (res.writes === null || isUint(res.writes))) ? res.writes : 0
				};
			}
			var cleared = Array.isArray(res.clearedTasks) ? res.clearedTasks.filter(isSafeId) : (isUint(res.clearedTasks) ? res.clearedTasks : []);
			return {
				ok: true,
				requestId: isSafeId(res.requestId) ? res.requestId : null,
				reconciled: res.reconciled === true,
				guardState: typeof res.guardState === 'string' ? redactText(res.guardState, []) : 'unchanged',
				savedRevision: isUint(res.savedRevision) ? res.savedRevision : null,
				loadedRevision: isUint(res.loadedRevision) ? res.loadedRevision : null,
				runEpoch: isUint(res.runEpoch) ? res.runEpoch : null,
				dnsPlan: (res.dnsPlan === '1' || res.dnsPlan === '2') ? res.dnsPlan : null,
				serviceEnabled: res.serviceEnabled === true,
				clearedTasks: cleared,
				writes: isUint(res.writes) ? res.writes : 0
			};
		}

		function render() {
			var model = center.getViewModel(route);
			model.resourceChanges = resourceChanges;
			model.bridgePanel = deepClone(bridgePanel);
			return renderMaintenance(elTarget, model, actions, {document: doc, idPrefix: idPrefix});
		}
		var actions = {
			onQuery: function(rid) { return center.queryTask(rid).then(function() { render(); }); },
			onQueryAll: function() { return center.reconnect().then(function() { render(); }); },
			onSelect: function(rid) { center.selectTask(rid); render(); },
			onCloseTask: function() { center.selectTask(null); render(); },
			onProbeBridge: function() {
				var api = pickTransportApi();
				if (!api || typeof api.probeRouterTransport !== 'function') {
					bridgePanel.probe = redactBridgeProbe({ok: false, code: 'TRANSPORT_UNAVAILABLE'});
					render();
					return Promise.resolve(deepClone(bridgePanel.probe));
				}
				bridgePanel.busy = true;
				bridgePanel.busyText = '正在探测受控路由桥状态…';
				render();
				return Promise.resolve().then(function() {
					return api.probeRouterTransport(opts.transportOpts || {});
				}).then(function(res) {
					bridgePanel.probe = redactBridgeProbe(res);
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return deepClone(bridgePanel.probe);
				}, function() {
					bridgePanel.probe = redactBridgeProbe({ok: false, code: 'TRANSPORT_UNAVAILABLE'});
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return deepClone(bridgePanel.probe);
				});
			},
			onEnableRealDnsBridge: function() {
				var fn = pickEnableRealDnsBridgeFn();
				if (!fn) {
					bridgePanel.dnsBridgeStatus = '当前页面未加载 DNS 受控事务桥入口（fss4_draft_enable_real_dns_bridge），未执行。';
					render();
					return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', writes: 0});
				}
				bridgePanel.busy = true;
				bridgePanel.busyText = '正在启用本会话 DNS 受控事务桥…';
				render();
				return Promise.resolve().then(function() {
					return fn(opts.transportOpts || {});
				}).then(function(res) {
					if (isObj(res) && res.ok === true) {
						if (isObj(res.probe)) bridgePanel.probe = redactBridgeProbe(res.probe);
						bridgePanel.dnsBridgeStatus = '已在本会话启用 DNS 受控事务桥（仅作用域 dns.plan → ss_basic_dns_plan，刷新页面后恢复默认关闭）。';
					} else {
						bridgePanel.dnsBridgeStatus = '启用失败：' + redactText((isObj(res) && res.code) || 'TRANSPORT_UNAVAILABLE', []) + '（writes=0）。';
					}
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return {ok: Boolean(isObj(res) && res.ok === true), code: (isObj(res) && res.code) || null, writes: 0};
				}, function() {
					bridgePanel.dnsBridgeStatus = '启用失败：TRANSPORT_UNAVAILABLE（writes=0）。';
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return {ok: false, code: 'TRANSPORT_UNAVAILABLE', writes: 0};
				});
			},
			onReconcileBridge: function() {
				if (bridgePanel.probe && bridgePanel.probe.ok && bridgePanel.probe.guardState === 'unchanged') {
					bridgePanel.reconcile = {
						ok: true,
						requestId: null,
						reconciled: true,
						guardState: 'unchanged',
						savedRevision: bridgePanel.probe.savedRevision,
						loadedRevision: bridgePanel.probe.loadedRevision,
						runEpoch: null,
						dnsPlan: null,
						serviceEnabled: false,
						clearedTasks: [],
						writes: 0
					};
					render();
					return Promise.resolve(deepClone(bridgePanel.reconcile));
				}
				var api = pickTransportApi();
				if (!api || typeof api.reconcileGuard !== 'function') {
					bridgePanel.reconcile = redactReconcileResult({ok: false, code: 'TRANSPORT_UNAVAILABLE'});
					render();
					return Promise.resolve(deepClone(bridgePanel.reconcile));
				}
				bridgePanel.busy = true;
				bridgePanel.busyText = '正在执行实机 DNS 核对并解除保护态…';
				render();
				return Promise.resolve().then(function() {
					return api.reconcileGuard(opts.transportOpts || {});
				}).then(function(res) {
					bridgePanel.reconcile = redactReconcileResult(res);
					if (bridgePanel.reconcile.ok && bridgePanel.probe) {
						bridgePanel.probe.guardState = bridgePanel.reconcile.guardState;
						if (bridgePanel.reconcile.savedRevision !== null) bridgePanel.probe.savedRevision = bridgePanel.reconcile.savedRevision;
						bridgePanel.probe.loadedRevision = bridgePanel.reconcile.loadedRevision;
					}
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return deepClone(bridgePanel.reconcile);
				}, function() {
					bridgePanel.reconcile = redactReconcileResult({ok: false, code: 'TRANSPORT_UNAVAILABLE'});
					bridgePanel.busy = false;
					bridgePanel.busyText = '';
					render();
					return deepClone(bridgePanel.reconcile);
				});
			},
			onReconcile: function(rid) {
				center.selectTask(rid);
				center.setNotice('人工对账入口：请核对组件回执、保护状态与 #104/#126 证据；本页只提供人工查看与原号查单，不自动解除保护、重试安装或重启服务。');
				render();
			},
			onCancelAll: function() { center.cancelAll(); render(); },
			onIntent: function(kind) {
				if (kind === 'save_plan') center.previewIntent(kind, center.getScheduleDraft());
				else if (kind === 'manual_rules') center.previewIntent(kind, {selected: center.getScheduleDraft().selected});
				else center.previewIntent(kind, {});
				render();
			},
			onManualResource: function(key) {
				if (key === 'plugin') center.previewIntent('plugin_update', {});
				else if (key === 'xray') center.previewIntent('core_update', {});
				else center.previewIntent('manual_rules', {selected: [key]});
				render();
			},
			onRetry: function(key) {
				var rows = center.getResources().rows;
				for (var i = 0; i < rows.length; i++) if (rows[i].key === key) { center.previewRetry(rows[i].retryEntry); break; }
				render();
			},
			onCancelIntent: function() { center.cancelIntent(); render(); },
			onScheduleChange: function(patch) { center.setScheduleDraft(patch); render(); },
			onRefreshResources: function() {
				if (typeof opts.onRefreshResources === 'function') {
					var incoming = opts.onRefreshResources(center);
					if (incoming) { var r = center.refreshResources(incoming); resourceChanges = r.changes || []; }
				} else {
					center.setNotice('未配置外部资源快照来源：仅支持纯本地内容摘要比较，未发起下载或刷新请求。');
				}
				render();
			},
			onRecoveryPreview: function(id) { center.previewRecoveryDraft(id); render(); },
			onRecoveryConfirm: function(irrev) {
				center.confirmRecoveryDraft({confirmed: true, confirmIrreversible: irrev === true});
				render();
			},
			onRecoveryCancel: function() { center.cancelRecoveryPreview(); render(); },
			onRecoveryDiscard: function() { center.discardRecoveryDraft(); render(); }
		};

		handle = {
			center: center,
			route: route,
			element: elTarget,
			actions: actions,
			render: render,
			show: function() { elTarget.style.display = 'block'; render(); return handle; },
			hide: function() { elTarget.style.display = 'none'; return handle; },
			unmount: function() { center.cancelAll(); clearNode(elTarget); elTarget.style.display = 'none'; return true; }
		};
		return handle;
	}

	function mountMaintenanceRoutes(opts) {
		opts = opts || {};
		var doc = domDoc(opts);
		if (!doc) throw new Error('mountMaintenanceRoutes requires a document');
		var sharedCenter = opts.center || createMaintenanceCenter(opts.centerOptions || opts);
		var mainTarget = opts.mainElement || doc.getElementById(opts.mainElementId || 'fss4-maint-main');
		var updateTarget = opts.updateElement || doc.getElementById(opts.updateElementId || 'fss4-maint-update');
		var mainHandle = mainTarget ? mountMaintenance(mainTarget, {document: doc, center: sharedCenter, route: 'main'}) : null;
		var updateHandle = updateTarget ? mountMaintenance(updateTarget, {document: doc, center: sharedCenter, route: 'update'}) : null;
		var active = null;

		return {
			main: mainHandle,
			update: updateHandle,
			center: sharedCenter,
			currentRoute: function() { return active; },
			show: function(route) {
				var r = normalizeRoute(route);
				var targetH = r === 'main' ? mainHandle : updateHandle;
				var otherH = r === 'main' ? updateHandle : mainHandle;
				if (otherH) otherH.hide();
				if (targetH) { targetH.show(); active = r; }
				return targetH;
			},
			mountOnly: function(route) {
				var r = normalizeRoute(route);
				var targetH = r === 'main' ? mainHandle : updateHandle;
				if (targetH) { targetH.render(); targetH.element.style.display = 'block'; }
				return targetH;
			}
		};
	}

	return {
		VERSION: '1.0.0-pr1',
		RESOURCE_DEFS: deepClone(RESOURCE_DEFS),
		RULE_KEYS: deepClone(RULE_KEYS),
		SCHEDULE_FIELDS: deepClone(SCHEDULE_FIELDS),
		INTENT_KINDS: deepClone(INTENT_KINDS),
		INTENT_META: deepClone(INTENT_META),
		sha256Hex: sha256Hex,
		canonicalJson: canonicalJson,
		compareSemver: compareSemver,
		isSensitiveKey: isSensitiveKey,
		redactText: redactText,
		sanitizeValue: sanitizeValue,
		sanitizeStepLog: sanitizeStepLog,
		collectSecretsFromKv: collectSecretsFromKv,
		getStorageSchema: getStorageSchema,
		getPkgType: getPkgType,
		extractSchedule: extractSchedule,
		analyzeRuleContent: analyzeRuleContent,
		loadShuntManifestResources: loadShuntManifestResources,
		normalizeResourceMap: normalizeResourceMap,
		buildResourceViewModel: buildResourceViewModel,
		buildResourceRow: function(key, spec) { return resourceRowView(normalizeResourceEntry(key, spec), {}, []); },
		applyResourceUpdateOutcome: applyResourceUpdateOutcome,
		applyBatchResourceUpdateOutcome: applyBatchResourceUpdateOutcome,
		buildRetryPreview: buildRetryPreview,
		receiptTaskView: receiptTaskView,
		buildTaskIntent: buildTaskIntent,
		normalizeNodeInventory: normalizeNodeInventory,
		extractPointRefs: extractPointRefs,
		buildRecoveryViewModel: buildRecoveryViewModel,
		previewRecoveryDraft: previewRecoveryDraft,
		finalizeRecoveryDraft: finalizeRecoveryDraft,
		updateProgress: updateProgress,
		inspectUpdatePreflight: inspectUpdatePreflight,
		createMaintenanceCenter: createMaintenanceCenter,
		createSampleFixtures: createSampleFixtures,
		renderMaintenance: renderMaintenance,
		mountMaintenance: mountMaintenance,
		mountMaintenanceRoutes: mountMaintenanceRoutes
	};
}));
