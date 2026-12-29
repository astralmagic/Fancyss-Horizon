/* Fancyss Horizon 4.0 single-node & batch latency testing, schedule isolation & sample validity (Issue #97).
 *
 * Pure ES5 UMD module (window.Fss4Latency / module.exports):
 * - Strictly safe DOM APIs (createElement/textContent/addEventListener only; no raw HTML string injection or inline handlers).
 * - Memory-only session state (no Web Storage persistence and no legacy write entry calls).
 * - Fail-closed runner startup ownership verification (#97 / a4ac5ff), 7-dimension sample identity & #109/#83 parity.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var draftsMod = null;
		try { draftsMod = require('./fss4-drafts.js'); } catch (e1) {}
		module.exports = factory(root, draftsMod);
	} else {
		root.Fss4Latency = factory(root, root.Fss4Drafts || null);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Drafts) {
	'use strict';

	var MANUAL_TTL_SEC = 900;
	var VALID_PERIOD_MINUTES = [15, 20, 30, 60];
	var VALID_PERIOD_SECONDS = [900, 1200, 1800, 3600];
	var VALID_WEB_TIME_MINUTES = [0, 15, 20, 30, 60];
	var VALID_METHODS = ['webtest', 'http204', 'single', 'batch', 'service_probe'];
	var NODE_LATENCY_METHODS = ['webtest', 'http204', 'single', 'batch'];
	var VALID_FAMILIES = ['4', '6'];
	var UNTRUSTED_SOURCES = ['log', 'http_log', 'webtest_backup', 'webtest_bakcup', 'webtest_bakcup.txt', 'history_log'];

	var SETTINGS_KEYS = [
		'ss_basic_latency_val',
		'ss_basic_furl',
		'ss_basic_curl',
		'ss_basic_lt_cru_opts',
		'ss_basic_lt_cru_time',
		'ss_basic_lt_web_time'
	];

	var SETTINGS_DEFAULTS = {
		ss_basic_latency_val: '2',
		ss_basic_furl: 'http://www.google.com/generate_204',
		ss_basic_curl: 'http://www.baidu.com',
		ss_basic_lt_cru_opts: '0',
		ss_basic_lt_cru_time: '30',
		ss_basic_lt_web_time: '30'
	};

	var FURL_OPTIONS = [
		'http://www.google.com/generate_204',
		'http://www.gstatic.com/generate_204',
		'http://developer.google.cn/generate_204',
		'http://connectivitycheck.gstatic.com/generate_204',
		'http://edge.microsoft.com/captiveportal/generate_204',
		'http://cp.cloudflare.com',
		'http://captive.apple.com',
		'http://www.google.com',
		'http://www.google.com.hk',
		'http://www.google.com.tw'
	];

	var CURL_OPTIONS = [
		'http://www.baidu.com',
		'http://www.sina.com',
		'http://www.weibo.com',
		'http://www.163.com',
		'http://connect.rom.miui.com/generate_204',
		'http://connectivitycheck.platform.hicloud.com/generate_204',
		'http://wifi.vivo.com.cn/generate_204',
		'http://www.apple.com/library/test/success.html',
		'http://www.msftconnecttest.com/connecttest.txt'
	];

	var CRU_OPTS_OPTIONS = [
		['0', '关闭定时测试'],
		['1', '定时测试web延迟']
	];

	var CRU_TIME_OPTIONS = [
		['15', '每隔15分钟'],
		['20', '每隔20分钟'],
		['30', '每隔30分钟'],
		['60', '每隔60分钟']
	];

	var WEB_TIME_OPTIONS = [
		['0', '关闭自动刷新'],
		['15', '15分钟'],
		['20', '20分钟'],
		['30', '30分钟'],
		['60', '60分钟']
	];

	var PROTOCOLS = {
		'0': {name: 'Shadowsocks (SS)', slug: 'ss', fullOnly: false, shunt: true, front: true},
		'1': {name: 'ShadowsocksR (SSR)', slug: 'ssr', fullOnly: false, shunt: false, front: false},
		'3': {name: 'VMess', slug: 'vmess', fullOnly: false, shunt: true, front: true},
		'4': {name: 'VLESS', slug: 'vless', fullOnly: false, shunt: true, front: true},
		'5': {name: 'Trojan', slug: 'trojan', fullOnly: false, shunt: true, front: true},
		'6': {name: 'NaïveProxy', slug: 'naive', fullOnly: true, shunt: false, front: false},
		'7': {name: 'TUIC', slug: 'tuic', fullOnly: true, shunt: false, front: false},
		'8': {name: 'Hysteria2 (HY2)', slug: 'hy2', fullOnly: false, shunt: true, front: true},
		'9': {name: 'AnyTLS', slug: 'anytls', fullOnly: true, shunt: false, front: false},
		'10': {name: 'L3 隧道 (WG / MASQUE)', slug: 'l3', fullOnly: false, shunt: true, front: false}
	};

	var OUTCOME_STATES = [
		'untested',
		'queued',
		'testing',
		'ok',
		'timeout',
		'connect_failed',
		'stopped',
		'config_invalid',
		'runtime_config_failed',
		'process_not_ready',
		'runner_unavailable',
		'static_unsupported',
		'cancelled',
		'expired',
		'no_timestamp',
		'clock_skew'
	];

	var RUNNER_FAULT_STATES = ['config_invalid', 'runtime_config_failed', 'process_not_ready', 'runner_unavailable'];
	var NODE_FAILURE_STATES = ['timeout', 'connect_failed'];
	var TRANSIENT_STATES = ['queued', 'testing'];

	/* Aligned with fss4-maintenance.js SENSITIVE_KEY_RE covering Schema 1/2 nodes, profiles, JSONs, and credentials. */
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ssconf_basic_.*_json_\d+$|^ss_basic_.*_pass$|ss_subscribe_profile_payload|password|passwd|passphrase|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|pre[_-]?shared[_-]?key|fm_pass|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|trojan_uuid|input[_-]?handle|grant[_-]?id|credential|(?:api|private|public|auth|secret|access|client|server|session|wg|wireguard|masque|reality|tls|ss_basic_.*|ssconf_.*)[_-]?key|(^|[_.-])(pass|auth|private|privkey|psk|rss|link|links)($|[_.-]))/i;
	var KV_EXTRA_SENSITIVE_RE = /(^|[_.-])(key|pbk|sid|psk|pwd|pw)($|[_.-])/i;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|secret|token|uuid|authorization|auth|cookie|grantId|grant_id|inputHandle|input_handle|subscription|subscribe|sub_url|publickey|shortid|private_key|privkey|psk|preshared|fmpass|fm_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|api_key)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,&;\s}"']+)/gi;
	var UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
	var CRED_URL_RE = /\b((?:https?|vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|naive\+https|wg|wireguard|masque):\/\/)([^@\s/]+)@/gi;
	var QUERY_SECRET_RE = /([?&](?:token|access_token|auth|key|api_key|apikey|pass|password|passwd|secret|sig|signature|uuid|pwd|psk|fmpass|privkey|private_key)=)([^&#\s]+)/gi;

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountCounter = 0;

	function own(obj, key) {
		return obj !== null && obj !== undefined && hasOwn.call(obj, key);
	}

	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}

	function includes(arr, val) {
		return Array.isArray(arr) && arr.indexOf(val) !== -1;
	}

	function isUint(n) {
		return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991;
	}

	function isPosInt(n) {
		return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n > 0 && n <= 9007199254740991;
	}

	function trimStr(v) {
		if (v === null || v === undefined) return '';
		return String(v).replace(/^\s+|\s+$/g, '');
	}

	function deepClone(v) {
		if (Array.isArray(v)) {
			var arr = [];
			for (var i = 0; i < v.length; i++) arr.push(deepClone(v[i]));
			return arr;
		}
		if (isObj(v)) {
			var out = {};
			var keys = Object.keys(v);
			for (var j = 0; j < keys.length; j++) out[keys[j]] = deepClone(v[keys[j]]);
			return out;
		}
		return v;
	}

	function mergeSimple(a, b) {
		var out = {}, k;
		a = isObj(a) ? a : {};
		b = isObj(b) ? b : {};
		for (k in a) if (own(a, k) && a[k] !== undefined) out[k] = a[k];
		for (k in b) if (own(b, k) && b[k] !== undefined) out[k] = b[k];
		return out;
	}

	function canonicalJson(v) {
		if (v === null || v === undefined) return 'null';
		if (typeof v === 'boolean') return v ? 'true' : 'false';
		if (typeof v === 'number') return isFinite(v) ? JSON.stringify(v) : 'null';
		if (typeof v === 'string') return JSON.stringify(v);
		if (Array.isArray(v)) {
			var a = [];
			for (var i = 0; i < v.length; i++) a.push(canonicalJson(v[i]));
			return '[' + a.join(',') + ']';
		}
		if (isObj(v)) {
			var ks = Object.keys(v).sort();
			var parts = [];
			for (var j = 0; j < ks.length; j++) {
				if (v[ks[j]] === undefined) continue;
				parts.push(JSON.stringify(ks[j]) + ':' + canonicalJson(v[ks[j]]));
			}
			return '{' + parts.join(',') + '}';
		}
		return 'null';
	}

	function hex8(n) {
		var h = '';
		var x = n >>> 0;
		for (var i = 7; i >= 0; i--) {
			h += '0123456789abcdef'.charAt(Math.floor(x / Math.pow(2, i * 4)) % 16);
		}
		return h;
	}

	function hashLane(seed, mul, str) {
		var h = seed;
		for (var i = 0; i < str.length; i++) {
			h = (h * mul + str.charCodeAt(i)) % 4294967296;
		}
		return h;
	}

	function shortDigest(v) {
		var s = typeof v === 'string' ? v : canonicalJson(v);
		return hex8(hashLane(2166136261, 65599, s)) + hex8(hashLane(2246822519, 65521, s));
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
				for (var i = 0; i < bin.length; i++) {
					hex.push('%' + ('0' + bin.charCodeAt(i).toString(16)).slice(-2));
				}
				try { return decodeURIComponent(hex.join('')); } catch (e1) { return bin; }
			}
		} catch (e2) {
			return '';
		}
		return '';
	}

	function parseJsonOrBase64Json(raw) {
		if (isObj(raw) || Array.isArray(raw)) return raw;
		if (typeof raw !== 'string') return null;
		var trimmed = trimStr(raw);
		if (!trimmed) return null;
		if (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[') {
			try { return JSON.parse(trimmed); } catch (e1) { return null; }
		}
		var decoded = decodeBase64Utf8(trimmed);
		if (decoded) {
			var dt = trimStr(decoded);
			if (dt.charAt(0) === '{' || dt.charAt(0) === '[') {
				try { return JSON.parse(dt); } catch (e2) { return null; }
			}
		}
		return null;
	}

	function isSensitiveKey(k, kvContext) {
		var key = String(k || '');
		if (SENSITIVE_KEY_RE.test(key)) return true;
		if (kvContext && KV_EXTRA_SENSITIVE_RE.test(key)) return true;
		return false;
	}

	function redactText(text, secrets) {
		var out = String(text === null || text === undefined ? '' : text);
		if (!out) return '';
		out = out.replace(CRED_URL_RE, '$1[redacted]@');
		out = out.replace(QUERY_SECRET_RE, '$1[redacted]');
		out = out.replace(INLINE_SECRET_RE, '$1[redacted]');
		out = out.replace(UUID_RE, '[redacted-uuid]');
		if (Array.isArray(secrets) && secrets.length > 0) {
			var list = secrets.filter(function(s) { return typeof s === 'string' && s.length >= 3; });
			list.sort(function(a, b) { return b.length - a.length; });
			for (var i = 0; i < list.length; i++) {
				if (out.indexOf(list[i]) !== -1) {
					out = out.split(list[i]).join('[redacted]');
				}
			}
		}
		return out;
	}

	function redactUrlForDisplay(rawUrl, secrets) {
		var s = trimStr(rawUrl);
		if (!s) return '';
		s = s.replace(CRED_URL_RE, '$1[redacted]@');
		s = s.replace(QUERY_SECRET_RE, '$1[redacted]');
		return redactText(s, secrets);
	}

	function collectSecretsFromKv(kv) {
		var out = [];
		if (!isObj(kv)) return out;
		function pushSecret(val) {
			if (typeof val === 'string' && val.length >= 3 && out.indexOf(val) === -1) out.push(val);
		}
		function walkNested(obj, depth, inSubprof) {
			if (depth > 6 || !obj) return;
			if (Array.isArray(obj)) {
				for (var i = 0; i < obj.length; i++) walkNested(obj[i], depth + 1, inSubprof);
				return;
			}
			if (!isObj(obj)) return;
			var ks = Object.keys(obj);
			for (var j = 0; j < ks.length; j++) {
				var ik = ks[j];
				var iv = obj[ik];
				if (typeof iv === 'string' && iv.length > 0) {
					var ivTrim = trimStr(iv);
					var isNestedJsonField = /^(tuic_json|v2ray_json|xray_json|naive_json|.*_json)$/i.test(ik);
					if (isNestedJsonField || ivTrim.charAt(0) === '{' || ivTrim.charAt(0) === '[') {
						var nestedParsed = parseJsonOrBase64Json(iv);
						if (nestedParsed) walkNested(nestedParsed, depth + 1, inSubprof);
					}
					if (!isNestedJsonField && (isSensitiveKey(ik, true) || (inSubprof && /^url$/i.test(ik)))) {
						pushSecret(iv);
					}
				} else if (isObj(iv) || Array.isArray(iv)) {
					walkNested(iv, depth + 1, inSubprof);
				}
			}
		}
		var keys = Object.keys(kv);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var v = kv[k];
			var isSubprof = k.indexOf('ss_subprof_') === 0;
			var isContainerJson = /^(fss_node_\d+|ss_subprof_|ss_basic_.*_json|ssconf_basic_.*_json_\d+|ss_subscribe_profile_payload)/.test(k);
			if (typeof v === 'string' && v.length > 0) {
				if (isSensitiveKey(k, true)) {
					if (!isContainerJson) {
						pushSecret(v);
					}
					if (isContainerJson || v.charAt(0) === '{' || v.charAt(0) === '[') {
						var parsed = parseJsonOrBase64Json(v);
						if (parsed) walkNested(parsed, 0, isSubprof);
					}
				}
			} else if (isObj(v) && isSensitiveKey(k, true)) {
				walkNested(v, 0, isSubprof);
			}
		}
		return out;
	}

	function sanitizeDisplayValue(v, secrets) {
		if (typeof v === 'string') return redactText(v, secrets);
		if (Array.isArray(v)) {
			var outA = [];
			for (var i = 0; i < v.length; i++) outA.push(sanitizeDisplayValue(v[i], secrets));
			return outA;
		}
		if (isObj(v)) {
			var outO = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) {
				var k = ks[j];
				if (isSensitiveKey(k, false)) {
					outO[k] = '[redacted]';
				} else {
					outO[k] = sanitizeDisplayValue(v[k], secrets);
				}
			}
			return outO;
		}
		return v;
	}

	/* ---------------- Protocol & Multi-Protocol Config Validation ---------------- */

	function checkNodeStaticCapability(node, pkgType) {
		var ed = String(pkgType || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var typeStr = node && node.type !== undefined && node.type !== null ? String(node.type) : '';
		var proto = PROTOCOLS[typeStr] || null;
		if (!proto) {
			return {
				supported: false,
				protocol: typeStr || 'unknown',
				protocolName: '未知协议(' + (typeStr || '?') + ')',
				code: 'UNKNOWN_PROTOCOL',
				reason: '当前节点协议类型不受支持 (' + (typeStr || 'empty') + ')'
			};
		}
		if (proto.fullOnly && ed === 'lite') {
			return {
				supported: false,
				protocol: proto.slug,
				protocolName: proto.name,
				code: 'LITE_PROTOCOL_UNSUPPORTED',
				reason: 'Lite 安装包不包含 ' + proto.name + ' 运行二进制，静态不支持测速'
			};
		}
		var obfs = node && node.ssObfs !== undefined && node.ssObfs !== null ? String(node.ssObfs) : '';
		var isSsTlsObfs = typeStr === '0' && obfs === 'tls';
		return {
			supported: true,
			protocol: proto.slug,
			protocolName: proto.name,
			shunt: !!proto.shunt && !isSsTlsObfs,
			front: !!proto.front && !isSsTlsObfs,
			code: 'OK',
			reason: ''
		};
	}

	function isValidSinglePort(raw) {
		var s = trimStr(raw);
		if (!/^[0-9]+$/.test(s)) return false;
		var n = parseInt(s, 10);
		return isFinite(n) && n >= 1 && n <= 65535;
	}

	function isValidHy2PortSpec(raw) {
		var s = trimStr(raw);
		if (!s) return false;
		var parts = s.split(',');
		for (var i = 0; i < parts.length; i++) {
			var p = trimStr(parts[i]);
			if (!p) return false;
			var rangeMatch = /^([0-9]+)-([0-9]+)$/.exec(p);
			if (rangeMatch) {
				var a = parseInt(rangeMatch[1], 10);
				var b = parseInt(rangeMatch[2], 10);
				if (!(a >= 1 && b <= 65535 && a <= b)) return false;
			} else if (!isValidSinglePort(p)) {
				return false;
			}
		}
		return true;
	}

	function resolveNodeEndpoint(node) {
		var n = isObj(node) ? node : {};
		var t = n.type !== undefined && n.type !== null ? String(n.type) : '0';
		var useJson = n.useJson === true ||
			(t === '3' && String(n.v2ray_use_json || '0') === '1') ||
			(t === '4' && String(n.xray_use_json || '0') === '1') ||
			t === '7';
		var jsonRaw = t === '7' ? (n.tuic_json !== undefined ? n.tuic_json : n.json)
			: (t === '3' ? (n.v2ray_json !== undefined ? n.v2ray_json : n.json)
				: (t === '4' ? (n.xray_json !== undefined ? n.xray_json : n.json) : n.json));
		var serverVal = undefined;
		var portVal = undefined;
		if (t === '8') {
			serverVal = n.hy2_server !== undefined ? n.hy2_server : n.server;
			portVal = n.hy2_port !== undefined ? n.hy2_port : n.port;
		} else if (t === '6') {
			serverVal = n.naive_server !== undefined ? n.naive_server : n.server;
			portVal = n.naive_port !== undefined ? n.naive_port : n.port;
		} else if (t === '9') {
			serverVal = n.anytls_server !== undefined ? n.anytls_server : n.server;
			portVal = n.anytls_port !== undefined ? n.anytls_port : n.port;
		} else {
			serverVal = n.server;
			portVal = n.port;
		}
		return {
			type: t,
			useJson: useJson,
			jsonRaw: jsonRaw,
			server: serverVal,
			port: portVal
		};
	}

	function validateNodeConfigForTest(node) {
		if (!isObj(node)) return {valid: false, code: 'NODE_OBJECT_MISSING', reason: '节点配置对象缺失'};
		if (!trimStr(node.nodeUid || node.uid)) {
			return {valid: false, code: 'NODE_UID_MISSING', reason: '节点稳定身份(nodeUid)缺失'};
		}
		if (node.configValid === false || node.state === 'invalid') {
			return {
				valid: false,
				code: trimStr(node.configErrorCode) || 'CONFIG_INVALID',
				reason: trimStr(node.configErrorReason) || '节点配置不完整或校验失败'
			};
		}
		var ep = resolveNodeEndpoint(node);
		if (ep.useJson) {
			if (node.jsonValid === false) {
				return {valid: false, code: 'JSON_CONFIG_INVALID', reason: '节点自定义 JSON 配置解析失败'};
			}
			if (ep.jsonRaw !== undefined && ep.jsonRaw !== null && trimStr(ep.jsonRaw) !== '') {
				var parsed = parseJsonOrBase64Json(ep.jsonRaw);
				if (!isObj(parsed)) {
					return {valid: false, code: 'JSON_CONFIG_INVALID', reason: '节点 JSON 配置格式非法'};
				}
			} else if (node.jsonValid !== true) {
				return {valid: false, code: 'JSON_CONFIG_MISSING', reason: '节点 JSON 配置内容缺失'};
			}
			return {valid: true, code: 'OK', reason: ''};
		}
		if (ep.server !== undefined && !trimStr(ep.server)) {
			return {valid: false, code: 'SERVER_MISSING', reason: '节点服务器地址缺失'};
		}
		if (ep.port !== undefined) {
			var portOk = ep.type === '8' ? isValidHy2PortSpec(ep.port) : isValidSinglePort(ep.port);
			if (!portOk) {
				return {valid: false, code: 'PORT_INVALID', reason: '节点端口无效'};
			}
		}
		return {valid: true, code: 'OK', reason: ''};
	}

	/* ---------------- 7-Dimension Sample Identity Key (#109) ---------------- */

	function normalizeMethod(method) {
		var m = trimStr(method).toLowerCase();
		if (m === 'service_probe' || m === 'system' || m === 'egress_probe') return 'service_probe';
		if (m === 'http204') return 'http204';
		if (m === 'single' || m === 'single_test') return 'single';
		if (m === 'batch' || m === 'batch_test') return 'batch';
		if (m === 'webtest' || m === 'web' || m === '') return 'webtest';
		return m;
	}

	function normalizeFamily(family) {
		var f = trimStr(family);
		return f === '6' || f === 'ipv6' ? '6' : '4';
	}

	function normalizeFrontUid(frontUid) {
		var s = trimStr(frontUid);
		var low = s.toLowerCase();
		if (!s || low === '0' || low === 'none' || low === 'direct' || low === 'inherit') return 'none';
		return s;
	}

	function normalizeSampleDims(dims) {
		var d = isObj(dims) ? dims : {};
		var nodeUid = trimStr(d.nodeUid || d.uid);
		var landingUid = trimStr(d.landingUid) || nodeUid;
		var frontUid = normalizeFrontUid(d.frontUid !== undefined ? d.frontUid : d.dialerUid);
		var configGeneration = trimStr(d.configGeneration);
		if (!configGeneration) {
			var revPart = d.savedRevision !== undefined && d.savedRevision !== null ? String(d.savedRevision) : '0';
			var digPart = trimStr(d.connectionDigest) || 'default';
			configGeneration = 'rev' + revPart + ':' + digPart;
		}
		var targetUrl = trimStr(d.targetUrl !== undefined ? d.targetUrl : d.target) || SETTINGS_DEFAULTS.ss_basic_furl;
		var method = normalizeMethod(d.method);
		var family = normalizeFamily(d.family);
		return {
			nodeUid: nodeUid,
			configGeneration: configGeneration,
			targetUrl: targetUrl,
			method: method,
			family: family,
			frontUid: frontUid,
			landingUid: landingUid
		};
	}

	function buildSampleKey(dims) {
		var n = normalizeSampleDims(dims);
		return canonicalJson({
			configGeneration: n.configGeneration,
			family: n.family,
			frontUid: n.frontUid,
			landingUid: n.landingUid,
			method: n.method,
			nodeUid: n.nodeUid,
			targetUrl: n.targetUrl
		});
	}

	function buildExceptionKey(nodeUid, configGeneration) {
		return canonicalJson({
			configGeneration: trimStr(configGeneration),
			nodeUid: trimStr(nodeUid)
		});
	}

	function buildChainDigest(frontUid, landingUid, explicitChainDigest) {
		if (trimStr(explicitChainDigest)) return trimStr(explicitChainDigest);
		var f = normalizeFrontUid(frontUid);
		var l = trimStr(landingUid);
		return 'chain:' + shortDigest(f + '->' + l);
	}

	function buildConnectionDigest(node) {
		if (node && trimStr(node.connectionDigest)) return trimStr(node.connectionDigest);
		var ep = resolveNodeEndpoint(node);
		var base = {
			type: ep.type,
			useJson: ep.useJson,
			jsonDigest: ep.useJson && ep.jsonRaw ? shortDigest(ep.jsonRaw) : '',
			server: ep.server !== undefined ? String(ep.server) : '',
			port: ep.port !== undefined ? String(ep.port) : '',
			ssObfs: node && node.ssObfs !== undefined ? String(node.ssObfs) : '',
			configRevision: node && node.configRevision !== undefined ? String(node.configRevision) : ''
		};
		return 'conn:' + shortDigest(base);
	}

	/* ---------------- Settings & Conditional Branch Preservation ---------------- */

	function isValidPeriodMinutes(val) {
		var n = Number(val);
		return isFinite(n) && Math.floor(n) === n && includes(VALID_PERIOD_MINUTES, n);
	}

	function isValidWebTimeMinutes(val) {
		var n = Number(val);
		return isFinite(n) && Math.floor(n) === n && includes(VALID_WEB_TIME_MINUTES, n);
	}

	function resolveActiveTtlSec(settings, sampleTriggerMode) {
		var s = isObj(settings) ? settings : SETTINGS_DEFAULTS;
		var cruEnabled = String(s.ss_basic_lt_cru_opts || '0') === '1';
		/* Disabling cron immediately stops applying the hidden cron TTL and reverts to manual TTL (900s). */
		if (!cruEnabled) return MANUAL_TTL_SEC;
		if (sampleTriggerMode === 'manual') return MANUAL_TTL_SEC;
		var mins = Number(s.ss_basic_lt_cru_time);
		if (isValidPeriodMinutes(mins)) return mins * 60;
		return MANUAL_TTL_SEC;
	}

	function effectiveTtlForSample(sample, settings, explicitPeriodSec) {
		if (isUint(explicitPeriodSec) && explicitPeriodSec > 0) return explicitPeriodSec;
		var trig = sample && sample.triggerMode ? sample.triggerMode : 'manual';
		return resolveActiveTtlSec(settings, trig);
	}

	function readSettingsFromKv(kv) {
		var src = isObj(kv) ? kv : {};
		var values = {};
		var missingKeysDefaulted = [];
		for (var i = 0; i < SETTINGS_KEYS.length; i++) {
			var k = SETTINGS_KEYS[i];
			if (!own(src, k) || src[k] === undefined || src[k] === null || trimStr(src[k]) === '') {
				values[k] = SETTINGS_DEFAULTS[k];
				missingKeysDefaulted.push(k);
			} else {
				values[k] = trimStr(src[k]);
			}
		}
		values.ss_basic_latency_val = values.ss_basic_latency_val === '0' ? '0' : '2';
		if (values.ss_basic_lt_cru_opts !== '1') values.ss_basic_lt_cru_opts = '0';
		if (!isValidPeriodMinutes(values.ss_basic_lt_cru_time)) {
			values.ss_basic_lt_cru_time = SETTINGS_DEFAULTS.ss_basic_lt_cru_time;
		}
		if (!isValidWebTimeMinutes(values.ss_basic_lt_web_time)) {
			values.ss_basic_lt_web_time = SETTINGS_DEFAULTS.ss_basic_lt_web_time;
		}
		return {
			values: values,
			missingKeysDefaulted: missingKeysDefaulted
		};
	}

	function buildSettingsView(values, missingKeysDefaulted, secrets) {
		var v = isObj(values) ? values : SETTINGS_DEFAULTS;
		var cruEnabled = String(v.ss_basic_lt_cru_opts || '0') === '1';
		var featureEnabled = String(v.ss_basic_latency_val === undefined ? '2' : v.ss_basic_latency_val) !== '0';
		var cruPeriodMin = isValidPeriodMinutes(v.ss_basic_lt_cru_time) ? Number(v.ss_basic_lt_cru_time) : 30;
		var webTimeMin = isValidWebTimeMinutes(v.ss_basic_lt_web_time) ? Number(v.ss_basic_lt_web_time) : 30;
		return {
			values: {
				ss_basic_latency_val: featureEnabled ? '2' : '0',
				ss_basic_furl: redactUrlForDisplay(v.ss_basic_furl, secrets),
				ss_basic_curl: redactUrlForDisplay(v.ss_basic_curl, secrets),
				ss_basic_lt_cru_opts: cruEnabled ? '1' : '0',
				ss_basic_lt_cru_time: String(cruPeriodMin),
				ss_basic_lt_web_time: String(webTimeMin)
			},
			displayUrls: {
				ss_basic_furl: redactUrlForDisplay(v.ss_basic_furl, secrets),
				ss_basic_curl: redactUrlForDisplay(v.ss_basic_curl, secrets)
			},
			featureEnabled: featureEnabled,
			scheduledEnabled: cruEnabled,
			showCruTime: cruEnabled,
			showWebTime: !cruEnabled,
			preservedHiddenBranch: cruEnabled
				? {key: 'ss_basic_lt_web_time', value: String(webTimeMin)}
				: {key: 'ss_basic_lt_cru_time', value: String(cruPeriodMin)},
			manualTtlSec: MANUAL_TTL_SEC,
			scheduledTtlSec: cruPeriodMin * 60,
			activeTtlSec: cruEnabled ? (cruPeriodMin * 60) : MANUAL_TTL_SEC,
			autoRefreshEnabled: featureEnabled && !cruEnabled && webTimeMin > 0,
			autoRefreshIntervalSec: (featureEnabled && !cruEnabled && webTimeMin > 0) ? (webTimeMin * 60) : 0,
			missingKeysDefaulted: Array.isArray(missingKeysDefaulted) ? missingKeysDefaulted.slice() : []
		};
	}

	/* ---------------- Fail-Closed Runner Startup Ownership & Outcome Classification ---------------- */

	function isRunnerFaultState(state) {
		return includes(RUNNER_FAULT_STATES, state);
	}

	function isNodeConnectivityFailureState(state) {
		return includes(NODE_FAILURE_STATES, state);
	}

	function hasValidPidProof(p) {
		if (isPosInt(p.runnerPid) || isPosInt(p.pid)) return true;
		if (typeof p.runnerPid === 'string' && /^[1-9][0-9]*$/.test(trimStr(p.runnerPid))) return true;
		if (typeof p.pid === 'string' && /^[1-9][0-9]*$/.test(trimStr(p.pid))) return true;
		return false;
	}

	function hasValidGenProof(p) {
		if (isPosInt(p.generation) || isPosInt(p.launchGeneration)) return true;
		if (typeof p.generation === 'string' && trimStr(p.generation).length > 0) return true;
		if (typeof p.launchGeneration === 'string' && trimStr(p.launchGeneration).length > 0) return true;
		return false;
	}

	function hasValidListenerProof(p) {
		if (p.portVerified === true) return true;
		if (isValidSinglePort(p.listenPort)) return true;
		if (typeof p.listenTarget === 'string' && trimStr(p.listenTarget).length > 0) return true;
		return false;
	}

	function verifyRunnerOwnership(proof, rawSource) {
		var srcLow = trimStr(rawSource).toLowerCase();
		if (srcLow && includes(UNTRUSTED_SOURCES, srcLow)) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'UNTRUSTED_LOG_SOURCE',
				reason: '不能以普通日志或备份文件（' + srcLow + '）替代测速运行态结果'
			};
		}
		if (!isObj(proof) || Object.keys(proof).length === 0) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'RUNNER_OWNERSHIP_UNVERIFIED',
				reason: '缺少测速进程代次、归属与监听证实凭据（Fail-Closed，不记节点连通失败）'
			};
		}
		var p = proof;
		if (p.canceled === true || p.cancelled === true || p.batchCanceled === true) {
			return {
				ok: false,
				state: 'cancelled',
				code: 'CANCELLED',
				reason: trimStr(p.reason) || '测速任务已取消'
			};
		}
		if (p.fromLog === true || p.fromBackupFile === true ||
			p.httpLog !== undefined || p.logText !== undefined || p.logLine !== undefined ||
			p.logStatus !== undefined || p.logBody !== undefined) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'UNTRUSTED_LOG_SOURCE',
				reason: '不能以普通日志或备份文件替代测速运行态结果'
			};
		}
		if (p.configValid === false || p.stage === 'config_validate') {
			return {
				ok: false,
				state: 'config_invalid',
				code: trimStr(p.code) || 'CONFIG_INVALID',
				reason: trimStr(p.reason) || '节点测速配置校验失败'
			};
		}
		if (p.runtimeConfigOk === false || p.runtimeConfigFailed === true || p.stage === 'runtime_config') {
			return {
				ok: false,
				state: 'runtime_config_failed',
				code: trimStr(p.code) || 'RUNTIME_CONFIG_FAILED',
				reason: trimStr(p.reason) || '临时测速运行配置生成失败'
			};
		}
		if (p.parentShellExited === true || p.parentExited === true || p.runner === 'parent_exited') {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'PARENT_SHELL_EXITED',
				reason: '测速启动父壳已提前退出，未完成进程归属验证'
			};
		}
		if (p.staleProcessOnPort === true || p.stalePortHolder === true || p.portOccupiedByStale === true ||
			p.portOwnedByOther === true || p.runner === 'stale_port') {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'STALE_PORT_OWNER',
				reason: '目标测速端口被旧残留进程占用，非本次启动归属'
			};
		}
		if (p.pidOwned === false || p.pidOwnerOk === false || p.pidMatch === false || p.pidOk === false ||
			p.ownerMismatch === true || p.pidGenerationVerified === false || p.wrongOwner === true ||
			p.runner === 'wrong_owner') {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'PID_OWNER_MISMATCH',
				reason: '测速进程 PID 代际或归属未通过校验'
			};
		}
		if (p.listenerReady === false || p.listenerMatch === false || p.listenerOk === false ||
			p.portVerified === false || p.runner === 'no_listener') {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'LISTENER_NOT_READY',
				reason: '测速本地监听端口未就绪'
			};
		}
		if (p.processReady === false || p.processAlive === false || p.runnerReady === false || p.frameworkOk === false ||
			includes(['no_process', 'not_started', 'not_ready', 'framework_failed', 'no_runner'], p.runner)) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'RUNNER_NOT_READY',
				reason: '测速执行进程未就绪（框架异常，非节点连通失败）'
			};
		}
		if (p.methodOk === false || p.methodSupported === false) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'METHOD_UNAVAILABLE',
				reason: '测速探针方法不可用'
			};
		}
		/* Fail-closed positive requirement: must prove PID, launch generation, and listener/port readiness! */
		if (!hasValidPidProof(p) || !hasValidGenProof(p) || !hasValidListenerProof(p)) {
			return {
				ok: false,
				state: 'process_not_ready',
				code: 'RUNNER_OWNERSHIP_UNVERIFIED',
				reason: '测速启动归属证明不完整（需同时具备进程 PID、启动代次与监听端口验证）'
			};
		}
		return {ok: true, state: 'ok', code: 'OK', reason: ''};
	}

	function parseLatencyMs(val) {
		if (typeof val === 'number') {
			return isUint(val) ? val : null;
		}
		if (typeof val === 'string') {
			var s = trimStr(val);
			if (/^[0-9]+$/.test(s)) {
				var n = parseInt(s, 10);
				return isUint(n) ? n : null;
			}
		}
		return null;
	}

	function classifyOutcome(rawResult, ownershipProof, nodeCapability) {
		var raw = isObj(rawResult) ? rawResult : {state: rawResult};
		var proof = isObj(ownershipProof) ? ownershipProof : (isObj(raw.ownership) ? raw.ownership : (isObj(raw.runner) ? raw.runner : null));

		if (nodeCapability && nodeCapability.supported === false) {
			return {
				state: 'static_unsupported',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: nodeCapability.code || 'STATIC_UNSUPPORTED',
				reason: nodeCapability.reason || '当前安装包或协议静态不支持测速'
			};
		}

		var rawState = trimStr(raw.state || raw.result).toLowerCase();
		if (rawState === 'cancelled' || rawState === 'canceled' || raw.cancelled === true || raw.canceled === true ||
			(isObj(proof) && (proof.canceled === true || proof.cancelled === true || proof.batchCanceled === true))) {
			return {
				state: 'cancelled',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'CANCELLED',
				reason: trimStr(raw.reason) || '测速任务已取消'
			};
		}
		if (rawState === 'stopped') {
			return {
				state: 'stopped',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'STOPPED',
				reason: trimStr(raw.reason) || '批量测速已手动停止'
			};
		}
		if (rawState === 'ns' || rawState === 'static_unsupported' || rawState === 'unsupported') {
			return {
				state: 'static_unsupported',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: trimStr(raw.code) || 'STATIC_UNSUPPORTED',
				reason: trimStr(raw.reason) || '当前节点静态不支持测速'
			};
		}
		if (rawState === 'queued') {
			return {
				state: 'queued',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'QUEUED',
				reason: ''
			};
		}
		if (includes(['testing', 'waiting', 'loading', 'booting', 'warming'], rawState)) {
			return {
				state: 'testing',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'TESTING',
				reason: ''
			};
		}
		if (rawState === 'config_invalid') {
			return {
				state: 'config_invalid',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: true,
				isNodeConnectivityFailure: false,
				code: trimStr(raw.code) || 'CONFIG_INVALID',
				reason: trimStr(raw.reason) || '节点配置校验失败（非连通失败）'
			};
		}
		if (rawState === 'runtime_config_failed') {
			return {
				state: 'runtime_config_failed',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: true,
				isNodeConnectivityFailure: false,
				code: trimStr(raw.code) || 'RUNTIME_CONFIG_FAILED',
				reason: trimStr(raw.reason) || '临时运行配置生成失败（非连通失败）'
			};
		}
		if (rawState === 'runner_unavailable') {
			return {
				state: 'runner_unavailable',
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: true,
				isNodeConnectivityFailure: false,
				code: trimStr(raw.code) || 'RUNNER_UNAVAILABLE',
				reason: trimStr(raw.reason) || '未接入测速执行器（不记节点连通失败）'
			};
		}
		if (rawState === 'process_not_ready' || raw.layer === 'runner' || raw.layer === 'framework') {
			var ownFail = verifyRunnerOwnership(proof, raw.source);
			return {
				state: ownFail.ok ? 'process_not_ready' : ownFail.state,
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: true,
				isNodeConnectivityFailure: false,
				code: trimStr(raw.code) || (ownFail.ok ? 'RUNNER_NOT_READY' : ownFail.code),
				reason: trimStr(raw.reason) || (ownFail.ok ? '测速进程未就绪（非连通失败）' : ownFail.reason)
			};
		}

		/* Fail-closed ownership proof MUST hold BEFORE classifying any ok/timeout/connect_failed result! */
		var ownCheck = verifyRunnerOwnership(proof, raw.source);
		if (!ownCheck.ok) {
			return {
				state: ownCheck.state,
				latencyMs: null,
				runnerVerified: false,
				isRunnerFault: ownCheck.state !== 'cancelled',
				isNodeConnectivityFailure: false,
				code: ownCheck.code,
				reason: ownCheck.reason
			};
		}

		var rawMsCandidate = raw.latencyMs !== undefined ? raw.latencyMs
			: (raw.latency_ms !== undefined ? raw.latency_ms
				: (raw.value !== undefined ? raw.value : rawState));
		var ms = parseLatencyMs(rawMsCandidate);
		if (rawState === 'ok' || rawState === 's' || rawState === 'success' || (rawState === '' && ms !== null)) {
			if (ms === null) {
				return {
					state: 'process_not_ready',
					latencyMs: null,
					runnerVerified: false,
					isRunnerFault: true,
					isNodeConnectivityFailure: false,
					code: 'SAMPLE_INVALID',
					reason: '成功结果缺少合法非负整数延迟值'
				};
			}
			return {
				state: 'ok',
				latencyMs: ms,
				runnerVerified: true,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'OK',
				reason: ''
			};
		}
		if (rawState === 'timeout' || rawState === 't') {
			return {
				state: 'timeout',
				latencyMs: null,
				runnerVerified: true,
				isRunnerFault: false,
				isNodeConnectivityFailure: true,
				code: 'TIMEOUT',
				reason: trimStr(raw.reason) || '节点连接超时'
			};
		}
		if (includes(['connect_failed', 'failed', 'fail', 'f', 'error', 'failure'], rawState)) {
			return {
				state: 'connect_failed',
				latencyMs: null,
				runnerVerified: true,
				isRunnerFault: false,
				isNodeConnectivityFailure: true,
				code: trimStr(raw.code) || 'CONNECT_FAILED',
				reason: trimStr(raw.reason) || '节点连接失败'
			};
		}
		if (ms !== null) {
			return {
				state: 'ok',
				latencyMs: ms,
				runnerVerified: true,
				isRunnerFault: false,
				isNodeConnectivityFailure: false,
				code: 'OK',
				reason: ''
			};
		}
		return {
			state: 'untested',
			latencyMs: null,
			runnerVerified: false,
			isRunnerFault: false,
			isNodeConnectivityFailure: false,
			code: 'UNTESTED',
			reason: ''
		};
	}

	/* ---------------- 3-Point Expiry Boundary Check (#109 S109-13..16) ---------------- */

	function resolveSampleMonoMs(sample) {
		if (!isObj(sample)) return null;
		if (sample.monoMs !== undefined && sample.monoMs !== null) {
			return isUint(sample.monoMs) ? sample.monoMs : null;
		}
		if (sample.sampledAtSec !== undefined && sample.sampledAtSec !== null) {
			return isUint(sample.sampledAtSec) ? sample.sampledAtSec * 1000 : null;
		}
		return null;
	}

	function checkSampleExpiry(sample, opts) {
		var o = isObj(opts) ? opts : {nowSec: opts};
		var periodSec = isUint(o.ttlSec) && o.ttlSec > 0 ? o.ttlSec
			: (isUint(o.periodSec) && o.periodSec > 0 ? o.periodSec : MANUAL_TTL_SEC);
		var nowMs = isUint(o.nowMs) ? o.nowMs : (isUint(o.nowSec) ? o.nowSec * 1000 : null);
		if (!isObj(sample) || nowMs === null) {
			return {valid: false, expired: false, status: 'invalid', reason: 'NO_TIME', ageMs: null, ageSec: null, ttlSec: periodSec};
		}
		var monoMs = resolveSampleMonoMs(sample);
		var hasSampledAt = typeof sample.sampledAt === 'string' && trimStr(sample.sampledAt).length > 0;
		var hasTimestamp = monoMs !== null && (sample.sampledAt === undefined ? (sample.sampledAtSec !== undefined && sample.sampledAtSec !== null) : hasSampledAt);
		if (!hasTimestamp || monoMs === null) {
			return {valid: false, expired: false, status: 'invalid', reason: 'NO_TIME', ageMs: null, ageSec: null, ttlSec: periodSec};
		}
		var ageMs = nowMs - monoMs;
		var periodMs = periodSec * 1000;
		var ageSec = ageMs / 1000;
		if (ageMs < 0) {
			return {valid: false, expired: false, status: 'clock_skew', reason: 'FUTURE_SAMPLE', ageMs: ageMs, ageSec: ageSec, ttlSec: periodSec};
		}
		if (ageMs >= periodMs) {
			return {valid: false, expired: true, status: 'expired', reason: 'STALE_SAMPLE', ageMs: ageMs, ageSec: ageSec, ttlSec: periodSec};
		}
		return {valid: true, expired: false, status: 'fresh', reason: 'OK', ageMs: ageMs, ageSec: ageSec, ttlSec: periodSec};
	}

	function epochMatchesForEligibility(sampleEpoch, currentEpoch, configEquivalent) {
		if (!isObj(sampleEpoch) || !isObj(currentEpoch)) return false;
		if (sampleEpoch.bootId !== currentEpoch.bootId) return false;
		if (sampleEpoch.wanEpoch !== currentEpoch.wanEpoch) return false;
		if (sampleEpoch.runEpoch !== currentEpoch.runEpoch) return false;
		if (!isUint(sampleEpoch.loadedRevision) || !isUint(currentEpoch.loadedRevision)) return false;
		if (sampleEpoch.loadedRevision !== currentEpoch.loadedRevision) return false;
		if (sampleEpoch.resourceDigest !== currentEpoch.resourceDigest) return false;
		if (sampleEpoch.capabilityDigest !== currentEpoch.capabilityDigest) return false;
		if (!configEquivalent && sampleEpoch.savedRevision !== currentEpoch.savedRevision) return false;
		return true;
	}

	function isoFromMs(ms) {
		if (!isUint(ms)) return '';
		try {
			var epochMs = ms >= 1000000000000 ? ms : (Date.parse('2026-12-22T07:00:00Z') + ms);
			return new Date(epochMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
		} catch (e) {
			return '2026-12-22T07:00:00Z';
		}
	}

	function formatOutcomeLabel(state, latencyMs) {
		if (state === 'ok' && isUint(latencyMs)) return String(latencyMs) + ' ms';
		var labels = {
			untested: '未测',
			queued: '排队中',
			testing: '测速中',
			timeout: '超时',
			connect_failed: '连接失败',
			stopped: '已停止',
			config_invalid: '配置无效（非连通失败）',
			runtime_config_failed: '运行配置失败（框架故障）',
			process_not_ready: '进程未就绪（框架故障）',
			runner_unavailable: '未接入测速执行器',
			static_unsupported: '静态不支持',
			cancelled: '已取消',
			expired: '已过期',
			no_timestamp: '缺时间戳（样本无效）',
			clock_skew: '时钟偏差（未来样本）'
		};
		return labels[state] || String(state || '未测');
	}

	/* ---------------- Node Normalization & Real Schema 1/2 DBus Hydration ---------------- */

	function normalizeNodeEntry(raw, idx, pkgType, savedRevision) {
		var n = isObj(raw) ? raw : {};
		var locator = n.locator !== undefined && n.locator !== null ? String(n.locator) : String(idx + 1);
		var nodeUid = trimStr(n.nodeUid || n.uid || n._identity || n.identity);
		if (!nodeUid) nodeUid = 'node:' + locator;
		var landingUid = trimStr(n.landingUid) || nodeUid;
		var frontUid = normalizeFrontUid(n.frontUid !== undefined ? n.frontUid : (n.dialerUid !== undefined ? n.dialerUid : n._dialer_proxy));
		var cap = checkNodeStaticCapability(n, pkgType);
		var connDigest = buildConnectionDigest(n);
		var chainDigest = buildChainDigest(frontUid, landingUid, n.chainDigest);
		var nodeSavedRev = isUint(n.savedRevision) ? n.savedRevision : (isUint(savedRevision) ? savedRevision : 1);
		var configGeneration = trimStr(n.configGeneration) || ('rev' + String(nodeSavedRev) + ':' + connDigest);
		var cfgCheck = n.configCheck && n.configCheck.valid === false
			? deepClone(n.configCheck) : validateNodeConfigForTest(mergeSimple(n, {nodeUid: nodeUid}));
		return {
			nodeUid: nodeUid,
			locator: locator,
			name: trimStr(n.name) || ('节点 ' + locator),
			type: n.type !== undefined && n.type !== null ? String(n.type) : '0',
			protocol: trimStr(n.protocol) || cap.protocol,
			protocolName: cap.protocolName,
			ssObfs: n.ssObfs !== undefined && n.ssObfs !== null ? String(n.ssObfs) : '',
			frontUid: frontUid,
			landingUid: landingUid,
			connectionDigest: connDigest,
			chainDigest: chainDigest,
			configGeneration: configGeneration,
			savedRevision: nodeSavedRev,
			loadedRevision: isUint(n.loadedRevision) ? n.loadedRevision : null,
			hasUnsavedEdit: n.hasUnsavedEdit === true,
			unsavedEditNotice: n.hasUnsavedEdit === true
				? ('存在未保存编辑；节点测速将按已保存配置 R' + String(nodeSavedRev) + ' 执行')
				: '',
			capability: cap,
			configCheck: cfgCheck,
			chainValid: n.chainValid !== false && n.cycle !== true && n.linkOk !== false,
			chainErrorCode: n.cycle === true ? 'CHAIN_CYCLE' : (trimStr(n.chainErrorCode) || null)
		};
	}

	function extractNodesFromLegacyDbus(dbSs, dbFss, confs, ssNodes, pkgType, savedRevision) {
		var list = [];
		var order = Array.isArray(ssNodes) && ssNodes.length ? ssNodes.slice() : [];
		var map = isObj(confs) ? confs : {};
		var dbf = isObj(dbFss) ? dbFss : {};
		var dbs = isObj(dbSs) ? dbSs : {};
		if (!order.length && String(dbs.fss_data_schema || dbf.fss_data_schema || '') !== '1' && typeof dbf.fss_node_order === 'string' && trimStr(dbf.fss_node_order)) {
			order = trimStr(dbf.fss_node_order).split(',').filter(Boolean);
		}
		if (!order.length && Object.keys(map).length) {
			order = Object.keys(map);
		}

		if (!order.length) {
			Object.keys(dbs).forEach(function(key) {
				var match = /^ssconf_basic_type_([1-9]\d*)$/.exec(key);
				if (match) order.push(match[1]);
			});
			order.sort(function(a, b) { return Number(a) - Number(b); });
		}
		/* Pass 1: decode real Schema 2 Base64 JSON (or raw JSON) and map locator -> stable _identity (incl. Schema 1 double-underscore). */
		var decodedByLoc = Object.create(null);
		var identityByLoc = Object.create(null);
		for (var p1 = 0; p1 < order.length; p1++) {
			var loc1 = String(order[p1]);
			var rawBlob = String(dbs.fss_data_schema || dbf.fss_data_schema || '') === '1' ? null : dbf['fss_node_' + loc1];
			var dec = typeof rawBlob === 'string' ? parseJsonOrBase64Json(rawBlob) : (isObj(rawBlob) ? rawBlob : null);
			if (isObj(dec)) decodedByLoc[loc1] = dec;
			var conf1 = isObj(map[loc1]) ? map[loc1] : {};
			var id1 = trimStr(
				(dec && (dec._identity || dec.identity)) ||
				conf1._identity || conf1.identity ||
				dbs['ssconf_basic__identity_' + loc1] ||
				dbs['ssconf_basic_identity_' + loc1]
			);
			var profile = trimStr((dec && dec._profile_id) || conf1._profile_id || dbs['ssconf_basic__profile_id_' + loc1]);
			if (id1) identityByLoc[loc1] = id1.indexOf(':') >= 0 ? id1 : ((profile || 'local') + ':' + id1);
		}

		/* Pass 2: build normalized entries resolving _dialer_proxy_identity (Schema 2 & Schema 1 double-underscore) and sentinel values cleanly. */
		function pickField(src, confObj, fieldName, loc) {
			if (src && src[fieldName] !== undefined) return src[fieldName];
			if (confObj && confObj[fieldName] !== undefined) return confObj[fieldName];
			var s1 = dbs['ssconf_basic_' + fieldName + '_' + loc];
			return s1 !== undefined ? s1 : undefined;
		}
		for (var i = 0; i < order.length; i++) {
			var loc = String(order[i]);
			var src = decodedByLoc[loc] || {};
			var c = isObj(map[loc]) ? map[loc] : {};
			var name = trimStr(pickField(src, c, 'name', loc)) || ('节点 ' + loc);
			var typeRaw = pickField(src, c, 'type', loc);
			var type = typeRaw !== undefined ? String(typeRaw) : '0';
			var identity = identityByLoc[loc] || ('loc:' + loc);

			var rawDialerId = trimStr(
				src._dialer_proxy_identity || src.dialer_proxy_identity ||
				c._dialer_proxy_identity ||
				dbs['ssconf_basic__dialer_proxy_identity_' + loc] ||
				dbs['ssconf_basic_dialer_proxy_identity_' + loc]
			);
			var rawDialer = trimStr(
				src._dialer_proxy || src.dialer_proxy ||
				c._dialer_proxy ||
				dbs['ssconf_basic__dialer_proxy_' + loc] ||
				dbs['ssconf_basic_dialer_proxy_' + loc]
			);
			var frontUid = 'none';
			if (rawDialerId) {
				var savedFront = identityByLoc[rawDialer];
				frontUid = savedFront && savedFront.slice(-(rawDialerId.length + 1)) === ':' + rawDialerId
					? savedFront : normalizeFrontUid(rawDialerId);
			} else if (rawDialer) {
				var normDialer = normalizeFrontUid(rawDialer);
				if (normDialer !== 'none') {
					if (own(identityByLoc, normDialer)) {
						frontUid = identityByLoc[normDialer];
					} else if (/^[0-9]+$/.test(normDialer)) {
						frontUid = 'loc:' + normDialer;
					} else {
						frontUid = normDialer;
					}
				}
			}

			var nodeObj = {
				nodeUid: identity,
				locator: loc,
				name: name,
				type: type,
				server: pickField(src, c, 'server', loc),
				port: pickField(src, c, 'port', loc),
				hy2_server: pickField(src, c, 'hy2_server', loc),
				hy2_port: pickField(src, c, 'hy2_port', loc),
				naive_server: pickField(src, c, 'naive_server', loc),
				naive_port: pickField(src, c, 'naive_port', loc),
				anytls_server: pickField(src, c, 'anytls_server', loc),
				anytls_port: pickField(src, c, 'anytls_port', loc),
				tuic_json: pickField(src, c, 'tuic_json', loc),
				v2ray_use_json: pickField(src, c, 'v2ray_use_json', loc),
				v2ray_json: pickField(src, c, 'v2ray_json', loc),
				xray_use_json: pickField(src, c, 'xray_use_json', loc),
				xray_json: pickField(src, c, 'xray_json', loc),
				ssObfs: pickField(src, c, 'ss_obfs', loc),
				frontUid: frontUid,
				landingUid: identity,
				savedRevision: savedRevision
			};
			// The locator is useful for display, but cannot prove sample ownership.
			if (!identityByLoc[loc] || frontUid.indexOf('loc:') === 0) {
				nodeObj.configCheck = {valid: false, code: 'IDENTITY_UNRESOLVED', reason: '节点或前置身份未确认，暂不能测速'};
			}
			list.push(normalizeNodeEntry(nodeObj, i, pkgType, savedRevision));
		}
		return list;
	}

	/* ---------------- Controller (State Machine, Isolation, Polling, #83 Gate) ---------------- */

	function createLatencyController(opts) {
		var o = isObj(opts) ? opts : {};
		var pkgType = String(o.pkgType || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var rawKv = isObj(o.kv) ? o.kv : {};
		var storageSchema = o.storageSchema !== undefined ? Number(o.storageSchema)
			: (String(rawKv.fss_data_schema || '') === '2' ? 2 : 1);
		var secrets = collectSecretsFromKv(rawKv);
		if (Array.isArray(o.secrets)) {
			for (var si = 0; si < o.secrets.length; si++) {
				if (typeof o.secrets[si] === 'string' && o.secrets[si].length >= 3 && secrets.indexOf(o.secrets[si]) === -1) {
					secrets.push(o.secrets[si]);
				}
			}
		}

		var settingsInit = readSettingsFromKv(rawKv);
		var savedSettings = deepClone(settingsInit.values);
		if (o.featureEnabled !== undefined) {
			savedSettings.ss_basic_latency_val = o.featureEnabled ? '2' : '0';
		}
		var draftSettings = deepClone(savedSettings);
		var missingKeysDefaulted = settingsInit.missingKeysDefaulted.slice();

		var epoch = isObj(o.epoch) ? deepClone(o.epoch) : {
			bootId: 'B1',
			wanEpoch: 1,
			runEpoch: 1,
			savedRevision: isUint(o.savedRevision) ? o.savedRevision : 1,
			loadedRevision: isUint(o.loadedRevision) ? o.loadedRevision : (o.loadedRevision === null ? null : 1),
			resourceDigest: 'rules1',
			capabilityDigest: 'cap1'
		};

		var serviceEnabled = o.serviceEnabled !== undefined
			? Boolean(o.serviceEnabled)
			: (String(rawKv.ss_basic_enable || '0') === '1');
		var featureEnabled = savedSettings.ss_basic_latency_val !== '0';

		var draftsApi = o.draftsApi || Drafts || null;
		var nowSecFn = typeof o.nowSec === 'function' ? o.nowSec : function() { return Math.floor(Date.now() / 1000); };
		var scheduler = isObj(o.scheduler) ? o.scheduler : {
			setTimeout: typeof setTimeout === 'function' ? function(fn, ms) { return setTimeout(fn, ms); } : function() { return null; },
			clearTimeout: typeof clearTimeout === 'function' ? function(id) { clearTimeout(id); } : function() {},
			setInterval: typeof setInterval === 'function' ? function(fn, ms) { return setInterval(fn, ms); } : function() { return null; },
			clearInterval: typeof clearInterval === 'function' ? function(id) { clearInterval(id); } : function() {}
		};

		var pollIntervalMs = isUint(o.pollIntervalMs) && o.pollIntervalMs > 0 ? o.pollIntervalMs : 1000;
		var onPollTick = typeof o.onPollTick === 'function' ? o.onPollTick : null;
		var onAutoRefreshRead = typeof o.onAutoRefreshRead === 'function' ? o.onAutoRefreshRead : null;
		var onSettingsSave = typeof o.onSettingsSave === 'function' ? o.onSettingsSave : null;
		var runnerHook = typeof o.runner === 'function' ? o.runner : null;

		var nodes = [];
		var nodesByUid = Object.create(null);
		var nodesByLocator = Object.create(null);

		function dispatchContext(list) {
			return canonicalJson(list.map(function(n) {
				return [n.nodeUid, n.locator, n.configGeneration, n.connectionDigest, n.frontUid, n.landingUid,
					n.chainDigest, n.chainValid, n.configCheck.valid, n.capability.supported];
			}));
		}

		function setNodes(list) {
			var previous = nodes;
			var arr = Array.isArray(list) ? list : [];
			nodes = [];
			nodesByUid = Object.create(null);
			nodesByLocator = Object.create(null);
			for (var i = 0; i < arr.length; i++) {
				var norm = normalizeNodeEntry(arr[i], i, pkgType, epoch.savedRevision);
				if (own(nodesByUid, norm.nodeUid)) {
					nodesByUid[norm.nodeUid].configCheck = {valid: false, code: 'DUPLICATE_IDENTITY', reason: '节点身份重复，请先核实来源'};
					continue;
				}
				nodes.push(norm);
				nodesByUid[norm.nodeUid] = norm;
				nodesByLocator[norm.locator] = norm;
			}
			if (((batchState && batchState.status === 'running') || (singleState && singleState.running)) &&
				dispatchContext(previous) !== dispatchContext(nodes)) invalidateInFlight();
			return nodes.slice();
		}

		// A DBus read is not a clear action. Keep samples, drafts and timers across
		// alias-only refreshes. Rebuild on a different storage/revision/settings baseline.
		function refreshSnapshot(next) {
			if (destroyed || next.pkgType !== pkgType || next.storageSchema !== storageSchema ||
				next.savedRevision !== epoch.savedRevision ||
				canonicalJson(readSettingsFromKv(next.kv).values) !== canonicalJson(settingsInit.values)) return false;
			serviceEnabled = Boolean(next.serviceEnabled);
			setNodes(next.nodes);
			notifyState();
			return true;
		}

		if (Array.isArray(o.nodes)) {
			setNodes(o.nodes);
		}

		/* Sample store keyed strictly by 7-dim buildSampleKey(dims). */
		var samplesByKey = Object.create(null);
		/* Runtime exceptions keyed strictly by (nodeUid, configGeneration). */
		var runtimeExceptions = Object.create(null);
		/* Separate service / system probe projections: NEVER mutated by webtest/single/batch! */
		var serviceProbeState = {
			status: 'unknown',
			healthy: null,
			lastSource: null,
			configSource: 'loaded',
			loadedRevision: epoch.loadedRevision
		};
		var systemProbeState = {
			status: 'unknown',
			healthy: null,
			lastSource: null,
			configSource: 'loaded',
			loadedRevision: epoch.loadedRevision
		};

		/* Generation counters for late-response isolation. */
		var batchGeneration = 0;
		var clearGeneration = 0;
		var targetGeneration = 0;
		var sampleSeq = 0;
		var singleSeq = 0;
		var cancelledBatchIds = Object.create(null);
		var lateDiscardedCount = 0;

		var batchState = {
			status: 'idle',
			batchId: null,
			batchGeneration: 0,
			clearGeneration: 0,
			targetGeneration: 0,
			targetUrl: savedSettings.ss_basic_furl,
			family: '4',
			method: 'webtest',
			triggerMode: 'manual',
			dispatchHalted: false,
			total: 0,
			completed: 0,
			okCount: 0,
			nodeFailureCount: 0,
			runnerFaultCount: 0,
			unsupportedCount: 0,
			stoppedCount: 0,
			items: Object.create(null),
			queue: [],
			startedAtSec: null,
			finishedAtSec: null
		};

		var singleState = {
			running: false,
			nodeUid: null,
			singleSeq: 0,
			clearGeneration: 0,
			targetGeneration: 0,
			targetUrl: null,
			method: 'webtest',
			family: '4'
		};

		var requestAccounting = {
			autoRefreshReads: 0,
			activeSingleLaunches: 0,
			activeBatchLaunches: 0,
			batchStops: 0,
			cacheClears: 0,
			settingsSaves: 0,
			pollTicks: 0,
			lateDiscarded: 0
		};

		var pageActive = o.pageActive === true;
		var documentVisible = o.documentVisible !== false;
		var pollTimerId = null;
		var autoRefreshTimerId = null;
		var urlSyncListeners = [];
		var stateListeners = [];
		var lastNotice = '';
		var activeSettingsPreview = null;
		var settingsPending = false;
		var destroyed = false;

		function notifyState() {
			for (var i = 0; i < stateListeners.length; i++) {
				try { stateListeners[i](); } catch (e) {}
			}
		}

		function notifyUrlSync(payload) {
			for (var i = 0; i < urlSyncListeners.length; i++) {
				try { urlSyncListeners[i](deepClone(payload)); } catch (e) {}
			}
		}

		function stopPollingTimers() {
			if (pollTimerId !== null) {
				scheduler.clearInterval(pollTimerId);
				pollTimerId = null;
			}
			if (autoRefreshTimerId !== null) {
				scheduler.clearInterval(autoRefreshTimerId);
				autoRefreshTimerId = null;
			}
		}

		function getActivePollTimerCount() {
			var count = 0;
			if (pollTimerId !== null) count++;
			if (autoRefreshTimerId !== null) count++;
			return count;
		}

		// Only an explicitly attached worker owns scheduled dispatch. Page visibility
		// controls read-only polling and never arms a background job.
		var workerEnabled = false;
		var workerTimer = null;
		var workerGeneration = 0;

		function syncScheduledTask() {
			var generation = ++workerGeneration;
			if (workerTimer !== null) scheduler.clearInterval(workerTimer);
			workerTimer = null;
			if (!workerEnabled || !runnerHook || !featureEnabled || savedSettings.ss_basic_lt_cru_opts !== '1') return;
			workerTimer = scheduler.setInterval(function() {
				if (generation !== workerGeneration || singleState.running || batchState.status === 'running') return;
				startBatch({triggerMode: 'scheduled'});
			}, resolveActiveTtlSec(savedSettings, 'scheduled') * 1000);
		}

		function setScheduledTaskEnabled(enabled) {
			workerEnabled = !destroyed && enabled === true && Boolean(runnerHook);
			syncScheduledTask();
			return {active: workerTimer !== null, writes: 0};
		}

		function shouldPollForeground() {
			return pageActive && documentVisible && featureEnabled;
		}

		function ensurePollingState() {
			if (!shouldPollForeground()) {
				stopPollingTimers();
				return;
			}
			var inFlight = batchState.status === 'running' || singleState.running;
			if (inFlight) {
				if (autoRefreshTimerId !== null) {
					scheduler.clearInterval(autoRefreshTimerId);
					autoRefreshTimerId = null;
				}
				if (pollTimerId === null) {
					pollTimerId = scheduler.setInterval(function() {
						if (!shouldPollForeground()) {
							stopPollingTimers();
							return;
						}
						if (batchState.status !== 'running' && !singleState.running) {
							stopPollingTimers();
							return;
						}
						requestAccounting.pollTicks++;
						if (onPollTick) {
							onPollTick({
								batchId: batchState.batchId,
								batchGeneration: batchState.batchGeneration,
								singleSeq: singleState.singleSeq
							});
						}
						notifyState();
					}, pollIntervalMs);
				}
				return;
			}
			if (pollTimerId !== null) {
				scheduler.clearInterval(pollTimerId);
				pollTimerId = null;
			}
			var sv = buildSettingsView(savedSettings, missingKeysDefaulted, secrets);
			if (sv.autoRefreshEnabled && sv.autoRefreshIntervalSec > 0) {
				if (autoRefreshTimerId === null) {
					autoRefreshTimerId = scheduler.setInterval(function() {
						if (!shouldPollForeground()) {
							stopPollingTimers();
							return;
						}
						requestAccounting.autoRefreshReads++;
						if (onAutoRefreshRead) {
							onAutoRefreshRead({
								mode: 'readonly_cache_refresh',
								targetUrl: savedSettings.ss_basic_furl,
								intervalSec: sv.autoRefreshIntervalSec
							});
						}
						notifyState();
					}, sv.autoRefreshIntervalSec * 1000);
				}
			} else if (autoRefreshTimerId !== null) {
				scheduler.clearInterval(autoRefreshTimerId);
				autoRefreshTimerId = null;
			}
		}

		function findNode(nodeUid) {
			var k = trimStr(nodeUid);
			if (!k) return null;
			if (own(nodesByUid, k)) return nodesByUid[k];
			return null;
		}

		function dimsForNode(node, extra) {
			var e = isObj(extra) ? extra : {};
			return normalizeSampleDims({
				nodeUid: node.nodeUid,
				configGeneration: e.configGeneration || node.configGeneration,
				targetUrl: e.targetUrl || savedSettings.ss_basic_furl,
				method: e.method || 'webtest',
				family: e.family || '4',
				frontUid: e.frontUid !== undefined ? e.frontUid : node.frontUid,
				landingUid: e.landingUid !== undefined ? e.landingUid : node.landingUid
			});
		}

		function getCurrentNodeSample(node, optsLookup) {
			var ol = isObj(optsLookup) ? optsLookup : {};
			var methodsToTry = ol.method ? [normalizeMethod(ol.method)] : NODE_LATENCY_METHODS;
			var best = null;
			for (var i = 0; i < methodsToTry.length; i++) {
				var dims = dimsForNode(node, {
					targetUrl: ol.targetUrl || savedSettings.ss_basic_furl,
					method: methodsToTry[i],
					family: ol.family || '4',
					frontUid: ol.frontUid !== undefined ? ol.frontUid : node.frontUid,
					landingUid: ol.landingUid !== undefined ? ol.landingUid : node.landingUid,
					configGeneration: ol.configGeneration || node.configGeneration
				});
				var key = buildSampleKey(dims);
				var rec = samplesByKey[key];
				if (rec) {
					if (!best || rec.seq > best.seq) best = rec;
				}
			}
			return best;
		}

		function recordLateDiscard(reason) {
			lateDiscardedCount++;
			requestAccounting.lateDiscarded = lateDiscardedCount;
			return {accepted: false, lateDiscarded: true, reason: reason};
		}

		function recordSample(input) {
			var inp = isObj(input) ? input : {};
			var method = normalizeMethod(inp.method || 'webtest');


			/* Late response rejection by clearGeneration / targetGeneration / batchGeneration / singleSeq. */
			if (inp.clearGeneration !== undefined && inp.clearGeneration !== clearGeneration) {
				return recordLateDiscard('STALE_CLEAR_GENERATION');
			}
			if (inp.targetGeneration !== undefined && inp.targetGeneration !== targetGeneration) {
				return recordLateDiscard('STALE_TARGET_GENERATION');
			}
			if (inp.batchGeneration !== undefined && inp.batchGeneration !== batchGeneration) {
				return recordLateDiscard('STALE_BATCH_GENERATION');
			}
			if (inp.singleSeq !== undefined && singleState.running && inp.singleSeq !== singleState.singleSeq) {
				return recordLateDiscard('STALE_SINGLE_SEQ');
			}

			/* Strict service-layer isolation: service_probe updates ONLY serviceProbeState, NEVER node webtest pool;
			 * and webtest/http204/single/batch NEVER mark serviceProbeState or systemProbeState healthy! */
			if (method === 'service_probe') {
				var spCls = classifyOutcome(inp, inp.ownership || inp.runner, null);
				serviceProbeState = {
					status: spCls.state,
					healthy: spCls.state === 'ok' ? true : (spCls.isNodeConnectivityFailure ? false : null),
					lastSource: 'service_probe',
					configSource: 'loaded',
					loadedRevision: epoch.loadedRevision
				};
				return {accepted: true, layer: 'service_probe', state: spCls.state};
			}

			var node = findNode(inp.nodeUid || inp.uid);
			var targetUrl = trimStr(inp.targetUrl || inp.target || savedSettings.ss_basic_furl);
			if (inp.requireCurrentTarget !== false && targetUrl !== savedSettings.ss_basic_furl && inp.allowHistoricalTarget !== true) {
				return recordLateDiscard('TARGET_URL_MISMATCH');
			}

			var nodeUid = trimStr(inp.nodeUid || inp.uid);
			if (!nodeUid) return {accepted: false, reason: 'NODE_UID_MISSING'};

			/* Identity check when locator supplied: never allow reused locator with wrong identity! */
			if (inp.locator !== undefined && inp.locator !== null && own(nodesByLocator, String(inp.locator))) {
				var locNode = nodesByLocator[String(inp.locator)];
				if (locNode.nodeUid !== nodeUid) {
					return {accepted: false, reason: 'LOCATOR_IDENTITY_MISMATCH'};
				}
			}

			var dims = normalizeSampleDims({
				nodeUid: nodeUid,
				configGeneration: inp.configGeneration || (node ? node.configGeneration : ''),
				targetUrl: targetUrl,
				method: method,
				family: inp.family || '4',
				frontUid: inp.frontUid !== undefined ? inp.frontUid : (node ? node.frontUid : 'none'),
				landingUid: inp.landingUid !== undefined ? inp.landingUid : (node ? node.landingUid : nodeUid)
			});

			var cap = node ? node.capability : null;
			var cls = classifyOutcome(inp, inp.ownership || inp.runner, cap);
			var nowSec = isUint(inp.sampledAtSec) ? inp.sampledAtSec : (isUint(inp.monoMs) ? Math.floor(inp.monoMs / 1000) : nowSecFn());
			var monoMs = inp.omitTimestamp === true ? null : (isUint(inp.monoMs) ? inp.monoMs : (inp.sampledAtSec === null ? null : nowSec * 1000));
			var sampledAt = inp.omitTimestamp === true ? '' : (typeof inp.sampledAt === 'string' ? inp.sampledAt : (monoMs !== null ? isoFromMs(monoMs) : ''));
			var triggerMode = inp.triggerMode === 'scheduled' ? 'scheduled' : 'manual';
			var ttlSec = isUint(inp.ttlSec) && inp.ttlSec > 0 ? inp.ttlSec : resolveActiveTtlSec(savedSettings, triggerMode);

			sampleSeq++;
			var rec = {
				sampleId: trimStr(inp.sampleId) || ('lt_' + String(sampleSeq)),
				seq: isUint(inp.seq) ? inp.seq : sampleSeq,
				sampleKey: buildSampleKey(dims),
				dims: dims,
				uid: dims.nodeUid,
				nodeUid: dims.nodeUid,
				landingUid: dims.landingUid,
				frontUid: dims.frontUid,
				configGeneration: dims.configGeneration,
				targetUrl: dims.targetUrl,
				method: dims.method,
				family: dims.family,
				source: trimStr(inp.source) || 'webtest',
				protocol: trimStr(inp.protocol) || (node ? node.protocol : 'unknown'),
				connectionDigest: trimStr(inp.connectionDigest) || (node ? node.connectionDigest : 'conn:unknown'),
				chainDigest: trimStr(inp.chainDigest) || (node ? node.chainDigest : buildChainDigest(dims.frontUid, dims.landingUid)),
				configSource: 'saved',
				testedSavedRevision: node ? node.savedRevision : epoch.savedRevision,
				hasUnsavedEditAtTest: node ? node.hasUnsavedEdit : false,
				epoch: isObj(inp.epoch) ? deepClone(inp.epoch) : deepClone(epoch),
				batchId: inp.batchId !== undefined ? inp.batchId : (batchState.batchId || null),
				batchGeneration: inp.batchGeneration !== undefined ? inp.batchGeneration : batchGeneration,
				clearGeneration: clearGeneration,
				triggerMode: triggerMode,
				triggerScope: trimStr(inp.triggerScope) || (batchState.status === 'running' ? 'batch' : 'single'),
				ttlSec: ttlSec,
				sampledAtSec: monoMs !== null ? Math.floor(monoMs / 1000) : null,
				monoMs: monoMs,
				sampledAt: sampledAt,
				state: cls.state,
				latencyMs: cls.latencyMs,
				runnerVerified: cls.runnerVerified,
				isRunnerFault: cls.isRunnerFault,
				isNodeConnectivityFailure: cls.isNodeConnectivityFailure,
				code: cls.code,
				reason: redactText(cls.reason, secrets),
				cancelled: cls.state === 'cancelled'
			};

			samplesByKey[rec.sampleKey] = rec;

			/* Scoped runtime exception tracking: record on runner fault, clear ONLY on exact (nodeUid, configGeneration) ok! */
			var exKey = buildExceptionKey(dims.nodeUid, dims.configGeneration);
			if (cls.isRunnerFault) {
				runtimeExceptions[exKey] = sanitizeDisplayValue({
					nodeUid: dims.nodeUid,
					configGeneration: dims.configGeneration,
					state: cls.state,
					code: cls.code,
					reason: rec.reason,
					recordedAtSec: nowSec
				}, secrets);
			} else if (cls.state === 'ok' && cls.runnerVerified === true) {
				if (own(runtimeExceptions, exKey)) {
					delete runtimeExceptions[exKey];
				}
			}

			notifyState();
			return {accepted: true, sample: deepClone(rec)};
		}

		function setFeatureEnabled(enabled) {
			featureEnabled = Boolean(enabled);
			var nextVal = featureEnabled ? '2' : '0';
			savedSettings.ss_basic_latency_val = nextVal;
			draftSettings.ss_basic_latency_val = nextVal;
			syncScheduledTask();
			if (!featureEnabled) {
				if (batchState.status === 'running') {
					stopBatch();
				}
				singleState.running = false;
				singleState.nodeUid = null;
				stopPollingTimers();
			} else {
				ensurePollingState();
			}
			notifyState();
			return {ok: true, featureEnabled: featureEnabled, ss_basic_latency_val: nextVal};
		}

		function invalidateInFlight() {
			if (batchState && batchState.status === 'running') stopBatch();
			if (singleState && singleState.running) {
				singleSeq++;
				singleState.running = false;
				singleState.nodeUid = null;
				ensurePollingState();
			}
		}

		function matchesDispatch(raw, node, method, family, target) {
			return node && (raw.nodeUid === undefined || raw.nodeUid === node.nodeUid) &&
				(raw.uid === undefined || raw.uid === node.nodeUid) &&
				(raw.locator === undefined || String(raw.locator) === String(node.locator)) &&
				(raw.method === undefined || normalizeMethod(raw.method) === method) &&
				(raw.family === undefined || normalizeFamily(raw.family) === family) &&
				(raw.targetUrl === undefined || raw.targetUrl === target) &&
				(raw.target === undefined || raw.target === target) &&
				(raw.configGeneration === undefined || raw.configGeneration === node.configGeneration) &&
				(raw.frontUid === undefined || normalizeFrontUid(raw.frontUid) === node.frontUid) &&
				(raw.landingUid === undefined || raw.landingUid === node.landingUid);
		}

		function startSingleTest(nodeUid, optsSingle) {
			var os = isObj(optsSingle) ? optsSingle : {};
			if (!featureEnabled) return {ok: false, code: 'FEATURE_DISABLED', reason: '延迟测试功能已关闭'};
			if (batchState.status === 'running' || batchState.status === 'stopping') {
				return {ok: false, code: 'BATCH_RUNNING', reason: '批量测速进行中，请稍后再试'};
			}
			var node = findNode(nodeUid);
			if (!node) return {ok: false, code: 'NODE_NOT_FOUND', reason: '未找到指定节点身份'};
			if (singleState.running && singleState.nodeUid === node.nodeUid) {
				return {ok: false, deduplicated: true, code: 'SINGLE_ALREADY_RUNNING', reason: '该节点正在测速中'};
			}
			if (singleState.running) {
				return {ok: false, code: 'SINGLE_BUSY', reason: '已有单节点测速进行中'};
			}
			var probeMethod = normalizeMethod(os.method || 'webtest');
			if (!includes(NODE_LATENCY_METHODS, probeMethod)) return {ok: false, code: 'INVALID_NODE_METHOD'};
			if (!node.capability.supported) {
				var unsup = recordSample({
					nodeUid: node.nodeUid,
					method: probeMethod,
					triggerScope: 'single',
					family: os.family || '4',
					state: 'static_unsupported',
					code: node.capability.code,
					reason: node.capability.reason,
					clearGeneration: clearGeneration,
					targetGeneration: targetGeneration
				});
				return {ok: false, code: 'STATIC_UNSUPPORTED', state: 'static_unsupported', reason: node.capability.reason, sample: unsup.sample};
			}
			if (!node.configCheck.valid) {
				var inv = recordSample({
					nodeUid: node.nodeUid,
					method: probeMethod,
					triggerScope: 'single',
					family: os.family || '4',
					state: 'config_invalid',
					code: node.configCheck.code,
					reason: node.configCheck.reason,
					ownership: {configValid: false, code: node.configCheck.code, reason: node.configCheck.reason},
					clearGeneration: clearGeneration,
					targetGeneration: targetGeneration
				});
				return {ok: false, code: 'CONFIG_INVALID', state: 'config_invalid', isRunnerFault: true, isNodeConnectivityFailure: false, sample: inv.sample};
			}

			/* Fail closed in browser PR1 mode when no live runner is wired and deferExecution is not requested! */
			if (!runnerHook && os.deferExecution !== true) {
				lastNotice = '当前浏览器视图尚未接入实机测速执行器（PR1 边界），保留既有样本且不记节点连通失败。';
				notifyState();
				return {
					ok: false,
					code: 'RUNNER_UNAVAILABLE',
					state: 'runner_unavailable',
					isRunnerFault: true,
					isNodeConnectivityFailure: false,
					reason: lastNotice
				};
			}

			singleSeq++;
			requestAccounting.activeSingleLaunches++;
			singleState = {
				running: true,
				nodeUid: node.nodeUid,
				singleSeq: singleSeq,
				clearGeneration: clearGeneration,
				targetGeneration: targetGeneration,
				targetUrl: savedSettings.ss_basic_furl,
				method: probeMethod,
				family: normalizeFamily(os.family || '4')
			};
			ensurePollingState();
			notifyState();

			var token = {
				singleSeq: singleState.singleSeq,
				clearGeneration: singleState.clearGeneration,
				targetGeneration: singleState.targetGeneration,
				targetUrl: singleState.targetUrl,
				nodeUid: node.nodeUid,
				configGeneration: node.configGeneration,
				configSource: 'saved',
				savedRevision: node.savedRevision,
				method: probeMethod,
				triggerScope: 'single'
			};

			if (runnerHook && os.deferExecution !== true) {
				runProbe({kind: 'single', node: deepClone(node), token: deepClone(token), settings: deepClone(savedSettings)},
					function(result) { ingestSingleResult(token, result); });
			}
			return {ok: true, token: token};
		}

		function ingestSingleResult(token, rawResult) {
			var tk = isObj(token) ? token : {};
			if (tk.clearGeneration !== clearGeneration) {
				return recordLateDiscard('STALE_CLEAR_GENERATION');
			}
			if (tk.targetGeneration !== targetGeneration) {
				return recordLateDiscard('STALE_TARGET_GENERATION');
			}
			if (!singleState.running || tk.singleSeq !== singleState.singleSeq || tk.nodeUid !== singleState.nodeUid) {
				return recordLateDiscard('STALE_SINGLE_SEQ');
			}
			var raw = isObj(rawResult) ? rawResult : {state: rawResult};
			var current = findNode(singleState.nodeUid);
			if (!matchesDispatch(raw, current, singleState.method, singleState.family, singleState.targetUrl) ||
				tk.targetUrl !== singleState.targetUrl || tk.configGeneration !== current.configGeneration) {
				invalidateInFlight();
				notifyState();
				return recordLateDiscard('SINGLE_CONTEXT_MISMATCH');
			}
			var merged = deepClone(raw);
			merged.nodeUid = current.nodeUid;
			merged.configGeneration = current.configGeneration;
			merged.targetUrl = singleState.targetUrl;
			merged.method = singleState.method;
			merged.family = singleState.family;
			merged.batchId = null;
			merged.clearGeneration = tk.clearGeneration;
			merged.targetGeneration = tk.targetGeneration;
			merged.singleSeq = tk.singleSeq;
			merged.triggerScope = 'single';
			merged.triggerMode = merged.triggerMode === 'scheduled' ? 'scheduled' : 'manual';

			var res = recordSample(merged);
			singleState.running = false;
			singleState.nodeUid = null;
			ensurePollingState();
			notifyState();
			return res;
		}

		function startBatch(optsBatch) {
			var ob = isObj(optsBatch) ? optsBatch : {};
			if (singleState.running) return {ok: false, code: 'SINGLE_BUSY'};
			if (!includes(NODE_LATENCY_METHODS, normalizeMethod(ob.method || 'webtest'))) return {ok: false, code: 'INVALID_NODE_METHOD'};
			if (!featureEnabled) {
				if (ob.enableIfDisabled === true) {
					setFeatureEnabled(true);
				} else {
					return {ok: false, code: 'FEATURE_DISABLED', reason: '延迟测试功能已关闭'};
				}
			}
			if (batchState.status === 'running' || batchState.status === 'stopping') {
				return {
					ok: false,
					deduplicated: true,
					code: 'BATCH_ALREADY_RUNNING',
					batchId: batchState.batchId,
					batchGeneration: batchState.batchGeneration
				};
			}
			if (nodes.length === 0) {
				return {ok: false, code: 'NO_NODES', reason: '当前没有可测速节点'};
			}
			/* Fail closed in browser PR1 mode when no live runner is wired and deferExecution is not requested! */
			if (!runnerHook && ob.deferExecution !== true) {
				lastNotice = '当前浏览器视图尚未接入实机批量测速执行器（PR1 边界），保留既有样本且不使节点滞留排队。';
				notifyState();
				return {
					ok: false,
					code: 'RUNNER_UNAVAILABLE',
					state: 'runner_unavailable',
					isRunnerFault: true,
					isNodeConnectivityFailure: false,
					reason: lastNotice
				};
			}

			batchGeneration++;
			requestAccounting.activeBatchLaunches++;
			/* Interactive / manual batch ALWAYS defaults to triggerMode='manual' (900s TTL); scheduled runs pass 'scheduled' explicitly! */
			var triggerMode = ob.triggerMode === 'scheduled' ? 'scheduled' : 'manual';
			var targetUrl = savedSettings.ss_basic_furl;
			var family = normalizeFamily(ob.family || '4');
			var probeMethod = normalizeMethod(ob.method || 'webtest');
			var batchId = 'batch_' + String(batchGeneration);
			var items = Object.create(null);
			var queue = [];
			var completed = 0;
			var unsupportedCount = 0;
			var runnerFaultCount = 0;

			for (var i = 0; i < nodes.length; i++) {
				var node = nodes[i];
				if (!node.capability.supported) {
					completed++;
					unsupportedCount++;
					items[node.nodeUid] = {
						nodeUid: node.nodeUid,
						state: 'static_unsupported',
						code: node.capability.code,
						reason: node.capability.reason
					};
					recordSample({
						nodeUid: node.nodeUid,
						method: probeMethod,
						triggerScope: 'batch',
						family: family,
						targetUrl: targetUrl,
						batchId: batchId,
						batchGeneration: batchGeneration,
						clearGeneration: clearGeneration,
						targetGeneration: targetGeneration,
						triggerMode: triggerMode,
						state: 'static_unsupported',
						code: node.capability.code,
						reason: node.capability.reason
					});
				} else if (!node.configCheck.valid) {
					completed++;
					runnerFaultCount++;
					items[node.nodeUid] = {
						nodeUid: node.nodeUid,
						state: 'config_invalid',
						code: node.configCheck.code,
						reason: node.configCheck.reason,
						isRunnerFault: true,
						isNodeConnectivityFailure: false
					};
					recordSample({
						nodeUid: node.nodeUid,
						method: probeMethod,
						triggerScope: 'batch',
						family: family,
						targetUrl: targetUrl,
						batchId: batchId,
						batchGeneration: batchGeneration,
						clearGeneration: clearGeneration,
						targetGeneration: targetGeneration,
						triggerMode: triggerMode,
						state: 'config_invalid',
						code: node.configCheck.code,
						reason: node.configCheck.reason,
						ownership: {configValid: false, code: node.configCheck.code, reason: node.configCheck.reason}
					});
				} else {
					items[node.nodeUid] = {nodeUid: node.nodeUid, state: 'queued', code: 'QUEUED', reason: ''};
					queue.push(node.nodeUid);
				}
			}

			var initialStatus = queue.length === 0 ? 'completed' : 'running';
			batchState = {
				status: initialStatus,
				batchId: batchId,
				batchGeneration: batchGeneration,
				clearGeneration: clearGeneration,
				targetGeneration: targetGeneration,
				targetUrl: targetUrl,
				family: family,
				method: probeMethod,
				triggerMode: triggerMode,
				dispatchHalted: initialStatus !== 'running',
				total: nodes.length,
				completed: completed,
				okCount: 0,
				nodeFailureCount: 0,
				runnerFaultCount: runnerFaultCount,
				unsupportedCount: unsupportedCount,
				stoppedCount: 0,
				items: items,
				queue: queue,
				startedAtSec: nowSecFn(),
				finishedAtSec: initialStatus === 'completed' ? nowSecFn() : null
			};

			ensurePollingState();
			notifyState();

			if (runnerHook && ob.deferExecution !== true && batchState.status === 'running') {
				runBatchWithRunner(batchState.batchGeneration);
			}

			return {
				ok: true,
				batchId: batchState.batchId,
				batchGeneration: batchState.batchGeneration,
				triggerMode: batchState.triggerMode,
				total: batchState.total,
				queued: batchState.queue.length
			};
		}

		function runnerFailure() {
			return {state: 'process_not_ready', code: 'RUNNER_EXCEPTION', reason: '测速执行器未返回有效结果',
				ownership: {frameworkOk: false}};
		}

		// Complete exactly once, including rejecting thenables. Never publish driver error text.
		function runProbe(request, receive) {
			var finished = false;
			function settle(value) {
				if (finished) return;
				finished = true;
				receive(value === null || value === undefined ? runnerFailure() : value);
			}
			try {
				var result = runnerHook(request);
				if (result && typeof result.then === 'function') {
					result.then(settle, function() { settle(runnerFailure()); });
				} else {
					settle(result);
				}
			} catch (e) {
				if (finished) throw e;
				settle(runnerFailure());
			}
		}

		function dispatchBatchNode(gen, node) {
			var synchronous = true;
			var uid = node.nodeUid;
			runProbe({
				kind: 'batch', batchId: batchState.batchId, batchGeneration: gen,
				node: deepClone(node), settings: deepClone(savedSettings)
			}, function(result) {
				if (isObj(result) && gen === batchGeneration &&
					((result.clearGeneration !== undefined && result.clearGeneration !== clearGeneration) ||
					(result.targetGeneration !== undefined && result.targetGeneration !== targetGeneration))) {
					recordLateDiscard('BATCH_CONTEXT_MISMATCH');
					result = runnerFailure();
				}
				var accepted = ingestBatchResult(gen, uid, result);
				if (!synchronous && accepted.accepted) runBatchWithRunner(gen);
			});
			synchronous = false;
		}

		function runBatchWithRunner(expectedGen) {
			while (batchState.status === 'running' &&
				!batchState.dispatchHalted &&
				batchState.batchGeneration === expectedGen &&
				batchState.queue.length > 0) {
				var nextUid = batchState.queue[0];
				var node = findNode(nextUid);
				if (!node) { stopBatch(); return; }
				batchState.items[nextUid] = {nodeUid: nextUid, state: 'testing', code: 'TESTING', reason: ''};
				dispatchBatchNode(expectedGen, node);
				if (batchState.queue[0] === nextUid) return;
			}
		}

		function markBatchNodeTesting(expectedGen, nodeUid) {
			if (batchState.status !== 'running' || batchState.dispatchHalted || batchState.batchGeneration !== expectedGen) {
				return recordLateDiscard('STALE_BATCH_GENERATION');
			}
			var uid = trimStr(nodeUid);
			if (!own(batchState.items, uid)) return {accepted: false, reason: 'NODE_NOT_IN_BATCH'};
			if (batchState.items[uid].state === 'queued') {
				batchState.items[uid] = {nodeUid: uid, state: 'testing', code: 'TESTING', reason: ''};
				notifyState();
			}
			return {accepted: true};
		}

		function ingestBatchResult(expectedGen, nodeUid, rawResult) {
			if (batchState.batchGeneration !== expectedGen || batchState.status !== 'running' || batchState.dispatchHalted) {
				return recordLateDiscard('STALE_BATCH_GENERATION');
			}
			var raw = isObj(rawResult) ? rawResult : {state: rawResult};
			if (raw.clearGeneration !== undefined && raw.clearGeneration !== clearGeneration) {
				return recordLateDiscard('STALE_CLEAR_GENERATION');
			}
			if (raw.targetGeneration !== undefined && raw.targetGeneration !== targetGeneration) {
				return recordLateDiscard('STALE_TARGET_GENERATION');
			}
			var uid = trimStr(nodeUid || raw.nodeUid || raw.uid);
			if (!own(batchState.items, uid)) return {accepted: false, reason: 'NODE_NOT_IN_BATCH'};

			var qIdx = batchState.queue.indexOf(uid);
			if (qIdx === -1) {
				return {accepted: false, duplicate: true, reason: 'DUPLICATE_BATCH_RESULT', batch: getBatchProgress()};
			}
			if (!matchesDispatch(raw, findNode(uid), batchState.method, batchState.family, batchState.targetUrl)) {
				recordLateDiscard('BATCH_CONTEXT_MISMATCH');
				raw = runnerFailure();
			}
			var merged = deepClone(raw);
			merged.nodeUid = uid;
			merged.targetUrl = batchState.targetUrl;
			merged.family = batchState.family;
			merged.method = batchState.method;
			merged.batchId = batchState.batchId;
			merged.batchGeneration = expectedGen;
			merged.clearGeneration = batchState.clearGeneration;
			merged.targetGeneration = batchState.targetGeneration;
			merged.triggerScope = 'batch';
			merged.triggerMode = batchState.triggerMode;
			var res = recordSample(merged);
			if (!res.accepted) return res;
			if (expectedGen !== batchGeneration || batchState.status !== 'running') return recordLateDiscard('STALE_BATCH_GENERATION');
			batchState.queue.splice(qIdx, 1);

			var s = res.sample;
			batchState.items[uid] = {
				nodeUid: uid,
				state: s.state,
				latencyMs: s.latencyMs,
				code: s.code,
				reason: s.reason,
				isRunnerFault: s.isRunnerFault,
				isNodeConnectivityFailure: s.isNodeConnectivityFailure
			};
			batchState.completed++;
			if (s.state === 'ok') batchState.okCount++;
			else if (s.isNodeConnectivityFailure) batchState.nodeFailureCount++;
			else if (s.isRunnerFault) batchState.runnerFaultCount++;
			else if (s.state === 'static_unsupported') batchState.unsupportedCount++;

			if (batchState.queue.length === 0) {
				batchState.status = 'completed';
				batchState.dispatchHalted = true;
				batchState.finishedAtSec = nowSecFn();
				ensurePollingState();
			}
			notifyState();
			return {accepted: true, sample: s, batch: getBatchProgress()};
		}

		function stopBatch() {
			if (batchState.status !== 'running') {
				return {ok: false, code: 'NOT_RUNNING', reason: '当前没有运行中的批量测速'};
			}
			requestAccounting.batchStops++;
			var prevGen = batchState.batchGeneration;
			batchGeneration++;
			batchState.dispatchHalted = true;
			batchState.status = 'stopped';
			batchState.finishedAtSec = nowSecFn();
			var remaining = batchState.queue.slice();
			batchState.queue = [];
			for (var i = 0; i < remaining.length; i++) {
				var uid = remaining[i];
				batchState.items[uid] = {
					nodeUid: uid,
					state: 'stopped',
					code: 'STOPPED',
					reason: '批量测速已停止'
				};
				batchState.stoppedCount++;
			}
			ensurePollingState();
			lastNotice = '已停止批量测速，剩余排队节点不再派发；已完成结果保留，单节点重测仍可用。';
			notifyState();
			return {
				ok: true,
				stoppedBatchGeneration: prevGen,
				nextBatchGeneration: batchGeneration,
				completed: batchState.completed,
				stoppedCount: batchState.stoppedCount
			};
		}

		function cancelBatch() {
			if (batchState.status !== 'running' && !batchState.batchId) {
				return {ok: false, code: 'NOT_RUNNING', reason: '当前没有可取消的批量测速'};
			}
			var bid = batchState.batchId;
			var prevGen = batchState.batchGeneration;
			if (bid) cancelledBatchIds[bid] = true;
			batchGeneration++;
			batchState.dispatchHalted = true;
			batchState.status = 'cancelled';
			batchState.finishedAtSec = nowSecFn();
			var remaining = batchState.queue.slice();
			batchState.queue = [];
			for (var i = 0; i < remaining.length; i++) {
				var uid = remaining[i];
				batchState.items[uid] = {nodeUid: uid, state: 'cancelled', code: 'CANCELLED', reason: '批量测速已取消'};
			}
			var keys = Object.keys(samplesByKey);
			for (var k = 0; k < keys.length; k++) {
				var rec = samplesByKey[keys[k]];
				if (rec && bid && rec.batchId === bid) {
					rec.cancelled = true;
					rec.state = 'cancelled';
					rec.code = 'CANCELLED';
					rec.latencyMs = null;
					rec.runnerVerified = false;
					rec.reason = '所属测速批次已取消';
				}
			}
			ensurePollingState();
			lastNotice = '已取消当前测速批次，该批次所有样本均标记为取消且不参与故障转移选路。';
			notifyState();
			return {ok: true, cancelledBatchId: bid, cancelledBatchGeneration: prevGen, nextBatchGeneration: batchGeneration};
		}

		function clearCache() {
			requestAccounting.cacheClears++;
			clearGeneration++;
			batchGeneration++;
			singleSeq++;
			samplesByKey = Object.create(null);
			runtimeExceptions = Object.create(null);
			cancelledBatchIds = Object.create(null);
			singleState.running = false;
			singleState.nodeUid = null;
			batchState = {
				status: 'idle',
				batchId: null,
				batchGeneration: batchGeneration,
				clearGeneration: clearGeneration,
				targetGeneration: targetGeneration,
				targetUrl: savedSettings.ss_basic_furl,
				family: '4',
				method: 'webtest',
				triggerMode: 'manual',
				dispatchHalted: true,
				total: nodes.length,
				completed: 0,
				okCount: 0,
				nodeFailureCount: 0,
				runnerFaultCount: 0,
				unsupportedCount: 0,
				stoppedCount: 0,
				items: Object.create(null),
				queue: [],
				startedAtSec: null,
				finishedAtSec: null
			};
			ensurePollingState();
			lastNotice = '已清空延迟测试结果缓存（未改动任何节点配置、分流规则、草稿或代理服务）。';
			notifyState();
			return {
				ok: true,
				clearGeneration: clearGeneration,
				batchGeneration: batchGeneration
			};
		}

		/* ---------------- Settings Draft, Conditional Preservation, Preview & Independent Save ---------------- */

		function setSettingsDraft(patch) {
			if (!isObj(patch)) return getSettingsView();
			if (own(patch, 'ss_basic_latency_val')) {
				draftSettings.ss_basic_latency_val = String(patch.ss_basic_latency_val) === '0' ? '0' : '2';
			}
			if (own(patch, 'ss_basic_furl') && trimStr(patch.ss_basic_furl)) {
				draftSettings.ss_basic_furl = trimStr(patch.ss_basic_furl);
			}
			if (own(patch, 'ss_basic_curl') && trimStr(patch.ss_basic_curl)) {
				draftSettings.ss_basic_curl = trimStr(patch.ss_basic_curl);
			}
			if (own(patch, 'ss_basic_lt_cru_opts')) {
				/* Switching 0 <-> 1 NEVER clears hidden branch ss_basic_lt_cru_time / ss_basic_lt_web_time! */
				draftSettings.ss_basic_lt_cru_opts = String(patch.ss_basic_lt_cru_opts) === '1' ? '1' : '0';
			}
			if (own(patch, 'ss_basic_lt_cru_time') && isValidPeriodMinutes(patch.ss_basic_lt_cru_time)) {
				draftSettings.ss_basic_lt_cru_time = String(Number(patch.ss_basic_lt_cru_time));
			}
			if (own(patch, 'ss_basic_lt_web_time') && isValidWebTimeMinutes(patch.ss_basic_lt_web_time)) {
				draftSettings.ss_basic_lt_web_time = String(Number(patch.ss_basic_lt_web_time));
			}
			if (activeSettingsPreview !== null) {
				activeSettingsPreview = buildSettingsSavePreview();
			}
			notifyState();
			return getSettingsView();
		}

		function formatFieldForDisplay(field, val) {
			if (field === 'ss_basic_furl' || field === 'ss_basic_curl') {
				return redactUrlForDisplay(val, secrets);
			}
			return redactText(val, secrets);
		}

		function buildSettingsSavePreview() {
			var changes = [];
			for (var i = 0; i < SETTINGS_KEYS.length; i++) {
				var k = SETTINGS_KEYS[i];
				if (draftSettings[k] !== savedSettings[k]) {
					var beforeSafe = formatFieldForDisplay(k, savedSettings[k]);
					var afterSafe = formatFieldForDisplay(k, draftSettings[k]);
					changes.push({
						field: k,
						before: beforeSafe,
						after: afterSafe,
						beforeDisplay: beforeSafe,
						afterDisplay: afterSafe
					});
				}
			}
			var redactedNext = {
				ss_basic_latency_val: draftSettings.ss_basic_latency_val,
				ss_basic_furl: formatFieldForDisplay('ss_basic_furl', draftSettings.ss_basic_furl),
				ss_basic_curl: formatFieldForDisplay('ss_basic_curl', draftSettings.ss_basic_curl),
				ss_basic_lt_cru_opts: draftSettings.ss_basic_lt_cru_opts,
				ss_basic_lt_cru_time: draftSettings.ss_basic_lt_cru_time,
				ss_basic_lt_web_time: draftSettings.ss_basic_lt_web_time
			};
			var independentTask = null;
			if (draftsApi && typeof draftsApi.buildIndependentTask === 'function') {
				try {
					independentTask = draftsApi.buildIndependentTask({
						kind: 'latency',
						taskKey: 'latency.settings',
						params: deepClone(redactedNext)
					});
				} catch (e1) {
					independentTask = null;
				}
			}
			return {
				scope: ['latency.settings'],
				scopeOwner: '#97',
				requiresConfirm: true,
				serviceStartOrReload: false,
				commitsRouteDraft: false,
				changes: changes,
				nextValues: deepClone(redactedNext),
				displayNextValues: deepClone(redactedNext),
				independentTask: independentTask
			};
		}

		function openSettingsSavePreview() {
			activeSettingsPreview = buildSettingsSavePreview();
			notifyState();
			return deepClone(activeSettingsPreview);
		}

		function cancelSettingsSavePreview() {
			activeSettingsPreview = null;
			notifyState();
			return {ok: true, cancelled: true};
		}

		function saveSettings() {
			if (destroyed || settingsPending) return {ok: false, code: 'SETTINGS_UNAVAILABLE'};
			var preview = buildSettingsSavePreview();
			var submitted = deepClone(draftSettings);
			var generation = targetGeneration;
			function complete(ack) {
				settingsPending = false;
				if (destroyed || generation !== targetGeneration) return {ok: false, code: 'SETTINGS_RELOAD_REQUIRED'};
				var accepted = ack === true || (isObj(ack) && ack.ok === true &&
					(ack.state === undefined || ack.state === 'succeeded') && ack.saved !== false);
				if (!accepted) {
					lastNotice = '测速设置保存失败，原计划不变。';
					notifyState();
					return {ok: false, code: 'SETTINGS_SAVE_FAILED'};
				}
				return applySettings(submitted, preview);
			}
			if (onSettingsSave) {
				var acknowledgement;
				settingsPending = true;
				try {
					acknowledgement = onSettingsSave({
						scope: ['latency.settings'], changes: deepClone(preview.changes), values: deepClone(draftSettings),
						commitsRouteDraft: false, serviceStartOrReload: false, independentTask: preview.independentTask
					});
				} catch (err) {
					acknowledgement = false;
				}
				if (acknowledgement && typeof acknowledgement.then === 'function') {
					return Promise.resolve(acknowledgement).then(complete, function() { return complete(false); });
				}
				// A synchronous recording hook can return the new array length.
				if (typeof acknowledgement === 'number' && acknowledgement > 0 && Math.floor(acknowledgement) === acknowledgement && isFinite(acknowledgement)) return complete(true);
				return complete(acknowledgement);
			}
			return complete(true);
		}

		function applySettings(submitted, preview) {
			stopPollingTimers();
			var prevFurl = savedSettings.ss_basic_furl;
			var prevCurl = savedSettings.ss_basic_curl;
			requestAccounting.settingsSaves++;
			savedSettings = submitted;
			featureEnabled = savedSettings.ss_basic_latency_val !== '0';
			activeSettingsPreview = null;
			if (!featureEnabled) {
				if (batchState.status === 'running') stopBatch();
				singleState.running = false;
				singleState.nodeUid = null;
				stopPollingTimers();
			}
			var targetChanged = savedSettings.ss_basic_furl !== prevFurl;
			var urlSynced = targetChanged || savedSettings.ss_basic_curl !== prevCurl;
			if (targetChanged) {
				targetGeneration++;
				if (batchState.status === 'running') {
					batchGeneration++;
					batchState.dispatchHalted = true;
					batchState.status = 'stopped';
					batchState.queue = [];
				}
				if (singleState.running) {
					singleSeq++;
					singleState.running = false;
					singleState.nodeUid = null;
				}
			}
			syncScheduledTask();
			if (urlSynced) {
				notifyUrlSync({
					source: 'speed',
					furl: savedSettings.ss_basic_furl,
					curl: savedSettings.ss_basic_curl,
					targetGeneration: targetGeneration
				});
			}
			ensurePollingState();
			lastNotice = onSettingsSave ? '已提交独立测速设置，请以回读结果为准。' : '设置仅在本次会话生效，未写入路由器。';
			if (targetChanged) lastNotice += '已隔离旧目标的样本。';
			notifyState();
			return {
				ok: true,
				scope: ['latency.settings'],
				changes: preview.changes,
				targetChanged: targetChanged,
				targetGeneration: targetGeneration,
				settings: getSettingsView()
			};
		}

		function syncUrlsFromChecks(payload) {
			var p = isObj(payload) ? payload : {};
			var nextFurl = trimStr(p.furl !== undefined ? p.furl : p.ss_basic_furl);
			var nextCurl = trimStr(p.curl !== undefined ? p.curl : p.ss_basic_curl);
			var targetChanged = false;
			var urlChanged = false;
			if (nextFurl && nextFurl !== savedSettings.ss_basic_furl) {
				savedSettings.ss_basic_furl = nextFurl;
				draftSettings.ss_basic_furl = nextFurl;
				targetChanged = true;
				urlChanged = true;
			}
			if (nextCurl && nextCurl !== savedSettings.ss_basic_curl) {
				savedSettings.ss_basic_curl = nextCurl;
				draftSettings.ss_basic_curl = nextCurl;
				urlChanged = true;
			}
			if (urlChanged) {
				targetGeneration++;
				if (batchState.status === 'running') {
					batchGeneration++;
					batchState.dispatchHalted = true;
					batchState.status = 'stopped';
					batchState.queue = [];
				}
				if (singleState.running) {
					singleSeq++;
					singleState.running = false;
					singleState.nodeUid = null;
					singleState.targetUrl = null;
				}
				ensurePollingState();
			}
			notifyState();
			return {
				ok: true,
				targetChanged: targetChanged,
				targetGeneration: targetGeneration,
				furl: redactUrlForDisplay(savedSettings.ss_basic_furl, secrets),
				curl: redactUrlForDisplay(savedSettings.ss_basic_curl, secrets)
			};
		}

		/* ---------------- #83 Eligibility Gate & #109 Health Sample Projection ---------------- */

		function toHealthSample(rec, optsConv) {
			var oc = isObj(optsConv) ? optsConv : {};
			if (!isObj(rec)) return null;
			var resultStr = 'fail';
			var layerStr = 'none';
			if (rec.state === 'ok') {
				resultStr = 'ok';
				layerStr = 'none';
			} else if (rec.state === 'cancelled') {
				resultStr = 'canceled';
				layerStr = 'none';
			} else if (rec.isRunnerFault) {
				resultStr = 'fail';
				layerStr = 'runner';
			} else if (rec.state === 'timeout') {
				resultStr = 'timeout';
				layerStr = 'transport';
			} else {
				resultStr = 'fail';
				layerStr = 'transport';
			}
			return {
				sampleId: rec.sampleId,
				seq: rec.seq,
				batchId: rec.batchId || null,
				epoch: deepClone(oc.epoch || rec.epoch || epoch),
				source: oc.source || 'webtest',
				uid: rec.nodeUid,
				target: rec.targetUrl,
				family: rec.family,
				method: oc.healthMethod || rec.method,
				protocol: rec.protocol,
				connectionDigest: rec.connectionDigest,
				chainDigest: rec.chainDigest,
				sampledAt: rec.sampledAt,
				monoMs: rec.monoMs,
				result: resultStr,
				latencyMs: rec.state === 'ok' ? rec.latencyMs : null,
				layer: layerStr
			};
		}

		function getEligibleSamplesForFailover(nowSecOrOpts, extraOpts) {
			var optsElig = isObj(nowSecOrOpts) ? deepClone(nowSecOrOpts) : mergeSimple({nowSec: nowSecOrOpts}, extraOpts);
			var nowSec = isUint(optsElig.nowSec) ? optsElig.nowSec : (isUint(optsElig.nowMs) ? Math.floor(optsElig.nowMs / 1000) : nowSecFn());
			var nowMs = isUint(optsElig.nowMs) ? optsElig.nowMs : nowSec * 1000;
			var explicitPeriodSec = isUint(optsElig.periodSec) && optsElig.periodSec > 0 ? optsElig.periodSec
				: (isUint(optsElig.ttlSec) && optsElig.ttlSec > 0 ? optsElig.ttlSec : null);
			var defaultTtl = explicitPeriodSec || resolveActiveTtlSec(savedSettings);
			var targetUrl = trimStr(optsElig.targetUrl || savedSettings.ss_basic_furl);
			var family = normalizeFamily(optsElig.family || '4');
			var method = optsElig.method ? normalizeMethod(optsElig.method) : null;
			var requiredBatchId = trimStr(optsElig.batchId);
			var curEpoch = optsElig.epoch !== undefined ? optsElig.epoch : epoch;
			var systemUid = trimStr(optsElig.systemUid || optsElig.system);
			var shuntRequired = optsElig.shuntRequired === true;
			var configEquivalent = optsElig.configEquivalent === true;
			var evalOrder = Array.isArray(optsElig.order) && optsElig.order.length ? optsElig.order : nodes.map(function(n) { return n.nodeUid; });

			var eligible = [];
			var rejected = [];
			var healthCandidates = [];
			var healthMeta = {};

			for (var oi = 0; oi < evalOrder.length; oi++) {
				var uid = trimStr(evalOrder[oi]);
				if (!uid) continue;
				if (systemUid && uid === systemUid) {
					rejected.push({uid: uid, reason: 'SELF'});
					continue;
				}
				var node = findNode(uid);
				if (!node) {
					rejected.push({uid: uid, reason: 'MISSING'});
					continue;
				}
				if (!node.capability.supported || (shuntRequired && !node.capability.shunt)) {
					rejected.push({uid: uid, reason: 'INCOMPATIBLE'});
					continue;
				}
				if (!node.configCheck.valid) {
					rejected.push({uid: uid, reason: 'CONFIG_INVALID'});
					continue;
				}
				if (!node.chainValid) {
					rejected.push({uid: uid, reason: node.chainErrorCode || 'LINK_INVALID'});
					continue;
				}

				healthMeta[uid] = {
					protocol: node.protocol,
					connectionDigest: node.connectionDigest,
					chainDigest: node.chainDigest,
					sampleSource: 'webtest'
				};

				var matching = [];
				var keys = Object.keys(samplesByKey);
				for (var ki = 0; ki < keys.length; ki++) {
					var s = samplesByKey[keys[ki]];
					if (s && s.nodeUid === uid) matching.push(s);
				}
				if (!matching.length) {
					rejected.push({uid: uid, reason: 'NO_FRESH_SAMPLE'});
					continue;
				}

				/* Partition samples into current-identity bucket vs mismatched buckets (never degrade across dimensions). */
				var inBucket = [];
				var mismatchReason = 'NO_FRESH_SAMPLE';
				for (var si2 = 0; si2 < matching.length; si2++) {
					var cand = matching[si2];
					var mRsn = null;
					if (cand.clearGeneration !== clearGeneration) mRsn = 'STALE_CLEAR_GENERATION';
					else if (requiredBatchId && cand.batchId !== requiredBatchId) mRsn = 'STALE_BATCH';
					else if (cand.targetUrl !== targetUrl) mRsn = 'TARGET_MISMATCH';
					else if (method !== null && cand.method !== method) mRsn = 'METHOD_MISMATCH';
					else if (cand.family !== family) mRsn = 'FAMILY_MISMATCH';
					else if (cand.frontUid !== node.frontUid || cand.landingUid !== node.landingUid || cand.chainDigest !== node.chainDigest) mRsn = 'CHAIN_MISMATCH';
					else if (cand.configGeneration !== node.configGeneration || cand.connectionDigest !== node.connectionDigest) mRsn = 'CONNECTION_MISMATCH';
					else if (cand.protocol !== node.protocol) mRsn = 'PROTOCOL_MISMATCH';
					else if (curEpoch !== null && !epochMatchesForEligibility(cand.epoch, curEpoch, configEquivalent)) mRsn = 'OLD_GENERATION';
					if (mRsn) mismatchReason = mRsn;
					else inBucket.push(cand);
				}

				if (!inBucket.length) {
					rejected.push({uid: uid, reason: mismatchReason});
					continue;
				}

				/* Evaluate the LATEST sample in the node's current bucket so newer faults/cancellations never degrade to older ok samples! */
				inBucket.sort(function(a, b) {
					if (isUint(a.monoMs) && isUint(b.monoMs) && a.monoMs !== b.monoMs) return a.monoMs - b.monoMs;
					return a.seq - b.seq;
				});
				var latest = inBucket[inBucket.length - 1];
				var sampleTtl = effectiveTtlForSample(latest, savedSettings, explicitPeriodSec);

				if (latest.cancelled === true || latest.state === 'cancelled' || (latest.batchId && cancelledBatchIds[latest.batchId])) {
					rejected.push({uid: uid, reason: 'CANCELED'});
					continue;
				}
				if (latest.isRunnerFault === true || latest.runnerVerified !== true) {
					rejected.push({uid: uid, reason: 'RUNNER_NOT_VERIFIED'});
					continue;
				}
				var tc = checkSampleExpiry(latest, {nowMs: nowMs, ttlSec: sampleTtl});
				if (!tc.valid) {
					rejected.push({uid: uid, reason: tc.reason});
					continue;
				}
				if (latest.state !== 'ok' || !isUint(latest.latencyMs)) {
					rejected.push({uid: uid, reason: 'NO_SUCCESS'});
					continue;
				}
				eligible.push({
					uid: uid,
					nodeUid: uid,
					latencyMs: latest.latencyMs,
					orderIdx: oi,
					sampleId: latest.sampleId,
					sampleKey: latest.sampleKey,
					ttlSec: sampleTtl,
					ageMs: nowMs - latest.monoMs,
					sample: deepClone(latest)
				});
				healthCandidates.push(toHealthSample(latest));
			}

			eligible.sort(function(a, b) {
				if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
				return a.orderIdx - b.orderIdx;
			});

			return {
				nowSec: nowSec,
				nowMs: nowMs,
				ttlSec: defaultTtl,
				targetUrl: targetUrl,
				family: family,
				eligible: eligible,
				rejected: rejected,
				bestCandidate: eligible.length ? eligible[0] : null,
				healthCandidates: healthCandidates,
				healthMeta: healthMeta
			};
		}

		/* ---------------- Views & Read-Only Projections (#nodes, #speed, #checks) ---------------- */

		function makeNodeProjectionRow(node, targetUrl, family, runtimeEx, overrides) {
			var ov = isObj(overrides) ? overrides : {};
			var st = ov.state || 'untested';
			var ms = ov.latencyMs !== undefined ? ov.latencyMs : null;
			var effTarget = ov.targetUrl || targetUrl;
			return {
				nodeUid: node.nodeUid,
				locator: node.locator,
				name: redactText(node.name, secrets),
				protocolName: node.protocolName,
				frontUid: node.frontUid,
				landingUid: node.landingUid,
				configGeneration: node.configGeneration,
				configSource: 'saved',
				savedRevision: node.savedRevision,
				hasUnsavedEdit: node.hasUnsavedEdit,
				unsavedEditNotice: node.unsavedEditNotice,
				sampleKey: ov.sampleKey ? redactText(ov.sampleKey, secrets) : null,
				sampleId: ov.sampleId || null,
				targetUrl: redactUrlForDisplay(effTarget, secrets),
				targetUrlDisplay: redactUrlForDisplay(effTarget, secrets),
				method: ov.method || 'webtest',
				family: ov.family || family,
				sampledAt: ov.sampledAt || '',
				sampledAtSec: ov.sampledAtSec !== undefined ? ov.sampledAtSec : null,
				state: st,
				sampleState: st,
				latencyMs: ms,
				displayText: formatOutcomeLabel(st, ms),
				reason: redactText(ov.reason || '', secrets),
				ageSec: ov.ageSec !== undefined ? ov.ageSec : null,
				ttlSec: ov.ttlSec !== undefined ? ov.ttlSec : null,
				isRunnerFault: ov.isRunnerFault === true,
				isNodeConnectivityFailure: ov.isNodeConnectivityFailure === true,
				eligibleForFailover: ov.eligibleForFailover === true,
				runtimeException: runtimeEx ? sanitizeDisplayValue(runtimeEx, secrets) : null
			};
		}

		function getNodeProjection(node, nowSec, optsProj) {
			var op = isObj(optsProj) ? optsProj : {};
			var targetUrl = trimStr(op.targetUrl || savedSettings.ss_basic_furl);
			var family = normalizeFamily(op.family || '4');
			var bItem = own(batchState.items, node.nodeUid) ? batchState.items[node.nodeUid] : null;
			var exKey = buildExceptionKey(node.nodeUid, node.configGeneration);
			var runtimeEx = own(runtimeExceptions, exKey) ? deepClone(runtimeExceptions[exKey]) : null;

			if (!node.capability.supported) {
				return makeNodeProjectionRow(node, targetUrl, family, runtimeEx, {
					state: 'static_unsupported',
					reason: node.capability.reason
				});
			}

			if (singleState.running && singleState.nodeUid === node.nodeUid) {
				return makeNodeProjectionRow(node, targetUrl, family, runtimeEx, {
					state: 'testing',
					method: singleState.method
				});
			}

			if (batchState.status === 'running' && bItem && includes(TRANSIENT_STATES, bItem.state)) {
				return makeNodeProjectionRow(node, targetUrl, family, runtimeEx, {
					state: bItem.state,
					method: batchState.method
				});
			}

			var rec = getCurrentNodeSample(node, {
				targetUrl: targetUrl,
				family: family,
				method: op.method,
				frontUid: op.frontUid,
				landingUid: op.landingUid,
				configGeneration: op.configGeneration
			});
			if (!rec) {
				var st0 = (bItem && bItem.state === 'stopped') ? 'stopped' : 'untested';
				return makeNodeProjectionRow(node, targetUrl, family, runtimeEx, {
					state: st0,
					reason: st0 === 'stopped' ? '批量测速已停止' : ''
				});
			}

			var sampleTtl = effectiveTtlForSample(rec, savedSettings, null);
			var exp = checkSampleExpiry(rec, {nowSec: nowSec, ttlSec: sampleTtl});
			var effState = rec.state;
			var effReason = rec.reason;
			var eligible = false;
			if (rec.state === 'ok') {
				if (exp.reason === 'NO_TIME') {
					effState = 'no_timestamp';
					effReason = '样本缺失时间戳，不可参与有效判定或故障转移';
				} else if (exp.reason === 'FUTURE_SAMPLE') {
					effState = 'clock_skew';
					effReason = '样本时间晚于当前时钟（时钟偏差）';
				} else if (exp.expired) {
					effState = 'expired';
					effReason = '样本已超过有效期 (' + String(sampleTtl) + 's)';
				} else if (rec.runnerVerified && !rec.cancelled && rec.clearGeneration === clearGeneration) {
					eligible = true;
				}
			}

			return makeNodeProjectionRow(node, targetUrl, family, runtimeEx, {
				sampleKey: rec.sampleKey,
				sampleId: rec.sampleId,
				targetUrl: rec.targetUrl,
				method: rec.method,
				family: rec.family,
				sampledAt: rec.sampledAt,
				sampledAtSec: rec.sampledAtSec,
				state: effState,
				latencyMs: effState === 'ok' ? rec.latencyMs : null,
				reason: effReason,
				ageSec: exp.ageSec,
				ttlSec: sampleTtl,
				isRunnerFault: rec.isRunnerFault,
				isNodeConnectivityFailure: rec.isNodeConnectivityFailure,
				eligibleForFailover: eligible
			});
		}

		function getNodesProjection(nowSec, optsProj) {
			var ns = isUint(nowSec) ? nowSec : nowSecFn();
			var rows = [];
			for (var i = 0; i < nodes.length; i++) {
				rows.push(getNodeProjection(nodes[i], ns, optsProj));
			}
			return {
				nowSec: ns,
				targetUrl: redactUrlForDisplay(savedSettings.ss_basic_furl, secrets),
				targetUrlDisplay: redactUrlForDisplay(savedSettings.ss_basic_furl, secrets),
				ttlSec: resolveActiveTtlSec(savedSettings),
				serviceEnabled: serviceEnabled,
				featureEnabled: featureEnabled,
				rows: rows
			};
		}

		function getBatchProgress() {
			return {
				status: batchState.status,
				batchId: batchState.batchId,
				batchGeneration: batchState.batchGeneration,
				clearGeneration: batchState.clearGeneration,
				targetGeneration: batchState.targetGeneration,
				targetUrl: redactUrlForDisplay(batchState.targetUrl, secrets),
				triggerMode: batchState.triggerMode,
				total: batchState.total,
				completed: batchState.completed,
				remaining: batchState.queue.length,
				okCount: batchState.okCount,
				nodeFailureCount: batchState.nodeFailureCount,
				runnerFaultCount: batchState.runnerFaultCount,
				unsupportedCount: batchState.unsupportedCount,
				stoppedCount: batchState.stoppedCount,
				dispatchHalted: batchState.dispatchHalted
			};
		}

		function getSettingsView() {
			return buildSettingsView(draftSettings, missingKeysDefaulted, secrets);
		}

		function getSavedSettingsView() {
			return buildSettingsView(savedSettings, missingKeysDefaulted, secrets);
		}

		function getViewModel(nowSec) {
			var ns = isUint(nowSec) ? nowSec : nowSecFn();
			var proj = getNodesProjection(ns);
			var elig = getEligibleSamplesForFailover({nowSec: ns});
			return {
				page: 'speed',
				route: 'latency-test',
				pkgType: pkgType,
				storageSchema: storageSchema,
				serviceEnabled: serviceEnabled,
				canTestWhileServiceStopped: true,
				featureEnabled: featureEnabled,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				configSourceNote: '节点延迟测试仅针对已保存节点配置（saved），不等同于运行中代理出口（loaded）验证',
				settings: getSettingsView(),
				savedSettings: getSavedSettingsView(),
				settingsPreview: activeSettingsPreview ? deepClone(activeSettingsPreview) : null,
				batch: getBatchProgress(),
				single: mergeSimple(deepClone(singleState), {
					targetUrl: singleState.targetUrl ? redactUrlForDisplay(singleState.targetUrl, secrets) : null
				}),
				nodes: proj.rows,
				failoverEligibility: {
					eligibleCount: elig.eligible.length,
					rejectedCount: elig.rejected.length,
					bestCandidateUid: elig.bestCandidate ? elig.bestCandidate.uid : null,
					bestLatencyMs: elig.bestCandidate ? elig.bestCandidate.latencyMs : null
				},
				serviceProbe: deepClone(serviceProbeState),
				systemProbe: deepClone(systemProbeState),
				requestAccounting: deepClone(requestAccounting),
				polling: {
					pageActive: pageActive,
					documentVisible: documentVisible,
					activeTimerCount: getActivePollTimerCount()
				},
				notice: redactText(lastNotice, secrets)
			};
		}

		return {
			getViewModel: getViewModel,
			getNodesProjection: getNodesProjection,
			getNodeSampleView: function(nodeUid, nowSec, optsProj) {
				var n = findNode(nodeUid);
				return n ? getNodeProjection(n, isUint(nowSec) ? nowSec : nowSecFn(), optsProj) : null;
			},
			getSettingsView: getSettingsView,
			getSavedSettingsView: getSavedSettingsView,
			getBatchProgress: getBatchProgress,
			getRequestAccounting: function() { return deepClone(requestAccounting); },
			getRuntimeExceptions: function() { return deepClone(runtimeExceptions); },
			getSampleByDims: function(dims) {
				var k = buildSampleKey(dims);
				return own(samplesByKey, k) ? deepClone(samplesByKey[k]) : null;
			},
			getSampleCount: function() { return Object.keys(samplesByKey).length; },
			getServiceProbeState: function() { return deepClone(serviceProbeState); },
			getSystemProbeState: function() { return deepClone(systemProbeState); },
			getEligibleSamplesForFailover: getEligibleSamplesForFailover,
			getActivePollTimerCount: getActivePollTimerCount,
			getGenerations: function() {
				return {
					batchGeneration: batchGeneration,
					clearGeneration: clearGeneration,
					targetGeneration: targetGeneration,
					singleSeq: singleSeq
				};
			},
			redactUrl: function(rawUrl) { return redactUrlForDisplay(rawUrl, secrets); },
			canRunLatencyTest: function() { return featureEnabled && nodes.length > 0; },

			setNodes: setNodes,
			refreshSnapshot: refreshSnapshot,
			renameNode: function(nodeUid, nextName) {
				var n = findNode(nodeUid);
				if (!n) return false;
				n.name = trimStr(nextName) || n.name;
				notifyState();
				return true;
			},
			replaceNodeAtLocator: function(locator, nextRawNode) {
				var loc = String(locator);
				var idx = -1;
				for (var i = 0; i < nodes.length; i++) {
					if (nodes[i].locator === loc) { idx = i; break; }
				}
				var nextNorm = normalizeNodeEntry(mergeSimple(nextRawNode, {locator: loc}), idx >= 0 ? idx : nodes.length, pkgType, epoch.savedRevision);
				invalidateInFlight();
				if (idx >= 0) {
					var prev = nodes[idx];
					delete nodesByUid[prev.nodeUid];
					nodes[idx] = nextNorm;
				} else {
					nodes.push(nextNorm);
				}
				nodesByUid[nextNorm.nodeUid] = nextNorm;
				nodesByLocator[loc] = nextNorm;
				notifyState();
				return deepClone(nextNorm);
			},
			updateNodeFront: function(nodeUid, nextFrontUid, nextChainDigest) {
				var n = findNode(nodeUid);
				if (!n) return false;
				var front = normalizeFrontUid(nextFrontUid);
				var digest = buildChainDigest(front, n.landingUid, nextChainDigest);
				if (front !== n.frontUid || digest !== n.chainDigest) invalidateInFlight();
				n.frontUid = front;
				n.chainDigest = digest;
				notifyState();
				return true;
			},
			setEpoch: function(nextEpoch) {
				if (isObj(nextEpoch)) {
					if (canonicalJson(epoch) !== canonicalJson(nextEpoch)) invalidateInFlight();
					epoch = deepClone(nextEpoch);
					notifyState();
				}
			},
			setServiceEnabled: function(en) {
				serviceEnabled = Boolean(en);
				notifyState();
			},
			setFeatureEnabled: setFeatureEnabled,
			setPageActive: function(active) {
				pageActive = Boolean(active);
				ensurePollingState();
				notifyState();
				return {pageActive: pageActive, activeTimerCount: getActivePollTimerCount()};
			},
			setDocumentVisible: function(vis) {
				documentVisible = Boolean(vis);
				ensurePollingState();
				notifyState();
				return {documentVisible: documentVisible, activeTimerCount: getActivePollTimerCount()};
			},
			recordSample: recordSample,
			startSingleTest: startSingleTest,
			ingestSingleResult: ingestSingleResult,
			startBatch: startBatch,
			markBatchNodeTesting: markBatchNodeTesting,
			ingestBatchResult: ingestBatchResult,
			stopBatch: stopBatch,
			cancelBatch: cancelBatch,
			clearCache: clearCache,
			setScheduledTaskEnabled: setScheduledTaskEnabled,
			toHealthSample: toHealthSample,
			setSettingsDraft: setSettingsDraft,
			buildSettingsSavePreview: buildSettingsSavePreview,
			openSettingsSavePreview: openSettingsSavePreview,
			cancelSettingsSavePreview: cancelSettingsSavePreview,
			saveSettings: saveSettings,
			syncUrlsFromChecks: syncUrlsFromChecks,
			subscribeUrlSync: function(fn) {
				if (typeof fn === 'function') urlSyncListeners.push(fn);
				return function() {
					var ix = urlSyncListeners.indexOf(fn);
					if (ix !== -1) urlSyncListeners.splice(ix, 1);
				};
			},
			subscribe: function(fn) {
				if (typeof fn === 'function') stateListeners.push(fn);
				return function() {
					var ix = stateListeners.indexOf(fn);
					if (ix !== -1) stateListeners.splice(ix, 1);
				};
			},
			destroy: function() {
				destroyed = true;
				setScheduledTaskEnabled(false);
				invalidateInFlight();
				stopPollingTimers();
				stateListeners = [];
				urlSyncListeners = [];
			}
		};
	}

	/* ---------------- DOM View Renderer (Zero raw HTML injection, Zero inline handlers) ---------------- */

	function clearChildren(el) {
		while (el && el.firstChild) {
			el.removeChild(el.firstChild);
		}
	}

	function mkEl(doc, tag, className, text) {
		var el = doc.createElement(tag);
		if (className) el.className = className;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}

	function mkSelect(doc, idPrefix, fieldName, optionsList, currentValue, onChange, displayTransform) {
		var sel = doc.createElement('select');
		sel.setAttribute('id', idPrefix + '-' + fieldName);
		sel.setAttribute('data-fss4-latency-field', fieldName);
		sel.className = 'fss4-latency-select';
		var found = false;
		for (var i = 0; i < optionsList.length; i++) {
			var item = optionsList[i];
			var val = Array.isArray(item) ? String(item[0]) : String(item);
			var label = Array.isArray(item) ? String(item[1]) : (displayTransform ? displayTransform(val) : String(item));
			var opt = doc.createElement('option');
			opt.value = val;
			opt.textContent = label;
			if (val === String(currentValue)) {
				opt.selected = true;
				found = true;
			}
			sel.appendChild(opt);
		}
		if (!found && trimStr(currentValue)) {
			var customOpt = doc.createElement('option');
			customOpt.value = String(currentValue);
			customOpt.textContent = displayTransform ? displayTransform(currentValue) : String(currentValue);
			customOpt.selected = true;
			sel.appendChild(customOpt);
		}
		sel.value = String(currentValue);
		if (typeof onChange === 'function') {
			sel.addEventListener('change', function() {
				onChange(sel.value);
			}, false);
		}
		return sel;
	}

	function mountLatencyPage(container, opts) {
		var o = isObj(opts) ? opts : {};
		var doc = o.document || (container && container.ownerDocument) || (root && root.document);
		if (!doc) throw new Error('Fss4Latency.mountLatencyPage requires a document');
		var host = typeof container === 'string' ? doc.getElementById(container) : container;
		if (!host) throw new Error('Fss4Latency.mountLatencyPage target container not found');

		var controller = o.controller || createLatencyController(o.controllerOptions || {});
		mountCounter++;
		var idPrefix = 'fss4-lt-m' + String(mountCounter);
		var mounted = true;
		var rendering = false;

		function render() {
			if (!mounted || rendering) return;
			rendering = true;
			try {
				var vm = controller.getViewModel();
				clearChildren(host);

				var wrap = mkEl(doc, 'div', 'fss4-latency-view');
				wrap.setAttribute('data-fss4-latency-view', 'speed');

				/* 1. Isolation & Context Card */
				var infoCard = mkEl(doc, 'div', 'fss4-latency-card');
				infoCard.appendChild(mkEl(doc, 'div', 'fss4-latency-title', '延迟测试（#speed · 保存配置隔离视图）'));
				infoCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					'代理服务状态：' + (vm.serviceEnabled ? '运行中' : '已停用（仍可测试已保存节点，不会启动代理服务）') +
					' ｜ 存储结构：Schema ' + String(vm.storageSchema) + ' ｜ 安装包：' + vm.pkgType));
				infoCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					vm.configSourceNote + '（保存版 R' + String(vm.savedRevision) + ' / 已加载版 ' +
					(vm.loadedRevision === null ? '未知' : ('R' + String(vm.loadedRevision))) + '）'));
				infoCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					'请求分账：只读自动刷新 ' + String(vm.requestAccounting.autoRefreshReads) +
					' ｜ 前台轮询 ' + String(vm.requestAccounting.pollTicks) +
					' ｜ 单节点测速 ' + String(vm.requestAccounting.activeSingleLaunches) +
					' ｜ 批量测速 ' + String(vm.requestAccounting.activeBatchLaunches) +
					' ｜ 独立设置保存 ' + String(vm.requestAccounting.settingsSaves)));
				if (vm.notice) {
					infoCard.appendChild(mkEl(doc, 'div', 'fss4-latency-notice', vm.notice));
				}
				wrap.appendChild(infoCard);

				/* 2. Batch Control Toolbar Card */
				var barCard = mkEl(doc, 'div', 'fss4-latency-card');
				barCard.appendChild(mkEl(doc, 'div', 'fss4-latency-title', '批量测速控制'));
				var btnRow = mkEl(doc, 'div', 'fss4-latency-actions');

				var toggleBtn = mkEl(doc, 'button', 'fss4-latency-btn',
					vm.settings.featureEnabled ? '关闭延迟测试功能（草稿）' : '开启延迟测试功能（草稿）');
				toggleBtn.type = 'button';
				toggleBtn.setAttribute('data-fss4-latency-action', 'toggle-feature');
				toggleBtn.addEventListener('click', function() {
					controller.setSettingsDraft({
						ss_basic_latency_val: vm.settings.featureEnabled ? '0' : '2'
					});
					controller.openSettingsSavePreview();
				}, false);
				btnRow.appendChild(toggleBtn);

				var startBtn = mkEl(doc, 'button', 'fss4-latency-btn', '开始批量延迟测试');
				startBtn.type = 'button';
				startBtn.setAttribute('data-fss4-latency-action', 'start-batch');
				startBtn.disabled = !vm.featureEnabled || vm.batch.status === 'running' || vm.nodes.length === 0;
				startBtn.addEventListener('click', function() {
					controller.startBatch({triggerMode: 'manual'});
				}, false);
				btnRow.appendChild(startBtn);

				var stopBtn = mkEl(doc, 'button', 'fss4-latency-btn', '停止批量测速');
				stopBtn.type = 'button';
				stopBtn.setAttribute('data-fss4-latency-action', 'stop-batch');
				stopBtn.disabled = vm.batch.status !== 'running';
				stopBtn.addEventListener('click', function() {
					controller.stopBatch();
				}, false);
				btnRow.appendChild(stopBtn);

				var clearBtn = mkEl(doc, 'button', 'fss4-latency-btn', '清空延迟缓存');
				clearBtn.type = 'button';
				clearBtn.setAttribute('data-fss4-latency-action', 'clear-cache');
				clearBtn.addEventListener('click', function() {
					controller.clearCache();
				}, false);
				btnRow.appendChild(clearBtn);

				barCard.appendChild(btnRow);
				barCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					'批次状态：' + vm.batch.status +
					' ｜ 进度：' + String(vm.batch.completed) + '/' + String(vm.batch.total) +
					' ｜ 成功：' + String(vm.batch.okCount) +
					' ｜ 节点连通失败：' + String(vm.batch.nodeFailureCount) +
					' ｜ 框架/配置故障（不计连通失败）：' + String(vm.batch.runnerFaultCount) +
					' ｜ 静态不支持：' + String(vm.batch.unsupportedCount)));
				barCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					'#83 最低延迟故障转移合格样本：' + String(vm.failoverEligibility.eligibleCount) +
					(vm.failoverEligibility.bestCandidateUid
						? ('（最优 ' + vm.failoverEligibility.bestCandidateUid + ' · ' + String(vm.failoverEligibility.bestLatencyMs) + ' ms）')
						: '（无合格样本，不降级使用过期或故障样本）')));
				wrap.appendChild(barCard);

				/* 3. 3.6.10 Settings + Conditional Branch Preservation + Preview/Confirm Card */
				var settCard = mkEl(doc, 'div', 'fss4-latency-card');
				settCard.appendChild(mkEl(doc, 'div', 'fss4-latency-title', '测速网址与计划设置（先预览差异，再独立保存，与 #checks 同步）'));

				var rowFurl = mkEl(doc, 'div', 'fss4-latency-row');
				rowFurl.appendChild(mkEl(doc, 'label', 'fss4-latency-label', '国外测速网址 (ss_basic_furl)：'));
				rowFurl.appendChild(mkSelect(doc, idPrefix, 'ss_basic_furl', FURL_OPTIONS, vm.settings.values.ss_basic_furl, function(val) {
					controller.setSettingsDraft({ss_basic_furl: val});
				}, function(u) { return controller.redactUrl(u); }));
				settCard.appendChild(rowFurl);

				var rowCurl = mkEl(doc, 'div', 'fss4-latency-row');
				rowCurl.appendChild(mkEl(doc, 'label', 'fss4-latency-label', '国内测速网址 (ss_basic_curl)：'));
				rowCurl.appendChild(mkSelect(doc, idPrefix, 'ss_basic_curl', CURL_OPTIONS, vm.settings.values.ss_basic_curl, function(val) {
					controller.setSettingsDraft({ss_basic_curl: val});
				}, function(u) { return controller.redactUrl(u); }));
				settCard.appendChild(rowCurl);

				var rowCruOpts = mkEl(doc, 'div', 'fss4-latency-row');
				rowCruOpts.appendChild(mkEl(doc, 'label', 'fss4-latency-label', '定时测试节点延迟 (ss_basic_lt_cru_opts)：'));
				rowCruOpts.appendChild(mkSelect(doc, idPrefix, 'ss_basic_lt_cru_opts', CRU_OPTS_OPTIONS, vm.settings.values.ss_basic_lt_cru_opts, function(val) {
					controller.setSettingsDraft({ss_basic_lt_cru_opts: val});
				}));
				settCard.appendChild(rowCruOpts);

				var rowCruTime = mkEl(doc, 'div', 'fss4-latency-row fss4-latency-branch-cru');
				rowCruTime.setAttribute('data-fss4-latency-branch', 'cru_time');
				rowCruTime.style.display = vm.settings.showCruTime ? 'block' : 'none';
				rowCruTime.appendChild(mkEl(doc, 'label', 'fss4-latency-label', '定时测试周期 (ss_basic_lt_cru_time)：'));
				rowCruTime.appendChild(mkSelect(doc, idPrefix, 'ss_basic_lt_cru_time', CRU_TIME_OPTIONS, vm.settings.values.ss_basic_lt_cru_time, function(val) {
					controller.setSettingsDraft({ss_basic_lt_cru_time: val});
				}));
				settCard.appendChild(rowCruTime);

				var rowWebTime = mkEl(doc, 'div', 'fss4-latency-row fss4-latency-branch-web');
				rowWebTime.setAttribute('data-fss4-latency-branch', 'web_time');
				rowWebTime.style.display = vm.settings.showWebTime ? 'block' : 'none';
				rowWebTime.appendChild(mkEl(doc, 'label', 'fss4-latency-label', '测速结果自动刷新 (ss_basic_lt_web_time)：'));
				rowWebTime.appendChild(mkSelect(doc, idPrefix, 'ss_basic_lt_web_time', WEB_TIME_OPTIONS, vm.settings.values.ss_basic_lt_web_time, function(val) {
					controller.setSettingsDraft({ss_basic_lt_web_time: val});
				}));
				settCard.appendChild(rowWebTime);

				settCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
					'当前样本有效期 TTL：' + String(vm.settings.activeTtlSec) + 's（手动 900s / 定时按周期）' +
					' ｜ 延迟测试开关：' + (vm.settings.featureEnabled ? '开启(2)' : '关闭(0)') +
					' ｜ 已保留隐藏分支值：' + vm.settings.preservedHiddenBranch.key + '=' + vm.settings.preservedHiddenBranch.value));

				var previewBtn = mkEl(doc, 'button', 'fss4-latency-btn', '保存测速设置（先预览差异）');
				previewBtn.type = 'button';
				previewBtn.setAttribute('data-fss4-latency-action', 'save-settings');
				previewBtn.addEventListener('click', function() {
					controller.openSettingsSavePreview();
				}, false);
				settCard.appendChild(previewBtn);

				if (vm.settingsPreview) {
					var prevBox = mkEl(doc, 'div', 'fss4-latency-notice');
					prevBox.setAttribute('data-fss4-latency-preview', 'settings');
					prevBox.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
						'独立保存预览（作用域：' + vm.settingsPreview.scope.join(', ') +
						' ｜ 不重启代理服务 ｜ 不提交 #82 路由草稿）'));
					if (!vm.settingsPreview.changes.length) {
						prevBox.appendChild(mkEl(doc, 'div', 'fss4-latency-line', '当前无设置项差异。'));
					} else {
						for (var ci = 0; ci < vm.settingsPreview.changes.length; ci++) {
							var ch = vm.settingsPreview.changes[ci];
							prevBox.appendChild(mkEl(doc, 'div', 'fss4-latency-line',
								ch.field + ': ' + ch.beforeDisplay + ' -> ' + ch.afterDisplay));
						}
					}
					var prevActions = mkEl(doc, 'div', 'fss4-latency-actions');
					var confirmBtn = mkEl(doc, 'button', 'fss4-latency-btn', '确认保存测速设置');
					confirmBtn.type = 'button';
					confirmBtn.setAttribute('data-fss4-latency-action', 'confirm-save-settings');
					confirmBtn.addEventListener('click', function() {
						controller.saveSettings();
					}, false);
					prevActions.appendChild(confirmBtn);

					var cancelBtn = mkEl(doc, 'button', 'fss4-latency-btn', '取消预览');
					cancelBtn.type = 'button';
					cancelBtn.setAttribute('data-fss4-latency-action', 'cancel-save-settings');
					cancelBtn.addEventListener('click', function() {
						controller.cancelSettingsSavePreview();
					}, false);
					prevActions.appendChild(cancelBtn);
					prevBox.appendChild(prevActions);
					settCard.appendChild(prevBox);
				}

				wrap.appendChild(settCard);

				/* 4. Node Results List Card (with full sample provenance & timestamp display) */
				var listCard = mkEl(doc, 'div', 'fss4-latency-card');
				listCard.appendChild(mkEl(doc, 'div', 'fss4-latency-title',
					'节点延迟结果（目标：' + vm.savedSettings.displayUrls.ss_basic_furl + '）'));
				if (!vm.nodes.length) {
					listCard.appendChild(mkEl(doc, 'div', 'fss4-latency-line', '暂无已保存节点。'));
				} else {
					for (var i = 0; i < vm.nodes.length; i++) {
						(function(row) {
							var item = mkEl(doc, 'div', 'fss4-latency-node-row');
							item.setAttribute('data-fss4-latency-node-uid', row.nodeUid);
							item.setAttribute('data-fss4-latency-state', row.state);
							var chainLabel = row.frontUid === 'none'
								? ('直连 -> ' + row.landingUid)
								: (row.frontUid + ' -> ' + row.landingUid);
							var lineText = row.name + ' (' + row.nodeUid + ') [' + row.protocolName + ' · ' + chainLabel + '] — ' + row.displayText;
							lineText += ' ｜ 方法:' + row.method + ' ｜ 目标:' + row.targetUrlDisplay;
							if (row.sampledAt) lineText += ' ｜ 采样:' + row.sampledAt;
							if (row.reason) lineText += '（' + row.reason + '）';
							if (row.unsavedEditNotice) lineText += ' [' + row.unsavedEditNotice + ']';
							item.appendChild(mkEl(doc, 'span', 'fss4-latency-node-text', lineText));

							var singleBtn = mkEl(doc, 'button', 'fss4-latency-btn', '单节点测速');
							singleBtn.type = 'button';
							singleBtn.setAttribute('data-fss4-latency-action', 'single-test');
							singleBtn.setAttribute('data-fss4-latency-target-uid', row.nodeUid);
							singleBtn.disabled = !vm.featureEnabled || vm.batch.status === 'running' || row.state === 'static_unsupported';
							singleBtn.addEventListener('click', function() {
								controller.startSingleTest(row.nodeUid);
							}, false);
							item.appendChild(singleBtn);
							listCard.appendChild(item);
						})(vm.nodes[i]);
					}
				}
				wrap.appendChild(listCard);

				host.appendChild(wrap);
			} finally {
				rendering = false;
			}
		}

		var unsubscribe = controller.subscribe(function() {
			if (mounted) render();
		});
		render();

		return {
			controller: controller,
			render: render,
			show: function() {
				if (host && host.style) host.style.display = 'block';
				controller.setPageActive(true);
				render();
			},
			hide: function() {
				controller.setPageActive(false);
				if (host && host.style) host.style.display = 'none';
			},
			unmount: function() {
				mounted = false;
				if (typeof unsubscribe === 'function') unsubscribe();
				controller.setPageActive(false);
				clearChildren(host);
			}
		};
	}

	return {
		MANUAL_TTL_SEC: MANUAL_TTL_SEC,
		VALID_PERIOD_MINUTES: VALID_PERIOD_MINUTES.slice(),
		VALID_PERIOD_SECONDS: VALID_PERIOD_SECONDS.slice(),
		VALID_WEB_TIME_MINUTES: VALID_WEB_TIME_MINUTES.slice(),
		VALID_METHODS: VALID_METHODS.slice(),
		NODE_LATENCY_METHODS: NODE_LATENCY_METHODS.slice(),
		VALID_FAMILIES: VALID_FAMILIES.slice(),
		UNTRUSTED_SOURCES: UNTRUSTED_SOURCES.slice(),
		SETTINGS_KEYS: SETTINGS_KEYS.slice(),
		SETTINGS_DEFAULTS: deepClone(SETTINGS_DEFAULTS),
		FURL_OPTIONS: FURL_OPTIONS.slice(),
		CURL_OPTIONS: CURL_OPTIONS.slice(),
		CRU_OPTS_OPTIONS: deepClone(CRU_OPTS_OPTIONS),
		CRU_TIME_OPTIONS: deepClone(CRU_TIME_OPTIONS),
		WEB_TIME_OPTIONS: deepClone(WEB_TIME_OPTIONS),
		OUTCOME_STATES: OUTCOME_STATES.slice(),
		RUNNER_FAULT_STATES: RUNNER_FAULT_STATES.slice(),
		NODE_FAILURE_STATES: NODE_FAILURE_STATES.slice(),

		decodeBase64Utf8: decodeBase64Utf8,
		parseJsonOrBase64Json: parseJsonOrBase64Json,
		normalizeSampleDims: normalizeSampleDims,
		buildSampleKey: buildSampleKey,
		buildExceptionKey: buildExceptionKey,
		buildChainDigest: buildChainDigest,
		buildConnectionDigest: buildConnectionDigest,
		checkNodeStaticCapability: checkNodeStaticCapability,
		validateNodeConfigForTest: validateNodeConfigForTest,
		verifyRunnerOwnership: verifyRunnerOwnership,
		classifyOutcome: classifyOutcome,
		isRunnerFaultState: isRunnerFaultState,
		isNodeConnectivityFailureState: isNodeConnectivityFailureState,
		checkSampleExpiry: checkSampleExpiry,
		resolveActiveTtlSec: resolveActiveTtlSec,
		effectiveTtlForSample: effectiveTtlForSample,
		isoFromMs: isoFromMs,
		readSettingsFromKv: readSettingsFromKv,
		buildSettingsView: buildSettingsView,
		formatOutcomeLabel: formatOutcomeLabel,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactUrlForDisplay: redactUrlForDisplay,
		sanitizeDisplayValue: sanitizeDisplayValue,
		extractNodesFromLegacyDbus: extractNodesFromLegacyDbus,
		createLatencyController: createLatencyController,
		mountLatencyPage: mountLatencyPage
	};
}));
