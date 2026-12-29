/* Fancyss Horizon 4.0 Dual-Stack Rule Editor, Front-Chain Preview, Global IPv6 Panel
 * and Unified Last-Rule Protection (Issue #88).
 *
 * Constraints:
 * - Pure ES5 UMD (window.Fss4Dualstack / module.exports): var/function only; zero let/const/=>/template literals/Object.assign.
 * - Pure DOM rendering (createElement / textContent / setAttribute / addEventListener); zero innerHTML/inline onclick/web storage.
 * - Zero legacy DBus / push_data / push_data_ws / dummy_script / immediate persist calls (writes: 0).
 * - Consumes #108 Fss4Routes (routes.compile / routes.trace) as the single decision engine for both #rules editor & #dual IPv6 panel;
 *   fails closed (DEPENDENCY_MISSING / unknown) if Fss4Routes is unavailable.
 * - Consumes #106 Fss4Refs protocol capabilities and tri-state front chains (inherit "" vs NONE vs fixed), preserving hidden columns.
 * - Outputs #124 minimal runtime change plan (added/updated/retained/removed) with exact running-object accounting and
 *   explicit hot-reload vs full-restart reasons.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-routes.js'),
			tryReq('./fss4-refs.js')
		);
	} else {
		root.Fss4Dualstack = factory(
			root,
			root.Fss4Routes || null,
			root.Fss4Refs || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, DefaultRoutes, DefaultRefs) {
	'use strict';

	var ROUTES = ['editor', 'dual'];
	var ROUTE_PAGES = {
		editor: 'shunt-rules',
		dual: 'ipv6'
	};
	var MAX_STORED_RULES = 16;
	var MAX_ENABLED_TARGETS = 8;
	var MAX_CHAIN_HOPS = 8;
	var IPV4_ACTIONS = ['proxy', 'direct', 'reject'];
	var IPV6_RULE_MODES = ['inherit', 'node', 'reject'];
	var GLOBAL_IPV6_OUTBOUNDS = ['follow', 'node', 'reject', 'direct'];
	var GLOBAL_IPV6_PRIORITIES = ['override', 'fallback'];
	var FRONT_MODES = ['inherit', 'none', 'fixed'];
	var SINGLE_MODES = ['1', '2', '3', '5'];
	var ENTRY_SOURCES = ['overview', 'rules', 'library', 'custom', 'nodes'];
	var ENTRY_SOURCE_LABELS = {
		overview: '方案总览',
		rules: '规则与出口列表',
		library: '内置合集',
		custom: '定制合集',
		nodes: '节点用途'
	};
	var SINGLE_MODE_LABELS = {
		'1': 'GFWList 模式 (1)',
		'2': '大陆白名单模式 (2)',
		'3': '游戏模式 (3)',
		'5': '全局代理模式 (5)'
	};
	var POLICY_BADGE_LABELS = {
		proxy: '推荐代理',
		direct: '推荐直连',
		reject: '推荐屏蔽',
		neutral: '中性（由用户决定）'
	};
	var GLOBAL_IPV6_OUTBOUND_LABELS = {
		follow: '跟随系统或规则 (follow)',
		node: '指定出口节点 (node)',
		reject: '拒绝并回退 IPv4 (reject)',
		direct: '直连放行 (direct)'
	};
	var GLOBAL_IPV6_PRIORITY_LABELS = {
		override: '统一继承分支（全局覆盖普通继承代理）',
		fallback: '仅兜底（命中规则保留各自路径，未命中走全局）'
	};
	var LEGACY_FIELD_MAP = [
		{key: 'ss_basic_proxy_ipv6', route: 'dual', label: '开启ipv6代理'},
		{key: 'ss_basic_proxy_ipv6_outbound', route: 'dual', label: '全局 IPv6 出口'},
		{key: 'ss_basic_proxy_ipv6_node', route: 'dual', label: 'IPv6出口节点'},
		{key: 'ss_basic_proxy_ipv6_priority', route: 'dual', label: '继承分支的 IPv6 优先级'},
		{key: 'shunt_rule_source', route: 'editor', label: '规则合集'},
		{key: 'shunt_rule_action', route: 'editor', label: 'IPv4动作'},
		{key: 'shunt_rule_target', route: 'editor', label: 'IPv4节点'},
		{key: 'shunt_rule_dialer', route: 'editor', label: 'IPv4前置'},
		{key: 'shunt_rule_ipv6_mode', route: 'editor', label: 'IPv6出站'},
		{key: 'shunt_rule_ipv6_node', route: 'editor', label: 'IPv6节点'},
		{key: 'shunt_rule_ipv6_dialer', route: 'editor', label: 'IPv6前置'},
		{key: 'open_shunt_rule_editor', route: 'editor', label: '编辑与预览规则'},
		{key: 'delete_shunt_rule', route: 'editor', label: '删除规则'}
	];

	var SAFE_KV_EXACT = {
		fss_data_schema: 1,
		fss_node_current: 1,
		fss_node_current_identity: 1,
		fss_current_node_identity: 1,
		fss_node_failover_backup: 1,
		fss_node_order: 1,
		ssconf_basic_node: 1,
		ss_basic_mode: 1,
		ss_basic_enable: 1,
		ss_basic_pkg_type: 1,
		ss_basic_pkg_arch: 1,
		ss_basic_dns_plan: 1,
		ss_basic_proxy_ipv6: 1,
		ss_basic_proxy_ipv6_outbound: 1,
		ss_basic_proxy_ipv6_node: 1,
		ss_basic_proxy_ipv6_node_identity: 1,
		ss_basic_proxy_ipv6_priority: 1,
		ss_basic_node_ipv4_only: 1,
		ss_basic_block_webrtc: 1,
		ss_basic_block_webrtc_action: 1,
		ss_basic_block_webrtc_node: 1,
		ss_basic_block_webrtc_ipv6: 1,
		ss_basic_block_webrtc_ports: 1,
		ss_basic_shunt_default_node: 1,
		ss_basic_shunt_default_node_identity: 1,
		ss_basic_shunt_default_dialer_node: 1,
		ss_basic_shunt_default_dialer_node_identity: 1,
		ss_basic_shunt_ingress_mode: 1,
		ss_basic_shunt_hot_reload: 1,
		ss_basic_shunt_rule_ts: 1,
		ss_basic_shunt_rules: 1,
		ss_basic_shunt_custom_presets: 1,
		ss_acl_default_mode: 1,
		ss_acl_default_mode_format: 1,
		ss_acl_default_ports: 1,
		ss_acl_default_udp: 1,
		ss_acl_default_quic: 1,
		ss_acl_match: 1
	};
	var SAFE_ACL_ROW_RE = /^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_\d+$/;
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|^ssconf_basic_(password|server|v2ray_uuid|xray_uuid|trojan_uuid|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|v2ray_json|xray_json|tuic_json)_|^_server$|password|passwd|passphrase|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|pre[_-]?shared[_-]?key|fm_pass|fmpass|masque_pass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_warp_privkey|l3_finalmask_json|credential|api[_-]?key|(^|[_.-])(pass|auth|private|privkey|psk|rss|link|links|pwd|pw)($|[_.-]))/i;
	var AUTH_HEADER_RE = /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+|\b(?:Bearer|Token)\s+)[^\s"',;]{4,}/gi;
	var CRED_URI_RE = /([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^/\s@]+(@)/gi;
	var SUB_URL_RE = /\bhttps?:\/\/[^\s"'<>]*(?:sub|subscribe|feed|clash|v2ray|airport|token=|secret=|auth=|key=)[^\s"'<>]*/gi;
	var JSON_SENSITIVE_FIELD_RE = /("(?:password|passwd|passphrase|secret|secretKey|token|uuid|api_?key|private_?key|privkey|preshared|pre_?shared_?key|preSharedKey|public_?key|short_?id|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|authorization|sub_?url|subscribe_?url)"\s*:\s*)"(?:\\.|[^"\\])*"/gi;
	var SENSITIVE_PARAM_RE = /(\b(?:password|passwd|passphrase|secret|secretKey|token|uuid|api[_-]?key|private[_-]?key|privkey|preshared|preSharedKey|psk|shortid|hy2_obfs_pass|hy2_pass|naive_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|fmpass|fm_pass)\s*[=:]\s*)[^\s&"',;}\]]+/gi;
	var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	/* Pure ES5 base helpers */
	function own(obj, key) {
		return obj !== null && obj !== undefined && hasOwn.call(obj, key);
	}
	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}
	function trim(s) {
		return String(s === null || s === undefined ? '' : s).replace(/^\s+|\s+$/g, '');
	}
	function lower(s) {
		return String(s === null || s === undefined ? '' : s).toLowerCase();
	}
	function upper(s) {
		return String(s === null || s === undefined ? '' : s).toUpperCase();
	}
	function extendObj(target) {
		var out = isObj(target) ? target : {};
		for (var a = 1; a < arguments.length; a++) {
			var src = arguments[a];
			if (!isObj(src)) continue;
			var keys = Object.keys(src);
			for (var i = 0; i < keys.length; i++) {
				out[keys[i]] = src[keys[i]];
			}
		}
		return out;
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
	function canonicalJson(val) {
		if (val === null || val === undefined) return 'null';
		if (typeof val === 'boolean') return val ? 'true' : 'false';
		if (typeof val === 'number') return isFinite(val) ? JSON.stringify(val) : 'null';
		if (typeof val === 'string') return JSON.stringify(val);
		if (Array.isArray(val)) {
			var arr = [];
			for (var i = 0; i < val.length; i++) arr.push(canonicalJson(val[i]));
			return '[' + arr.join(',') + ']';
		}
		var keys = Object.keys(val).sort();
		var parts = [];
		for (var j = 0; j < keys.length; j++) {
			var k = keys[j];
			if (val[k] === undefined) continue;
			parts.push(JSON.stringify(k) + ':' + canonicalJson(val[k]));
		}
		return '{' + parts.join(',') + '}';
	}
	function uniqArr(arr) {
		var out = [];
		var list = Array.isArray(arr) ? arr : [];
		for (var i = 0; i < list.length; i++) {
			if (out.indexOf(list[i]) === -1) out.push(list[i]);
		}
		return out;
	}

	/* UTF-8 / Base64 / SHA-256 pure ES5 implementations */
	function utf8ToBytes(str) {
		var s = String(str === null || str === undefined ? '' : str);
		var out = [];
		for (var i = 0; i < s.length; i++) {
			var c = s.charCodeAt(i);
			if (c < 0x80) {
				out.push(c);
			} else if (c < 0x800) {
				out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
			} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
				var c2 = s.charCodeAt(i + 1);
				if (c2 >= 0xdc00 && c2 <= 0xdfff) {
					i++;
					var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
					out.push(
						0xf0 | (cp >> 18),
						0x80 | ((cp >> 12) & 0x3f),
						0x80 | ((cp >> 6) & 0x3f),
						0x80 | (cp & 0x3f)
					);
				} else {
					out.push(0xef, 0xbf, 0xbd);
				}
			} else {
				out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
			}
		}
		return out;
	}
	function bytesToUtf8(bytes) {
		var out = '';
		var i = 0;
		while (i < bytes.length) {
			var b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if (b0 < 0xe0 && i < bytes.length) {
				var b1 = bytes[i++];
				out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
			} else if (b0 < 0xf0 && i + 1 < bytes.length) {
				var c1 = bytes[i++];
				var c2 = bytes[i++];
				out += String.fromCharCode(((b0 & 0x0f) << 12) | ((c1 & 0x3f) << 6) | (c2 & 0x3f));
			} else if (i + 2 < bytes.length) {
				var d1 = bytes[i++];
				var d2 = bytes[i++];
				var d3 = bytes[i++];
				var cp = ((b0 & 0x07) << 18) | ((d1 & 0x3f) << 12) | ((d2 & 0x3f) << 6) | (d3 & 0x3f);
				cp -= 0x10000;
				out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
			} else {
				break;
			}
		}
		return out;
	}
	function utf8ByteLength(str) {
		var s = String(str === null || str === undefined ? '' : str);
		if (typeof Buffer === 'function' && typeof Buffer.byteLength === 'function') {
			return Buffer.byteLength(s, 'utf8');
		}
		return utf8ToBytes(s).length;
	}
	function base64EncodeUtf8(str) {
		var s = String(str === null || str === undefined ? '' : str);
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			return Buffer.from(s, 'utf8').toString('base64');
		}
		var bytes = utf8ToBytes(s);
		var out = '';
		for (var i = 0; i < bytes.length; i += 3) {
			var b0 = bytes[i];
			var has1 = i + 1 < bytes.length;
			var has2 = i + 2 < bytes.length;
			var b1 = has1 ? bytes[i + 1] : 0;
			var b2 = has2 ? bytes[i + 2] : 0;
			var tri = (b0 << 16) | (b1 << 8) | b2;
			out += B64_ALPHABET.charAt((tri >> 18) & 63);
			out += B64_ALPHABET.charAt((tri >> 12) & 63);
			out += has1 ? B64_ALPHABET.charAt((tri >> 6) & 63) : '=';
			out += has2 ? B64_ALPHABET.charAt(tri & 63) : '=';
		}
		return out;
	}
	function base64DecodeUtf8(b64) {
		if (typeof b64 !== 'string' || !b64) return '';
		var cleaned = b64.replace(/\s+/g, '');
		if (!cleaned || (cleaned.length % 4) === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return '';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(cleaned, 'base64').toString('utf8'); } catch (e) { return ''; }
		}
		var bytes = [];
		var buf = 0;
		var bits = 0;
		for (var i = 0; i < cleaned.length; i++) {
			var ch = cleaned.charAt(i);
			if (ch === '=') break;
			var v = B64_ALPHABET.indexOf(ch);
			if (v < 0) return '';
			buf = (buf << 6) | v;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		return bytesToUtf8(bytes);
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
	function rrot(x, n) {
		return (x >>> n) | (x << (32 - n));
	}
	function sha256Hex(input) {
		var msg = utf8ToBytes(typeof input === 'string' ? input : canonicalJson(input));
		var bitLen = msg.length * 8;
		msg.push(0x80);
		while ((msg.length % 64) !== 56) msg.push(0);
		var hi = Math.floor(bitLen / 4294967296);
		var lo = bitLen >>> 0;
		msg.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
		msg.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		var i, j;
		for (i = 0; i < msg.length; i += 64) {
			for (j = 0; j < 16; j++) {
				var p = i + j * 4;
				w[j] = ((msg[p] << 24) | (msg[p + 1] << 16) | (msg[p + 2] << 8) | msg[p + 3]) >>> 0;
			}
			for (j = 16; j < 64; j++) {
				var s0 = (rrot(w[j - 15], 7) ^ rrot(w[j - 15], 18) ^ (w[j - 15] >>> 3)) >>> 0;
				var s1 = (rrot(w[j - 2], 17) ^ rrot(w[j - 2], 19) ^ (w[j - 2] >>> 10)) >>> 0;
				w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
			}
			var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
			for (j = 0; j < 64; j++) {
				var S1 = (rrot(e, 6) ^ rrot(e, 11) ^ rrot(e, 25)) >>> 0;
				var ch = ((e & f) ^ ((~e) & g)) >>> 0;
				var t1 = (h + S1 + ch + SHA_K[j] + w[j]) >>> 0;
				var S0 = (rrot(a, 2) ^ rrot(a, 13) ^ rrot(a, 22)) >>> 0;
				var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				var t2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var words = [h0, h1, h2, h3, h4, h5, h6, h7];
		var hex = '';
		for (i = 0; i < words.length; i++) {
			var part = (words[i] >>> 0).toString(16);
			while (part.length < 8) part = '0' + part;
			hex += part;
		}
		return hex;
	}

	/* Complete Redaction: redactText + recursive redactTree + strict sanitizeKv */
	function escapeRegex(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}
	function redactText(input, extraSecrets) {
		var s = String(input === null || input === undefined ? '' : input);
		if (!s) return '';
		s = s
			.replace(AUTH_HEADER_RE, '$1[REDACTED]')
			.replace(CRED_URI_RE, '$1[REDACTED]$2')
			.replace(SUB_URL_RE, '[REDACTED_URL]')
			.replace(JSON_SENSITIVE_FIELD_RE, '$1"[REDACTED]"')
			.replace(SENSITIVE_PARAM_RE, '$1[REDACTED]');
		if (Array.isArray(extraSecrets) && extraSecrets.length > 0) {
			for (var i = 0; i < extraSecrets.length; i++) {
				var sec = extraSecrets[i];
				if (typeof sec === 'string' && sec.length >= 4) {
					s = s.replace(new RegExp(escapeRegex(sec), 'g'), '[REDACTED]');
				}
			}
		}
		return s;
	}
	function redactTree(val, extraSecrets, seen) {
		if (val === null || val === undefined) return val;
		if (typeof val === 'string') return redactText(val, extraSecrets);
		if (typeof val === 'number' || typeof val === 'boolean') return val;
		var visited = Array.isArray(seen) ? seen : [];
		if (visited.indexOf(val) !== -1) return '[CYCLE]';
		if (Array.isArray(val)) {
			var nextVis = visited.concat([val]);
			var outArr = [];
			for (var i = 0; i < val.length; i++) {
				outArr.push(redactTree(val[i], extraSecrets, nextVis));
			}
			return outArr;
		}
		if (isObj(val)) {
			var nextVisObj = visited.concat([val]);
			var outObj = {};
			var keys = Object.keys(val);
			for (var k = 0; k < keys.length; k++) {
				var key = keys[k];
				if (SENSITIVE_KEY_RE.test(key)) {
					outObj[key] = '[REDACTED]';
				} else {
					outObj[key] = redactTree(val[key], extraSecrets, nextVisObj);
				}
			}
			return outObj;
		}
		return val;
	}
	function collectSecretsFromParsedObj(val, out, seen) {
		if (!val || typeof val !== 'object') return;
		var visited = Array.isArray(seen) ? seen : [];
		if (visited.indexOf(val) !== -1) return;
		var nextVis = visited.concat([val]);
		if (Array.isArray(val)) {
			for (var ai = 0; ai < val.length; ai++) {
				collectSecretsFromParsedObj(val[ai], out, nextVis);
			}
			return;
		}
		var pkeys = Object.keys(val);
		for (var j = 0; j < pkeys.length; j++) {
			var pk = pkeys[j];
			var pv = val[pk];
			if (typeof pv === 'string' && pv.length >= 4) {
				if ((SENSITIVE_KEY_RE.test(pk) || pk === 'server') && out.indexOf(pv) === -1) {
					out.push(pv);
				}
				var pvTrim = trim(pv);
				if (pvTrim.charAt(0) === '{' || pvTrim.charAt(0) === '[') {
					try {
						var innerParsed = JSON.parse(pvTrim);
						if (innerParsed && typeof innerParsed === 'object') {
							collectSecretsFromParsedObj(innerParsed, out, nextVis);
						}
					} catch (eInner) {}
				}
			} else if (pv && typeof pv === 'object') {
				collectSecretsFromParsedObj(pv, out, nextVis);
			}
		}
	}
	function collectSecretsFromKv(rawKv) {
		var out = [];
		if (!isObj(rawKv)) return out;
		var keys = Object.keys(rawKv);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (!SENSITIVE_KEY_RE.test(k)) continue;
			var v = rawKv[k];
			if (typeof v === 'string' && v.length >= 4 && out.indexOf(v) === -1) {
				out.push(v);
			}
			if (/^fss_node_\d+$/.test(k) && typeof v === 'string') {
				var trimmed = trim(v);
				var jsonText = '';
				if (trimmed.charAt(0) === '{') {
					jsonText = trimmed;
				} else {
					var dec = base64DecodeUtf8(trimmed);
					if (dec && trim(dec).charAt(0) === '{') jsonText = trim(dec);
				}
				if (jsonText) {
					try {
						var parsed = JSON.parse(jsonText);
						if (isObj(parsed)) {
							collectSecretsFromParsedObj(parsed, out, []);
						}
					} catch (e1) {}
				}
			} else if (typeof v === 'string') {
				var tv = trim(v);
				if (tv.charAt(0) === '{' || tv.charAt(0) === '[') {
					try {
						var parsedOther = JSON.parse(tv);
						if (parsedOther && typeof parsedOther === 'object') {
							collectSecretsFromParsedObj(parsedOther, out, []);
						}
					} catch (e2) {}
				}
			}
		}
		return out;
	}
	function sanitizeEncodedJsonKv(strVal, extraSecrets) {
		var trimmed = trim(strVal);
		if (!trimmed) return '';
		if (trimmed.charAt(0) === '[' || trimmed.charAt(0) === '{') {
			try {
				var rawParsed = JSON.parse(trimmed);
				return JSON.stringify(redactTree(rawParsed, extraSecrets));
			} catch (eRaw) {
				return redactText(strVal, extraSecrets);
			}
		}
		var dec = base64DecodeUtf8(trimmed);
		if (dec) {
			var decTrim = trim(dec);
			if (decTrim.charAt(0) === '[' || decTrim.charAt(0) === '{') {
				try {
					var parsed = JSON.parse(decTrim);
					return base64EncodeUtf8(JSON.stringify(redactTree(parsed, extraSecrets)));
				} catch (eDec) {}
			}
		}
		return redactText(strVal, extraSecrets);
	}
	function sanitizeKv(rawKv, extraSecrets) {
		var out = {};
		if (!isObj(rawKv)) return out;
		var keys = Object.keys(rawKv);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (SENSITIVE_KEY_RE.test(k)) continue;
			if (!own(SAFE_KV_EXACT, k) && !SAFE_ACL_ROW_RE.test(k)) continue;
			var val = rawKv[k];
			if (val === undefined || val === null) continue;
			var strVal = typeof val === 'string' ? val : String(val);
			if (k === 'ss_basic_shunt_rules' || k === 'ss_basic_shunt_custom_presets') {
				strVal = sanitizeEncodedJsonKv(strVal, extraSecrets);
			} else {
				strVal = redactText(strVal, extraSecrets);
			}
			out[k] = strVal;
		}
		return out;
	}

	function detectCustomL3MetaDs(typeNum, rawNode) {
		if (!isObj(rawNode)) return null;
		var rawJson = '';
		if (typeNum === 4 && (String(rawNode.xray_use_json || '') === '1' || rawNode.xray_use_json === true || rawNode.useJson === true)) {
			rawJson = String(rawNode.xray_json || '');
		} else if (typeNum === 3 && (String(rawNode.v2ray_use_json || '') === '1' || rawNode.v2ray_use_json === true || rawNode.useJson === true)) {
			rawJson = String(rawNode.v2ray_json || '');
		} else {
			return null;
		}
		var txt = trim(rawJson);
		if (!txt) return null;
		if (txt.charAt(0) !== '{' && typeof decodeBase64Utf8 === 'function') {
			txt = trim(decodeBase64Utf8(txt) || '');
		}
		if (!txt || txt.charAt(0) !== '{') return null;
		try {
			var parsed = JSON.parse(txt);
			var ob = (parsed && isObj(parsed.outbound)) ? parsed.outbound
				: (parsed && Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0 ? parsed.outbounds[0] : null);
			var p = (ob && ob.protocol) ? lower(trim(ob.protocol)) : '';
			if (p === 'wireguard') {
				var wAddrs = (ob.settings && Array.isArray(ob.settings.address)) ? ob.settings.address.map(String).join(',') : '';
				return {customL3Proto: 'wireguard', l3V6Ready: wAddrs.indexOf(':') !== -1};
			}
			if (p === 'masque') {
				var alpnArr = ob.streamSettings && ob.streamSettings.tlsSettings && ob.streamSettings.tlsSettings.alpn;
				var alpn = (Array.isArray(alpnArr) && alpnArr.length > 0 && lower(trim(alpnArr[0])) === 'h2') ? 'h2' : 'h3';
				var warp = ob.streamSettings && ob.streamSettings.masqueSettings && ob.streamSettings.masqueSettings.warp;
				var isWarp = isObj(warp);
				var v6 = true;
				if (isWarp) {
					var mAddrs = Array.isArray(warp.address) ? warp.address.map(String).join(',') : '';
					v6 = mAddrs.indexOf(':') !== -1;
				}
				return {customL3Proto: 'masque', masqueMode: isWarp ? 'warp' : 'standard', masqueAlpn: alpn, l3V6Ready: v6};
			}
		} catch (e) {}
		return null;
	}

	function extractL3Meta(typeNum, rawNode, refsApi) {
		var Refs = refsApi || DefaultRefs || (root && root.Fss4Refs) || null;
		var n = isObj(rawNode) ? rawNode : {};
		if (isObj(n.l3Meta) && n.l3Meta.isL3) {
			var m0 = n.l3Meta;
			var mp = lower(trim(m0.l3Proto || m0.proto || 'wireguard')) === 'masque' ? 'masque' : 'wireguard';
			var mm0 = mp === 'masque' ? (lower(trim(m0.masqueMode || 'standard')) === 'warp' ? 'warp' : 'standard') : '';
			var ma0 = mp === 'masque' ? (lower(trim(m0.masqueAlpn || 'h3')) === 'h2' ? 'h2' : 'h3') : '';
			var mtu0 = parseInt(trim(m0.wgMtu !== undefined && m0.wgMtu !== null ? m0.wgMtu : (m0.mtu !== undefined && m0.mtu !== null ? m0.mtu : '1280')), 10);
			if (isNaN(mtu0)) mtu0 = 1280;
			return {
				isL3: true,
				l3Proto: mp,
				masqueMode: mm0,
				masqueAlpn: ma0,
				requiresUdpFront: typeof m0.requiresUdpFront === 'boolean' ? m0.requiresUdpFront : (mp !== 'masque' || ma0 !== 'h2'),
				v6Ready: m0.v6Ready !== false,
				wgMtu: mtu0,
				hasFinalmask: Boolean(m0.hasFinalmask || m0.hasFinalMask),
				customL3Proto: trim(m0.customL3Proto || n.customL3Proto || '')
			};
		}
		var cMeta = (!trim(n.customL3Proto || '') && (typeNum === 3 || typeNum === 4)) ? detectCustomL3MetaDs(typeNum, n) : null;
		var mergedN = cMeta ? extendObj({}, n, cMeta, {type: typeNum}) : extendObj({}, n, {type: typeNum});
		var custProto = trim((cMeta && cMeta.customL3Proto) || n.customL3Proto || '');
		if (Refs && typeof Refs.l3MetaForNode === 'function') {
			var lm = Refs.l3MetaForNode(mergedN, {});
			if (lm && lm.isL3) {
				return {
					isL3: true,
					l3Proto: lm.proto,
					masqueMode: lm.masqueMode || '',
					masqueAlpn: lm.masqueAlpn || '',
					requiresUdpFront: Boolean(lm.requiresUdpFront),
					v6Ready: Boolean(lm.v6Ready),
					wgMtu: (lm.mtu !== null && lm.mtu !== undefined) ? lm.mtu : 1280,
					hasFinalmask: Boolean(lm.hasFinalMask),
					customL3Proto: custProto
				};
			}
		}
		if (typeNum === 10 || n.l3Tunnel === true || custProto === 'wireguard' || custProto === 'masque') {
			var l3p = lower(trim(mergedN.l3_proto || mergedN.l3Proto || custProto || 'wireguard')) === 'masque' ? 'masque' : 'wireguard';
			var mm = lower(trim(mergedN.masque_mode || mergedN.masqueMode || 'standard')) === 'warp' ? 'warp' : 'standard';
			var ma = lower(trim(mergedN.masque_alpn || mergedN.masqueAlpn || 'h3')) === 'h2' ? 'h2' : 'h3';
			var v6r;
			if (typeof mergedN.l3V6Ready === 'boolean') {
				v6r = mergedN.l3V6Ready;
			} else if (typeof mergedN.v6Ready === 'boolean') {
				v6r = mergedN.v6Ready;
			} else if (l3p === 'masque') {
				v6r = mm === 'warp'
					? (String(mergedN.masque_local_addr || '').indexOf(':') !== -1)
					: (lower(trim(mergedN.masque_ip_stack || 'dual')) !== 'v4only');
			} else {
				v6r = String(mergedN.wg_local_addr || '').indexOf(':') !== -1;
			}
			var mtuN = parseInt(trim(mergedN.wg_mtu !== undefined ? mergedN.wg_mtu : (mergedN.wgMtu !== undefined ? mergedN.wgMtu : '1280')), 10);
			if (isNaN(mtuN)) mtuN = 1280;
			var hasFm = typeof mergedN.hasFinalmask === 'boolean'
				? mergedN.hasFinalmask
				: Boolean((l3p !== 'masque' && trim(mergedN.wg_fm_mode || '0') !== '' && trim(mergedN.wg_fm_mode || '0') !== '0') || trim(mergedN.l3_finalmask_json || ''));
			return {
				isL3: true,
				l3Proto: l3p,
				masqueMode: l3p === 'masque' ? mm : '',
				masqueAlpn: l3p === 'masque' ? ma : '',
				requiresUdpFront: typeof mergedN.requiresUdpFront === 'boolean' ? mergedN.requiresUdpFront : (l3p !== 'masque' || ma !== 'h2'),
				v6Ready: Boolean(v6r),
				wgMtu: mtuN,
				hasFinalmask: hasFm,
				customL3Proto: custProto
			};
		}
		return null;
	}

	/* Protocol capability matrix (#106 Decision C, delegated to Fss4Refs when available) */
	function nodeCapability(node, edition, anytlsUdp, refsApi) {
		var Refs = refsApi || DefaultRefs || (root && root.Fss4Refs) || null;
		var n = isObj(node) ? node : {};
		var ed = edition === 'lite' ? 'lite' : 'full';
		var au = String(anytlsUdp || '0') === '1' ? '1' : '0';
		var ssObfs = trim(n.ssObfs !== undefined ? n.ssObfs : (n.ss_obfs !== undefined ? n.ss_obfs : ''));
		var useJson = Boolean(n.useJson || n.use_json === '1' || n.v2ray_use_json === '1' || n.xray_use_json === '1');
		var tn = (typeof n.type === 'number' && isFinite(n.type)) ? n.type
			: (/^[0-9]{1,3}$/.test(String(n.type || '')) ? parseInt(String(n.type), 10) : null);
		var l3m = extractL3Meta(tn, n, Refs);
		var cap;
		if (Refs && typeof Refs.capForType === 'function') {
			cap = deepClone(Refs.capForType(n.type, ssObfs, ed, au, useJson));
		} else {
			var fullTypes = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
			var liteTypes = [0, 1, 3, 4, 5, 8, 10];
			var inPkg = tn !== null && (ed === 'lite' ? liteTypes.indexOf(tn) !== -1 : fullTypes.indexOf(tn) !== -1);
			if (!inPkg) {
				return {save: false, run: false, shunt: false, front: false, udp: false, share: false};
			}
			var ssOk = ssObfs === '' || ssObfs === '0' || ssObfs === 'http';
			var multi = (tn === 0 && ssOk) || tn === 3 || tn === 4 || tn === 5 || tn === 8;
			cap = {
				save: true,
				run: true,
				shunt: multi || tn === 10,
				front: multi,
				udp: tn === 6 ? false : (tn === 9 ? au === '1' : true),
				share: !useJson
			};
		}
		if (l3m && l3m.isL3) cap.front = false;
		return cap;
	}

	/* Node & Rule normalization */
	function normalizeNode(raw, extraSecrets) {
		var n = isObj(raw) ? raw : {};
		var locRaw = n.locator !== undefined && n.locator !== null ? n.locator
			: (n._id !== undefined && n._id !== null ? n._id : n.id);
		var loc = (locRaw !== undefined && locRaw !== null && /^[0-9]+$/.test(String(locRaw))) ? Number(locRaw) : null;
		var ident = trim(n.identity !== undefined ? n.identity : (n._identity !== undefined ? n._identity : ''));
		var src = trim(n.source !== undefined ? n.source : (n._source !== undefined ? n._source : (n._profile_id || '')));
		var uid = trim(n.uid || n._uid || '') || (src && ident ? (src + ':' + ident) : (ident || (loc !== null ? ('loc:' + loc) : '')));
		var rawType = n.type !== undefined && n.type !== '' ? Number(n.type) : 0;
		var typeNum = isFinite(rawType) ? rawType : 0;
		var dialerRaw = trim(n.dialerRaw !== undefined ? n.dialerRaw
			: (n._dialer_proxy !== undefined ? n._dialer_proxy : (n.dialer_proxy !== undefined ? n.dialer_proxy : '')));
		var dialerIdent = trim(n.dialerIdent !== undefined ? n.dialerIdent
			: (n._dialer_proxy_identity !== undefined ? n._dialer_proxy_identity : ''));
		var dialerUid = trim(n.dialerUid !== undefined ? n.dialerUid : '');
		var ssObfs = trim(n.ssObfs !== undefined ? n.ssObfs : (n.ss_obfs !== undefined ? n.ss_obfs : ''));
		var hy2Obfs = trim(n.hy2Obfs !== undefined ? n.hy2Obfs : (n.hy2_obfs !== undefined ? n.hy2_obfs : ''));
		var transport = trim(n.network || n.transport || '');
		var security = trim(n.security || n.tls || '');
		var obfsParamSig = trim(n.obfsParamSig || '') || sha256Hex({
			type: typeNum,
			ssObfs: ssObfs,
			hy2Obfs: hy2Obfs,
			hy2ObfsParamHash: n.hy2_obfs_pass ? sha256Hex(String(n.hy2_obfs_pass)).slice(0, 12) : '',
			ssObfsHost: trim(n.ss_obfs_host || n.ssObfsHost || ''),
			transport: transport,
			security: security,
			sni: trim(n.sni || ''),
			alpn: trim(n.alpn || '')
		}).slice(0, 16);
		var l3m = extractL3Meta(typeNum, n, DefaultRefs);

		var out = {
			locator: loc,
			uid: uid,
			identity: ident,
			source: src,
			name: redactText(trim(n.name || (loc !== null ? ('节点 #' + loc) : uid || '未命名节点')), extraSecrets),
			type: typeNum,
			state: trim(n.state || 'ready') || 'ready',
			ssObfs: ssObfs,
			hy2Obfs: hy2Obfs,
			transport: transport,
			security: security,
			obfsParamSig: obfsParamSig,
			dialerRaw: dialerRaw,
			dialerIdent: dialerIdent,
			dialerUid: dialerUid,
			useJson: Boolean(n.useJson || n.use_json === '1' || n.v2ray_use_json === '1' || n.xray_use_json === '1')
		};
		if (l3m && l3m.isL3) out.l3Meta = l3m;
		/* Keep DNS lookup metadata for #108 NO_NODE_A validation without leaking raw credentials into ViewModels. */
		var srvVal = (typeof n.server === 'string' && n.server) ? n.server : (typeof n._server === 'string' && n._server ? n._server : '');
		if (srvVal) out._server = srvVal;
		if (Array.isArray(n.a)) out.a = n.a.slice();
		if (Array.isArray(n.aaaa)) out.aaaa = n.aaaa.slice();
		if (typeof n.nodeA === 'number') out.nodeA = n.nodeA;
		if (typeof n.nodeAAAA === 'number') out.nodeAAAA = n.nodeAAAA;
		if (typeof n.dialerCache === 'string') out.dialerCache = n.dialerCache;
		return out;
	}

	function indexNodes(nodes) {
		var byLoc = Object.create(null);
		var byUid = Object.create(null);
		var byIdentity = Object.create(null);
		var identityAmbiguous = Object.create(null);
		var list = Array.isArray(nodes) ? nodes : [];
		for (var i = 0; i < list.length; i++) {
			var n = list[i];
			if (!isObj(n)) continue;
			if (n.locator !== null && n.locator !== undefined) byLoc[String(n.locator)] = n;
			if (n.uid) byUid[String(n.uid)] = n;
			if (n.identity) {
				if (own(byIdentity, n.identity)) identityAmbiguous[n.identity] = true;
				else byIdentity[n.identity] = n;
			}
		}
		return {
			list: list,
			byLoc: byLoc,
			byUid: byUid,
			byIdentity: byIdentity,
			identityAmbiguous: identityAmbiguous
		};
	}

	/* Strict identity-aware node lookup: NEVER silently falls back to nodes[0] or rebinds mismatched identity! */
	function resolveNodeStrict(rawId, rawUid, rawIdentity, nodeIdx) {
		var idx = isObj(nodeIdx) ? nodeIdx : {byLoc: {}, byUid: {}, byIdentity: {}, identityAmbiguous: {}};
		var id = trim(rawId === null || rawId === undefined ? '' : String(rawId));
		var uid = trim(rawUid || '');
		var ident = trim(rawIdentity || '');

		if (uid) {
			if (own(idx.byUid, uid)) {
				var nu = idx.byUid[uid];
				if (nu.state === 'invalid') {
					return {resolved: false, code: 'REFERENCE_DANGLING', node: nu, uid: nu.uid, locator: nu.locator, identity: nu.identity, label: nu.name};
				}
				if (nu.state && nu.state !== 'ready') {
					return {resolved: false, code: 'REFERENCE_PENDING', node: nu, uid: nu.uid, locator: nu.locator, identity: nu.identity, label: nu.name};
				}
				return {resolved: true, code: null, node: nu, uid: nu.uid, locator: nu.locator, identity: nu.identity, label: nu.name};
			}
			if (id && own(idx.byLoc, id)) {
				var occ = idx.byLoc[id];
				if (occ && occ.uid && occ.uid !== uid) {
					return {resolved: false, code: 'IDENTITY_MISMATCH', expected: uid, observed: occ.uid, node: null, uid: null, locator: null, identity: ident, label: '身份失配(' + uid + ')'};
				}
			}
			return {resolved: false, code: 'REFERENCE_DANGLING', node: null, uid: uid, locator: null, identity: ident, label: '失效节点(' + uid + ')'};
		}

		if (ident) {
			if (idx.identityAmbiguous[ident]) {
				return {resolved: false, code: 'AMBIGUOUS', node: null, uid: null, locator: null, identity: ident, label: '身份冲突(' + ident + ')'};
			}
			if (own(idx.byIdentity, ident)) {
				var ni = idx.byIdentity[ident];
				if (ni.state === 'invalid') {
					return {resolved: false, code: 'REFERENCE_DANGLING', node: ni, uid: ni.uid, locator: ni.locator, identity: ni.identity, label: ni.name};
				}
				if (ni.state && ni.state !== 'ready') {
					return {resolved: false, code: 'REFERENCE_PENDING', node: ni, uid: ni.uid, locator: ni.locator, identity: ni.identity, label: ni.name};
				}
				return {resolved: true, code: null, node: ni, uid: ni.uid, locator: ni.locator, identity: ni.identity, label: ni.name};
			}
			if (id && own(idx.byLoc, id)) {
				return {resolved: false, code: 'IDENTITY_MISMATCH', expected: ident, observed: idx.byLoc[id].identity || ('loc:' + id), node: null, uid: null, locator: null, identity: ident, label: '身份失配(' + ident + ')'};
			}
			return {resolved: false, code: 'REFERENCE_DANGLING', node: null, uid: null, locator: null, identity: ident, label: '失效节点(' + ident + ')'};
		}

		if (id) {
			if (own(idx.byUid, id)) {
				var nu2 = idx.byUid[id];
				if (nu2.state === 'invalid') {
					return {resolved: false, code: 'REFERENCE_DANGLING', node: nu2, uid: nu2.uid, locator: nu2.locator, identity: nu2.identity, label: nu2.name};
				}
				if (nu2.state && nu2.state !== 'ready') {
					return {resolved: false, code: 'REFERENCE_PENDING', node: nu2, uid: nu2.uid, locator: nu2.locator, identity: nu2.identity, label: nu2.name};
				}
				return {resolved: true, code: null, node: nu2, uid: nu2.uid, locator: nu2.locator, identity: nu2.identity, label: nu2.name};
			}
			if (own(idx.byLoc, id)) {
				var nl = idx.byLoc[id];
				if (nl.state === 'invalid') {
					return {resolved: false, code: 'REFERENCE_DANGLING', node: nl, uid: nl.uid, locator: nl.locator, identity: nl.identity, label: nl.name};
				}
				if (nl.state && nl.state !== 'ready') {
					return {resolved: false, code: 'REFERENCE_PENDING', node: nl, uid: nl.uid, locator: nl.locator, identity: nl.identity, label: nl.name};
				}
				return {resolved: true, code: null, node: nl, uid: nl.uid, locator: nl.locator, identity: nl.identity, label: nl.name};
			}
			return {resolved: false, code: 'REFERENCE_DANGLING', node: null, uid: null, locator: /^[0-9]+$/.test(id) ? Number(id) : null, identity: '', label: '失效节点(#' + id + ')'};
		}

		return {resolved: false, code: 'TARGET_SELECTION_REQUIRED', node: null, uid: null, locator: null, identity: '', label: '未选择节点'};
	}

	function normalizeFrontState(rawDialerId, rawDialerUid, rawDialerIdent, explicitMode) {
		var raw = trim(rawDialerId === null || rawDialerId === undefined ? '' : String(rawDialerId));
		var uid = trim(rawDialerUid || '');
		var ident = trim(rawDialerIdent || '');
		var mode = lower(trim(explicitMode || ''));
		if (mode === 'none' || upper(raw) === 'NONE') {
			return {mode: 'none', id: 'NONE', uid: '', identity: ''};
		}
		if (mode === 'inherit' || (!raw && !uid && !ident && mode !== 'fixed')) {
			return {mode: 'inherit', id: '', uid: '', identity: ''};
		}
		return {mode: 'fixed', id: raw, uid: uid, identity: ident};
	}

	function normalizeAction(action, targetRaw) {
		var a = lower(trim(action || ''));
		if (a === 'direct' || a === 'reject' || a === 'proxy' || a === 'follow') return a;
		if (a === 'block') return 'reject';
		var t = upper(trim(targetRaw === null || targetRaw === undefined ? '' : String(targetRaw)));
		if (t === 'DIRECT') return 'direct';
		if (t === 'REJECT' || t === 'BLOCK') return 'reject';
		if (t === 'FOLLOW') return 'follow';
		return 'proxy';
	}

	function normalizeEnabled(val) {
		if (val === false || val === 0 || String(val) === '0') return false;
		return true;
	}

	function normalizeRule(rule, idx, extraSecrets) {
		var src = isObj(rule) ? rule : {};
		var id = trim(src.id !== undefined ? src.id : (src.ruleId !== undefined ? src.ruleId : ('rule_' + (idx || 1))));
		var enabled = normalizeEnabled(src.enabled);
		var preset = trim(src.preset || '');
		var customB64 = typeof src.custom_b64 === 'string' ? src.custom_b64 : '';
		var wireSource = preset ? 'builtin' : 'custom';

		var targetRaw = src.target_node_id !== undefined ? src.target_node_id
			: (src.targetUid4 !== undefined ? src.targetUid4 : (src.targetUid !== undefined ? src.targetUid : ''));
		var action = normalizeAction(src.action, targetRaw);
		var targetNodeId = '';
		if (action === 'direct') targetNodeId = 'DIRECT';
		else if (action === 'reject') targetNodeId = 'REJECT';
		else if (action === 'follow') targetNodeId = 'FOLLOW';
		else targetNodeId = trim(targetRaw);

		var f4 = normalizeFrontState(src.dialer_node_id, src.dialer_node_uid, src.dialer_node_identity, src.front4Mode);

		var ipv6Mode = lower(trim(src.ipv6_mode !== undefined ? src.ipv6_mode : (src.ipv6Mode || 'inherit')));
		if (ipv6Mode !== 'node' && ipv6Mode !== 'reject' && ipv6Mode !== 'direct' && ipv6Mode !== 'follow') {
			ipv6Mode = 'inherit';
		}
		/* Preserve hidden IPv6 target & front values even if ipv6_mode is temporarily not 'node' or entry6 is OFF! */
		var rawV6Node = trim(src.ipv6_node_id !== undefined ? src.ipv6_node_id
			: (src.targetUid6 !== undefined ? src.targetUid6 : ''));
		var rawV6Uid = trim(src.ipv6_node_uid || src.targetUid6 || '');
		var rawV6Ident = trim(src.ipv6_node_identity || '');
		var f6 = normalizeFrontState(src.ipv6_dialer_node_id, src.ipv6_dialer_node_uid, src.ipv6_dialer_node_identity, src.front6Mode);

		var out = {
			id: id,
			enabled: enabled,
			source: wireSource,
			preset: preset,
			custom_b64: customB64,
			action: action,
			target_node_id: targetNodeId,
			target_node_uid: action === 'proxy' ? trim(src.target_node_uid || src.targetUid4 || src.targetUid || '') : '',
			target_node_identity: action === 'proxy' ? trim(src.target_node_identity || '') : '',
			dialer_node_id: f4.id,
			dialer_node_uid: f4.uid,
			dialer_node_identity: f4.identity,
			front4Mode: f4.mode,
			ipv6_mode: ipv6Mode,
			ipv6_node_id: rawV6Node,
			ipv6_node_uid: rawV6Uid,
			ipv6_node_identity: rawV6Ident,
			ipv6_dialer_node_id: f6.id,
			ipv6_dialer_node_uid: f6.uid,
			ipv6_dialer_node_identity: f6.identity,
			front6Mode: f6.mode,
			remark: redactText(trim(src.remark || ''), extraSecrets)
		};
		/* Preserve hidden IPv4 proxy node selection if temporarily switched to direct/reject in editor. */
		if (src._hiddenIpv4Node !== undefined) out._hiddenIpv4Node = deepClone(src._hiddenIpv4Node);
		if (src._hiddenIpv6Node !== undefined) out._hiddenIpv6Node = deepClone(src._hiddenIpv6Node);
		if (Array.isArray(src.domains)) out.domains = src.domains.slice();
		if (Array.isArray(src.ips)) out.ips = src.ips.slice();
		if (Array.isArray(src.keywords)) out.keywords = src.keywords.slice();
		return out;
	}

	function serializeRuleForDbus(rule) {
		var r = normalizeRule(rule, 1);
		return {
			id: r.id,
			enabled: r.enabled ? '1' : '0',
			source: r.preset ? 'builtin' : 'custom',
			preset: r.preset,
			custom_b64: r.preset ? '' : r.custom_b64,
			target_node_id: r.target_node_id,
			target_node_identity: r.target_node_identity,
			dialer_node_id: r.action === 'proxy' ? r.dialer_node_id : '',
			dialer_node_identity: r.action === 'proxy' ? r.dialer_node_identity : '',
			ipv6_mode: r.ipv6_mode,
			ipv6_node_id: r.ipv6_mode === 'node' ? r.ipv6_node_id : '',
			ipv6_node_identity: r.ipv6_mode === 'node' ? r.ipv6_node_identity : '',
			ipv6_dialer_node_id: r.ipv6_mode === 'node' ? r.ipv6_dialer_node_id : '',
			ipv6_dialer_node_identity: r.ipv6_mode === 'node' ? r.ipv6_dialer_node_identity : '',
			remark: r.remark
		};
	}

	/* Node DNS lookup capability check (#108 NO_NODE_A) for a single hop */
	function evaluateNodeDnsHop(node, opts) {
		opts = isObj(opts) ? opts : {};
		var nodeV4Only = Boolean(opts.nodeV4Only);
		var dnsRecords = isObj(opts.dnsRecords) ? opts.dnsRecords : {};
		var wan6Ready = opts.wan6Pending !== true;
		var srv = trim(node._server || '');
		var rec = (srv && own(dnsRecords, srv) && isObj(dnsRecords[srv])) ? dnsRecords[srv] : null;
		var isLit4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(srv);
		var isLit6 = srv.indexOf(':') !== -1;

		var aCount;
		var aaaaCount;
		if (typeof node.nodeA === 'number') aCount = node.nodeA;
		else if (Array.isArray(node.a)) aCount = node.a.length;
		else if (rec && Array.isArray(rec.a || rec.A || rec.ipv4)) aCount = (rec.a || rec.A || rec.ipv4).length;
		else if (isLit4) aCount = 1;
		else if (isLit6) aCount = 0;
		else if (rec) aCount = 0;
		else aCount = 1;

		if (typeof node.nodeAAAA === 'number') aaaaCount = node.nodeAAAA;
		else if (Array.isArray(node.aaaa)) aaaaCount = node.aaaa.length;
		else if (rec && Array.isArray(rec.aaaa || rec.AAAA || rec.ipv6)) aaaaCount = (rec.aaaa || rec.AAAA || rec.ipv6).length;
		else if (isLit6) aaaaCount = 1;
		else if (isLit4) aaaaCount = 0;
		else if (rec) aaaaCount = 0;
		else aaaaCount = 1;

		var cacheObj = isObj(opts.cache) ? opts.cache : {};
		var cacheAaaa = isObj(cacheObj.AAAA) ? cacheObj.AAAA : (isObj(cacheObj.aaaa) ? cacheObj.aaaa : {});
		var cVal = (srv && own(cacheAaaa, srv)) ? cacheAaaa[srv] : null;
		var hasCachedAAAA = Boolean(srv && cVal !== null && cVal !== false && cVal !== '' && (!Array.isArray(cVal) || cVal.length > 0));
		var effDialerCache = node.dialerCache || (hasCachedAAAA ? 'AAAA' : null);

		var Routes = opts.routesApi || DefaultRoutes || (root && root.Fss4Routes) || null;
		if (Routes && typeof Routes.nodeLookupDecision === 'function') {
			var dec = Routes.nodeLookupDecision({
				nodeV4Only: nodeV4Only,
				nodeA: aCount,
				nodeAAAA: aaaaCount,
				wan6: wan6Ready,
				dialerCache: effDialerCache,
				business6: []
			});
			var cacheDropped = Boolean(nodeV4Only && (effDialerCache === 'AAAA' || (dec.dialer && dec.dialer.cacheDropped === true)));
			return {
				ok: dec.code === null,
				code: dec.code,
				aCount: aCount,
				aaaaCount: aaaaCount,
				server: dec.server,
				query: dec.query,
				reuseAAAA: dec.reuseAAAA,
				cacheDropped: cacheDropped,
				dialer: dec.dialer ? deepClone(dec.dialer) : null,
				silentDirect: false,
				dropAllAAAA: false
			};
		}
		if (nodeV4Only && aCount === 0) {
			return {ok: false, code: 'NO_NODE_A', aCount: aCount, aaaaCount: aaaaCount, server: 'unavailable', query: 'A', reuseAAAA: false, cacheDropped: Boolean(effDialerCache === 'AAAA'), dialer: null, silentDirect: false, dropAllAAAA: false};
		}
		var ok = aCount > 0 || (aaaaCount > 0 && wan6Ready);
		return {ok: ok, code: ok ? null : 'NO_NODE_A', aCount: aCount, aaaaCount: aaaaCount, server: aCount > 0 ? 'A' : (aaaaCount > 0 ? 'AAAA' : 'unavailable'), query: nodeV4Only ? 'A' : (aCount > 0 ? 'A' : 'AAAA'), reuseAAAA: !nodeV4Only, cacheDropped: Boolean(nodeV4Only && effDialerCache === 'AAAA'), dialer: null, silentDirect: false, dropAllAAAA: false};
	}

	/* Tri-state front chain expansion (#106 Decision C) with exact family & node error pinning! */
	function resolveFrontChain(nodes, targetSpec, frontSpec, opts) {
		opts = isObj(opts) ? opts : {};
		var family = opts.family === 'ipv6' || opts.family === '6' ? 'ipv6' : 'ipv4';
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var anytlsUdp = String(opts.anytlsUdp || '0') === '1' ? '1' : '0';
		var refsApi = opts.refsApi || DefaultRefs || (root && root.Fss4Refs) || null;
		var nodeIdx = indexNodes(nodes);

		var tRes = resolveNodeStrict(
			targetSpec && targetSpec.id,
			targetSpec && targetSpec.uid,
			targetSpec && targetSpec.identity,
			nodeIdx
		);
		var fNorm = normalizeFrontState(
			frontSpec && frontSpec.id,
			frontSpec && frontSpec.uid,
			frontSpec && frontSpec.identity,
			frontSpec && frontSpec.mode
		);

		var errors = [];
		var warnings = [];
		function pushErr(code, nodeObj, detail) {
			errors.push(extendObj({
				code: code,
				family: family,
				nodeUid: nodeObj && nodeObj.uid ? nodeObj.uid : (detail && detail.nodeUid ? detail.nodeUid : null),
				nodeLocator: nodeObj && nodeObj.locator !== undefined ? nodeObj.locator : (detail && detail.nodeLocator !== undefined ? detail.nodeLocator : null),
				nodeName: nodeObj && nodeObj.name ? nodeObj.name : (detail && detail.nodeName ? detail.nodeName : ''),
				hopRole: detail && detail.hopRole ? detail.hopRole : 'landing',
				message: detail && detail.message ? detail.message : code
			}, detail || {}));
		}

		if (!tRes.resolved || !tRes.node) {
			pushErr(tRes.code || 'REFERENCE_DANGLING', tRes.node, {
				nodeUid: tRes.uid || null,
				nodeLocator: tRes.locator !== undefined ? tRes.locator : null,
				nodeName: tRes.label || '',
				hopRole: 'landing',
				message: family.toUpperCase() + ' 落地节点不可用：' + (tRes.code || 'REFERENCE_DANGLING')
			});
			return {
				ok: false,
				family: family,
				frontMode: fNorm.mode,
				frontDisabledExplicitly: fNorm.mode === 'none',
				inheritedFrontNode: null,
				effectiveFrontNode: null,
				landingNode: null,
				hops: [],
				path: [],
				pathLabels: [],
				hopCount: 0,
				maxHops: MAX_CHAIN_HOPS,
				cycle: [],
				dnsChecks: [],
				warnings: warnings,
				errors: errors
			};
		}

		var landing = tRes.node;
		var landCap = nodeCapability(landing, edition, anytlsUdp, refsApi);
		if (!landCap.shunt) {
			pushErr(edition === 'lite' && !landCap.run ? 'ACTIVE_UNSUPPORTED' : 'CAPABILITY_LOSS', landing, {
				hopRole: 'landing',
				message: family.toUpperCase() + ' 落地节点「' + landing.name + '」不支持分流落地（协议类型 ' + landing.type + (landing.ssObfs ? (' / obfs=' + landing.ssObfs) : '') + '）'
			});
		}
		var landL3 = landing.l3Meta || extractL3Meta(landing.type, landing, refsApi);
		var isLandingL3 = Boolean(landL3 && landL3.isL3);
		var requiresUdpFront = isLandingL3 ? Boolean(landL3.requiresUdpFront) : false;
		/* D4: IPv4-only L3 landing assigned to any IPv6 exit path -> HARD BLOCK */
		if (family === 'ipv6' && isLandingL3 && landL3.v6Ready === false) {
			pushErr('L3_NO_V6_LOCAL_ADDR', landing, {
				hopRole: 'landing',
				remediationAction: 'set_ipv6_reject',
				message: '规则 D4 阻断：L3 隧道节点「' + landing.name + '」仅配置 IPv4 隧道地址，无法承载 IPv6 流量；请补充 IPv6 本地地址或一键将此 IPv6 路径设为拒绝 (reject)。'
			});
		}

		/* Determine landing node's own inherited front (for display even when branch selects NONE/fixed) */
		var inheritedFrontInfo = null;
		if (landing.dialerRaw && upper(landing.dialerRaw) !== 'NONE' && landing.dialerRaw !== '0') {
			inheritedFrontInfo = resolveNodeStrict(landing.dialerRaw, landing.dialerUid, landing.dialerIdent, nodeIdx);
		}

		/* Determine first front hop according to tri-state frontMode: 'none' vs 'inherit' vs 'fixed' */
		var firstFrontRes = null;
		if (fNorm.mode === 'none') {
			firstFrontRes = null;
		} else if (fNorm.mode === 'fixed') {
			firstFrontRes = resolveNodeStrict(fNorm.id, fNorm.uid, fNorm.identity, nodeIdx);
			if (!firstFrontRes.resolved) {
				var fixedErrCode = firstFrontRes.code === 'IDENTITY_MISMATCH' ? 'IDENTITY_MISMATCH'
					: (firstFrontRes.code === 'AMBIGUOUS' ? 'AMBIGUOUS'
						: (firstFrontRes.code === 'REFERENCE_PENDING' ? 'FRONT_PENDING' : 'FRONT_DANGLING'));
				pushErr(fixedErrCode, firstFrontRes.node, {
					nodeUid: firstFrontRes.uid || fNorm.uid || null,
					nodeLocator: firstFrontRes.locator !== undefined ? firstFrontRes.locator : null,
					nodeName: firstFrontRes.label || fNorm.id || '失效前置',
					hopRole: 'front',
					message: family.toUpperCase() + ' 指定前置代理不可用：' + fixedErrCode
				});
			}
		} else {
			/* inherit mode ("") -> follows landing node's _dialer_proxy */
			if (landing.dialerRaw && upper(landing.dialerRaw) !== 'NONE' && landing.dialerRaw !== '0') {
				firstFrontRes = inheritedFrontInfo;
				if (!firstFrontRes.resolved) {
					var inhErrCode = firstFrontRes.code === 'IDENTITY_MISMATCH' ? 'IDENTITY_MISMATCH'
						: (firstFrontRes.code === 'AMBIGUOUS' ? 'AMBIGUOUS'
							: (firstFrontRes.code === 'REFERENCE_PENDING' ? 'FRONT_PENDING' : 'FRONT_DANGLING'));
					pushErr(inhErrCode, firstFrontRes.node, {
						nodeUid: firstFrontRes.uid || landing.dialerUid || null,
						nodeLocator: firstFrontRes.locator !== undefined ? firstFrontRes.locator : null,
						nodeName: firstFrontRes.label || landing.dialerRaw,
						hopRole: 'front',
						message: family.toUpperCase() + ' 继承的节点默认前置不可用：' + inhErrCode
					});
				}
			}
		}

		/* Walk landing -> inner front -> ... -> outer front, detecting cycles & >8 hops! */
		var seqNodes = [landing];
		var seqKeys = [landing.uid || ('loc:' + landing.locator)];
		var cycle = [];
		var curFront = (firstFrontRes && firstFrontRes.resolved && firstFrontRes.node) ? firstFrontRes.node : null;

		while (curFront) {
			var curKey = curFront.uid || ('loc:' + curFront.locator);
			var dupIdx = seqKeys.indexOf(curKey);
			if (dupIdx !== -1) {
				cycle = seqKeys.slice(dupIdx).concat([curKey]);
				pushErr('CHAIN_CYCLE', curFront, {
					hopRole: 'front',
					cycle: cycle.slice(),
					message: family.toUpperCase() + ' 链式前置形成环路：' + cycle.join(' -> ')
				});
				break;
			}
			var fL3 = curFront.l3Meta || extractL3Meta(curFront.type, curFront, refsApi);
			var fCap = nodeCapability(curFront, edition, anytlsUdp, refsApi);
			if (curFront.type === 10 || (fL3 && fL3.isL3)) {
				pushErr('L3_FRONT_DISALLOWED', curFront, {
					hopRole: 'front',
					message: family.toUpperCase() + ' 规则 D2 阻断：L3 隧道节点「' + curFront.name + '」禁止作为链式前置跳'
				});
			} else if (!fCap.front) {
				pushErr(edition === 'lite' && !fCap.run ? 'ACTIVE_UNSUPPORTED' : 'CAPABILITY_LOSS', curFront, {
					hopRole: 'front',
					message: family.toUpperCase() + ' 前置节点「' + curFront.name + '」不支持作为前置跳（协议 ' + curFront.type + (curFront.ssObfs ? (' / obfs=' + curFront.ssObfs) : '') + '）'
				});
			} else if (requiresUdpFront) {
				if (!fCap.udp) {
					pushErr('FRONT_NO_UDP', curFront, {
						hopRole: 'front',
						message: family.toUpperCase() + ' L3 载体（' + (landL3.l3Proto === 'masque' ? 'MASQUE/H3' : 'WireGuard') + '）需要前置支持 UDP，但节点「' + curFront.name + '」不支持 UDP'
					});
				} else if (curFront.type === 0) {
					warnings.push({
						code: 'FRONT_SS_NATIVE_UDP',
						family: family,
						nodeUid: curFront.uid || null,
						nodeLocator: curFront.locator !== undefined ? curFront.locator : null,
						nodeName: curFront.name || '',
						hopRole: 'front',
						message: '规则 D3 提示：前置节点「' + curFront.name + '」为 Shadowsocks，请确认对端已开启 UDP 转发，否则 ' + (landL3.l3Proto === 'masque' ? 'MASQUE/H3' : 'WireGuard') + ' 握手将超时。'
					});
				}
			}
			seqNodes.push(curFront);
			seqKeys.push(curKey);
			if (seqNodes.length > MAX_CHAIN_HOPS) {
				pushErr('CHAIN_DEPTH', curFront, {
					hopRole: 'front',
					observedHops: seqNodes.length,
					maxHops: MAX_CHAIN_HOPS,
					message: family.toUpperCase() + ' 链式代理跳数超过上限（含落地最多 ' + MAX_CHAIN_HOPS + ' 跳，当前第 ' + seqNodes.length + ' 跳）'
				});
				break;
			}
			/* Follow next inherited front hop */
			if (curFront.dialerRaw && upper(curFront.dialerRaw) !== 'NONE' && curFront.dialerRaw !== '0') {
				var nextRes = resolveNodeStrict(curFront.dialerRaw, curFront.dialerUid, curFront.dialerIdent, nodeIdx);
				if (!nextRes.resolved || !nextRes.node) {
					var nxtErr = nextRes.code === 'IDENTITY_MISMATCH' ? 'IDENTITY_MISMATCH'
						: (nextRes.code === 'AMBIGUOUS' ? 'AMBIGUOUS'
							: (nextRes.code === 'REFERENCE_PENDING' ? 'FRONT_PENDING' : 'FRONT_DANGLING'));
					pushErr(nxtErr, nextRes.node, {
						nodeUid: nextRes.uid || curFront.dialerUid || null,
						nodeLocator: nextRes.locator !== undefined ? nextRes.locator : null,
						nodeName: nextRes.label || curFront.dialerRaw,
						hopRole: 'front',
						message: family.toUpperCase() + ' 上游前置「' + curFront.name + '」的下一跳不可用：' + nxtErr
					});
					break;
				}
				curFront = nextRes.node;
			} else {
				curFront = null;
			}
		}

		/* Reverse to actual dial order: outerFront -> ... -> innerFront -> landing */
		var orderedHops = seqNodes.slice().reverse();
		if (isLandingL3 && orderedHops.length > 1) {
			if (landing.type === 10 && landL3.l3Proto !== 'masque' && landL3.wgMtu > 1280) {
				warnings.push({
					code: 'WG_CHAIN_MTU',
					family: family,
					nodeUid: landing.uid || null,
					nodeLocator: landing.locator !== undefined ? landing.locator : null,
					nodeName: landing.name || '',
					hopRole: 'landing',
					message: '链式 WireGuard 建议将 MTU 设为 1280（当前 ' + String(landL3.wgMtu) + '），以避免外层封装分片降速。'
				});
			}
			if (landing.type === 10 && landL3.hasFinalmask) {
				warnings.push({
					code: 'L3_CHAIN_FM_SKIPPED',
					family: family,
					nodeUid: landing.uid || null,
					nodeLocator: landing.locator !== undefined ? landing.locator : null,
					nodeName: landing.name || '',
					hopRole: 'landing',
					message: '链式模式下 FinalMask UDP 伪装将自动跳过，仅在直连时生效。'
				});
			}
		}
		var path = [];
		var pathLabels = [];
		var dnsChecks = [];
		for (var hi = 0; hi < orderedHops.length; hi++) {
			var hn = orderedHops[hi];
			var isLanding = (hi === orderedHops.length - 1);
			path.push(hn.uid || ('loc:' + hn.locator));
			pathLabels.push(hn.name);
			var dnsRes = evaluateNodeDnsHop(hn, opts);
			dnsChecks.push(extendObj({
				uid: hn.uid,
				locator: hn.locator,
				name: hn.name,
				hopRole: isLanding ? 'landing' : 'front'
			}, dnsRes));
			if (!dnsRes.ok && dnsRes.code === 'NO_NODE_A') {
				pushErr('NO_NODE_A', hn, {
					hopRole: isLanding ? 'landing' : 'front',
					silentDirect: false,
					dropAllAAAA: false,
					message: family.toUpperCase() + ' 节点「' + hn.name + '」仅解析到 AAAA 而开启了「节点域名仅解析 IPv4」（预检阻断，绝不转为直连）'
				});
			}
		}

		return {
			ok: errors.length === 0,
			family: family,
			frontMode: fNorm.mode,
			frontDisabledExplicitly: fNorm.mode === 'none',
			inheritedFrontNode: (inheritedFrontInfo && inheritedFrontInfo.resolved && inheritedFrontInfo.node)
				? {uid: inheritedFrontInfo.node.uid, locator: inheritedFrontInfo.node.locator, name: inheritedFrontInfo.node.name}
				: null,
			effectiveFrontNode: orderedHops.length > 1
				? {uid: orderedHops[orderedHops.length - 2].uid, locator: orderedHops[orderedHops.length - 2].locator, name: orderedHops[orderedHops.length - 2].name}
				: null,
			landingNode: {
				uid: landing.uid,
				locator: landing.locator,
				identity: landing.identity,
				name: landing.name,
				type: landing.type,
				ssObfs: landing.ssObfs
			},
			hops: orderedHops.map(function(h, idx2) {
				return {
					order: idx2 + 1,
					uid: h.uid,
					locator: h.locator,
					identity: h.identity,
					name: h.name,
					type: h.type,
					role: idx2 === orderedHops.length - 1 ? 'landing' : 'front',
					obfsParamSig: h.obfsParamSig
				};
			}),
			path: path,
			pathLabels: pathLabels,
			pathDisplay: pathLabels.join(' -> '),
			hopCount: orderedHops.length,
			maxHops: MAX_CHAIN_HOPS,
			cycle: cycle,
			dnsChecks: dnsChecks,
			warnings: warnings,
			errors: errors
		};
	}

	/* Compute runtime IPv6 inbound/forwarding mode (mirrors ssconfig.sh ipv6_proxy_runtime_mode & ss_node_shunt.sh) */
	function computeIpv6RuntimeMode(state) {
		var mode = String(state.mode || '7');
		var entry6 = Boolean(state.entry6);
		if (!entry6) {
			return {
				runtimeMode: 'off',
				tproxyPort6: 3333,
				needsDedicatedInbound: false,
				allowsProxyAAAA: false,
				reason: 'ENTRY6_DISABLED'
			};
		}
		var g6 = isObj(state.global6) ? state.global6 : {mode: 'follow'};
		var outMode = lower(g6.mode || 'follow');
		var rules = Array.isArray(state.rules) ? state.rules : [];
		var hasPerRuleIpv6 = false;
		for (var i = 0; i < rules.length; i++) {
			var r = normalizeRule(rules[i], i + 1);
			if (r.enabled && (r.ipv6_mode === 'node' || r.ipv6_mode === 'reject' || r.ipv6_mode === 'direct')) {
				hasPerRuleIpv6 = true;
				break;
			}
		}
		var nodeIdx = indexNodes(state.nodes || []);
		var g6NodeOk = false;
		var g6NodeLoc = null;
		if (outMode === 'node') {
			var g6Res = resolveNodeStrict(
				g6.locator !== undefined && g6.locator !== null ? g6.locator : g6.target,
				g6.targetUid || g6.uid,
				g6.identity,
				nodeIdx
			);
			if (g6Res.resolved && g6Res.node) {
				var g6Cap = nodeCapability(g6Res.node, state.edition, state.anytlsUdp, state.refsApi);
				if (g6Cap.shunt) {
					g6NodeOk = true;
					g6NodeLoc = g6Res.node.locator;
				}
			}
		}

		if (mode === '7') {
			if (outMode === 'node' && !g6NodeOk) {
				return {
					runtimeMode: 'reject_fw',
					tproxyPort6: 3333,
					needsDedicatedInbound: hasPerRuleIpv6,
					allowsProxyAAAA: false,
					reason: 'GLOBAL_IPV6_NODE_INVALID'
				};
			}
			var needsDedicated = (outMode !== 'follow') || hasPerRuleIpv6;
			var allowsAAAA = outMode !== 'reject' || state.policy6 === 'fallback' || hasPerRuleIpv6;
			return {
				runtimeMode: needsDedicated ? 'tproxy_v6' : 'tproxy',
				tproxyPort6: needsDedicated ? 3334 : 3333,
				needsDedicatedInbound: needsDedicated,
				allowsProxyAAAA: allowsAAAA,
				reason: needsDedicated ? 'DEDICATED_IPV6_INBOUND' : 'FOLLOW_MAIN_TPROXY'
			};
		}

		/* Single-node modes (1/2/3/5) */
		var sysLoc = state.systemRef && state.systemRef.locator !== undefined ? state.systemRef.locator : null;
		var sysNode = sysLoc !== null ? nodeIdx.byLoc[String(sysLoc)] : null;
		var sysIsXray = sysNode ? (sysNode.type === 0 || sysNode.type === 3 || sysNode.type === 4 || sysNode.type === 5 || sysNode.type === 8) : false;

		if (outMode === 'follow') {
			return {runtimeMode: 'tproxy', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: true, reason: 'FOLLOW_SINGLE_NODE'};
		}
		if (outMode === 'reject') {
			return {runtimeMode: 'reject_fw', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: false, reason: 'SINGLE_NODE_REJECT_FW'};
		}
		if (outMode === 'direct') {
			return {runtimeMode: 'direct_bypass', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: true, reason: 'SINGLE_NODE_DIRECT_BYPASS'};
		}
		if (outMode === 'node') {
			if (!sysIsXray || !g6NodeOk) {
				return {runtimeMode: 'reject_fw', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: false, reason: !sysIsXray ? 'NON_XRAY_CORE_SAFE_REJECT' : 'GLOBAL_IPV6_NODE_INVALID'};
			}
			if (sysLoc !== null && g6NodeLoc !== null && Number(sysLoc) === Number(g6NodeLoc)) {
				return {runtimeMode: 'tproxy', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: true, reason: 'SAME_AS_SYSTEM_NODE'};
			}
			return {runtimeMode: 'tproxy_v6', tproxyPort6: 3334, needsDedicatedInbound: true, allowsProxyAAAA: true, reason: 'SINGLE_NODE_DEDICATED_IPV6'};
		}
		return {runtimeMode: 'tproxy', tproxyPort6: 3333, needsDedicatedInbound: false, allowsProxyAAAA: true, reason: 'FOLLOW'};
	}

	/* Strict loadedEvidence check matching Fss4Routes.loadedOk (full epoch parity + component readback + saved===loaded when no separate loaded snapshot) */
	function isLoadedEvidenceVerified(loadedEv, epoch, opts) {
		opts = isObj(opts) ? opts : {};
		if (!isObj(loadedEv) || loadedEv.verified !== true) return false;
		if (!isObj(epoch) || epoch.loadedRevision === null || epoch.loadedRevision === undefined) return false;
		if (loadedEv.loadedRevision === null || loadedEv.loadedRevision === undefined) return false;
		if (loadedEv.loadedRevision !== epoch.loadedRevision) return false;
		if (opts.hasSeparateLoadedSnapshot !== true && epoch.savedRevision !== null && epoch.savedRevision !== undefined) {
			if (Number(epoch.savedRevision) !== Number(epoch.loadedRevision)) return false;
		}
		if (loadedEv.runEpoch !== epoch.runEpoch) return false;
		if (loadedEv.bootId !== epoch.bootId) return false;
		if (loadedEv.wanEpoch !== epoch.wanEpoch) return false;
		var comps = isObj(loadedEv.components) ? loadedEv.components : null;
		var compsOk = false;
		if (comps) {
			var ckeys = Object.keys(comps);
			if (ckeys.length > 0) {
				compsOk = true;
				for (var i = 0; i < ckeys.length; i++) {
					var c = comps[ckeys[i]];
					var okOne = c === 'verified' || c === 'unchanged' || (isObj(c) && c.verified === true);
					if (!okOne) { compsOk = false; break; }
				}
			}
		}
		return loadedEv.readback === true || loadedEv.componentsReadback === true || compsOk;
	}

	function resolveEffectiveSystemRef(stateObj, nodeIdx, cleanKv) {
		var kv = isObj(cleanKv) ? cleanKv : sanitizeKv(stateObj.kv || {}, stateObj.secrets);
		if (isObj(stateObj.systemRef)) {
			var sr = deepClone(stateObj.systemRef);
			if (sr.mismatch === true || sr.ambiguous === true) {
				return {
					present: true,
					resolved: false,
					code: sr.ambiguous ? 'AMBIGUOUS' : 'IDENTITY_MISMATCH',
					ref: {
						owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
						uid: null, locator: null, mismatch: true, front: 'inherit', frontUid: null
					},
					targetSpec: {id: null, uid: null, identity: sr.identity || ''}
				};
			}
			var srCheck = resolveNodeStrict(sr.locator, sr.uid, sr.identity, nodeIdx);
			var srMis = srCheck.code === 'IDENTITY_MISMATCH' || srCheck.code === 'AMBIGUOUS';
			return {
				present: true,
				resolved: srCheck.resolved,
				code: srCheck.code,
				ref: {
					owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
					uid: srCheck.resolved ? srCheck.uid : (srMis ? null : (sr.uid || null)),
					locator: srCheck.resolved ? srCheck.locator : null,
					mismatch: srMis ? true : undefined,
					front: sr.front || 'inherit',
					frontUid: sr.frontUid || null
				},
				targetSpec: {id: sr.locator, uid: sr.uid, identity: sr.identity}
			};
		}
		var sysRaw = stateObj.schema === 2 ? trim(kv.fss_node_current || '') : trim(kv.ssconf_basic_node || '');
		var sysIdent = trim(kv.fss_node_current_identity || kv.fss_current_node_identity || '');
		if (!sysRaw && !sysIdent) {
			return {present: false, resolved: false, code: 'TARGET_SELECTION_REQUIRED', ref: null, targetSpec: {id: '', uid: '', identity: ''}};
		}
		var sRes = resolveNodeStrict(sysRaw, null, sysIdent, nodeIdx);
		var sMis = sRes.code === 'IDENTITY_MISMATCH' || sRes.code === 'AMBIGUOUS';
		return {
			present: true,
			resolved: sRes.resolved,
			code: sRes.code,
			ref: {
				owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
				uid: sRes.resolved ? sRes.uid : null,
				locator: sRes.resolved ? sRes.locator : null,
				mismatch: sMis ? true : undefined,
				front: 'inherit', frontUid: null
			},
			targetSpec: {id: sysRaw, uid: '', identity: sysIdent}
		};
	}

	/* Build exact #108 Fss4Routes snapshot (preserving extras & fronts so JS and ss_fss4_routes.sh match 100%!) */
	function safeAssetSlug(name) {
		var s = lower(String(name || 'asset')).replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
		return s || 'asset';
	}

	function buildRoutesSnapshot(state, opts) {
		opts = isObj(opts) ? opts : {};
		var nodesList = Array.isArray(state.nodes) ? state.nodes : [];
		var nodeIdx = indexNodes(nodesList);
		var extras = {};
		var snapNodes = [];
		var i;
		for (i = 0; i < nodesList.length; i++) {
			var nd = nodesList[i];
			var sNode = {
				locator: nd.locator,
				uid: nd.uid,
				identity: nd.identity,
				source: nd.source,
				type: nd.type,
				state: nd.state || 'ready'
			};
			if (nd._server) sNode.server = nd._server;
			if (Array.isArray(nd.a)) sNode.a = nd.a.slice();
			if (Array.isArray(nd.aaaa)) sNode.aaaa = nd.aaaa.slice();
			if (typeof nd.nodeA === 'number') sNode.nodeA = nd.nodeA;
			if (typeof nd.nodeAAAA === 'number') sNode.nodeAAAA = nd.nodeAAAA;
			snapNodes.push(sNode);
			if (nd.locator !== null && nd.locator !== undefined) {
				var ex = {};
				if (nd.ssObfs) ex.ssObfs = nd.ssObfs;
				if (nd.dialerRaw) ex.dialerRaw = nd.dialerRaw;
				if (nd.dialerIdent) ex.dialerIdent = nd.dialerIdent;
				if (nd.useJson) ex.useJson = true;
				if (nd.l3Meta && nd.l3Meta.isL3) {
					ex.l3Proto = nd.l3Meta.l3Proto;
					if (nd.l3Meta.masqueMode) ex.masqueMode = nd.l3Meta.masqueMode;
					if (nd.l3Meta.masqueAlpn) ex.masqueAlpn = nd.l3Meta.masqueAlpn;
					ex.l3V6Ready = nd.l3Meta.v6Ready;
					if (nd.l3Meta.wgMtu !== null && nd.l3Meta.wgMtu !== undefined) ex.wgMtu = nd.l3Meta.wgMtu;
					if (nd.l3Meta.hasFinalmask) ex.l3HasFm = true;
					if (nd.l3Meta.customL3Proto) ex.customL3Proto = nd.l3Meta.customL3Proto;
				}
				if (Object.keys(ex).length > 0) extras[String(nd.locator)] = ex;
			}
		}

		var manifestById = isObj(state.manifestById) ? state.manifestById : {};
		var customPresets = Array.isArray(state.customPresets) ? deepClone(state.customPresets) : [];
		var customById = Object.create(null);
		for (i = 0; i < customPresets.length; i++) {
			if (customPresets[i] && customPresets[i].id) customById[String(customPresets[i].id)] = customPresets[i];
		}

		var presetDefs = {};
		var siteAssets = {};
		var ipAssets = {};
		var srcSites = isObj(state.assetMaterials)
			? (isObj(state.assetMaterials.siteAssets) ? state.assetMaterials.siteAssets
				: (isObj(state.assetMaterials.site) ? state.assetMaterials.site : {}))
			: {};
		var srcIps = isObj(state.assetMaterials)
			? (isObj(state.assetMaterials.ipAssets) ? state.assetMaterials.ipAssets
				: (isObj(state.assetMaterials.ip) ? state.assetMaterials.ip : {}))
			: {};

		var rulesList = Array.isArray(opts.rulesOverride) ? opts.rulesOverride : (Array.isArray(state.rules) ? state.rules : []);
		var usedPresets = Object.create(null);
		for (i = 0; i < rulesList.length; i++) {
			var pid = trim(rulesList[i] && rulesList[i].preset ? rulesList[i].preset : '');
			if (pid) usedPresets[pid] = true;
		}
		var predictionLimited = false;
		Object.keys(usedPresets).forEach(function(pidKey) {
			if (own(manifestById, pidKey)) {
				var mp = manifestById[pidKey];
				var sArr = Array.isArray(mp.site_assets) ? mp.site_assets.slice() : (Array.isArray(mp.site) ? mp.site.slice() : []);
				var iArr = Array.isArray(mp.ip_assets) ? mp.ip_assets.slice() : (Array.isArray(mp.ip) ? mp.ip.slice() : []);
				presetDefs[pidKey] = {id: pidKey, site: sArr, ip: iArr};
				if (isObj(state.assetMaterials) && isObj(state.assetMaterials.presets) && isObj(state.assetMaterials.presets[pidKey])) {
					var pm = state.assetMaterials.presets[pidKey];
					if (pm.domains !== undefined) presetDefs[pidKey].domains = pm.domains;
					if (pm.ips !== undefined) presetDefs[pidKey].ips = pm.ips;
					if (pm.text !== undefined) presetDefs[pidKey].text = pm.text;
				}
				var k;
				for (k = 0; k < sArr.length; k++) {
					var sk = sArr[k];
					if (own(srcSites, sk) && srcSites[sk] !== null && srcSites[sk] !== undefined) {
						siteAssets[sk] = srcSites[sk];
					} else if ((mp.site_count || 0) > 0 || !presetDefs[pidKey].domains) {
						siteAssets[sk] = ['domain:preset-' + safeAssetSlug(sk) + '.fss4-symbolic.invalid'];
						predictionLimited = true;
					}
				}
				for (k = 0; k < iArr.length; k++) {
					var ik = iArr[k];
					if (own(srcIps, ik) && srcIps[ik] !== null && srcIps[ik] !== undefined) {
						ipAssets[ik] = srcIps[ik];
					}
				}
			}
		});

		var refs = [];
		var fronts = {};
		var cleanKv = sanitizeKv(state.kv, state.secrets);

		/* System node reference (NEVER falls back to nodes[0], NEVER rebinds mismatched identity!) */
		var effSys = resolveEffectiveSystemRef(state, nodeIdx, cleanKv);
		if (effSys.present && effSys.ref) {
			var sysRefOut = {
				owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
				uid: effSys.ref.uid, locator: effSys.ref.locator,
				front: effSys.ref.front || 'inherit', frontUid: effSys.ref.frontUid || null
			};
			if (effSys.ref.mismatch === true) sysRefOut.mismatch = true;
			refs.push(sysRefOut);
		}

		/* Fallback reference (supports follow + fixed front AND strict identity-mismatch guard!) */
		var fb = isObj(opts.fallbackOverride) ? opts.fallbackOverride : (isObj(state.fallback) ? state.fallback : {binding: 'follow'});
		var fbBinding = lower(fb.binding || fb.action || 'follow');
		var fbFront = normalizeFrontState(fb.frontId || fb.dialer_node_id, fb.frontUid, fb.frontIdentity, fb.front);
		var fbFrontRes = (fbBinding !== 'direct' && fbBinding !== 'reject' && fbFront.mode === 'fixed')
			? resolveNodeStrict(fbFront.id, fbFront.uid, fbFront.identity, nodeIdx)
			: null;
		var fbFrontMis = fbFrontRes && (fbFrontRes.code === 'IDENTITY_MISMATCH' || fbFrontRes.code === 'AMBIGUOUS');
		var resolvedFallback = deepClone(fb);

		if (fbBinding === 'direct' || fbBinding === 'reject') {
			refs.push({
				owner: 'def', role: 'fallback', family: 'both', active: true, binding: fbBinding,
				uid: null, locator: null,
				front: 'inherit', frontUid: null
			});
		} else if (fbBinding === 'follow') {
			refs.push({
				owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow',
				uid: null, locator: null,
				front: fbFront.mode,
				frontUid: fbFrontRes && fbFrontRes.resolved ? fbFrontRes.uid : (fbFront.mode === 'fixed' && !fbFrontMis ? (fbFront.uid || null) : null)
			});
			if (fbFront.mode === 'fixed') {
				fronts['def|fallback|both'] = {
					loc: fbFrontRes && fbFrontRes.resolved ? fbFrontRes.locator : (!fbFrontMis && /^[0-9]+$/.test(fbFront.id) ? Number(fbFront.id) : null),
					ident: fbFront.identity || ''
				};
			}
			resolvedFallback = {
				binding: 'follow',
				targetUid: null,
				uid: null,
				locator: null,
				front: fbFront.mode === 'none' ? 'NONE' : (fbFront.mode === 'fixed' ? (fbFrontRes && fbFrontRes.resolved ? fbFrontRes.uid : (fbFrontMis ? null : fbFront.id)) : null)
			};
			if (fbFrontMis) resolvedFallback.frontMismatch = true;
		} else {
			var fbRes = resolveNodeStrict(
				fb.locator !== undefined && fb.locator !== null ? fb.locator : fb.target,
				fb.targetUid || fb.uid,
				fb.targetIdentity || fb.identity,
				nodeIdx
			);
			var fbMis = fbRes.code === 'IDENTITY_MISMATCH' || fbRes.code === 'AMBIGUOUS';
			var fbRefEntry = {
				owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed',
				uid: fbRes.resolved ? fbRes.uid : (fbMis ? null : (fb.targetUid || fb.uid || null)),
				locator: fbRes.resolved ? fbRes.locator : null,
				front: fbFront.mode,
				frontUid: fbFrontRes && fbFrontRes.resolved ? fbFrontRes.uid : (fbFront.mode === 'fixed' && !fbFrontMis ? (fbFront.uid || null) : null)
			};
			if (fbMis) fbRefEntry.mismatch = true;
			refs.push(fbRefEntry);
			if (fbFront.mode === 'fixed') {
				fronts['def|fallback|both'] = {
					loc: fbFrontRes && fbFrontRes.resolved ? fbFrontRes.locator : (!fbFrontMis && /^[0-9]+$/.test(fbFront.id) ? Number(fbFront.id) : null),
					ident: fbFront.identity || ''
				};
			}
			/* When fixed fallback front is mismatched/ambiguous, leave targetUid null on resolvedFallback so Fss4Routes.defInfoOf
			 * evaluates dr + fronts['def|fallback|both'] and blocks instead of silently rebinding via fixedRefFor! */
			resolvedFallback = {
				binding: 'fixed',
				targetUid: (fbRes.resolved && !fbFrontMis) ? fbRes.uid : null,
				uid: (fbRes.resolved && !fbFrontMis) ? fbRes.uid : null,
				locator: (fbRes.resolved && !fbFrontMis) ? fbRes.locator : null,
				front: fbFront.mode === 'none' ? 'NONE' : (fbFront.mode === 'fixed' ? (fbFrontRes && fbFrontRes.resolved ? fbFrontRes.uid : (fbFrontMis ? null : fbFront.id)) : null)
			};
			if (fbMis) resolvedFallback.mismatch = true;
			if (fbFrontMis) resolvedFallback.frontMismatch = true;
		}

		/* Global IPv6 reference */
		var g6State = isObj(opts.global6Override) ? opts.global6Override : (isObj(state.global6) ? state.global6 : {mode: 'follow'});
		var resolvedGlobal6 = {mode: lower(g6State.mode || 'follow'), id: 'global6'};
		if (resolvedGlobal6.mode !== 'follow') {
			if (resolvedGlobal6.mode === 'node') {
				var g6Res = resolveNodeStrict(
					g6State.locator !== undefined && g6State.locator !== null ? g6State.locator : g6State.target,
					g6State.targetUid || g6State.uid,
					g6State.identity,
					nodeIdx
				);
				resolvedGlobal6.targetUid = g6Res.resolved ? g6Res.uid : (g6State.targetUid || g6State.uid || null);
				resolvedGlobal6.uid = resolvedGlobal6.targetUid;
				resolvedGlobal6.locator = g6Res.resolved ? g6Res.locator : null;
				refs.push({
					owner: 'sys', role: 'ipv6', family: '6', active: true, binding: 'fixed',
					uid: resolvedGlobal6.targetUid,
					locator: resolvedGlobal6.locator,
					front: 'inherit', frontUid: null
				});
			} else {
				refs.push({
					owner: 'sys', role: 'ipv6', family: '6', active: true, binding: resolvedGlobal6.mode,
					uid: null, locator: null, front: 'inherit', frontUid: null
				});
			}
		}

		/* Rules & per-family refs + explicit front overrides */
		var compiledRules = [];
		for (i = 0; i < rulesList.length; i++) {
			var r = normalizeRule(rulesList[i], i + 1, state.secrets);
			var ruleObj = {
				id: r.id,
				enabled: r.enabled ? 1 : 0,
				source: r.source,
				preset: r.preset,
				custom_b64: r.preset ? '' : r.custom_b64,
				target_node_id: r.target_node_id,
				target_node_identity: r.target_node_identity,
				dialer_node_id: r.action === 'proxy' ? r.dialer_node_id : '',
				ipv6_mode: r.ipv6_mode,
				ipv6_node_id: r.ipv6_mode === 'node' ? r.ipv6_node_id : '',
				ipv6_node_identity: r.ipv6_mode === 'node' ? r.ipv6_node_identity : '',
				ipv6_dialer_node_id: r.ipv6_mode === 'node' ? r.ipv6_dialer_node_id : ''
			};
			if (Array.isArray(r.domains)) ruleObj.domains = r.domains.slice();
			if (Array.isArray(r.ips)) ruleObj.ips = r.ips.slice();
			if (Array.isArray(r.keywords)) ruleObj.keywords = r.keywords.slice();
			compiledRules.push(ruleObj);

			var b4 = r.action === 'proxy' ? 'fixed' : r.action;
			var t4 = b4 === 'fixed' ? resolveNodeStrict(r.target_node_id, r.target_node_uid, r.target_node_identity, nodeIdx) : null;
			var t4Mis = t4 && (t4.code === 'IDENTITY_MISMATCH' || t4.code === 'AMBIGUOUS');
			var f4 = normalizeFrontState(r.dialer_node_id, r.dialer_node_uid, r.dialer_node_identity, r.front4Mode);
			var f4Res = (b4 === 'fixed' && f4.mode === 'fixed') ? resolveNodeStrict(f4.id, f4.uid, f4.identity, nodeIdx) : null;
			var f4Mis = f4Res && (f4Res.code === 'IDENTITY_MISMATCH' || f4Res.code === 'AMBIGUOUS');
			refs.push({
				owner: r.id, role: 'service', family: '4', active: r.enabled, binding: b4,
				uid: t4 && t4.resolved ? t4.uid : (b4 === 'fixed' && !t4Mis ? (r.target_node_uid || null) : null),
				locator: t4 && t4.resolved ? t4.locator : (b4 === 'fixed' && !t4Mis && !r.target_node_identity && /^[0-9]+$/.test(r.target_node_id) ? Number(r.target_node_id) : null),
				front: b4 === 'fixed' ? f4.mode : 'inherit',
				frontUid: f4Res && f4Res.resolved ? f4Res.uid : (f4.mode === 'fixed' && !f4Mis ? (f4.uid || null) : null)
			});
			if (b4 === 'fixed' && f4.mode === 'fixed') {
				fronts[r.id + '|service|4'] = {
					loc: f4Res && f4Res.resolved ? f4Res.locator : (!f4Mis && /^[0-9]+$/.test(f4.id) ? Number(f4.id) : null),
					ident: f4.identity || ''
				};
			}

			var b6 = r.ipv6_mode === 'node' ? 'fixed' : r.ipv6_mode;
			var t6 = b6 === 'fixed' ? resolveNodeStrict(r.ipv6_node_id, r.ipv6_node_uid, r.ipv6_node_identity, nodeIdx) : null;
			var t6Mis = t6 && (t6.code === 'IDENTITY_MISMATCH' || t6.code === 'AMBIGUOUS');
			var f6 = normalizeFrontState(r.ipv6_dialer_node_id, r.ipv6_dialer_node_uid, r.ipv6_dialer_node_identity, r.front6Mode);
			var f6Res = (b6 === 'fixed' && f6.mode === 'fixed') ? resolveNodeStrict(f6.id, f6.uid, f6.identity, nodeIdx) : null;
			var f6Mis = f6Res && (f6Res.code === 'IDENTITY_MISMATCH' || f6Res.code === 'AMBIGUOUS');
			refs.push({
				owner: r.id, role: 'service', family: '6', active: r.enabled, binding: b6,
				uid: t6 && t6.resolved ? t6.uid : (b6 === 'fixed' && !t6Mis ? (r.ipv6_node_uid || null) : null),
				locator: t6 && t6.resolved ? t6.locator : (b6 === 'fixed' && !t6Mis && !r.ipv6_node_identity && /^[0-9]+$/.test(r.ipv6_node_id) ? Number(r.ipv6_node_id) : null),
				front: b6 === 'fixed' ? f6.mode : 'inherit',
				frontUid: f6Res && f6Res.resolved ? f6Res.uid : (f6.mode === 'fixed' && !f6Mis ? (f6.uid || null) : null)
			});
			if (b6 === 'fixed' && f6.mode === 'fixed') {
				fronts[r.id + '|service|6'] = {
					loc: f6Res && f6Res.resolved ? f6Res.locator : (!f6Mis && /^[0-9]+$/.test(f6.id) ? Number(f6.id) : null),
					ident: f6.identity || ''
				};
			}
		}

		var effEntry6 = opts.entry6 !== undefined ? Boolean(opts.entry6) : Boolean(state.entry6);
		var effNodeV4Only = opts.nodeV4Only !== undefined ? Boolean(opts.nodeV4Only) : Boolean(state.nodeV4Only);
		var effPolicy6 = opts.policy6 || (state.policy6 === 'override' ? 'override' : 'fallback');
		var effResolver = opts.resolver || (state.resolver === 'smart' ? 'smart' : 'china');
		var effMode = opts.mode !== undefined ? String(opts.mode) : String(state.mode || '7');

		var kv = deepClone(cleanKv);
		kv.ss_basic_mode = effMode;
		kv.ss_basic_proxy_ipv6 = effEntry6 ? '1' : '0';
		kv.ss_basic_proxy_ipv6_outbound = resolvedGlobal6.mode;
		kv.ss_basic_proxy_ipv6_node = resolvedGlobal6.mode === 'node' && resolvedGlobal6.locator !== null && resolvedGlobal6.locator !== undefined ? String(resolvedGlobal6.locator) : '';
		kv.ss_basic_proxy_ipv6_priority = effPolicy6;
		kv.ss_basic_node_ipv4_only = effNodeV4Only ? '1' : '0';
		if (fbBinding === 'direct') kv.ss_basic_shunt_default_node = 'DIRECT';
		else if (fbBinding === 'reject') kv.ss_basic_shunt_default_node = 'REJECT';
		else if (fbBinding === 'follow') kv.ss_basic_shunt_default_node = 'FOLLOW';
		else if (resolvedFallback.locator !== null && resolvedFallback.locator !== undefined) kv.ss_basic_shunt_default_node = String(resolvedFallback.locator);
		else kv.ss_basic_shunt_default_node = '';
		if (fbBinding === 'direct' || fbBinding === 'reject') {
			kv.ss_basic_shunt_default_dialer_node = '';
		} else if (fbFront.mode === 'none') {
			kv.ss_basic_shunt_default_dialer_node = 'NONE';
		} else if (fbFront.mode === 'fixed') {
			kv.ss_basic_shunt_default_dialer_node = (fbFrontRes && fbFrontRes.resolved && fbFrontRes.locator !== null)
				? String(fbFrontRes.locator)
				: (fbFrontMis ? '' : (fbFront.id || ''));
		} else {
			kv.ss_basic_shunt_default_dialer_node = '';
		}

		var epoch = deepClone(isObj(state.epoch) ? state.epoch : {
			bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		});
		if (isObj(opts.epochOverride)) {
			Object.keys(opts.epochOverride).forEach(function(ek) { epoch[ek] = opts.epochOverride[ek]; });
		}
		var snapshotId = String(opts.snapshotId || state.snapshotId || 'DS88');
		var caps = isObj(state.capabilities)
			? extendObj({}, deepClone(state.capabilities), {entry6: effEntry6})
			: {udp: true, ext: true, mangle: true, entry6: effEntry6};

		var snap = {
			snapshotId: snapshotId,
			epoch: epoch,
			schema: state.schema === 1 ? 1 : 2,
			edition: state.edition === 'lite' ? 'lite' : 'full',
			nodes: snapNodes,
			refs: refs,
			rules: compiledRules,
			extras: extras,
			fronts: fronts,
			presets: presetDefs,
			customPresets: customPresets,
			siteAssets: siteAssets,
			ipAssets: ipAssets,
			global6: resolvedGlobal6,
			fallback: resolvedFallback,
			kv: kv,
			acl: isObj(state.acl) ? deepClone(state.acl) : {rows: [], mainMode: Number(effMode) || 7, dnsHijack: true},
			capabilities: caps
		};
		if (state.special) snap.special = deepClone(state.special);
		if (state.wan6 !== undefined) snap.wan6 = deepClone(state.wan6);
		if (state.wan6Ready !== undefined) snap.wan6Ready = state.wan6Ready;
		if (state.dnsRecords) snap.dnsRecords = deepClone(state.dnsRecords);
		if (state.cache) snap.cache = deepClone(state.cache);
		if (state.loadedEvidence) snap.loadedEvidence = deepClone(state.loadedEvidence);

		var compileData = {
			snapshotId: snapshotId,
			epoch: deepClone(epoch),
			view: opts.view || 'draft',
			resolver: effResolver,
			nodeV4Only: effNodeV4Only,
			entry6: effEntry6,
			policy6: effPolicy6
		};

		return {
			snapshot: snap,
			compileData: compileData,
			predictionLimited: predictionLimited
		};
	}

	function compileWithRoutes(state, opts) {
		opts = isObj(opts) ? opts : {};
		var Routes = opts.routesApi !== undefined ? opts.routesApi : (state.routesApi !== undefined ? state.routesApi : DefaultRoutes);
		var built = buildRoutesSnapshot(state, opts);
		if (!Routes || typeof Routes.computeRoutesCompileDetailed !== 'function' || typeof Routes.computeRoutesTraceDetailed !== 'function') {
			return {
				available: false,
				code: 'DEPENDENCY_MISSING',
				evidence: 'unknown',
				envelope: null,
				data: null,
				table: null,
				candidate: null,
				detail: null,
				compileData: built.compileData,
				predictionLimited: true
			};
		}
		var det = Routes.computeRoutesCompileDetailed(built.compileData, built.snapshot);
		return {
			available: true,
			code: det.env && det.env.kind === 'error' ? det.env.data.code : null,
			evidence: det.table ? det.table.evidence : 'predicted',
			envelope: det.env,
			data: det.env && det.env.kind === 'response' ? det.env.data : null,
			table: det.table || null,
			candidate: det.candidate || null,
			detail: det.detail || null,
			compileData: built.compileData,
			predictionLimited: built.predictionLimited
		};
	}

	/* Quota computation matching #108 / #87 (preserves dormant explicit IPv6 targets when entry6=false!) */
	function computeDualstackQuota(rules, nodes, opts) {
		opts = isObj(opts) ? opts : {};
		var list = Array.isArray(rules) ? rules : [];
		var nodeIdx = indexNodes(nodes || []);
		var entry6Active = opts.entry6 !== false && opts.wan6Pending !== true;
		var storedRows = list.length;
		var enabledRows = 0;
		var disabledRows = 0;
		var cfgSeen = Object.create(null);
		var cfgKeys = [];
		var runSeen = Object.create(null);
		var runKeys = [];

		for (var i = 0; i < list.length; i++) {
			var r = normalizeRule(list[i], i + 1);
			if (!r.enabled) {
				disabledRows += 1;
				continue;
			}
			enabledRows += 1;
			if (r.action === 'proxy') {
				var t4 = resolveNodeStrict(r.target_node_id, r.target_node_uid, r.target_node_identity, nodeIdx);
				var k4 = t4.uid || (t4.identity ? ('id:' + t4.identity) : (r.target_node_id ? ('loc:' + r.target_node_id) : ''));
				if (k4) {
					if (!cfgSeen[k4]) { cfgSeen[k4] = true; cfgKeys.push(k4); }
					if (t4.resolved && !runSeen[k4]) { runSeen[k4] = true; runKeys.push(k4); }
				}
			}
			if (r.ipv6_mode === 'node') {
				var t6 = resolveNodeStrict(r.ipv6_node_id, r.ipv6_node_uid, r.ipv6_node_identity, nodeIdx);
				var k6 = t6.uid || (t6.identity ? ('id:' + t6.identity) : (r.ipv6_node_id ? ('loc:' + r.ipv6_node_id) : ''));
				if (k6) {
					if (!cfgSeen[k6]) { cfgSeen[k6] = true; cfgKeys.push(k6); }
					if (entry6Active && t6.resolved && !runSeen[k6]) { runSeen[k6] = true; runKeys.push(k6); }
				}
			}
		}

		var configuredTargets = cfgKeys.length;
		var runtimeTargets = typeof opts.compiledRuntimeTargets === 'number' ? opts.compiledRuntimeTargets : runKeys.length;
		var issues = [];
		if (storedRows > MAX_STORED_RULES) {
			issues.push({code: 'ROW_LIMIT', path: 'rules', expected: MAX_STORED_RULES, observed: storedRows, truncated: false});
		}
		if (configuredTargets > MAX_ENABLED_TARGETS) {
			issues.push({code: 'TARGET_LIMIT', path: 'configuredTargets', expected: MAX_ENABLED_TARGETS, observed: configuredTargets, truncated: false});
		}
		return {
			storedRows: storedRows,
			maxStoredRows: MAX_STORED_RULES,
			enabledRows: enabledRows,
			disabledRows: disabledRows,
			configuredTargets: configuredTargets,
			maxEnabledTargets: MAX_ENABLED_TARGETS,
			runtimeTargets: runtimeTargets,
			configuredTargetIds: cfgKeys,
			runtimeTargetIds: runKeys,
			ipv6RuntimePaused: !entry6Active,
			rowLimitExceeded: storedRows > MAX_STORED_RULES,
			targetLimitExceeded: configuredTargets > MAX_ENABLED_TARGETS,
			ok: issues.length === 0,
			issues: issues
		};
	}

	/* #124 Minimal Runtime Change Plan Builder:
	 * Computes exact runningObjects vs targetObjects across:
	 * - inbounds (tproxy-in, dedicated tproxy-in-v6)
	 * - branch outbounds (proxy<loc>, proxy<loc>_d0, proxy<loc>_d<front>)
	 * - shared front hop objects (front:<uid>, tracking ALL consuming branches!)
	 * - shared server-IP bypass objects (bypass:<uid>, tracking ALL consuming branches!)
	 * - active compiled route rules & DNS filter entries
	 *
	 * Invariants:
	 * - runningCount === updated.length + retained.length + removed.length
	 * - targetCount  === added.length + updated.length + retained.length
	 * - Untouched shared fronts & bypasses stay in retained (NEVER prematurely removed!)
	 * - Dedicated IPv6 listener add/remove, front protocol/obfs change, or unproven runtime reuse => full_restart!
	 * - Dangling draft refs preserve loaded path in retained WITHOUT fabricating verified: true!
	 */
	function outboundTagForBranch(chain) {
		if (!chain || !chain.ok || !chain.landingNode) return null;
		var landLoc = chain.landingNode.locator !== null && chain.landingNode.locator !== undefined ? String(chain.landingNode.locator) : chain.landingNode.uid;
		if (chain.frontDisabledExplicitly) return 'proxy' + landLoc + '_d0';
		if (chain.frontMode === 'fixed' && chain.effectiveFrontNode) {
			var fLoc = chain.effectiveFrontNode.locator !== null && chain.effectiveFrontNode.locator !== undefined ? String(chain.effectiveFrontNode.locator) : chain.effectiveFrontNode.uid;
			return 'proxy' + landLoc + '_d' + fLoc;
		}
		return 'proxy' + landLoc;
	}

	function ruleMatchSignature(r, stateSnap) {
		var customPresetPayload = null;
		if (r.preset && Array.isArray(stateSnap.customPresets)) {
			for (var ci = 0; ci < stateSnap.customPresets.length; ci++) {
				var cp = stateSnap.customPresets[ci];
				if (cp && String(cp.id) === String(r.preset)) {
					customPresetPayload = {
						id: cp.id,
						domain_b64: cp.domain_b64 || '',
						ip_b64: cp.ip_b64 || '',
						domains: Array.isArray(cp.domains) ? cp.domains.slice() : (typeof cp.domains === 'string' ? cp.domains : ''),
						ips: Array.isArray(cp.ips) ? cp.ips.slice() : (typeof cp.ips === 'string' ? cp.ips : '')
					};
					break;
				}
			}
		}
		return sha256Hex({
			preset: r.preset || '',
			custom_b64: r.custom_b64 || '',
			domains: Array.isArray(r.domains) ? r.domains.slice() : [],
			ips: Array.isArray(r.ips) ? r.ips.slice() : [],
			keywords: Array.isArray(r.keywords) ? r.keywords.slice() : [],
			customPreset: customPresetPayload
		}).slice(0, 16);
	}

	function collectRuntimeObjects(stateSnap, opts) {
		opts = isObj(opts) ? opts : {};
		var objects = Object.create(null);
		var nodes = Array.isArray(stateSnap.nodes) ? stateSnap.nodes : [];
		var nodeIdx = indexNodes(nodes);
		var rules = Array.isArray(stateSnap.rules) ? stateSnap.rules : [];
		var mode = String(stateSnap.mode || '7');
		var rt6 = computeIpv6RuntimeMode(stateSnap);

		function addObj(key, obj) {
			objects[key] = obj;
		}
		function addConsumerObject(key, baseObj, consumerId) {
			if (!own(objects, key)) {
				objects[key] = extendObj({}, baseObj, {consumers: []});
			}
			if (consumerId && objects[key].consumers.indexOf(consumerId) === -1) {
				objects[key].consumers.push(consumerId);
				objects[key].consumers.sort();
			}
		}

		/* 1. Listeners / Inbounds */
		addObj('inbound:tproxy-in', {
			key: 'inbound:tproxy-in',
			kind: 'inbound',
			tag: 'tproxy-in',
			port: 3333,
			family: 'ipv4',
			signature: 'tproxy-in:3333:mode=' + mode + ':entry6=' + (stateSnap.entry6 ? '1' : '0') + ':v4only=' + (stateSnap.nodeV4Only ? '1' : '0'),
			consumers: ['system']
		});
		if (rt6.needsDedicatedInbound) {
			addObj('inbound:tproxy-in-v6', {
				key: 'inbound:tproxy-in-v6',
				kind: 'inbound',
				tag: 'tproxy-in-v6',
				port: 3334,
				family: 'ipv6',
				signature: 'tproxy-in-v6:3334:out=' + lower((stateSnap.global6 && stateSnap.global6.mode) || 'follow') + ':pol=' + (stateSnap.policy6 || 'fallback'),
				consumers: ['ipv6']
			});
		}

		function registerChain(consumerId, family, chain) {
			if (!chain || !chain.ok || !chain.landingNode) return null;
			var tag = outboundTagForBranch(chain);
			var hops = chain.hops || [];
			var hopSigs = [];
			for (var hi = 0; hi < hops.length; hi++) {
				var h = hops[hi];
				hopSigs.push(h.uid + '@' + h.type + ':' + h.obfsParamSig);
				/* Shared server bypass object (ignlist / server IP direct bypass) */
				var bypassKey = 'bypass:' + (h.uid || ('loc:' + h.locator));
				addConsumerObject(bypassKey, {
					key: bypassKey,
					kind: 'bypass',
					tag: bypassKey,
					nodeUid: h.uid,
					nodeLocator: h.locator,
					nodeName: h.name,
					protocol: h.type,
					obfsParamSig: h.obfsParamSig,
					signature: 'bypass:' + h.uid + ':' + h.type
				}, consumerId);
				/* Shared front hop object (for every hop before landing) */
				if (h.role === 'front') {
					var frontKey = 'front:' + (h.uid || ('loc:' + h.locator));
					addConsumerObject(frontKey, {
						key: frontKey,
						kind: 'front_hop',
						tag: 'proxy_front_' + (h.locator !== null ? h.locator : h.uid),
						nodeUid: h.uid,
						nodeLocator: h.locator,
						nodeName: h.name,
						protocol: h.type,
						obfsParamSig: h.obfsParamSig,
						signature: 'front:' + h.uid + ':proto=' + h.type + ':obfs=' + h.obfsParamSig
					}, consumerId);
				}
			}
			var outKey = 'outbound:' + tag;
			addConsumerObject(outKey, {
				key: outKey,
				kind: 'outbound',
				tag: tag,
				family: family,
				landingUid: chain.landingNode.uid,
				landingLocator: chain.landingNode.locator,
				landingName: chain.landingNode.name,
				path: chain.path.slice(),
				protocol: chain.landingNode.type,
				obfsParamSig: hops.length ? hops[hops.length - 1].obfsParamSig : '',
				signature: 'out:' + tag + ':chain=' + hopSigs.join('>')
			}, consumerId);
			return tag;
		}

		var chainOptsBase = {
			edition: stateSnap.edition,
			anytlsUdp: stateSnap.anytlsUdp,
			refsApi: stateSnap.refsApi,
			routesApi: stateSnap.routesApi,
			nodeV4Only: stateSnap.nodeV4Only,
			dnsRecords: stateSnap.dnsRecords,
			cache: stateSnap.cache,
			wan6Pending: opts.wan6Pending
		};

		/* 2. System, Fallback (fixed AND follow + fixed front), and Global IPv6 chains */
		var effSys = resolveEffectiveSystemRef(stateSnap, nodeIdx);
		if (effSys.present && effSys.resolved) {
			var sysChain = resolveFrontChain(nodes, effSys.targetSpec, {mode: 'inherit'}, extendObj({}, chainOptsBase, {family: 'ipv4'}));
			registerChain('system', 'both', sysChain);
		}
		var fb = isObj(stateSnap.fallback) ? stateSnap.fallback : {binding: 'follow'};
		var fbBinding = lower(fb.binding || fb.action || 'follow');
		var fbFront = normalizeFrontState(fb.frontId || fb.dialer_node_id, fb.frontUid, fb.frontIdentity, fb.front);
		var fbOutTag = fbBinding === 'direct' ? 'direct' : (fbBinding === 'reject' ? 'reject' : 'unresolved');
		if (fbBinding === 'fixed') {
			var fbChain = resolveFrontChain(
				nodes,
				{id: fb.locator, uid: fb.targetUid || fb.uid, identity: fb.targetIdentity || fb.identity},
				{mode: fbFront.mode, id: fbFront.id, uid: fbFront.uid, identity: fbFront.identity},
				extendObj({}, chainOptsBase, {family: 'ipv4'})
			);
			var fbTag = registerChain('fallback', 'both', fbChain);
			if (fbTag) fbOutTag = fbTag;
		} else if (fbBinding === 'follow' && effSys.present && effSys.resolved) {
			var fbFollowChain = resolveFrontChain(
				nodes,
				effSys.targetSpec,
				{mode: fbFront.mode, id: fbFront.id, uid: fbFront.uid, identity: fbFront.identity},
				extendObj({}, chainOptsBase, {family: 'ipv4'})
			);
			var fbFollowTag = registerChain('fallback', 'both', fbFollowChain);
			if (fbFollowTag) fbOutTag = fbFollowTag;
		}
		addObj('route:fss_default', {
			key: 'route:fss_default',
			kind: 'route_rule',
			tag: 'fss_default',
			ruleId: 'def',
			family: 'both',
			action: fbBinding === 'direct' ? 'direct' : (fbBinding === 'reject' ? 'reject' : 'proxy'),
			binding: fbBinding,
			outboundTag: fbOutTag,
			frontMode: fbFront.mode,
			signature: 'def:mode=' + mode + ':bind=' + fbBinding + ':out=' + fbOutTag + ':front=' + fbFront.mode + ':' + (fbFront.id || ''),
			consumers: ['fallback']
		});
		if (stateSnap.entry6 && isObj(stateSnap.global6) && lower(stateSnap.global6.mode || '') === 'node') {
			var g6Chain = resolveFrontChain(nodes, {id: stateSnap.global6.locator, uid: stateSnap.global6.targetUid || stateSnap.global6.uid, identity: stateSnap.global6.identity}, {mode: 'inherit'}, extendObj({}, chainOptsBase, {family: 'ipv6'}));
			registerChain('global6', 'ipv6', g6Chain);
		}

		/* 3. Per-rule IPv4 & IPv6 chains, route rules, and DNS filters */
		var danglingBranches = [];
		var proxyDomainSigs = [];
		for (var i = 0; i < rules.length; i++) {
			var r = normalizeRule(rules[i], i + 1, stateSnap.secrets);
			if (!r.enabled) continue;
			var mSig = ruleMatchSignature(r, stateSnap);
			var v4Tag = r.action;
			if (r.action === 'proxy') {
				var c4 = resolveFrontChain(
					nodes,
					{id: r.target_node_id, uid: r.target_node_uid, identity: r.target_node_identity},
					{mode: r.front4Mode, id: r.dialer_node_id, uid: r.dialer_node_uid, identity: r.dialer_node_identity},
					extendObj({}, chainOptsBase, {family: 'ipv4'})
				);
				if (c4.ok) {
					v4Tag = registerChain('rule:' + r.id + ':v4', 'ipv4', c4);
					proxyDomainSigs.push(r.id + ':v4:' + mSig);
				} else {
					danglingBranches.push({ruleId: r.id, family: 'ipv4', errors: c4.errors});
				}
			} else {
				proxyDomainSigs.push(r.id + ':v4:' + r.action + ':' + mSig);
			}
			addObj('route4:' + r.id, {
				key: 'route4:' + r.id,
				kind: 'route_rule',
				tag: 'fss_' + r.id + '_v4',
				ruleId: r.id,
				family: 'ipv4',
				action: r.action,
				outboundTag: v4Tag,
				signature: 'r4:' + r.id + ':pos=' + i + ':match=' + mSig + ':act=' + r.action + ':out=' + v4Tag,
				consumers: ['rule:' + r.id + ':v4']
			});

			if (stateSnap.entry6) {
				if (r.ipv6_mode === 'node') {
					var c6 = resolveFrontChain(
						nodes,
						{id: r.ipv6_node_id, uid: r.ipv6_node_uid, identity: r.ipv6_node_identity},
						{mode: r.front6Mode, id: r.ipv6_dialer_node_id, uid: r.ipv6_dialer_node_uid, identity: r.ipv6_dialer_node_identity},
						extendObj({}, chainOptsBase, {family: 'ipv6'})
					);
					if (c6.ok) {
						var v6Tag = registerChain('rule:' + r.id + ':v6', 'ipv6', c6);
						addObj('route6:' + r.id, {
							key: 'route6:' + r.id,
							kind: 'route_rule',
							tag: 'fss_' + r.id + '_v6',
							ruleId: r.id,
							family: 'ipv6',
							action: 'proxy',
							outboundTag: v6Tag,
							signature: 'r6:' + r.id + ':pos=' + i + ':match=' + mSig + ':out=' + v6Tag,
							consumers: ['rule:' + r.id + ':v6']
						});
						proxyDomainSigs.push(r.id + ':v6:' + mSig);
					} else {
						danglingBranches.push({ruleId: r.id, family: 'ipv6', errors: c6.errors});
					}
				} else if (r.ipv6_mode === 'reject') {
					addObj('route6:' + r.id, {
						key: 'route6:' + r.id,
						kind: 'route_rule',
						tag: 'fss_' + r.id + '_v6',
						ruleId: r.id,
						family: 'ipv6',
						action: 'reject',
						outboundTag: 'reject',
						signature: 'r6:' + r.id + ':pos=' + i + ':match=' + mSig + ':out=reject',
						consumers: ['rule:' + r.id + ':v6']
					});
					addObj('dns6_aaaa_filter:' + r.id, {
						key: 'dns6_aaaa_filter:' + r.id,
						kind: 'dns_filter',
						tag: 'dns_aaaa_filter_' + r.id,
						ruleId: r.id,
						family: 'ipv6',
						action: 'filter_aaaa_keep_a',
						signature: 'dns6filter:' + r.id + ':match=' + mSig,
						consumers: ['rule:' + r.id + ':v6']
					});
					proxyDomainSigs.push(r.id + ':v6:reject:' + mSig);
				}
			}
		}

		return {
			objects: objects,
			rt6: rt6,
			danglingBranches: danglingBranches,
			proxyDomainSig: sha256Hex(proxyDomainSigs.join('|')).slice(0, 16)
		};
	}

	function resolveShuntExecApi(explicit) {
		if (explicit && typeof explicit.buildShuntExecPlan === 'function') return explicit;
		if (root && root.Fss4ShuntExec && typeof root.Fss4ShuntExec.buildShuntExecPlan === 'function') return root.Fss4ShuntExec;
		if (typeof module === 'object' && module.exports) {
			try {
				var mod = require('./fss4-shunt-exec.js');
				if (mod && typeof mod.buildShuntExecPlan === 'function') return mod;
			} catch (e) { /* optional lazy linkage */ }
		}
		return null;
	}

	function mapDualstackNodesForShuntExec(nodes) {
		var list = Array.isArray(nodes) ? nodes : [];
		var out = [];
		for (var i = 0; i < list.length; i++) {
			var n = list[i];
			if (!isObj(n)) continue;
			out.push({
				_id: n.locator !== null && n.locator !== undefined ? String(n.locator) : '',
				uid: n.uid || '',
				_identity: n.identity || n.uid || '',
				type: n.type !== undefined && n.type !== null ? String(n.type) : '4',
				obfs: n.obfsParamSig || '',
				_dialer_proxy: n.dialerRaw || n._dialer_proxy || '',
				helper: Boolean(n.helper || n.needsHelper),
				state: n.invalid ? 'invalid' : 'ready'
			});
		}
		return out;
	}

	function resolveDualstackSystemMeta(stateObj) {
		var nodeIdx = indexNodes((stateObj && stateObj.nodes) || []);
		var sysRes = resolveEffectiveSystemRef(stateObj || {}, nodeIdx, (stateObj && stateObj.kv) || {});
		var uid = (sysRes && sysRes.resolved && sysRes.ref && sysRes.ref.uid) ? String(sysRes.ref.uid) : '';
		var loc = (sysRes && sysRes.resolved && sysRes.ref && sysRes.ref.locator !== null && sysRes.ref.locator !== undefined)
			? String(sysRes.ref.locator) : '';
		return {uid: uid, locator: loc};
	}

	function mapDualstackTableForShuntExec(stateObj, needsDedicated6, sysMeta) {
		var rules = Array.isArray(stateObj && stateObj.rules) ? stateObj.rules : [];
		var order4 = [];
		var order6 = [];
		var rows = [];
		var policy6 = String((stateObj && stateObj.policy6) || 'fallback');
		var g6 = isObj(stateObj && stateObj.global6) ? stateObj.global6 : {};
		var g6Mode = lower(trim(g6.mode || 'follow'));
		var g6Uid = trim(g6.targetUid || g6.uid || '');
		var g6Loc = (g6.locator !== null && g6.locator !== undefined && String(g6.locator) !== '') ? String(g6.locator) : '';
		var g6Ident = trim(g6.identity || '');
		var g6Target = g6Uid || g6Loc;

		for (var i = 0; i < rules.length; i++) {
			var r = rules[i];
			if (!isObj(r) || !r.enabled) continue;
			var rid = String(r.id || ('r' + i));
			var v4Act = lower(trim(r.action || 'proxy'));
			var v4Uid = trim(r.target_node_uid || r.targetUid || '');
			var v4Id = r.target_node_id !== undefined && r.target_node_id !== null ? String(r.target_node_id) : '';
			var v4Ident = trim(r.target_node_identity || '');
			var v4DialerUid = trim(r.dialer_node_uid || r.dialerUid || '');
			var v4DialerId = r.dialer_node_id !== undefined && r.dialer_node_id !== null ? String(r.dialer_node_id) : '';
			var v4DialerIdent = trim(r.dialer_node_identity || '');
			var v4FrontMode = r.front4Mode || 'inherit';

			order4.push(rid);
			rows.push({
				id: rid,
				family: '4',
				domains: [String(r.preset || rid) + '.rule'],
				action: v4Act,
				targetUid4: v4Uid,
				target_node_id: v4Id,
				target_node_identity: v4Ident,
				front4Mode: v4FrontMode,
				front_uid: v4DialerUid,
				dialer_node_id: v4DialerId,
				dialer_node_identity: v4DialerIdent
			});

			if (stateObj && stateObj.entry6) {
				var rid6 = rid + '__v6';
				var v6Mode = lower(trim(r.ipv6_mode || 'inherit'));
				var v6Uid = trim(r.ipv6_node_uid || r.ipv6Uid || '');
				var v6Id = r.ipv6_node_id !== undefined && r.ipv6_node_id !== null ? String(r.ipv6_node_id) : '';
				var v6Ident = trim(r.ipv6_node_identity || '');
				var v6DialerUid = trim(r.ipv6_dialer_node_uid || r.ipv6DialerUid || '');
				var v6DialerId = r.ipv6_dialer_node_id !== undefined && r.ipv6_dialer_node_id !== null ? String(r.ipv6_dialer_node_id) : '';
				var v6DialerIdent = trim(r.ipv6_dialer_node_identity || '');
				var row6 = {
					id: rid6,
					family: '6',
					domains: [String(r.preset || rid) + '.rule']
				};

				if (v6Mode === 'inherit') {
					if (v4Act === 'direct' || v4Act === 'reject') {
						row6.action = v4Act;
						row6.ipv6_mode = v4Act;
					} else if (policy6 === 'override' && g6Mode === 'node' && g6Target) {
						row6.action = 'proxy';
						row6.ipv6_mode = 'node';
						row6.targetUid6 = g6Uid;
						row6.ipv6_node_id = g6Loc || g6Uid;
						row6.ipv6_node_identity = g6Ident;
						row6.front6Mode = 'inherit';
					} else if (policy6 === 'override' && (g6Mode === 'direct' || g6Mode === 'reject')) {
						row6.action = g6Mode;
						row6.ipv6_mode = g6Mode;
					} else {
						/* Inherit IPv4 target & IPv4 front mode/target cleanly (incl. global6.mode==='follow' per #108!) */
						row6.action = v4Act;
						row6.ipv6_mode = 'inherit';
						row6.targetUid = v4Uid;
						row6.target_node_id = v4Id;
						row6.target_node_identity = v4Ident;
						row6.front4Mode = v4FrontMode;
						row6.front_uid = v4DialerUid;
						row6.dialer_node_id = v4DialerId;
						row6.dialer_node_identity = v4DialerIdent;
					}
				} else if (v6Mode === 'direct' || v6Mode === 'reject') {
					row6.action = v6Mode;
					row6.ipv6_mode = v6Mode;
				} else if (v6Mode === 'follow') {
					row6.action = 'follow';
					row6.ipv6_mode = 'follow';
					row6.front6Mode = r.front6Mode || 'inherit';
					row6.ipv6_front_uid = v6DialerUid;
					row6.ipv6_dialer_node_id = v6DialerId;
					row6.ipv6_dialer_node_identity = v6DialerIdent;
				} else {
					row6.action = 'proxy';
					row6.ipv6_mode = 'node';
					row6.targetUid6 = v6Uid;
					row6.ipv6_node_id = v6Id;
					row6.ipv6_node_identity = v6Ident;
					row6.front6Mode = r.front6Mode || 'inherit';
					row6.ipv6_front_uid = v6DialerUid;
					row6.ipv6_dialer_node_id = v6DialerId;
					row6.ipv6_dialer_node_identity = v6DialerIdent;
				}

				order6.push(rid6);
				rows.push(row6);
			}
		}

		var tbl = {
			entry6: Boolean(stateObj && stateObj.entry6),
			needsDedicatedIpv6Inbound: Boolean(needsDedicated6),
			order4: order4,
			order6: order6,
			rows: rows,
			storedRows: rules.length
		};
		if (sysMeta && (sysMeta.uid || sysMeta.locator)) {
			tbl.systemUid = sysMeta.uid || sysMeta.locator;
		}
		return tbl;
	}

	function buildDualstackShuntExecBridge(runningState, draftState, dualPlan, opts) {
		var se = resolveShuntExecApi(opts && opts.shuntExec);
		if (!se || typeof se.buildShuntExecPlan !== 'function' || typeof se.buildCommitPreview !== 'function') return null;
		var baseKv = isObj(draftState && draftState.kv) ? deepClone(draftState.kv) : {};
		var runSys = resolveDualstackSystemMeta(runningState);
		var drSys = resolveDualstackSystemMeta(draftState);
		var runG6 = isObj(runningState && runningState.global6) ? runningState.global6 : {};
		var drG6 = isObj(draftState && draftState.global6) ? draftState.global6 : {};
		var runG6Node = trim(runG6.targetUid || runG6.uid || (runG6.locator !== null && runG6.locator !== undefined ? String(runG6.locator) : '') || '');
		var drG6Node = trim(drG6.targetUid || drG6.uid || (drG6.locator !== null && drG6.locator !== undefined ? String(drG6.locator) : '') || '');

		var loadKv = extendObj({}, baseKv, {
			fss_data_schema: '2',
			fss_node_current: runSys.locator || runSys.uid || trim(baseKv.fss_node_current || ''),
			fss_node_current_identity: runSys.uid || trim(baseKv.fss_node_current_identity || ''),
			ss_basic_mode: String((runningState && runningState.mode) || '7'),
			ss_basic_proxy_ipv6: (runningState && runningState.entry6) ? '1' : '0',
			ss_basic_node_ipv4_only: (runningState && runningState.nodeV4Only) ? '1' : '0',
			ss_basic_proxy_ipv6_priority: String((runningState && runningState.policy6) || 'fallback'),
			ss_basic_proxy_ipv6_outbound: String(runG6.mode || 'follow'),
			ss_basic_proxy_ipv6_node: runG6Node
		});
		var candKv = extendObj({}, baseKv, {
			fss_data_schema: '2',
			fss_node_current: drSys.locator || drSys.uid || trim(baseKv.fss_node_current || ''),
			fss_node_current_identity: drSys.uid || trim(baseKv.fss_node_current_identity || ''),
			ss_basic_mode: String((draftState && draftState.mode) || '7'),
			ss_basic_proxy_ipv6: (draftState && draftState.entry6) ? '1' : '0',
			ss_basic_node_ipv4_only: (draftState && draftState.nodeV4Only) ? '1' : '0',
			ss_basic_proxy_ipv6_priority: String((draftState && draftState.policy6) || 'fallback'),
			ss_basic_proxy_ipv6_outbound: String(drG6.mode || 'follow'),
			ss_basic_proxy_ipv6_node: drG6Node
		});
		var secList = (opts && opts.secrets) || (draftState && draftState.secrets) || [];
		var sePlan = se.buildShuntExecPlan({
			loadedKv: loadKv,
			candidateKv: candKv,
			loadedNodes: mapDualstackNodesForShuntExec(runningState && runningState.nodes),
			candidateNodes: mapDualstackNodesForShuntExec(draftState && draftState.nodes),
			loadedTable: mapDualstackTableForShuntExec(runningState, dualPlan.ipv6InboundBefore, runSys),
			candidateTable: mapDualstackTableForShuntExec(draftState, dualPlan.ipv6InboundAfter, drSys),
			entry6: Boolean(draftState && draftState.entry6),
			nodeV4Only: Boolean(draftState && draftState.nodeV4Only),
			epoch: (draftState && draftState.epoch) || (runningState && runningState.epoch) || undefined,
			dnsRecords: (draftState && draftState.dnsRecords) || {},
			capabilities: {
				hotReload: draftState.hotReloadEnabled !== false,
				entry6: Boolean(draftState && draftState.entry6),
				liveListQueryable: dualPlan.runtimeReuseProven !== false
			},
			secrets: secList
		});
		var prev = se.buildCommitPreview(sePlan, {secrets: secList});
		var uiSummary = typeof se.summarizePreviewForUi === 'function'
			? se.summarizePreviewForUi(prev, {secrets: secList})
			: {available: true, ok: Boolean(prev.ok), writes: 0};
		return redactTree(uiSummary, secList);
	}

	function buildRuntimeChangePlan(runningState, draftState, opts) {
		opts = isObj(opts) ? opts : {};
		var runRes = collectRuntimeObjects(runningState, opts);
		var tgtRes = collectRuntimeObjects(draftState, opts);
		var runMap = runRes.objects;
		var tgtMap = deepClone(tgtRes.objects);

		/* Strict loadedEvidence check (full epoch parity + component readback matching Fss4Routes.loadedOk)! */
		var loadedEv = isObj(runningState.loadedEvidence) ? runningState.loadedEvidence : null;
		var epochForLoaded = isObj(runningState.epoch) ? runningState.epoch : (isObj(draftState.epoch) ? draftState.epoch : null);
		var loadedVerified = isLoadedEvidenceVerified(loadedEv, epochForLoaded);
		var preservedLoadedPaths = [];
		if (tgtRes.danglingBranches.length > 0) {
			for (var di = 0; di < tgtRes.danglingBranches.length; di++) {
				var db = tgtRes.danglingBranches[di];
				var rk = (db.family === 'ipv6' ? 'route6:' : 'route4:') + db.ruleId;
				if (own(runMap, rk)) {
					tgtMap[rk] = extendObj({}, deepClone(runMap[rk]), {
						preservedLoadedOnDangling: true,
						verified: loadedVerified,
						evidence: loadedVerified ? 'loaded' : 'unknown'
					});
					var prevOutKey = runMap[rk].outboundTag ? ('outbound:' + runMap[rk].outboundTag) : null;
					if (prevOutKey && own(runMap, prevOutKey) && !own(tgtMap, prevOutKey)) {
						tgtMap[prevOutKey] = extendObj({}, deepClone(runMap[prevOutKey]), {
							preservedLoadedOnDangling: true,
							verified: loadedVerified,
							evidence: loadedVerified ? 'loaded' : 'unknown'
						});
					}
					preservedLoadedPaths.push({
						ruleId: db.ruleId,
						family: db.family,
						preservedOutboundTag: runMap[rk].outboundTag || null,
						preservedPath: (prevOutKey && own(runMap, prevOutKey) && Array.isArray(runMap[prevOutKey].path)) ? runMap[prevOutKey].path.slice() : [],
						danglingCodes: db.errors.map(function(e) { return e.code; }),
						verified: loadedVerified,
						evidence: loadedVerified ? 'loaded' : 'unknown'
					});
				}
			}
			/* Also preserve any running front/bypass objects referenced by preserved outbounds */
			Object.keys(runMap).forEach(function(k) {
				if ((runMap[k].kind === 'front_hop' || runMap[k].kind === 'bypass') && !own(tgtMap, k)) {
					var stillReferenced = false;
					for (var p = 0; p < preservedLoadedPaths.length; p++) {
						if (preservedLoadedPaths[p].preservedPath.indexOf(runMap[k].nodeUid) !== -1) {
							stillReferenced = true;
							break;
						}
					}
					if (stillReferenced) {
						tgtMap[k] = extendObj({}, deepClone(runMap[k]), {
							preservedLoadedOnDangling: true,
							verified: loadedVerified,
							evidence: loadedVerified ? 'loaded' : 'unknown'
						});
					}
				}
			});
		}

		var allKeys = uniqArr(Object.keys(runMap).concat(Object.keys(tgtMap))).sort();
		var added = [];
		var updated = [];
		var retained = [];
		var removed = [];
		var frontProtocolOrObfsChanged = false;
		var perRuleIpv6Changed = false;

		for (var i = 0; i < allKeys.length; i++) {
			var k = allKeys[i];
			var inRun = own(runMap, k);
			var inTgt = own(tgtMap, k);
			if (!inRun && inTgt) {
				var addItem = deepClone(tgtMap[k]);
				addItem.change = 'added';
				added.push(addItem);
				if (addItem.family === 'ipv6' && (addItem.kind === 'route_rule' || addItem.kind === 'dns_filter')) {
					perRuleIpv6Changed = true;
				}
			} else if (inRun && !inTgt) {
				var remItem = deepClone(runMap[k]);
				remItem.change = 'removed';
				remItem.cleanupAfterOldTagGone = true;
				removed.push(remItem);
				if (remItem.family === 'ipv6' && (remItem.kind === 'route_rule' || remItem.kind === 'dns_filter')) {
					perRuleIpv6Changed = true;
				}
			} else {
				var rObj = runMap[k];
				var tObj = tgtMap[k];
				if (rObj.signature !== tObj.signature) {
					var updItem = deepClone(tObj);
					updItem.change = 'updated';
					updItem.previousSignature = rObj.signature;
					updated.push(updItem);
					if ((rObj.kind === 'front_hop' || rObj.kind === 'outbound') &&
						(rObj.protocol !== tObj.protocol || rObj.obfsParamSig !== tObj.obfsParamSig)) {
						frontProtocolOrObfsChanged = true;
					}
					if (tObj.family === 'ipv6' && (tObj.kind === 'route_rule' || tObj.kind === 'dns_filter')) {
						perRuleIpv6Changed = true;
					}
				} else {
					var retItem = deepClone(tObj);
					retItem.change = 'retained';
					retItem.consumersBefore = Array.isArray(rObj.consumers) ? rObj.consumers.slice() : [];
					retItem.consumersAfter = Array.isArray(tObj.consumers) ? tObj.consumers.slice() : [];
					retained.push(retItem);
				}
			}
		}

		/* Check if any node's front/obfs parameters changed even when outbound tag changed */
		var runNodeMap = indexNodes(runningState.nodes || []).byUid;
		var tgtNodes = Array.isArray(draftState.nodes) ? draftState.nodes : [];
		for (var ni = 0; ni < tgtNodes.length; ni++) {
			var tn = tgtNodes[ni];
			if (tn.uid && own(runNodeMap, tn.uid)) {
				var rn = runNodeMap[tn.uid];
				if (rn.type !== tn.type || rn.obfsParamSig !== tn.obfsParamSig) {
					var usedInRunOrTgt = own(runMap, 'front:' + tn.uid) || own(tgtMap, 'front:' + tn.uid) || own(runMap, 'bypass:' + tn.uid) || own(tgtMap, 'bypass:' + tn.uid);
					if (usedInRunOrTgt) frontProtocolOrObfsChanged = true;
				}
			}
		}

		var entry6Toggled = Boolean(runningState.entry6) !== Boolean(draftState.entry6);
		var modeChanged = String(runningState.mode || '7') !== String(draftState.mode || '7');
		var nodeV4OnlyToggled = Boolean(runningState.nodeV4Only) !== Boolean(draftState.nodeV4Only);
		var hasChanges = added.length > 0 || updated.length > 0 || removed.length > 0 || frontProtocolOrObfsChanged ||
			entry6Toggled || modeChanged || nodeV4OnlyToggled ||
			lower((runningState.global6 && runningState.global6.mode) || 'follow') !== lower((draftState.global6 && draftState.global6.mode) || 'follow') ||
			String(runningState.policy6 || 'fallback') !== String(draftState.policy6 || 'fallback');

		var restartReasons = [];
		var runDed6 = runRes.rt6.needsDedicatedInbound;
		var tgtDed6 = tgtRes.rt6.needsDedicatedInbound;

		if (entry6Toggled) {
			restartReasons.push({code: 'IPV6_ENTRY_TOGGLED', message: 'IPv6 透明代理总开关（ss_basic_proxy_ipv6）发生变更，需完整重启插件以同步双栈入口与防火墙。'});
		}
		if (modeChanged) {
			restartReasons.push({code: 'PROXY_MODE_CHANGED', message: '代理工作模式（ss_basic_mode）发生切换，必须完整重启插件。'});
		}
		if (nodeV4OnlyToggled) {
			restartReasons.push({code: 'NODE_IPV4_ONLY_TOGGLED', message: '节点域名仅解析 IPv4（ss_basic_node_ipv4_only）发生变更，需完整重启以清空旧 AAAA 缓存并同步节点解析策略。'});
		}
		if (!runDed6 && tgtDed6) {
			restartReasons.push({code: 'DEDICATED_IPV6_INBOUND_ADDED', message: '新增独立 IPv6 入口监听（tproxy-in-v6:3334），必须完整重启插件以同步双栈入站与 DNS。'});
		} else if (runDed6 && !tgtDed6) {
			restartReasons.push({code: 'DEDICATED_IPV6_INBOUND_REMOVED', message: '移除最后一个独立 IPv6 入口监听（tproxy-in-v6:3334），必须完整重启插件。'});
		} else if ((runDed6 || tgtDed6) && hasChanges) {
			restartReasons.push({code: 'DEDICATED_IPV6_INBOUND_ACTIVE', message: '当前或目标配置启用了独立 IPv6 入口（tproxy-in-v6），ss_shunt_hot_reload.sh 跳过热更新并执行计划内完整重启。'});
		}
		if (perRuleIpv6Changed) {
			restartReasons.push({code: 'PER_RULE_IPV6_CHANGE', message: '单规则 IPv6 分支发生变更，需完整重启以同步双栈路由与 AAAA 过滤。'});
		}
		if (frontProtocolOrObfsChanged) {
			restartReasons.push({code: 'FRONT_PROTOCOL_OR_OBFS_CHANGED', message: '前置或落地节点的协议/混淆参数发生变化，无法证明运行态出站可热复用，需完整重启。'});
		}
		if (hasChanges && draftState.hotReloadEnabled === false) {
			restartReasons.push({code: 'HOT_RELOAD_DISABLED', message: 'Xray 热重载开关已关闭，变更需完整重启生效。'});
		}
		if (hasChanges && opts.wan6Pending === true) {
			restartReasons.push({code: 'WAN6_RECOVERY_PENDING', message: '正在等待 WAN6 恢复，跳过热更新并执行完整重启以同步规则与恢复任务。'});
		}
		/* Stale or unverified loadedEvidence MUST force runtimeReuseProven=false and forbid hot_reload! */
		var explicitReuseFlag = opts.runtimeReuseProven !== undefined
			? Boolean(opts.runtimeReuseProven)
			: (draftState.runtimeReuseProven !== undefined ? Boolean(draftState.runtimeReuseProven) : true);
		var reuseProven = loadedVerified && explicitReuseFlag;
		if (hasChanges && !reuseProven) {
			restartReasons.push({code: 'RUNTIME_REUSE_UNPROVEN', message: '缺少已核验的同代运行对象复用证据（loadedEvidence 缺失或已过期），保守降级为完整重启。'});
		}

		var reloadMode = !hasChanges ? 'none' : (restartReasons.length > 0 ? 'full_restart' : 'hot_reload');
		var dnsReloadRequired = hasChanges && (
			runRes.proxyDomainSig !== tgtRes.proxyDomainSig ||
			entry6Toggled ||
			nodeV4OnlyToggled ||
			reloadMode === 'full_restart'
		);

		var runningCount = Object.keys(runMap).length;
		var targetCount = Object.keys(tgtMap).length;
		var accountedRunningCount = updated.length + retained.length + removed.length;
		var accountedTargetCount = added.length + updated.length + retained.length;

		var planOut = {
			hasChanges: hasChanges,
			reloadMode: reloadMode,
			fullRestartRequired: reloadMode === 'full_restart',
			hotReloadEligible: reloadMode === 'hot_reload',
			dnsReloadRequired: dnsReloadRequired,
			runtimeReuseProven: reuseProven,
			loadedVerified: loadedVerified,
			evidence: loadedVerified ? 'loaded' : 'unknown',
			restartReasons: restartReasons,
			added: added,
			updated: updated,
			retained: retained,
			removed: removed,
			preservedLoadedPaths: preservedLoadedPaths,
			ipv6InboundBefore: runDed6,
			ipv6InboundAfter: tgtDed6,
			runtimeModeBefore: runRes.rt6.runtimeMode,
			runtimeModeAfter: tgtRes.rt6.runtimeMode,
			accounting: {
				runningCount: runningCount,
				targetCount: targetCount,
				accountedRunningCount: accountedRunningCount,
				accountedTargetCount: accountedTargetCount,
				runningBalanced: runningCount === accountedRunningCount,
				targetBalanced: targetCount === accountedTargetCount
			}
		};
		planOut.shuntExecPlan = buildDualstackShuntExecBridge(runningState, draftState, planOut, opts);
		return redactTree(planOut, opts.secrets || draftState.secrets);
	}

	/* Unified Last-Rule Protection evaluator (shared across ALL 4 paths!) */
	function countCompilableActiveRules(rules, state, opts) {
		opts = isObj(opts) ? opts : {};
		var list = Array.isArray(rules) ? rules : [];
		var manifestById = isObj(state.manifestById) ? state.manifestById : {};
		var customById = Object.create(null);
		var cps = Array.isArray(opts.customPresetsOverride) ? opts.customPresetsOverride : (Array.isArray(state.customPresets) ? state.customPresets : []);
		for (var c = 0; c < cps.length; c++) {
			if (cps[c] && cps[c].id) customById[String(cps[c].id)] = cps[c];
		}

		var enabledCount = 0;
		var compilableCount = 0;
		var invalidReasons = [];

		for (var i = 0; i < list.length; i++) {
			var r = normalizeRule(list[i], i + 1, state.secrets);
			if (!r.enabled) continue;
			enabledCount += 1;
			/* Check match material exists */
			var hasMaterial = false;
			if (Array.isArray(r.domains) && r.domains.length > 0) hasMaterial = true;
			else if (Array.isArray(r.ips) && r.ips.length > 0) hasMaterial = true;
			else if (Array.isArray(r.keywords) && r.keywords.length > 0) hasMaterial = true;
			else if (r.custom_b64) {
				var dec = base64DecodeUtf8(r.custom_b64).replace(/#[^\n]*/g, '').replace(/\s+/g, '');
				if (dec.length > 0) hasMaterial = true;
			} else if (r.preset) {
				if (own(manifestById, r.preset)) {
					var mp = manifestById[r.preset];
					if ((mp.site_count || 0) + (mp.ip_count || 0) + (mp.count || 0) > 0) hasMaterial = true;
				} else if (own(customById, r.preset)) {
					var cp = customById[r.preset];
					var domTxt = typeof cp.domains === 'string' ? cp.domains : (Array.isArray(cp.domains) ? cp.domains.join('\n') : base64DecodeUtf8(cp.domain_b64 || ''));
					var ipTxt = typeof cp.ips === 'string' ? cp.ips : (Array.isArray(cp.ips) ? cp.ips.join('\n') : base64DecodeUtf8(cp.ip_b64 || ''));
					if (domTxt.replace(/#[^\n]*/g, '').replace(/\s+/g, '').length > 0 || ipTxt.replace(/#[^\n]*/g, '').replace(/\s+/g, '').length > 0) {
						hasMaterial = true;
					}
				}
			}
			if (!hasMaterial) {
				invalidReasons.push({ruleId: r.id, code: 'EMPTY_MATCH_SET'});
				continue;
			}
			/* Check IPv4/IPv6 target chain validity */
			var v4Valid = true;
			if (r.action === 'proxy') {
				var c4 = resolveFrontChain(
					state.nodes || [],
					{id: r.target_node_id, uid: r.target_node_uid, identity: r.target_node_identity},
					{mode: r.front4Mode, id: r.dialer_node_id, uid: r.dialer_node_uid, identity: r.dialer_node_identity},
					{family: 'ipv4', edition: state.edition, anytlsUdp: state.anytlsUdp, refsApi: state.refsApi, routesApi: state.routesApi, nodeV4Only: state.nodeV4Only, dnsRecords: state.dnsRecords, cache: state.cache}
				);
				if (!c4.ok) {
					v4Valid = false;
					invalidReasons.push({ruleId: r.id, code: c4.errors[0] ? c4.errors[0].code : 'REFERENCE_DANGLING'});
				}
			}
			var v6Valid = false;
			if (state.entry6 && (r.ipv6_mode === 'direct' || r.ipv6_mode === 'reject')) {
				v6Valid = true;
			} else if (state.entry6 && r.ipv6_mode === 'node') {
				var c6 = resolveFrontChain(
					state.nodes || [],
					{id: r.ipv6_node_id, uid: r.ipv6_node_uid, identity: r.ipv6_node_identity},
					{mode: r.front6Mode, id: r.ipv6_dialer_node_id, uid: r.ipv6_dialer_node_uid, identity: r.ipv6_dialer_node_identity},
					{family: 'ipv6', edition: state.edition, anytlsUdp: state.anytlsUdp, refsApi: state.refsApi, routesApi: state.routesApi, nodeV4Only: state.nodeV4Only, dnsRecords: state.dnsRecords, cache: state.cache}
				);
				v6Valid = c6.ok;
			}
			if (v4Valid || v6Valid) compilableCount += 1;
		}
		return {
			storedCount: list.length,
			enabledCount: enabledCount,
			compilableCount: compilableCount,
			invalidReasons: invalidReasons
		};
	}

	function listValidFallbackNodes(nodes, edition, anytlsUdp, refsApi) {
		var out = [];
		var list = Array.isArray(nodes) ? nodes : [];
		for (var i = 0; i < list.length; i++) {
			var n = list[i];
			if (!n || (n.state && n.state !== 'ready')) continue;
			var cap = nodeCapability(n, edition, anytlsUdp, refsApi);
			if (cap.shunt) {
				out.push({
					uid: n.uid,
					locator: n.locator,
					identity: n.identity,
					name: n.name,
					type: n.type
				});
			}
		}
		return out;
	}

	function evaluateLastRuleProtection(candidateRules, fallback, state, triggerContext) {
		var ctx = isObj(triggerContext) ? triggerContext : {};
		var mode = String(state.mode || '7');
		if (mode !== '7') {
			return {triggered: false, active: false, code: null, canConfirm: true};
		}
		var fb = isObj(fallback) ? fallback : {binding: 'follow'};
		var fbBinding = lower(fb.binding || fb.action || 'follow');
		var isDirectFb = fbBinding === 'direct';
		var counts = countCompilableActiveRules(candidateRules, state, ctx);

		/* Also cross-check with #108 routes.compile when available! */
		var compileBlockDirect = false;
		if (ctx.compileData && ctx.compileData.tableId === null && Array.isArray(ctx.compileData.issues)) {
			for (var ci = 0; ci < ctx.compileData.issues.length; ci++) {
				if (ctx.compileData.issues[ci].code === 'EMPTY_DIRECT_FALLBACK') {
					compileBlockDirect = true;
					break;
				}
			}
		}

		var zeroActive = counts.compilableCount === 0 || compileBlockDirect;
		if (!zeroActive) {
			return {
				triggered: false,
				active: false,
				code: null,
				counts: counts,
				canConfirm: true
			};
		}

		var trigger = String(ctx.trigger || 'compile_zero_active');
		var validNodes = listValidFallbackNodes(state.nodes || [], state.edition, state.anytlsUdp, state.refsApi);

		if (isDirectFb) {
			return {
				triggered: true,
				active: true,
				severity: 'block',
				code: 'EMPTY_DIRECT_FALLBACK',
				trigger: trigger,
				directFallbackLostPrerequisite: true,
				fallbackPreserved: deepClone(fb),
				silentConvertedToProxy: false,
				canConfirm: false,
				canApply: false,
				requiresExplicitChoice: true,
				counts: counts,
				choices: [
					{action: 'keep_rule', label: '保留当前有效规则（保持直连兜底）'},
					{action: 'switch_fallback_proxy', label: '明确将未命中兜底切换为有效代理节点'},
					{action: 'return_single_node', label: '返回单节点模式（保留原有规则数据）'}
				],
				allowedFallbackNodes: validNodes,
				allowedSingleModes: SINGLE_MODES.slice(),
				message: '兜底策略为直连 (DIRECT)，当前操作会使有效可编译分流规则数为 0（触发路径：' + trigger + '）。已保留原直连兜底不变，请先明确选择处置路径，未决定前不可确认或写入。'
			};
		}

		/* Even with non-DIRECT fallback, deleting last rule / disabling last enabled rule requires explicit protection confirmation! */
		if (trigger === 'delete_last_rule' || trigger === 'disable_last_enabled' || trigger === 'custom_preset_cascade_delete' || trigger === 'subscription_or_ref_invalidation') {
			return {
				triggered: true,
				active: true,
				severity: 'guard',
				code: 'LAST_ACTIVE_RULE_GUARD',
				trigger: trigger,
				directFallbackLostPrerequisite: false,
				fallbackPreserved: deepClone(fb),
				silentConvertedToProxy: false,
				canConfirm: false,
				canApply: false,
				requiresExplicitChoice: true,
				counts: counts,
				choices: [
					{action: 'keep_rule', label: '保留规则'},
					{action: 'confirm_empty_shunt_with_fallback', label: '确认清空有效规则（所有流量走当前非直连兜底）'},
					{action: 'return_single_node', label: '返回单节点模式'}
				],
				allowedFallbackNodes: validNodes,
				allowedSingleModes: SINGLE_MODES.slice(),
				message: '当前操作将移除最后一条有效分流规则（触发路径：' + trigger + '）。请明确确认保留规则、切换单节点模式或继续使用现有兜底，未确认前不修改默认出口。'
			};
		}

		return {
			triggered: false,
			active: false,
			code: null,
			counts: counts,
			canConfirm: true
		};
	}

	/* =========================================================================
	 * Dual-Stack Manager: Unified Rule Editor (#rules) + Global IPv6 (#dual)
	 * ========================================================================= */
	function createDualstackManager(opts) {
		opts = isObj(opts) ? opts : {};
		var Routes = opts.routesApi !== undefined ? opts.routesApi : (DefaultRoutes || (root && root.Fss4Routes) || null);
		var Refs = opts.refsApi !== undefined ? opts.refsApi : (DefaultRefs || (root && root.Fss4Refs) || null);

		var rawManifest = Array.isArray(opts.manifest) ? opts.manifest
			: (root && Array.isArray(root.SHUNT_PRESET_MANIFEST) ? root.SHUNT_PRESET_MANIFEST : []);
		var manifestById = Object.create(null);
		var manifestItems = [];
		var mi;
		for (mi = 0; mi < rawManifest.length; mi++) {
			var mp = rawManifest[mi];
			if (!isObj(mp) || !mp.id) continue;
			var mClone = {
				id: String(mp.id),
				label: trim(mp.label || mp.name || mp.id),
				description: trim(mp.description || ''),
				policy: lower(trim(mp.policy || (mp.direct ? 'direct' : 'proxy'))),
				site_assets: Array.isArray(mp.site_assets) ? mp.site_assets.slice() : (Array.isArray(mp.site) ? mp.site.slice() : []),
				ip_assets: Array.isArray(mp.ip_assets) ? mp.ip_assets.slice() : (Array.isArray(mp.ip) ? mp.ip.slice() : []),
				site_count: Number(mp.site_count || 0),
				ip_count: Number(mp.ip_count || 0),
				count: Number(mp.count || ((Number(mp.site_count || 0)) + (Number(mp.ip_count || 0))))
			};
			manifestItems.push(mClone);
			manifestById[mClone.id] = mClone;
		}

		var secrets = collectSecretsFromKv(opts.kv || {});
		if (Array.isArray(opts.nodes)) {
			collectSecretsFromParsedObj(opts.nodes, secrets, []);
		}
		if (Array.isArray(opts.customPresets)) {
			collectSecretsFromParsedObj(opts.customPresets, secrets, []);
		}
		if (Array.isArray(opts.secrets)) {
			for (mi = 0; mi < opts.secrets.length; mi++) {
				if (typeof opts.secrets[mi] === 'string' && opts.secrets[mi].length >= 4 && secrets.indexOf(opts.secrets[mi]) === -1) {
					secrets.push(opts.secrets[mi]);
				}
			}
		}

		var safeInitKv = sanitizeKv(opts.kv || {}, secrets);
		var initNodes = (Array.isArray(opts.nodes) ? opts.nodes : []).map(function(n) { return normalizeNode(n, secrets); });
		var initCustomPresets = Array.isArray(opts.customPresets) ? redactTree(deepClone(opts.customPresets), secrets) : [];
		var initRules = (Array.isArray(opts.rules) ? opts.rules : []).map(function(r, idx) { return normalizeRule(r, idx + 1, secrets); });

		var initMode = String(opts.mode !== undefined ? opts.mode : (safeInitKv.ss_basic_mode || '7'));
		var initSingleMode = SINGLE_MODES.indexOf(String(opts.originalSingleMode || '')) !== -1
			? String(opts.originalSingleMode)
			: (SINGLE_MODES.indexOf(initMode) !== -1 ? initMode : '2');
		var initEntry6 = opts.entry6 !== undefined ? Boolean(opts.entry6) : String(safeInitKv.ss_basic_proxy_ipv6 || '0') === '1';
		var initPolicy6 = opts.policy6 || (String(safeInitKv.ss_basic_proxy_ipv6_priority || '') === 'override' ? 'override' : 'fallback');
		var initResolver = opts.resolver === 'smart' ? 'smart' : (String(safeInitKv.ss_basic_dns_plan || '1') === '2' ? 'smart' : 'china');
		var initNodeV4Only = opts.nodeV4Only !== undefined ? Boolean(opts.nodeV4Only) : String(safeInitKv.ss_basic_node_ipv4_only || '0') === '1';
		var initHotReload = opts.hotReloadEnabled !== undefined ? Boolean(opts.hotReloadEnabled) : String(safeInitKv.ss_basic_shunt_hot_reload) === '1';

		var initFallback = isObj(opts.fallback) ? deepClone(opts.fallback) : (function() {
			var raw = trim(safeInitKv.ss_basic_shunt_default_node || '');
			var ident = trim(safeInitKv.ss_basic_shunt_default_node_identity || '');
			var dRaw = trim(safeInitKv.ss_basic_shunt_default_dialer_node || '');
			var dIdent = trim(safeInitKv.ss_basic_shunt_default_dialer_node_identity || '');
			var fNorm = normalizeFrontState(dRaw, '', dIdent);
			var u = upper(raw);
			if (u === 'DIRECT') return {binding: 'direct', targetUid: null, locator: null};
			if (u === 'REJECT' || u === 'BLOCK') return {binding: 'reject', targetUid: null, locator: null};
			if (!raw || u === 'FOLLOW') {
				return {
					binding: 'follow', targetUid: null, locator: null,
					front: fNorm.mode, frontId: fNorm.id, frontIdentity: fNorm.identity
				};
			}
			return {
				binding: 'fixed',
				locator: /^[0-9]+$/.test(raw) ? Number(raw) : null,
				targetUid: /^[0-9]+$/.test(raw) ? null : raw,
				identity: ident,
				front: fNorm.mode, frontId: fNorm.id, frontIdentity: fNorm.identity
			};
		}());

		var initGlobal6 = isObj(opts.global6) ? deepClone(opts.global6) : (function() {
			var outb = lower(trim(safeInitKv.ss_basic_proxy_ipv6_outbound || 'follow'));
			if (GLOBAL_IPV6_OUTBOUNDS.indexOf(outb) === -1) outb = 'follow';
			var nr = trim(safeInitKv.ss_basic_proxy_ipv6_node || '');
			var ident = trim(safeInitKv.ss_basic_proxy_ipv6_node_identity || '');
			if (outb === 'node') {
				return {mode: 'node', locator: /^[0-9]+$/.test(nr) ? Number(nr) : null, targetUid: /^[0-9]+$/.test(nr) ? null : (nr || null), identity: ident};
			}
			return {mode: outb, locator: null, targetUid: null, identity: ''};
		}());

		var state = {
			schema: opts.schema === 1 || String(safeInitKv.fss_data_schema || '') === '1' ? 1 : 2,
			edition: opts.edition === 'lite' || opts.pkgType === 'lite' ? 'lite' : 'full',
			anytlsUdp: String(opts.anytlsUdp || '0') === '1' ? '1' : '0',
			snapshotId: String(opts.snapshotId || 'DS88'),
			mode: initMode,
			savedMode: initMode,
			originalSingleMode: initSingleMode,
			nodes: deepClone(initNodes),
			savedNodes: deepClone(initNodes),
			rules: deepClone(initRules),
			savedRules: deepClone(initRules),
			customPresets: deepClone(initCustomPresets),
			savedCustomPresets: deepClone(initCustomPresets),
			manifestItems: manifestItems,
			manifestById: manifestById,
			assetMaterials: isObj(opts.assetMaterials) ? deepClone(opts.assetMaterials) : {},
			systemRef: opts.systemRef ? deepClone(opts.systemRef) : null,
			fallback: deepClone(initFallback),
			savedFallback: deepClone(initFallback),
			global6: deepClone(initGlobal6),
			savedGlobal6: deepClone(initGlobal6),
			entry6: initEntry6,
			savedEntry6: initEntry6,
			policy6: initPolicy6,
			savedPolicy6: initPolicy6,
			resolver: initResolver,
			savedResolver: initResolver,
			nodeV4Only: initNodeV4Only,
			savedNodeV4Only: initNodeV4Only,
			hotReloadEnabled: initHotReload,
			runtimeReuseProven: opts.runtimeReuseProven,
			acl: isObj(opts.acl) ? deepClone(opts.acl) : {rows: [], mainMode: Number(initMode) || 7, dnsHijack: true},
			special: opts.special ? deepClone(opts.special) : null,
			capabilities: isObj(opts.capabilities) ? deepClone(opts.capabilities) : {udp: true, ext: true, mangle: true, entry6: initEntry6},
			wan6: opts.wan6 !== undefined ? deepClone(opts.wan6) : undefined,
			wan6Ready: opts.wan6Ready,
			dnsRecords: isObj(opts.dnsRecords) ? deepClone(opts.dnsRecords) : {},
			cache: isObj(opts.cache) ? deepClone(opts.cache) : null,
			loadedEvidence: isObj(opts.loadedEvidence) ? deepClone(opts.loadedEvidence) : null,
			epoch: isObj(opts.epoch) ? deepClone(opts.epoch) : {
				bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
				resourceDigest: 'rules1', capabilityDigest: 'cap1'
			},
			kv: safeInitKv,
			secrets: secrets,
			routesApi: Routes,
			refsApi: Refs,
			draftSession: opts.draftSession || opts.draftManager || null,
			stagedDraftFields: {},
			unrelatedDrafts: isObj(opts.unrelatedDrafts) ? deepClone(opts.unrelatedDrafts) : {},
			editor: {
				open: false,
				isNew: false,
				sourceEntry: 'rules',
				ruleId: null,
				originalRule: null,
				draftRule: null,
				probeDomain: '',
				lastError: null
			},
			pendingProtection: null,
			lastExecReceipt: null,
			shuntExecApi: opts.shuntExec || null,
			ruleSeq: initRules.length + 1,
			lastNotice: '',
			stats: {
				writes: 0,
				dbusCalls: 0,
				compiles: 0,
				traces: 0,
				cancels: 0,
				protectionTriggers: 0
			}
		};

		function isWan6Pending() {
			if (state.wan6Ready === false || state.wan6 === false) return true;
			if (isObj(state.wan6) && (state.wan6.pending === true || state.wan6.ready === false)) return true;
			if (isObj(state.wan6) && state.wan6.wanEpoch !== undefined && state.wan6.wanEpoch !== null && state.wan6.wanEpoch !== state.epoch.wanEpoch) return true;
			return false;
		}

		function savedStateView() {
			return {
				schema: state.schema,
				edition: state.edition,
				anytlsUdp: state.anytlsUdp,
				snapshotId: state.snapshotId,
				epoch: state.epoch,
				mode: state.savedMode,
				nodes: state.savedNodes,
				rules: state.savedRules,
				customPresets: state.savedCustomPresets,
				manifestById: state.manifestById,
				assetMaterials: state.assetMaterials,
				systemRef: state.systemRef,
				fallback: state.savedFallback,
				global6: state.savedGlobal6,
				entry6: state.savedEntry6,
				policy6: state.savedPolicy6,
				resolver: state.savedResolver,
				nodeV4Only: state.savedNodeV4Only,
				hotReloadEnabled: state.hotReloadEnabled,
				runtimeReuseProven: state.runtimeReuseProven,
				acl: state.acl,
				special: state.special,
				capabilities: state.capabilities,
				wan6: state.wan6,
				wan6Ready: state.wan6Ready,
				loadedEvidence: state.loadedEvidence,
				dnsRecords: state.dnsRecords,
				cache: state.cache,
				kv: state.kv,
				secrets: state.secrets,
				refsApi: state.refsApi,
				routesApi: state.routesApi
			};
		}

		function serializeFallbackForDraft(fb) {
			var f = isObj(fb) ? fb : {binding: 'follow'};
			var b = lower(f.binding || f.action || 'follow');
			if (b === 'direct') return 'DIRECT';
			if (b === 'reject') return 'REJECT';
			if (b === 'follow') return 'FOLLOW';
			if (f.locator !== null && f.locator !== undefined) return String(f.locator);
			return String(f.targetUid || f.uid || '');
		}

		var lastRules = canonicalJson(state.rules);
		var lastPresets = canonicalJson(state.customPresets);
		function acceptRuleDraft(delta) {
			if (delta.rules) {
				var previous = Object.create(null);
				state.rules.forEach(function(r) { previous[r.id] = r; });
				state.rules = delta.rules.map(function(r, i) {
					var old = previous[r.id];
					/* Keep local-only front UIDs and hidden columns across moves. */
					return normalizeRule(extendObj({}, old || {}, r), i + 1, state.secrets);
				});
			}
			if (delta.customPresets) state.customPresets = redactTree(deepClone(delta.customPresets), state.secrets);
			/* The old protection dialog was calculated for a different ordered set. */
			state.pendingProtection = null;
			syncDraftSessionFields(true);
		}

		function syncDraftSessionFields(fromPeer) {
			if (typeof opts.onRuleDraft === 'function') {
				var rules = canonicalJson(state.rules);
				var presets = canonicalJson(state.customPresets);
				var delta = {};
				if (!fromPeer && rules !== lastRules) delta.rules = deepClone(state.rules);
				if (!fromPeer && presets !== lastPresets) delta.customPresets = deepClone(state.customPresets);
				lastRules = rules;
				lastPresets = presets;
				if (delta.rules || delta.customPresets) opts.onRuleDraft(delta);
			}
			var ds = state.draftSession;
			if (!ds || typeof ds.setFieldDraft !== 'function') return;
			var savedRulesB64 = base64EncodeUtf8(JSON.stringify(redactTree(state.savedRules.map(serializeRuleForDbus), state.secrets)));
			var nextRulesB64 = base64EncodeUtf8(JSON.stringify(redactTree(state.rules.map(serializeRuleForDbus), state.secrets)));
			var savedCustomB64 = base64EncodeUtf8(JSON.stringify(redactTree(state.savedCustomPresets, state.secrets)));
			var nextCustomB64 = base64EncodeUtf8(JSON.stringify(redactTree(state.customPresets, state.secrets)));
			var pairs = [
				{field: 'ss_basic_shunt_rules', page: '#rules', before: savedRulesB64, after: nextRulesB64},
				{field: 'ss_basic_shunt_custom_presets', page: '#rules', before: savedCustomB64, after: nextCustomB64},
				{field: 'ss_basic_proxy_ipv6', page: '#dual', before: state.savedEntry6 ? '1' : '0', after: state.entry6 ? '1' : '0'},
				{field: 'ss_basic_proxy_ipv6_outbound', page: '#dual', before: redactText(lower((state.savedGlobal6 && state.savedGlobal6.mode) || 'follow'), state.secrets), after: redactText(lower((state.global6 && state.global6.mode) || 'follow'), state.secrets)},
				{field: 'ss_basic_proxy_ipv6_node', page: '#dual', before: redactText(String((state.savedGlobal6 && (state.savedGlobal6.locator !== null && state.savedGlobal6.locator !== undefined ? state.savedGlobal6.locator : state.savedGlobal6.targetUid)) || ''), state.secrets), after: redactText(String((state.global6 && (state.global6.locator !== null && state.global6.locator !== undefined ? state.global6.locator : state.global6.targetUid)) || ''), state.secrets)},
				{field: 'ss_basic_proxy_ipv6_node_identity', page: '#dual', before: redactText(String((state.savedGlobal6 && state.savedGlobal6.identity) || ''), state.secrets), after: redactText(String((state.global6 && state.global6.identity) || ''), state.secrets)},
				{field: 'ss_basic_proxy_ipv6_priority', page: '#dual', before: redactText(String(state.savedPolicy6 || 'fallback'), state.secrets), after: redactText(String(state.policy6 || 'fallback'), state.secrets)},
				{field: 'ss_basic_node_ipv4_only', page: '#dual', before: state.savedNodeV4Only ? '1' : '0', after: state.nodeV4Only ? '1' : '0'},
				{field: 'ss_basic_shunt_default_node', page: '#rules', before: redactText(serializeFallbackForDraft(state.savedFallback), state.secrets), after: redactText(serializeFallbackForDraft(state.fallback), state.secrets)},
				{field: 'ss_basic_mode', page: '#rules', before: redactText(String(state.savedMode || '7'), state.secrets), after: redactText(String(state.mode || '7'), state.secrets)}
			];
			for (var i = 0; i < pairs.length; i++) {
				var p = pairs[i];
				if (p.before !== p.after) {
					ds.setFieldDraft(p.field, p.after, {before: p.before, page: p.page});
					state.stagedDraftFields[p.field] = true;
				} else if (state.stagedDraftFields[p.field]) {
					if (typeof ds.revertDraft === 'function') ds.revertDraft(p.field);
					else ds.setFieldDraft(p.field, p.before, {before: p.before, page: p.page});
					delete state.stagedDraftFields[p.field];
				}
			}
		}

		function findRuleIndex(ruleId) {
			var key = String(ruleId || '');
			for (var i = 0; i < state.rules.length; i++) {
				if (String(state.rules[i].id) === key) return i;
			}
			return -1;
		}

		function getPresetMeta(presetId) {
			var pid = trim(presetId || '');
			if (pid && own(state.manifestById, pid)) {
				var mp = state.manifestById[pid];
				return {
					id: mp.id,
					label: mp.label,
					description: mp.description,
					policy: mp.policy,
					policyBadge: POLICY_BADGE_LABELS[mp.policy] || POLICY_BADGE_LABELS.proxy,
					custom: false
				};
			}
			for (var i = 0; i < state.customPresets.length; i++) {
				var cp = state.customPresets[i];
				if (cp && String(cp.id) === pid) {
					var cpol = lower(cp.policy || 'proxy');
					return {
						id: String(cp.id),
						label: redactText(trim(cp.label || cp.name || cp.id), state.secrets),
						description: redactText(trim(cp.description || ''), state.secrets),
						policy: cpol,
						policyBadge: POLICY_BADGE_LABELS[cpol] || POLICY_BADGE_LABELS.proxy,
						custom: true
					};
				}
			}
			return {
				id: pid,
				label: pid || '自定义规则',
				description: '',
				policy: 'proxy',
				policyBadge: POLICY_BADGE_LABELS.proxy,
				custom: false
			};
		}

		function listAvailablePresets() {
			var out = [];
			var i;
			for (i = 0; i < state.manifestItems.length; i++) {
				var m = state.manifestItems[i];
				out.push({
					id: m.id,
					label: m.label,
					policy: m.policy,
					policyBadge: POLICY_BADGE_LABELS[m.policy] || POLICY_BADGE_LABELS.proxy,
					custom: false
				});
			}
			for (i = 0; i < state.customPresets.length; i++) {
				var c = state.customPresets[i];
				if (!c || !c.id) continue;
				var cp = lower(c.policy || 'proxy');
				out.push({
					id: String(c.id),
					label: redactText(trim(c.label || c.name || c.id), state.secrets),
					policy: cp,
					policyBadge: POLICY_BADGE_LABELS[cp] || POLICY_BADGE_LABELS.proxy,
					custom: true
				});
			}
			return out;
		}

		function listCompatibleNodes(roleKind) {
			var out = [];
			for (var i = 0; i < state.nodes.length; i++) {
				var n = state.nodes[i];
				var cap = nodeCapability(n, state.edition, state.anytlsUdp, state.refsApi);
				var compatible = roleKind === 'front' ? cap.front : cap.shunt;
				out.push({
					locator: n.locator,
					uid: n.uid,
					identity: n.identity,
					name: n.name,
					type: n.type,
					state: n.state,
					compatible: compatible && n.state === 'ready',
					shuntCapable: cap.shunt,
					frontCapable: cap.front,
					l3Meta: n.l3Meta ? deepClone(n.l3Meta) : null,
					hasInheritedFront: Boolean(n.dialerRaw && upper(n.dialerRaw) !== 'NONE' && n.dialerRaw !== '0'),
					inheritedFrontRaw: n.dialerRaw || ''
				});
			}
			return out;
		}

		function compileRoutes(cOpts) {
			state.stats.compiles += 1;
			return redactTree(compileWithRoutes(state, cOpts || {view: 'draft'}), state.secrets);
		}

		function traceRoute(device, tOpts) {
			tOpts = isObj(tOpts) ? tOpts : {};
			var Routes = state.routesApi;
			if (!Routes || typeof Routes.computeRoutesTraceDetailed !== 'function') {
				return {ok: false, code: 'DEPENDENCY_MISSING', evidence: 'unknown', writes: 0};
			}
			var comp = tOpts.compileResult || compileRoutes(tOpts.compileOpts || {view: 'draft'});
			if (!comp.available) {
				return {ok: false, code: 'DEPENDENCY_MISSING', evidence: 'unknown', writes: 0};
			}
			if (!comp.table) {
				return redactTree({ok: false, code: 'COMPILE_BLOCKED', compile: comp, evidence: 'unknown', writes: 0}, state.secrets);
			}
			var dev = typeof Routes.makeDevice === 'function' ? Routes.makeDevice(device || {}) : deepClone(device || {});
			var reqData = {
				tableId: comp.table.tableId,
				epoch: deepClone(comp.compileData.epoch),
				device: dev
			};
			state.stats.traces += 1;
			var det = Routes.computeRoutesTraceDetailed(reqData, {table: comp.table}, tOpts.ctx || {});
			return redactTree({
				ok: det.env && det.env.kind === 'response',
				envelope: det.env,
				data: det.trace || null,
				detail: det.detail || null,
				tableId: comp.table.tableId,
				writes: 0
			}, state.secrets);
		}

		/* Trace BOTH IPv4 and IPv6 against the exact SAME compiled tableId (#108 spec) */
		function traceDualstackDomain(domainOrDevice, optsT) {
			optsT = isObj(optsT) ? optsT : {};
			var comp = optsT.compileResult || compileRoutes(optsT.compileOpts || {view: 'draft'});
			if (!comp.available) {
				return {
					ok: false,
					available: false,
					code: 'DEPENDENCY_MISSING',
					evidence: 'unknown',
					tableId: null,
					ipv4: null,
					ipv6: null,
					writes: 0
				};
			}
			if (!comp.table) {
				return redactTree({
					ok: false,
					available: true,
					code: comp.code || 'COMPILE_BLOCKED',
					evidence: 'unknown',
					tableId: null,
					compile: comp,
					ipv4: null,
					ipv6: null,
					writes: 0
				}, state.secrets);
			}
			var baseDev = typeof domainOrDevice === 'string'
				? {domain: domainOrDevice, address: null}
				: (isObj(domainOrDevice) ? deepClone(domainOrDevice) : {domain: 'probe.invalid', address: null});
			var dev4 = extendObj({}, baseDev, {family: '4'});
			var dev6 = extendObj({}, baseDev, {family: '6'});
			var t4 = traceRoute(dev4, {compileResult: comp, ctx: optsT.ctx});
			var t6 = traceRoute(dev6, {compileResult: comp, ctx: optsT.ctx});
			return redactTree({
				ok: Boolean(t4.ok && t6.ok),
				available: true,
				tableId: comp.table.tableId,
				resolver: comp.compileData.resolver,
				entry6: comp.compileData.entry6,
				policy6: comp.compileData.policy6,
				ipv4: t4.data,
				ipv4Detail: t4.detail,
				ipv6: t6.data,
				ipv6Detail: t6.detail,
				writes: 0
			}, state.secrets);
		}

		function sampleDomainForRule(r) {
			if (Array.isArray(r.domains) && r.domains.length > 0) {
				return String(r.domains[0]).replace(/^(domain:|full:|keyword:|\*\.)/i, '');
			}
			if (r.preset && own(state.manifestById, r.preset)) {
				var mp = state.manifestById[r.preset];
				var sAssets = mp.site_assets || [];
				var srcSites = isObj(state.assetMaterials)
					? (isObj(state.assetMaterials.siteAssets) ? state.assetMaterials.siteAssets : (isObj(state.assetMaterials.site) ? state.assetMaterials.site : {}))
					: {};
				for (var i = 0; i < sAssets.length; i++) {
					var raw = srcSites[sAssets[i]];
					if (typeof raw === 'string' && raw) {
						var lines = raw.replace(/\r/g, '').split('\n');
						for (var li = 0; li < lines.length; li++) {
							var clean = trim(lines[li].replace(/#.*$/, '')).replace(/^(domain:|full:|\*\.)/i, '');
							if (clean && clean.indexOf('.') !== -1 && clean.indexOf(':') === -1) return clean;
						}
					} else if (Array.isArray(raw) && raw.length > 0) {
						var first = trim(String(raw[0])).replace(/^(domain:|full:|\*\.)/i, '');
						if (first && first.indexOf('.') !== -1) return first;
					}
				}
				if (sAssets.length > 0) return 'preset-' + safeAssetSlug(sAssets[0]) + '.fss4-symbolic.invalid';
			}
			for (var c = 0; c < state.customPresets.length; c++) {
				var cp = state.customPresets[c];
				if (cp && String(cp.id) === String(r.preset)) {
					var dt = typeof cp.domains === 'string' ? cp.domains : (Array.isArray(cp.domains) ? cp.domains.join('\n') : base64DecodeUtf8(cp.domain_b64 || ''));
					var dlines = dt.replace(/\r/g, '').split('\n');
					for (var di = 0; di < dlines.length; di++) {
						var dl = trim(dlines[di].replace(/#.*$/, '')).replace(/^(domain:|full:|\*\.)/i, '');
						if (dl && dl.indexOf('.') !== -1 && dl.indexOf(':') === -1) return dl;
					}
				}
			}
			if (r.custom_b64) {
				var dec = base64DecodeUtf8(r.custom_b64).replace(/\r/g, '').split('\n');
				for (var bi = 0; bi < dec.length; bi++) {
					var bl = trim(dec[bi].replace(/#.*$/, '')).replace(/^(domain:|full:|\*\.)/i, '');
					if (bl && bl.indexOf('.') !== -1 && bl.indexOf(':') === -1) return bl;
				}
			}
			return null;
		}

		function pathUidsToLabels(pathArr) {
			var idx = indexNodes(state.nodes);
			var out = [];
			var arr = Array.isArray(pathArr) ? pathArr : [];
			for (var i = 0; i < arr.length; i++) {
				var u = arr[i];
				if (own(idx.byUid, u)) out.push(idx.byUid[u].name);
				else out.push(String(u));
			}
			return out;
		}

		/* Resolve a mode-7 shunt-eligible probe device from real ACL state so ss_acl_default_mode=0 with exceptions
		 * does NOT falsely turn every service row into direct [acl]! */
		function resolveShuntProbeContext(comp) {
			var Routes = state.routesApi;
			var fallbackDev = {source4: '192.0.2.26', mac: '02:00:00:00:00:26'};
			var aclObj = isObj(state.acl) ? state.acl : {};
			var defaultMode = null;
			var mode7Row = null;
			var i;

			/* Check normalized ACL rows */
			if (Array.isArray(aclObj.rows)) {
				for (i = 0; i < aclObj.rows.length; i++) {
					var rw = aclObj.rows[i];
					if (!isObj(rw)) continue;
					if (String(rw.mode) === '7') {
						var rMac = typeof rw.mac === 'string' && trim(rw.mac) ? trim(rw.mac) : '';
						var rIp = typeof rw.ip === 'string' && trim(rw.ip) && rw.ip.indexOf('/') === -1 && rw.ip.indexOf(',') === -1 ? trim(rw.ip) : '';
						if (rMac || rIp) {
							mode7Row = {id: rw.id || ('acl_' + (i + 1)), mac: rMac || fallbackDev.mac, source4: rIp || fallbackDev.source4};
							break;
						}
					}
				}
			}
			if (isObj(aclObj.defaultPolicy) && aclObj.defaultPolicy.mode !== undefined && aclObj.defaultPolicy.mode !== null) {
				defaultMode = String(aclObj.defaultPolicy.mode);
			}

			/* Check raw DBus kv ACL representation (ss_acl_default_mode & ss_acl_*_N) */
			var aclKv = isObj(aclObj.kv) ? aclObj.kv : (isObj(state.kv) ? state.kv : {});
			if (defaultMode === null && own(aclKv, 'ss_acl_default_mode') && trim(aclKv.ss_acl_default_mode) !== '') {
				defaultMode = trim(aclKv.ss_acl_default_mode);
			}
			if (!mode7Row) {
				var idxList = [];
				var klist = Object.keys(aclKv);
				for (i = 0; i < klist.length; i++) {
					var m = /^ss_acl_mode_(\d+)$/.exec(klist[i]);
					if (m && idxList.indexOf(m[1]) === -1) idxList.push(m[1]);
				}
				idxList.sort(function(a, b) { return Number(a) - Number(b); });
				for (i = 0; i < idxList.length; i++) {
					var ix = idxList[i];
					if (trim(aclKv['ss_acl_mode_' + ix]) !== '7') continue;
					var kvMac = trim(aclKv['ss_acl_mac_' + ix] || '');
					var kvIp = trim(aclKv['ss_acl_ip_' + ix] || '');
					var validMacVal = kvMac && (!Routes || typeof Routes.validMac !== 'function' || Routes.validMac(kvMac)) ? kvMac : '';
					var validIpVal = kvIp && (!Routes || typeof Routes.validIpv4Host !== 'function' || Routes.validIpv4Host(kvIp)) ? kvIp : '';
					if (validMacVal || validIpVal) {
						mode7Row = {id: 'acl_' + ix, mac: validMacVal || fallbackDev.mac, source4: validIpVal || fallbackDev.source4};
						break;
					}
				}
			}

			if (mode7Row) {
				return {
					deviceBase: {source4: mode7Row.source4, mac: mode7Row.mac},
					compileResult: comp,
					aclOverride: null,
					aclDefaultBypassed: defaultMode === '0',
					probeAclRow: mode7Row.id,
					aclNote: defaultMode === '0'
						? ('设备 ACL 默认策略为不代理 (mode=0)，当前按模式 7 例外设备（' + mode7Row.id + '）评估业务分流路径。')
						: ''
				};
			}
			if (defaultMode === '0' && String(state.mode || '7') === '7') {
				var svcAclOverride = {rows: [], mainMode: 7, dnsHijack: true};
				var svcState = extendObj({}, state, {acl: svcAclOverride});
				var svcComp = compileWithRoutes(svcState, {view: 'draft'});
				return {
					deviceBase: fallbackDev,
					compileResult: svcComp && svcComp.table ? svcComp : comp,
					aclOverride: svcComp && svcComp.table ? svcAclOverride : null,
					aclDefaultBypassed: true,
					probeAclRow: null,
					aclNote: '当前设备 ACL 默认策略为不代理 (mode=0) 且无模式 7 设备例外；下表展示进入分流模式 7 后的规则目标路径（实际受设备 ACL 入口约束）。'
				};
			}
			return {
				deviceBase: fallbackDev,
				compileResult: comp,
				aclOverride: null,
				aclDefaultBypassed: false,
				probeAclRow: null,
				aclNote: ''
			};
		}

		/* Compile verified loaded baseline (view: 'loaded') for preview-vs-loaded comparison; NEVER fabricates loaded when evidence is absent or stale! */
		function compileLoadedBaseline(aclOverride) {
			if (!isLoadedEvidenceVerified(state.loadedEvidence, state.epoch)) {
				return {verified: false, evidence: 'unknown', table: null, compile: null};
			}
			var savedView = savedStateView();
			if (isObj(aclOverride)) {
				savedView = extendObj({}, savedView, {acl: deepClone(aclOverride)});
			}
			var lComp = compileWithRoutes(savedView, {view: 'loaded'});
			if (!lComp.available || !lComp.table || lComp.table.evidence !== 'loaded') {
				return {verified: false, evidence: 'unknown', table: null, compile: lComp};
			}
			return {verified: true, evidence: 'loaded', table: lComp.table, compile: lComp};
		}

		function traceLoadedForDevice(loadedBase, devBase, dom) {
			if (!loadedBase || !loadedBase.verified || !loadedBase.table || !dom) {
				return {verified: false, evidence: 'unknown', ipv4: null, ipv6: null};
			}
			var lt4 = traceRoute(extendObj({}, devBase, {domain: dom, address: null, family: '4'}), {compileResult: loadedBase.compile});
			var lt6 = traceRoute(extendObj({}, devBase, {domain: dom, address: null, family: '6'}), {compileResult: loadedBase.compile});
			return {
				verified: Boolean(lt4.ok && lt6.ok && lt4.data && lt4.data.evidence === 'loaded'),
				evidence: (lt4.data && lt4.data.evidence === 'loaded') ? 'loaded' : 'unknown',
				ipv4: lt4.data ? {
					action: lt4.data.action,
					source: lt4.data.source,
					ruleId: lt4.data.ruleId,
					path: lt4.data.path,
					pathLabels: pathUidsToLabels(lt4.data.path),
					evidence: lt4.data.evidence
				} : null,
				ipv6: lt6.data ? {
					entered: lt6.data.entered,
					action: lt6.data.action,
					source: lt6.data.source,
					ruleId: lt6.data.ruleId,
					path: lt6.data.path,
					pathLabels: pathUidsToLabels(lt6.data.path),
					dnsA: lt6.data.dnsA,
					dnsAAAA: lt6.data.dnsAAAA,
					evidence: lt6.data.evidence
				} : null
			};
		}

		/* Unified #108 Effective Service + Unmatched Fallback Matrix (consumed by BOTH #dual & #rules!) */
		function getServicePathMatrix(mOpts) {
			mOpts = isObj(mOpts) ? mOpts : {};
			var comp = mOpts.compileResult || compileRoutes(mOpts.compileOpts || {view: 'draft'});
			if (!comp.available) {
				return {
					available: false,
					code: 'DEPENDENCY_MISSING',
					evidence: 'unknown',
					tableId: null,
					services: [],
					fallback: null,
					loadedVerified: false,
					loadedEvidence: 'unknown',
					writes: 0
				};
			}
			var probeCtx = resolveShuntProbeContext(comp);
			var effComp = probeCtx.compileResult;
			var loadedBase = compileLoadedBaseline(probeCtx.aclOverride);
			var rulesList = Array.isArray(mOpts.rulesOverride) ? mOpts.rulesOverride : state.rules;
			var tbl = effComp.table || effComp.candidate;
			var rows = tbl && Array.isArray(tbl.rows) ? tbl.rows : [];
			var row4ById = Object.create(null);
			var row6ById = Object.create(null);
			var global6Row = null;
			var def4Row = null;
			var def6Row = null;
			for (var ri = 0; ri < rows.length; ri++) {
				var row = rows[ri];
				if (row.kind === 'business') {
					if (row.family === '4') row4ById[row.id] = row;
					else if (row.family === '6') row6ById[row.id] = row;
				} else if (row.kind === 'global6') {
					global6Row = row;
				} else if (row.kind === 'default') {
					if (row.family === '4') def4Row = row;
					else if (row.family === '6') def6Row = row;
				}
			}

			var services = [];
			for (var i = 0; i < rulesList.length; i++) {
				var r = normalizeRule(rulesList[i], i + 1, state.secrets);
				var meta = getPresetMeta(r.preset);
				var dom = sampleDomainForRule(r);
				var r4 = row4ById[r.id] || null;
				var r6 = row6ById[r.id] || null;
				var tr4 = null;
				var tr6 = null;
				if (effComp.table && dom && r.enabled) {
					var t4r = traceRoute(extendObj({}, probeCtx.deviceBase, {domain: dom, address: null, family: '4'}), {compileResult: effComp});
					var t6r = traceRoute(extendObj({}, probeCtx.deviceBase, {domain: dom, address: null, family: '6'}), {compileResult: effComp});
					tr4 = t4r.data;
					tr6 = t6r.data;
				}

				/* Derive effective IPv6 outcome strictly from #108 trace (or compiled row when disabled/blocked) */
				var v4Action = tr4 ? tr4.action : (r4 ? (r4.blocked ? 'blocked' : r4.action) : r.action);
				var v4Path = tr4 ? tr4.path : (r4 ? r4.path : []);
				var v4Source = tr4 ? tr4.source : (r4 ? r4.source : 'explicit4');

				var v6Action = !r.enabled ? 'disabled'
					: (tr6 ? tr6.action
						: (!state.entry6 ? 'not_entered'
							: (r6 && r6.stopReason === 'IPV6_OVERRIDE_SKIP' && global6Row ? global6Row.action
								: (r6 ? (r6.blocked ? 'blocked' : r6.action) : 'unknown'))));
				var v6Path = tr6 ? tr6.path
					: (!state.entry6 ? []
						: (r6 && r6.stopReason === 'IPV6_OVERRIDE_SKIP' && global6Row ? global6Row.path
							: (r6 ? r6.path : [])));
				var v6Source = !r.enabled ? 'disabled'
					: (tr6 ? tr6.source
						: (!state.entry6 ? 'entry6_disabled'
							: (r6 && r6.stopReason === 'IPV6_OVERRIDE_SKIP' ? 'global6' : (r6 ? r6.source : 'unknown'))));

				var dnsA = tr6 ? tr6.dnsA : (dom ? 'keep' : 'not_applicable');
				var dnsAAAA = tr6 ? tr6.dnsAAAA
					: (!dom ? 'not_applicable' : (r.enabled && r.ipv6_mode === 'reject' ? 'filter' : 'keep'));

				var loadedSvc = traceLoadedForDevice(loadedBase, probeCtx.deviceBase, dom);
				var changedFromLoaded = loadedSvc.verified && loadedSvc.ipv4 && loadedSvc.ipv6
					? (loadedSvc.ipv4.action !== v4Action || canonicalJson(loadedSvc.ipv4.path) !== canonicalJson(v4Path) ||
						loadedSvc.ipv6.action !== v6Action || canonicalJson(loadedSvc.ipv6.path) !== canonicalJson(v6Path))
					: null;

				services.push({
					ruleId: r.id,
					order: i + 1,
					preset: r.preset,
					label: meta.label,
					enabled: r.enabled,
					sampleDomain: dom,
					configuredIpv6Mode: r.ipv6_mode,
					configuredIpv6Preserved: r.ipv6_mode !== 'inherit',
					ipv4: {
						action: v4Action,
						source: v4Source,
						ruleId: tr4 ? tr4.ruleId : r.id,
						path: v4Path,
						pathLabels: pathUidsToLabels(v4Path),
						evidence: tr4 ? tr4.evidence : effComp.evidence
					},
					ipv6: {
						entered: tr6 ? tr6.entered : Boolean(state.entry6 && r.enabled),
						action: v6Action,
						source: v6Source,
						ruleId: tr6 ? tr6.ruleId : (r6 && r6.stopReason === 'IPV6_OVERRIDE_SKIP' ? 'global6' : r.id),
						path: v6Path,
						pathLabels: pathUidsToLabels(v6Path),
						reason: tr6 ? tr6.reason : (r6 ? r6.stopReason : null),
						dnsA: dnsA,
						dnsAAAA: dnsAAAA,
						evidence: tr6 ? tr6.evidence : effComp.evidence
					},
					loaded: loadedSvc,
					changedFromLoaded: changedFromLoaded
				});
			}

			/* Unmatched fallback (probe a guaranteed unmatched domain through #108 trace!) */
			var unmDomain = 'unmatched-fallback-probe.fss4.invalid';
			var unm4 = effComp.table ? traceRoute(extendObj({}, probeCtx.deviceBase, {domain: unmDomain, address: null, family: '4'}), {compileResult: effComp}).data : null;
			var unm6 = effComp.table ? traceRoute(extendObj({}, probeCtx.deviceBase, {domain: unmDomain, address: null, family: '6'}), {compileResult: effComp}).data : null;
			var loadedFb = traceLoadedForDevice(loadedBase, probeCtx.deviceBase, unmDomain);

			var fb4Act = unm4 ? unm4.action : (def4Row ? def4Row.action : 'unknown');
			var fb4Path = unm4 ? unm4.path : (def4Row ? def4Row.path : []);
			var fb6Act = unm6 ? unm6.action : (!state.entry6 ? 'not_entered' : (global6Row ? global6Row.action : (def6Row ? def6Row.action : 'unknown')));
			var fb6Path = unm6 ? unm6.path : (!state.entry6 ? [] : (global6Row ? global6Row.path : (def6Row ? def6Row.path : [])));

			var fallbackRow = {
				ruleId: 'def',
				label: '未命中兜底 (Fallback)',
				binding: lower((state.fallback && (state.fallback.binding || state.fallback.action)) || 'follow'),
				ipv4: {
					action: fb4Act,
					source: unm4 ? unm4.source : (def4Row ? def4Row.source : 'fallback'),
					path: fb4Path,
					pathLabels: pathUidsToLabels(fb4Path),
					evidence: unm4 ? unm4.evidence : effComp.evidence
				},
				ipv6: {
					entered: unm6 ? unm6.entered : Boolean(state.entry6),
					action: fb6Act,
					source: unm6 ? unm6.source : (!state.entry6 ? 'entry6_disabled' : (global6Row ? 'global6' : (def6Row ? def6Row.source : 'fallback'))),
					ruleId: unm6 ? unm6.ruleId : (global6Row ? global6Row.id : 'def'),
					path: fb6Path,
					pathLabels: pathUidsToLabels(fb6Path),
					reason: unm6 ? unm6.reason : (!state.entry6 ? 'ENTRY6_DISABLED' : null),
					dnsA: unm6 ? unm6.dnsA : 'keep',
					dnsAAAA: unm6 ? unm6.dnsAAAA : 'keep',
					evidence: unm6 ? unm6.evidence : effComp.evidence
				},
				loaded: loadedFb,
				changedFromLoaded: loadedFb.verified && loadedFb.ipv4 && loadedFb.ipv6
					? (loadedFb.ipv4.action !== fb4Act || canonicalJson(loadedFb.ipv4.path) !== canonicalJson(fb4Path) ||
						loadedFb.ipv6.action !== fb6Act || canonicalJson(loadedFb.ipv6.path) !== canonicalJson(fb6Path))
					: null
			};

			return redactTree({
				available: true,
				tableId: effComp.table ? effComp.table.tableId : null,
				evidence: effComp.evidence,
				loadedVerified: loadedBase.verified,
				loadedEvidence: loadedBase.evidence,
				loadedTableId: loadedBase.table ? loadedBase.table.tableId : null,
				aclDefaultBypassed: probeCtx.aclDefaultBypassed,
				probeAclRow: probeCtx.probeAclRow,
				aclNote: probeCtx.aclNote,
				entry6: state.entry6,
				policy6: state.policy6,
				resolver: state.resolver,
				global6Mode: lower((state.global6 && state.global6.mode) || 'follow'),
				order4: effComp.data ? effComp.data.order4.slice() : [],
				order6: effComp.data ? effComp.data.order6.slice() : [],
				dns4: effComp.data ? effComp.data.dns4.slice() : [],
				dns6: effComp.data ? effComp.data.dns6.slice() : [],
				services: services,
				fallback: fallbackRow,
				writes: 0
			}, state.secrets);
		}

		/* =====================================================================
		 * Rule Editor Operations (Unified callable from all 5 entry points)
		 * ===================================================================== */
		function openRuleEditor(ruleIdOrSpec, entryOpts) {
			entryOpts = isObj(entryOpts) ? entryOpts : {};
			var srcEntry = lower(trim(entryOpts.sourceEntry || entryOpts.source || 'rules'));
			if (ENTRY_SOURCES.indexOf(srcEntry) === -1) srcEntry = 'rules';

			var existingIdx = -1;
			var ruleObj = null;
			var isNew = false;

			if (typeof ruleIdOrSpec === 'string' && trim(ruleIdOrSpec)) {
				existingIdx = findRuleIndex(ruleIdOrSpec);
				if (existingIdx !== -1) {
					ruleObj = deepClone(state.rules[existingIdx]);
				}
			} else if (isObj(ruleIdOrSpec) && ruleIdOrSpec.id) {
				existingIdx = findRuleIndex(ruleIdOrSpec.id);
				if (existingIdx !== -1) {
					ruleObj = deepClone(state.rules[existingIdx]);
				}
			}

			if (!ruleObj && ((typeof ruleIdOrSpec === 'string' && trim(ruleIdOrSpec)) || (isObj(ruleIdOrSpec) && ruleIdOrSpec.id && !ruleIdOrSpec.preset))) {
				return {open: false, ok: false, code: 'RULE_NOT_FOUND', canStage: false, writes: 0};
			}
			if (!ruleObj) {
				while (findRuleIndex('rule_' + state.ruleSeq) !== -1) state.ruleSeq++;
				isNew = true;
				var spec = isObj(ruleIdOrSpec) ? ruleIdOrSpec : (isObj(entryOpts.overrides) ? entryOpts.overrides : {});
				var presetId = trim(spec.preset || entryOpts.preset || '');
				if (!presetId && state.manifestItems.length > 0) presetId = state.manifestItems[0].id;
				var pMeta = getPresetMeta(presetId);
				var defAct = spec.action ? normalizeAction(spec.action, spec.target_node_id)
					: (pMeta.policy === 'direct' ? 'direct' : (pMeta.policy === 'reject' ? 'reject' : 'proxy'));
				ruleObj = normalizeRule(extendObj({
					id: trim(spec.id || '') || ('rule_' + state.ruleSeq),
					enabled: true,
					preset: presetId,
					action: defAct,
					target_node_id: defAct === 'direct' ? 'DIRECT' : (defAct === 'reject' ? 'REJECT' : trim(spec.target_node_id || '')),
					target_node_uid: defAct === 'proxy' ? trim(spec.target_node_uid || '') : '',
					target_node_identity: defAct === 'proxy' ? trim(spec.target_node_identity || '') : '',
					dialer_node_id: '',
					ipv6_mode: 'inherit',
					ipv6_node_id: '',
					ipv6_dialer_node_id: '',
					remark: pMeta.label
				}, spec), state.rules.length + 1, state.secrets);
			} else if (isObj(entryOpts.overrides)) {
				/* Apply only explicit overrides while preserving hidden columns! */
				ruleObj = applyEditorColumnPatch(ruleObj, entryOpts.overrides);
			}

			state.editor = {
				open: true,
				isNew: isNew,
				sourceEntry: srcEntry,
				ruleId: ruleObj.id,
				originalRule: isNew ? null : deepClone(state.rules[existingIdx]),
				draftRule: deepClone(ruleObj),
				probeDomain: sampleDomainForRule(ruleObj) || '',
				lastError: null
			};
			return previewEditor();
		}

		/* Column-isolated patcher: editing IPv4 NEVER overwrites hidden IPv6 fields, and vice versa! */
		function applyEditorColumnPatch(baseRule, patch) {
			var cur = deepClone(baseRule);
			var p = isObj(patch) ? patch : {};
			var nodeIdx = indexNodes(state.nodes);

			if (p.preset !== undefined) {
				cur.preset = trim(p.preset);
				cur.source = cur.preset ? 'builtin' : 'custom';
			}
			if (p.enabled !== undefined) cur.enabled = normalizeEnabled(p.enabled);
			if (p.remark !== undefined) cur.remark = redactText(trim(p.remark), state.secrets);
			if (Array.isArray(p.domains)) cur.domains = p.domains.slice();
			if (Array.isArray(p.ips)) cur.ips = p.ips.slice();
			if (Array.isArray(p.keywords)) cur.keywords = p.keywords.slice();

			/* IPv4 Column ONLY — NEVER touches ipv6_mode, ipv6_node_*, ipv6_dialer_*! */
			if (p.action !== undefined) {
				var nextAct = normalizeAction(p.action, p.target_node_id);
				if (cur.action === 'proxy' && nextAct !== 'proxy') {
					/* Save hidden IPv4 proxy node + front so switching back doesn't lose them */
					cur._hiddenIpv4Node = {
						target_node_id: cur.target_node_id,
						target_node_uid: cur.target_node_uid,
						target_node_identity: cur.target_node_identity,
						dialer_node_id: cur.dialer_node_id,
						dialer_node_uid: cur.dialer_node_uid,
						dialer_node_identity: cur.dialer_node_identity,
						front4Mode: cur.front4Mode
					};
				}
				cur.action = nextAct;
				if (nextAct === 'direct') {
					cur.target_node_id = 'DIRECT';
					cur.target_node_uid = '';
					cur.target_node_identity = '';
				} else if (nextAct === 'reject') {
					cur.target_node_id = 'REJECT';
					cur.target_node_uid = '';
					cur.target_node_identity = '';
				} else if (nextAct === 'proxy') {
					if ((cur.target_node_id === 'DIRECT' || cur.target_node_id === 'REJECT' || !cur.target_node_id) && cur._hiddenIpv4Node) {
						cur.target_node_id = cur._hiddenIpv4Node.target_node_id || '';
						cur.target_node_uid = cur._hiddenIpv4Node.target_node_uid || '';
						cur.target_node_identity = cur._hiddenIpv4Node.target_node_identity || '';
						cur.dialer_node_id = cur._hiddenIpv4Node.dialer_node_id || '';
						cur.dialer_node_uid = cur._hiddenIpv4Node.dialer_node_uid || '';
						cur.dialer_node_identity = cur._hiddenIpv4Node.dialer_node_identity || '';
						cur.front4Mode = cur._hiddenIpv4Node.front4Mode || 'inherit';
					} else if (cur.target_node_id === 'DIRECT' || cur.target_node_id === 'REJECT') {
						cur.target_node_id = '';
					}
				}
			}
			if (p.target_node_id !== undefined || p.target_node_uid !== undefined || p.target_node_identity !== undefined) {
				var nextT4Id = p.target_node_id !== undefined ? trim(String(p.target_node_id)) : cur.target_node_id;
				var nextT4Uid = p.target_node_uid !== undefined ? trim(String(p.target_node_uid)) : '';
				var nextT4Ident = p.target_node_identity !== undefined ? trim(String(p.target_node_identity)) : '';
				if (upper(nextT4Id) === 'DIRECT') {
					cur.action = 'direct';
					cur.target_node_id = 'DIRECT';
					cur.target_node_uid = '';
					cur.target_node_identity = '';
				} else if (upper(nextT4Id) === 'REJECT') {
					cur.action = 'reject';
					cur.target_node_id = 'REJECT';
					cur.target_node_uid = '';
					cur.target_node_identity = '';
				} else {
					cur.action = 'proxy';
					var r4 = resolveNodeStrict(nextT4Id, nextT4Uid, nextT4Ident, nodeIdx);
					if (r4.resolved && r4.node) {
						cur.target_node_id = r4.node.locator !== null ? String(r4.node.locator) : r4.node.uid;
						cur.target_node_uid = r4.node.uid;
						cur.target_node_identity = r4.node.identity;
					} else {
						cur.target_node_id = nextT4Id;
						cur.target_node_uid = nextT4Uid;
						cur.target_node_identity = nextT4Ident;
					}
				}
			}
			if (p.front4Mode !== undefined || p.dialer_node_id !== undefined || p.dialer_node_uid !== undefined || p.dialer_node_identity !== undefined) {
				var replacingF4 = p.dialer_node_id !== undefined || p.dialer_node_uid !== undefined || p.dialer_node_identity !== undefined;
				var f4 = normalizeFrontState(
					p.dialer_node_id !== undefined ? p.dialer_node_id : (p.front4Mode === 'inherit' ? '' : (p.front4Mode === 'none' ? 'NONE' : cur.dialer_node_id)),
					p.dialer_node_uid !== undefined ? p.dialer_node_uid : (!replacingF4 && p.front4Mode === 'fixed' ? cur.dialer_node_uid : ''),
					p.dialer_node_identity !== undefined ? p.dialer_node_identity : (!replacingF4 && p.front4Mode === 'fixed' ? cur.dialer_node_identity : ''),
					p.front4Mode
				);
				if (f4.mode === 'fixed') {
					var f4r = resolveNodeStrict(f4.id, f4.uid, f4.identity, nodeIdx);
					if (f4r.resolved && f4r.node) {
						f4.id = f4r.node.locator !== null ? String(f4r.node.locator) : f4r.node.uid;
						f4.uid = f4r.node.uid;
						f4.identity = f4r.node.identity;
					}
				}
				cur.front4Mode = f4.mode;
				cur.dialer_node_id = f4.id;
				cur.dialer_node_uid = f4.uid;
				cur.dialer_node_identity = f4.identity;
			}

			/* IPv6 Column ONLY — NEVER touches action, target_node_*, dialer_node_*! */
			if (p.ipv6_mode !== undefined) {
				var nextM6 = lower(trim(p.ipv6_mode));
				if (nextM6 !== 'node' && nextM6 !== 'reject' && nextM6 !== 'direct' && nextM6 !== 'follow') nextM6 = 'inherit';
				if (cur.ipv6_mode === 'node' && nextM6 !== 'node') {
					/* Preserve hidden IPv6 node & front selection so toggling inherit <-> node doesn't lose them */
					cur._hiddenIpv6Node = {
						ipv6_node_id: cur.ipv6_node_id,
						ipv6_node_uid: cur.ipv6_node_uid,
						ipv6_node_identity: cur.ipv6_node_identity,
						ipv6_dialer_node_id: cur.ipv6_dialer_node_id,
						ipv6_dialer_node_uid: cur.ipv6_dialer_node_uid,
						ipv6_dialer_node_identity: cur.ipv6_dialer_node_identity,
						front6Mode: cur.front6Mode
					};
				}
				cur.ipv6_mode = nextM6;
				if (nextM6 === 'node' && !cur.ipv6_node_id && !cur.ipv6_node_uid && cur._hiddenIpv6Node) {
					cur.ipv6_node_id = cur._hiddenIpv6Node.ipv6_node_id || '';
					cur.ipv6_node_uid = cur._hiddenIpv6Node.ipv6_node_uid || '';
					cur.ipv6_node_identity = cur._hiddenIpv6Node.ipv6_node_identity || '';
					cur.ipv6_dialer_node_id = cur._hiddenIpv6Node.ipv6_dialer_node_id || '';
					cur.ipv6_dialer_node_uid = cur._hiddenIpv6Node.ipv6_dialer_node_uid || '';
					cur.ipv6_dialer_node_identity = cur._hiddenIpv6Node.ipv6_dialer_node_identity || '';
					cur.front6Mode = cur._hiddenIpv6Node.front6Mode || 'inherit';
				}
			}
			if (p.ipv6_node_id !== undefined || p.ipv6_node_uid !== undefined || p.ipv6_node_identity !== undefined) {
				var nextT6Id = p.ipv6_node_id !== undefined ? trim(String(p.ipv6_node_id)) : cur.ipv6_node_id;
				var nextT6Uid = p.ipv6_node_uid !== undefined ? trim(String(p.ipv6_node_uid)) : '';
				var nextT6Ident = p.ipv6_node_identity !== undefined ? trim(String(p.ipv6_node_identity)) : '';
				var r6 = resolveNodeStrict(nextT6Id, nextT6Uid, nextT6Ident, nodeIdx);
				if (r6.resolved && r6.node) {
					cur.ipv6_node_id = r6.node.locator !== null ? String(r6.node.locator) : r6.node.uid;
					cur.ipv6_node_uid = r6.node.uid;
					cur.ipv6_node_identity = r6.node.identity;
				} else {
					cur.ipv6_node_id = nextT6Id;
					cur.ipv6_node_uid = nextT6Uid;
					cur.ipv6_node_identity = nextT6Ident;
				}
			}
			if (p.front6Mode !== undefined || p.ipv6_dialer_node_id !== undefined || p.ipv6_dialer_node_uid !== undefined || p.ipv6_dialer_node_identity !== undefined) {
				var replacingF6 = p.ipv6_dialer_node_id !== undefined || p.ipv6_dialer_node_uid !== undefined || p.ipv6_dialer_node_identity !== undefined;
				var f6 = normalizeFrontState(
					p.ipv6_dialer_node_id !== undefined ? p.ipv6_dialer_node_id : (p.front6Mode === 'inherit' ? '' : (p.front6Mode === 'none' ? 'NONE' : cur.ipv6_dialer_node_id)),
					p.ipv6_dialer_node_uid !== undefined ? p.ipv6_dialer_node_uid : (!replacingF6 && p.front6Mode === 'fixed' ? cur.ipv6_dialer_node_uid : ''),
					p.ipv6_dialer_node_identity !== undefined ? p.ipv6_dialer_node_identity : (!replacingF6 && p.front6Mode === 'fixed' ? cur.ipv6_dialer_node_identity : ''),
					p.front6Mode
				);
				if (f6.mode === 'fixed') {
					var f6r = resolveNodeStrict(f6.id, f6.uid, f6.identity, nodeIdx);
					if (f6r.resolved && f6r.node) {
						f6.id = f6r.node.locator !== null ? String(f6r.node.locator) : f6r.node.uid;
						f6.uid = f6r.node.uid;
						f6.identity = f6r.node.identity;
					}
				}
				cur.front6Mode = f6.mode;
				cur.ipv6_dialer_node_id = f6.id;
				cur.ipv6_dialer_node_uid = f6.uid;
				cur.ipv6_dialer_node_identity = f6.identity;
			}

			return cur;
		}

		function updateEditorDraft(patch) {
			if (!state.editor.open || !state.editor.draftRule) {
				openRuleEditor(null, {sourceEntry: 'rules'});
			}
			if (isObj(patch) && patch.probeDomain !== undefined) {
				state.editor.probeDomain = redactText(trim(patch.probeDomain), state.secrets);
			}
			state.editor.draftRule = applyEditorColumnPatch(state.editor.draftRule, patch);
			state.editor.lastError = null;
			return previewEditor();
		}

		function setEditorIpv4(patch) {
			var p = isObj(patch) ? patch : {};
			var filtered = {};
			var allowed = ['action', 'target_node_id', 'target_node_uid', 'target_node_identity', 'front4Mode', 'dialer_node_id', 'dialer_node_uid', 'dialer_node_identity'];
			for (var i = 0; i < allowed.length; i++) {
				if (own(p, allowed[i])) filtered[allowed[i]] = p[allowed[i]];
			}
			return updateEditorDraft(filtered);
		}

		function setEditorIpv6(patch) {
			var p = isObj(patch) ? patch : {};
			var filtered = {};
			var allowed = ['ipv6_mode', 'ipv6_node_id', 'ipv6_node_uid', 'ipv6_node_identity', 'front6Mode', 'ipv6_dialer_node_id', 'ipv6_dialer_node_uid', 'ipv6_dialer_node_identity'];
			for (var i = 0; i < allowed.length; i++) {
				if (own(p, allowed[i])) filtered[allowed[i]] = p[allowed[i]];
			}
			return updateEditorDraft(filtered);
		}

		function buildCandidateRulesWithEditor() {
			var nextRules = deepClone(state.rules);
			if (!state.editor.open || !state.editor.draftRule) return nextRules;
			var idx = findRuleIndex(state.editor.draftRule.id);
			if (idx !== -1) nextRules[idx] = deepClone(state.editor.draftRule);
			else nextRules.push(deepClone(state.editor.draftRule));
			return nextRules;
		}

		function computeEditorDiff(origRule, draftRule) {
			var changed = [];
			var unchanged = [];
			if (!origRule) {
				changed.push({scope: 'rule', label: '新增分流规则 ' + draftRule.id});
			} else {
				if (origRule.preset !== draftRule.preset) changed.push({scope: 'preset', label: '规则合集', before: origRule.preset, after: draftRule.preset});
				else unchanged.push({scope: 'preset', label: '规则合集保持：' + origRule.preset});

				if (origRule.action !== draftRule.action || origRule.target_node_id !== draftRule.target_node_id || origRule.target_node_uid !== draftRule.target_node_uid) {
					changed.push({scope: 'ipv4.target', label: 'IPv4 落地', before: origRule.target_node_id || origRule.action, after: draftRule.target_node_id || draftRule.action});
				} else {
					unchanged.push({scope: 'ipv4.target', label: 'IPv4 落地保持不变'});
				}

				if (origRule.front4Mode !== draftRule.front4Mode || origRule.dialer_node_id !== draftRule.dialer_node_id) {
					changed.push({scope: 'ipv4.front', label: 'IPv4 前置', before: origRule.front4Mode + ':' + (origRule.dialer_node_id || ''), after: draftRule.front4Mode + ':' + (draftRule.dialer_node_id || '')});
				} else {
					unchanged.push({scope: 'ipv4.front', label: 'IPv4 前置保持不变（' + draftRule.front4Mode + (draftRule.dialer_node_id ? (':' + draftRule.dialer_node_id) : '') + '）'});
				}

				if (origRule.ipv6_mode !== draftRule.ipv6_mode || origRule.ipv6_node_id !== draftRule.ipv6_node_id || origRule.ipv6_node_uid !== draftRule.ipv6_node_uid) {
					changed.push({scope: 'ipv6.target', label: 'IPv6 分支', before: origRule.ipv6_mode + ':' + (origRule.ipv6_node_id || ''), after: draftRule.ipv6_mode + ':' + (draftRule.ipv6_node_id || '')});
				} else {
					unchanged.push({scope: 'ipv6.target', label: 'IPv6 分支保持不变（' + draftRule.ipv6_mode + (draftRule.ipv6_node_id ? (':' + draftRule.ipv6_node_id) : '') + '）'});
				}

				if (origRule.front6Mode !== draftRule.front6Mode || origRule.ipv6_dialer_node_id !== draftRule.ipv6_dialer_node_id) {
					changed.push({scope: 'ipv6.front', label: 'IPv6 前置', before: origRule.front6Mode + ':' + (origRule.ipv6_dialer_node_id || ''), after: draftRule.front6Mode + ':' + (draftRule.ipv6_dialer_node_id || '')});
				} else {
					unchanged.push({scope: 'ipv6.front', label: 'IPv6 前置保持不变'});
				}
			}
			/* Always explicitly confirm system, fallback, and global IPv6 stay untouched by rule editing */
			unchanged.push({scope: 'system', label: '系统代理保持不变'});
			unchanged.push({scope: 'fallback', label: '未命中兜底保持不变'});
			unchanged.push({scope: 'global6', label: '全局 IPv6 设置保持不变'});
			return {changed: changed, unchanged: unchanged};
		}

		function previewEditor(previewOpts) {
			previewOpts = isObj(previewOpts) ? previewOpts : {};
			if (!state.editor.open || !state.editor.draftRule) {
				return {open: false, ok: false, canStage: false, writes: 0};
			}
			var r = state.editor.draftRule;
			var presetMeta = getPresetMeta(r.preset);
			var chainOpts = {
				edition: state.edition,
				anytlsUdp: state.anytlsUdp,
				refsApi: state.refsApi,
				routesApi: state.routesApi,
				nodeV4Only: state.nodeV4Only,
				dnsRecords: state.dnsRecords,
				cache: state.cache,
				wan6Pending: isWan6Pending()
			};

			/* IPv4 Column Chain & Validation */
			var ipv4Chain = null;
			var ipv4Errors = [];
			var ipv4Warnings = [];
			if (r.action === 'proxy') {
				ipv4Chain = resolveFrontChain(
					state.nodes,
					{id: r.target_node_id, uid: r.target_node_uid, identity: r.target_node_identity},
					{mode: r.front4Mode, id: r.dialer_node_id, uid: r.dialer_node_uid, identity: r.dialer_node_identity},
					extendObj({}, chainOpts, {family: 'ipv4'})
				);
				ipv4Errors = ipv4Chain.errors.slice();
				ipv4Warnings = Array.isArray(ipv4Chain.warnings) ? ipv4Chain.warnings.slice() : [];
			}

			/* IPv6 Column Chain & Validation */
			var ipv6Chain = null;
			var ipv6Errors = [];
			var ipv6Warnings = [];
			var g6ModeEd = isObj(state.global6) ? lower(state.global6.mode || 'follow') : 'follow';
			if (r.ipv6_mode === 'node') {
				ipv6Chain = resolveFrontChain(
					state.nodes,
					{id: r.ipv6_node_id, uid: r.ipv6_node_uid, identity: r.ipv6_node_identity},
					{mode: r.front6Mode, id: r.ipv6_dialer_node_id, uid: r.ipv6_dialer_node_uid, identity: r.ipv6_dialer_node_identity},
					extendObj({}, chainOpts, {family: 'ipv6'})
				);
				ipv6Errors = ipv6Chain.errors.slice();
				ipv6Warnings = Array.isArray(ipv6Chain.warnings) ? ipv6Chain.warnings.slice() : [];
			} else if (state.entry6 && r.ipv6_mode === 'inherit' && !(state.policy6 === 'override' && g6ModeEd !== 'follow') && r.action === 'proxy' && ipv4Chain && ipv4Chain.landingNode) {
				var edNodeIdx = indexNodes(state.nodes);
				var v4LandObj = (ipv4Chain.landingNode.locator !== null && ipv4Chain.landingNode.locator !== undefined)
					? edNodeIdx.byLoc[String(ipv4Chain.landingNode.locator)]
					: (ipv4Chain.landingNode.uid ? edNodeIdx.byUid[ipv4Chain.landingNode.uid] : null);
				var v4LandL3 = v4LandObj ? (v4LandObj.l3Meta || extractL3Meta(v4LandObj.type, v4LandObj, state.refsApi)) : null;
				if (v4LandL3 && v4LandL3.isL3 && v4LandL3.v6Ready === false) {
					ipv6Errors.push({
						code: 'L3_NO_V6_LOCAL_ADDR',
						family: 'ipv6',
						nodeUid: v4LandObj.uid || null,
						nodeLocator: v4LandObj.locator !== undefined ? v4LandObj.locator : null,
						nodeName: v4LandObj.name || '',
						hopRole: 'landing',
						remediationAction: 'set_ipv6_reject',
						message: '规则 D4 阻断：IPv6 分支继承了仅配置 IPv4 的 L3 隧道节点「' + v4LandObj.name + '」，无法承载 IPv6 流量；请补充 IPv6 本地地址或一键将 IPv6 分支设为拒绝 (reject)。'
					});
				}
			} else if (state.entry6 && r.ipv6_mode === 'follow') {
				var edNodeIdxF = indexNodes(state.nodes);
				var edSysRef = resolveEffectiveSystemRef(state, edNodeIdxF);
				if (edSysRef.resolved && edSysRef.ref) {
					var edSysObj = (edSysRef.ref.locator !== null && edSysRef.ref.locator !== undefined && own(edNodeIdxF.byLoc, String(edSysRef.ref.locator)))
						? edNodeIdxF.byLoc[String(edSysRef.ref.locator)]
						: (edSysRef.ref.uid && own(edNodeIdxF.byUid, edSysRef.ref.uid) ? edNodeIdxF.byUid[edSysRef.ref.uid] : null);
					var edSysL3 = edSysObj ? (edSysObj.l3Meta || extractL3Meta(edSysObj.type, edSysObj, state.refsApi)) : null;
					if (edSysL3 && edSysL3.isL3 && edSysL3.v6Ready === false) {
						ipv6Errors.push({
							code: 'L3_NO_V6_LOCAL_ADDR',
							family: 'ipv6',
							nodeUid: edSysObj.uid || null,
							nodeLocator: edSysObj.locator !== undefined ? edSysObj.locator : null,
							nodeName: edSysObj.name || '',
							hopRole: 'landing',
							remediationAction: 'set_ipv6_reject',
							message: '规则 D4 阻断：IPv6 分支跟随系统主节点「' + edSysObj.name + '」，但该 L3 隧道节点仅配置 IPv4 地址；请补充 IPv6 本地地址或一键将 IPv6 分支设为拒绝 (reject)。'
						});
					}
				}
			}

			/* Compile candidate rules through #108 Fss4Routes (fail closed if absent!) */
			var candidateRules = buildCandidateRulesWithEditor();
			var compileRes = compileWithRoutes(state, {
				view: 'draft',
				rulesOverride: candidateRules
			});
			var quota = computeDualstackQuota(candidateRules, state.nodes, {
				entry6: state.entry6,
				wan6Pending: isWan6Pending(),
				compiledRuntimeTargets: compileRes.data ? compileRes.data.runtimeTargets : undefined
			});

			/* Trace effective path for both IPv4 & IPv6 using the same #108 table (with ACL-aware probe + loaded comparison!) */
			var probeDom = trim(previewOpts.probeDomain || state.editor.probeDomain || sampleDomainForRule(r) || '');
			var probeCtx = resolveShuntProbeContext(compileRes);
			var effCompile = probeCtx.compileResult;
			var dualTrace = null;
			if (effCompile.available && effCompile.table && probeDom) {
				dualTrace = traceDualstackDomain(extendObj({}, probeCtx.deviceBase, {domain: probeDom, address: null}), {compileResult: effCompile});
			}
			var loadedBase = compileLoadedBaseline(probeCtx.aclOverride);
			var loadedComparison = traceLoadedForDevice(loadedBase, probeCtx.deviceBase, probeDom);
			loadedComparison.tableId = loadedBase.table ? loadedBase.table.tableId : null;
			loadedComparison.changedFromLoaded = (loadedComparison.verified && dualTrace && dualTrace.ipv4 && dualTrace.ipv6 && loadedComparison.ipv4 && loadedComparison.ipv6)
				? (loadedComparison.ipv4.action !== dualTrace.ipv4.action || canonicalJson(loadedComparison.ipv4.path) !== canonicalJson(dualTrace.ipv4.path) ||
					loadedComparison.ipv6.action !== dualTrace.ipv6.action || canonicalJson(loadedComparison.ipv6.path) !== canonicalJson(dualTrace.ipv6.path))
				: null;

			/* #124 Minimal Runtime Change Plan */
			var draftStateForPlan = extendObj({}, state, {rules: candidateRules});
			var runtimePlan = buildRuntimeChangePlan(savedStateView(), draftStateForPlan, {
				wan6Pending: isWan6Pending(),
				secrets: state.secrets
			});

			/* Aggregate blocking errors pinned by family */
			var blockingErrors = [];
			var live = state.rules[findRuleIndex(r.id)];
			if (state.editor.isNew ? !!live : (!live || canonicalJson(live) !== canonicalJson(state.editor.originalRule))) {
				blockingErrors.push({code: 'RULE_DRAFT_CONFLICT', family: 'both', nodeUid: null,
					message: '规则已删除或变更，请重新选择规则后再编辑。'});
			}
			var i;
			if (!compileRes.available) {
				blockingErrors.push({
					code: 'DEPENDENCY_MISSING',
					family: 'both',
					nodeUid: null,
					message: '缺少 #108 Fss4Routes 判定引擎，已按安全失败阻断预览与提交。'
				});
			}
			for (i = 0; i < ipv4Errors.length; i++) blockingErrors.push(ipv4Errors[i]);
			for (i = 0; i < ipv6Errors.length; i++) blockingErrors.push(ipv6Errors[i]);
			for (i = 0; i < quota.issues.length; i++) {
				blockingErrors.push({
					code: quota.issues[i].code,
					family: 'both',
					nodeUid: null,
					message: quota.issues[i].code === 'ROW_LIMIT' ? '规则行数超出上限 16 条（不可静默截断）' : '已启用去重目标超出上限 8 个（不可静默截断）'
				});
			}
			if (compileRes.data && compileRes.data.tableId === null && Array.isArray(compileRes.data.issues)) {
				for (i = 0; i < compileRes.data.issues.length; i++) {
					var ci = compileRes.data.issues[i];
					var dup = false;
					for (var bi = 0; bi < blockingErrors.length; bi++) {
						if (blockingErrors[bi].code === ci.code) { dup = true; break; }
					}
					if (!dup && ['NO_NODE_A', 'ROW_LIMIT', 'TARGET_LIMIT', 'EMPTY_DIRECT_FALLBACK', 'DUPLICATE_RULE_ID', 'WEBRTC_TARGET_INVALID', 'L3_FRONT_DISALLOWED', 'FRONT_NO_UDP', 'L3_NO_V6_LOCAL_ADDR'].indexOf(ci.code) !== -1) {
						blockingErrors.push({code: ci.code, family: 'both', nodeUid: null, message: ci.code});
					}
				}
			}

			var diff = computeEditorDiff(state.editor.originalRule, r);
			var ipv6RejectNote = r.ipv6_mode === 'reject'
				? '拒绝 IPv6：对匹配域名过滤 AAAA 记录并保留 A 记录（纯 IP 目标不反推域名，仍由转发层拦截）。'
				: '';
			var ipv6DisabledNotice = !state.entry6
				? 'IPv6 透明代理当前未启用（ss_basic_proxy_ipv6=0）：已完整保留本规则 IPv6 分支与已配置配额，开启后自动恢复生效。'
				: '';

			return redactTree({
				open: true,
				isNew: state.editor.isNew,
				sourceEntry: state.editor.sourceEntry,
				sourceEntryLabel: ENTRY_SOURCE_LABELS[state.editor.sourceEntry] || '规则与出口',
				rule: deepClone(r),
				presetMeta: presetMeta,
				available: compileRes.available,
				canStage: blockingErrors.length === 0 && compileRes.available,
				evidence: compileRes.evidence,
				tableId: compileRes.table ? compileRes.table.tableId : null,
				probeDomain: probeDom,
				ipv4: {
					action: r.action,
					showTargetSelector: r.action === 'proxy',
					showFrontSelector: r.action === 'proxy',
					frontMode: r.front4Mode,
					chain: ipv4Chain,
					errors: ipv4Errors,
					warnings: ipv4Warnings,
					effectivePathDisplay: r.action === 'direct' ? '直连 (DIRECT)' : (r.action === 'reject' ? '屏蔽 (REJECT)' : (ipv4Chain ? ipv4Chain.pathDisplay : '未选择节点')),
					trace: dualTrace ? dualTrace.ipv4 : null
				},
				ipv6: {
					entry6Enabled: state.entry6,
					disabledNotice: ipv6DisabledNotice,
					mode: r.ipv6_mode,
					showTargetSelector: r.ipv6_mode === 'node',
					showFrontSelector: r.ipv6_mode === 'node',
					frontMode: r.front6Mode,
					rejectExplanation: ipv6RejectNote,
					chain: ipv6Chain,
					errors: ipv6Errors,
					warnings: ipv6Warnings,
					effectivePathDisplay: !state.entry6
						? ('IPv6 未启用（已保留配置：' + (r.ipv6_mode === 'node' ? (ipv6Chain ? ipv6Chain.pathDisplay : r.ipv6_node_id) : r.ipv6_mode) + '）')
						: (r.ipv6_mode === 'reject' ? '拒绝 IPv6（过滤 AAAA / 保留 A）'
							: (r.ipv6_mode === 'node' ? (ipv6Chain ? ipv6Chain.pathDisplay : '未选择 IPv6 节点')
								: (dualTrace && dualTrace.ipv6 ? (dualTrace.ipv6.action + ' [' + dualTrace.ipv6.source + '] ' + pathUidsToLabels(dualTrace.ipv6.path).join(' -> ')) : '继承 IPv4 / 全局策略'))),
					trace: dualTrace ? dualTrace.ipv6 : null
				},
				warnings: ipv4Warnings.concat(ipv6Warnings),
				quota: quota,
				diff: diff,
				loadedComparison: loadedComparison,
				runtimePlan: runtimePlan,
				blockingErrors: blockingErrors,
				writes: 0
			}, state.secrets);
		}

		function stageRuleToDraft() {
			var prev = previewEditor();
			if (!prev.open) return {ok: false, code: 'EDITOR_NOT_OPEN', writes: 0};
			if (!prev.canStage) {
				state.editor.lastError = prev.blockingErrors[0] || {code: 'PREVIEW_BLOCKED', message: '存在阻断项，禁止加入草稿'};
				state.lastNotice = '规则校验未通过，禁止加入草稿：' + state.editor.lastError.code;
				return {
					ok: false,
					code: state.editor.lastError.code,
					errors: prev.blockingErrors,
					preview: prev,
					writes: 0
				};
			}
			var r = deepClone(state.editor.draftRule);
			var idx = findRuleIndex(r.id);
			if (idx !== -1) {
				state.rules[idx] = r;
			} else {
				state.rules.push(r);
				state.ruleSeq += 1;
			}
			state.editor.originalRule = deepClone(r);
			state.editor.isNew = false;
			state.editor.lastError = null;
			state.lastNotice = '已将规则「' + getPresetMeta(r.preset).label + '」加入草稿（零 DBus 写入）。';
			syncDraftSessionFields();
			return redactTree({
				ok: true,
				rule: deepClone(r),
				diff: prev.diff,
				runtimePlan: prev.runtimePlan,
				quota: prev.quota,
				writes: 0
			}, state.secrets);
		}

		function cancelRuleEditor() {
			state.stats.cancels += 1;
			var restored = null;
			if (state.editor.open && !state.editor.isNew && state.editor.originalRule) {
				var idx = findRuleIndex(state.editor.originalRule.id);
				/* Local edits never mutate the list. Cancel must not roll back a peer. */
				if (idx !== -1) restored = deepClone(state.rules[idx]);
			}
			state.editor = {
				open: false,
				isNew: false,
				sourceEntry: 'rules',
				ruleId: null,
				originalRule: null,
				draftRule: null,
				probeDomain: '',
				lastError: null
			};
			state.lastNotice = '已取消规则编辑，原有双栈配置、前置与无关草稿已完整恢复（零写入）。';
			return redactTree({
				ok: true,
				cancelled: true,
				restoredRule: restored,
				rules: deepClone(state.rules),
				unrelatedDrafts: deepClone(state.unrelatedDrafts),
				writes: 0
			}, state.secrets);
		}

		/* =====================================================================
		 * Global IPv6 Panel Operations (#dual)
		 * ===================================================================== */
		function updateGlobalIpv6(patch) {
			patch = isObj(patch) ? patch : {};
			var nodeIdx = indexNodes(state.nodes);
			if (patch.enabled !== undefined || patch.entry6 !== undefined) {
				var nextEn = patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(patch.entry6);
				state.entry6 = nextEn;
				/* Turning IPv6 OFF preserves ALL per-rule IPv6 branches & global6 settings untouched! */
			}
			if (patch.outbound !== undefined || patch.mode !== undefined) {
				var nextOut = lower(trim(patch.outbound !== undefined ? patch.outbound : patch.mode));
				if (GLOBAL_IPV6_OUTBOUNDS.indexOf(nextOut) !== -1) {
					state.global6.mode = nextOut;
				}
			}
			if (patch.nodeId !== undefined || patch.locator !== undefined || patch.targetUid !== undefined || patch.uid !== undefined || patch.identity !== undefined) {
				var nId = patch.nodeId !== undefined ? patch.nodeId : (patch.locator !== undefined ? patch.locator : '');
				var nUid = patch.targetUid !== undefined ? patch.targetUid : (patch.uid !== undefined ? patch.uid : '');
				var nIdent = patch.identity !== undefined ? patch.identity : '';
				var r = resolveNodeStrict(nId, nUid, nIdent, nodeIdx);
				if (r.resolved && r.node) {
					state.global6.locator = r.node.locator;
					state.global6.targetUid = r.node.uid;
					state.global6.uid = r.node.uid;
					state.global6.identity = r.node.identity;
				} else {
					state.global6.locator = /^[0-9]+$/.test(String(nId || '')) ? Number(nId) : null;
					state.global6.targetUid = nUid || null;
					state.global6.uid = nUid || null;
					state.global6.identity = nIdent || '';
				}
			}
			if (patch.priority !== undefined || patch.policy6 !== undefined) {
				var nextPol = lower(trim(patch.priority !== undefined ? patch.priority : patch.policy6));
				if (GLOBAL_IPV6_PRIORITIES.indexOf(nextPol) !== -1) {
					state.policy6 = nextPol;
				}
			}
			syncDraftSessionFields();
			return getViewModel('dual');
		}

		function cancelGlobalIpv6Draft() {
			state.stats.cancels += 1;
			state.entry6 = state.savedEntry6;
			state.global6 = deepClone(state.savedGlobal6);
			state.policy6 = state.savedPolicy6;
			syncDraftSessionFields();
			state.lastNotice = '已撤销全局 IPv6 草稿，所有分流规则 IPv6 分支与无关草稿保持不变（零写入）。';
			return redactTree({
				ok: true,
				cancelled: true,
				entry6: state.entry6,
				global6: deepClone(state.global6),
				policy6: state.policy6,
				writes: 0
			}, state.secrets);
		}

		/* =====================================================================
		 * Unified Last-Rule Protection (4 Paths -> 1 Guard -> 3 Explicit Choices)
		 * ===================================================================== */
		function applyProtectedMutation(trigger, candidateRules, extraCtx) {
			var ctx = extendObj({}, isObj(extraCtx) ? extraCtx : {}, {trigger: trigger});
			var compilePreview = compileWithRoutes(state, {view: 'draft', rulesOverride: candidateRules});
			ctx.compileData = compilePreview.data;
			var guard = evaluateLastRuleProtection(candidateRules, state.fallback, state, ctx);

			if (guard.triggered) {
				state.stats.protectionTriggers += 1;
				state.pendingProtection = extendObj({}, guard, {
					candidateRules: deepClone(candidateRules),
					candidateCustomPresets: ctx.customPresetsOverride ? deepClone(ctx.customPresetsOverride) : null,
					preservedRules: deepClone(state.rules),
					preservedFallback: deepClone(state.fallback),
					preservedMode: state.mode,
					triggerMeta: deepClone(ctx.meta || {})
				});
				state.lastNotice = guard.message;
				return redactTree({
					ok: false,
					protected: true,
					code: guard.code,
					trigger: trigger,
					protection: deepClone(state.pendingProtection),
					fallbackPreserved: deepClone(state.fallback),
					canConfirm: false,
					writes: 0
				}, state.secrets);
			}

			/* Safe to apply directly to draft */
			state.rules = deepClone(candidateRules);
			if (ctx.customPresetsOverride) state.customPresets = deepClone(ctx.customPresetsOverride);
			state.pendingProtection = null;
			syncDraftSessionFields();
			return redactTree({
				ok: true,
				protected: false,
				rules: deepClone(state.rules),
				compile: compilePreview,
				writes: 0
			}, state.secrets);
		}

		/* Path 1: Delete rule (triggers protection on deleting last rule) */
		function deleteRule(ruleId) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var remaining = state.rules.slice(0, idx).concat(state.rules.slice(idx + 1));
			return applyProtectedMutation('delete_last_rule', remaining, {meta: {ruleId: String(ruleId)}});
		}

		/* Path 2: Disable last enabled rule (leaving only disabled rows) */
		function toggleRuleEnabled(ruleId, enabled) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var nextEn = enabled === undefined ? !state.rules[idx].enabled : normalizeEnabled(enabled);
			var candidate = deepClone(state.rules);
			candidate[idx].enabled = nextEn;
			if (!nextEn) {
				return applyProtectedMutation('disable_last_enabled', candidate, {meta: {ruleId: String(ruleId)}});
			}
			state.rules = candidate;
			if (state.pendingProtection) state.pendingProtection = null;
			syncDraftSessionFields();
			return redactTree({ok: true, protected: false, rule: deepClone(state.rules[idx]), writes: 0}, state.secrets);
		}

		/* Path 3: Custom-preset cascade delete leaving 0 active rules */
		function cascadeDeleteCustomPreset(presetId) {
			var pid = trim(presetId || '');
			if (!pid) return {ok: false, code: 'PRESET_NOT_FOUND', writes: 0};
			var nextPresets = state.customPresets.filter(function(p) { return String(p.id) !== pid; });
			var nextRules = state.rules.filter(function(r) { return String(r.preset || '') !== pid; });
			return applyProtectedMutation('custom_preset_cascade_delete', nextRules, {
				customPresetsOverride: nextPresets,
				meta: {presetId: pid}
			});
		}

		/* Path 4: Subscription/ref invalidation or compile active count = 0 */
		function applySubscriptionOrRefInvalidation(spec) {
			spec = isObj(spec) ? spec : {};
			var removedUids = Array.isArray(spec.removedNodeUids) ? spec.removedNodeUids : [];
			var removedLocs = Array.isArray(spec.removedNodeLocators) ? spec.removedNodeLocators.map(Number) : [];
			var removedPresets = Array.isArray(spec.removedPresetIds) ? spec.removedPresetIds : [];
			var prevNodes = deepClone(state.nodes);

			/* Simulate incoming node removal / preset removal */
			var nextNodes = state.nodes.filter(function(n) {
				if (removedUids.indexOf(n.uid) !== -1) return false;
				if (n.locator !== null && removedLocs.indexOf(Number(n.locator)) !== -1) return false;
				return true;
			});
			var nextRules = deepClone(state.rules);
			if (removedPresets.length > 0) {
				for (var i = 0; i < nextRules.length; i++) {
					if (removedPresets.indexOf(nextRules[i].preset) !== -1) {
						nextRules[i].preset = '';
						nextRules[i].domains = [];
						nextRules[i].ips = [];
					}
				}
			}

			var tempState = extendObj({}, state, {nodes: nextNodes, rules: nextRules});
			var compilePreview = compileWithRoutes(tempState, {view: 'draft'});
			var guard = evaluateLastRuleProtection(nextRules, state.fallback, tempState, {
				trigger: 'subscription_or_ref_invalidation',
				compileData: compilePreview.data
			});

			if (guard.triggered) {
				state.stats.protectionTriggers += 1;
				state.pendingProtection = extendObj({}, guard, {
					candidateRules: deepClone(nextRules),
					candidateNodes: deepClone(nextNodes),
					preservedNodes: prevNodes,
					preservedRules: deepClone(state.rules),
					preservedFallback: deepClone(state.fallback),
					preservedMode: state.mode,
					triggerMeta: {removedNodeUids: removedUids, removedNodeLocators: removedLocs, removedPresetIds: removedPresets}
				});
				state.lastNotice = guard.message;
				return redactTree({
					ok: false,
					protected: true,
					code: guard.code,
					trigger: 'subscription_or_ref_invalidation',
					protection: deepClone(state.pendingProtection),
					fallbackPreserved: deepClone(state.fallback),
					canConfirm: false,
					writes: 0
				}, state.secrets);
			}

			state.nodes = nextNodes;
			state.rules = nextRules;
			syncDraftSessionFields();
			return redactTree({ok: true, protected: false, compile: compilePreview, writes: 0}, state.secrets);
		}

		function resolveLastRuleProtection(choice) {
			choice = isObj(choice) ? choice : {};
			if (!state.pendingProtection || !state.pendingProtection.active) {
				return {ok: false, code: 'NO_PENDING_PROTECTION', writes: 0};
			}
			var act = lower(trim(choice.action || ''));
			var pend = state.pendingProtection;

			/* Choice 1: Keep rule & preserve original fallback */
			if (act === 'keep_rule') {
				state.rules = deepClone(pend.preservedRules);
				state.fallback = deepClone(pend.preservedFallback);
				state.mode = pend.preservedMode;
				if (pend.preservedNodes) state.nodes = deepClone(pend.preservedNodes);
				state.pendingProtection = null;
				state.lastNotice = '已选择保留原有有效规则，直连兜底保持不变（零写入）。';
				return redactTree({
					ok: true,
					resolved: true,
					action: 'keep_rule',
					fallback: deepClone(state.fallback),
					mode: state.mode,
					rules: deepClone(state.rules),
					writes: 0
				}, state.secrets);
			}

			/* Choice 2: Explicitly switch fallback to a validated compatible proxy node (NEVER auto-picks nodes[0]!) */
			if (act === 'switch_fallback_proxy') {
				var nodesPool = pend.candidateNodes ? pend.candidateNodes : state.nodes;
				var nIdx = indexNodes(nodesPool);
				var res = resolveNodeStrict(
					choice.targetNodeId !== undefined ? choice.targetNodeId : choice.locator,
					choice.targetUid || choice.uid,
					choice.targetIdentity || choice.identity,
					nIdx
				);
				if (!res.resolved || !res.node) {
					var errMsgEmpty = '必须明确选择一个有效的兼容代理节点作为新兜底，不可留空或自动绑定首个节点。';
					state.lastNotice = errMsgEmpty;
					return redactTree({
						ok: false,
						resolved: false,
						code: res.code || 'TARGET_SELECTION_REQUIRED',
						message: errMsgEmpty,
						writes: 0
					}, state.secrets);
				}
				var cap = nodeCapability(res.node, state.edition, state.anytlsUdp, state.refsApi);
				if (!cap.shunt) {
					var errMsgCap = '所选节点不支持作为分流兜底代理。';
					state.lastNotice = errMsgCap;
					return redactTree({
						ok: false,
						resolved: false,
						code: 'CAPABILITY_LOSS',
						message: errMsgCap,
						writes: 0
					}, state.secrets);
				}
				state.rules = deepClone(pend.candidateRules);
				if (pend.candidateCustomPresets) state.customPresets = deepClone(pend.candidateCustomPresets);
				if (pend.candidateNodes) state.nodes = deepClone(pend.candidateNodes);
				state.fallback = {
					binding: 'fixed',
					uid: res.node.uid,
					targetUid: res.node.uid,
					locator: res.node.locator,
					identity: res.node.identity
				};
				state.pendingProtection = null;
				state.lastNotice = '已明确将未命中兜底切换为代理节点「' + res.node.name + '」并更新草稿（零写入）。';
				syncDraftSessionFields();
				return redactTree({
					ok: true,
					resolved: true,
					action: 'switch_fallback_proxy',
					fallback: deepClone(state.fallback),
					mode: state.mode,
					rules: deepClone(state.rules),
					writes: 0
				}, state.secrets);
			}

			/* Choice 3: Return to single-node mode (preserves dormant fallback value!) */
			if (act === 'return_single_node') {
				var targetSingle = trim(String(choice.singleMode || state.originalSingleMode || '2'));
				if (SINGLE_MODES.indexOf(targetSingle) === -1) {
					state.lastNotice = '无效的单节点模式选择：' + targetSingle;
					return redactTree({ok: false, resolved: false, code: 'INVALID_SINGLE_MODE', writes: 0}, state.secrets);
				}
				state.rules = deepClone(pend.candidateRules);
				if (pend.candidateCustomPresets) state.customPresets = deepClone(pend.candidateCustomPresets);
				if (pend.candidateNodes) state.nodes = deepClone(pend.candidateNodes);
				state.mode = targetSingle;
				state.pendingProtection = null;
				state.lastNotice = '已明确切换回单节点模式（' + (SINGLE_MODE_LABELS[targetSingle] || targetSingle) + '），原兜底值已保留（零写入）。';
				syncDraftSessionFields();
				return redactTree({
					ok: true,
					resolved: true,
					action: 'return_single_node',
					mode: state.mode,
					fallback: deepClone(state.fallback),
					rules: deepClone(state.rules),
					writes: 0
				}, state.secrets);
			}

			/* Choice 4 (ONLY for non-DIRECT fallback guard): explicitly confirm empty shunt rules */
			if (act === 'confirm_empty_shunt_with_fallback' && !pend.directFallbackLostPrerequisite) {
				state.rules = deepClone(pend.candidateRules);
				if (pend.candidateCustomPresets) state.customPresets = deepClone(pend.candidateCustomPresets);
				if (pend.candidateNodes) state.nodes = deepClone(pend.candidateNodes);
				state.pendingProtection = null;
				state.lastNotice = '已确认移除最后一条有效规则，全部进入分流的流量将使用当前代理兜底（零写入）。';
				syncDraftSessionFields();
				return redactTree({
					ok: true,
					resolved: true,
					action: 'confirm_empty_shunt_with_fallback',
					fallback: deepClone(state.fallback),
					mode: state.mode,
					rules: deepClone(state.rules),
					writes: 0
				}, state.secrets);
			}

			return {ok: false, resolved: false, code: 'INVALID_PROTECTION_CHOICE', writes: 0};
		}

		/* =====================================================================
		 * Precheck, Draft Diff & Confirm Guard
		 * ===================================================================== */
		function precheck(preOpts) {
			preOpts = isObj(preOpts) ? preOpts : {};
			var comp = compileRoutes(extendObj({view: 'draft'}, preOpts));
			var quota = computeDualstackQuota(state.rules, state.nodes, {
				entry6: state.entry6,
				wan6Pending: isWan6Pending(),
				compiledRuntimeTargets: comp.data ? comp.data.runtimeTargets : undefined
			});

			var blockingIssues = [];
			var seen = Object.create(null);
			function pushBlk(iss) {
				var k = iss.code + '|' + (iss.path || '');
				if (seen[k]) return;
				seen[k] = true;
				blockingIssues.push(iss);
			}
			var warnings = [];
			var seenWarn = Object.create(null);
			function pushWarn(w) {
				if (!w || !w.code) return;
				var wk = w.code + '|' + (w.path || '') + '|' + (w.nodeUid || '');
				if (seenWarn[wk]) return;
				seenWarn[wk] = true;
				warnings.push(w);
			}

			if (!comp.available) {
				pushBlk({code: 'DEPENDENCY_MISSING', path: 'routesApi', retry: 'repair', writes: 0});
			}
			if (state.pendingProtection && state.pendingProtection.active) {
				pushBlk({code: state.pendingProtection.code, path: 'protection', retry: 'repair', writes: 0});
			}
			for (var qi = 0; qi < quota.issues.length; qi++) {
				pushBlk({code: quota.issues[qi].code, path: quota.issues[qi].path, retry: 'repair', writes: 0});
			}

			/* Validate all enabled rule chains, D2/D3/D4 L3 rules, & NO_NODE_A */
			var nodeIdxPre = indexNodes(state.nodes);
			var effSysPre = resolveEffectiveSystemRef(state, nodeIdxPre);
			var g6ModePre = isObj(state.global6) ? lower(state.global6.mode || 'follow') : 'follow';
			var chainOpts = {
				edition: state.edition,
				anytlsUdp: state.anytlsUdp,
				refsApi: state.refsApi,
				routesApi: state.routesApi,
				nodeV4Only: state.nodeV4Only,
				dnsRecords: state.dnsRecords,
				cache: state.cache,
				wan6Pending: isWan6Pending()
			};
			for (var ri = 0; ri < state.rules.length; ri++) {
				var r = state.rules[ri];
				if (!r.enabled) continue;
				var c4 = null;
				if (r.action === 'proxy') {
					c4 = resolveFrontChain(state.nodes, {id: r.target_node_id, uid: r.target_node_uid, identity: r.target_node_identity}, {mode: r.front4Mode, id: r.dialer_node_id, uid: r.dialer_node_uid, identity: r.dialer_node_identity}, extendObj({}, chainOpts, {family: 'ipv4'}));
					for (var e4 = 0; e4 < c4.errors.length; e4++) {
						pushBlk({code: c4.errors[e4].code, path: 'rules.' + r.id + '.ipv4', ruleId: r.id, family: 'ipv4', nodeUid: c4.errors[e4].nodeUid, message: c4.errors[e4].message, retry: 'repair', writes: 0});
					}
					for (var w4 = 0; w4 < (c4.warnings || []).length; w4++) {
						pushWarn(extendObj({}, c4.warnings[w4], {path: 'rules.' + r.id + '.ipv4', ruleId: r.id}));
					}
				}
				if (r.ipv6_mode === 'node') {
					var c6 = resolveFrontChain(state.nodes, {id: r.ipv6_node_id, uid: r.ipv6_node_uid, identity: r.ipv6_node_identity}, {mode: r.front6Mode, id: r.ipv6_dialer_node_id, uid: r.ipv6_dialer_node_uid, identity: r.ipv6_dialer_node_identity}, extendObj({}, chainOpts, {family: 'ipv6'}));
					for (var e6 = 0; e6 < c6.errors.length; e6++) {
						pushBlk({code: c6.errors[e6].code, path: 'rules.' + r.id + '.ipv6', ruleId: r.id, family: 'ipv6', nodeUid: c6.errors[e6].nodeUid, remediationAction: c6.errors[e6].remediationAction || null, message: c6.errors[e6].message, retry: 'repair', writes: 0});
					}
					for (var w6 = 0; w6 < (c6.warnings || []).length; w6++) {
						pushWarn(extendObj({}, c6.warnings[w6], {path: 'rules.' + r.id + '.ipv6', ruleId: r.id}));
					}
				} else if (state.entry6 && r.ipv6_mode === 'inherit' && !(state.policy6 === 'override' && g6ModePre !== 'follow') && r.action === 'proxy' && c4 && c4.landingNode) {
					var land4Obj = (c4.landingNode.locator !== null && c4.landingNode.locator !== undefined)
						? nodeIdxPre.byLoc[String(c4.landingNode.locator)]
						: (c4.landingNode.uid ? nodeIdxPre.byUid[c4.landingNode.uid] : null);
					var land4L3 = land4Obj ? (land4Obj.l3Meta || extractL3Meta(land4Obj.type, land4Obj, state.refsApi)) : null;
					if (land4L3 && land4L3.isL3 && land4L3.v6Ready === false) {
						pushBlk({
							code: 'L3_NO_V6_LOCAL_ADDR',
							path: 'rules.' + r.id + '.ipv6',
							ruleId: r.id,
							family: 'ipv6',
							nodeUid: land4Obj.uid || null,
							remediationAction: 'set_ipv6_reject',
							message: '规则 D4 阻断：规则「' + r.id + '」的 IPv6 分支继承了仅配置 IPv4 的 L3 节点「' + land4Obj.name + '」，请补充 IPv6 本地地址或一键设为拒绝 (reject)。',
							retry: 'repair',
							writes: 0
						});
					}
				} else if (state.entry6 && r.ipv6_mode === 'follow' && effSysPre.resolved && effSysPre.ref) {
					var rSysObj = (effSysPre.ref.locator !== null && effSysPre.ref.locator !== undefined && own(nodeIdxPre.byLoc, String(effSysPre.ref.locator)))
						? nodeIdxPre.byLoc[String(effSysPre.ref.locator)]
						: (effSysPre.ref.uid && own(nodeIdxPre.byUid, effSysPre.ref.uid) ? nodeIdxPre.byUid[effSysPre.ref.uid] : null);
					var rSysL3 = rSysObj ? (rSysObj.l3Meta || extractL3Meta(rSysObj.type, rSysObj, state.refsApi)) : null;
					if (rSysL3 && rSysL3.isL3 && rSysL3.v6Ready === false) {
						pushBlk({
							code: 'L3_NO_V6_LOCAL_ADDR',
							path: 'rules.' + r.id + '.ipv6',
							ruleId: r.id,
							family: 'ipv6',
							nodeUid: rSysObj.uid || null,
							remediationAction: 'set_ipv6_reject',
							message: '规则 D4 阻断：规则「' + r.id + '」的 IPv6 分支跟随系统主节点「' + rSysObj.name + '」，但该 L3 节点仅配置 IPv4 地址；请补充 IPv6 本地地址或一键设为拒绝 (reject)。',
							retry: 'repair',
							writes: 0
						});
					}
				}
			}

			/* Validate systemRef & fallback (including IDENTITY_MISMATCH, dangling refs, and follow + fixed front!) */
			if (effSysPre.present && !effSysPre.resolved) {
				pushBlk({
					code: effSysPre.code || 'REFERENCE_DANGLING',
					path: 'systemRef',
					family: 'both',
					nodeUid: null,
					message: '系统主节点引用不可用（' + (effSysPre.code || 'REFERENCE_DANGLING') + '），禁止静默改绑同号节点。',
					retry: 'repair',
					writes: 0
				});
			}
			var fbPre = isObj(state.fallback) ? state.fallback : {binding: 'follow'};
			var fbBindPre = lower(fbPre.binding || fbPre.action || 'follow');
			var fbFrontPre = normalizeFrontState(fbPre.frontId || fbPre.dialer_node_id, fbPre.frontUid, fbPre.frontIdentity, fbPre.front);
			if (fbBindPre === 'fixed') {
				var fbChainPre = resolveFrontChain(
					state.nodes,
					{id: fbPre.locator !== undefined && fbPre.locator !== null ? fbPre.locator : fbPre.target, uid: fbPre.targetUid || fbPre.uid, identity: fbPre.targetIdentity || fbPre.identity},
					{mode: fbFrontPre.mode, id: fbFrontPre.id, uid: fbFrontPre.uid, identity: fbFrontPre.identity},
					extendObj({}, chainOpts, {family: 'ipv4'})
				);
				for (var efb = 0; efb < fbChainPre.errors.length; efb++) {
					pushBlk({code: fbChainPre.errors[efb].code, path: 'fallback', family: 'both', nodeUid: fbChainPre.errors[efb].nodeUid, message: fbChainPre.errors[efb].message, retry: 'repair', writes: 0});
				}
				for (var wfb = 0; wfb < (fbChainPre.warnings || []).length; wfb++) {
					pushWarn(extendObj({}, fbChainPre.warnings[wfb], {path: 'fallback'}));
				}
				if (state.entry6 && g6ModePre === 'follow' && fbChainPre.landingNode) {
					var fbLandObj = (fbChainPre.landingNode.locator !== null && fbChainPre.landingNode.locator !== undefined)
						? nodeIdxPre.byLoc[String(fbChainPre.landingNode.locator)]
						: (fbChainPre.landingNode.uid ? nodeIdxPre.byUid[fbChainPre.landingNode.uid] : null);
					var fbLandL3 = fbLandObj ? (fbLandObj.l3Meta || extractL3Meta(fbLandObj.type, fbLandObj, state.refsApi)) : null;
					if (fbLandL3 && fbLandL3.isL3 && fbLandL3.v6Ready === false) {
						pushBlk({
							code: 'L3_NO_V6_LOCAL_ADDR',
							path: 'fallback.ipv6',
							family: 'ipv6',
							nodeUid: fbLandObj.uid || null,
							remediationAction: 'set_global6_reject',
							message: '规则 D4 阻断：未命中兜底节点「' + fbLandObj.name + '」仅配置 IPv4 L3 地址，在全局 IPv6 出口为跟随 (follow) 时无法承载 IPv6 流量；请补充 IPv6 本地地址或一键将全局 IPv6 出口设为拒绝 (reject)。',
							retry: 'repair',
							writes: 0
						});
					}
				}
			} else if (fbBindPre === 'follow') {
				if (!effSysPre.present) {
					pushBlk({
						code: 'REFERENCE_DANGLING',
						path: 'systemRef',
						family: 'both',
						nodeUid: null,
						message: '未命中兜底为跟随系统代理 (follow)，但当前未配置有效系统主节点。',
						retry: 'repair',
						writes: 0
					});
				} else if (effSysPre.resolved) {
					var fbFollowPre = resolveFrontChain(
						state.nodes,
						effSysPre.targetSpec,
						{mode: fbFrontPre.mode, id: fbFrontPre.id, uid: fbFrontPre.uid, identity: fbFrontPre.identity},
						extendObj({}, chainOpts, {family: 'ipv4'})
					);
					for (var effb = 0; effb < fbFollowPre.errors.length; effb++) {
						pushBlk({code: fbFollowPre.errors[effb].code, path: 'fallback', family: 'both', nodeUid: fbFollowPre.errors[effb].nodeUid, message: fbFollowPre.errors[effb].message, retry: 'repair', writes: 0});
					}
					for (var wff = 0; wff < (fbFollowPre.warnings || []).length; wff++) {
						pushWarn(extendObj({}, fbFollowPre.warnings[wff], {path: 'fallback'}));
					}
				}
			}

			/* Validate global6 explicit node or follow target when IPv6 enabled */
			if (state.entry6 && isObj(state.global6)) {
				var g6mPre = g6ModePre;
				if (g6mPre === 'node') {
					var g6c = resolveFrontChain(
						state.nodes,
						{id: state.global6.locator, uid: state.global6.targetUid || state.global6.uid, identity: state.global6.identity},
						{mode: 'inherit'},
						extendObj({}, chainOpts, {family: 'ipv6'})
					);
					for (var eg = 0; eg < g6c.errors.length; eg++) {
						var g6Rem = g6c.errors[eg].code === 'L3_NO_V6_LOCAL_ADDR' ? 'set_global6_reject' : (g6c.errors[eg].remediationAction || null);
						pushBlk({code: g6c.errors[eg].code, path: 'global6.node', family: 'ipv6', nodeUid: g6c.errors[eg].nodeUid, remediationAction: g6Rem, message: g6c.errors[eg].message, retry: 'repair', writes: 0});
					}
					for (var wg = 0; wg < (g6c.warnings || []).length; wg++) {
						pushWarn(extendObj({}, g6c.warnings[wg], {path: 'global6.node'}));
					}
				} else if (g6mPre === 'follow' && effSysPre.resolved && effSysPre.ref) {
					var sysNodeObj = (effSysPre.ref.locator !== null && effSysPre.ref.locator !== undefined && own(nodeIdxPre.byLoc, String(effSysPre.ref.locator)))
						? nodeIdxPre.byLoc[String(effSysPre.ref.locator)]
						: (effSysPre.ref.uid && own(nodeIdxPre.byUid, effSysPre.ref.uid) ? nodeIdxPre.byUid[effSysPre.ref.uid] : null);
					var sysL3 = sysNodeObj ? (sysNodeObj.l3Meta || extractL3Meta(sysNodeObj.type, sysNodeObj, state.refsApi)) : null;
					if (sysL3 && sysL3.isL3 && sysL3.v6Ready === false) {
						pushBlk({
							code: 'L3_NO_V6_LOCAL_ADDR',
							path: 'global6.follow',
							family: 'ipv6',
							nodeUid: sysNodeObj.uid || null,
							remediationAction: 'set_global6_reject',
							message: '规则 D4 阻断：全局 IPv6 出口跟随的系统主节点「' + sysNodeObj.name + '」仅配置 IPv4 隧道地址，请补充 IPv6 本地地址或一键将全局 IPv6 出口设为拒绝 (reject)。',
							retry: 'repair',
							writes: 0
						});
					}
				}
			}

			/* Check direct fallback prerequisite even if reached directly without delete/disable */
			var directGuard = evaluateLastRuleProtection(state.rules, state.fallback, state, {
				trigger: 'compile_zero_active',
				compileData: comp.data
			});
			if (directGuard.triggered && directGuard.code === 'EMPTY_DIRECT_FALLBACK') {
				pushBlk({code: 'EMPTY_DIRECT_FALLBACK', path: 'fallback', retry: 'repair', writes: 0});
			}

			if (comp.data && comp.data.tableId === null && Array.isArray(comp.data.issues)) {
				for (var ci = 0; ci < comp.data.issues.length; ci++) {
					pushBlk(comp.data.issues[ci]);
				}
			}

			var canApply = comp.available && blockingIssues.length === 0 && (!comp.data || comp.data.tableId !== null);
			return redactTree({
				ok: canApply,
				available: comp.available,
				canApply: canApply,
				canConfirm: canApply && !(state.pendingProtection && state.pendingProtection.active),
				keepOld: !canApply,
				evidence: comp.evidence,
				tableId: comp.table ? comp.table.tableId : null,
				order4: comp.data ? comp.data.order4.slice() : [],
				order6: comp.data ? comp.data.order6.slice() : [],
				dns4: comp.data ? comp.data.dns4.slice() : [],
				dns6: comp.data ? comp.data.dns6.slice() : [],
				quota: quota,
				blockingIssues: blockingIssues,
				warnings: warnings,
				pendingProtection: state.pendingProtection ? deepClone(state.pendingProtection) : null,
				writes: 0
			}, state.secrets);
		}

		function confirmDraft() {
			if (state.pendingProtection && state.pendingProtection.active) {
				return {
					ok: false,
					code: 'PROTECTION_DECISION_REQUIRED',
					protection: redactTree(deepClone(state.pendingProtection), state.secrets),
					writes: 0
				};
			}
			var pre = precheck();
			if (!pre.canConfirm) {
				return {
					ok: false,
					code: pre.blockingIssues[0] ? pre.blockingIssues[0].code : 'PRECHECK_BLOCKED',
					precheck: pre,
					writes: 0
				};
			}
			return redactTree({
				ok: true,
				draftOnly: true,
				canApply: true,
				diff: buildDraftDiff(),
				runtimePlan: getRuntimeChangePlan(),
				precheck: pre,
				writes: 0
			}, state.secrets);
		}

		function buildDraftDiff() {
			var changes = [];
			var savedRulesB64 = base64EncodeUtf8(JSON.stringify(state.savedRules.map(serializeRuleForDbus)));
			var nextRulesB64 = base64EncodeUtf8(JSON.stringify(state.rules.map(serializeRuleForDbus)));
			if (savedRulesB64 !== nextRulesB64) {
				changes.push({
					field: 'ss_basic_shunt_rules',
					beforeCount: state.savedRules.length,
					afterCount: state.rules.length,
					beforeDigest: sha256Hex(savedRulesB64).slice(0, 16),
					afterDigest: sha256Hex(nextRulesB64).slice(0, 16)
				});
			}
			var savedCustomSig = canonicalJson(state.savedCustomPresets);
			var nextCustomSig = canonicalJson(state.customPresets);
			if (savedCustomSig !== nextCustomSig) {
				changes.push({
					field: 'ss_basic_shunt_custom_presets',
					beforeCount: state.savedCustomPresets.length,
					afterCount: state.customPresets.length,
					beforeDigest: sha256Hex(savedCustomSig).slice(0, 16),
					afterDigest: sha256Hex(nextCustomSig).slice(0, 16)
				});
			}
			if (Boolean(state.savedEntry6) !== Boolean(state.entry6)) {
				changes.push({field: 'ss_basic_proxy_ipv6', before: state.savedEntry6 ? '1' : '0', after: state.entry6 ? '1' : '0'});
			}
			if (lower((state.savedGlobal6 && state.savedGlobal6.mode) || 'follow') !== lower((state.global6 && state.global6.mode) || 'follow')) {
				changes.push({field: 'ss_basic_proxy_ipv6_outbound', before: state.savedGlobal6.mode || 'follow', after: state.global6.mode || 'follow'});
			}
			var prevG6Ref = (state.savedGlobal6.locator !== null && state.savedGlobal6.locator !== undefined ? String(state.savedGlobal6.locator) : '') + '|' +
				String(state.savedGlobal6.targetUid || state.savedGlobal6.uid || '') + '|' +
				String(state.savedGlobal6.identity || '');
			var nextG6Ref = (state.global6.locator !== null && state.global6.locator !== undefined ? String(state.global6.locator) : '') + '|' +
				String(state.global6.targetUid || state.global6.uid || '') + '|' +
				String(state.global6.identity || '');
			if (prevG6Ref !== nextG6Ref) {
				changes.push({
					field: 'ss_basic_proxy_ipv6_node',
					before: String(state.savedGlobal6.locator !== null && state.savedGlobal6.locator !== undefined ? state.savedGlobal6.locator : (state.savedGlobal6.targetUid || state.savedGlobal6.uid || '')),
					after: String(state.global6.locator !== null && state.global6.locator !== undefined ? state.global6.locator : (state.global6.targetUid || state.global6.uid || '')),
					beforeUid: state.savedGlobal6.targetUid || state.savedGlobal6.uid || null,
					afterUid: state.global6.targetUid || state.global6.uid || null
				});
			}
			if (state.savedPolicy6 !== state.policy6) {
				changes.push({field: 'ss_basic_proxy_ipv6_priority', before: state.savedPolicy6, after: state.policy6});
			}
			if (Boolean(state.savedNodeV4Only) !== Boolean(state.nodeV4Only)) {
				changes.push({field: 'ss_basic_node_ipv4_only', before: state.savedNodeV4Only ? '1' : '0', after: state.nodeV4Only ? '1' : '0'});
			}
			if (state.savedMode !== state.mode) {
				changes.push({field: 'ss_basic_mode', before: state.savedMode, after: state.mode});
			}
			if (canonicalJson(state.savedFallback) !== canonicalJson(state.fallback)) {
				changes.push({field: 'ss_basic_shunt_default_node', before: state.savedFallback.binding, after: state.fallback.binding});
			}
			return redactTree({
				dirty: changes.length > 0,
				changeCount: changes.length,
				changes: changes,
				writes: 0
			}, state.secrets);
		}

		function getRuntimeChangePlan(planOpts) {
			var optsP = extendObj({wan6Pending: isWan6Pending(), secrets: state.secrets, shuntExec: state.shuntExecApi}, isObj(planOpts) ? planOpts : {});
			return buildRuntimeChangePlan(savedStateView(), state, optsP);
		}

		function presentExecReceipt(rawReceipt, execCtx) {
			var se = resolveShuntExecApi(state.shuntExecApi);
			if (!se || typeof se.normalizeReceipt !== 'function') return null;
			var ctxIn = isObj(execCtx) ? deepClone(execCtx) : {};
			var norm = se.normalizeReceipt(rawReceipt, ctxIn, {secrets: state.secrets});
			state.lastExecReceipt = redactTree(norm, state.secrets);
			return deepClone(state.lastExecReceipt);
		}

		function updateNodeTransportParams(nodeIdOrUid, patch) {
			patch = isObj(patch) ? patch : {};
			var key = String(nodeIdOrUid || '');
			for (var i = 0; i < state.nodes.length; i++) {
				var n = state.nodes[i];
				if (n.uid === key || (n.locator !== null && String(n.locator) === key)) {
					var merged = extendObj({}, n, patch);
					delete merged.obfsParamSig;
					state.nodes[i] = normalizeNode(merged, state.secrets);
					return redactTree(deepClone(state.nodes[i]), state.secrets);
				}
			}
			return null;
		}

		function discardAllDrafts() {
			cancelRuleEditor();
			state.rules = deepClone(state.savedRules);
			state.nodes = deepClone(state.savedNodes);
			state.customPresets = deepClone(state.savedCustomPresets);
			state.fallback = deepClone(state.savedFallback);
			state.global6 = deepClone(state.savedGlobal6);
			state.entry6 = state.savedEntry6;
			state.policy6 = state.savedPolicy6;
			state.resolver = state.savedResolver;
			state.nodeV4Only = state.savedNodeV4Only;
			state.mode = state.savedMode;
			state.pendingProtection = null;
			syncDraftSessionFields();
			return {ok: true, writes: 0};
		}

		function getViewModel(route) {
			var r = String(route || 'editor').replace(/^#/, '').split('?')[0];
			var pre = precheck();
			var plan = getRuntimeChangePlan();
			var rt6 = computeIpv6RuntimeMode(state);

			if (r === 'dual' || r === 'ipv6') {
				var matrix = getServicePathMatrix();
				var outb = lower((state.global6 && state.global6.mode) || 'follow');
				return redactTree({
					route: 'dual',
					pageId: ROUTE_PAGES.dual,
					mode: state.mode,
					isMode7: state.mode === '7',
					entry6: state.entry6,
					outbound: outb,
					outboundLabel: GLOBAL_IPV6_OUTBOUND_LABELS[outb] || outb,
					showNodeSelector: outb === 'node',
					showPrioritySelector: state.mode === '7' && outb !== 'follow',
					nodeLocator: state.global6.locator !== undefined ? state.global6.locator : null,
					nodeUid: state.global6.targetUid || state.global6.uid || null,
					nodeIdentity: state.global6.identity || '',
					priority: state.policy6,
					priorityLabel: GLOBAL_IPV6_PRIORITY_LABELS[state.policy6] || state.policy6,
					nodeV4Only: state.nodeV4Only,
					resolver: state.resolver,
					runtimeMode: rt6,
					disabledNotice: !state.entry6 ? 'IPv6 透明代理已关闭：所有分流规则的 IPv6 显式分支与已配置配额已完整保留，重新开启后立即恢复。' : '',
					availableNodes: listCompatibleNodes('shunt'),
					matrix: matrix,
					quota: pre.quota,
					runtimePlan: plan,
					shuntExecPreview: plan.shuntExecPlan || null,
					shuntExecReceipt: state.lastExecReceipt ? deepClone(state.lastExecReceipt) : null,
					precheck: pre,
					draftDiff: buildDraftDiff(),
					notice: state.lastNotice,
					writes: 0
				}, state.secrets);
			}

			/* Default: 'editor' (#rules unified dual-stack editor) */
			var editorPrev = state.editor.open ? previewEditor() : {open: false, canStage: false, writes: 0};
			return redactTree({
				route: 'editor',
				pageId: ROUTE_PAGES.editor,
				mode: state.mode,
				entry6: state.entry6,
				policy6: state.policy6,
				nodeV4Only: state.nodeV4Only,
				fallback: deepClone(state.fallback),
				rules: state.rules.map(function(rl, idx) {
					var meta = getPresetMeta(rl.preset);
					return {
						id: rl.id,
						order: idx + 1,
						enabled: rl.enabled,
						preset: rl.preset,
						label: meta.label,
						action: rl.action,
						target_node_id: rl.target_node_id,
						front4Mode: rl.front4Mode,
						dialer_node_id: rl.dialer_node_id,
						ipv6_mode: rl.ipv6_mode,
						ipv6_node_id: rl.ipv6_node_id,
						front6Mode: rl.front6Mode,
						ipv6_dialer_node_id: rl.ipv6_dialer_node_id
					};
				}),
				availablePresets: listAvailablePresets(),
				availableTargetNodes: listCompatibleNodes('shunt'),
				availableFrontNodes: listCompatibleNodes('front'),
				editor: editorPrev,
				pendingProtection: state.pendingProtection ? deepClone(state.pendingProtection) : null,
				quota: pre.quota,
				runtimePlan: plan,
				shuntExecPreview: plan.shuntExecPlan || null,
				shuntExecReceipt: state.lastExecReceipt ? deepClone(state.lastExecReceipt) : null,
				precheck: pre,
				draftDiff: buildDraftDiff(),
				notice: state.lastNotice,
				writes: 0
			}, state.secrets);
		}

		/* 1-click D4 remediation: switch IPv6 rule branch or global6 outbound blocked by L3_NO_V6_LOCAL_ADDR to 'reject' */
		function fixL3Ipv6BlockToReject(target) {
			target = isObj(target) ? target : {};
			var fixedPaths = [];
			if (target.ruleId) {
				var idx = findRuleIndex(target.ruleId);
				if (idx !== -1) {
					state.rules[idx].ipv6_mode = 'reject';
					fixedPaths.push('rules.' + state.rules[idx].id + '.ipv6');
				}
				if (state.editor && state.editor.open && state.editor.draftRule && state.editor.draftRule.id === target.ruleId) {
					setEditorIpv6({ipv6_mode: 'reject'});
				}
			} else if (target.scope === 'global6') {
				updateGlobalIpv6({outbound: 'reject'});
				fixedPaths.push('global6');
			} else {
				var preNow = precheck();
				var issues = preNow.blockingIssues || [];
				for (var ii = 0; ii < issues.length; ii++) {
					var iss = issues[ii];
					if (iss.code !== 'L3_NO_V6_LOCAL_ADDR') continue;
					if (iss.ruleId) {
						var rIdx = findRuleIndex(iss.ruleId);
						if (rIdx !== -1) {
							state.rules[rIdx].ipv6_mode = 'reject';
							fixedPaths.push('rules.' + state.rules[rIdx].id + '.ipv6');
						}
					} else if (iss.path && (iss.path.indexOf('global6') === 0 || iss.path === 'fallback.ipv6')) {
						updateGlobalIpv6({outbound: 'reject'});
						fixedPaths.push('global6');
					}
				}
			}
			if (fixedPaths.length > 0) {
				syncDraftSessionFields();
				state.lastNotice = '已将受 D4 阻断的 IPv6 路径切换为拒绝 (reject)：' + fixedPaths.join('、');
			}
			return {
				ok: fixedPaths.length > 0,
				fixedPaths: fixedPaths,
				precheck: precheck(),
				writes: 0
			};
		}

		return {
			getViewModel: getViewModel,
			openRuleEditor: openRuleEditor,
			updateEditorDraft: updateEditorDraft,
			setEditorIpv4: setEditorIpv4,
			setEditorIpv6: setEditorIpv6,
			previewEditor: previewEditor,
			stageRuleToDraft: stageRuleToDraft,
			cancelRuleEditor: cancelRuleEditor,
			closeRuleEditor: cancelRuleEditor,
			updateGlobalIpv6: updateGlobalIpv6,
			setGlobalIpv6Enabled: function(v) { return updateGlobalIpv6({enabled: Boolean(v)}); },
			setGlobalIpv6Outbound: function(m) { return updateGlobalIpv6({outbound: m}); },
			setGlobalIpv6Node: function(spec) { return updateGlobalIpv6(isObj(spec) ? spec : {nodeId: spec}); },
			setGlobalIpv6Priority: function(p) { return updateGlobalIpv6({priority: p}); },
			cancelGlobalIpv6Draft: cancelGlobalIpv6Draft,
			fixL3Ipv6BlockToReject: fixL3Ipv6BlockToReject,
			setNodeIpv4Only: function(v) { state.nodeV4Only = Boolean(v); syncDraftSessionFields(); return precheck(); },
			setResolver: function(res) { state.resolver = res === 'smart' ? 'smart' : 'china'; return precheck(); },
			setFallback: function(fb) { state.fallback = isObj(fb) ? deepClone(fb) : {binding: String(fb || 'follow')}; syncDraftSessionFields(); return precheck(); },
			setMode: function(m) { state.mode = String(m || '7'); syncDraftSessionFields(); return precheck(); },
			setHotReloadEnabled: function(v) { state.hotReloadEnabled = Boolean(v); return getRuntimeChangePlan(); },
			setRuntimeReuseProven: function(v) { state.runtimeReuseProven = Boolean(v); return getRuntimeChangePlan(); },
			setWan6Pending: function(v) { state.wan6Ready = !v; return precheck(); },
			updateNodeTransportParams: updateNodeTransportParams,
			deleteRule: deleteRule,
			toggleRuleEnabled: toggleRuleEnabled,
			cascadeDeleteCustomPreset: cascadeDeleteCustomPreset,
			applySubscriptionOrRefInvalidation: applySubscriptionOrRefInvalidation,
			resolveLastRuleProtection: resolveLastRuleProtection,
			precheck: precheck,
			confirmDraft: confirmDraft,
			buildRoutesSnapshot: function(o) { return buildRoutesSnapshot(state, o); },
			compileRoutes: compileRoutes,
			traceRoute: traceRoute,
			traceDualstackDomain: traceDualstackDomain,
			getServicePathMatrix: getServicePathMatrix,
			getRuntimeChangePlan: getRuntimeChangePlan,
			presentExecReceipt: presentExecReceipt,
			getLastExecReceipt: function() { return state.lastExecReceipt ? deepClone(state.lastExecReceipt) : null; },
			getDraftDiff: buildDraftDiff,
			getRuleDraft: function() {
				var delta = {};
				if (canonicalJson(state.rules) !== canonicalJson(state.savedRules)) delta.rules = deepClone(state.rules);
				if (canonicalJson(state.customPresets) !== canonicalJson(state.savedCustomPresets)) delta.customPresets = deepClone(state.customPresets);
				return delta;
			},
			acceptRuleDraft: acceptRuleDraft,
			getRules: function() { return redactTree(deepClone(state.rules), state.secrets); },
			getSavedRules: function() { return redactTree(deepClone(state.savedRules), state.secrets); },
			getNodes: function() { return redactTree(deepClone(state.nodes), state.secrets); },
			getGlobalIpv6: function() { return redactTree({enabled: state.entry6, outbound: state.global6.mode, node: deepClone(state.global6), priority: state.policy6}, state.secrets); },
			getFallback: function() { return redactTree(deepClone(state.fallback), state.secrets); },
			getMode: function() { return state.mode; },
			getPendingProtection: function() { return state.pendingProtection ? redactTree(deepClone(state.pendingProtection), state.secrets) : null; },
			getUnrelatedDrafts: function() { return redactTree(deepClone(state.unrelatedDrafts), state.secrets); },
			getSanitizedKv: function() { return deepClone(state.kv); },
			getStats: function() { return deepClone(state.stats); },
			discardAllDrafts: discardAllDrafts
		};
	}

	/* =========================================================================
	 * Pure DOM Renderer (createElement / textContent / addEventListener ONLY)
	 * ========================================================================= */
	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}
	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}
	function mkBtn(doc, label, cls, clickHandler, attrs) {
		var b = mkEl(doc, 'button', cls || 'fss4-ds-btn', label);
		b.type = 'button';
		if (isObj(attrs)) {
			Object.keys(attrs).forEach(function(k) {
				if (k === 'disabled') b.disabled = Boolean(attrs[k]);
				else b.setAttribute(k, String(attrs[k]));
			});
		}
		if (typeof clickHandler === 'function') b.addEventListener('click', clickHandler, false);
		return b;
	}

	function mountDualstack(container, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!doc || !container) throw new Error('mountDualstack requires container and document');
		var route = String(opts.route || 'editor').replace(/^#/, '').split('?')[0];
		if (ROUTES.indexOf(route) === -1) route = 'editor';
		var manager = opts.manager || createDualstackManager(opts.managerOptions || opts);
		var prefix = 'fss4-ds-' + (++mountSeq) + '-' + route + '-';
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onSyncAll = typeof opts.onSyncAll === 'function' ? opts.onSyncAll : null;

		function notifyChange() {
			if (onSyncAll) onSyncAll();
			else render();
		}

		function appendMissingOption(docRef, sel, curVal, markerLabel) {
			if (curVal === null || curVal === undefined || curVal === '') return false;
			var target = String(curVal);
			var opts = sel.childNodes || [];
			for (var i = 0; i < opts.length; i++) {
				if (opts[i] && String(opts[i].value) === target) return false;
			}
			var missOpt = mkEl(docRef, 'option', null, markerLabel);
			missOpt.value = target;
			missOpt.setAttribute('data-fss4-ds-dangling', '1');
			missOpt.selected = true;
			sel.appendChild(missOpt);
			return true;
		}

		function buildFrontSelect(docRef, idAttr, fieldAttr, frontMode, dialerId, landingNode, availableFrontNodes, onChangeFn) {
			var sel = mkEl(docRef, 'select', 'fss4-ds-select');
			sel.setAttribute('id', idAttr);
			sel.setAttribute('data-fss4-ds-field', fieldAttr);

			var inhHint = '节点当前：无前置';
			if (landingNode && landingNode.inheritedFrontNode) {
				inhHint = '继承节点前置：' + landingNode.inheritedFrontNode.name;
			}
			var optInh = mkEl(docRef, 'option', null, '继承节点设置（' + inhHint + '）');
			optInh.value = '';
			sel.appendChild(optInh);

			var optNone = mkEl(docRef, 'option', null, '显式禁用前置（NONE · 直连出站）');
			optNone.value = 'NONE';
			sel.appendChild(optNone);

			var curVal = frontMode === 'none' ? 'NONE' : (frontMode === 'fixed' ? String(dialerId || '') : '');
			var landingLoc = landingNode && landingNode.landingNode ? landingNode.landingNode.locator : null;
			for (var i = 0; i < availableFrontNodes.length; i++) {
				var fn = availableFrontNodes[i];
				if (!fn.compatible) continue;
				var val = fn.locator !== null ? String(fn.locator) : (fn.uid || '');
				var label = fn.name + (fn.locator !== null ? (' (#' + fn.locator + ')') : '') + (landingLoc !== null && fn.locator === landingLoc ? ' [同落地将成环]' : '');
				var opt = mkEl(docRef, 'option', null, label);
				opt.value = val;
				sel.appendChild(opt);
			}
			if (frontMode === 'fixed' && curVal) {
				appendMissingOption(docRef, sel, curVal, '原固定前置已失效或不兼容 (' + curVal + ')');
			}
			sel.value = curVal;
			sel.addEventListener('change', function() {
				var v = sel.value;
				if (v === '') onChangeFn({mode: 'inherit', id: ''});
				else if (v === 'NONE') onChangeFn({mode: 'none', id: 'NONE'});
				else onChangeFn({mode: 'fixed', id: v});
			}, false);
			return sel;
		}

		function renderProtectionPanel(wrap, prot) {
			var box = mkEl(doc, 'div', 'fss4-ds-protection');
			box.setAttribute('data-fss4-ds-section', 'last-rule-protection');
			box.setAttribute('data-fss4-protection-code', prot.code);
			box.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', '最后一条有效规则保护（' + prot.code + ' · 未确认前零写入）'));
			box.appendChild(mkEl(doc, 'div', 'fss4-ds-alert', prot.message));
			box.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
				'保留原兜底：' + upper((prot.fallbackPreserved && prot.fallbackPreserved.binding) || 'follow') +
				' · 静默转代理：否 · 触发路径：' + prot.trigger));

			var actRow = mkEl(doc, 'div', 'fss4-ds-actions');
			actRow.appendChild(mkBtn(doc, '1. 保留规则', 'fss4-ds-btn fss4-ds-btn-primary', function() {
				manager.resolveLastRuleProtection({action: 'keep_rule'});
				notifyChange();
			}, {'data-fss4-ds-action': 'protect-keep'}));

			if (prot.directFallbackLostPrerequisite) {
				var fbSel = mkEl(doc, 'select', 'fss4-ds-select');
				fbSel.setAttribute('id', prefix + 'protect-fb-node');
				fbSel.setAttribute('data-fss4-ds-field', 'protect_fallback_node');
				var optEmpty = mkEl(doc, 'option', null, '-- 选择新代理兜底节点 --');
				optEmpty.value = '';
				fbSel.appendChild(optEmpty);
				var nodes = prot.allowedFallbackNodes || [];
				for (var ni = 0; ni < nodes.length; ni++) {
					var n = nodes[ni];
					var o = mkEl(doc, 'option', null, n.name + (n.locator !== null ? (' (#' + n.locator + ')') : ''));
					o.value = n.locator !== null ? String(n.locator) : n.uid;
					fbSel.appendChild(o);
				}
				actRow.appendChild(fbSel);
				actRow.appendChild(mkBtn(doc, '2. 明确切换代理兜底', 'fss4-ds-btn', function() {
					manager.resolveLastRuleProtection({action: 'switch_fallback_proxy', targetNodeId: fbSel.value});
					notifyChange();
				}, {'data-fss4-ds-action': 'protect-switch-fallback'}));
			} else {
				actRow.appendChild(mkBtn(doc, '2. 确认清空有效规则', 'fss4-ds-btn', function() {
					manager.resolveLastRuleProtection({action: 'confirm_empty_shunt_with_fallback'});
					notifyChange();
				}, {'data-fss4-ds-action': 'protect-confirm-empty'}));
			}

			var singleSel = mkEl(doc, 'select', 'fss4-ds-select');
			singleSel.setAttribute('id', prefix + 'protect-single-mode');
			singleSel.setAttribute('data-fss4-ds-field', 'protect_single_mode');
			for (var si = 0; si < SINGLE_MODES.length; si++) {
				var sm = SINGLE_MODES[si];
				var so = mkEl(doc, 'option', null, SINGLE_MODE_LABELS[sm] || sm);
				so.value = sm;
				if (sm === '2') so.selected = true;
				singleSel.appendChild(so);
			}
			singleSel.value = '2';
			actRow.appendChild(singleSel);
			actRow.appendChild(mkBtn(doc, '3. 返回单节点模式', 'fss4-ds-btn', function() {
				manager.resolveLastRuleProtection({action: 'return_single_node', singleMode: singleSel.value});
				notifyChange();
			}, {'data-fss4-ds-action': 'protect-return-single'}));

			box.appendChild(actRow);
			wrap.appendChild(box);
		}

		function renderRuntimePlanBox(wrap, plan) {
			var box = mkEl(doc, 'div', 'fss4-ds-card');
			box.setAttribute('data-fss4-ds-section', 'runtime-plan');
			box.appendChild(mkEl(doc, 'div', 'fss4-ds-meta', '保存仅更新草稿。预览并确认应用后，按任务号查验加载结果。'));
			box.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', '#124 最小运行变更清单（热更新 vs 完整重启）'));
			var modeText = plan.reloadMode === 'full_restart' ? '需要完整重启插件 (full_restart)'
				: (plan.reloadMode === 'hot_reload' ? '可尝试热重载 (hot_reload)' : '无运行态对象变更 (none)');
			box.appendChild(mkEl(doc, 'div', plan.fullRestartRequired ? 'fss4-ds-warn' : 'fss4-ds-meta',
				'预计动作：' + modeText +
				' · DNS 联动重载：' + (plan.dnsReloadRequired ? '是' : '否') +
				' · 对象对账：运行 ' + plan.accounting.runningCount + ' = 更新(' + plan.updated.length + ') + 保留(' + plan.retained.length + ') + 移除(' + plan.removed.length + ')' +
				' · 新增(' + plan.added.length + ')'));
			if (plan.restartReasons && plan.restartReasons.length > 0) {
				for (var ri = 0; ri < plan.restartReasons.length; ri++) {
					box.appendChild(mkEl(doc, 'div', 'fss4-ds-alert',
						'重启原因 [' + plan.restartReasons[ri].code + ']：' + plan.restartReasons[ri].message));
				}
			}
			if (plan.preservedLoadedPaths && plan.preservedLoadedPaths.length > 0) {
				box.appendChild(mkEl(doc, 'div', 'fss4-ds-warn',
					'引用失效保护：已保留 ' + plan.preservedLoadedPaths.length + ' 条已加载路径（evidence=' + plan.preservedLoadedPaths[0].evidence + ', verified=' + String(plan.preservedLoadedPaths[0].verified) + '）'));
			}
			if (plan.shuntExecPlan && plan.shuntExecPlan.available) {
				var sep = plan.shuntExecPlan;
				box.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
					'联合提交四清单：新增(' + sep.added.length + ') · 复用(' + sep.reused.length + ') · 待回收(' + sep.toReclaim.length + ') · 受保护重启原因(' + sep.protectedRestartReasons.length + ') · 防火墙(' + sep.firewallMode + ')'));
			}
			wrap.appendChild(box);
		}

		function renderEditorView(wrap) {
			var vm = manager.getViewModel('editor');
			wrap.appendChild(mkEl(doc, 'h3', 'fss4-ds-title', '双栈规则编辑器与前置链路预览（#88 · #106/#108/#124）'));
			if (vm.notice) wrap.appendChild(mkEl(doc, 'div', 'fss4-ds-notice', vm.notice));

			/* Rule Selector Strip + Quick Protection Triggers */
			var bar = mkEl(doc, 'div', 'fss4-ds-bar');
			bar.setAttribute('data-fss4-ds-section', 'rule-picker');
			var pickSel = mkEl(doc, 'select', 'fss4-ds-select');
			pickSel.setAttribute('id', prefix + 'rule-pick');
			pickSel.setAttribute('data-fss4-ds-field', 'rule_pick');
			var optPlaceholder = mkEl(doc, 'option', null, '-- 选择已有规则进入双栈编辑 --');
			optPlaceholder.value = '';
			pickSel.appendChild(optPlaceholder);
			for (var i = 0; i < vm.rules.length; i++) {
				var rl = vm.rules[i];
				var o = mkEl(doc, 'option', null, '#' + rl.order + ' ' + rl.label + ' [' + (rl.enabled ? '启用' : '禁用') + ']');
				o.value = rl.id;
				if (vm.editor.open && vm.editor.rule && vm.editor.rule.id === rl.id) o.selected = true;
				pickSel.appendChild(o);
			}
			if (vm.editor.open && vm.editor.rule) pickSel.value = vm.editor.rule.id;
			pickSel.addEventListener('change', function() {
				if (pickSel.value) {
					manager.openRuleEditor(pickSel.value, {sourceEntry: 'rules'});
					notifyChange();
				}
			}, false);
			bar.appendChild(pickSel);
			bar.appendChild(mkBtn(doc, '新建双栈规则', 'fss4-ds-btn fss4-ds-btn-primary', function() {
				manager.openRuleEditor(null, {sourceEntry: 'rules'});
				notifyChange();
			}, {'data-fss4-ds-action': 'editor-new'}));
			bar.appendChild(mkBtn(doc, '前往全局 IPv6 (#dual)', 'fss4-ds-btn', function() {
				if (onNavigate) onNavigate('#dual', {});
			}, {'data-fss4-ds-action': 'goto-dual'}));
			wrap.appendChild(bar);

			/* Unified Last-Rule Protection Panel */
			if (vm.pendingProtection && vm.pendingProtection.active) {
				renderProtectionPanel(wrap, vm.pendingProtection);
			}

			/* Check if #87 (#fss4-shunt-rules-main) is co-hosted in the same #rules host to avoid a competing duplicate rule list */
			var cohostedWithShuntRules = false;
			if (container && container.parentNode) {
				var sibs = container.parentNode.childNodes || [];
				for (var sbi = 0; sbi < sibs.length; sbi++) {
					var sb = sibs[sbi];
					if (sb && typeof sb.getAttribute === 'function' && sb.getAttribute('id') === 'fss4-shunt-rules-main' &&
						sb.childNodes && sb.childNodes.length > 0) {
						cohostedWithShuntRules = true;
						break;
					}
				}
			}

			/* Quick Rule List Strip (rendered when standalone / without #87 co-hosted rule list) + Quota Summary */
			var quickList = mkEl(doc, 'div', 'fss4-ds-card');
			quickList.setAttribute('data-fss4-ds-section', 'rules-summary');
			quickList.setAttribute('data-fss4-ds-cohosted-87', cohostedWithShuntRules ? '1' : '0');
			quickList.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
				'配额：规则 ' + vm.quota.storedRows + ' / ' + vm.quota.maxStoredRows +
				' · 启用目标 ' + vm.quota.configuredTargets + ' / ' + vm.quota.maxEnabledTargets +
				' · 运行目标 ' + vm.quota.runtimeTargets +
				' · 兜底：' + upper((vm.fallback && vm.fallback.binding) || 'follow')));
			if (!cohostedWithShuntRules) {
				for (var qi = 0; qi < vm.rules.length; qi++) {
					(function(row) {
						var line = mkEl(doc, 'div', 'fss4-ds-rule-line');
						line.setAttribute('data-fss4-ds-rule-id', row.id);
						line.appendChild(mkEl(doc, 'span', 'fss4-ds-meta',
							'#' + row.order + ' ' + row.label + '（' + (row.enabled ? '启用' : '禁用') +
							' · IPv4:' + (row.target_node_id || row.action) + ' · IPv6:' + row.ipv6_mode + (row.ipv6_node_id ? (':' + row.ipv6_node_id) : '') + '）'));
						line.appendChild(mkBtn(doc, '双栈编辑', 'fss4-ds-btn', function() {
							manager.openRuleEditor(row.id, {sourceEntry: 'rules'});
							notifyChange();
						}, {'data-fss4-ds-action': 'open-rule-' + row.id}));
						line.appendChild(mkBtn(doc, row.enabled ? '禁用' : '启用', 'fss4-ds-btn', function() {
							manager.toggleRuleEnabled(row.id, !row.enabled);
							notifyChange();
						}, {'data-fss4-ds-action': 'toggle-rule-' + row.id}));
						line.appendChild(mkBtn(doc, '删除', 'fss4-ds-btn', function() {
							manager.deleteRule(row.id);
							notifyChange();
						}, {'data-fss4-ds-action': 'delete-rule-' + row.id}));
						quickList.appendChild(line);
					}(vm.rules[qi]));
				}
			}
			wrap.appendChild(quickList);

			/* Active Unified Two-Column Dual-Stack Rule Editor */
			if (vm.editor && vm.editor.open && vm.editor.rule) {
				var ed = vm.editor;
				var r = ed.rule;
				var edBox = mkEl(doc, 'div', 'fss4-ds-editor-shell');
				edBox.setAttribute('data-fss4-ds-section', 'dualstack-editor');
				edBox.setAttribute('data-fss4-ds-source-entry', ed.sourceEntry);

				if (ed.blockingErrors && ed.blockingErrors.length > 0) {
					var blkBox = mkEl(doc, 'div', 'fss4-ds-card');
					blkBox.setAttribute('data-fss4-ds-section', 'editor-blocking-errors');
					for (var bki = 0; bki < ed.blockingErrors.length; bki++) {
						var be = ed.blockingErrors[bki];
						blkBox.appendChild(mkEl(doc, 'div', 'fss4-ds-alert',
							'阻断项 [' + be.code + (be.family ? (' · ' + be.family) : '') + ']：' + (be.message || be.code)));
					}
					edBox.appendChild(blkBox);
				}

				var topBar = mkEl(doc, 'div', 'fss4-ds-editor-top');
				topBar.appendChild(mkEl(doc, 'span', 'fss4-ds-pill', '打开入口：' + ed.sourceEntryLabel));
				topBar.appendChild(mkEl(doc, 'span', 'fss4-ds-pill', '推荐动作：' + ed.presetMeta.policyBadge));

				var presetSel = mkEl(doc, 'select', 'fss4-ds-select');
				presetSel.setAttribute('id', prefix + 'ed-preset');
				presetSel.setAttribute('data-fss4-ds-field', 'editor_preset');
				if (!r.preset) {
					var inlineOpt = mkEl(doc, 'option', null, r.custom_b64 ? '[内联自定义规则 (custom_b64)]' : '[未指定合集 / 内联规则]');
					inlineOpt.value = '';
					inlineOpt.setAttribute('data-fss4-ds-inline-custom', '1');
					inlineOpt.selected = true;
					presetSel.appendChild(inlineOpt);
				}
				for (var pi = 0; pi < vm.availablePresets.length; pi++) {
					var po = vm.availablePresets[pi];
					var pOpt = mkEl(doc, 'option', null, (po.custom ? '[定制] ' : '') + po.label + ' [' + po.policyBadge + ']');
					pOpt.value = po.id;
					if (po.id === r.preset) pOpt.selected = true;
					presetSel.appendChild(pOpt);
				}
				if (r.preset) {
					appendMissingOption(doc, presetSel, r.preset, '原规则合集已失效 (' + r.preset + ')');
				}
				presetSel.value = r.preset;
				presetSel.addEventListener('change', function() {
					manager.updateEditorDraft({preset: presetSel.value});
					notifyChange();
				}, false);
				topBar.appendChild(presetSel);

				/* Remark input with targeted live update (NEVER destroys active input -> preserves focus/caret/IME!) */
				var remarkStatus = mkEl(doc, 'span', 'fss4-ds-muted', '备注：' + (r.remark || '（无）'));
				var remarkInp = mkEl(doc, 'input', 'fss4-ds-input');
				remarkInp.type = 'text';
				remarkInp.setAttribute('id', prefix + 'ed-remark');
				remarkInp.setAttribute('data-fss4-ds-field', 'editor_remark');
				remarkInp.setAttribute('placeholder', '规则备注（自动脱敏）');
				remarkInp.value = r.remark || '';
				remarkInp.addEventListener('input', function() {
					var nextPrev = manager.updateEditorDraft({remark: remarkInp.value});
					remarkStatus.textContent = '备注：' + ((nextPrev.rule && nextPrev.rule.remark) || '（无）');
				}, false);
				topBar.appendChild(remarkInp);
				topBar.appendChild(remarkStatus);
				edBox.appendChild(topBar);

				/* Two Side-by-Side Columns: IPv4 | IPv6 */
				var cols = mkEl(doc, 'div', 'fss4-ds-columns');

				/* Column 1: IPv4 */
				var col4 = mkEl(doc, 'div', 'fss4-ds-col fss4-ds-col-v4');
				col4.setAttribute('data-fss4-ds-col', 'ipv4');
				col4.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', 'IPv4 路径与前置'));

				var act4Sel = mkEl(doc, 'select', 'fss4-ds-select');
				act4Sel.setAttribute('id', prefix + 'ed-v4-action');
				act4Sel.setAttribute('data-fss4-ds-field', 'ipv4_action');
				var act4Opts = [['proxy', '指定节点 (proxy)'], ['direct', '直连 (DIRECT)'], ['reject', '拒绝 (REJECT)']];
				for (var a4 = 0; a4 < act4Opts.length; a4++) {
					var o4 = mkEl(doc, 'option', null, act4Opts[a4][1]);
					o4.value = act4Opts[a4][0];
					if (act4Opts[a4][0] === ed.ipv4.action) o4.selected = true;
					act4Sel.appendChild(o4);
				}
				act4Sel.value = ed.ipv4.action;
				act4Sel.addEventListener('change', function() {
					manager.setEditorIpv4({action: act4Sel.value});
					notifyChange();
				}, false);
				col4.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv4 动作'));
				col4.appendChild(act4Sel);

				if (ed.ipv4.showTargetSelector) {
					var tgt4Sel = mkEl(doc, 'select', 'fss4-ds-select');
					tgt4Sel.setAttribute('id', prefix + 'ed-v4-target');
					tgt4Sel.setAttribute('data-fss4-ds-field', 'ipv4_target');
					var t4Empty = mkEl(doc, 'option', null, '-- 请选择 IPv4 落地节点 --');
					t4Empty.value = '';
					tgt4Sel.appendChild(t4Empty);
					for (var n4 = 0; n4 < vm.availableTargetNodes.length; n4++) {
						var nd4 = vm.availableTargetNodes[n4];
						var opt4 = mkEl(doc, 'option', null, nd4.name + (nd4.locator !== null ? (' (#' + nd4.locator + ')') : '') + (!nd4.compatible ? ' [不支持分流]' : ''));
						opt4.value = nd4.locator !== null ? String(nd4.locator) : nd4.uid;
						tgt4Sel.appendChild(opt4);
					}
					var curT4Val = r.target_node_id || '';
					if (curT4Val && upper(curT4Val) !== 'DIRECT' && upper(curT4Val) !== 'REJECT') {
						appendMissingOption(doc, tgt4Sel, curT4Val, '原 IPv4 节点已失效 (' + curT4Val + ')');
					}
					tgt4Sel.value = curT4Val;
					tgt4Sel.addEventListener('change', function() {
						manager.setEditorIpv4({target_node_id: tgt4Sel.value});
						notifyChange();
					}, false);
					col4.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv4 落地节点'));
					col4.appendChild(tgt4Sel);

					col4.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv4 前置代理（三态：继承 / 禁用 NONE / 指定节点）'));
					col4.appendChild(buildFrontSelect(
						doc,
						prefix + 'ed-v4-front',
						'ipv4_front',
						ed.ipv4.frontMode,
						r.dialer_node_id,
						ed.ipv4.chain,
						vm.availableFrontNodes,
						function(fSpec) {
							manager.setEditorIpv4({front4Mode: fSpec.mode, dialer_node_id: fSpec.id});
							notifyChange();
						}
					));
				}

				col4.appendChild(mkEl(doc, 'div', 'fss4-ds-path-box',
					'IPv4 最终顺序：' + ed.ipv4.effectivePathDisplay +
					(ed.ipv4.chain ? ('（共 ' + ed.ipv4.chain.hopCount + '/' + MAX_CHAIN_HOPS + ' 跳）') : '')));
				for (var e4i = 0; e4i < ed.ipv4.errors.length; e4i++) {
					col4.appendChild(mkEl(doc, 'div', 'fss4-ds-alert',
						'[IPv4 · ' + ed.ipv4.errors[e4i].code + '] ' + ed.ipv4.errors[e4i].message));
				}
				if (Array.isArray(ed.ipv4.warnings)) {
					for (var w4i = 0; w4i < ed.ipv4.warnings.length; w4i++) {
						var w4El = mkEl(doc, 'div', 'fss4-ds-warn',
							'[IPv4 · ' + ed.ipv4.warnings[w4i].code + '] ' + ed.ipv4.warnings[w4i].message);
						w4El.setAttribute('data-fss4-ds-warn-code', ed.ipv4.warnings[w4i].code);
						col4.appendChild(w4El);
					}
				}
				cols.appendChild(col4);

				/* Column 2: IPv6 */
				var col6 = mkEl(doc, 'div', 'fss4-ds-col fss4-ds-col-v6');
				col6.setAttribute('data-fss4-ds-col', 'ipv6');
				col6.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', 'IPv6 路径与前置'));
				if (ed.ipv6.disabledNotice) {
					col6.appendChild(mkEl(doc, 'div', 'fss4-ds-warn', ed.ipv6.disabledNotice));
				}

				var mode6Sel = mkEl(doc, 'select', 'fss4-ds-select');
				mode6Sel.setAttribute('id', prefix + 'ed-v6-mode');
				mode6Sel.setAttribute('data-fss4-ds-field', 'ipv6_mode');
				var mode6Opts = [['inherit', '继承 (inherit)'], ['node', '指定节点 (node)'], ['reject', '拒绝 IPv6 (reject)']];
				for (var m6 = 0; m6 < mode6Opts.length; m6++) {
					var o6 = mkEl(doc, 'option', null, mode6Opts[m6][1]);
					o6.value = mode6Opts[m6][0];
					if (mode6Opts[m6][0] === ed.ipv6.mode) o6.selected = true;
					mode6Sel.appendChild(o6);
				}
				mode6Sel.value = ed.ipv6.mode;
				mode6Sel.addEventListener('change', function() {
					manager.setEditorIpv6({ipv6_mode: mode6Sel.value});
					notifyChange();
				}, false);
				col6.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv6 出站策略'));
				col6.appendChild(mode6Sel);

				if (ed.ipv6.rejectExplanation) {
					col6.appendChild(mkEl(doc, 'div', 'fss4-ds-notice', ed.ipv6.rejectExplanation));
				}
				if (ed.ipv6.showTargetSelector) {
					var tgt6Sel = mkEl(doc, 'select', 'fss4-ds-select');
					tgt6Sel.setAttribute('id', prefix + 'ed-v6-target');
					tgt6Sel.setAttribute('data-fss4-ds-field', 'ipv6_target');
					var t6Empty = mkEl(doc, 'option', null, '-- 请选择 IPv6 落地节点 --');
					t6Empty.value = '';
					tgt6Sel.appendChild(t6Empty);
					for (var n6 = 0; n6 < vm.availableTargetNodes.length; n6++) {
						var nd6 = vm.availableTargetNodes[n6];
						var opt6 = mkEl(doc, 'option', null, nd6.name + (nd6.locator !== null ? (' (#' + nd6.locator + ')') : '') + (!nd6.compatible ? ' [不支持分流]' : ''));
						opt6.value = nd6.locator !== null ? String(nd6.locator) : nd6.uid;
						tgt6Sel.appendChild(opt6);
					}
					var curT6Val = r.ipv6_node_id || '';
					if (curT6Val) {
						appendMissingOption(doc, tgt6Sel, curT6Val, '原 IPv6 节点已失效 (' + curT6Val + ')');
					}
					tgt6Sel.value = curT6Val;
					tgt6Sel.addEventListener('change', function() {
						manager.setEditorIpv6({ipv6_node_id: tgt6Sel.value});
						notifyChange();
					}, false);
					col6.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv6 落地节点'));
					col6.appendChild(tgt6Sel);

					col6.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv6 独立前置代理（三态：继承 / 禁用 NONE / 指定节点）'));
					col6.appendChild(buildFrontSelect(
						doc,
						prefix + 'ed-v6-front',
						'ipv6_front',
						ed.ipv6.frontMode,
						r.ipv6_dialer_node_id,
						ed.ipv6.chain,
						vm.availableFrontNodes,
						function(fSpec) {
							manager.setEditorIpv6({front6Mode: fSpec.mode, ipv6_dialer_node_id: fSpec.id});
							notifyChange();
						}
					));
				}

				col6.appendChild(mkEl(doc, 'div', 'fss4-ds-path-box',
					'IPv6 最终顺序：' + ed.ipv6.effectivePathDisplay +
					(ed.ipv6.chain ? ('（共 ' + ed.ipv6.chain.hopCount + '/' + MAX_CHAIN_HOPS + ' 跳）') : '')));
				var hasD4V6Block = false;
				for (var e6i = 0; e6i < ed.ipv6.errors.length; e6i++) {
					if (ed.ipv6.errors[e6i].code === 'L3_NO_V6_LOCAL_ADDR') hasD4V6Block = true;
					col6.appendChild(mkEl(doc, 'div', 'fss4-ds-alert',
						'[IPv6 · ' + ed.ipv6.errors[e6i].code + '] ' + ed.ipv6.errors[e6i].message));
				}
				if (hasD4V6Block) {
					col6.appendChild(mkBtn(doc, '一键将此 IPv6 分支设为拒绝 (reject)', 'fss4-ds-btn', function() {
						manager.setEditorIpv6({ipv6_mode: 'reject'});
						notifyChange();
					}, {'data-fss4-ds-action': 'fix-l3-v6-reject'}));
					col6.appendChild(mkBtn(doc, '前往 #config 补配 IPv6 地址', 'fss4-ds-btn', function() {
						if (onNavigate) onNavigate('#config', {source: 'dual', 'return': 'rules'});
					}, {'data-fss4-ds-action': 'goto-config-l3-v6'}));
				}
				if (Array.isArray(ed.ipv6.warnings)) {
					for (var w6i = 0; w6i < ed.ipv6.warnings.length; w6i++) {
						var w6El = mkEl(doc, 'div', 'fss4-ds-warn',
							'[IPv6 · ' + ed.ipv6.warnings[w6i].code + '] ' + ed.ipv6.warnings[w6i].message);
						w6El.setAttribute('data-fss4-ds-warn-code', ed.ipv6.warnings[w6i].code);
						col6.appendChild(w6El);
					}
				}
				cols.appendChild(col6);
				edBox.appendChild(cols);

				/* Changed vs Unchanged summary */
				var diffBox = mkEl(doc, 'div', 'fss4-ds-card');
				diffBox.setAttribute('data-fss4-ds-section', 'editor-diff');
				diffBox.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', '变化项与保持不变项'));
				diffBox.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
					'本次变化（' + ed.diff.changed.length + ' 项）：' +
					(ed.diff.changed.length ? ed.diff.changed.map(function(c) { return c.label + (c.after !== undefined ? (' -> ' + c.after) : ''); }).join('；') : '暂无变更')));
				diffBox.appendChild(mkEl(doc, 'div', 'fss4-ds-muted',
					'保持不变：' + ed.diff.unchanged.map(function(u) { return u.label; }).join(' · ')));

				/* Live dual-stack domain trace input (targeted update ONLY -> preserves focus/caret/IME!) */
				var probeWrap = mkEl(doc, 'div', 'fss4-ds-probe-row');
				var probeInp = mkEl(doc, 'input', 'fss4-ds-input');
				probeInp.type = 'text';
				probeInp.setAttribute('id', prefix + 'ed-probe-domain');
				probeInp.setAttribute('data-fss4-ds-field', 'editor_probe_domain');
				probeInp.setAttribute('placeholder', '输入域名实时对照 #108 双栈路径（如 netflix.invalid）');
				probeInp.value = ed.probeDomain || '';
				var probeOut = mkEl(doc, 'div', 'fss4-ds-meta',
					'双栈域名预测：IPv4=' + (ed.ipv4.trace ? (ed.ipv4.trace.action + '[' + ed.ipv4.trace.source + ']') : ed.ipv4.effectivePathDisplay) +
					' | IPv6=' + (ed.ipv6.trace ? (ed.ipv6.trace.action + '[' + ed.ipv6.trace.source + '] DNS A=' + ed.ipv6.trace.dnsA + '/AAAA=' + ed.ipv6.trace.dnsAAAA) : ed.ipv6.effectivePathDisplay));
				probeInp.addEventListener('input', function() {
					var nextP = manager.updateEditorDraft({probeDomain: probeInp.value});
					probeOut.textContent = '双栈域名预测：IPv4=' + (nextP.ipv4.trace ? (nextP.ipv4.trace.action + '[' + nextP.ipv4.trace.source + ']') : nextP.ipv4.effectivePathDisplay) +
						' | IPv6=' + (nextP.ipv6.trace ? (nextP.ipv6.trace.action + '[' + nextP.ipv6.trace.source + '] DNS A=' + nextP.ipv6.trace.dnsA + '/AAAA=' + nextP.ipv6.trace.dnsAAAA) : nextP.ipv6.effectivePathDisplay);
				}, false);
				probeWrap.appendChild(mkEl(doc, 'label', 'fss4-ds-label', '实时双栈域名路径对照（#108 routes.trace）'));
				probeWrap.appendChild(probeInp);
				probeWrap.appendChild(probeOut);
				if (ed.loadedComparison) {
					var lcText = ed.loadedComparison.verified && ed.loadedComparison.ipv4 && ed.loadedComparison.ipv6
						? ('已加载基线对照 (evidence=loaded)：IPv4=' + ed.loadedComparison.ipv4.action + ' ' + (ed.loadedComparison.ipv4.pathLabels.join(' -> ') || '-') +
							' | IPv6=' + ed.loadedComparison.ipv6.action + ' ' + (ed.loadedComparison.ipv6.pathLabels.join(' -> ') || '-'))
						: '已加载基线对照：未知（evidence=unknown，未伪造已加载路径）';
					probeWrap.appendChild(mkEl(doc, 'div', 'fss4-ds-muted', lcText));
				}
				diffBox.appendChild(probeWrap);
				edBox.appendChild(diffBox);

				/* #124 Minimal Runtime Change Plan */
				renderRuntimePlanBox(edBox, ed.runtimePlan);

				/* Editor Footer Actions */
				var foot = mkEl(doc, 'div', 'fss4-ds-actions');
				foot.appendChild(mkBtn(doc, '取消（恢复原值 · 零写入）', 'fss4-ds-btn', function() {
					manager.cancelRuleEditor();
					notifyChange();
				}, {'data-fss4-ds-action': 'editor-cancel'}));
				foot.appendChild(mkBtn(doc, '加入草稿（零 DBus 写入）', 'fss4-ds-btn fss4-ds-btn-primary', function() {
					manager.stageRuleToDraft();
					notifyChange();
				}, {disabled: !ed.canStage, 'data-fss4-ds-action': 'editor-stage'}));
				edBox.appendChild(foot);
				wrap.appendChild(edBox);
			}
		}

		function renderDualView(wrap) {
			var vm = manager.getViewModel('dual');
			wrap.appendChild(mkEl(doc, 'h3', 'fss4-ds-title', '全局 IPv6 与双栈有效路径对照（#88 · #108 统一判定）'));
			if (vm.notice) wrap.appendChild(mkEl(doc, 'div', 'fss4-ds-notice', vm.notice));
			if (vm.disabledNotice) wrap.appendChild(mkEl(doc, 'div', 'fss4-ds-warn', vm.disabledNotice));
			if (vm.precheck && Array.isArray(vm.precheck.blockingIssues) && vm.precheck.blockingIssues.length > 0) {
				var preBlk = mkEl(doc, 'div', 'fss4-ds-card');
				preBlk.setAttribute('data-fss4-ds-section', 'dual-blocking-issues');
				for (var bi = 0; bi < vm.precheck.blockingIssues.length; bi++) {
					(function(bIss) {
						var alertRow = mkEl(doc, 'div', 'fss4-ds-alert');
						alertRow.appendChild(mkEl(doc, 'span', null,
							'预检阻断 [' + bIss.code + (bIss.path ? (' · ' + bIss.path) : '') + ']：' + (bIss.message || bIss.code)));
						if (bIss.remediationAction === 'set_global6_reject' || bIss.remediationAction === 'set_ipv6_reject') {
							var btnLabel = bIss.remediationAction === 'set_global6_reject'
								? '一键将全局 IPv6 出口设为拒绝 (reject)'
								: '一键将该规则 IPv6 分支设为拒绝 (reject)';
							alertRow.appendChild(mkBtn(doc, btnLabel, 'fss4-ds-btn', function() {
								var tgt = bIss.remediationAction === 'set_global6_reject'
									? {scope: 'global6'}
									: (bIss.ruleId ? {ruleId: bIss.ruleId} : {});
								manager.fixL3Ipv6BlockToReject(tgt);
								notifyChange();
							}, {'data-fss4-ds-action': 'fix-l3-d4-reject', 'data-fss4-ds-remediation': bIss.remediationAction}));
							alertRow.appendChild(mkBtn(doc, '前往 #config 补配 IPv6 地址', 'fss4-ds-btn', function() {
								if (onNavigate) onNavigate('#config', {source: 'dual', 'return': 'dual'});
							}, {'data-fss4-ds-action': 'goto-config-l3-v6'}));
						}
						preBlk.appendChild(alertRow);
					}(vm.precheck.blockingIssues[bi]));
				}
				wrap.appendChild(preBlk);
			}

			/* Global IPv6 Controls Card */
			var card = mkEl(doc, 'div', 'fss4-ds-card');
			card.setAttribute('data-fss4-ds-section', 'global-ipv6-controls');

			var enSel = mkEl(doc, 'select', 'fss4-ds-select');
			enSel.setAttribute('id', prefix + 'g6-enable');
			enSel.setAttribute('data-fss4-ds-field', 'ss_basic_proxy_ipv6');
			var eOff = mkEl(doc, 'option', null, '关闭（保留规则 IPv6 分支与配额）');
			eOff.value = '0';
			var eOn = mkEl(doc, 'option', null, '开启 IPv6 代理');
			eOn.value = '1';
			enSel.appendChild(eOff);
			enSel.appendChild(eOn);
			enSel.value = vm.entry6 ? '1' : '0';
			enSel.addEventListener('change', function() {
				manager.setGlobalIpv6Enabled(enSel.value === '1');
				notifyChange();
			}, false);
			card.appendChild(mkEl(doc, 'label', 'fss4-ds-label', '开启 IPv6 代理 (ss_basic_proxy_ipv6)'));
			card.appendChild(enSel);

			var outSel = mkEl(doc, 'select', 'fss4-ds-select');
			outSel.setAttribute('id', prefix + 'g6-outbound');
			outSel.setAttribute('data-fss4-ds-field', 'ss_basic_proxy_ipv6_outbound');
			for (var oi = 0; oi < GLOBAL_IPV6_OUTBOUNDS.length; oi++) {
				var ov = GLOBAL_IPV6_OUTBOUNDS[oi];
				var oo = mkEl(doc, 'option', null, GLOBAL_IPV6_OUTBOUND_LABELS[ov] || ov);
				oo.value = ov;
				if (ov === vm.outbound) oo.selected = true;
				outSel.appendChild(oo);
			}
			outSel.value = vm.outbound;
			outSel.addEventListener('change', function() {
				manager.setGlobalIpv6Outbound(outSel.value);
				notifyChange();
			}, false);
			card.appendChild(mkEl(doc, 'label', 'fss4-ds-label', '全局 IPv6 出口 (ss_basic_proxy_ipv6_outbound)'));
			card.appendChild(outSel);

			/* Shown ONLY when outbound === 'node' */
			if (vm.showNodeSelector) {
				var nodeSel = mkEl(doc, 'select', 'fss4-ds-select');
				nodeSel.setAttribute('id', prefix + 'g6-node');
				nodeSel.setAttribute('data-fss4-ds-field', 'ss_basic_proxy_ipv6_node');
				var nEmpty = mkEl(doc, 'option', null, '-- 请选择全局 IPv6 出口节点 --');
				nEmpty.value = '';
				nodeSel.appendChild(nEmpty);
				for (var ni = 0; ni < vm.availableNodes.length; ni++) {
					var nd = vm.availableNodes[ni];
					var no = mkEl(doc, 'option', null, nd.name + (nd.locator !== null ? (' (#' + nd.locator + ')') : ''));
					no.value = nd.locator !== null ? String(nd.locator) : nd.uid;
					nodeSel.appendChild(no);
				}
				var curG6Val = vm.nodeLocator !== null ? String(vm.nodeLocator) : (vm.nodeUid || '');
				if (curG6Val) {
					appendMissingOption(doc, nodeSel, curG6Val, '原全局 IPv6 节点已失效或不兼容 (' + curG6Val + ')');
				}
				nodeSel.value = curG6Val;
				nodeSel.addEventListener('change', function() {
					manager.setGlobalIpv6Node({nodeId: nodeSel.value});
					notifyChange();
				}, false);
				card.appendChild(mkEl(doc, 'label', 'fss4-ds-label', 'IPv6 出口节点 (ss_basic_proxy_ipv6_node)'));
				card.appendChild(nodeSel);
			}

			/* Shown ONLY when mode === '7' AND outbound !== 'follow' */
			if (vm.showPrioritySelector) {
				var priSel = mkEl(doc, 'select', 'fss4-ds-select');
				priSel.setAttribute('id', prefix + 'g6-priority');
				priSel.setAttribute('data-fss4-ds-field', 'ss_basic_proxy_ipv6_priority');
				for (var pi = 0; pi < GLOBAL_IPV6_PRIORITIES.length; pi++) {
					var pv = GLOBAL_IPV6_PRIORITIES[pi];
					var po = mkEl(doc, 'option', null, GLOBAL_IPV6_PRIORITY_LABELS[pv] || pv);
					po.value = pv;
					if (pv === vm.priority) po.selected = true;
					priSel.appendChild(po);
				}
				priSel.value = vm.priority;
				priSel.addEventListener('change', function() {
					manager.setGlobalIpv6Priority(priSel.value);
					notifyChange();
				}, false);
				card.appendChild(mkEl(doc, 'label', 'fss4-ds-label', '继承分支的 IPv6 优先级 (ss_basic_proxy_ipv6_priority)'));
				card.appendChild(priSel);
			}

			card.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
				'运行入口模式：' + vm.runtimeMode.runtimeMode +
				'（端口 ' + vm.runtimeMode.tproxyPort6 + ' · 独立 tproxy-in-v6：' + (vm.runtimeMode.needsDedicatedInbound ? '是' : '否') + '）' +
				' · 节点域名仅解析 IPv4：' + (vm.nodeV4Only ? '开启' : '关闭') +
				' · 配置配额：' + vm.quota.configuredTargets + '/' + vm.quota.maxEnabledTargets +
				' · 运行目标：' + vm.quota.runtimeTargets));

			var ctrlActions = mkEl(doc, 'div', 'fss4-ds-actions');
			ctrlActions.appendChild(mkBtn(doc, '撤销全局 IPv6 草稿（零写入）', 'fss4-ds-btn', function() {
				manager.cancelGlobalIpv6Draft();
				notifyChange();
			}, {'data-fss4-ds-action': 'dual-cancel'}));
			ctrlActions.appendChild(mkBtn(doc, '前往节点域名仅解析 IPv4 (#dns)', 'fss4-ds-btn', function() {
				if (onNavigate) onNavigate('#dns', {field: 'ss_basic_node_ipv4_only', source: 'dual'});
			}, {'data-fss4-ds-action': 'dual-goto-dns'}));
			ctrlActions.appendChild(mkBtn(doc, '前往双栈规则编辑器 (#rules)', 'fss4-ds-btn', function() {
				if (onNavigate) onNavigate('#rules', {source: 'dual'});
			}, {'data-fss4-ds-action': 'dual-goto-rules'}));
			card.appendChild(ctrlActions);
			wrap.appendChild(card);

			/* #108 Unified Service & Unmatched Fallback Effective Matrix */
			var matBox = mkEl(doc, 'div', 'fss4-ds-card');
			matBox.setAttribute('data-fss4-ds-section', 'service-path-matrix');
			matBox.appendChild(mkEl(doc, 'h4', 'fss4-ds-subtitle', '各服务与未命中兜底的最终动作与来源（与规则编辑器共用 #108 判定表）'));
			if (vm.matrix.aclNote) {
				matBox.appendChild(mkEl(doc, 'div', 'fss4-ds-warn', vm.matrix.aclNote));
			}
			if (!vm.matrix.available) {
				matBox.appendChild(mkEl(doc, 'div', 'fss4-ds-alert', '缺少 #108 Fss4Routes 引擎（DEPENDENCY_MISSING / unknown），无法生成路径判定。'));
			} else {
				for (var si = 0; si < vm.matrix.services.length; si++) {
					(function(svc) {
						var row = mkEl(doc, 'div', 'fss4-ds-matrix-row');
						row.setAttribute('data-fss4-matrix-rule', svc.ruleId);
						row.appendChild(mkEl(doc, 'strong', 'fss4-ds-name', '#' + svc.order + ' ' + svc.label + (svc.enabled ? '' : ' [已禁用]')));
						row.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
							'IPv4：' + svc.ipv4.action + ' [' + svc.ipv4.source + '] ' + (svc.ipv4.pathLabels.join(' -> ') || '-') +
							' | IPv6：' + svc.ipv6.action + ' [' + svc.ipv6.source + '] ' + (svc.ipv6.pathLabels.join(' -> ') || '-') +
							' | DNS A/AAAA：' + svc.ipv6.dnsA + '/' + svc.ipv6.dnsAAAA +
							'（证据：' + svc.ipv6.evidence + '）'));
						row.appendChild(mkBtn(doc, '在双栈编辑器中修改', 'fss4-ds-btn', function() {
							manager.openRuleEditor(svc.ruleId, {sourceEntry: 'rules'});
							if (onNavigate) onNavigate('#rules', {editor: '1', source: 'dual'});
							notifyChange();
						}, {'data-fss4-ds-action': 'matrix-edit-' + svc.ruleId}));
						matBox.appendChild(row);
					}(vm.matrix.services[si]));
				}
				if (vm.matrix.fallback) {
					var fb = vm.matrix.fallback;
					var fbRow = mkEl(doc, 'div', 'fss4-ds-matrix-row fss4-ds-matrix-fallback');
					fbRow.setAttribute('data-fss4-matrix-rule', 'def');
					fbRow.appendChild(mkEl(doc, 'strong', 'fss4-ds-name', fb.label + ' (' + fb.binding + ')'));
					fbRow.appendChild(mkEl(doc, 'div', 'fss4-ds-meta',
						'IPv4：' + fb.ipv4.action + ' [' + fb.ipv4.source + '] ' + (fb.ipv4.pathLabels.join(' -> ') || '-') +
						' | IPv6：' + fb.ipv6.action + ' [' + fb.ipv6.source + '] ' + (fb.ipv6.pathLabels.join(' -> ') || '-') +
						'（证据：' + fb.ipv6.evidence + '）'));
					matBox.appendChild(fbRow);
				}
			}
			wrap.appendChild(matBox);

			/* #124 Minimal Runtime Change Plan */
			renderRuntimePlanBox(wrap, vm.runtimePlan);
		}

		function render() {
			clearChildren(container);
			var wrap = mkEl(doc, 'div', 'fss4-ds-view fss4-ds-view-' + route);
			wrap.setAttribute('data-fss4-ds-view', route);
			if (route === 'dual') renderDualView(wrap);
			else renderEditorView(wrap);
			container.appendChild(wrap);
			return wrap;
		}
		function show() {
			container.style.display = 'block';
			return render();
		}
		function hide() {
			container.style.display = 'none';
		}
		function unmount() {
			clearChildren(container);
			hide();
		}

		render();

		return {
			route: route,
			manager: manager,
			render: render,
			show: show,
			hide: hide,
			unmount: unmount
		};
	}

	function mountDualstackRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountDualstackRoutes requires document');
		var manager = opts.manager || createDualstackManager(opts.managerOptions || {});
		var handles = {};
		var mountIds = {
			editor: 'fss4-ds-editor',
			dual: 'fss4-ds-ipv6'
		};

		function syncAll() {
			for (var i = 0; i < ROUTES.length; i++) {
				var r = ROUTES[i];
				if (handles[r]) handles[r].render();
			}
		}

		function show(route) {
			var r = String(route || 'editor').replace(/^#/, '').split('?')[0];
			if (r === 'rules' || r === 'shunt-rules') r = 'editor';
			if (r === 'ipv6') r = 'dual';
			if (ROUTES.indexOf(r) === -1) r = 'editor';
			for (var i = 0; i < ROUTES.length; i++) {
				var k = ROUTES[i];
				if (!handles[k]) continue;
				if (k === r) handles[k].show();
				else handles[k].hide();
			}
			return handles[r] || null;
		}

		for (var ri = 0; ri < ROUTES.length; ri++) {
			(function(r) {
				var el = doc.getElementById(mountIds[r]);
				if (!el) return;
				handles[r] = mountDualstack(el, {
					document: doc,
					route: r,
					manager: manager,
					onSyncAll: syncAll,
					onNavigate: function(targetHash, params) {
						if (typeof opts.onNavigate === 'function') opts.onNavigate(targetHash, params);
					}
				});
			}(ROUTES[ri]));
		}

		return {
			manager: manager,
			editor: handles.editor || null,
			dual: handles.dual || null,
			syncAll: syncAll,
			show: show,
			unmount: function() {
				for (var i = 0; i < ROUTES.length; i++) {
					var k = ROUTES[i];
					if (handles[k]) handles[k].unmount();
				}
			}
		};
	}

	return {
		ROUTES: ROUTES.slice(),
		ROUTE_PAGES: deepClone(ROUTE_PAGES),
		MAX_STORED_RULES: MAX_STORED_RULES,
		MAX_ENABLED_TARGETS: MAX_ENABLED_TARGETS,
		MAX_CHAIN_HOPS: MAX_CHAIN_HOPS,
		IPV4_ACTIONS: IPV4_ACTIONS.slice(),
		IPV6_RULE_MODES: IPV6_RULE_MODES.slice(),
		GLOBAL_IPV6_OUTBOUNDS: GLOBAL_IPV6_OUTBOUNDS.slice(),
		GLOBAL_IPV6_PRIORITIES: GLOBAL_IPV6_PRIORITIES.slice(),
		FRONT_MODES: FRONT_MODES.slice(),
		SINGLE_MODES: SINGLE_MODES.slice(),
		ENTRY_SOURCES: ENTRY_SOURCES.slice(),
		LEGACY_FIELD_MAP: deepClone(LEGACY_FIELD_MAP),
		redactText: redactText,
		redactTree: redactTree,
		sanitizeKv: sanitizeKv,
		collectSecretsFromKv: collectSecretsFromKv,
		utf8ByteLength: utf8ByteLength,
		base64EncodeUtf8: base64EncodeUtf8,
		base64DecodeUtf8: base64DecodeUtf8,
		canonicalJson: canonicalJson,
		sha256Hex: sha256Hex,
		nodeCapability: nodeCapability,
		normalizeNode: normalizeNode,
		normalizeRule: normalizeRule,
		serializeRuleForDbus: serializeRuleForDbus,
		resolveFrontChain: resolveFrontChain,
		computeIpv6RuntimeMode: computeIpv6RuntimeMode,
		computeDualstackQuota: computeDualstackQuota,
		buildRuntimeChangePlan: buildRuntimeChangePlan,
		evaluateLastRuleProtection: evaluateLastRuleProtection,
		buildRoutesSnapshot: buildRoutesSnapshot,
		createDualstackManager: createDualstackManager,
		mountDualstack: mountDualstack,
		mountDualstackRoutes: mountDualstackRoutes
	};
}));
