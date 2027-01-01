/* Fancyss Horizon 4.0 unified shunt rule ordering, overlap/shadowing analysis,
 * built-in 40-preset library accounting and custom preset draft lifecycle (Issue #87).
 *
 * Constraints:
 * - Pure ES5 UMD (window.Fss4ShuntRules / module.exports), DOM APIs only, zero inline event handlers.
 * - All DOM rendering uses createElement / textContent / setAttribute / addEventListener.
 * - Zero legacy DBus / push_data / dummy_script / immediate persist calls (writes: 0).
 * - Preserves 3.6.10 ss_node_shunt.sh wire contract: built-in & custom presets use source="builtin",
 *   while legacy inline custom_b64 rules use source="custom".
 * - Delegates dual-stack route & DNS sequence compilation to #108 Fss4Routes (routes.compile).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var routesMod = null;
		var refsMod = null;
		try { routesMod = require('./fss4-routes.js'); } catch (e1) {}
		try { refsMod = require('./fss4-refs.js'); } catch (e2) {}
		module.exports = factory(root, routesMod, refsMod);
	} else {
		root.Fss4ShuntRules = factory(root, root.Fss4Routes || null, root.Fss4Refs || null);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, DefaultRoutes, DefaultRefs) {
	'use strict';

	var MAX_STORED_RULES = 16;
	var MAX_ENABLED_TARGETS = 8;
	var MAX_CUSTOM_PRESETS = 24;
	var CUSTOM_PRESETS_WARN_BYTES = 62000;
	var CUSTOM_PRESETS_MAX_BYTES = 65515;
	var DEFAULT_MAX_INLINE_ASSET_LINES = 512;
	var LARGE_ASSET_COMPILE_SAMPLE_LINES = 64;
	var ROUTES = ['rules', 'library', 'custom'];
	var ROUTE_PAGES = {
		rules: 'shunt-rules',
		library: 'shunt-presets',
		custom: 'shunt-custom'
	};
	var BUILTIN_CONTAINMENT_GROUPS = {
		ai: ['openai', 'claude', 'gemini', 'ai-other'],
		games: ['steam', 'nintendo', 'xbox', 'playstation', 'games-other']
	};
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
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|^ssconf_basic_(password|server|v2ray_uuid|xray_uuid|trojan_uuid|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|v2ray_json|xray_json|tuic_json)_|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|pre[_-]?shared[_-]?key|fm_pass|fmpass|masque_pass|finalmask|shortid|subscribe|sub[_-]?url|credential)/i;
	var AUTH_BEARER_RE = /(Authorization\s*:\s*Bearer\s+)[^\s"',;]+/gi;
	var CRED_URI_RE = /([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^/\s@]+(@)/gi;
	var SENSITIVE_PARAM_RE = /(\b(?:password|passwd|secret|secretKey|token|api[_-]?key|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|preSharedKey|privkey|fmpass|fm_pass|psk)\s*[=:]\s*)[^\s&"',;]+/gi;
	var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	function redactSensitiveText(input) {
		var s = String(input === null || input === undefined ? '' : input);
		return s
			.replace(AUTH_BEARER_RE, '$1[REDACTED]')
			.replace(CRED_URI_RE, '$1[REDACTED]$2')
			.replace(SENSITIVE_PARAM_RE, '$1[REDACTED]');
	}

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

	function sanitizeKvForShunt(rawKv) {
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
			if (k !== 'ss_basic_shunt_rules' && k !== 'ss_basic_shunt_custom_presets') {
				strVal = redactSensitiveText(strVal);
			}
			out[k] = strVal;
		}
		return out;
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
		var n = 0;
		for (var i = 0; i < s.length; i++) {
			var c = s.charCodeAt(i);
			if (c < 0x80) n += 1;
			else if (c < 0x800) n += 2;
			else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
				var c2 = s.charCodeAt(i + 1);
				if (c2 >= 0xdc00 && c2 <= 0xdfff) { n += 4; i++; }
				else n += 3;
			} else n += 3;
		}
		return n;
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

	/* Pure ES5 SHA-256 for deterministic asset & per-file digests. */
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

	function validIpv4(s) {
		if (typeof s !== 'string') return false;
		var parts = s.split('.');
		if (parts.length !== 4) return false;
		for (var i = 0; i < 4; i++) {
			if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[i])) return false;
			if (Number(parts[i]) > 255) return false;
		}
		return true;
	}

	function validIpv6(s) {
		if (typeof s !== 'string' || !s || !/^[0-9A-Fa-f:]+$/.test(s) || s.indexOf(':::') !== -1) return false;
		var halves = s.split('::');
		if (halves.length === 1) {
			var g = s.split(':');
			if (g.length !== 8) return false;
			for (var i = 0; i < 8; i++) if (!/^[0-9A-Fa-f]{1,4}$/.test(g[i])) return false;
			return true;
		}
		if (halves.length === 2) {
			var left = halves[0] === '' ? [] : halves[0].split(':');
			var right = halves[1] === '' ? [] : halves[1].split(':');
			if (left.length + right.length >= 8) return false;
			for (var l = 0; l < left.length; l++) if (!/^[0-9A-Fa-f]{1,4}$/.test(left[l])) return false;
			for (var r = 0; r < right.length; r++) if (!/^[0-9A-Fa-f]{1,4}$/.test(right[r])) return false;
			return true;
		}
		return false;
	}

	function normalizeDomainToken(raw) {
		if (typeof raw !== 'string') return '';
		var d = lower(trim(raw)).replace(/\.+$/, '');
		if (d.length < 1 || d.length > 253 || d.indexOf('..') !== -1) return '';
		if (d.indexOf('.') === -1) return '';
		if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(d)) return '';
		var labels = d.split('.');
		for (var i = 0; i < labels.length; i++) {
			var lb = labels[i];
			if (!lb || lb.length > 63 || lb.charAt(0) === '-' || lb.charAt(lb.length - 1) === '-') return '';
		}
		return d;
	}

	function parseDomainRulesText(text) {
		var raw = String(text === null || text === undefined ? '' : text).replace(/\r/g, '');
		var lines = raw ? raw.split('\n') : [];
		var counts = {bare: 0, full: 0, domain: 0, keyword: 0, invalid: 0};
		var entries = [];
		var invalidLines = [];
		var seenCanonical = Object.create(null);
		var canonicalList = [];

		for (var i = 0; i < lines.length; i++) {
			var stripped = trim(lines[i].replace(/#.*$/, ''));
			if (!stripped) continue;
			var low = lower(stripped);
			var kind = null;
			var val = '';
			var canonical = '';

			if (low.indexOf('full:') === 0) {
				kind = 'full';
				val = normalizeDomainToken(low.slice(5));
				if (val) canonical = 'full:' + val;
			} else if (low.indexOf('domain:') === 0) {
				kind = 'domain';
				val = normalizeDomainToken(low.slice(7).replace(/^\*\./, ''));
				if (val) canonical = 'domain:' + val;
			} else if (low.indexOf('keyword:') === 0) {
				kind = 'keyword';
				val = trim(low.slice(8));
				if (val && /^[a-z0-9._-]{1,128}$/.test(val)) canonical = 'keyword:' + val;
				else val = '';
			} else if (low.indexOf('domain-suffix,') === 0) {
				kind = 'domain';
				val = normalizeDomainToken(low.slice(14).replace(/^[*.]+/, ''));
				if (val) canonical = 'domain:' + val;
			} else if (low.indexOf('domain-keyword,') === 0) {
				kind = 'keyword';
				val = trim(low.slice(15));
				if (val && /^[a-z0-9._-]{1,128}$/.test(val)) canonical = 'keyword:' + val;
				else val = '';
			} else if (low.indexOf('domain,') === 0) {
				kind = 'full';
				val = normalizeDomainToken(low.slice(7).replace(/^[*.]+/, ''));
				if (val) canonical = 'full:' + val;
			} else if (low.indexOf('ip-cidr:') === 0 || low.indexOf('geoip:') === 0 || low.indexOf('regexp:') === 0) {
				kind = 'invalid';
			} else {
				var bareCandidate = low.replace(/^\*\./, '');
				if (bareCandidate.indexOf(':') === -1 && bareCandidate.indexOf('/') === -1 && !validIpv4(bareCandidate)) {
					kind = 'bare';
					val = normalizeDomainToken(bareCandidate);
					if (val) canonical = 'domain:' + val;
				}
			}

			if (!kind || kind === 'invalid' || !val || !canonical) {
				counts.invalid += 1;
				invalidLines.push({
					line: i + 1,
					text: stripped,
					reason: 'INVALID_DOMAIN_RULE'
				});
				continue;
			}

			counts[kind] += 1;
			entries.push({
				kind: kind,
				value: val,
				canonical: canonical,
				line: i + 1
			});
			if (!seenCanonical[canonical]) {
				seenCanonical[canonical] = true;
				canonicalList.push(canonical);
			}
		}

		return {
			total: entries.length,
			uniqueCount: canonicalList.length,
			counts: counts,
			bytes: utf8ByteLength(raw),
			entries: entries,
			canonicalEntries: canonicalList,
			invalidLines: invalidLines,
			valid: invalidLines.length === 0
		};
	}

	function parseIpRulesText(text) {
		var raw = String(text === null || text === undefined ? '' : text).replace(/\r/g, '');
		var lines = raw ? raw.split('\n') : [];
		var counts = {ipv4: 0, ipv6: 0, invalid: 0};
		var entries = [];
		var invalidLines = [];
		var seenCanonical = Object.create(null);
		var canonicalList = [];

		for (var i = 0; i < lines.length; i++) {
			var stripped = trim(lines[i].replace(/#.*$/, ''));
			if (!stripped) continue;
			var low = lower(stripped);
			if (low.indexOf('geoip:') === 0) {
				counts.invalid += 1;
				invalidLines.push({line: i + 1, text: stripped, reason: 'GEOIP_NOT_SUPPORTED'});
				continue;
			}
			var body = low;
			if (body.indexOf('ip-cidr:') === 0) body = trim(body.slice(8));
			else if (body.indexOf('ip-cidr,') === 0) body = trim(body.slice(8));
			else if (body.indexOf('ip-cidr6,') === 0) body = trim(body.slice(9));

			var parts = body.split('/');
			var family = null;
			var canonical = '';
			if (parts.length === 1) {
				if (validIpv4(parts[0])) {
					family = 'ipv4';
					canonical = parts[0] + '/32';
				} else if (validIpv6(parts[0])) {
					family = 'ipv6';
					canonical = parts[0] + '/128';
				}
			} else if (parts.length === 2 && /^(0|[1-9][0-9]{0,2})$/.test(parts[1])) {
				var pfx = Number(parts[1]);
				if (validIpv4(parts[0]) && pfx <= 32) {
					family = 'ipv4';
					canonical = parts[0] + '/' + pfx;
				} else if (validIpv6(parts[0]) && pfx <= 128) {
					family = 'ipv6';
					canonical = parts[0] + '/' + pfx;
				}
			}

			if (!family || !canonical) {
				counts.invalid += 1;
				invalidLines.push({line: i + 1, text: stripped, reason: 'INVALID_IP_CIDR'});
				continue;
			}

			counts[family] += 1;
			entries.push({
				family: family,
				raw: body,
				canonical: canonical,
				line: i + 1
			});
			if (!seenCanonical[canonical]) {
				seenCanonical[canonical] = true;
				canonicalList.push(canonical);
			}
		}

		return {
			total: entries.length,
			uniqueCount: canonicalList.length,
			counts: counts,
			bytes: utf8ByteLength(raw),
			entries: entries,
			canonicalEntries: canonicalList,
			invalidLines: invalidLines,
			valid: invalidLines.length === 0
		};
	}

	function normalizePolicy(policy) {
		var p = lower(trim(policy || 'proxy'));
		if (p === 'direct' || p === 'reject' || p === 'proxy' || p === 'neutral') return p;
		if (p === 'block') return 'reject';
		return 'proxy';
	}

	function normalizeCustomPolicy(policy) {
		var p = normalizePolicy(policy);
		return (p === 'direct' || p === 'reject') ? p : 'proxy';
	}

	function normalizeAction(action, targetRaw) {
		var a = lower(trim(action || ''));
		if (a === 'direct' || a === 'reject' || a === 'proxy' || a === 'follow') return a;
		if (a === 'block') return 'reject';
		var t = String(targetRaw === null || targetRaw === undefined ? '' : targetRaw).toUpperCase();
		if (t === 'DIRECT') return 'direct';
		if (t === 'REJECT' || t === 'BLOCK') return 'reject';
		if (t === 'FOLLOW') return 'follow';
		return 'proxy';
	}

	function normalizeEnabled(val) {
		if (val === false || val === 0 || String(val) === '0') return false;
		return true;
	}

	function normalizeCustomPreset(item, idx) {
		var src = isObj(item) ? item : {};
		var id = trim(src.id || ('custom_preset_' + (idx || 1)));
		var label = trim(src.label !== undefined ? src.label : (src.name !== undefined ? src.name : ''));
		var desc = trim(src.description !== undefined ? src.description : (src.desc !== undefined ? src.desc : ''));
		var policy = normalizeCustomPolicy(src.policy || 'proxy');
		var domainText = typeof src.domains === 'string'
			? src.domains.replace(/\r/g, '')
			: (Array.isArray(src.domains) ? src.domains.join('\n') : base64DecodeUtf8(src.domain_b64 || ''));
		var ipText = typeof src.ips === 'string'
			? src.ips.replace(/\r/g, '')
			: (Array.isArray(src.ips) ? src.ips.join('\n') : base64DecodeUtf8(src.ip_b64 || ''));
		var domainB64 = (typeof src.domain_b64 === 'string' && src.domains === undefined)
			? src.domain_b64
			: base64EncodeUtf8(domainText);
		var ipB64 = (typeof src.ip_b64 === 'string' && src.ips === undefined)
			? src.ip_b64
			: base64EncodeUtf8(ipText);
		var domParsed = parseDomainRulesText(domainText);
		var ipParsed = parseIpRulesText(ipText);

		return {
			id: id,
			label: label,
			name: label,
			description: desc,
			policy: policy,
			domain_b64: domainB64,
			ip_b64: ipB64,
			customPreset: true,
			domainStats: domParsed,
			ipStats: ipParsed,
			site_count: domParsed.uniqueCount,
			ip_count: ipParsed.uniqueCount,
			count: domParsed.uniqueCount + ipParsed.uniqueCount
		};
	}

	function serializeCustomPreset(item) {
		var n = normalizeCustomPreset(item, 1);
		return {
			id: n.id,
			label: n.label,
			description: n.description,
			policy: n.policy,
			domain_b64: n.domain_b64,
			ip_b64: n.ip_b64
		};
	}

	function encodeCustomPresetsPayload(presets) {
		var list = [];
		var arr = Array.isArray(presets) ? presets : [];
		for (var i = 0; i < arr.length; i++) {
			list.push(serializeCustomPreset(arr[i]));
		}
		return base64EncodeUtf8(JSON.stringify(list));
	}

	function classifyCustomPayloadBytes(payloadBytes) {
		var n = typeof payloadBytes === 'number' && isFinite(payloadBytes) ? payloadBytes : 0;
		var warn = n >= CUSTOM_PRESETS_WARN_BYTES;
		var overLimit = n > CUSTOM_PRESETS_MAX_BYTES;
		return {
			payloadBytes: n,
			warnThreshold: CUSTOM_PRESETS_WARN_BYTES,
			maxBytes: CUSTOM_PRESETS_MAX_BYTES,
			remainingBytes: CUSTOM_PRESETS_MAX_BYTES - n,
			warn: warn,
			overLimit: overLimit,
			allowed: !overLimit,
			status: overLimit ? 'over_limit' : (warn ? 'warning' : 'ok')
		};
	}

	function estimateCustomPresetsPayload(presets, pendingEdit) {
		var base = Array.isArray(presets) ? presets : [];
		var merged = [];
		var replaced = false;
		var editId = pendingEdit && pendingEdit.id ? String(pendingEdit.id) : '';
		for (var i = 0; i < base.length; i++) {
			if (pendingEdit && editId && String(base[i].id || '') === editId) {
				merged.push(serializeCustomPreset(pendingEdit));
				replaced = true;
			} else {
				merged.push(serializeCustomPreset(base[i]));
			}
		}
		if (pendingEdit && !replaced) {
			merged.push(serializeCustomPreset(pendingEdit));
		}
		var jsonStr = JSON.stringify(merged);
		var b64Payload = base64EncodeUtf8(jsonStr);
		var payloadBytes = utf8ByteLength(b64Payload);
		var cls = classifyCustomPayloadBytes(payloadBytes);
		var overCount = merged.length > MAX_CUSTOM_PRESETS;
		var status = (cls.overLimit || overCount) ? 'over_limit' : (cls.warn ? 'warning' : 'ok');

		return {
			presetCount: merged.length,
			maxPresets: MAX_CUSTOM_PRESETS,
			overCountLimit: overCount,
			jsonBytes: utf8ByteLength(jsonStr),
			payloadBytes: payloadBytes,
			warnThreshold: CUSTOM_PRESETS_WARN_BYTES,
			maxBytes: CUSTOM_PRESETS_MAX_BYTES,
			remainingBytes: cls.remainingBytes,
			warn: cls.warn,
			overLimit: cls.overLimit,
			status: status,
			payload: b64Payload
		};
	}

	function verifyCustomPresetsQuota(presets) {
		var snap = estimateCustomPresetsPayload(presets, null);
		var issues = [];
		if (snap.overCountLimit) {
			issues.push({
				code: 'CUSTOM_PRESET_COUNT_LIMIT',
				path: 'customPresets',
				severity: 'block',
				retry: 'repair',
				writes: 0,
				expected: MAX_CUSTOM_PRESETS,
				observed: snap.presetCount
			});
		}
		if (snap.overLimit) {
			issues.push({
				code: 'CUSTOM_PRESET_PAYLOAD_LIMIT',
				path: 'ss_basic_shunt_custom_presets',
				severity: 'block',
				retry: 'repair',
				writes: 0,
				expected: CUSTOM_PRESETS_MAX_BYTES,
				observed: snap.payloadBytes
			});
		} else if (snap.warn) {
			issues.push({
				code: 'CUSTOM_PRESET_PAYLOAD_WARN',
				path: 'ss_basic_shunt_custom_presets',
				severity: 'warning',
				retry: 'preview',
				writes: 0,
				expected: CUSTOM_PRESETS_WARN_BYTES,
				observed: snap.payloadBytes
			});
		}
		return {
			ok: !snap.overCountLimit && !snap.overLimit,
			presetCount: snap.presetCount,
			payloadBytes: snap.payloadBytes,
			warn: snap.warn,
			overLimit: snap.overLimit,
			overCountLimit: snap.overCountLimit,
			remainingBytes: snap.remainingBytes,
			status: snap.status,
			issues: issues,
			payload: snap.payload
		};
	}

	function resolveRulePresetKind(src, preset, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		if (!preset) return 'inline_custom';
		if (isObj(ctx.customById) && own(ctx.customById, preset)) return 'custom_preset';
		if (isObj(ctx.manifestById) && own(ctx.manifestById, preset)) return 'builtin';
		if (src.presetKind === 'custom_preset' || src.source === 'custom' || preset.indexOf('custom') === 0) return 'custom_preset';
		return 'builtin';
	}

	function normalizeRule(rule, idx, ctx) {
		var src = isObj(rule) ? rule : {};
		var id = trim(src.id !== undefined ? src.id : (src.ruleId !== undefined ? src.ruleId : ('rule_' + (idx || 1))));
		var enabled = normalizeEnabled(src.enabled);
		var preset = trim(src.preset || '');
		var customB64 = typeof src.custom_b64 === 'string' ? src.custom_b64 : '';
		var presetKind = resolveRulePresetKind(src, preset, ctx);
		/* 3.6.10 ss_node_shunt.sh contract: BOTH built-in & custom presets use wire source="builtin";
		 * ONLY legacy inline custom_b64 rules (no preset) use wire source="custom". */
		var wireSource = preset ? 'builtin' : 'custom';

		var targetRaw = src.target_node_id !== undefined ? src.target_node_id
			: (src.targetUid4 !== undefined ? src.targetUid4
				: (src.targetUid !== undefined ? src.targetUid : ''));
		var action = normalizeAction(src.action, targetRaw);
		var targetNodeId = '';
		if (action === 'direct') targetNodeId = 'DIRECT';
		else if (action === 'reject') targetNodeId = 'REJECT';
		else if (action === 'follow') targetNodeId = 'FOLLOW';
		else targetNodeId = trim(targetRaw);

		var ipv6Mode = lower(trim(src.ipv6_mode || src.ipv6Mode || 'inherit'));
		if (ipv6Mode !== 'node' && ipv6Mode !== 'direct' && ipv6Mode !== 'reject' && ipv6Mode !== 'follow') {
			ipv6Mode = 'inherit';
		}
		var ipv6NodeId = ipv6Mode === 'node'
			? trim(src.ipv6_node_id !== undefined ? src.ipv6_node_id : (src.targetUid6 !== undefined ? src.targetUid6 : ''))
			: '';

		var status = src.status === 'pending_repair' ? 'pending_repair'
			: (src.status === 'disabled_pending_repair' ? 'disabled_pending_repair' : 'ok');

		var out = {
			id: id,
			enabled: enabled,
			source: wireSource,
			presetKind: presetKind,
			preset: preset,
			custom_b64: customB64,
			action: action,
			target_node_id: targetNodeId,
			target_node_uid: trim(src.target_node_uid || src.targetUid4 || src.targetUid || ''),
			target_node_identity: trim(src.target_node_identity || ''),
			dialer_node_id: trim(src.dialer_node_id || ''),
			dialer_node_identity: trim(src.dialer_node_identity || ''),
			ipv6_mode: ipv6Mode,
			ipv6_node_id: ipv6NodeId,
			ipv6_node_uid: ipv6Mode === 'node' ? trim(src.ipv6_node_uid || src.targetUid6 || '') : '',
			ipv6_node_identity: ipv6Mode === 'node' ? trim(src.ipv6_node_identity || '') : '',
			ipv6_dialer_node_id: ipv6Mode === 'node' ? trim(src.ipv6_dialer_node_id || '') : '',
			ipv6_dialer_node_identity: ipv6Mode === 'node' ? trim(src.ipv6_dialer_node_identity || '') : '',
			remark: trim(src.remark || ''),
			status: status,
			repairReason: status !== 'ok' ? trim(src.repairReason || 'PRESET_MISSING_OR_RENAMED') : null,
			missingPresetId: status !== 'ok' ? trim(src.missingPresetId || preset) : null,
			candidateByLabel: status !== 'ok' && src.candidateByLabel ? trim(src.candidateByLabel) : null
		};
		if (Array.isArray(src.domains)) out.domains = src.domains.slice();
		if (Array.isArray(src.ips)) out.ips = src.ips.slice();
		if (Array.isArray(src.keywords)) out.keywords = src.keywords.slice();
		return out;
	}

	function serializeRuleForDbus(rule, ctx) {
		var r = normalizeRule(rule, 1, ctx);
		return {
			id: r.id,
			enabled: r.enabled ? '1' : '0',
			source: r.preset ? 'builtin' : 'custom',
			preset: r.preset,
			custom_b64: r.preset ? '' : r.custom_b64,
			target_node_id: r.target_node_id,
			target_node_identity: r.target_node_identity,
			dialer_node_id: r.dialer_node_id,
			dialer_node_identity: r.dialer_node_identity,
			ipv6_mode: r.ipv6_mode,
			ipv6_node_id: r.ipv6_node_id,
			ipv6_node_identity: r.ipv6_node_identity,
			ipv6_dialer_node_id: r.ipv6_dialer_node_id,
			ipv6_dialer_node_identity: r.ipv6_dialer_node_identity,
			remark: r.remark
		};
	}

	function rawAssetText(val) {
		if (Array.isArray(val)) return val.join('\n');
		if (typeof val === 'string') return val;
		return '';
	}

	function canonicalizeAssetLines(raw, kind) {
		var text = rawAssetText(raw);
		if (!text) return [];
		if (kind === 'ip') return parseIpRulesText(text).canonicalEntries;
		return parseDomainRulesText(text).canonicalEntries;
	}

	function extractPresetCanonicalSet(entry, assetMaterials) {
		var mats = isObj(assetMaterials) ? assetMaterials : {};
		var siteMap = isObj(mats.siteAssets) ? mats.siteAssets : (isObj(mats.site) ? mats.site : {});
		var ipMap = isObj(mats.ipAssets) ? mats.ipAssets : (isObj(mats.ip) ? mats.ip : {});
		var presetMap = isObj(mats.presets) ? mats.presets : {};
		var strictComplete = mats.complete === true;

		var siteSeen = Object.create(null);
		var ipSeen = Object.create(null);
		var siteList = [];
		var ipList = [];
		var fileDigests = {};
		var hasAnySiteSource = false;
		var hasAnyIpSource = false;
		var siteFoundCount = 0;
		var ipFoundCount = 0;
		var missingSiteKeys = [];
		var missingIpKeys = [];
		var explicitMissing = [];

		var siteAssets = Array.isArray(entry.site_assets) ? entry.site_assets : (Array.isArray(entry.site) ? entry.site : []);
		var ipAssets = Array.isArray(entry.ip_assets) ? entry.ip_assets : (Array.isArray(entry.ip) ? entry.ip : []);

		var i, k, items, j, txt;
		if (own(presetMap, entry.id) && isObj(presetMap[entry.id])) {
			var pm = presetMap[entry.id];
			if (pm.domains !== undefined || pm.domainText !== undefined || pm.text !== undefined) {
				hasAnySiteSource = true;
				txt = rawAssetText(pm.domains !== undefined ? pm.domains : (pm.domainText !== undefined ? pm.domainText : pm.text));
				fileDigests['preset:' + entry.id + ':site'] = sha256Hex(txt);
				items = canonicalizeAssetLines(txt, 'domain');
				for (j = 0; j < items.length; j++) {
					if (!siteSeen[items[j]]) { siteSeen[items[j]] = true; siteList.push(items[j]); }
				}
			}
			if (pm.ips !== undefined || pm.ipText !== undefined) {
				hasAnyIpSource = true;
				txt = rawAssetText(pm.ips !== undefined ? pm.ips : pm.ipText);
				fileDigests['preset:' + entry.id + ':ip'] = sha256Hex(txt);
				items = canonicalizeAssetLines(txt, 'ip');
				for (j = 0; j < items.length; j++) {
					if (!ipSeen[items[j]]) { ipSeen[items[j]] = true; ipList.push(items[j]); }
				}
			}
		}

		for (i = 0; i < siteAssets.length; i++) {
			k = String(siteAssets[i]);
			if (own(siteMap, k) && siteMap[k] !== undefined && siteMap[k] !== null) {
				hasAnySiteSource = true;
				siteFoundCount += 1;
				txt = rawAssetText(siteMap[k]);
				fileDigests['site:' + k] = sha256Hex(txt);
				items = canonicalizeAssetLines(txt, 'domain');
				for (j = 0; j < items.length; j++) {
					if (!siteSeen[items[j]]) { siteSeen[items[j]] = true; siteList.push(items[j]); }
				}
			} else if (own(siteMap, k) && siteMap[k] === null) {
				explicitMissing.push('site:' + k);
			} else {
				missingSiteKeys.push('site:' + k);
			}
		}

		for (i = 0; i < ipAssets.length; i++) {
			k = String(ipAssets[i]);
			if (own(ipMap, k) && ipMap[k] !== undefined && ipMap[k] !== null) {
				hasAnyIpSource = true;
				ipFoundCount += 1;
				txt = rawAssetText(ipMap[k]);
				fileDigests['ip:' + k] = sha256Hex(txt);
				items = canonicalizeAssetLines(txt, 'ip');
				for (j = 0; j < items.length; j++) {
					if (!ipSeen[items[j]]) { ipSeen[items[j]] = true; ipList.push(items[j]); }
				}
			} else if (own(ipMap, k) && ipMap[k] === null) {
				explicitMissing.push('ip:' + k);
			} else {
				missingIpKeys.push('ip:' + k);
			}
		}

		/* Only report missing_asset when:
		 * 1. An asset key is explicitly null (missing file sentinel), OR
		 * 2. Caller provided a complete asset snapshot (assetMaterials.complete === true), OR
		 * 3. This preset was partially loaded (e.g. site:cn or ip:cn loaded, but sibling ip:private missing!). */
		var missingAssets = explicitMissing.slice();
		var presetPartiallyLoaded = (siteFoundCount > 0 || ipFoundCount > 0);
		if (strictComplete || presetPartiallyLoaded) {
			for (i = 0; i < missingSiteKeys.length; i++) {
				if (missingAssets.indexOf(missingSiteKeys[i]) === -1) missingAssets.push(missingSiteKeys[i]);
			}
			for (i = 0; i < missingIpKeys.length; i++) {
				if (missingAssets.indexOf(missingIpKeys[i]) === -1) missingAssets.push(missingIpKeys[i]);
			}
		}

		var available = hasAnySiteSource || hasAnyIpSource;
		return {
			available: available,
			site: siteList,
			ip: ipList,
			siteCount: available ? siteList.length : null,
			ipCount: available ? ipList.length : null,
			totalCount: available ? (siteList.length + ipList.length) : null,
			fileDigests: fileDigests,
			missingAssets: missingAssets
		};
	}

	function sampleDomainFromToken(token) {
		if (typeof token !== 'string') return '';
		var raw = lower(trim(token));
		if (!raw || raw.indexOf('keyword:') === 0 || raw.indexOf('ip-cidr') === 0) return '';
		var body = raw.replace(/^(domain|full):/, '').replace(/^\*\./, '');
		var norm = normalizeDomainToken(body);
		if (!norm || /\.fss4-symbolic\.invalid$/.test(norm)) return '';
		var tld = norm.split('.').pop();
		return /[a-z]/.test(tld) ? norm : '';
	}

	function normalizeExampleList(list, limit) {
		var out = [], seen = Object.create(null), max = limit || 3;
		if (!Array.isArray(list)) return out;
		for (var i = 0; i < list.length && out.length < max; i++) {
			var d = sampleDomainFromToken(list[i]);
			if (d && !seen[d]) { seen[d] = true; out.push(d); }
		}
		return out;
	}

	function ruleSourceView(rule, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		var r = isObj(rule) ? rule : {};
		var presetId = trim(r.preset || '');
		var manifestById = isObj(ctx.manifestById) ? ctx.manifestById : {};
		var customById = isObj(ctx.customById) ? ctx.customById : {};
		var referenceCount = null;
		if (Array.isArray(ctx.rules)) {
			if (presetId) {
				referenceCount = 0;
				for (var ri = 0; ri < ctx.rules.length; ri++) {
					if (ctx.rules[ri] && String(ctx.rules[ri].preset || '') === presetId) referenceCount++;
				}
			} else {
				referenceCount = 1;
			}
		}
		var kind = '', kindLabel = '', label = '', description = '', domainCount = null, ipCount = null;
		var referenceSource = '', referenceDetail = '', examples = [], valid = true;

		if (presetId && own(customById, presetId)) {
			var cp = normalizeCustomPreset(customById[presetId], 1);
			kind = 'custom_preset'; kindLabel = '定制合集';
			label = cp.label || presetId;
			description = cp.description || '';
			domainCount = cp.site_count; ipCount = cp.ip_count;
			var cd = [];
			for (var di = 0; di < cp.domainStats.canonicalEntries.length; di++) cd.push(cp.domainStats.canonicalEntries[di]);
			examples = normalizeExampleList(cd);
			referenceSource = '定制合集（用户自定义配置）';
			referenceDetail = '引用定制合集「' + label + '」';
			valid = cp.domainStats.valid && cp.ipStats.valid;
		} else if (presetId && own(manifestById, presetId)) {
			var mp = manifestById[presetId];
			var mc = isObj(mp.manifestCounts) ? mp.manifestCounts : null;
			kind = 'builtin'; kindLabel = '内置合集';
			label = trim(mp.label || mp.name || presetId);
			description = trim(mp.description || '');
			var sc = mc ? mc.site : mp.site_count, ic = mc ? mc.ip : mp.ip_count;
			domainCount = (typeof sc === 'number' && isFinite(sc)) ? sc : (Number(sc) || 0);
			ipCount = (typeof ic === 'number' && isFinite(ic)) ? ic : (Number(ic) || 0);
			examples = normalizeExampleList(mp.examples);
			if (!examples.length && Array.isArray(mp._canonicalSite)) examples = normalizeExampleList(mp._canonicalSite);
			referenceSource = '内置合集库（随包清单）';
			referenceDetail = trim(mp.file || '') || 'shunt_manifest.json.js';
		} else if (!presetId && typeof r.custom_b64 === 'string' && r.custom_b64) {
			var text = base64DecodeUtf8(r.custom_b64);
			var ipLines = [], domainLines = [];
			text.replace(/\r/g, '').split('\n').forEach(function (line) {
				var clean = trim(line.replace(/#.*$/, ''));
				if (!clean) return;
				if (parseIpRulesText(clean).valid) ipLines.push(clean);
				else domainLines.push(clean);
			});
			var dp = parseDomainRulesText(domainLines.join('\n'));
			var ipParsed = ipLines.length ? parseIpRulesText(ipLines.join('\n')) : null;
			var ipCountParsed = ipParsed ? ipParsed.uniqueCount : (Array.isArray(r.ips) ? r.ips.length : 0);
			kind = 'inline_custom'; kindLabel = '内联规则';
			label = trim(r.remark || '') || '原内联规则';
			description = '';
			domainCount = dp.uniqueCount; ipCount = ipCountParsed;
			examples = normalizeExampleList(dp.canonicalEntries);
			referenceSource = '本规则内联配置（无合集引用）';
			referenceDetail = '规则内联域名与地址列表';
			valid = dp.valid && (!ipParsed || ipParsed.valid);
		} else if (presetId) {
			kind = 'missing'; kindLabel = '合集待修复';
			label = trim(r.remark || '') || presetId;
			description = '';
			domainCount = null; ipCount = null;
			referenceSource = '引用的合集未在清单或定制合集中找到';
			referenceDetail = '原引用合集标识 ' + presetId;
			valid = false;
		} else {
			kind = 'missing'; kindLabel = '合集待修复';
			label = trim(r.remark || '') || '未命名规则';
			referenceSource = '未绑定合集';
			referenceDetail = '';
			valid = false;
		}

		var dcText = domainCount === null ? '待核实' : domainCount + ' 条';
		var ipText = ipCount === null ? '待核实' : ipCount + ' 条';
		var countText = '域名 ' + dcText + ' · IP ' + ipText;
		var examplesText = examples.length ? examples.join('、') : '无可用域名示例';
		return {
			presetId: presetId,
			kind: kind,
			kindLabel: kindLabel,
			label: label,
			description: description,
			domainCount: domainCount,
			ipCount: ipCount,
			count: domainCount === null || ipCount === null ? null : domainCount + ipCount,
			countText: countText,
			shortCountText: '域名 ' + (domainCount === null ? '?' : domainCount) + ' · IP ' + (ipCount === null ? '?' : ipCount),
			referenceSource: referenceSource,
			referenceDetail: referenceDetail,
			referenceCount: referenceCount,
			examples: examples,
			examplesText: examplesText,
			hasExamples: examples.length > 0,
			valid: valid,
			matchSummary: kindLabel + '「' + label + '」· ' + countText
		};
	}

	function isUintNumber(v) {
		return typeof v === 'number' && isFinite(v) && v >= 0 && v <= 9007199254740991 && Math.floor(v) === v;
	}

	function ruleHitStatus(record, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		function unobserved(reason) {
			return {state: 'unobserved', status: 'unobserved', label: '未观测', count: null, lastHitAt: null, sampledAt: null,
				reason: reason, text: '未观测 · ' + reason};
		}
		try {
			if (ctx.capable === false) return unobserved('当前未接入同代命中观测能力');
			if (!isObj(record)) return unobserved('暂无同代命中记录');
			if (record.writes !== 0) return unobserved('命中记录未通过只读校验');
			if (record.ruleId != null && ctx.ruleId != null && String(record.ruleId) !== String(ctx.ruleId)) {
				return unobserved('记录对应其他规则');
			}
			var recEpoch = isObj(record.epoch) ? record.epoch : null;
			var curEpoch = isObj(ctx.epoch) ? ctx.epoch : null;
			if (!recEpoch || !curEpoch) return unobserved('命中记录缺少运行代次绑定');
			var rb = recEpoch.bootId, cb = curEpoch.bootId;
			if (typeof rb !== 'string' || !trim(rb) || typeof cb !== 'string' || !trim(cb)) {
				return unobserved('命中记录或当前上下文缺少 bootId');
			}
			var numKeys = ['runEpoch', 'wanEpoch', 'loadedRevision'];
			for (var n = 0; n < numKeys.length; n++) {
				if (!isUintNumber(recEpoch[numKeys[n]]) || !isUintNumber(curEpoch[numKeys[n]])) {
					return unobserved('命中记录或当前上下文缺少完整 ' + numKeys[n]);
				}
			}
			if (rb !== cb || recEpoch.runEpoch !== curEpoch.runEpoch ||
				recEpoch.wanEpoch !== curEpoch.wanEpoch || recEpoch.loadedRevision !== curEpoch.loadedRevision) {
				return unobserved('命中记录不属于当前 boot/run/wan/加载代次');
			}
			if (!isUintNumber(record.sampledAt) || !record.sampledAt || !isUintNumber(record.count)) {
				return unobserved('命中记录字段不完整');
			}
			var maxAge = isUintNumber(ctx.maxAgeMs) && ctx.maxAgeMs > 0 ? ctx.maxAgeMs : 60000;
			var now = typeof ctx.now === 'number' && isFinite(ctx.now) ? ctx.now : Date.now();
			var atMs = record.sampledAt < 1e11 ? record.sampledAt * 1000 : record.sampledAt;
			var lastHitMs = (isUintNumber(record.lastHitAt) && record.lastHitAt) ? (record.lastHitAt < 1e11 ? record.lastHitAt * 1000 : record.lastHitAt) : null;
			var age = now - atMs;
			if (!(age >= -15000 && age < maxAge)) {
				return {state: 'expired', status: 'expired', label: '已过期', count: null, lastHitAt: null, sampledAt: atMs,
					reason: '命中记录已过期或采样时钟异常', text: '已过期 · 命中记录已过期或采样时钟异常'};
			}
			return {state: 'observed', status: 'observed', label: '命中 ' + record.count + ' 次', count: record.count,
				lastHitAt: lastHitMs, sampledAt: atMs, reason: '同代命中记录', text: '命中 ' + record.count + ' 次 · 同代命中记录'};
		} catch (_) {
			return unobserved('命中记录读取或校验异常');
		}
	}

	// Read-only partial domain material built solely from proven bundled examples.
	// Never expands an unproven domain and never represents a full preset or live traffic.
	function exampleAssetMaterials(entries) {
		var siteAssets = {}, domainMap = {}, examplesByDomain = {}, presetIds = [], count = 0;
		if (!Array.isArray(entries)) return {materials: {siteAssets: {}}, domainMap: {}, examplesByDomain: {}, presetIds: [], count: 0};
		for (var i = 0; i < entries.length; i++) {
			var it = entries[i];
			if (!isObj(it)) continue;
			var ex = normalizeExampleList(it.examples);
			if (!ex.length) continue;
			var sa = Array.isArray(it.site_assets) ? it.site_assets : (Array.isArray(it.site) ? it.site : []);
			if (!sa.length || !trim(sa[0])) continue;
			var key = trim(sa[0]), bucket = siteAssets[key] ? siteAssets[key].split('\n') : [], inBucket = Object.create(null);
			for (var b = 0; b < bucket.length; b++) inBucket[bucket[b]] = true;
			for (var j = 0; j < ex.length; j++) {
				var line = 'domain:' + ex[j];
				if (!inBucket[line]) { inBucket[line] = true; bucket.push(line); }
				if (!own(domainMap, ex[j])) { domainMap[ex[j]] = true; examplesByDomain[ex[j]] = ex.slice(); count++; }
			}
			siteAssets[key] = bucket.join('\n');
			presetIds.push(String(it.id || ''));
		}
		return {materials: {siteAssets: siteAssets}, domainMap: domainMap, examplesByDomain: examplesByDomain, presetIds: presetIds, count: count};
	}

	function normalizeBuiltInManifest(manifest, assetMaterials, assetMeta) {
		var raw = Array.isArray(manifest) ? manifest : [];
		var meta = isObj(assetMeta) ? assetMeta : {};
		var digest = trim(meta.digest || '') || sha256Hex(raw);
		var version = trim(meta.version || meta.shuntAssetVersion || 'bundled');
		var source = trim(meta.source || 'shunt_manifest.json.js');
		var bundled = meta.bundled !== undefined ? Boolean(meta.bundled) : true;
		var updateChannel = trim(meta.updateChannel || (bundled ? 'bundled' : 'independent'));
		var items = [];
		var byId = Object.create(null);

		for (var i = 0; i < raw.length; i++) {
			var it = raw[i];
			if (!isObj(it) || !it.id) continue;
			var id = String(it.id);
			if (it.customPreset === true || it.custom === true || id.indexOf('custom_') === 0) continue;
			var siteCount = typeof it.site_count === 'number' ? it.site_count : Number(it.site_count || 0);
			var ipCount = typeof it.ip_count === 'number' ? it.ip_count : Number(it.ip_count || 0);
			var totalCount = typeof it.count === 'number' ? it.count : (siteCount + ipCount);
			var canonical = extractPresetCanonicalSet(it, assetMaterials);
			var siteDiff = canonical.available ? (canonical.siteCount - siteCount) : 0;
			var ipDiff = canonical.available ? (canonical.ipCount - ipCount) : 0;
			var hasDedupDiff = canonical.available && (siteDiff !== 0 || ipDiff !== 0);
			var integrityStatus = canonical.missingAssets.length > 0 ? 'missing_asset' : 'ok';

			var aliases = Array.isArray(it.aliases) ? it.aliases.slice() : [];
			var entry = {
				id: id,
				label: trim(it.label || it.name || id),
				description: trim(it.description || ''),
				file: trim(it.file || ''),
				policy: normalizePolicy(it.policy || (it.direct ? 'direct' : 'proxy')),
				direct: Boolean(it.direct || lower(it.policy || '') === 'direct'),
				aliases: aliases,
				site_assets: Array.isArray(it.site_assets) ? it.site_assets.slice() : (Array.isArray(it.site) ? it.site.slice() : []),
				ip_assets: Array.isArray(it.ip_assets) ? it.ip_assets.slice() : (Array.isArray(it.ip) ? it.ip.slice() : []),
				manifestCounts: {
					site: siteCount,
					ip: ipCount,
					total: totalCount
				},
				examples: normalizeExampleList(Array.isArray(it.examples) ? it.examples : canonical.site),
				canonicalCounts: {
					available: canonical.available,
					site: canonical.siteCount,
					ip: canonical.ipCount,
					total: canonical.totalCount
				},
				countDifference: {
					hasDedupDifference: hasDedupDiff,
					siteDiff: siteDiff,
					ipDiff: ipDiff,
					classification: hasDedupDiff ? 'dedup_difference_normal' : 'exact_match',
					packageCorrupted: false
				},
				integrityStatus: integrityStatus,
				missingAssets: canonical.missingAssets,
				assetInfo: {
					version: version,
					digest: digest,
					source: source,
					bundled: bundled,
					updateChannel: updateChannel,
					fileDigests: canonical.fileDigests
				},
				_canonicalSite: canonical.site,
				_canonicalIp: canonical.ip
			};
			items.push(entry);
			byId[id] = entry;
		}
		return {
			items: items,
			byId: byId,
			count: items.length,
			version: version,
			digest: digest,
			source: source,
			bundled: bundled,
			updateChannel: updateChannel
		};
	}

	function searchBuiltInPresets(entries, query) {
		var list = Array.isArray(entries) ? entries : [];
		var q = lower(trim(query || ''));
		if (!q) return list.slice();
		var tokens = q.split(/\s+/).filter(Boolean);
		var out = [];
		for (var i = 0; i < list.length; i++) {
			var it = list[i];
			var haystack = lower([
				it.id,
				it.label,
				it.description,
				it.policy,
				it.file,
				(it.aliases || []).join(' '),
				(it.site_assets || []).join(' '),
				(it.ip_assets || []).join(' ')
			].join(' '));
			var matched = true;
			for (var t = 0; t < tokens.length; t++) {
				if (haystack.indexOf(tokens[t]) === -1) {
					matched = false;
					break;
				}
			}
			if (matched) out.push(it);
		}
		return out;
	}

	function indexNodes(nodes) {
		var byLoc = Object.create(null);
		var byUid = Object.create(null);
		var byIdentity = Object.create(null);
		var identityAmbiguous = Object.create(null);
		var arr = Array.isArray(nodes) ? nodes : [];
		for (var i = 0; i < arr.length; i++) {
			var n = arr[i];
			if (!isObj(n)) continue;
			var loc = n.locator !== undefined && n.locator !== null ? n.locator : (n._id !== undefined ? n._id : n.id);
			var locNum = (loc !== undefined && loc !== null && /^[0-9]+$/.test(String(loc))) ? Number(loc) : null;
			var normalized = deepClone(n);
			normalized.locator = locNum;
			if (locNum !== null) byLoc[String(locNum)] = normalized;
			if (typeof n.uid === 'string' && n.uid) byUid[n.uid] = normalized;
			var ident = trim(n.identity || n._identity || '');
			if (ident) {
				if (own(byIdentity, ident)) identityAmbiguous[ident] = true;
				else byIdentity[ident] = normalized;
			}
		}
		return {byLoc: byLoc, byUid: byUid, byIdentity: byIdentity, identityAmbiguous: identityAmbiguous};
	}

	function resolveTargetIdentity(rawId, rawUid, rawIdentity, nodeIdx) {
		nodeIdx = isObj(nodeIdx) ? nodeIdx : {byLoc: {}, byUid: {}, byIdentity: {}, identityAmbiguous: {}};
		var uid = trim(rawUid || '');
		var id = trim(rawId || '');
		var ident = trim(rawIdentity || '');
		var byLoc = nodeIdx.byLoc || {};
		var byUid = nodeIdx.byUid || {};
		var byIdentity = nodeIdx.byIdentity || {};
		var ambiguous = nodeIdx.identityAmbiguous || {};

		if (uid && own(byUid, uid)) {
			var nu = byUid[uid];
			return {
				key: String(nu.uid || uid),
				uid: String(nu.uid || uid),
				identity: trim(nu.identity || nu._identity || ident),
				locator: nu.locator !== undefined && nu.locator !== null ? Number(nu.locator) : null,
				resolved: true,
				label: nu.name || nu.uid || uid
			};
		}
		/* Stable identity lookup: handles renumbered node locators safely without double-counting! */
		if (ident && own(byIdentity, ident) && !ambiguous[ident]) {
			var ni = byIdentity[ident];
			return {
				key: ni.uid ? String(ni.uid) : ('id:' + ident),
				uid: ni.uid ? String(ni.uid) : null,
				identity: ident,
				locator: ni.locator !== undefined && ni.locator !== null ? Number(ni.locator) : null,
				resolved: true,
				label: ni.name || ni.uid || ident
			};
		}
		if (ident && ambiguous[ident]) {
			return {
				key: uid || ('id:' + ident),
				uid: null,
				identity: ident,
				locator: null,
				resolved: false,
				mismatch: true,
				ambiguous: true,
				label: '身份冲突(' + ident + ')'
			};
		}
		if (id && own(byUid, id)) {
			var nu2 = byUid[id];
			return {
				key: String(nu2.uid || id),
				uid: String(nu2.uid || id),
				identity: trim(nu2.identity || nu2._identity || ident),
				locator: nu2.locator !== undefined && nu2.locator !== null ? Number(nu2.locator) : null,
				resolved: true,
				label: nu2.name || id
			};
		}
		if (id && own(byLoc, id)) {
			var nl = byLoc[id];
			var nlIdent = trim(nl.identity || nl._identity || '');
			/* If rule carries a stable identity and the locator now belongs to a different or unidentified node, do NOT silently bind! */
			if (ident && nlIdent !== ident) {
				return {
					key: uid || ('id:' + ident),
					uid: null,
					identity: ident,
					locator: null,
					resolved: false,
					mismatch: true,
					label: '身份失配(' + ident + ')'
				};
			}
			return {
				key: nl.uid ? String(nl.uid) : (nlIdent ? ('id:' + nlIdent) : ('loc:' + id)),
				uid: nl.uid ? String(nl.uid) : null,
				identity: nlIdent || ident,
				locator: Number(id),
				resolved: true,
				label: nl.name || ('节点 #' + id)
			};
		}
		if (uid) return {key: uid, uid: uid, identity: ident, locator: null, resolved: false, label: uid};
		if (ident) return {key: 'id:' + ident, uid: null, identity: ident, locator: null, resolved: false, label: ident};
		if (id) return {key: /^[0-9]+$/.test(id) ? ('loc:' + id) : id, uid: null, identity: '', locator: /^[0-9]+$/.test(id) ? Number(id) : null, resolved: false, label: id};
		return null;
	}

	function computeQuota(rules, opts) {
		opts = isObj(opts) ? opts : {};
		var list = Array.isArray(rules) ? rules : [];
		var nodeIndex = indexNodes(opts.nodes || []);
		var entry6Active = opts.entry6 !== false && opts.wan6Pending !== true;
		var storedRows = list.length;
		var enabledRows = 0;
		var disabledRows = 0;

		var configuredSeen = Object.create(null);
		var configuredTargetIds = [];
		var runtimeSeen = Object.create(null);
		var runtimeTargetIds = [];

		for (var i = 0; i < list.length; i++) {
			var r = normalizeRule(list[i], i + 1);
			if (!r.enabled) {
				disabledRows += 1;
				continue;
			}
			enabledRows += 1;
			if (r.action === 'proxy') {
				var t4 = resolveTargetIdentity(r.target_node_id, r.target_node_uid, r.target_node_identity, nodeIndex);
				if (t4 && t4.key) {
					if (!configuredSeen[t4.key]) {
						configuredSeen[t4.key] = true;
						configuredTargetIds.push(t4.key);
					}
					if (t4.resolved && !runtimeSeen[t4.key]) {
						runtimeSeen[t4.key] = true;
						runtimeTargetIds.push(t4.key);
					}
				}
			}
			if (r.ipv6_mode === 'node') {
				var t6 = resolveTargetIdentity(
					r.ipv6_node_id || r.target_node_id,
					r.ipv6_node_uid || r.target_node_uid,
					r.ipv6_node_identity || r.target_node_identity,
					nodeIndex
				);
				if (t6 && t6.key) {
					if (!configuredSeen[t6.key]) {
						configuredSeen[t6.key] = true;
						configuredTargetIds.push(t6.key);
					}
					if (entry6Active && t6.resolved && !runtimeSeen[t6.key]) {
						runtimeSeen[t6.key] = true;
						runtimeTargetIds.push(t6.key);
					}
				}
			}
		}

		var configuredTargets = configuredTargetIds.length;
		var runtimeTargets = typeof opts.compiledRuntimeTargets === 'number'
			? opts.compiledRuntimeTargets
			: runtimeTargetIds.length;
		var rowLimitExceeded = storedRows > MAX_STORED_RULES;
		var targetLimitExceeded = configuredTargets > MAX_ENABLED_TARGETS;
		var issues = [];

		if (rowLimitExceeded) {
			issues.push({
				code: 'ROW_LIMIT',
				path: 'rules',
				severity: 'block',
				retry: 'repair',
				writes: 0,
				expected: MAX_STORED_RULES,
				observed: storedRows,
				truncated: false
			});
		}
		if (targetLimitExceeded) {
			issues.push({
				code: 'TARGET_LIMIT',
				path: 'configuredTargets',
				severity: 'block',
				retry: 'repair',
				writes: 0,
				expected: MAX_ENABLED_TARGETS,
				observed: configuredTargets,
				truncated: false
			});
		}

		return {
			storedRows: storedRows,
			maxStoredRows: MAX_STORED_RULES,
			enabledRows: enabledRows,
			disabledRows: disabledRows,
			configuredTargets: configuredTargets,
			maxEnabledTargets: MAX_ENABLED_TARGETS,
			runtimeTargets: runtimeTargets,
			configuredTargetIds: configuredTargetIds,
			runtimeTargetIds: runtimeTargetIds,
			ipv6RuntimePaused: !entry6Active,
			rowLimitExceeded: rowLimitExceeded,
			targetLimitExceeded: targetLimitExceeded,
			requiresExplicitResolution: rowLimitExceeded || targetLimitExceeded,
			truncated: false,
			ok: !rowLimitExceeded && !targetLimitExceeded,
			issues: issues
		};
	}

	function extractRuleMaterialSet(rule, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		var r = normalizeRule(rule, 1, ctx);
		var manifestById = isObj(ctx.manifestById) ? ctx.manifestById : {};
		var customById = isObj(ctx.customById) ? ctx.customById : {};
		var siteSeen = Object.create(null);
		var ipSeen = Object.create(null);
		var siteList = [];
		var ipList = [];
		var loaded = false;

		function addSiteItems(items) {
			for (var i = 0; i < items.length; i++) {
				if (!siteSeen[items[i]]) { siteSeen[items[i]] = true; siteList.push(items[i]); }
			}
		}
		function addIpItems(items) {
			for (var i = 0; i < items.length; i++) {
				if (!ipSeen[items[i]]) { ipSeen[items[i]] = true; ipList.push(items[i]); }
			}
		}

		if (r.preset && own(manifestById, r.preset)) {
			var mp = manifestById[r.preset];
			if (mp.canonicalCounts && mp.canonicalCounts.available) {
				loaded = true;
				if (Array.isArray(mp._canonicalSite)) addSiteItems(mp._canonicalSite);
				if (Array.isArray(mp._canonicalIp)) addIpItems(mp._canonicalIp);
			}
		} else if (r.preset && own(customById, r.preset)) {
			loaded = true;
			var cp = normalizeCustomPreset(customById[r.preset], 1);
			addSiteItems(cp.domainStats.canonicalEntries);
			addIpItems(cp.ipStats.canonicalEntries);
		}

		if (r.custom_b64) {
			loaded = true;
			var decoded = base64DecodeUtf8(r.custom_b64);
			addSiteItems(parseDomainRulesText(decoded).canonicalEntries);
			addIpItems(parseIpRulesText(decoded).canonicalEntries);
		}
		if (Array.isArray(r.domains) && r.domains.length) {
			loaded = true;
			addSiteItems(parseDomainRulesText(r.domains.join('\n')).canonicalEntries);
		}
		if (Array.isArray(r.keywords) && r.keywords.length) {
			loaded = true;
			var kwLines = [];
			for (var k = 0; k < r.keywords.length; k++) kwLines.push('keyword:' + r.keywords[k]);
			addSiteItems(parseDomainRulesText(kwLines.join('\n')).canonicalEntries);
		}
		if (Array.isArray(r.ips) && r.ips.length) {
			loaded = true;
			addIpItems(parseIpRulesText(r.ips.join('\n')).canonicalEntries);
		}

		return {
			loaded: loaded,
			domains: siteList,
			domainSet: siteSeen,
			ips: ipList,
			ipSet: ipSeen,
			domainCount: siteList.length,
			ipCount: ipList.length,
			totalCount: siteList.length + ipList.length
		};
	}

	function describeRuleTarget(r, fam, nodeIdx) {
		if (fam === '6') {
			if (r.ipv6_mode === 'inherit') return '继承 IPv4';
			if (r.ipv6_mode === 'direct') return '直连 (DIRECT)';
			if (r.ipv6_mode === 'reject') return '屏蔽 (REJECT)';
			if (r.ipv6_mode === 'follow') return '跟随系统代理';
			var t6 = resolveTargetIdentity(
				r.ipv6_node_id || r.target_node_id,
				r.ipv6_node_uid || r.target_node_uid,
				r.ipv6_node_identity || r.target_node_identity,
				nodeIdx
			);
			return t6 ? t6.label : (r.ipv6_node_id || '未选择节点');
		}
		if (r.action === 'direct') return '直连 (DIRECT)';
		if (r.action === 'reject') return '屏蔽 (REJECT)';
		if (r.action === 'follow') return '跟随系统代理';
		var t4 = resolveTargetIdentity(r.target_node_id, r.target_node_uid, r.target_node_identity, nodeIdx);
		return t4 ? t4.label : (r.target_node_id || '未选择节点');
	}

	function ruleDisplayLabel(r, manifestById, customById) {
		if (r.preset && own(manifestById, r.preset)) return manifestById[r.preset].label;
		if (r.preset && own(customById, r.preset)) return customById[r.preset].label || r.preset;
		return r.remark || r.preset || r.id;
	}

	function knownBuiltInContains(parentId, childId) {
		return own(BUILTIN_CONTAINMENT_GROUPS, parentId) && BUILTIN_CONTAINMENT_GROUPS[parentId].indexOf(childId) !== -1;
	}

	function analyzeOverlaps(rules, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		var list = Array.isArray(rules) ? rules : [];
		var manifestById = isObj(ctx.manifestById) ? ctx.manifestById : {};
		var customById = isObj(ctx.customById) ? ctx.customById : {};
		var nodeIdx = indexNodes(ctx.nodes || []);
		var keptMap = isObj(ctx.keptOrderPairs) ? ctx.keptOrderPairs : {};
		var entry6 = ctx.entry6 !== false;
		var policy6 = ctx.policy6 === 'override' ? 'override' : 'fallback';
		var hasGlobal6Override = policy6 === 'override' && isObj(ctx.global6) && ctx.global6.mode && ctx.global6.mode !== 'follow';

		var normalized = [];
		var materials = [];
		var predictionLimited = false;
		for (var i = 0; i < list.length; i++) {
			var nr = normalizeRule(list[i], i + 1, ctx);
			var mat = extractRuleMaterialSet(nr, ctx);
			if (nr.enabled && nr.preset && own(manifestById, nr.preset) && !mat.loaded) {
				predictionLimited = true;
			}
			normalized.push(nr);
			materials.push(mat);
		}

		var overlaps = [];
		for (var a = 0; a < normalized.length; a++) {
			var ra = normalized[a];
			var ma = materials[a];
			for (var b = a + 1; b < normalized.length; b++) {
				var rb = normalized[b];
				var mb = materials[b];
				var pairKey = ra.id + '->' + rb.id;

				var families = ['4'];
				var ipv6ShadowNote = 'IPv6 同样按当前规则顺序优先匹配靠前规则';
				if (!entry6) {
					ipv6ShadowNote = 'IPv6 入口未开启，当前仅影响 IPv4 匹配序列';
				} else if (hasGlobal6Override && ra.ipv6_mode === 'inherit' && ra.action === 'proxy' && rb.ipv6_mode !== 'inherit') {
					ipv6ShadowNote = 'IPv6 为 override 策略：前置规则仅继承 IPv4 时在 IPv6 跳过，后置显式 IPv6 规则仍独立生效';
				} else {
					families.push('6');
				}

				var earlierInfo = {
					ruleId: ra.id,
					order: a + 1,
					label: ruleDisplayLabel(ra, manifestById, customById),
					preset: ra.preset,
					enabled: ra.enabled,
					action: ra.action,
					target4: describeRuleTarget(ra, '4', nodeIdx),
					ipv6Mode: ra.ipv6_mode,
					target6: describeRuleTarget(ra, '6', nodeIdx)
				};
				var laterInfo = {
					ruleId: rb.id,
					order: b + 1,
					label: ruleDisplayLabel(rb, manifestById, customById),
					preset: rb.preset,
					enabled: rb.enabled,
					action: rb.action,
					target4: describeRuleTarget(rb, '4', nodeIdx),
					ipv6Mode: rb.ipv6_mode,
					target6: describeRuleTarget(rb, '6', nodeIdx)
				};

				/* 1. Duplicate preset detection (works even without loaded raw asset files in browser!). */
				if (ra.preset && rb.preset && ra.preset === rb.preset) {
					var dupCount = ma.loaded ? ma.domainCount : (own(manifestById, ra.preset) ? manifestById[ra.preset].manifestCounts.site : 0);
					overlaps.push({
						pairKey: pairKey,
						kind: 'duplicate_preset',
						label: '重复合集引用',
						disclaimer: '两条规则引用了同一个合集标识（非流量命中率），靠后规则在相同地址族下通常被前置规则完全覆盖',
						isTrafficHitRate: false,
						autoReordered: false,
						estimatedFromManifest: !ma.loaded,
						active: ra.enabled && rb.enabled,
						keptOrder: Boolean(keptMap[pairKey]),
						domainOverlapCount: dupCount,
						laterDomainTotal: dupCount,
						earlierDomainTotal: dupCount,
						domainRatioText: dupCount + '/' + dupCount,
						fullDomainShadow: true,
						ipOverlapCount: ma.loaded ? ma.ipCount : (own(manifestById, ra.preset) ? manifestById[ra.preset].manifestCounts.ip : 0),
						laterIpTotal: ma.loaded ? ma.ipCount : (own(manifestById, ra.preset) ? manifestById[ra.preset].manifestCounts.ip : 0),
						earlierIpTotal: ma.loaded ? ma.ipCount : (own(manifestById, ra.preset) ? manifestById[ra.preset].manifestCounts.ip : 0),
						sampleDomains: ma.domains.slice(0, 8),
						sampleIps: ma.ips.slice(0, 8),
						families: families,
						ipv6ShadowNote: ipv6ShadowNote,
						earlier: earlierInfo,
						later: laterInfo,
						actions: [
							{action: 'move_before', label: '将靠后规则移到前面', fromRuleId: rb.id, beforeRuleId: ra.id},
							{action: 'keep_order', label: '保持当前顺序', pairKey: pairKey}
						]
					});
					continue;
				}

				/* 2. Exact canonical domain/IP line intersection when real materials are loaded. */
				if ((ma.domainCount > 0 || ma.ipCount > 0) && (mb.domainCount > 0 || mb.ipCount > 0)) {
					var domainShared = [];
					for (var d = 0; d < mb.domains.length; d++) {
						if (ma.domainSet[mb.domains[d]]) domainShared.push(mb.domains[d]);
					}
					var ipShared = [];
					for (var p = 0; p < mb.ips.length; p++) {
						if (ma.ipSet[mb.ips[p]]) ipShared.push(mb.ips[p]);
					}
					if (domainShared.length === 0 && ipShared.length === 0) continue;

					var fullDomainShadow = mb.domainCount > 0 && domainShared.length === mb.domainCount;
					overlaps.push({
						pairKey: pairKey,
						kind: 'potential_shadowing',
						label: '潜在遮蔽 / 规则重叠',
						disclaimer: '仅反映规则集静态重叠范围，不代表真实流量命中率',
						isTrafficHitRate: false,
						autoReordered: false,
						estimatedFromManifest: false,
						active: ra.enabled && rb.enabled,
						keptOrder: Boolean(keptMap[pairKey]),
						domainOverlapCount: domainShared.length,
						laterDomainTotal: mb.domainCount,
						earlierDomainTotal: ma.domainCount,
						domainRatioText: domainShared.length + '/' + mb.domainCount,
						fullDomainShadow: fullDomainShadow,
						ipOverlapCount: ipShared.length,
						laterIpTotal: mb.ipCount,
						earlierIpTotal: ma.ipCount,
						sampleDomains: domainShared.slice(0, 8),
						sampleIps: ipShared.slice(0, 8),
						families: families,
						ipv6ShadowNote: ipv6ShadowNote,
						earlier: earlierInfo,
						later: laterInfo,
						actions: [
							{action: 'move_before', label: '将靠后规则移到前面', fromRuleId: rb.id, beforeRuleId: ra.id},
							{action: 'keep_order', label: '保持当前顺序', pairKey: pairKey}
						]
					});
					continue;
				}

				/* 3. Browser manifest-level static containment hint when raw files are not loaded. */
				if ((!ma.loaded || !mb.loaded) && ra.preset && rb.preset) {
					var parentFirst = knownBuiltInContains(ra.preset, rb.preset);
					var childFirst = knownBuiltInContains(rb.preset, ra.preset);
					if (parentFirst || childFirst) {
						var mpA = own(manifestById, ra.preset) ? manifestById[ra.preset] : null;
						var mpB = own(manifestById, rb.preset) ? manifestById[rb.preset] : null;
						var estChildCount = parentFirst
							? (mpB ? mpB.manifestCounts.site : 0)
							: (mpA ? mpA.manifestCounts.site : 0);
						var estLaterTotal = mpB ? mpB.manifestCounts.site : 0;
						overlaps.push({
							pairKey: pairKey,
							kind: 'potential_shadowing',
							label: '潜在遮蔽 / 规则重叠（清单级提示）',
							disclaimer: '当前浏览器未加载规则文件，按内置合集包含关系提示潜在重叠（非流量命中率），精确条数以路由器端为准',
							isTrafficHitRate: false,
							autoReordered: false,
							estimatedFromManifest: true,
							active: ra.enabled && rb.enabled,
							keptOrder: Boolean(keptMap[pairKey]),
							domainOverlapCount: estChildCount,
							laterDomainTotal: estLaterTotal,
							earlierDomainTotal: mpA ? mpA.manifestCounts.site : 0,
							domainRatioText: estChildCount + '/' + estLaterTotal,
							fullDomainShadow: parentFirst,
							ipOverlapCount: 0,
							laterIpTotal: mpB ? mpB.manifestCounts.ip : 0,
							earlierIpTotal: mpA ? mpA.manifestCounts.ip : 0,
							sampleDomains: [],
							sampleIps: [],
							families: families,
							ipv6ShadowNote: ipv6ShadowNote,
							earlier: earlierInfo,
							later: laterInfo,
							actions: [
								{action: 'move_before', label: '将靠后规则移到前面', fromRuleId: rb.id, beforeRuleId: ra.id},
								{action: 'keep_order', label: '保持当前顺序', pairKey: pairKey}
							]
						});
					}
				}
			}
		}

		return {
			count: overlaps.length,
			activeCount: overlaps.filter(function(o) { return o.active; }).length,
			duplicateCount: overlaps.filter(function(o) { return o.kind === 'duplicate_preset'; }).length,
			shadowingCount: overlaps.filter(function(o) { return o.kind === 'potential_shadowing'; }).length,
			predictionLimited: predictionLimited,
			isTrafficHitRate: false,
			autoReordered: false,
			items: overlaps
		};
	}

	function safeAssetSlug(name) {
		var s = lower(String(name || 'asset')).replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
		return s || 'asset';
	}

	function buildRoutesSnapshot(state, opts) {
		opts = isObj(opts) ? opts : {};
		var nodes = Array.isArray(state.nodes) ? deepClone(state.nodes) : [];
		var nodeIdx = indexNodes(nodes);
		var customPresets = Array.isArray(state.customPresets) ? state.customPresets.map(serializeCustomPreset) : [];
		var customMap = Object.create(null);
		var manifestItems = state.manifestInfo ? state.manifestInfo.items : [];
		var manifestById = state.manifestInfo ? state.manifestInfo.byId : {};
		var i;
		for (i = 0; i < customPresets.length; i++) customMap[customPresets[i].id] = customPresets[i];

		var presetDefs = {};
		var siteAssets = {};
		var ipAssets = {};
		var predictionLimited = false;
		var maxInlineLines = typeof opts.maxInlineAssetLines === 'number' ? opts.maxInlineAssetLines : DEFAULT_MAX_INLINE_ASSET_LINES;
		var sampleCap = typeof opts.largeAssetSampleLines === 'number' ? opts.largeAssetSampleLines : LARGE_ASSET_COMPILE_SAMPLE_LINES;

		var usedPresets = Object.create(null);
		var rulesList = Array.isArray(state.rules) ? state.rules : [];
		for (i = 0; i < rulesList.length; i++) {
			var prId = trim(rulesList[i] && rulesList[i].preset ? rulesList[i].preset : '');
			if (prId) usedPresets[prId] = true;
		}
		var usedSiteKeys = Object.create(null);
		var usedIpKeys = Object.create(null);
		var siteKeyNeedsSymbolic = Object.create(null);

		for (i = 0; i < manifestItems.length; i++) {
			var mp = manifestItems[i];
			if (!usedPresets[mp.id]) continue;
			presetDefs[mp.id] = {
				id: mp.id,
				site: mp.site_assets.slice(),
				ip: mp.ip_assets.slice()
			};
			var sIdx;
			for (sIdx = 0; sIdx < mp.site_assets.length; sIdx++) {
				usedSiteKeys[mp.site_assets[sIdx]] = true;
				if (mp.manifestCounts.site > 0) siteKeyNeedsSymbolic[mp.site_assets[sIdx]] = true;
			}
			for (sIdx = 0; sIdx < mp.ip_assets.length; sIdx++) usedIpKeys[mp.ip_assets[sIdx]] = true;
			if (isObj(state.assetMaterials) && isObj(state.assetMaterials.presets) && isObj(state.assetMaterials.presets[mp.id])) {
				var pm = state.assetMaterials.presets[mp.id];
				if (pm.domains !== undefined) presetDefs[mp.id].domains = pm.domains;
				if (pm.ips !== undefined) presetDefs[mp.id].ips = pm.ips;
				if (pm.text !== undefined) presetDefs[mp.id].text = pm.text;
			}
		}

		var srcSites = isObj(state.assetMaterials)
			? (isObj(state.assetMaterials.siteAssets) ? state.assetMaterials.siteAssets
				: (isObj(state.assetMaterials.site) ? state.assetMaterials.site : {}))
			: {};
		var srcIps = isObj(state.assetMaterials)
			? (isObj(state.assetMaterials.ipAssets) ? state.assetMaterials.ipAssets
				: (isObj(state.assetMaterials.ip) ? state.assetMaterials.ip : {}))
			: {};

		Object.keys(usedSiteKeys).forEach(function(k) {
			if (own(srcSites, k) && srcSites[k] !== undefined && srcSites[k] !== null) {
				var rawVal = srcSites[k];
				var lines = Array.isArray(rawVal) ? rawVal : rawAssetText(rawVal).split('\n');
				if (lines.length <= maxInlineLines) {
					siteAssets[k] = rawVal;
				} else {
					/* Keep large presets (>512 lines) in #108 dns4/dns6 via bounded real canonical sample without O(N^2) blowup. */
					var parsed = parseDomainRulesText(rawAssetText(rawVal));
					siteAssets[k] = parsed.canonicalEntries.slice(0, sampleCap);
					predictionLimited = true;
				}
			} else if (siteKeyNeedsSymbolic[k]) {
				/* Browser mode without raw .txt assets: symbolic non-colliding domain keeps #108 dns4/dns6 accurate and marks predictionLimited. */
				siteAssets[k] = ['domain:preset-' + safeAssetSlug(k) + '.fss4-symbolic.invalid'];
				predictionLimited = true;
			}
		});

		Object.keys(usedIpKeys).forEach(function(k) {
			if (own(srcIps, k) && srcIps[k] !== undefined && srcIps[k] !== null) {
				var rawIp = srcIps[k];
				var ipLines = Array.isArray(rawIp) ? rawIp : rawAssetText(rawIp).split('\n');
				if (ipLines.length <= maxInlineLines) {
					ipAssets[k] = rawIp;
				} else {
					var parsedIp = parseIpRulesText(rawAssetText(rawIp));
					ipAssets[k] = parsedIp.canonicalEntries.slice(0, sampleCap);
					predictionLimited = true;
				}
			}
		});

		var compiledRules = [];
		var refs = [];
		var cleanKv = sanitizeKvForShunt(state.kv);

		/* System node reference: NEVER fall back silently to nodes[0]! Only resolve from explicit systemRef or saved current node key. */
		if (state.systemRef) {
			refs.push(deepClone(state.systemRef));
		} else {
			var savedSysRaw = state.schema === 2
				? trim(cleanKv.fss_node_current || '')
				: trim(cleanKv.ssconf_basic_node || '');
			var savedSysIdent = trim(cleanKv.fss_node_current_identity || cleanKv.fss_current_node_identity || '');
			if (savedSysRaw || savedSysIdent) {
				var sysRes = resolveTargetIdentity(savedSysRaw, null, savedSysIdent, nodeIdx);
				refs.push({
					owner: 'sys',
					role: 'system',
					family: 'both',
					active: true,
					binding: 'fixed',
					uid: sysRes ? sysRes.uid : null,
					locator: sysRes ? sysRes.locator : null,
					front: 'inherit',
					frontUid: null
				});
			}
		}

		var fb = isObj(state.fallback) ? state.fallback : {binding: 'follow', targetUid: null, locator: null};
		var resolvedFallback = deepClone(fb);
		var fbBinding = lower(fb.binding || fb.action || 'follow');
		if (fbBinding === 'direct' || fbBinding === 'reject' || fbBinding === 'follow') {
			refs.push({
				owner: 'def', role: 'fallback', family: 'both', active: true,
				binding: fbBinding, uid: null, locator: null, front: 'inherit', frontUid: null
			});
		} else {
			var fbHasExplicitIdent = Boolean(trim(fb.targetIdentity || fb.identity || ''));
			var fbResolved = resolveTargetIdentity(
				fb.locator !== undefined ? fb.locator : fb.target,
				fb.targetUid || fb.uid,
				fb.targetIdentity || fb.identity,
				nodeIdx
			);
			var fbOk = Boolean(fbResolved && fbResolved.resolved);
			var fbUid = fbOk ? fbResolved.uid : (fbHasExplicitIdent ? null : (fb.targetUid || fb.uid || null));
			var fbLoc = fbOk ? fbResolved.locator : (fbHasExplicitIdent ? null : (fb.locator !== undefined ? fb.locator : null));
			refs.push({
				owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed',
				uid: fbUid,
				locator: fbLoc,
				front: 'inherit', frontUid: null
			});
			resolvedFallback.targetUid = fbUid;
			resolvedFallback.uid = fbUid;
			resolvedFallback.locator = fbLoc;
			delete resolvedFallback.target;
			if (!fbOk && fbHasExplicitIdent) resolvedFallback.mismatch = true;
		}

		var resolvedGlobal6 = isObj(state.global6) ? deepClone(state.global6) : {mode: 'follow'};
		var g6ResolvedLoc = null;
		var g6IsFixed = false;
		if (isObj(state.global6) && state.global6.mode && state.global6.mode !== 'follow') {
			var g6m = state.global6.mode === 'node' ? 'fixed' : state.global6.mode;
			var g6HasExplicitIdent = Boolean(trim(state.global6.identity || ''));
			var g6r = g6m === 'fixed'
				? resolveTargetIdentity(
					state.global6.locator !== undefined ? state.global6.locator : state.global6.target,
					state.global6.targetUid || state.global6.uid,
					state.global6.identity,
					nodeIdx
				)
				: null;
			var g6Ok = Boolean(g6r && g6r.resolved);
			var g6Uid = g6Ok ? g6r.uid : (g6HasExplicitIdent ? null : (state.global6.targetUid || state.global6.uid || null));
			var g6Loc = g6Ok ? g6r.locator : null;
			refs.push({
				owner: 'sys', role: 'ipv6', family: '6', active: true, binding: g6m,
				uid: g6Uid,
				locator: g6Loc,
				front: 'inherit', frontUid: null
			});
			if (g6m === 'fixed') {
				g6IsFixed = true;
				g6ResolvedLoc = g6Loc;
				resolvedGlobal6.targetUid = g6Uid;
				resolvedGlobal6.uid = g6Uid;
				resolvedGlobal6.locator = g6Loc;
				delete resolvedGlobal6.target;
				delete resolvedGlobal6.nodeId;
				if (!g6Ok && g6HasExplicitIdent) resolvedGlobal6.mismatch = true;
			}
		}

		var normCtx = {manifestById: manifestById, customById: customMap};
		for (i = 0; i < rulesList.length; i++) {
			var r = normalizeRule(rulesList[i], i + 1, normCtx);
			var isBroken = r.status === 'pending_repair' || r.status === 'disabled_pending_repair';
			var ruleObj = {
				id: r.id,
				enabled: r.enabled ? 1 : 0,
				source: r.source,
				preset: isBroken ? '' : r.preset,
				custom_b64: r.preset ? '' : r.custom_b64,
				target_node_id: r.target_node_id,
				target_node_identity: r.target_node_identity,
				dialer_node_id: r.dialer_node_id,
				ipv6_mode: r.ipv6_mode,
				ipv6_node_id: r.ipv6_node_id,
				ipv6_node_identity: r.ipv6_node_identity,
				ipv6_dialer_node_id: r.ipv6_dialer_node_id
			};
			if (Array.isArray(r.domains)) ruleObj.domains = r.domains.slice();
			if (Array.isArray(r.ips)) ruleObj.ips = r.ips.slice();
			if (Array.isArray(r.keywords)) ruleObj.keywords = r.keywords.slice();
			compiledRules.push(ruleObj);

			var b4 = r.action === 'proxy' ? 'fixed' : r.action;
			var t4 = b4 === 'fixed' ? resolveTargetIdentity(r.target_node_id, r.target_node_uid, r.target_node_identity, nodeIdx) : null;
			var f4Kind = r.dialer_node_id ? (r.dialer_node_id.toUpperCase() === 'NONE' ? 'none' : 'fixed') : 'inherit';
			var f4Res = f4Kind === 'fixed' ? resolveTargetIdentity(r.dialer_node_id, null, r.dialer_node_identity, nodeIdx) : null;
			refs.push({
				owner: r.id, role: 'service', family: '4', active: r.enabled, binding: b4,
				uid: t4 ? t4.uid : (b4 === 'fixed' ? (r.target_node_uid || null) : null),
				locator: t4 ? t4.locator : (b4 === 'fixed' && !r.target_node_identity && /^[0-9]+$/.test(r.target_node_id) ? Number(r.target_node_id) : null),
				front: f4Kind,
				frontUid: f4Res ? f4Res.uid : null
			});

			var b6 = r.ipv6_mode === 'node' ? 'fixed' : r.ipv6_mode;
			var t6 = b6 === 'fixed'
				? resolveTargetIdentity(
					r.ipv6_node_id || r.target_node_id,
					r.ipv6_node_uid || r.target_node_uid,
					r.ipv6_node_identity || r.target_node_identity,
					nodeIdx
				)
				: null;
			var f6Kind = r.ipv6_dialer_node_id ? (r.ipv6_dialer_node_id.toUpperCase() === 'NONE' ? 'none' : 'fixed') : 'inherit';
			var f6Res = f6Kind === 'fixed' ? resolveTargetIdentity(r.ipv6_dialer_node_id, null, r.ipv6_dialer_node_identity, nodeIdx) : null;
			refs.push({
				owner: r.id, role: 'service', family: '6', active: r.enabled, binding: b6,
				uid: t6 ? t6.uid : (b6 === 'fixed' ? (r.ipv6_node_uid || null) : null),
				locator: t6 ? t6.locator : (b6 === 'fixed' && !r.ipv6_node_identity && /^[0-9]+$/.test(r.ipv6_node_id) ? Number(r.ipv6_node_id) : null),
				front: f6Kind,
				frontUid: f6Res ? f6Res.uid : null
			});
		}

		var effEntry6 = opts.entry6 !== undefined ? Boolean(opts.entry6) : (state.entry6 !== false);
		var effNodeV4Only = opts.nodeV4Only !== undefined ? Boolean(opts.nodeV4Only) : Boolean(state.nodeV4Only);
		var effPolicy6 = opts.policy6 || (state.policy6 === 'override' ? 'override' : 'fallback');
		var effResolver = opts.resolver || state.resolver || 'china';

		var kv = deepClone(cleanKv);
		kv.ss_basic_mode = String(state.mode || kv.ss_basic_mode || '7');
		kv.ss_basic_proxy_ipv6 = effEntry6 ? '1' : '0';
		kv.ss_basic_node_ipv4_only = effNodeV4Only ? '1' : '0';
		kv.ss_basic_proxy_ipv6_priority = effPolicy6;
		if (fbBinding === 'direct') kv.ss_basic_shunt_default_node = 'DIRECT';
		else if (fbBinding === 'reject') kv.ss_basic_shunt_default_node = 'REJECT';
		else if (fbBinding === 'follow') kv.ss_basic_shunt_default_node = 'FOLLOW';
		else if (resolvedFallback.locator !== undefined && resolvedFallback.locator !== null) kv.ss_basic_shunt_default_node = String(resolvedFallback.locator);
		else kv.ss_basic_shunt_default_node = '';
		if (g6IsFixed) {
			kv.ss_basic_proxy_ipv6_node = g6ResolvedLoc !== null ? String(g6ResolvedLoc) : '';
		}
		kv.ss_basic_shunt_custom_presets = encodeCustomPresetsPayload(customPresets);

		var epoch = deepClone(isObj(state.epoch) ? state.epoch : {
			bootId: 'B1',
			wanEpoch: 1,
			runEpoch: 1,
			savedRevision: 1,
			loadedRevision: 1,
			resourceDigest: state.manifestInfo ? state.manifestInfo.digest.slice(0, 32) : 'rules1',
			capabilityDigest: 'cap1'
		});
		if (opts.epochOverride && isObj(opts.epochOverride)) {
			Object.keys(opts.epochOverride).forEach(function(k) { epoch[k] = opts.epochOverride[k]; });
		}

		var snapshotId = String(opts.snapshotId || state.snapshotId || 'SHUNT87');
		var capsObj = isObj(state.capabilities)
			? extendObj({}, deepClone(state.capabilities), {entry6: effEntry6})
			: {udp: true, ext: true, mangle: true, entry6: effEntry6};

		var snap = {
			snapshotId: snapshotId,
			epoch: epoch,
			schema: state.schema === 1 ? 1 : 2,
			edition: state.edition === 'lite' ? 'lite' : 'full',
			nodes: nodes,
			refs: refs,
			rules: compiledRules,
			presets: presetDefs,
			customPresets: customPresets,
			siteAssets: siteAssets,
			ipAssets: ipAssets,
			global6: resolvedGlobal6,
			fallback: resolvedFallback,
			kv: kv,
			acl: isObj(state.acl) ? deepClone(state.acl) : {rows: [], mainMode: Number(kv.ss_basic_mode) || 7, dnsHijack: true},
			capabilities: capsObj
		};
		if (state.special) snap.special = deepClone(state.special);
		if (state.wan6 !== undefined) snap.wan6 = deepClone(state.wan6);
		if (state.wan6Ready !== undefined) snap.wan6Ready = state.wan6Ready;
		if (state.dnsRecords) snap.dnsRecords = deepClone(state.dnsRecords);
		if (state.cacheAAAA) snap.cacheAAAA = deepClone(state.cacheAAAA);
		var mergedExtras = isObj(state.extras) ? deepClone(state.extras) : {};
		var RefsApi = opts.refsApi || state.refsApi || DefaultRefs || (root && root.Fss4Refs) || null;
		for (var exi = 0; exi < nodes.length; exi++) {
			var exn = nodes[exi];
			if (!isObj(exn)) continue;
			var exLoc = exn.locator !== undefined && exn.locator !== null ? exn.locator : (exn._id !== undefined ? exn._id : exn.id);
			if (exLoc === undefined || exLoc === null || !/^[0-9]+$/.test(String(exLoc))) continue;
			var exKey = String(exLoc);
			var lm = (RefsApi && typeof RefsApi.l3MetaForNode === 'function') ? RefsApi.l3MetaForNode(exn, mergedExtras) : null;
			if (lm && lm.isL3) {
				var curEx = isObj(mergedExtras[exKey]) ? mergedExtras[exKey] : {};
				curEx.l3Proto = lm.proto;
				if (lm.masqueMode) curEx.masqueMode = lm.masqueMode;
				if (lm.masqueAlpn) curEx.masqueAlpn = lm.masqueAlpn;
				curEx.l3V6Ready = lm.v6Ready;
				if (lm.mtu !== null && lm.mtu !== undefined) curEx.wgMtu = lm.mtu;
				if (lm.hasFinalMask) curEx.l3HasFm = true;
				if (exn.customL3Proto) curEx.customL3Proto = exn.customL3Proto;
				mergedExtras[exKey] = curEx;
			}
		}
		if (Object.keys(mergedExtras).length > 0) snap.extras = mergedExtras;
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

	function compileRoutes(state, opts) {
		opts = isObj(opts) ? opts : {};
		var Routes = opts.routesApi || state.routesApi || DefaultRoutes;
		var built = buildRoutesSnapshot(state, opts);
		if (Routes && typeof Routes.computeRoutesCompileDetailed === 'function') {
			var det = Routes.computeRoutesCompileDetailed(built.compileData, built.snapshot);
			return {
				available: true,
				envelope: det.env,
				data: det.env && det.env.kind === 'response' ? det.env.data : null,
				table: det.table || null,
				candidate: det.candidate || null,
				meta: det.meta || null,
				snapshot: built.snapshot,
				compileData: built.compileData,
				predictionLimited: built.predictionLimited
			};
		}
		return {
			available: false,
			envelope: null,
			data: null,
			table: null,
			candidate: null,
			meta: null,
			snapshot: built.snapshot,
			compileData: built.compileData,
			predictionLimited: true
		};
	}

	function createShuntRulesManager(opts) {
		opts = isObj(opts) ? opts : {};
		var Routes = opts.routesApi || DefaultRoutes || (root && root.Fss4Routes) || null;
		var rawManifest = Array.isArray(opts.manifest) ? opts.manifest
			: (root && Array.isArray(root.SHUNT_PRESET_MANIFEST) ? root.SHUNT_PRESET_MANIFEST : []);
		var assetMaterials = isObj(opts.assetMaterials) ? deepClone(opts.assetMaterials) : {};
		var assetMeta = isObj(opts.assetMeta) ? deepClone(opts.assetMeta) : {
			version: trim(opts.shuntAssetVersion || '3.6.10-bundled'),
			digest: trim(opts.shuntAssetDigest || ''),
			source: trim(opts.shuntAssetSource || 'shunt_manifest.json.js'),
			bundled: opts.bundled !== undefined ? Boolean(opts.bundled) : true,
			baseRulesVersion: trim(opts.baseRulesVersion || '3.6.10'),
			baseRulesDigest: trim(opts.baseRulesDigest || '')
		};

		var manifestInfoInit = normalizeBuiltInManifest(rawManifest, assetMaterials, assetMeta);

		var savedCustomPresets = [];
		var rawInitCustom = Array.isArray(opts.customPresets) ? opts.customPresets : [];
		var initCustomMap = Object.create(null);
		for (var j = 0; j < rawInitCustom.length; j++) {
			var ncp = normalizeCustomPreset(rawInitCustom[j], j + 1);
			savedCustomPresets.push(ncp);
			initCustomMap[ncp.id] = ncp;
		}

		var savedRules = [];
		var rawInitRules = Array.isArray(opts.rules) ? opts.rules : [];
		var initNormCtx = {manifestById: manifestInfoInit.byId, customById: initCustomMap};
		for (var i = 0; i < rawInitRules.length; i++) {
			savedRules.push(normalizeRule(rawInitRules[i], i + 1, initNormCtx));
		}

		var safeInitKv = sanitizeKvForShunt(opts.kv || {});
		var state = {
			mode: String(opts.mode !== undefined ? opts.mode : (safeInitKv.ss_basic_mode || '7')),
			schema: opts.schema === 1 || String(safeInitKv.fss_data_schema || '') === '1' ? 1 : 2,
			edition: opts.edition === 'lite' || opts.pkgType === 'lite' ? 'lite' : 'full',
			snapshotId: String(opts.snapshotId || 'SHUNT87'),
			nodes: Array.isArray(opts.nodes) ? deepClone(opts.nodes) : [],
			fallback: isObj(opts.fallback) ? deepClone(opts.fallback) : {binding: 'follow', targetUid: null, locator: null},
			global6: isObj(opts.global6) ? deepClone(opts.global6) : {mode: 'follow'},
			acl: isObj(opts.acl) ? deepClone(opts.acl) : {rows: [], mainMode: 7, dnsHijack: true},
			special: opts.special ? deepClone(opts.special) : null,
			systemRef: opts.systemRef ? deepClone(opts.systemRef) : null,
			kv: safeInitKv,
			capabilities: isObj(opts.capabilities) ? deepClone(opts.capabilities) : {udp: true, ext: true, mangle: true, entry6: opts.entry6 !== false},
			entry6: opts.entry6 !== false,
			policy6: opts.policy6 === 'override' ? 'override' : 'fallback',
			resolver: opts.resolver === 'smart' ? 'smart' : 'china',
			nodeV4Only: opts.nodeV4Only === true,
			wan6: opts.wan6 !== undefined ? deepClone(opts.wan6) : undefined,
			wan6Ready: opts.wan6Ready,
			dnsRecords: opts.dnsRecords ? deepClone(opts.dnsRecords) : null,
			cacheAAAA: opts.cacheAAAA ? deepClone(opts.cacheAAAA) : null,
			extras: opts.extras ? deepClone(opts.extras) : null,
			loadedEvidence: opts.loadedEvidence ? deepClone(opts.loadedEvidence) : null,
			routesApi: Routes,
			draftSession: opts.draftSession || opts.draftManager || null,
			unrelatedDrafts: isObj(opts.unrelatedDrafts) ? deepClone(opts.unrelatedDrafts) : {},
			assetMaterials: assetMaterials,
			assetMeta: assetMeta,
			manifestRaw: deepClone(rawManifest),
			manifestInfo: manifestInfoInit,
			savedRules: deepClone(savedRules),
			rules: deepClone(savedRules),
			savedCustomPresets: deepClone(savedCustomPresets),
			customPresets: deepClone(savedCustomPresets),
			epoch: isObj(opts.epoch) ? deepClone(opts.epoch) : {
				bootId: 'B1',
				wanEpoch: 1,
				runEpoch: 1,
				savedRevision: 1,
				loadedRevision: 1,
				resourceDigest: '',
				capabilityDigest: 'cap1'
			},
			keptOrderPairs: Object.create(null),
			highlightedRuleId: null,
			pendingAddPresetId: null,
			libraryQuery: '',
			lastNotice: '',
			ruleSeq: savedRules.length + 1,
			customSeq: savedCustomPresets.length + 1,
			customEditor: {
				selectedId: '__new__',
				isNew: true,
				name: '',
				desc: '',
				policy: 'proxy',
				domains: '',
				ips: '',
				dirty: false,
				editBaseline: null,
				lastError: null
			},
			pendingDeletePreset: null,
			lastCompile: null,
			lastOverlaps: null,
			lastQuota: null,
			stats: {
				writes: 0,
				dbusCalls: 0,
				compiles: 0,
				traces: 0,
				reorders: 0,
				refreshes: 0,
				cancels: 0
			}
		};
		if (!state.epoch.resourceDigest) {
			state.epoch.resourceDigest = state.manifestInfo.digest.slice(0, 32);
		}

		function customByIdMap(list) {
			var map = Object.create(null);
			var arr = list || state.customPresets;
			for (var k = 0; k < arr.length; k++) map[String(arr[k].id)] = arr[k];
			return map;
		}

		function snapshotDraftSessionIntents() {
			if (state.draftSession && typeof state.draftSession.listDrafts === 'function') {
				return canonicalJson(state.draftSession.listDrafts());
			}
			if (state.draftSession && typeof state.draftSession.getIntents === 'function') {
				return canonicalJson(state.draftSession.getIntents());
			}
			return canonicalJson(state.unrelatedDrafts);
		}

		var initialExternalDraftSig = snapshotDraftSessionIntents();

		function isWan6Pending() {
			if (state.wan6Ready === false || state.wan6 === false) return true;
			if (isObj(state.wan6) && (state.wan6.pending === true || state.wan6.ready === false)) return true;
			if (isObj(state.wan6) && state.wan6.wanEpoch !== undefined && state.wan6.wanEpoch !== null && state.wan6.wanEpoch !== state.epoch.wanEpoch) return true;
			return false;
		}

		/* Publish only committed in-memory changes. Never send editor input, DBus
		 * hydration or an echo of the peer's update back to the other manager. */
		var lastRules, lastPresets;
		function shareDraft(fromPeer) {
			var rules = canonicalJson(state.rules);
			var presets = canonicalJson(state.customPresets);
			var send = !fromPeer && lastRules !== undefined && typeof opts.onRuleDraft === 'function';
			var delta = {};
			if (send && lastRules !== rules) delta.rules = deepClone(state.rules);
			if (send && lastPresets !== presets) delta.customPresets = state.customPresets.map(serializeCustomPreset);
			lastRules = rules;
			lastPresets = presets;
			if (delta.rules || delta.customPresets) opts.onRuleDraft(delta);
		}

		function acceptRuleDraft(delta) {
			if (delta.customPresets) {
				state.customPresets = delta.customPresets.map(function(p, i) { return normalizeCustomPreset(p, i + 1); });
			}
			if (delta.rules) {
				var ctx = {manifestById: state.manifestInfo.byId, customById: customByIdMap()};
				var previous = Object.create(null);
				state.rules.forEach(function(r) { previous[r.id] = r; });
				state.rules = delta.rules.map(function(r, i) {
					return normalizeRule(extendObj({}, previous[r.id] || {}, r), i + 1, ctx);
				});
				while (findRuleIndex('rule_' + state.ruleSeq) !== -1) state.ruleSeq++;
			}
			state.pendingDeletePreset = null;
			markMissingPresets(state.rules);
			recompute(true);
		}

		function recompute(fromPeer) {
			if (state.keepContext && state.keepContext !== overlapContext()) {
				state.keptOrderPairs = Object.create(null);
				state.keepContext = null;
			}
			state.stats.compiles += 1;
			var compileRes = compileRoutes(state, {view: 'draft'});
			state.lastCompile = compileRes;
			var compiledRuntimeTargets = (compileRes && compileRes.data && typeof compileRes.data.runtimeTargets === 'number')
				? compileRes.data.runtimeTargets
				: undefined;
			state.lastQuota = computeQuota(state.rules, {
				nodes: state.nodes,
				entry6: state.entry6,
				wan6Pending: isWan6Pending(),
				compiledRuntimeTargets: compiledRuntimeTargets
			});
			state.lastOverlaps = analyzeOverlaps(state.rules, {
				manifestById: state.manifestInfo.byId,
				customById: customByIdMap(),
				nodes: state.nodes,
				keptOrderPairs: state.keptOrderPairs,
				entry6: state.entry6,
				policy6: state.policy6,
				global6: state.global6
			});
			shareDraft(fromPeer);
			return {
				compile: state.lastCompile,
				quota: state.lastQuota,
				overlaps: state.lastOverlaps
			};
		}

		function markMissingPresets(rulesArr, prevManifestById) {
			var manifestById = state.manifestInfo.byId;
			var customMap = customByIdMap();
			var labelToManifestId = Object.create(null);
			for (var m = 0; m < state.manifestInfo.items.length; m++) {
				var mi = state.manifestInfo.items[m];
				if (mi.label && !own(labelToManifestId, mi.label)) labelToManifestId[mi.label] = mi.id;
			}
			var markedIds = [];
			for (var rIdx = 0; rIdx < rulesArr.length; rIdx++) {
				var r = rulesArr[rIdx];
				if (!r.preset) continue;
				if (own(manifestById, r.preset) || own(customMap, r.preset)) {
					if ((r.status === 'pending_repair' || r.status === 'disabled_pending_repair') && r.repairReason === 'PRESET_MISSING_OR_RENAMED') {
						r.status = 'ok';
						r.repairReason = null;
						r.missingPresetId = null;
						r.candidateByLabel = null;
					}
					continue;
				}
				var knownLabel = r.remark || (isObj(prevManifestById) && own(prevManifestById, r.preset) ? prevManifestById[r.preset].label : '');
				r.repairReason = 'PRESET_MISSING_OR_RENAMED';
				r.missingPresetId = r.preset;
				r.candidateByLabel = (knownLabel && own(labelToManifestId, knownLabel)) ? labelToManifestId[knownLabel] : null;
				if (r.enabled) {
					r.status = 'pending_repair';
					markedIds.push(r.id);
				} else {
					r.status = 'disabled_pending_repair';
				}
			}
			return markedIds;
		}

		markMissingPresets(state.rules);
		recompute();

		function findRuleIndex(ruleId) {
			var key = String(ruleId || '');
			for (var idx = 0; idx < state.rules.length; idx++) {
				if (String(state.rules[idx].id) === key) return idx;
			}
			return -1;
		}

		function previewAddRule(ruleInput) {
			var inp = isObj(ruleInput) ? deepClone(ruleInput) : {};
			var nextId = trim(inp.id || '') || ('rule_' + state.ruleSeq);
			var customMap = customByIdMap();
			var normCtx = {manifestById: state.manifestInfo.byId, customById: customMap};
			var candidate = normalizeRule(extendObj({}, inp, {id: nextId}), state.rules.length + 1, normCtx);
			if (candidate.preset && !candidate.remark) {
				candidate.remark = ruleDisplayLabel(candidate, state.manifestInfo.byId, customMap);
			}
			/* Always append to end by default (proxy, direct, AND reject). */
			var insertIndex = (typeof inp.explicitPosition === 'number' && inp.explicitPosition >= 0 && inp.explicitPosition <= state.rules.length)
				? Math.floor(inp.explicitPosition)
				: state.rules.length;
			var nextRules = state.rules.slice(0, insertIndex).concat([candidate], state.rules.slice(insertIndex));
			var quota = computeQuota(nextRules, {
				nodes: state.nodes,
				entry6: state.entry6,
				wan6Pending: isWan6Pending()
			});
			var overlaps = analyzeOverlaps(nextRules, {
				manifestById: state.manifestInfo.byId,
				customById: customMap,
				nodes: state.nodes,
				keptOrderPairs: state.keptOrderPairs,
				entry6: state.entry6,
				policy6: state.policy6,
				global6: state.global6
			});
			var tmpState = extendObj({}, state, {rules: nextRules});
			var compilePreview = compileRoutes(tmpState, {view: 'draft'});

			return {
				rule: candidate,
				insertIndex: insertIndex,
				insertPosition: insertIndex + 1,
				appendedToEnd: insertIndex === state.rules.length,
				totalAfter: nextRules.length,
				quota: quota,
				overlaps: overlaps,
				compile: compilePreview,
				allowed: quota.ok,
				writes: 0
			};
		}

		function addRule(ruleInput, addOpts) {
			addOpts = isObj(addOpts) ? addOpts : {};
			var inp = isObj(ruleInput) ? deepClone(ruleInput) : {};
			var nextId = trim(inp.id || '') || ('rule_' + (state.ruleSeq++));
			if (findRuleIndex(nextId) !== -1) {
				return {ok: false, code: 'DUPLICATE_RULE_ID', ruleId: nextId, writes: 0};
			}
			var prev = previewAddRule(extendObj({}, inp, {id: nextId}));
			if (prev.rule.action === 'proxy' && !trim(prev.rule.target_node_id || '') && !trim(prev.rule.target_node_uid || '') && !trim(prev.rule.target_node_identity || '') && addOpts.allowUnbound !== true) {
				state.lastNotice = '代理规则必须显式选择目标节点，不可留空或自动绑定首个节点。';
				return {
					ok: false,
					code: 'TARGET_SELECTION_REQUIRED',
					notice: state.lastNotice,
					insertPosition: prev.insertPosition,
					writes: 0
				};
			}
			if (!prev.allowed && addOpts.allowOverQuota !== true) {
				var blockCode = prev.quota.rowLimitExceeded ? 'ROW_LIMIT' : 'TARGET_LIMIT';
				state.lastNotice = blockCode === 'ROW_LIMIT'
					? ('规则数量已达上限 ' + MAX_STORED_RULES + ' 条（含已禁用规则），请先删除或清理后再添加。')
					: ('已启用代理目标已达上限 ' + MAX_ENABLED_TARGETS + ' 个（双栈去重），请先复用已有目标或禁用/合并规则。');
				return {
					ok: false,
					code: blockCode,
					quota: prev.quota,
					insertPosition: prev.insertPosition,
					truncated: false,
					writes: 0
				};
			}
			state.rules.splice(prev.insertIndex, 0, prev.rule);
			state.pendingAddPresetId = null;
			state.highlightedRuleId = prev.rule.id;
			var rc = recompute();
			state.lastNotice = '已将规则“' + ruleDisplayLabel(prev.rule, state.manifestInfo.byId, customByIdMap()) + '”插入第 ' + (prev.insertIndex + 1) + ' 位（草稿）。';
			return {
				ok: true,
				rule: deepClone(prev.rule),
				insertIndex: prev.insertIndex,
				insertPosition: prev.insertIndex + 1,
				appendedToEnd: prev.appendedToEnd,
				quota: rc.quota,
				overlaps: rc.overlaps,
				compile: rc.compile,
				writes: 0
			};
		}

		function updateRule(ruleId, patch) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var current = state.rules[idx];
			var merged = extendObj({}, current, isObj(patch) ? deepClone(patch) : {}, {id: current.id});
			state.rules[idx] = normalizeRule(merged, idx + 1, {manifestById: state.manifestInfo.byId, customById: customByIdMap()});
			markMissingPresets(state.rules);
			var rc = recompute();
			return {ok: true, rule: deepClone(state.rules[idx]), order: idx + 1, quota: rc.quota, compile: rc.compile, writes: 0};
		}

		function toggleRuleEnabled(ruleId, enabled) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			state.rules[idx].enabled = enabled === undefined ? !state.rules[idx].enabled : normalizeEnabled(enabled);
			markMissingPresets(state.rules);
			var rc = recompute();
			return {
				ok: true,
				rule: deepClone(state.rules[idx]),
				quota: rc.quota,
				overlaps: rc.overlaps,
				compile: rc.compile,
				writes: 0
			};
		}

		function deleteRule(ruleId) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var removed = state.rules.splice(idx, 1)[0];
			if (state.highlightedRuleId === removed.id) state.highlightedRuleId = null;
			var rc = recompute();
			var pre = precheck();
			return {
				ok: true,
				removed: deepClone(removed),
				quota: rc.quota,
				overlaps: rc.overlaps,
				compile: rc.compile,
				precheck: pre,
				writes: 0
			};
		}

		function moveRuleToIndex(ruleId, targetIndex) {
			var fromIdx = findRuleIndex(ruleId);
			if (fromIdx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var clamped = Math.max(0, Math.min(state.rules.length - 1, Math.floor(targetIndex)));
			if (fromIdx === clamped) {
				return {ok: true, moved: false, fromIndex: fromIdx, toIndex: clamped, orderIds: getRuleOrderIds(), compile: state.lastCompile, writes: 0};
			}
			var item = state.rules.splice(fromIdx, 1)[0];
			state.rules.splice(clamped, 0, item);
			state.stats.reorders += 1;
			state.highlightedRuleId = item.id;
			var rc = recompute();
			return {
				ok: true,
				moved: true,
				fromIndex: fromIdx,
				toIndex: clamped,
				orderIds: getRuleOrderIds(),
				compile: rc.compile,
				overlaps: rc.overlaps,
				quota: rc.quota,
				writes: 0
			};
		}

		function moveRuleUp(ruleId) {
			var idx = findRuleIndex(ruleId);
			if (idx <= 0) return {ok: idx === 0, moved: false, orderIds: getRuleOrderIds(), writes: 0};
			return moveRuleToIndex(ruleId, idx - 1);
		}

		function moveRuleDown(ruleId) {
			var idx = findRuleIndex(ruleId);
			if (idx === -1 || idx >= state.rules.length - 1) return {ok: idx !== -1, moved: false, orderIds: getRuleOrderIds(), writes: 0};
			return moveRuleToIndex(ruleId, idx + 1);
		}

		function moveRuleBefore(ruleId, beforeRuleId) {
			var fromIdx = findRuleIndex(ruleId);
			var targetIdx = findRuleIndex(beforeRuleId);
			if (fromIdx === -1 || targetIdx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var item = state.rules.splice(fromIdx, 1)[0];
			var newTargetIdx = findRuleIndex(beforeRuleId);
			state.rules.splice(newTargetIdx, 0, item);
			state.stats.reorders += 1;
			state.highlightedRuleId = item.id;
			var rc = recompute();
			return {
				ok: true,
				moved: true,
				orderIds: getRuleOrderIds(),
				compile: rc.compile,
				overlaps: rc.overlaps,
				writes: 0
			};
		}

		function reorderRules(orderedIds) {
			if (!Array.isArray(orderedIds) || orderedIds.length !== state.rules.length) {
				return {ok: false, code: 'INVALID_ORDER', writes: 0};
			}
			var byId = Object.create(null);
			var k;
			for (k = 0; k < state.rules.length; k++) byId[String(state.rules[k].id)] = state.rules[k];
			var next = [];
			var seen = Object.create(null);
			for (k = 0; k < orderedIds.length; k++) {
				var id = String(orderedIds[k]);
				if (!own(byId, id) || seen[id]) return {ok: false, code: 'INVALID_ORDER', writes: 0};
				seen[id] = true;
				next.push(byId[id]);
			}
			state.rules = next;
			state.stats.reorders += 1;
			var rc = recompute();
			return {ok: true, moved: true, orderIds: getRuleOrderIds(), compile: rc.compile, overlaps: rc.overlaps, writes: 0};
		}

		function getRuleOrderIds() {
			return state.rules.map(function(r) { return r.id; });
		}

		function overlapContext() {
			return sha256Hex([state.rules, state.customPresets, state.manifestInfo.digest, state.manifestInfo.version,
				state.entry6, state.policy6, state.global6]);
		}

		function acknowledgeOverlapKeepOrder(pairKey) {
			if (!pairKey || !state.lastOverlaps.items.some(function(item) { return item.pairKey === pairKey; })) return false;
			state.keepContext = overlapContext();
			state.keptOrderPairs[String(pairKey)] = true;
			recompute();
			return true;
		}

		function getPresetReferences(presetId) {
			var pid = String(presetId || '');
			var out = [];
			for (var idx = 0; idx < state.rules.length; idx++) {
				if (String(state.rules[idx].preset || '') === pid) {
					out.push(deepClone(extendObj({}, state.rules[idx], {order: idx + 1})));
				}
			}
			return out;
		}

		function selectBuiltInPreset(presetId, selectOpts) {
			selectOpts = isObj(selectOpts) ? selectOpts : {};
			var pid = trim(presetId || '');
			if (!own(state.manifestInfo.byId, pid)) {
				return {ok: false, code: 'PRESET_NOT_FOUND', presetId: pid, created: false, writes: 0};
			}
			var existing = getPresetReferences(pid);
			if (existing.length > 0 && selectOpts.allowDuplicate !== true) {
				state.highlightedRuleId = existing[0].id;
				state.lastNotice = '内置合集“' + state.manifestInfo.byId[pid].label + '”已存在于规则列表第 ' + existing[0].order + ' 位，已高亮定位，未重复添加。';
				return {
					ok: true,
					action: 'highlight_existing',
					presetId: pid,
					existingRuleIds: existing.map(function(x) { return x.id; }),
					targetRuleId: existing[0].id,
					targetOrder: existing[0].order,
					created: false,
					notice: state.lastNotice,
					writes: 0
				};
			}
			var presetEntry = state.manifestInfo.byId[pid];
			var explicitAction = selectOpts.action ? normalizeAction(selectOpts.action, '') : null;

			/* Neutral presets (e.g. connectivity-check) require explicit user action selection — NEVER force proxy/nodes[0]! */
			if (presetEntry.policy === 'neutral' && !explicitAction) {
				state.pendingAddPresetId = pid;
				state.lastNotice = '内置合集“' + presetEntry.label + '”为中性合集（neutral），请显式选择动作（代理 / 直连 / 屏蔽）与出口后再添加到末尾。';
				return {
					ok: false,
					action: 'require_explicit_choice',
					code: 'EXPLICIT_ACTION_REQUIRED',
					presetId: pid,
					policy: 'neutral',
					allowedActions: ['proxy', 'direct', 'reject'],
					created: false,
					notice: state.lastNotice,
					writes: 0
				};
			}

			var action = explicitAction || (presetEntry.policy === 'direct' ? 'direct' : (presetEntry.policy === 'reject' ? 'reject' : 'proxy'));
			var explicitTarget = trim(selectOpts.target_node_id || selectOpts.target_node_uid || '');
			/* Proxy presets NEVER silently fall back to nodes[0] — require explicit target selection! */
			if (action === 'proxy' && !explicitTarget) {
				state.pendingAddPresetId = pid;
				state.lastNotice = '内置合集“' + presetEntry.label + '”建议走代理，请先在规则页显式选择目标节点后再追加至末尾（不自动绑定首个节点）。';
				return {
					ok: false,
					action: 'require_target_selection',
					code: 'TARGET_SELECTION_REQUIRED',
					presetId: pid,
					recommendedAction: 'proxy',
					created: false,
					notice: state.lastNotice,
					writes: 0
				};
			}

			var nodeIdx = indexNodes(state.nodes);
			var targetInfo = action === 'proxy' ? resolveTargetIdentity(selectOpts.target_node_id, selectOpts.target_node_uid, selectOpts.target_node_identity, nodeIdx) : null;
			var res = addRule({
				source: 'builtin',
				presetKind: 'builtin',
				preset: pid,
				action: action,
				target_node_id: action === 'direct' ? 'DIRECT' : (action === 'reject' ? 'REJECT' : (selectOpts.target_node_id || '')),
				target_node_uid: targetInfo && targetInfo.uid ? targetInfo.uid : (selectOpts.target_node_uid || ''),
				target_node_identity: targetInfo && targetInfo.identity ? targetInfo.identity : (selectOpts.target_node_identity || ''),
				explicitPosition: selectOpts.explicitPosition,
				remark: presetEntry.label
			});
			if (res.ok) state.pendingAddPresetId = null;
			return extendObj({}, res, {
				action: res.ok ? 'appended' : 'blocked',
				presetId: pid,
				created: Boolean(res.ok)
			});
		}

		function repairRulePreset(ruleId, spec) {
			spec = isObj(spec) ? spec : {};
			var idx = findRuleIndex(ruleId);
			if (idx === -1) return {ok: false, code: 'RULE_NOT_FOUND', writes: 0};
			var act = lower(trim(spec.action || ''));
			if (act === 'delete') return deleteRule(ruleId);
			if (act === 'disable') {
				/* Disabling a broken-preset rule clears its blocking precheck status so valid rules aren't deadlocked. */
				state.rules[idx].enabled = false;
				if (state.rules[idx].status === 'pending_repair') {
					state.rules[idx].status = 'disabled_pending_repair';
				}
				var rcDis = recompute();
				return {
					ok: true,
					rule: deepClone(state.rules[idx]),
					quota: rcDis.quota,
					compile: rcDis.compile,
					precheck: precheck(),
					writes: 0
				};
			}
			if (act === 'rebind') {
				var newPid = trim(spec.newPresetId || '');
				var customMap = customByIdMap();
				var inManifest = own(state.manifestInfo.byId, newPid);
				var inCustom = own(customMap, newPid);
				if (!newPid || (!inManifest && !inCustom)) {
					return {ok: false, code: 'PRESET_NOT_FOUND', writes: 0};
				}
				state.rules[idx].preset = newPid;
				state.rules[idx].source = 'builtin';
				state.rules[idx].presetKind = inCustom ? 'custom_preset' : 'builtin';
				state.rules[idx].status = 'ok';
				state.rules[idx].repairReason = null;
				state.rules[idx].missingPresetId = null;
				state.rules[idx].candidateByLabel = null;
				state.rules[idx].remark = ruleDisplayLabel(state.rules[idx], state.manifestInfo.byId, customMap);
				var rc = recompute();
				return {ok: true, rule: deepClone(state.rules[idx]), compile: rc.compile, overlaps: rc.overlaps, writes: 0};
			}
			return {ok: false, code: 'INVALID_REPAIR_ACTION', writes: 0};
		}

		function applyResourceRefresh(update) {
			update = isObj(update) ? update : {};
			var kind = lower(trim(update.kind || 'shunt_assets'));
			var orderBefore = getRuleOrderIds();
			var shuntVersionBefore = state.manifestInfo.version;
			var shuntDigestBefore = state.manifestInfo.digest;

			/* Base-rule updates (gfwlist/chnlist/chnroute) NEVER bump shunt asset version/digest! */
			if (kind === 'base_rules') {
				state.assetMeta.baseRulesVersion = trim(update.version || state.assetMeta.baseRulesVersion || '');
				state.assetMeta.baseRulesDigest = trim(update.digest || state.assetMeta.baseRulesDigest || '');
				state.stats.refreshes += 1;
				return {
					ok: true,
					kind: 'base_rules',
					shuntAssetVersionUnchanged: state.manifestInfo.version === shuntVersionBefore,
					shuntAssetDigestUnchanged: state.manifestInfo.digest === shuntDigestBefore,
					shuntAssetVersion: state.manifestInfo.version,
					shuntAssetDigest: state.manifestInfo.digest,
					baseRulesVersion: state.assetMeta.baseRulesVersion,
					orderPreserved: true,
					orderIds: orderBefore,
					pendingRepairRuleIds: [],
					writes: 0
				};
			}

			/* Shunt asset refresh: NEVER auto-maps removed/renamed preset IDs by display label & NEVER auto-reorders rules. */
			if (Array.isArray(update.manifest)) state.manifestRaw = deepClone(update.manifest);
			if (isObj(update.assetMaterials)) state.assetMaterials = deepClone(update.assetMaterials);
			if (update.version !== undefined) state.assetMeta.version = trim(update.version);
			if (update.bundled !== undefined) state.assetMeta.bundled = Boolean(update.bundled);
			if (update.updateChannel !== undefined) state.assetMeta.updateChannel = trim(update.updateChannel);
			if (update.digest !== undefined) state.assetMeta.digest = trim(update.digest);
			else state.assetMeta.digest = sha256Hex({manifest: state.manifestRaw, materials: state.assetMaterials});
			if (update.source !== undefined) state.assetMeta.source = trim(update.source);

			var prevManifestById = state.manifestInfo ? state.manifestInfo.byId : null;
			state.manifestInfo = normalizeBuiltInManifest(state.manifestRaw, state.assetMaterials, state.assetMeta);
			state.epoch.resourceDigest = state.manifestInfo.digest.slice(0, 32);

			var pendingIds = markMissingPresets(state.rules, prevManifestById);
			var rc = recompute();
			state.stats.refreshes += 1;
			var orderAfter = getRuleOrderIds();

			return {
				ok: true,
				kind: 'shunt_assets',
				shuntAssetVersion: state.manifestInfo.version,
				shuntAssetDigest: state.manifestInfo.digest,
				orderPreserved: JSON.stringify(orderBefore) === JSON.stringify(orderAfter),
				orderIds: orderAfter,
				pendingRepairRuleIds: pendingIds,
				autoMappedByLabel: false,
				autoReordered: false,
				compile: rc.compile,
				overlaps: rc.overlaps,
				writes: 0
			};
		}

		/* Custom Preset Full Draft Lifecycle (#custom) */
		function captureEditBaseline(presetObj, isNew) {
			var remarks = {};
			if (presetObj && presetObj.id) {
				for (var idx = 0; idx < state.rules.length; idx++) {
					if (String(state.rules[idx].preset || '') === String(presetObj.id)) {
						remarks[state.rules[idx].id] = state.rules[idx].remark;
					}
				}
			}
			return {
				presetId: presetObj ? String(presetObj.id) : null,
				isNew: Boolean(isNew),
				originalPreset: presetObj ? deepClone(presetObj) : null,
				originalRuleRemarks: remarks
			};
		}

		function startNewCustomPreset() {
			state.pendingDeletePreset = null;
			state.customEditor = {
				selectedId: '__new__',
				isNew: true,
				name: '',
				desc: '',
				policy: 'proxy',
				domains: '',
				ips: '',
				dirty: false,
				editBaseline: captureEditBaseline(null, true),
				lastError: null
			};
			return getCustomEditorState();
		}

		function openCustomPresetEditor(presetId) {
			var pid = trim(presetId || '');
			if (!pid || pid === '__new__') return startNewCustomPreset();
			var found = null;
			for (var k = 0; k < state.customPresets.length; k++) {
				if (String(state.customPresets[k].id) === pid) {
					found = normalizeCustomPreset(state.customPresets[k], k + 1);
					break;
				}
			}
			if (!found) return startNewCustomPreset();
			state.pendingDeletePreset = null;
			state.customEditor = {
				selectedId: found.id,
				isNew: false,
				name: found.label,
				desc: found.description,
				policy: found.policy,
				domains: base64DecodeUtf8(found.domain_b64),
				ips: base64DecodeUtf8(found.ip_b64),
				dirty: false,
				editBaseline: captureEditBaseline(found, false),
				lastError: null
			};
			return getCustomEditorState();
		}

		function updateCustomPresetForm(patch) {
			patch = isObj(patch) ? patch : {};
			if (!state.customEditor.editBaseline) {
				var curFound = state.customEditor.isNew ? null : (customByIdMap()[state.customEditor.selectedId] || null);
				state.customEditor.editBaseline = captureEditBaseline(curFound, state.customEditor.isNew);
			}
			if (patch.name !== undefined) state.customEditor.name = String(patch.name);
			if (patch.label !== undefined) state.customEditor.name = String(patch.label);
			if (patch.desc !== undefined) state.customEditor.desc = String(patch.desc);
			if (patch.description !== undefined) state.customEditor.desc = String(patch.description);
			if (patch.policy !== undefined) state.customEditor.policy = normalizeCustomPolicy(patch.policy);
			if (patch.domains !== undefined) state.customEditor.domains = String(patch.domains).replace(/\r/g, '');
			if (patch.ips !== undefined) state.customEditor.ips = String(patch.ips).replace(/\r/g, '');
			state.customEditor.dirty = true;
			state.customEditor.lastError = null;
			return getCustomEditorState();
		}

		function getCustomEditorState() {
			var ed = state.customEditor;
			var domStats = parseDomainRulesText(ed.domains);
			var ipStats = parseIpRulesText(ed.ips);
			var previewId = ed.isNew ? ('custom_preset_' + state.customSeq) : ed.selectedId;
			var pendingItem = {
				id: previewId,
				label: trim(ed.name) || '未命名合集',
				description: trim(ed.desc),
				policy: normalizeCustomPolicy(ed.policy),
				domain_b64: base64EncodeUtf8(ed.domains),
				ip_b64: base64EncodeUtf8(ed.ips)
			};
			var usageEstimate = estimateCustomPresetsPayload(state.customPresets, pendingItem);
			return {
				selectedId: ed.selectedId,
				isNew: ed.isNew,
				name: ed.name,
				desc: ed.desc,
				policy: ed.policy,
				domains: ed.domains,
				ips: ed.ips,
				dirty: ed.dirty,
				lastError: ed.lastError,
				domainStats: domStats,
				ipStats: ipStats,
				usageEstimate: usageEstimate,
				referencingRules: ed.isNew ? [] : getPresetReferences(ed.selectedId)
			};
		}

		function saveCustomPresetDraft(overrideInput) {
			if (isObj(overrideInput)) {
				if (overrideInput.id && overrideInput.id !== '__new__' && state.customEditor.selectedId !== String(overrideInput.id)) {
					var existingMap = customByIdMap();
					if (own(existingMap, String(overrideInput.id))) {
						openCustomPresetEditor(String(overrideInput.id));
					}
				}
				updateCustomPresetForm(overrideInput);
			}
			var ed = state.customEditor;
			if (!ed.editBaseline) {
				var curBase = ed.isNew ? null : (customByIdMap()[ed.selectedId] || null);
				ed.editBaseline = captureEditBaseline(curBase, ed.isNew);
			}
			var name = trim(ed.name);
			var desc = trim(ed.desc);
			var policy = normalizeCustomPolicy(ed.policy);
			var domStats = parseDomainRulesText(ed.domains);
			var ipStats = parseIpRulesText(ed.ips);

			if (!name) {
				ed.lastError = {code: 'EMPTY_PRESET_NAME', message: '请填写定制合集名称。'};
				return {ok: false, code: 'EMPTY_PRESET_NAME', error: ed.lastError, writes: 0};
			}
			if (!domStats.valid) {
				ed.lastError = {code: 'INVALID_DOMAIN_RULE', invalidLines: domStats.invalidLines, message: '域名规则存在无效行。'};
				return {ok: false, code: 'INVALID_DOMAIN_RULE', invalidLines: domStats.invalidLines, error: ed.lastError, writes: 0};
			}
			if (!ipStats.valid) {
				ed.lastError = {code: 'INVALID_IP_CIDR', invalidLines: ipStats.invalidLines, message: 'IP/CIDR 规则存在无效行或不支持的 geoip:。'};
				return {ok: false, code: 'INVALID_IP_CIDR', invalidLines: ipStats.invalidLines, error: ed.lastError, writes: 0};
			}
			if (domStats.total === 0 && ipStats.total === 0) {
				ed.lastError = {code: 'EMPTY_PRESET_RULES', message: '请至少填写一条有效域名或 IP/CIDR 规则。'};
				return {ok: false, code: 'EMPTY_PRESET_RULES', error: ed.lastError, writes: 0};
			}

			var stableId = ed.isNew ? trim((overrideInput && overrideInput.id) || ('custom_preset_' + (state.customSeq++))) : ed.selectedId;
			if (ed.isNew && ed.editBaseline && !ed.editBaseline.presetId) {
				ed.editBaseline.presetId = stableId;
			}
			var nextPreset = normalizeCustomPreset({
				id: stableId,
				label: name,
				description: desc,
				policy: policy,
				domain_b64: base64EncodeUtf8(ed.domains),
				ip_b64: base64EncodeUtf8(ed.ips)
			}, state.customPresets.length + 1);

			var nextList = [];
			var replaced = false;
			for (var k = 0; k < state.customPresets.length; k++) {
				if (String(state.customPresets[k].id) === stableId) {
					nextList.push(nextPreset);
					replaced = true;
				} else {
					nextList.push(state.customPresets[k]);
				}
			}
			if (!replaced) nextList.push(nextPreset);

			var verified = verifyCustomPresetsQuota(nextList);
			if (!verified.ok) {
				var failCode = verified.overCountLimit ? 'CUSTOM_PRESET_COUNT_LIMIT' : 'CUSTOM_PRESET_PAYLOAD_LIMIT';
				ed.lastError = {
					code: failCode,
					payloadBytes: verified.payloadBytes,
					presetCount: verified.presetCount,
					message: failCode === 'CUSTOM_PRESET_COUNT_LIMIT'
						? ('定制规则最多支持 ' + MAX_CUSTOM_PRESETS + ' 组。')
						: ('定制规则 UTF-8 Base64 编码后为 ' + verified.payloadBytes + ' bytes，超出上限 ' + CUSTOM_PRESETS_MAX_BYTES + ' bytes。')
				};
				return {
					ok: false,
					code: failCode,
					verification: verified,
					error: ed.lastError,
					writes: 0
				};
			}

			state.customPresets = nextList;
			/* Rename preserves stable custom preset ID and ALL rule references untouched! */
			for (var rIdx = 0; rIdx < state.rules.length; rIdx++) {
				if (String(state.rules[rIdx].preset || '') === stableId) {
					state.rules[rIdx].remark = name;
					state.rules[rIdx].source = 'builtin';
					state.rules[rIdx].presetKind = 'custom_preset';
				}
			}
			ed.selectedId = stableId;
			ed.isNew = false;
			ed.dirty = false;
			ed.lastError = null;
			var rc = recompute();
			state.lastNotice = '定制合集“' + name + '”已更新至草稿（未写 DBus，编号 ' + stableId + ' 保持稳定）。';

			return {
				ok: true,
				preset: deepClone(nextPreset),
				preservedId: stableId,
				referencingRuleIds: getPresetReferences(stableId).map(function(x) { return x.id; }),
				verification: verified,
				compile: rc.compile,
				overlaps: rc.overlaps,
				writes: 0
			};
		}

		function cancelCustomPresetEdit() {
			state.pendingDeletePreset = null;
			state.stats.cancels += 1;
			var base = state.customEditor.editBaseline;
			/* Surgical revert ONLY for the edited custom preset & its rule remarks — NEVER clobber unrelated #rules edits! */
			if (base) {
				if (base.isNew && base.presetId) {
					state.customPresets = state.customPresets.filter(function(p) {
						return String(p.id) !== String(base.presetId);
					});
				} else if (!base.isNew && base.originalPreset) {
					var restored = false;
					for (var k = 0; k < state.customPresets.length; k++) {
						if (String(state.customPresets[k].id) === String(base.originalPreset.id)) {
							state.customPresets[k] = deepClone(base.originalPreset);
							restored = true;
							break;
						}
					}
					if (!restored) state.customPresets.push(deepClone(base.originalPreset));
					for (var rIdx = 0; rIdx < state.rules.length; rIdx++) {
						var r = state.rules[rIdx];
						if (String(r.preset || '') === String(base.originalPreset.id)) {
							r.remark = own(base.originalRuleRemarks, r.id) ? base.originalRuleRemarks[r.id] : base.originalPreset.label;
						}
					}
				}
			}
			var targetSel = (base && !base.isNew && base.originalPreset) ? base.originalPreset.id : '__new__';
			if (targetSel !== '__new__') openCustomPresetEditor(targetSel);
			else startNewCustomPreset();

			recompute();
			var intact = snapshotDraftSessionIntents() === initialExternalDraftSig;
			state.lastNotice = '已取消定制合集编辑，原有名称、引用与规则页草稿保持不变，零写入。';
			return {
				ok: true,
				cancelled: true,
				customPresets: deepClone(state.customPresets),
				rules: deepClone(state.rules),
				orderIds: getRuleOrderIds(),
				unrelatedDraftsIntact: intact,
				writes: 0
			};
		}

		function deleteImpact(pid) {
			return sha256Hex([pid, getPresetReferences(pid), state.customPresets, state.manifestInfo.digest,
				state.manifestInfo.version, state.fallback, state.entry6, state.policy6, state.global6]);
		}

		function requestDeleteCustomPreset(presetId) {
			var pid = trim(presetId || state.customEditor.selectedId || '');
			if (!pid || pid === '__new__') {
				return {ok: false, code: 'PRESET_NOT_FOUND', writes: 0};
			}
			var found = null;
			for (var k = 0; k < state.customPresets.length; k++) {
				if (String(state.customPresets[k].id) === pid) {
					found = normalizeCustomPreset(state.customPresets[k], k + 1);
					break;
				}
			}
			if (!found) return {ok: false, code: 'PRESET_NOT_FOUND', writes: 0};
			var refs = getPresetReferences(pid);
			state.pendingDeletePreset = {
				presetId: pid,
				presetLabel: found.label,
				impactDigest: deleteImpact(pid),
				referencingRules: refs,
				actions: ['replace_ref', 'cascade_delete', 'cancel'],
				draftOnly: true
			};
			return {
				ok: true,
				pendingDelete: deepClone(state.pendingDeletePreset),
				draftOnly: true,
				writes: 0
			};
		}

		function resolveDeleteCustomPreset(presetId, resolution) {
			resolution = isObj(resolution) ? resolution : {};
			var pid = trim(presetId || (state.pendingDeletePreset ? state.pendingDeletePreset.presetId : ''));
			var act = lower(trim(resolution.action || 'cancel'));

			if (act === 'cancel') {
				state.pendingDeletePreset = null;
				state.stats.cancels += 1;
				state.lastNotice = '已取消删除定制合集，零写入。';
				return {
					ok: true,
					action: 'cancel',
					deleted: false,
					customPresets: deepClone(state.customPresets),
					rules: deepClone(state.rules),
					orderIds: getRuleOrderIds(),
					unrelatedDraftsIntact: snapshotDraftSessionIntents() === initialExternalDraftSig,
					writes: 0
				};
			}

			var preview = state.pendingDeletePreset;
			if (!preview || preview.presetId !== pid || preview.impactDigest !== deleteImpact(pid)) {
				state.pendingDeletePreset = null;
				state.lastNotice = '合集或引用已变化，请重新检查删除影响。草稿未修改。';
				return {ok: false, code: 'DELETE_PREVIEW_REQUIRED', deleted: false, writes: 0};
			}
			var pIdx = -1;
			for (var k = 0; k < state.customPresets.length; k++) {
				if (String(state.customPresets[k].id) === pid) { pIdx = k; break; }
			}
			if (pIdx === -1) return {ok: false, code: 'PRESET_NOT_FOUND', writes: 0};

			var refs = getPresetReferences(pid);
			if (act === 'replace_ref') {
				var repId = trim(resolution.replacementPresetId || '');
				var customMap = customByIdMap();
				var inManifest = own(state.manifestInfo.byId, repId);
				var inCustom = own(customMap, repId);
				if (!repId || repId === pid || (!inManifest && !inCustom)) {
					return {ok: false, code: 'INVALID_REPLACEMENT_PRESET', writes: 0};
				}
				state.customPresets.splice(pIdx, 1);
				var repLabel = inManifest ? state.manifestInfo.byId[repId].label : customMap[repId].label;
				for (var r1 = 0; r1 < state.rules.length; r1++) {
					if (String(state.rules[r1].preset || '') === pid) {
						state.rules[r1].preset = repId;
						state.rules[r1].source = 'builtin';
						state.rules[r1].presetKind = inCustom ? 'custom_preset' : 'builtin';
						state.rules[r1].remark = repLabel;
					}
				}
				state.pendingDeletePreset = null;
				if (state.customEditor.selectedId === pid) startNewCustomPreset();
				var rc1 = recompute();
				var pre1 = precheck();
				state.lastNotice = '已在草稿中删除定制合集并将 ' + refs.length + ' 条引用规则替换为“' + repLabel + '”（未提交 DBus）。';
				return {
					ok: true,
					action: 'replace_ref',
					deletedPresetId: pid,
					replacementPresetId: repId,
					affectedRuleIds: refs.map(function(x) { return x.id; }),
					orderIds: getRuleOrderIds(),
					compile: rc1.compile,
					precheck: pre1,
					draftOnly: true,
					writes: 0
				};
			}

			if (act === 'cascade_delete') {
				state.customPresets.splice(pIdx, 1);
				var removedRules = [];
				var keptRules = [];
				for (var r2 = 0; r2 < state.rules.length; r2++) {
					if (String(state.rules[r2].preset || '') === pid) removedRules.push(state.rules[r2]);
					else keptRules.push(state.rules[r2]);
				}
				state.rules = keptRules;
				state.pendingDeletePreset = null;
				if (state.customEditor.selectedId === pid) startNewCustomPreset();
				var rc2 = recompute();
				var pre2 = precheck();
				state.lastNotice = pre2.canApply
					? ('已在草稿中级联删除定制合集及 ' + removedRules.length + ' 条引用规则（未提交 DBus）。')
					: ('已在草稿中级联删除，但预检已阻断：' + (pre2.blockingIssues[0] ? pre2.blockingIssues[0].code : 'BLOCKED') + '（旧配置保持不变）。');
				return {
					ok: true,
					action: 'cascade_delete',
					deletedPresetId: pid,
					removedRuleIds: removedRules.map(function(x) { return x.id; }),
					compile: rc2.compile,
					precheck: pre2,
					draftOnly: true,
					writes: 0
				};
			}

			return {ok: false, code: 'INVALID_DELETE_ACTION', writes: 0};
		}

		function discardAllShuntDrafts() {
			state.rules = deepClone(state.savedRules);
			state.customPresets = deepClone(state.savedCustomPresets);
			state.pendingDeletePreset = null;
			state.keptOrderPairs = Object.create(null);
			state.highlightedRuleId = null;
			state.pendingAddPresetId = null;
			startNewCustomPreset();
			markMissingPresets(state.rules);
			recompute();
			state.stats.cancels += 1;
			state.lastNotice = '已撤销所有分流与定制规则草稿，无关草稿保持不变，零写入。';
			return {
				ok: true,
				rules: deepClone(state.rules),
				customPresets: deepClone(state.customPresets),
				unrelatedDrafts: deepClone(state.unrelatedDrafts),
				unrelatedDraftsIntact: snapshotDraftSessionIntents() === initialExternalDraftSig,
				writes: 0
			};
		}

		function precheck(preOpts) {
			preOpts = isObj(preOpts) ? preOpts : {};
			var compileRes = compileRoutes(state, {
				view: preOpts.view || 'draft',
				resolver: preOpts.resolver || state.resolver,
				entry6: preOpts.entry6 !== undefined ? preOpts.entry6 : state.entry6,
				policy6: preOpts.policy6 || state.policy6,
				nodeV4Only: preOpts.nodeV4Only !== undefined ? preOpts.nodeV4Only : state.nodeV4Only
			});
			state.lastCompile = compileRes;

			var compiledData = compileRes && compileRes.data ? compileRes.data : null;
			var quota = computeQuota(state.rules, {
				nodes: state.nodes,
				entry6: preOpts.entry6 !== undefined ? preOpts.entry6 : state.entry6,
				wan6Pending: isWan6Pending(),
				compiledRuntimeTargets: compiledData ? compiledData.runtimeTargets : undefined
			});
			var customQuota = verifyCustomPresetsQuota(state.customPresets);

			var blockingIssues = [];
			var warnings = [];
			var seenIssue = Object.create(null);

			function pushIssue(iss, isBlock) {
				var k = iss.code + '|' + iss.path;
				if (seenIssue[k]) return;
				seenIssue[k] = true;
				if (isBlock) blockingIssues.push(iss);
				else warnings.push(iss);
			}

			var idx;
			for (idx = 0; idx < quota.issues.length; idx++) pushIssue(quota.issues[idx], true);
			for (idx = 0; idx < customQuota.issues.length; idx++) {
				pushIssue(customQuota.issues[idx], customQuota.issues[idx].severity === 'block');
			}

			/* Only ENABLED pending_repair rules block precheck; disabled_pending_repair rules do not deadlock! */
			for (idx = 0; idx < state.rules.length; idx++) {
				var r = state.rules[idx];
				if (r.enabled && r.status === 'pending_repair') {
					pushIssue({
						code: 'PRESET_MISSING_OR_RENAMED',
						path: 'rules.' + r.id,
						severity: 'block',
						retry: 'repair',
						writes: 0,
						expected: 'valid preset id',
						observed: r.missingPresetId || r.preset
					}, true);
				}
			}

			var compiledBlocked = compiledData && compiledData.tableId === null;
			if (compiledData && Array.isArray(compiledData.issues)) {
				for (idx = 0; idx < compiledData.issues.length; idx++) {
					var ci = compiledData.issues[idx];
					var blockCodes = [
						'ROW_LIMIT', 'TARGET_LIMIT', 'EMPTY_DIRECT_FALLBACK', 'DUPLICATE_RULE_ID',
						'NO_NODE_A', 'WEBRTC_TARGET_INVALID'
					];
					var isBlk = compiledBlocked && blockCodes.indexOf(ci.code) !== -1;
					pushIssue(ci, isBlk);
				}
			}

			var fbDirect = lower((state.fallback && (state.fallback.binding || state.fallback.action)) || '') === 'direct';
			if (fbDirect && !compiledData) {
				var nodeIdx = indexNodes(state.nodes);
				var validCount = 0;
				var cm = customByIdMap();
				for (idx = 0; idx < state.rules.length; idx++) {
					var rr = state.rules[idx];
					if (!rr.enabled || rr.status !== 'ok') continue;
					var mat = extractRuleMaterialSet(rr, {manifestById: state.manifestInfo.byId, customById: cm});
					var hasManifestSite = rr.preset && own(state.manifestInfo.byId, rr.preset) && state.manifestInfo.byId[rr.preset].manifestCounts.total > 0;
					if (mat.totalCount === 0 && !hasManifestSite) continue;
					if (rr.action === 'proxy') {
						var res4 = resolveTargetIdentity(rr.target_node_id, rr.target_node_uid, rr.target_node_identity, nodeIdx);
						if (!res4 || !res4.resolved) continue;
					}
					validCount += 1;
				}
				if (validCount === 0) {
					pushIssue({
						code: 'EMPTY_DIRECT_FALLBACK',
						path: 'fallback',
						severity: 'block',
						retry: 'repair',
						writes: 0,
						expected: 'add_valid_or_change_default',
						observed: 0
					}, true);
				}
			}

			var canApply = blockingIssues.length === 0 && (!compiledData || compiledData.tableId !== null);
			var hasDirectFbBlock = blockingIssues.some(function(x) { return x.code === 'EMPTY_DIRECT_FALLBACK'; });

			return {
				ok: canApply,
				canApply: canApply,
				keepOld: !canApply,
				repair: hasDirectFbBlock ? 'add_valid_or_change_default' : (blockingIssues.length ? 'resolve_issues' : null),
				tableId: compiledData ? compiledData.tableId : null,
				order4: compiledData ? compiledData.order4.slice() : [],
				order6: compiledData ? compiledData.order6.slice() : [],
				dns4: compiledData ? compiledData.dns4.slice() : [],
				dns6: compiledData ? compiledData.dns6.slice() : [],
				storedRows: compiledData ? compiledData.storedRows : quota.storedRows,
				configuredTargets: compiledData ? compiledData.configuredTargets : quota.configuredTargets,
				runtimeTargets: compiledData ? compiledData.runtimeTargets : quota.runtimeTargets,
				predictionLimited: Boolean((compileRes && compileRes.predictionLimited) || (state.lastOverlaps && state.lastOverlaps.predictionLimited)),
				quota: quota,
				customQuota: customQuota,
				blockingIssues: blockingIssues,
				warnings: warnings,
				compile: compileRes,
				writes: 0
			};
		}

		function traceRoute(device, traceOpts) {
			traceOpts = isObj(traceOpts) ? traceOpts : {};
			if (!Routes || typeof Routes.computeRoutesTraceEnvelope !== 'function') {
				return {ok: false, code: 'ROUTES_UNAVAILABLE', writes: 0};
			}
			var comp = traceOpts.recompile === true || !state.lastCompile ? compileRoutes(state, traceOpts) : state.lastCompile;
			if (!comp || !comp.table) {
				return {ok: false, code: 'COMPILE_BLOCKED', compile: comp, writes: 0};
			}
			var dev = typeof Routes.makeDevice === 'function' ? Routes.makeDevice(device || {}) : deepClone(device || {});
			var reqData = {
				tableId: comp.table.tableId,
				epoch: deepClone(comp.compileData.epoch),
				device: dev
			};
			state.stats.traces += 1;
			var env = Routes.computeRoutesTraceEnvelope(reqData, {table: comp.table}, traceOpts.ctx || {});
			var det = typeof Routes.computeRoutesTraceDetailed === 'function'
				? Routes.computeRoutesTraceDetailed(reqData, {table: comp.table}, traceOpts.ctx || {})
				: null;
			return {
				ok: env.kind === 'response',
				envelope: env,
				data: env.kind === 'response' ? env.data : null,
				detail: det ? det.detail : null,
				tableId: comp.table.tableId,
				writes: 0
			};
		}

		function buildDraftDiff() {
			var normCtx = {manifestById: state.manifestInfo.byId, customById: customByIdMap()};
			var savedRulesB64 = base64EncodeUtf8(JSON.stringify(state.savedRules.map(function(r) { return serializeRuleForDbus(r, normCtx); })));
			var nextRulesB64 = base64EncodeUtf8(JSON.stringify(state.rules.map(function(r) { return serializeRuleForDbus(r, normCtx); })));
			var savedCustomB64 = encodeCustomPresetsPayload(state.savedCustomPresets);
			var nextCustomB64 = encodeCustomPresetsPayload(state.customPresets);
			var changes = [];
			if (savedRulesB64 !== nextRulesB64) {
				changes.push({
					field: 'ss_basic_shunt_rules',
					beforeCount: state.savedRules.length,
					afterCount: state.rules.length,
					beforeDigest: sha256Hex(savedRulesB64).slice(0, 16),
					afterDigest: sha256Hex(nextRulesB64).slice(0, 16),
					changed: true
				});
			}
			if (savedCustomB64 !== nextCustomB64) {
				changes.push({
					field: 'ss_basic_shunt_custom_presets',
					beforeCount: state.savedCustomPresets.length,
					afterCount: state.customPresets.length,
					beforeBytes: utf8ByteLength(savedCustomB64),
					afterBytes: utf8ByteLength(nextCustomB64),
					changed: true
				});
			}
			return {
				dirty: changes.length > 0,
				editorDirty: state.customEditor.dirty,
				hasPendingAction: Boolean(state.pendingDeletePreset || state.pendingAddPresetId),
				scope: 'shunt.rules',
				changes: changes,
				writes: 0
			};
		}

		function describeFallback(nodeIdx) {
			var fb = isObj(state.fallback) ? state.fallback : {binding: 'follow'};
			var b = lower(fb.binding || fb.action || 'follow');
			if (b === 'direct') return '直连 (DIRECT · 启用最后一条有效规则保护)';
			if (b === 'reject') return '屏蔽 (REJECT)';
			if (b === 'follow') return '跟随系统代理';
			var res = resolveTargetIdentity(fb.locator !== undefined ? fb.locator : fb.target, fb.targetUid || fb.uid, fb.targetIdentity || fb.identity, nodeIdx);
			return res ? ('固定节点：' + res.label) : '固定节点（未解析）';
		}

		function getViewModel(route) {
			var r = String(route || 'rules').replace(/^#/, '').split('?')[0];
			var customMap = customByIdMap();
			var nodeIdx = indexNodes(state.nodes);
			var pre = precheck();

			if (r === 'library') {
				var filtered = searchBuiltInPresets(state.manifestInfo.items, state.libraryQuery);
				var libRows = filtered.map(function(item) {
					var refs = getPresetReferences(item.id);
					return {
						id: item.id,
						label: item.label,
						description: item.description,
						policy: item.policy,
						direct: item.direct,
						aliases: item.aliases.slice(),
						manifestCounts: deepClone(item.manifestCounts),
						canonicalCounts: deepClone(item.canonicalCounts),
						countDifference: deepClone(item.countDifference),
						integrityStatus: item.integrityStatus,
						assetInfo: deepClone(item.assetInfo),
						referenceCount: refs.length,
						referencedByRuleIds: refs.map(function(x) { return x.id; }),
						alreadyAdded: refs.length > 0
					};
				});
				return {
					route: 'library',
					pageId: ROUTE_PAGES.library,
					mode: state.mode,
					activeMode7: state.mode === '7',
					query: state.libraryQuery,
					totalPresets: state.manifestInfo.count,
					matchedCount: libRows.length,
					assetVersion: state.manifestInfo.version,
					assetDigest: state.manifestInfo.digest,
					assetSource: state.manifestInfo.source,
					baseRulesVersion: state.assetMeta.baseRulesVersion || '',
					highlightedRuleId: state.highlightedRuleId,
					notice: state.lastNotice,
					presets: libRows,
					writes: 0
				};
			}

			if (r === 'custom') {
				var customQuota = verifyCustomPresetsQuota(state.customPresets);
				var listRows = state.customPresets.map(function(cp, idx) {
					var n = normalizeCustomPreset(cp, idx + 1);
					var refs = getPresetReferences(n.id);
					return {
						id: n.id,
						label: n.label,
						description: n.description,
						policy: n.policy,
						site_count: n.site_count,
						ip_count: n.ip_count,
						count: n.count,
						domainCounts: deepClone(n.domainStats.counts),
						ipCounts: deepClone(n.ipStats.counts),
						referenceCount: refs.length,
						referencedByRuleIds: refs.map(function(x) { return x.id; })
					};
				});
				return {
					route: 'custom',
					pageId: ROUTE_PAGES.custom,
					mode: state.mode,
					activeMode7: state.mode === '7',
					customPresets: listRows,
					editor: getCustomEditorState(),
					quota: customQuota,
					pendingDelete: state.pendingDeletePreset ? deepClone(state.pendingDeletePreset) : null,
					precheck: pre,
					draftDiff: buildDraftDiff(),
					notice: state.lastNotice,
					writes: 0
				};
			}

			var normCtx = {manifestById: state.manifestInfo.byId, customById: customMap};
			var ruleRows = state.rules.map(function(rule, idx) {
				var nr = normalizeRule(rule, idx + 1, normCtx);
				return extendObj({}, nr, {
					order: idx + 1,
					index: idx,
					displayLabel: ruleDisplayLabel(nr, state.manifestInfo.byId, customMap),
					target4Label: describeRuleTarget(nr, '4', nodeIdx),
					target6Label: describeRuleTarget(nr, '6', nodeIdx),
					highlighted: state.highlightedRuleId === nr.id,
					canMoveUp: idx > 0,
					canMoveDown: idx < state.rules.length - 1
				});
			});

			return {
				route: 'rules',
				pageId: ROUTE_PAGES.rules,
				applyNotice: state.mode !== '7' ? '当前未启用分流模式，编辑仅保留为草稿。'
					: (state.kv.ss_basic_shunt_hot_reload === '1'
						? '保存仅更新草稿。预览并确认应用后，先核对路由和前置，再按条件热重载。不能复用时需确认完整重启。'
						: '保存仅更新草稿。分流热重载未启用，预览并确认应用后需完整重启。'),
				mode: state.mode,
				activeMode7: state.mode === '7',
				rules: ruleRows,
				nextAppendPosition: ruleRows.length + 1,
				pendingAddPresetId: state.pendingAddPresetId,
				fallback: deepClone(state.fallback),
				fallbackLabel: describeFallback(nodeIdx),
				quota: state.lastQuota,
				overlaps: state.lastOverlaps,
				predictionLimited: pre.predictionLimited,
				precheck: pre,
				draftDiff: buildDraftDiff(),
				highlightedRuleId: state.highlightedRuleId,
				notice: state.lastNotice,
				availablePresets: state.manifestInfo.items.map(function(x) {
					return {id: x.id, label: x.label, policy: x.policy, custom: false};
				}).concat(state.customPresets.map(function(c) {
					return {id: c.id, label: c.label, policy: c.policy, custom: true};
				})),
				availableNodes: state.nodes.map(function(n) {
					return {
						locator: n.locator !== undefined ? n.locator : null,
						uid: n.uid || null,
						identity: trim(n.identity || n._identity || ''),
						name: n.name || ('节点 #' + n.locator)
					};
				}),
				writes: 0
			};
		}

		function setLibraryQuery(q) {
			state.libraryQuery = String(q === null || q === undefined ? '' : q);
			return getViewModel('library');
		}

		function setFallback(fb) {
			state.fallback = isObj(fb) ? deepClone(fb) : {binding: String(fb || 'follow')};
			return recompute();
		}

		function setRuntimeOptions(patch) {
			patch = isObj(patch) ? patch : {};
			if (patch.mode !== undefined) state.mode = String(patch.mode);
			if (patch.entry6 !== undefined) state.entry6 = Boolean(patch.entry6);
			if (patch.policy6 !== undefined) state.policy6 = patch.policy6 === 'override' ? 'override' : 'fallback';
			if (patch.resolver !== undefined) state.resolver = patch.resolver === 'smart' ? 'smart' : 'china';
			if (patch.nodeV4Only !== undefined) state.nodeV4Only = Boolean(patch.nodeV4Only);
			if (patch.wan6 !== undefined) state.wan6 = deepClone(patch.wan6);
			if (patch.wan6Ready !== undefined) state.wan6Ready = patch.wan6Ready;
			if (patch.global6 !== undefined) state.global6 = deepClone(patch.global6);
			return recompute();
		}

		return {
			getViewModel: getViewModel,
			getRuleDraft: function() {
				var delta = {};
				if (canonicalJson(state.rules) !== canonicalJson(state.savedRules)) delta.rules = deepClone(state.rules);
				if (canonicalJson(state.customPresets) !== canonicalJson(state.savedCustomPresets)) delta.customPresets = state.customPresets.map(serializeCustomPreset);
				return delta;
			},
			acceptRuleDraft: acceptRuleDraft,
			getRules: function() { return deepClone(state.rules); },
			getSavedRules: function() { return deepClone(state.savedRules); },
			getRuleOrderIds: getRuleOrderIds,
			getCustomPresets: function() { return deepClone(state.customPresets); },
			getSavedCustomPresets: function() { return deepClone(state.savedCustomPresets); },
			getManifestInfo: function() { return deepClone(state.manifestInfo); },
			getUnrelatedDrafts: function() { return deepClone(state.unrelatedDrafts); },
			getSanitizedKv: function() { return deepClone(state.kv); },
			getStats: function() { return deepClone(state.stats); },
			getDraftDiff: buildDraftDiff,
			getPresetReferences: getPresetReferences,
			getQuota: function() { return deepClone(state.lastQuota); },
			getOverlaps: function() { return deepClone(state.lastOverlaps); },
			getCustomEditorState: getCustomEditorState,
			previewAddRule: previewAddRule,
			addRule: addRule,
			updateRule: updateRule,
			toggleRuleEnabled: toggleRuleEnabled,
			deleteRule: deleteRule,
			moveRuleUp: moveRuleUp,
			moveRuleDown: moveRuleDown,
			moveRuleToIndex: moveRuleToIndex,
			moveRuleBefore: moveRuleBefore,
			reorderRules: reorderRules,
			acknowledgeOverlapKeepOrder: acknowledgeOverlapKeepOrder,
			selectBuiltInPreset: selectBuiltInPreset,
			clearPendingAddPreset: function() { state.pendingAddPresetId = null; return true; },
			setLibraryQuery: setLibraryQuery,
			repairRulePreset: repairRulePreset,
			applyResourceRefresh: applyResourceRefresh,
			startNewCustomPreset: startNewCustomPreset,
			openCustomPresetEditor: openCustomPresetEditor,
			updateCustomPresetForm: updateCustomPresetForm,
			saveCustomPresetDraft: saveCustomPresetDraft,
			cancelCustomPresetEdit: cancelCustomPresetEdit,
			requestDeleteCustomPreset: requestDeleteCustomPreset,
			resolveDeleteCustomPreset: resolveDeleteCustomPreset,
			discardAllShuntDrafts: discardAllShuntDrafts,
			setFallback: setFallback,
			setRuntimeOptions: setRuntimeOptions,
			precheck: precheck,
			compileRoutes: function(o) { return compileRoutes(state, o); },
			traceRoute: traceRoute,
			buildRoutesSnapshot: function(o) { return buildRoutesSnapshot(state, o); }
		};
	}

	/* Pure DOM helpers (createElement / textContent / addEventListener only). */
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
		var b = mkEl(doc, 'button', cls || 'fss4-sr-btn', label);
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

	function mountShuntRules(container, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!doc || !container) throw new Error('mountShuntRules requires a container and document');
		var route = String(opts.route || 'rules').replace(/^#/, '').split('?')[0];
		if (ROUTES.indexOf(route) === -1) route = 'rules';
		var manager = opts.manager || createShuntRulesManager(opts.managerOptions || opts);
		var prefix = 'fss4-sr-' + (++mountSeq) + '-' + route + '-';
		var draggingRuleId = null;
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onSyncAll = typeof opts.onSyncAll === 'function' ? opts.onSyncAll : null;
		var addDraftState = {
			preset: '',
			action: 'proxy',
			target: '',
			position: 'end',
			lastPendingPresetId: null
		};

		function notifyChange() {
			if (onSyncAll) onSyncAll();
			else render();
		}

		function renderRulesView(wrap) {
			var vm = manager.getViewModel('rules');
			if (vm.pendingAddPresetId && vm.pendingAddPresetId !== addDraftState.lastPendingPresetId) {
				addDraftState.preset = vm.pendingAddPresetId;
				addDraftState.lastPendingPresetId = vm.pendingAddPresetId;
				for (var mpi = 0; mpi < vm.availablePresets.length; mpi++) {
					if (vm.availablePresets[mpi].id === vm.pendingAddPresetId) {
						var recPol = vm.availablePresets[mpi].policy;
						if (recPol === 'direct' || recPol === 'reject' || recPol === 'proxy') {
							addDraftState.action = recPol;
						}
						break;
					}
				}
			} else if (!vm.pendingAddPresetId) {
				addDraftState.lastPendingPresetId = null;
				if (!addDraftState.preset && vm.availablePresets.length > 0) {
					addDraftState.preset = vm.availablePresets[0].id;
				}
			}

			var header = mkEl(doc, 'div', 'fss4-sr-header');
			header.appendChild(mkEl(doc, 'h3', 'fss4-sr-title', '分流规则与出口顺序（统一追加 · 草稿预检）'));
			if (!vm.activeMode7) {
				header.appendChild(mkEl(doc, 'div', 'fss4-sr-banner fss4-sr-banner-warn', '当前非模式 7（分流未活动）：仅保留查看与草稿编排，不清空规则也不写 DBus。'));
			}
			if (vm.predictionLimited) {
				header.appendChild(mkEl(doc, 'div', 'fss4-sr-banner fss4-sr-banner-warn', '预测受限：当前未加载全部完整规则文件，仅展示配置顺序与静态提示，最终编译产物以路由器端为准。'));
			}
			if (vm.notice) {
				header.appendChild(mkEl(doc, 'div', 'fss4-sr-notice', vm.notice));
			}
			wrap.appendChild(header);

			/* Capacity, Quota & Fallback Strip */
			var q = vm.quota;
			var quotaBox = mkEl(doc, 'div', 'fss4-sr-quota');
			quotaBox.setAttribute('data-fss4-sr-section', 'quota');
			quotaBox.appendChild(mkEl(doc, 'span', 'fss4-sr-pill',
				'已保存规则：' + q.storedRows + ' / ' + q.maxStoredRows + '（启用 ' + q.enabledRows + ' / 禁用 ' + q.disabledRows + '）'));
			quotaBox.appendChild(mkEl(doc, 'span', 'fss4-sr-pill',
				'已启用去重目标：' + q.configuredTargets + ' / ' + q.maxEnabledTargets));
			quotaBox.appendChild(mkEl(doc, 'span', 'fss4-sr-pill',
				'运行态生效目标：' + q.runtimeTargets + (q.ipv6RuntimePaused ? '（IPv6 暂停中，已配置配额不释放）' : '')));
			quotaBox.appendChild(mkEl(doc, 'span', 'fss4-sr-pill', '未命中兜底：' + vm.fallbackLabel));
			if (q.requiresExplicitResolution) {
				quotaBox.appendChild(mkEl(doc, 'div', 'fss4-sr-alert', '配额超限：不会静默截断，请显式禁用、合并或删除规则后再提交。'));
			}
			wrap.appendChild(quotaBox);

			/* Unified Append Quick Add Bar with explicit target node & adjustable insert-position preview */
			var addBar = mkEl(doc, 'div', 'fss4-sr-add-bar');
			addBar.setAttribute('data-fss4-sr-section', 'add-rule');
			var effPosNum = addDraftState.position === 'end' ? vm.nextAppendPosition : Number(addDraftState.position);
			if (!isFinite(effPosNum) || effPosNum < 1 || effPosNum > vm.nextAppendPosition) effPosNum = vm.nextAppendPosition;
			var previewEl = mkEl(doc, 'div', 'fss4-sr-add-preview',
				'新增规则默认追加至末尾：预计插入第 ' + effPosNum + ' 位（代理 / 直连 / 屏蔽均统一默认末尾追加，可调整）');
			addBar.appendChild(previewEl);

			var presetSel = mkEl(doc, 'select', 'fss4-sr-select');
			presetSel.setAttribute('id', prefix + 'add-preset');
			presetSel.setAttribute('data-fss4-shunt-field', 'add_preset');
			for (var pi = 0; pi < vm.availablePresets.length; pi++) {
				var po = vm.availablePresets[pi];
				var optP = mkEl(doc, 'option', null, (po.custom ? '[定制] ' : '') + po.label + ' (' + po.id + ')');
				optP.value = po.id;
				if (po.id === addDraftState.preset) optP.selected = true;
				presetSel.appendChild(optP);
			}
			presetSel.value = addDraftState.preset;
			presetSel.addEventListener('change', function() {
				addDraftState.preset = presetSel.value;
				if (typeof manager.clearPendingAddPreset === 'function') manager.clearPendingAddPreset();
			}, false);
			addBar.appendChild(presetSel);

			var actSel = mkEl(doc, 'select', 'fss4-sr-select');
			actSel.setAttribute('id', prefix + 'add-action');
			actSel.setAttribute('data-fss4-shunt-field', 'add_action');
			var acts = [['proxy', '代理节点'], ['direct', '直连 (DIRECT)'], ['reject', '屏蔽 (REJECT)']];
			for (var ai = 0; ai < acts.length; ai++) {
				var optA = mkEl(doc, 'option', null, acts[ai][1]);
				optA.value = acts[ai][0];
				if (acts[ai][0] === addDraftState.action) optA.selected = true;
				actSel.appendChild(optA);
			}
			actSel.value = addDraftState.action;
			actSel.addEventListener('change', function() {
				addDraftState.action = actSel.value;
				targetSel.style.display = addDraftState.action === 'proxy' ? '' : 'none';
			}, false);
			addBar.appendChild(actSel);

			/* Explicit Target Node selector (no silent nodes[0] auto-binding!). */
			var targetSel = mkEl(doc, 'select', 'fss4-sr-select');
			targetSel.setAttribute('id', prefix + 'add-target');
			targetSel.setAttribute('data-fss4-shunt-field', 'add_target');
			var optNone = mkEl(doc, 'option', null, '-- 请选择目标节点 --');
			optNone.value = '';
			targetSel.appendChild(optNone);
			for (var ni = 0; ni < vm.availableNodes.length; ni++) {
				var nd = vm.availableNodes[ni];
				var valN = nd.locator !== null ? String(nd.locator) : (nd.uid || '');
				var optN = mkEl(doc, 'option', null, nd.name + (nd.locator !== null ? (' (#' + nd.locator + ')') : ''));
				optN.value = valN;
				if (valN === addDraftState.target) optN.selected = true;
				targetSel.appendChild(optN);
			}
			targetSel.value = addDraftState.target;
			targetSel.style.display = addDraftState.action === 'proxy' ? '' : 'none';
			targetSel.addEventListener('change', function() {
				addDraftState.target = targetSel.value;
			}, false);
			addBar.appendChild(targetSel);

			/* Adjustable insert-position selector (defaults to append at end). */
			var posSel = mkEl(doc, 'select', 'fss4-sr-select');
			posSel.setAttribute('id', prefix + 'add-position');
			posSel.setAttribute('data-fss4-shunt-field', 'add_position');
			var optEnd = mkEl(doc, 'option', null, '末尾（第 ' + vm.nextAppendPosition + ' 位 · 默认）');
			optEnd.value = 'end';
			posSel.appendChild(optEnd);
			for (var posI = 1; posI < vm.nextAppendPosition; posI++) {
				var optPos = mkEl(doc, 'option', null, '插入第 ' + posI + ' 位');
				optPos.value = String(posI);
				posSel.appendChild(optPos);
			}
			posSel.value = String(addDraftState.position);
			posSel.addEventListener('change', function() {
				addDraftState.position = posSel.value;
				var nPos = addDraftState.position === 'end' ? vm.nextAppendPosition : Number(addDraftState.position);
				previewEl.textContent = '新增规则插入预览：预计插入第 ' + nPos + ' 位（代理 / 直连 / 屏蔽均统一默认末尾追加，可调整）';
			}, false);
			addBar.appendChild(posSel);

			addBar.appendChild(mkBtn(doc, '追加至末尾（草稿）', 'fss4-sr-btn fss4-sr-btn-primary', function() {
				var act = addDraftState.action;
				var targetId = act === 'direct' ? 'DIRECT' : (act === 'reject' ? 'REJECT' : trim(addDraftState.target));
				var targetIdent = '';
				if (act === 'proxy') {
					for (var k = 0; k < vm.availableNodes.length; k++) {
						var cand = vm.availableNodes[k];
						var candVal = cand.locator !== null ? String(cand.locator) : (cand.uid || '');
						if (candVal === targetId) { targetIdent = cand.identity || ''; break; }
					}
				}
				var expIdx = addDraftState.position === 'end' ? undefined : Math.max(0, Number(addDraftState.position) - 1);
				var addRes = manager.addRule({
					source: 'builtin',
					preset: addDraftState.preset,
					action: act,
					target_node_id: targetId,
					target_node_identity: targetIdent,
					explicitPosition: expIdx
				});
				if (addRes && addRes.ok) {
					addDraftState.position = 'end';
					addDraftState.lastPendingPresetId = null;
				}
				notifyChange();
			}, {'data-fss4-sr-action': 'append-rule'}));
			wrap.appendChild(addBar);

			/* Ordered Rule List with Firefox-safe DnD */
			var listWrap = mkEl(doc, 'div', 'fss4-sr-list');
			listWrap.setAttribute('data-fss4-sr-section', 'rule-list');
			if (vm.rules.length === 0) {
				listWrap.appendChild(mkEl(doc, 'div', 'fss4-sr-empty', '当前暂无分流规则。'));
			}
			for (var ri = 0; ri < vm.rules.length; ri++) {
				(function(rule) {
					var row = mkEl(doc, 'div', 'fss4-sr-row' + (rule.highlighted ? ' is-highlighted' : '') + (!rule.enabled ? ' is-disabled' : ''));
					row.setAttribute('data-fss4-rule-id', rule.id);
					row.setAttribute('data-fss4-rule-order', String(rule.order));
					row.setAttribute('draggable', 'true');
					row.addEventListener('dragstart', function(ev) {
						draggingRuleId = rule.id;
						if (ev && ev.dataTransfer && typeof ev.dataTransfer.setData === 'function') {
							try {
								ev.dataTransfer.effectAllowed = 'move';
								ev.dataTransfer.setData('text/plain', rule.id);
							} catch (eDnd) {}
						}
					}, false);
					row.addEventListener('dragover', function(ev) {
						if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
					}, false);
					row.addEventListener('drop', function(ev) {
						if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
						var srcId = draggingRuleId;
						if (!srcId && ev && ev.dataTransfer && typeof ev.dataTransfer.getData === 'function') {
							try { srcId = ev.dataTransfer.getData('text/plain'); } catch (eGet) {}
						}
						draggingRuleId = null;
						if (srcId && srcId !== rule.id) {
							manager.moveRuleBefore(srcId, rule.id);
							notifyChange();
						}
					}, false);
					row.addEventListener('dragend', function() {
						draggingRuleId = null;
					}, false);

					row.appendChild(mkEl(doc, 'span', 'fss4-sr-order', '#' + rule.order));
					row.appendChild(mkEl(doc, 'strong', 'fss4-sr-name', rule.displayLabel));
					row.appendChild(mkEl(doc, 'span', 'fss4-sr-meta',
						'ID:' + rule.id + ' · ' + (rule.enabled ? '已启用' : '已禁用') + ' · IPv4:' + rule.target4Label + ' · IPv6:' + rule.target6Label));
					if (rule.status === 'pending_repair' || rule.status === 'disabled_pending_repair') {
						row.appendChild(mkEl(doc, 'span', 'fss4-sr-badge-warn',
							(rule.status === 'pending_repair' ? '待修复' : '已禁用待修复') +
							'（合集缺失或改名：' + (rule.missingPresetId || rule.preset) + '，未按名称自动改绑）'));
						if (rule.candidateByLabel) {
							row.appendChild(mkBtn(doc, '手动改绑至同名候选(' + rule.candidateByLabel + ')', 'fss4-sr-btn', function() {
								manager.repairRulePreset(rule.id, {action: 'rebind', newPresetId: rule.candidateByLabel});
								notifyChange();
							}, {'data-fss4-sr-action': 'repair-rebind'}));
						}
						if (rule.status === 'pending_repair') {
							row.appendChild(mkBtn(doc, '禁用以解除阻断', 'fss4-sr-btn', function() {
								manager.repairRulePreset(rule.id, {action: 'disable'});
								notifyChange();
							}, {'data-fss4-sr-action': 'repair-disable'}));
						}
					}

					var controls = mkEl(doc, 'div', 'fss4-sr-row-actions');
					controls.appendChild(mkBtn(doc, '上移', 'fss4-sr-btn', function() {
						manager.moveRuleUp(rule.id);
						notifyChange();
					}, {disabled: !rule.canMoveUp, 'data-fss4-sr-action': 'move-up'}));
					controls.appendChild(mkBtn(doc, '下移', 'fss4-sr-btn', function() {
						manager.moveRuleDown(rule.id);
						notifyChange();
					}, {disabled: !rule.canMoveDown, 'data-fss4-sr-action': 'move-down'}));
					controls.appendChild(mkBtn(doc, rule.enabled ? '禁用' : '启用', 'fss4-sr-btn', function() {
						manager.toggleRuleEnabled(rule.id, !rule.enabled);
						notifyChange();
					}, {'data-fss4-sr-action': 'toggle-enable'}));
					controls.appendChild(mkBtn(doc, '删除（草稿）', 'fss4-sr-btn', function() {
						manager.deleteRule(rule.id);
						notifyChange();
					}, {'data-fss4-sr-action': 'delete-rule'}));
					row.appendChild(controls);
					listWrap.appendChild(row);
				}(vm.rules[ri]));
			}
			wrap.appendChild(listWrap);

			/* Overlap & Potential Shadowing Panel */
			var ovBox = mkEl(doc, 'div', 'fss4-sr-overlaps');
			ovBox.setAttribute('data-fss4-sr-section', 'overlaps');
			ovBox.appendChild(mkEl(doc, 'h4', 'fss4-sr-subtitle', '潜在遮蔽 / 规则重叠提示（非流量命中率 · 不会自动重排）'));
			if (vm.overlaps.count === 0) {
				ovBox.appendChild(mkEl(doc, 'div', 'fss4-sr-muted', '当前规则集未检出静态域名/IP 重叠或重复引用。'));
			} else {
				for (var oi = 0; oi < vm.overlaps.items.length; oi++) {
					(function(ov) {
						var item = mkEl(doc, 'div', 'fss4-sr-overlap-item');
						item.setAttribute('data-fss4-overlap-pair', ov.pairKey);
						item.setAttribute('data-fss4-overlap-kind', ov.kind);
						item.appendChild(mkEl(doc, 'div', 'fss4-sr-overlap-head',
							ov.label + '：#' + ov.earlier.order + ' ' + ov.earlier.label + '（' + ov.earlier.action + '/' + ov.earlier.target4 + '）' +
							' 与 #' + ov.later.order + ' ' + ov.later.label + '（' + ov.later.action + '/' + ov.later.target4 + '）重叠 ' +
							ov.domainRatioText + ' · 地址族：IPv' + ov.families.join('/IPv')));
						item.appendChild(mkEl(doc, 'div', 'fss4-sr-muted', ov.disclaimer + '；' + ov.ipv6ShadowNote));
						var ovBtns = mkEl(doc, 'div', 'fss4-sr-row-actions');
						ovBtns.appendChild(mkBtn(doc, '将靠后规则移到前面', 'fss4-sr-btn', function() {
							manager.moveRuleBefore(ov.later.ruleId, ov.earlier.ruleId);
							notifyChange();
						}, {'data-fss4-sr-action': 'overlap-move-before'}));
						ovBtns.appendChild(mkBtn(doc, ov.keptOrder ? '已确认保持顺序' : '保持当前顺序', 'fss4-sr-btn', function() {
							manager.acknowledgeOverlapKeepOrder(ov.pairKey);
							notifyChange();
						}, {'data-fss4-sr-action': 'overlap-keep-order'}));
						item.appendChild(ovBtns);
						ovBox.appendChild(item);
					}(vm.overlaps.items[oi]));
				}
			}
			wrap.appendChild(ovBox);

			/* Dual-stack #108 Compile & Precheck Summary */
			var pre = vm.precheck;
			var preBox = mkEl(doc, 'div', 'fss4-sr-precheck');
			preBox.setAttribute('data-fss4-sr-section', 'precheck');
			preBox.appendChild(mkEl(doc, 'h4', 'fss4-sr-subtitle', '双栈编译预检（#108 routes.compile · 只读零写入）'));
			preBox.appendChild(mkEl(doc, 'div', 'fss4-sr-meta',
				'IPv4 有效序列：' + (pre.order4.length ? pre.order4.join(' -> ') : '（阻断/无）') +
				' | IPv6 有效序列：' + (pre.order6.length ? pre.order6.join(' -> ') : '（阻断/无）')));
			preBox.appendChild(mkEl(doc, 'div', 'fss4-sr-meta',
				'预检状态：' + (pre.canApply ? '可提交草稿' : ('已阻断：' + pre.blockingIssues.map(function(x) { return x.code; }).join(', ')))));
			preBox.appendChild(mkEl(doc, 'div', 'fss4-sr-meta', vm.applyNotice));
			var footerBtns = mkEl(doc, 'div', 'fss4-sr-row-actions');
			footerBtns.appendChild(mkBtn(doc, '撤销分流草稿（零写入）', 'fss4-sr-btn', function() {
				manager.discardAllShuntDrafts();
				notifyChange();
			}, {'data-fss4-sr-action': 'discard-all'}));
			preBox.appendChild(footerBtns);
			wrap.appendChild(preBox);
		}

		function renderLibraryCards(grid, vm) {
			clearChildren(grid);
			for (var i = 0; i < vm.presets.length; i++) {
				(function(p) {
					var card = mkEl(doc, 'div', 'fss4-sr-lib-card');
					card.setAttribute('data-fss4-preset-id', p.id);
					card.appendChild(mkEl(doc, 'strong', 'fss4-sr-name', p.label + ' [' + p.id + ']'));
					card.appendChild(mkEl(doc, 'div', 'fss4-sr-meta',
						'建议动作：' + p.policy +
						' · 清单展示：' + p.manifestCounts.site + ' 域名 / ' + p.manifestCounts.ip + ' IP' +
						(p.canonicalCounts.available ? (' · 去重实数：' + p.canonicalCounts.site + ' / ' + p.canonicalCounts.ip) : '') +
						' · 已引用：' + p.referenceCount + ' 条'));
					card.appendChild(mkEl(doc, 'div', 'fss4-sr-muted', p.description));
					card.appendChild(mkBtn(doc, p.alreadyAdded ? '定位已有规则' : '选择并前往规则页', 'fss4-sr-btn', function() {
						var res = manager.selectBuiltInPreset(p.id);
						if (onNavigate && res && (res.action === 'highlight_existing' || res.action === 'appended' || res.action === 'require_target_selection' || res.action === 'require_explicit_choice')) {
							onNavigate('rules', res.targetRuleId || (res.rule && res.rule.id) || p.id);
						}
						notifyChange();
					}, {'data-fss4-sr-action': p.alreadyAdded ? 'jump-existing' : 'add-preset'}));
					grid.appendChild(card);
				}(vm.presets[i]));
			}
		}

		function renderLibraryView(wrap) {
			var vm = manager.getViewModel('library');
			wrap.appendChild(mkEl(doc, 'h3', 'fss4-sr-title', '内置规则合集库（' + vm.totalPresets + ' 组实装清单）'));
			wrap.appendChild(mkEl(doc, 'div', 'fss4-sr-meta',
				'素材版本：' + vm.assetVersion + ' · 摘要：' + vm.assetDigest.slice(0, 12) +
				' · 来源：' + vm.assetSource + '（清单展示数与文件去重行数分列展示，差异不判为包损坏）'));
			if (vm.notice) wrap.appendChild(mkEl(doc, 'div', 'fss4-sr-notice', vm.notice));

			var searchWrap = mkEl(doc, 'div', 'fss4-sr-search');
			var searchInput = mkEl(doc, 'input', 'fss4-sr-input');
			searchInput.type = 'text';
			searchInput.setAttribute('id', prefix + 'library-search');
			searchInput.setAttribute('data-fss4-shunt-field', 'library_search');
			searchInput.setAttribute('placeholder', '按名称 / ID / 别名 / 描述搜索内置合集');
			searchInput.value = vm.query;
			searchWrap.appendChild(searchInput);
			var matchSummary = mkEl(doc, 'span', 'fss4-sr-muted', '匹配 ' + vm.matchedCount + ' / ' + vm.totalPresets + ' 组');
			searchWrap.appendChild(matchSummary);
			wrap.appendChild(searchWrap);

			var grid = mkEl(doc, 'div', 'fss4-sr-lib-list');
			grid.setAttribute('data-fss4-sr-section', 'library-list');
			renderLibraryCards(grid, vm);
			wrap.appendChild(grid);

			/* Targeted update on typing — NEVER destroys searchInput so focus & IME stay intact! */
			searchInput.addEventListener('input', function() {
				var nextVm = manager.setLibraryQuery(searchInput.value);
				matchSummary.textContent = '匹配 ' + nextVm.matchedCount + ' / ' + nextVm.totalPresets + ' 组';
				renderLibraryCards(grid, nextVm);
			}, false);
		}

		function renderCustomView(wrap) {
			var vm = manager.getViewModel('custom');
			var ed = vm.editor;
			var u = ed.usageEstimate;

			wrap.appendChild(mkEl(doc, 'h3', 'fss4-sr-title', '定制规则合集（全草稿生命周期 · 零即时写 DBus）'));
			if (vm.notice) wrap.appendChild(mkEl(doc, 'div', 'fss4-sr-notice', vm.notice));

			var quotaLine = mkEl(doc, 'div', 'fss4-sr-quota');
			quotaLine.setAttribute('data-fss4-sr-section', 'custom-quota');
			var countPill = mkEl(doc, 'span', 'fss4-sr-pill', '合集数量：' + u.presetCount + ' / ' + u.maxPresets);
			var bytesPill = mkEl(doc, 'span', 'fss4-sr-pill',
				'UTF-8 Base64 预估占用：' + u.payloadBytes + ' / ' + u.maxBytes + ' bytes（预警阈值 ' + u.warnThreshold + '）');
			var quotaStatusEl = mkEl(doc, 'div', u.overLimit ? 'fss4-sr-alert' : (u.warn ? 'fss4-sr-banner fss4-sr-banner-warn' : 'fss4-sr-muted'),
				u.overLimit ? '已超出单字段 65,515 bytes 硬上限，无法保存草稿。'
					: (u.warn ? '已达 62,000 bytes 预警阈值，请控制条目规模。' : ('剩余 ' + u.remainingBytes + ' bytes')));
			quotaLine.appendChild(countPill);
			quotaLine.appendChild(bytesPill);
			quotaLine.appendChild(quotaStatusEl);
			wrap.appendChild(quotaLine);

			/* Selector & Create New */
			var pickRow = mkEl(doc, 'div', 'fss4-sr-form-row');
			var sel = mkEl(doc, 'select', 'fss4-sr-select');
			sel.setAttribute('id', prefix + 'custom-select');
			sel.setAttribute('data-fss4-shunt-field', 'custom_select');
			var optNew = mkEl(doc, 'option', null, '+ 新建定制合集');
			optNew.value = '__new__';
			sel.appendChild(optNew);
			for (var ci = 0; ci < vm.customPresets.length; ci++) {
				var cp = vm.customPresets[ci];
				var optC = mkEl(doc, 'option', null, '[' + cp.policy + '] ' + cp.label + ' (' + cp.count + ')');
				optC.value = cp.id;
				if (cp.id === ed.selectedId) optC.selected = true;
				sel.appendChild(optC);
			}
			sel.value = ed.selectedId;
			sel.addEventListener('change', function() {
				manager.openCustomPresetEditor(sel.value);
				render();
			}, false);
			pickRow.appendChild(sel);
			pickRow.appendChild(mkBtn(doc, '新建定制合集', 'fss4-sr-btn', function() {
				manager.startNewCustomPreset();
				render();
			}, {'data-fss4-sr-action': 'custom-new'}));
			wrap.appendChild(pickRow);

			var domLabelEl = mkEl(doc, 'label', 'fss4-sr-label', '');
			var ipLabelEl = mkEl(doc, 'label', 'fss4-sr-label', '');

			function syncCustomLiveStats(nextEd) {
				var nu = nextEd.usageEstimate;
				countPill.textContent = '合集数量：' + nu.presetCount + ' / ' + nu.maxPresets;
				bytesPill.textContent = 'UTF-8 Base64 预估占用：' + nu.payloadBytes + ' / ' + nu.maxBytes + ' bytes（预警阈值 ' + nu.warnThreshold + '）';
				quotaStatusEl.className = nu.overLimit ? 'fss4-sr-alert' : (nu.warn ? 'fss4-sr-banner fss4-sr-banner-warn' : 'fss4-sr-muted');
				quotaStatusEl.textContent = nu.overLimit ? '已超出单字段 65,515 bytes 硬上限，无法保存草稿。'
					: (nu.warn ? '已达 62,000 bytes 预警阈值，请控制条目规模。' : ('剩余 ' + nu.remainingBytes + ' bytes'));
				domLabelEl.textContent = '域名规则（裸域:' + nextEd.domainStats.counts.bare + ' / full:' + nextEd.domainStats.counts.full +
					' / domain:' + nextEd.domainStats.counts.domain + ' / keyword:' + nextEd.domainStats.counts.keyword +
					' / 无效:' + nextEd.domainStats.counts.invalid + '）';
				ipLabelEl.textContent = 'IP / CIDR 规则（IPv4:' + nextEd.ipStats.counts.ipv4 + ' / IPv6:' + nextEd.ipStats.counts.ipv6 +
					' / 无效:' + nextEd.ipStats.counts.invalid + '）';
			}

			/* Editor Fields: targeted live stat updates ONLY — NEVER destroys active inputs while typing/IME! */
			var nameInput = mkEl(doc, 'input', 'fss4-sr-input');
			nameInput.type = 'text';
			nameInput.setAttribute('id', prefix + 'custom-name');
			nameInput.setAttribute('data-fss4-shunt-field', 'custom_name');
			nameInput.value = ed.name;
			nameInput.addEventListener('input', function() {
				syncCustomLiveStats(manager.updateCustomPresetForm({name: nameInput.value}));
			}, false);
			wrap.appendChild(mkEl(doc, 'label', 'fss4-sr-label', '合集名称（重命名保持稳定 ID 与全部规则引用）'));
			wrap.appendChild(nameInput);

			var descInput = mkEl(doc, 'input', 'fss4-sr-input');
			descInput.type = 'text';
			descInput.setAttribute('id', prefix + 'custom-desc');
			descInput.setAttribute('data-fss4-shunt-field', 'custom_desc');
			descInput.value = ed.desc;
			descInput.addEventListener('input', function() {
				syncCustomLiveStats(manager.updateCustomPresetForm({desc: descInput.value}));
			}, false);
			wrap.appendChild(mkEl(doc, 'label', 'fss4-sr-label', '合集说明'));
			wrap.appendChild(descInput);

			var polSel = mkEl(doc, 'select', 'fss4-sr-select');
			polSel.setAttribute('id', prefix + 'custom-policy');
			polSel.setAttribute('data-fss4-shunt-field', 'custom_policy');
			var pols = [['proxy', '代理 (proxy)'], ['direct', '直连 (direct)'], ['reject', '屏蔽 (reject)']];
			for (var pi2 = 0; pi2 < pols.length; pi2++) {
				var optPol = mkEl(doc, 'option', null, pols[pi2][1]);
				optPol.value = pols[pi2][0];
				if (pols[pi2][0] === ed.policy) optPol.selected = true;
				polSel.appendChild(optPol);
			}
			polSel.value = ed.policy;
			polSel.addEventListener('change', function() {
				syncCustomLiveStats(manager.updateCustomPresetForm({policy: polSel.value}));
			}, false);
			wrap.appendChild(mkEl(doc, 'label', 'fss4-sr-label', '推荐策略'));
			wrap.appendChild(polSel);

			var domArea = mkEl(doc, 'textarea', 'fss4-sr-textarea');
			domArea.setAttribute('id', prefix + 'custom-domains');
			domArea.setAttribute('data-fss4-shunt-field', 'custom_domains');
			domArea.value = ed.domains;
			domArea.addEventListener('input', function() {
				syncCustomLiveStats(manager.updateCustomPresetForm({domains: domArea.value}));
			}, false);
			wrap.appendChild(domLabelEl);
			wrap.appendChild(domArea);

			var ipArea = mkEl(doc, 'textarea', 'fss4-sr-textarea');
			ipArea.setAttribute('id', prefix + 'custom-ips');
			ipArea.setAttribute('data-fss4-shunt-field', 'custom_ips');
			ipArea.value = ed.ips;
			ipArea.addEventListener('input', function() {
				syncCustomLiveStats(manager.updateCustomPresetForm({ips: ipArea.value}));
			}, false);
			wrap.appendChild(ipLabelEl);
			wrap.appendChild(ipArea);

			syncCustomLiveStats(ed);

			if (ed.lastError) {
				wrap.appendChild(mkEl(doc, 'div', 'fss4-sr-alert', ed.lastError.message || ed.lastError.code));
			}

			var actionRow = mkEl(doc, 'div', 'fss4-sr-row-actions');
			actionRow.appendChild(mkBtn(doc, '保存到草稿', 'fss4-sr-btn fss4-sr-btn-primary', function() {
				manager.saveCustomPresetDraft();
				notifyChange();
			}, {'data-fss4-sr-action': 'custom-save'}));
			actionRow.appendChild(mkBtn(doc, '取消编辑（零写入）', 'fss4-sr-btn', function() {
				manager.cancelCustomPresetEdit();
				notifyChange();
			}, {'data-fss4-sr-action': 'custom-cancel'}));
			if (!ed.isNew) {
				actionRow.appendChild(mkBtn(doc, '删除合集（草稿）', 'fss4-sr-btn', function() {
					manager.requestDeleteCustomPreset(ed.selectedId);
					render();
				}, {'data-fss4-sr-action': 'custom-request-delete'}));
			}
			wrap.appendChild(actionRow);

			/* Pending Draft Delete Confirmation Panel */
			if (vm.pendingDelete) {
				var delPanel = mkEl(doc, 'div', 'fss4-sr-delete-panel');
				delPanel.setAttribute('data-fss4-sr-section', 'custom-delete-confirm');
				delPanel.appendChild(mkEl(doc, 'div', 'fss4-sr-alert',
					'草稿删除确认：定制合集“' + vm.pendingDelete.presetLabel + '”正被 ' +
					vm.pendingDelete.referencingRules.length + ' 条规则引用（仅修改草稿，提交前不写 DBus）。'));
				if (vm.pendingDelete.referencingRules.length > 0) {
					var refNames = vm.pendingDelete.referencingRules.map(function(rr) { return '#' + rr.order + ' ' + rr.id; }).join(', ');
					delPanel.appendChild(mkEl(doc, 'div', 'fss4-sr-meta', '受影响规则：' + refNames));
				}
				var delBtns = mkEl(doc, 'div', 'fss4-sr-row-actions');
				var mfInfo = manager.getManifestInfo();
				var replaceOptions = (mfInfo && Array.isArray(mfInfo.items) ? mfInfo.items : []).map(function(x) {
					return {id: x.id, label: x.label};
				});
				for (var rcIdx = 0; rcIdx < vm.customPresets.length; rcIdx++) {
					if (vm.customPresets[rcIdx].id !== vm.pendingDelete.presetId) {
						replaceOptions.push({id: vm.customPresets[rcIdx].id, label: '[定制] ' + vm.customPresets[rcIdx].label});
					}
				}
				if (vm.pendingDelete.referencingRules.length > 0 && replaceOptions.length > 0) {
					var repSel = mkEl(doc, 'select', 'fss4-sr-select');
					repSel.setAttribute('id', prefix + 'custom-delete-replace');
					repSel.setAttribute('data-fss4-shunt-field', 'custom_delete_replace');
					for (var ro = 0; ro < replaceOptions.length; ro++) {
						var roOpt = mkEl(doc, 'option', null, replaceOptions[ro].label + ' (' + replaceOptions[ro].id + ')');
						roOpt.value = replaceOptions[ro].id;
						repSel.appendChild(roOpt);
					}
					repSel.value = replaceOptions[0].id;
					delBtns.appendChild(repSel);
					delBtns.appendChild(mkBtn(doc, '替换引用并删除（草稿）', 'fss4-sr-btn', function() {
						manager.resolveDeleteCustomPreset(vm.pendingDelete.presetId, {
							action: 'replace_ref',
							replacementPresetId: repSel.value
						});
						notifyChange();
					}, {'data-fss4-sr-action': 'custom-delete-replace'}));
				}
				delBtns.appendChild(mkBtn(doc, '级联删除引用规则（草稿）', 'fss4-sr-btn', function() {
					manager.resolveDeleteCustomPreset(vm.pendingDelete.presetId, {action: 'cascade_delete'});
					notifyChange();
				}, {'data-fss4-sr-action': 'custom-delete-cascade'}));
				delBtns.appendChild(mkBtn(doc, '取消删除', 'fss4-sr-btn', function() {
					manager.resolveDeleteCustomPreset(vm.pendingDelete.presetId, {action: 'cancel'});
					notifyChange();
				}, {'data-fss4-sr-action': 'custom-delete-cancel'}));
				delPanel.appendChild(delBtns);
				wrap.appendChild(delPanel);
			}

			if (!vm.precheck.canApply) {
				wrap.appendChild(mkEl(doc, 'div', 'fss4-sr-alert',
					'预检阻断：' + vm.precheck.blockingIssues.map(function(x) { return x.code; }).join(', ')));
			}
		}

		function render() {
			clearChildren(container);
			var wrap = mkEl(doc, 'div', 'fss4-sr-view fss4-sr-view-' + route);
			wrap.setAttribute('data-fss4-shunt-view', route);
			if (route === 'library') renderLibraryView(wrap);
			else if (route === 'custom') renderCustomView(wrap);
			else renderRulesView(wrap);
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

	function mountShuntRulesRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountShuntRulesRoutes requires document');
		var manager = opts.manager || createShuntRulesManager(opts.managerOptions || {});
		var handles = {};
		var mountIds = {
			rules: 'fss4-shunt-rules-main',
			library: 'fss4-shunt-presets-main',
			custom: 'fss4-shunt-custom-main'
		};

		function syncAll() {
			ROUTES.forEach(function(r) {
				if (handles[r]) handles[r].render();
			});
		}

		function show(route) {
			var r = String(route || 'rules').replace(/^#/, '').split('?')[0];
			if (ROUTES.indexOf(r) === -1) r = 'rules';
			ROUTES.forEach(function(k) {
				if (!handles[k]) return;
				if (k === r) handles[k].show();
				else handles[k].hide();
			});
			return handles[r] || null;
		}

		ROUTES.forEach(function(r) {
			var el = doc.getElementById(mountIds[r]);
			if (!el) return;
			handles[r] = mountShuntRules(el, {
				document: doc,
				route: r,
				manager: manager,
				onSyncAll: syncAll,
				onNavigate: function(targetRoute, focusId) {
					if (typeof opts.onNavigate === 'function') opts.onNavigate(targetRoute, focusId);
				}
			});
		});

		return {
			manager: manager,
			rules: handles.rules || null,
			library: handles.library || null,
			custom: handles.custom || null,
			syncAll: syncAll,
			show: show,
			unmount: function() {
				ROUTES.forEach(function(k) {
					if (handles[k]) handles[k].unmount();
				});
			}
		};
	}

	return {
		MAX_STORED_RULES: MAX_STORED_RULES,
		MAX_ENABLED_TARGETS: MAX_ENABLED_TARGETS,
		MAX_CUSTOM_PRESETS: MAX_CUSTOM_PRESETS,
		CUSTOM_PRESETS_WARN_BYTES: CUSTOM_PRESETS_WARN_BYTES,
		CUSTOM_PRESETS_MAX_BYTES: CUSTOM_PRESETS_MAX_BYTES,
		ROUTES: ROUTES,
		ROUTE_PAGES: ROUTE_PAGES,
		redactSensitiveText: redactSensitiveText,
		sanitizeKvForShunt: sanitizeKvForShunt,
		utf8ByteLength: utf8ByteLength,
		base64EncodeUtf8: base64EncodeUtf8,
		base64DecodeUtf8: base64DecodeUtf8,
		canonicalJson: canonicalJson,
		sha256Hex: sha256Hex,
		parseDomainRulesText: parseDomainRulesText,
		parseIpRulesText: parseIpRulesText,
		normalizeCustomPreset: normalizeCustomPreset,
		serializeCustomPreset: serializeCustomPreset,
		encodeCustomPresetsPayload: encodeCustomPresetsPayload,
		classifyCustomPayloadBytes: classifyCustomPayloadBytes,
		estimateCustomPresetsPayload: estimateCustomPresetsPayload,
		verifyCustomPresetsQuota: verifyCustomPresetsQuota,
		normalizeRule: normalizeRule,
		serializeRuleForDbus: serializeRuleForDbus,
		normalizeBuiltInManifest: normalizeBuiltInManifest,
		ruleSourceView: ruleSourceView,
		ruleHitStatus: ruleHitStatus,
		exampleAssetMaterials: exampleAssetMaterials,
		searchBuiltInPresets: searchBuiltInPresets,
		computeQuota: computeQuota,
		extractRuleMaterialSet: extractRuleMaterialSet,
		analyzeOverlaps: analyzeOverlaps,
		buildRoutesSnapshot: buildRoutesSnapshot,
		compileRoutes: compileRoutes,
		createShuntRulesManager: createShuntRulesManager,
		mountShuntRules: mountShuntRules,
		mountShuntRulesRoutes: mountShuntRulesRoutes
	};
}));
