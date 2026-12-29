/* Fancyss Horizon 4.0 Shunt Hot-Reload, Front-Hop Reclaim & Firewall Guard
 * Joint Commit Execution-Plan, Lifecycle Verifier & Receipt Presenter (Issue #124).
 *
 * Shared by #82 (change preview & original-ID query), #88 (dual-stack branch editing),
 * #83 (auto-failover handoff), and #91 (read-only path diagnostics).
 *
 * Hard Constraints:
 * - Pure ES5 UMD (window.Fss4ShuntExec / module.exports): var/function only; zero ES6+ syntax or helpers.
 * - Strictly read-only / client-side: zero raw HTML injection, zero browser storage,
 *   zero legacy shell prewrite / DBus / xray / iptables / ip6tables / nft / real writes (writes: 0).
 * - Preserves 3.6.10 #67 optimization defaults strictly OFF (ss_basic_fw_batch_restore="0",
 *   ss_basic_fp_reuse_*="0") unless explicitly enabled by config.
 * - Complete redactText + recursive redactTree across EVERY public return, preview, diff,
 *   receipt, error, envelope, and pure-ES5 SHA-256 fingerprint (never serializes raw KV/secrets).
 * - Honest evidence levels: never fabricates loadedVerified=true without verified readback;
 *   never releases FSS_FC_GUARD/FSS_FC_GUARD6 while active/protected/failed/unverified.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-acl.js'),
			tryReq('./fss4-txn.js')
		);
	} else {
		root.Fss4ShuntExec = factory(
			root,
			root.Fss4Acl || null,
			root.Fss4Txn || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, DefaultAcl, DefaultTxn) {
	'use strict';

	var SCOPE = 'shunt.apply';
	var MAX_SAFE_UINT = 9007199254740991;
	var MAX_CHAIN_HOPS = 8;
	var MAX_STORED_ROWS = 16;
	var MAX_CONFIGURED_TARGETS = 8;

	var RELOAD_MODES = ['no_op', 'hot_reload', 'protected_rebuild', 'full_restart'];
	var RELOAD_SCOPES = ['noop', 'hot', 'acl_reload', 'nat_reload', 'protected_rebuild', 'full_restart'];
	var RUNNERS = ['hot', 'cold', 'failover'];
	var FIREWALL_TABLES = ['nat4', 'mangle4', 'acl4', 'nat6', 'mangle6', 'acl6'];
	var FIREWALL_TABLE_META = {
		nat4: {id: 'nat4', family: 'ipv4', table: 'nat', guardChain: 'FSS_FC_GUARD'},
		mangle4: {id: 'mangle4', family: 'ipv4', table: 'mangle', guardChain: 'FSS_FC_GUARD'},
		acl4: {id: 'acl4', family: 'ipv4', table: 'filter', guardChain: 'FSS_FC_GUARD'},
		nat6: {id: 'nat6', family: 'ipv6', table: 'nat', guardChain: 'FSS_FC_GUARD6'},
		mangle6: {id: 'mangle6', family: 'ipv6', table: 'mangle', guardChain: 'FSS_FC_GUARD6'},
		acl6: {id: 'acl6', family: 'ipv6', table: 'filter', guardChain: 'FSS_FC_GUARD6'}
	};
	var GUARD_CHAINS = {
		ipv4: 'FSS_FC_GUARD',
		ipv6: 'FSS_FC_GUARD6'
	};
	var OPT_FLAG_KEYS = [
		'ss_basic_fw_batch_restore',
		'ss_basic_fp_reuse_dnsmasq',
		'ss_basic_fp_reuse_chnroute',
		'ss_basic_fp_reuse_xray',
		'ss_basic_fp_reuse_airport_dns'
	];
	var OPT_FLAG_DEFAULTS = {
		ss_basic_fw_batch_restore: '0',
		ss_basic_fp_reuse_dnsmasq: '0',
		ss_basic_fp_reuse_chnroute: '0',
		ss_basic_fp_reuse_xray: '0',
		ss_basic_fp_reuse_airport_dns: '0'
	};
	var FAILOVER_WRITE_KEYS = [
		'fss_node_current',
		'fss_node_failover_backup',
		'fss_node_current_identity',
		'fss_node_failover_identity',
		'ssconf_basic_node',
		'ss_failover_s4_3',
		'fss_failover_node_identity'
	];
	var RECEIPT_STATES = ['accepted', 'saved', 'loading', 'loaded', 'saved_only', 'old_running', 'failed', 'protected', 'unknown'];
	var COMPONENT_STATES = ['pending', 'unchanged', 'verified', 'restored', 'failed', 'unknown', 'skipped'];
	var LOADED_COMPONENT_STATES = ['verified', 'unchanged', 'skipped'];
	var TXN_GUARD_STATES = ['unchanged', 'active', 'restored', 'unknown'];
	var ROLLBACK_STATES = ['not_required', 'verified', 'restored', 'unavailable', 'failed', 'not_attempted'];
	var NEXT_ACTIONS = ['none', 'apply', 'query', 'reconcile', 'preview', 'repair'];
	var EVIDENCE_LEVELS = ['predicted', 'loaded', 'probed', 'unknown'];
	var INTERRUPT_ESTIMATES_MS = {
		noop: 0,
		no_op: 0,
		hot: 20,
		hot_reload: 20,
		acl_reload: 80,
		nat_reload: 120,
		protected_rebuild: 300,
		full_restart: 1200
	};

	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_(json|pass)$|^ssconf_basic_(password|server|v2ray_uuid|xray_uuid|trojan_uuid|naive_pass|naive_user|hy2_pass|hy2_obfs_pass|anytls_pass|rss_protocol_param|v2ray_json|xray_json|tuic_json|naive_json|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json)_|(?:v2ray|xray|tuic|naive|ss|l3_finalmask)_json|^_server$|^server$|^address$|^host$|^url$|^rawUrl$|^raw_url$|^grantId$|^grant_id$|^psk$|pre[_-]?shared[_-]?key|preshared[_-]?key|preSharedKey|privkey|fmpass|fm_pass|finalmask|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|naive_user|rss_protocol_param|password|passwd|passphrase|secret|token|cookie|authorization|uuid|publickey|privatekey|shortid|subscribe|subscription|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|credential|api[_-]?key|(^|[_.-])(pass|auth|private|rss|link|links|pwd|pw|psk)($|[_.-]))/i;
	var PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
	var PROXY_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|hy2|tuic|naive\+https|naive\+quic|naive|anytls|socks5h?|socks|wireguard|wg|masque):\/\/[^\s"'<>\x60)]+/gi;
	var CRED_URI_RE = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/\s@]+(@)/g;
	var RAW_HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>\x60)]+/gi;
	var AUTH_HEADER_RE = /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+|\b(?:Bearer|Basic|Token)\s+)[^\s"',;]{4,}/gi;
	var UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
	var JSON_SENSITIVE_FIELD_RE = /("(?:[^"]*(?:password|passwd|passphrase|secret|token|uuid|api_?key|private_?key|public_?key|privkey|short_?id|pre[_-]?shared[_-]?key|preshared[_-]?key|preSharedKey|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|fmpass|fm_pass|naive_user|rss_protocol_param|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|v2ray_json|xray_json|tuic_json|naive_json|authorization|subscription|sub_?url|subscribe_?url)|grantId|grant_id|psk|url|rawUrl|raw_url|server|address|fss_node_\d+|ss_subprof_(?!ids")[^"]*|ss_online_links|ss_base64_links)"\s*:\s*)"(?:\\.|[^"\\])*"/gi;
	var SENSITIVE_PARAM_RE = /(\b(?:[a-z0-9_]*?(?:password|passwd|passphrase|secret|token|uuid|api[_-]?key|private[_-]?key|privkey|shortid|pre[_-]?shared[_-]?key|preshared[_-]?key|preSharedKey|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|fmpass|fm_pass|naive_user|rss_protocol_param|hy2_obfs_pass|hy2_pass|naive_pass|anytls_pass|v2ray_json|xray_json|tuic_json|naive_json|subscription|sub[_-]?url)|grantId|grant_id|psk|rawUrl|raw_url)\s*[=:]\s*)[^\s&"',;}\]]+/gi;
	var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	var hasOwn = Object.prototype.hasOwnProperty;

	/* =====================================================================
	 * Pure ES5 Base Utilities, UTF-8 / Base64 / SHA-256 & Complete Redaction
	 * ===================================================================== */
	function own(obj, key) {
		return obj !== null && obj !== undefined && hasOwn.call(obj, key);
	}
	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}
	function isUint(n) {
		return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= MAX_SAFE_UINT;
	}
	function isId(s) {
		return typeof s === 'string' && s.length >= 1 && s.length <= 128 &&
			s !== '.' && s !== '..' &&
			s.indexOf('\n') === -1 && s.indexOf('\r') === -1 && ID_RE.test(s);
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
	function idxOf(arr, v) {
		return Array.isArray(arr) ? arr.indexOf(v) : -1;
	}
	function hasItem(arr, v) {
		return idxOf(arr, v) !== -1;
	}
	function startsWithStr(s, prefix) {
		var str = String(s === null || s === undefined ? '' : s);
		var pre = String(prefix === null || prefix === undefined ? '' : prefix);
		return str.length >= pre.length && str.slice(0, pre.length) === pre;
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
	function uniqStr(arr) {
		var out = [];
		var list = Array.isArray(arr) ? arr : [];
		for (var i = 0; i < list.length; i++) {
			var s = String(list[i]);
			if (out.indexOf(s) === -1) out.push(s);
		}
		return out;
	}
	function sortStr(arr) {
		return uniqStr(arr).sort();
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
	function base64DecodeUtf8(b64) {
		if (typeof b64 !== 'string' || !b64) return '';
		var cleaned = b64.replace(/\s+/g, '');
		if (!cleaned || (cleaned.length % 4) === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return '';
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
	function tryParseJsonOrB64(raw) {
		if (isObj(raw) || Array.isArray(raw)) return raw;
		if (typeof raw !== 'string') return null;
		var t = trim(raw);
		if (!t) return null;
		if (t.charAt(0) === '{' || t.charAt(0) === '[') {
			try { return JSON.parse(t); } catch (e1) { return null; }
		}
		var dec = base64DecodeUtf8(t);
		if (dec) {
			var dt = trim(dec);
			if (dt.charAt(0) === '{' || dt.charAt(0) === '[') {
				try { return JSON.parse(dt); } catch (e2) { return null; }
			}
		}
		return null;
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

	function tryParseJsonObjectOrArray(raw) {
		if (typeof raw !== 'string') return null;
		var t = trim(raw);
		if (!t || (t.charAt(0) !== '{' && t.charAt(0) !== '[')) return null;
		try {
			var parsed = JSON.parse(t);
			return (isObj(parsed) || Array.isArray(parsed)) ? parsed : null;
		} catch (e) {
			return null;
		}
	}
	function escapeRegex(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}
	function redactTextPlain(input, extraSecrets) {
		var s = String(input === null || input === undefined ? '' : input);
		if (!s) return '';
		s = s
			.replace(PEM_KEY_RE, '[REDACTED_KEY]')
			.replace(PROXY_URI_RE, '[REDACTED_URI]')
			.replace(CRED_URI_RE, '$1[REDACTED]$2')
			.replace(RAW_HTTP_URL_RE, '[REDACTED_URL]')
			.replace(AUTH_HEADER_RE, '$1[REDACTED]')
			.replace(UUID_RE, '[REDACTED_UUID]')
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
	function redactText(input, extraSecrets) {
		var s = String(input === null || input === undefined ? '' : input);
		if (!s) return '';
		var parsed = tryParseJsonObjectOrArray(s);
		if (parsed) {
			return redactTextPlain(JSON.stringify(redactTree(parsed, extraSecrets, [])), extraSecrets);
		}
		return redactTextPlain(s, extraSecrets);
	}
	function redactTree(val, extraSecrets, seen) {
		if (val === null || val === undefined) return val;
		if (typeof val === 'string') return redactText(val, extraSecrets);
		if (typeof val === 'number' || typeof val === 'boolean') return val;
		var visited = Array.isArray(seen) ? seen : [];
		if (visited.indexOf(val) !== -1) return '[CYCLE]';
		if (Array.isArray(val)) {
			var nextArrVis = visited.concat([val]);
			var outArr = [];
			for (var i = 0; i < val.length; i++) {
				outArr.push(redactTree(val[i], extraSecrets, nextArrVis));
			}
			return outArr;
		}
		if (isObj(val)) {
			var nextObjVis = visited.concat([val]);
			var outObj = {};
			var keys = Object.keys(val);
			var fieldSensitive = typeof val.field === 'string' && SENSITIVE_KEY_RE.test(val.field);
			var fieldIsKvPatch = val.field === 'shunt.kvPatch';
			for (var k = 0; k < keys.length; k++) {
				var key = keys[k];
				if (SENSITIVE_KEY_RE.test(key) || (fieldSensitive && (key === 'before' || key === 'after' || key === 'value' || key === 'current' || key === 'modified'))) {
					outObj[key] = (val[key] === null || val[key] === undefined || val[key] === '') ? val[key] : '[REDACTED]';
				} else if (fieldIsKvPatch && typeof val[key] === 'string' && (key === 'before' || key === 'after' || key === 'value')) {
					var parsedPatch = tryParseJsonOrB64(val[key]);
					if (parsedPatch && typeof parsedPatch === 'object') {
						outObj[key] = redactTextPlain(JSON.stringify(redactTree(parsedPatch, extraSecrets, nextObjVis)), extraSecrets);
					} else {
						outObj[key] = redactText(val[key], extraSecrets);
					}
				} else {
					outObj[key] = redactTree(val[key], extraSecrets, nextObjVis);
				}
			}
			return outObj;
		}
		return val;
	}
	function pushSecret(out, s) {
		if (typeof s !== 'string') return;
		var t = trim(s);
		if (t.length >= 4 && out.indexOf(t) === -1) out.push(t);
	}
	function collectSecretsDeep(val, out, seen) {
		if (!val || typeof val !== 'object') return;
		var visited = Array.isArray(seen) ? seen : [];
		if (visited.indexOf(val) !== -1) return;
		var nextVis = visited.concat([val]);
		if (Array.isArray(val)) {
			for (var ai = 0; ai < val.length; ai++) {
				collectSecretsDeep(val[ai], out, nextVis);
			}
			return;
		}
		var keys = Object.keys(val);
		var fieldSensitive = typeof val.field === 'string' && SENSITIVE_KEY_RE.test(val.field);
		var fieldIsKvPatch = val.field === 'shunt.kvPatch';
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var v = val[k];
			if (typeof v === 'string') {
				if (SENSITIVE_KEY_RE.test(k) || (fieldSensitive && (k === 'before' || k === 'after' || k === 'value' || k === 'current' || k === 'modified'))) {
					pushSecret(out, v);
					var parsed = tryParseJsonOrB64(v);
					if (parsed && typeof parsed === 'object') {
						collectSecretsDeep(parsed, out, nextVis);
					}
				} else if (fieldIsKvPatch && (k === 'before' || k === 'after' || k === 'value')) {
					var parsedPatch = tryParseJsonOrB64(v);
					if (parsedPatch && typeof parsedPatch === 'object') {
						collectSecretsDeep(parsedPatch, out, nextVis);
					}
				} else {
					var parsedJson = tryParseJsonObjectOrArray(v);
					if (parsedJson) {
						collectSecretsDeep(parsedJson, out, nextVis);
					}
				}
			} else if (v && typeof v === 'object') {
				if (k === 'dnsRecords') {
					var dkeys = Object.keys(v);
					for (var di = 0; di < dkeys.length; di++) {
						if (dkeys[di].indexOf('.') !== -1) pushSecret(out, dkeys[di]);
					}
				}
				collectSecretsDeep(v, out, nextVis);
			}
		}
	}
	function collectSecrets(input, opts) {
		var out = [];
		if (isObj(opts) && Array.isArray(opts.secrets)) {
			for (var i = 0; i < opts.secrets.length; i++) pushSecret(out, opts.secrets[i]);
		}
		if (isObj(input) && Array.isArray(input.secrets)) {
			for (var j = 0; j < input.secrets.length; j++) pushSecret(out, input.secrets[j]);
		}
		collectSecretsDeep(input, out, []);
		if (isObj(opts)) collectSecretsDeep(opts, out, []);
		return out;
	}

	/* Project any value or KV map for SHA-256 digesting WITHOUT ever serializing raw KV/secrets into canonicalJson. */
	function sanitizeValueForDigest(val, seen) {
		if (val === null || val === undefined || typeof val === 'number' || typeof val === 'boolean') return val;
		if (typeof val === 'string') {
			var parsedJson = tryParseJsonObjectOrArray(val);
			if (parsedJson) {
				return 'jh:' + sha256Hex(sanitizeValueForDigest(parsedJson, seen)).slice(0, 24);
			}
			return redactText(val) !== val ? ('sh:' + sha256Hex(val).slice(0, 24)) : val;
		}
		var visited = Array.isArray(seen) ? seen : [];
		if (visited.indexOf(val) !== -1) return '[CYCLE]';
		if (Array.isArray(val)) {
			var nextArr = visited.concat([val]);
			var outArr = [];
			for (var i = 0; i < val.length; i++) outArr.push(sanitizeValueForDigest(val[i], nextArr));
			return outArr;
		}
		if (isObj(val)) {
			var nextObj = visited.concat([val]);
			var outObj = {};
			var keys = Object.keys(val).sort();
			for (var j = 0; j < keys.length; j++) {
				var k = keys[j];
				var v = val[k];
				if (v === undefined) continue;
				if (SENSITIVE_KEY_RE.test(k)) {
					outObj['s_' + sha256Hex(k).slice(0, 12)] = 'h:' + sha256Hex(String(v === null ? '' : v)).slice(0, 24);
				} else {
					outObj[k] = sanitizeValueForDigest(v, nextObj);
				}
			}
			return outObj;
		}
		return String(val);
	}

	function projectKvForDigest(kv) {
		var out = {};
		if (!isObj(kv)) return out;
		var keys = Object.keys(kv).sort();
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var v = kv[k];
			if (v === undefined) continue;
			if (SENSITIVE_KEY_RE.test(k)) {
				var parsed = typeof v === 'string' ? tryParseJsonOrB64(v) : null;
				if (parsed && typeof parsed === 'object') {
					out['s_' + sha256Hex(k).slice(0, 12)] = 'jh:' + sha256Hex(sanitizeValueForDigest(parsed, [])).slice(0, 24);
				} else {
					out['s_' + sha256Hex(k).slice(0, 12)] = 'h:' + sha256Hex(String(v === null ? '' : v)).slice(0, 24);
				}
			} else if (typeof v === 'string') {
				out[k] = redactText(v) !== v ? ('rh:' + sha256Hex(v).slice(0, 24)) : v;
			} else {
				out[k] = sanitizeValueForDigest(v, []);
			}
		}
		return out;
	}

	function errorPlan(code, path, extra, secrets) {
		var base = {
			ok: false,
			scope: SCOPE,
			writes: 0,
			businessWrites: 0,
			code: code || 'INVALID_INPUT',
			path: path || 'plan',
			issues: [{code: code || 'INVALID_INPUT', path: path || 'plan'}],
			added: [],
			reused: [],
			toReclaim: [],
			protectedRestartReasons: [],
			restartReasonCodes: [],
			reloadMode: 'no_op',
			reloadScope: 'noop',
			hasRuntimeChanges: false
		};
		if (isObj(extra)) extendObj(base, extra);
		return redactTree(base, secrets);
	}

	function buildNormalizedStateSummary(routes4, routes6, outMap, excKeys, tablesObj, listeners, activeHelperUids) {
		var outNorm = {};
		var oKeys = isObj(outMap) ? Object.keys(outMap).sort() : [];
		var i;
		for (i = 0; i < oKeys.length; i++) {
			var ok = oKeys[i];
			var ob = outMap[ok];
			if (!isObj(ob) || ob.builtin === true) continue;
			outNorm[ok] = {
				uid: String(ob.uid || ''),
				pathUids: Array.isArray(ob.pathUids) ? ob.pathUids.slice() : [],
				dialerTag: String(ob.dialerTag || ''),
				specDigest: String(ob.specDigest || '')
			};
		}
		var tabsNorm = {};
		if (isObj(tablesObj)) {
			var tKeys = Object.keys(tablesObj).sort();
			for (i = 0; i < tKeys.length; i++) {
				var tv = tablesObj[tKeys[i]];
				tabsNorm[tKeys[i]] = isObj(tv) ? String(tv.digest || '') : String(tv || '');
			}
		}
		function normRoutes(arr) {
			var res = [];
			if (!Array.isArray(arr)) return res;
			for (var ri = 0; ri < arr.length; ri++) {
				var rr = arr[ri];
				if (!isObj(rr)) continue;
				res.push({
					matchKey: String(rr.matchKey || ''),
					action: String(rr.action || ''),
					tag: String(rr.tag || ''),
					uid: String(rr.uid || rr.landingUid || ''),
					pathUids: Array.isArray(rr.pathUids) ? rr.pathUids.slice() : []
				});
			}
			return res;
		}
		return {
			routes4: normRoutes(routes4),
			routes6: normRoutes(routes6),
			outbounds: outNorm,
			exceptions: sortStr(Array.isArray(excKeys) ? excKeys : []),
			tables: tabsNorm,
			listeners: isObj(listeners) ? deepClone(listeners) : {},
			activeHelpers: sortStr(Array.isArray(activeHelperUids) ? activeHelperUids : [])
		};
	}

	/* =====================================================================
	 * #67 Optimization Preferences (Default-Off Preservation Guarantee)
	 * ===================================================================== */
	function resolveOptimizationFlags(kv, prefs) {
		var srcKv = isObj(kv) ? kv : {};
		var srcPrefs = isObj(prefs) ? prefs : {};
		var flags = {};
		var explicitlyEnabled = [];
		var absentKeys = [];
		var i, k, raw, prefVal, eff;
		for (i = 0; i < OPT_FLAG_KEYS.length; i++) {
			k = OPT_FLAG_KEYS[i];
			raw = own(srcKv, k) && srcKv[k] !== undefined && srcKv[k] !== null && String(srcKv[k]) !== '' ? String(srcKv[k]) : null;
			if (raw === null) absentKeys.push(k);
			prefVal = own(srcPrefs, k) ? (srcPrefs[k] === true || String(srcPrefs[k]) === '1' ? '1' : '0') : null;
			eff = (prefVal !== null ? prefVal : (raw !== null ? raw : OPT_FLAG_DEFAULTS[k])) === '1' ? '1' : '0';
			flags[k] = eff;
			if (eff === '1') explicitlyEnabled.push(k);
		}
		if (own(srcPrefs, 'batchRestore')) {
			flags.ss_basic_fw_batch_restore = srcPrefs.batchRestore === true ? '1' : '0';
			explicitlyEnabled = OPT_FLAG_KEYS.filter(function(key) { return flags[key] === '1'; });
		}
		return {
			flags: flags,
			batchRestore: flags.ss_basic_fw_batch_restore === '1',
			fpReuse: {
				dnsmasq: flags.ss_basic_fp_reuse_dnsmasq === '1',
				chnroute: flags.ss_basic_fp_reuse_chnroute === '1',
				xray: flags.ss_basic_fp_reuse_xray === '1',
				airportDns: flags.ss_basic_fp_reuse_airport_dns === '1'
			},
			defaultsPreserved: absentKeys.every(function(ak) { return flags[ak] === '0' || own(srcPrefs, ak) || (ak === 'ss_basic_fw_batch_restore' && own(srcPrefs, 'batchRestore')); }),
			defaultsMutated: false,
			explicitlyEnabled: explicitlyEnabled
		};
	}

	/* =====================================================================
	 * #106 Node Catalog, Stable UID / Identity Indexing & Front Chain Walker
	 * ===================================================================== */
	function extractNodesFromKv(kv) {
		var out = [];
		if (!isObj(kv)) return out;
		var keys = Object.keys(kv).sort();
		var s1Map = Object.create(null);
		var s2Ids = Object.create(null);
		var i, k, m, loc, parsed;

		for (i = 0; i < keys.length; i++) {
			k = keys[i];
			m = /^fss_node_(\d+)$/.exec(k);
			if (m) {
				loc = m[1];
				parsed = tryParseJsonOrB64(kv[k]);
				if (isObj(parsed)) {
					var copy = deepClone(parsed);
					if (copy._id === undefined || copy._id === null || copy._id === '') copy._id = loc;
					out.push(copy);
					s2Ids[loc] = true;
				}
			}
		}

		for (i = 0; i < keys.length; i++) {
			k = keys[i];
			m = /^ssconf_basic_(.+)_(\d+)$/.exec(k);
			if (m) {
				var field = m[1];
				loc = m[2];
				if (s2Ids[loc]) continue;
				if (!own(s1Map, loc)) s1Map[loc] = {_id: loc};
				s1Map[loc][field] = kv[k];
			}
		}
		var s1Keys = Object.keys(s1Map).sort(function(a, b) { return Number(a) - Number(b); });
		for (i = 0; i < s1Keys.length; i++) out.push(s1Map[s1Keys[i]]);
		return out;
	}

	function normalizeExtraNodeList(extra) {
		var out = [];
		var i;
		if (Array.isArray(extra)) {
			for (i = 0; i < extra.length; i++) {
				if (isObj(extra[i])) out.push(deepClone(extra[i]));
			}
		} else if (isObj(extra)) {
			var ks = Object.keys(extra).sort();
			for (i = 0; i < ks.length; i++) {
				if (isObj(extra[ks[i]])) {
					var item = deepClone(extra[ks[i]]);
					if (!item.uid && !item._identity && !item.identity) item.uid = ks[i];
					out.push(item);
				}
			}
		}
		return out;
	}

	function computeNodeUid(n) {
		if (!isObj(n)) return '';
		var ident = trim(n._identity !== undefined ? n._identity : (n.identity !== undefined ? n.identity : ''));
		var uid = trim(n.uid !== undefined ? n.uid : (n._uid !== undefined ? n._uid : ''));
		if (uid) return uid;
		if (ident) return ident;
		var loc = trim(n._id !== undefined ? n._id : (n.locator !== undefined ? n.locator : ''));
		return loc ? ('L' + loc) : '';
	}

	function isTruthyFlag(v) {
		return v === true || v === 1 || String(v) === 'true' || String(v) === '1';
	}

	function nodeNeedsHelper(n) {
		if (!isObj(n)) return false;
		if (isTruthyFlag(n.helper) || isTruthyFlag(n.needs_helper) || isTruthyFlag(n.external_helper) || isTruthyFlag(n.runtimeHelper)) return true;
		if (String(n.has_start || '') === '1') return true;
		var ssObfs = lower(trim(n.ss_obfs !== undefined ? n.ss_obfs : (n.ssObfs !== undefined ? n.ssObfs : '')));
		if (String(n.type || '') === '0' && (ssObfs === 'tls' || ssObfs === 'http')) return true;
		return false;
	}

	function nodeConnSpecObj(n) {
		var skip = {
			_id: 1, id: 1, name: 1, alias: 1, remarks: 1, remark: 1,
			_identity: 1, identity: 1, uid: 1, _uid: 1, _source: 1, source: 1,
			_profile_id: 1, locator: 1, order: 1, index: 1, state: 1
		};
		var out = {};
		var keys = Object.keys(n).sort();
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (own(skip, k)) continue;
			var v = n[k];
			if (v === undefined) continue;
			if (SENSITIVE_KEY_RE.test(k)) {
				out['s_' + sha256Hex(k).slice(0, 12)] = 'h:' + sha256Hex(String(v === null ? '' : v)).slice(0, 24);
			} else {
				out[k] = sanitizeValueForDigest(v, []);
			}
		}
		return out;
	}

	function nodeObfsTransportDigest(n) {
		return sha256Hex({
			type: String(n.type !== undefined && n.type !== null ? n.type : ''),
			obfs: String(n.obfs !== undefined && n.obfs !== null ? n.obfs : ''),
			ss_obfs: String(n.ss_obfs !== undefined ? n.ss_obfs : (n.ssObfs !== undefined ? n.ssObfs : '')),
			ss_obfs_host: String(n.ss_obfs_host !== undefined ? n.ss_obfs_host : (n.ssObfsHost !== undefined ? n.ssObfsHost : '')),
			hy2_obfs: String(n.hy2_obfs !== undefined ? n.hy2_obfs : (n.hy2Obfs !== undefined ? n.hy2Obfs : '')),
			hy2_obfs_pass_h: n.hy2_obfs_pass ? sha256Hex(String(n.hy2_obfs_pass)).slice(0, 16) : '',
			transport: String(n.transport !== undefined ? n.transport : (n.network !== undefined ? n.network : '')),
			security: String(n.security !== undefined ? n.security : (n.tls !== undefined ? n.tls : '')),
			sni: String(n.sni !== undefined && n.sni !== null ? n.sni : ''),
			alpn: String(n.alpn !== undefined && n.alpn !== null ? n.alpn : ''),
			flow: String(n.flow !== undefined && n.flow !== null ? n.flow : ''),
			useJson: isTruthyFlag(n.useJson) || isTruthyFlag(n.use_json) || isTruthyFlag(n.v2ray_use_json) || isTruthyFlag(n.xray_use_json)
		});
	}

	function normalizeNodeRecord(raw) {
		var n = isObj(raw) ? deepClone(raw) : {};
		var loc = trim(n._id !== undefined && n._id !== null ? n._id : (n.locator !== undefined && n.locator !== null ? n.locator : ''));
		var uid = computeNodeUid(n);
		var ident = trim(n._identity !== undefined ? n._identity : (n.identity !== undefined ? n.identity : ''));
		var src = trim(n._source !== undefined ? n._source : (n.source !== undefined ? n.source : (n._profile_id || '')));
		var connObj = nodeConnSpecObj(n);
		var connDigest = sha256Hex(connObj);
		var obfsDigest = nodeObfsTransportDigest(n);
		return {
			_raw: n,
			locator: loc,
			uid: uid,
			identity: ident,
			source: src,
			type: String(n.type !== undefined && n.type !== null ? n.type : ''),
			state: trim(n.state || 'ready') || 'ready',
			dialerRaw: trim(n._dialer_proxy !== undefined ? n._dialer_proxy : (n.dialer !== undefined ? n.dialer : (n.dialerRaw !== undefined ? n.dialerRaw : ''))),
			dialerIdentity: trim(n._dialer_proxy_identity !== undefined ? n._dialer_proxy_identity : (n.dialerIdent !== undefined ? n.dialerIdent : '')),
			serverPort: trim(n.port !== undefined && n.port !== null ? n.port : (n.server_port !== undefined && n.server_port !== null ? n.server_port : '')),
			helper: nodeNeedsHelper(n),
			obfsHotReload: n.obfsHotReload !== false && String(n.obfsHotReload) !== 'false',
			connSpecObj: connObj,
			connDigest: connDigest,
			obfsTransportDigest: obfsDigest
		};
	}

	function buildNodeIndex(kv, extraNodes) {
		var list = extractNodesFromKv(kv).concat(normalizeExtraNodeList(extraNodes));
		var byLoc = Object.create(null);
		var byUidGroups = Object.create(null);
		var byIdentity = Object.create(null);
		var ambiguousIdentities = Object.create(null);
		var i;

		for (i = 0; i < list.length; i++) {
			var rec = normalizeNodeRecord(list[i]);
			if (rec.locator) byLoc[rec.locator] = rec;
			if (rec.uid) {
				if (!own(byUidGroups, rec.uid)) byUidGroups[rec.uid] = [];
				byUidGroups[rec.uid].push(rec);
			}
		}

		var byUid = Object.create(null);
		var conflicts = [];
		var uidKeys = Object.keys(byUidGroups).sort();
		for (i = 0; i < uidKeys.length; i++) {
			var u = uidKeys[i];
			var grp = byUidGroups[u];
			var byLocInGrp = Object.create(null);
			var distinctRecs = [];
			for (var gi = 0; gi < grp.length; gi++) {
				var lk = grp[gi].locator || ('_idx_' + gi);
				byLocInGrp[lk] = grp[gi];
			}
			var lks = Object.keys(byLocInGrp).sort(function(a, b) {
				var na = /^[0-9]+$/.test(a) ? Number(a) : 999999999;
				var nb = /^[0-9]+$/.test(b) ? Number(b) : 999999999;
				return na - nb;
			});
			var specDigests = [];
			for (var li = 0; li < lks.length; li++) {
				var r = byLocInGrp[lks[li]];
				distinctRecs.push(r);
				if (specDigests.indexOf(r.connDigest) === -1) specDigests.push(r.connDigest);
			}
			if (specDigests.length > 1) conflicts.push(u);
			byUid[u] = distinctRecs[0];
			if (distinctRecs[0].identity) {
				var idv = distinctRecs[0].identity;
				if (own(byIdentity, idv) && byIdentity[idv].uid !== u) {
					ambiguousIdentities[idv] = true;
				} else {
					byIdentity[idv] = distinctRecs[0];
				}
			}
		}

		return {
			byLoc: byLoc,
			byUid: byUid,
			byIdentity: byIdentity,
			ambiguousIdentities: ambiguousIdentities,
			conflicts: sortStr(conflicts)
		};
	}

	function resolveNodeUid(rawRef, expectedIdentity, idx) {
		var s = trim(rawRef === null || rawRef === undefined ? '' : String(rawRef));
		var expId = trim(expectedIdentity === null || expectedIdentity === undefined ? '' : String(expectedIdentity));
		if (expId) {
			if (idx.ambiguousIdentities[expId]) return {uid: null, err: 'IDENTITY_CONFLICT'};
			if (own(idx.byUid, expId)) return {uid: expId, err: null};
			if (own(idx.byIdentity, expId)) return {uid: idx.byIdentity[expId].uid, err: null};
			if (s && own(idx.byLoc, s)) {
				var occ = idx.byLoc[s];
				if (occ.uid !== expId && occ.identity !== expId) {
					return {uid: null, err: 'IDENTITY_MISMATCH'};
				}
			}
			return {uid: null, err: 'DANGLING_NODE_REF'};
		}
		if (!s) return {uid: null, err: null};
		if (own(idx.byUid, s)) return {uid: s, err: null};
		if (!idx.ambiguousIdentities[s] && own(idx.byIdentity, s)) return {uid: idx.byIdentity[s].uid, err: null};
		if (own(idx.byLoc, s)) {
			if (idx.byLoc[s].state === 'invalid') return {uid: null, err: 'DANGLING_NODE_REF'};
			return {uid: idx.byLoc[s].uid, err: null};
		}
		return {uid: null, err: 'DANGLING_NODE_REF'};
	}

	function systemLocatorOf(kv) {
		if (!isObj(kv)) return '';
		if (String(kv.fss_data_schema || '') === '2') {
			return trim(kv.fss_node_current || kv.ss_basic_shunt_default_node || '');
		}
		return trim(kv.ssconf_basic_node || kv.ss_basic_shunt_default_node || '');
	}

	function walkFrontChain(startUid, idx, initialAcc) {
		var acc = Array.isArray(initialAcc) ? initialAcc.slice() : [];
		var list = [];
		var cur = startUid;
		while (cur) {
			if (!own(idx.byUid, cur)) return {list: list, err: 'DANGLING_FRONT_REF'};
			if (acc.indexOf(cur) !== -1) return {list: list, err: 'CHAIN_CYCLE'};
			if (acc.length >= MAX_CHAIN_HOPS) return {list: list, err: 'CHAIN_DEPTH'};
			list.push(cur);
			acc.push(cur);
			var node = idx.byUid[cur];
			var d = node.dialerRaw;
			if (!d || d === 'inherit' || d === 'NONE' || d === 'none' || d === '0' || d === 'direct') {
				break;
			}
			var nx = resolveNodeUid(d, node.dialerIdentity, idx);
			if (nx.err) {
				return {list: list, err: nx.err === 'DANGLING_NODE_REF' ? 'DANGLING_FRONT_REF' : nx.err};
			}
			cur = nx.uid;
		}
		return {list: list, err: null};
	}

	/* =====================================================================
	 * Server Direct-Bypass Resolution (IPv4 A / IPv6 AAAA & IPv6-only Check)
	 * ===================================================================== */
	function toStrArr(v) {
		if (Array.isArray(v)) {
			var out = [];
			for (var i = 0; i < v.length; i++) {
				var s = trim(v[i]);
				if (s) out.push(s);
			}
			return out;
		}
		if (typeof v === 'string' && trim(v)) return [trim(v)];
		return [];
	}

	function resolveServerBypass(nodeRec, dnsRecords, nodeV4Only) {
		var raw = isObj(nodeRec && nodeRec._raw) ? nodeRec._raw : {};
		var srv = trim(raw.server !== undefined ? raw.server : (raw.address !== undefined ? raw.address : (raw.host !== undefined ? raw.host : '')));
		var dnsRec = (isObj(dnsRecords) && srv && isObj(dnsRecords[srv])) ? dnsRecords[srv] : {};
		var aList = toStrArr(raw.ipv4 !== undefined ? raw.ipv4 : (raw.serverIpv4 !== undefined ? raw.serverIpv4 : (raw.serverA !== undefined ? raw.serverA : raw.a)));
		if (aList.length === 0) {
			if (IPV4_RE.test(srv)) aList = [srv];
			else aList = toStrArr(dnsRec.a !== undefined ? dnsRec.a : dnsRec.ipv4);
		}
		var aaaaList = toStrArr(raw.ipv6 !== undefined ? raw.ipv6 : (raw.serverIpv6 !== undefined ? raw.serverIpv6 : (raw.serverAAAA !== undefined ? raw.serverAAAA : raw.aaaa)));
		if (aaaaList.length === 0) {
			if (srv && srv.indexOf(':') !== -1 && !IPV4_RE.test(srv)) aaaaList = [srv];
			else aaaaList = toStrArr(dnsRec.aaaa !== undefined ? dnsRec.aaaa : dnsRec.ipv6);
		}
		var useList = nodeV4Only ? sortStr(aList) : sortStr(aList.concat(aaaaList));
		var entries = [];
		for (var i = 0; i < useList.length; i++) {
			var ip = useList[i];
			var famCode = IPV4_RE.test(ip) ? '4' : '6';
			var id = 'e' + famCode + '_' + sha256Hex(famCode + '|' + ip).slice(0, 24);
			entries.push({
				id: id,
				family: famCode === '6' ? 'ipv6' : 'ipv4',
				famCode: famCode,
				ipv6OnlyServer: (aList.length === 0 && aaaaList.length > 0)
			});
		}
		var noA = Boolean(nodeV4Only && srv && !IPV4_RE.test(srv) && aList.length === 0);
		return {
			entries: entries,
			noA: noA,
			ipv6OnlyServer: (aList.length === 0 && aaaaList.length > 0),
			aCount: aList.length,
			aaaaCount: aaaaList.length
		};
	}

	/* =====================================================================
	 * Route Table & ACL Normalization (#108 Single Decision Table Consumer)
	 * ===================================================================== */
	function firstPresent(obj, keys) {
		if (!isObj(obj)) return undefined;
		for (var i = 0; i < keys.length; i++) {
			if (own(obj, keys[i]) && obj[keys[i]] !== undefined && obj[keys[i]] !== null && String(obj[keys[i]]) !== '') {
				return obj[keys[i]];
			}
		}
		return undefined;
	}

	function prefixSpecKey(pathUids, k, byUidSpec, binding, frontMode) {
		var pu = pathUids.slice(0, k);
		var cs = [];
		for (var i = 0; i < pu.length; i++) {
			var rec = own(byUidSpec, pu[i]) ? byUidSpec[pu[i]] : null;
			cs.push(rec ? rec.connDigest : 'missing');
		}
		if (k < pathUids.length) return canonicalJson({uids: pu, cs: cs});
		return canonicalJson({uids: pu, cs: cs, binding: binding, frontMode: frontMode});
	}

	function tagFromSpecKey(specKey) {
		return 'proxy_' + sha256Hex(specKey).slice(0, 32);
	}

	function pairwiseDisjoint(routes) {
		for (var i = 0; i < routes.length; i++) {
			var ti = routes[i].tokens || [];
			for (var j = i + 1; j < routes.length; j++) {
				var tj = routes[j].tokens || [];
				for (var a = 0; a < ti.length; a++) {
					if (tj.indexOf(ti[a]) !== -1) return false;
				}
			}
		}
		return true;
	}

	function normalizeRouteRow(r, idx, fam, kv, sysUid, idxAll, byUidSpec) {
		var rid = String(firstPresent(r, ['ruleId', 'id', 'rowId']) || ('row' + idx));

		/* Fix #4, Round 2 & Round 3: For IPv6, ALWAYS resolve explicit IPv6 target/front keys BEFORE IPv4/generic keys
		 * ONLY when ipv6_mode !== 'inherit'; when ipv6_mode === 'inherit' (and no explicit ipv6_action),
		 * resolve a0 from action/mode so direct/reject inherit cleanly without leaking hidden target_node_id! */
		var v6ModeRaw = fam === '6' ? lower(trim(r.ipv6_mode !== undefined && r.ipv6_mode !== null ? String(r.ipv6_mode) : '')) : '';
		var a0Keys = fam === '6'
			? (v6ModeRaw === 'inherit' ? ['ipv6_action', 'action', 'mode'] : ['ipv6_action', 'ipv6_mode', 'action', 'mode'])
			: ['action', 'mode'];
		var a0 = lower(trim(firstPresent(r, a0Keys) || 'proxy'));
		var v4ActRaw = lower(trim(r.action !== undefined && r.action !== null ? String(r.action) : ''));
		var isRowFollow = (fam === '6' && (v6ModeRaw === 'follow' || (v6ModeRaw === 'inherit' && v4ActRaw === 'follow'))) || a0 === 'follow';
		var tRaw, tIdent;
		if (isRowFollow) {
			tRaw = undefined;
			tIdent = undefined;
		} else if (fam === '6') {
			var explicitV6Target = v6ModeRaw === 'inherit'
				? undefined
				: firstPresent(r, ['targetUid6', 'ipv6_uid', 'ipv6_target_uid', 'ipv6_node_identity', 'ipv6_node_id']);
			if (explicitV6Target !== undefined) {
				tRaw = explicitV6Target;
				tIdent = firstPresent(r, ['ipv6_node_identity']);
			} else {
				tRaw = firstPresent(r, ['target_node_identity', 'targetUid', 'target_node_id', 'node_id', 'nodeId', 'landingUid', 'target', 'uid']);
				tIdent = firstPresent(r, ['target_node_identity']);
			}
		} else {
			tRaw = firstPresent(r, ['targetUid4', 'targetUid', 'target_node_identity', 'target_node_id', 'node_id', 'nodeId', 'landingUid', 'target', 'uid']);
			tIdent = firstPresent(r, ['target_node_identity']);
		}

		var fRaw, fIdent;
		if (fam === '6' && v6ModeRaw !== 'inherit') {
			var explicitV6Front = firstPresent(r, ['ipv6_dialer_node_identity', 'ipv6_front_uid', 'ipv6_dialer_node_id', 'front6']);
			if (explicitV6Front !== undefined) {
				fRaw = explicitV6Front;
				fIdent = firstPresent(r, ['ipv6_dialer_node_identity']);
			} else if (own(r, 'front6Mode') && r.front6Mode) {
				fRaw = r.front6Mode === 'none' ? 'NONE' : (r.front6Mode === 'inherit' ? '' : firstPresent(r, ['ipv6_dialer_node_id', 'dialer_node_id']));
				fIdent = firstPresent(r, ['ipv6_dialer_node_identity']);
			} else {
				fRaw = firstPresent(r, ['dialer_node_identity', 'front_uid', 'front', 'dialer', 'dialer_node_id', 'front_node_id']);
				fIdent = firstPresent(r, ['dialer_node_identity']);
			}
		} else {
			fRaw = firstPresent(r, ['dialer_node_identity', 'front_uid', 'front', 'dialer', 'dialer_node_id', 'front_node_id']);
			fIdent = firstPresent(r, ['dialer_node_identity']);
		}

		var act1 = a0 === 'block' ? 'reject' : ((a0 === 'node' || a0 === 'follow') ? 'proxy' : (a0 === 'direct' ? 'direct' : (a0 === 'reject' ? 'reject' : 'proxy')));
		var tStr = tRaw !== undefined && tRaw !== null ? trim(String(tRaw)) : '';
		var tLow = lower(tStr);
		var action = isRowFollow ? 'proxy' : (tLow === 'direct' ? 'direct' : ((tLow === 'reject' || tLow === 'block') ? 'reject' : act1));

		var mk;
		if (typeof r.matchKey === 'string' && r.matchKey.length > 0) {
			mk = r.matchKey;
		} else {
			var dVal = firstPresent(r, ['domains', 'domain']);
			var ipVal = firstPresent(r, ['ips', 'ip', 'cidr']);
			var pVal = firstPresent(r, ['ports', 'port']);
			var sVal = r.matchSet !== undefined ? r.matchSet : undefined;
			if (dVal === undefined && ipVal === undefined && pVal === undefined && sVal === undefined) {
				mk = canonicalJson({ruleId: rid});
			} else {
				mk = canonicalJson({
					d: dVal === undefined ? null : dVal,
					ip: ipVal === undefined ? null : ipVal,
					port: pVal === undefined ? null : pVal,
					set: sVal === undefined ? null : sVal
				});
			}
		}

		var tokens = [];
		if (typeof r.matchKey === 'string' && r.matchKey.length > 0) {
			tokens = [mk];
		} else {
			tokens = sortStr(toStrArr(firstPresent(r, ['domains', 'domain'])).concat(toStrArr(firstPresent(r, ['ips', 'ip']))));
			if (tokens.length === 0) tokens = [mk];
		}

		if (action === 'direct' || action === 'reject') {
			return {
				ok: true,
				route: {
					ruleId: rid, family: fam, matchKey: mk, tokens: tokens,
					action: action, binding: action, landingUid: '', pathUids: [],
					frontMode: 'none', specKey: action, tag: action,
					source: String(r.source || r.inheritSource || 'rule'),
					explicitTag: ''
				}
			};
		}

		var isFollow = isRowFollow || tLow === 'follow' || r.binding === 'follow' || r.follow === true;
		var isInherit = !isFollow && tStr === '' && !(Array.isArray(r.pathUids || r.path) && (r.pathUids || r.path).length > 0);
		var binding = isFollow ? 'follow' : (isInherit ? 'inherit' : 'fixed');
		var explicitPath = Array.isArray(r.pathUids) && r.pathUids.length > 0
			? r.pathUids
			: (Array.isArray(r.path) && r.path.length > 0 ? r.path : null);

		var landingUid = null;
		var err = null;
		if (explicitPath && tStr === '' && !isRowFollow) {
			landingUid = String(explicitPath[explicitPath.length - 1]);
			if (!own(idxAll.byUid, landingUid)) err = 'DANGLING_NODE_REF';
		} else if (isFollow || isInherit) {
			landingUid = sysUid || null;
			if (!landingUid) err = 'DANGLING_NODE_REF';
		} else {
			var resL = resolveNodeUid(tStr, (tIdent && tStr !== tIdent) ? tIdent : '', idxAll);
			landingUid = resL.uid;
			err = resL.err || (landingUid ? null : 'DANGLING_NODE_REF');
		}

		var fStr = fRaw !== undefined && fRaw !== null ? trim(String(fRaw)) : '';
		var fLow = lower(fStr);
		var explicitFm = (fam === '6' && v6ModeRaw !== 'inherit') ? (r.front6Mode || r.frontMode) : (r.front4Mode || r.frontMode);
		var frontMode;
		if (typeof explicitFm === 'string' && hasItem(['inherit', 'none', 'fixed', 'follow'], explicitFm)) {
			frontMode = explicitFm;
		} else if (!fStr || fLow === 'inherit') {
			frontMode = 'inherit';
		} else if (fLow === 'none') {
			frontMode = 'none';
		} else if (fLow === 'follow') {
			frontMode = 'follow';
		} else {
			frontMode = 'fixed';
		}

		var pathUids = [];
		if (!err) {
			if (explicitPath) {
				if (explicitPath.length > MAX_CHAIN_HOPS) {
					err = 'CHAIN_DEPTH';
				} else {
					var seenExp = Object.create(null);
					for (var ei = 0; ei < explicitPath.length; ei++) {
						var eu = String(explicitPath[ei]);
						if (seenExp[eu]) { err = 'CHAIN_CYCLE'; break; }
						seenExp[eu] = true;
						pathUids.push(eu);
					}
				}
			} else {
				var frontStartUid = null;
				if (frontMode === 'inherit') {
					var landRec = idxAll.byUid[landingUid];
					if (landRec && landRec.dialerRaw && landRec.dialerRaw !== 'inherit' && lower(landRec.dialerRaw) !== 'none' && landRec.dialerRaw !== '0' && lower(landRec.dialerRaw) !== 'direct') {
						var rf = resolveNodeUid(landRec.dialerRaw, landRec.dialerIdentity, idxAll);
						if (rf.err) err = rf.err === 'DANGLING_NODE_REF' ? 'DANGLING_FRONT_REF' : rf.err;
						else frontStartUid = rf.uid;
					}
				} else if (frontMode === 'follow') {
					var defDialer = trim((isObj(kv) ? kv.ss_basic_shunt_default_dialer_node : '') || '');
					if (defDialer && lower(defDialer) !== 'none') {
						var rff = resolveNodeUid(defDialer, '', idxAll);
						if (!rff.err) frontStartUid = rff.uid;
					}
				} else if (frontMode === 'fixed') {
					var rfx = resolveNodeUid(fStr, (fIdent && fStr !== fIdent) ? fIdent : '', idxAll);
					if (rfx.err) err = rfx.err === 'DANGLING_NODE_REF' ? 'DANGLING_FRONT_REF' : rfx.err;
					else frontStartUid = rfx.uid;
				}
				if (!err) {
					if (frontStartUid) {
						var walked = walkFrontChain(frontStartUid, idxAll, [landingUid]);
						if (walked.err) err = walked.err;
						else pathUids = walked.list.slice().reverse().concat([landingUid]);
					} else {
						pathUids = [landingUid];
					}
				}
			}
		}

		if (err) return {ok: false, code: err, path: 'table.' + fam + '.' + idx};

		var expTag = (typeof r.tag === 'string' && !explicitPath && !r.specKey && tRaw === undefined && r.uid === undefined) ? r.tag : '';
		var specKey = (typeof r.specKey === 'string' && r.specKey.length > 0)
			? r.specKey
			: (expTag ? (r.pathSpecKey || '') : prefixSpecKey(pathUids, pathUids.length, byUidSpec, binding, frontMode));
		var tag = expTag || tagFromSpecKey(specKey);

		return {
			ok: true,
			route: {
				ruleId: rid, family: fam, matchKey: mk, tokens: tokens,
				action: action, binding: binding, landingUid: landingUid,
				pathUids: pathUids, frontMode: frontMode, specKey: specKey, tag: tag,
				source: String(r.source || r.inheritSource || (binding === 'follow' ? 'follow' : 'rule')),
				explicitTag: expTag
			}
		};
	}

	function extractFamilyRows(table, fam, idxAll, kv, sysLoc) {
		if (!isObj(table)) return [];
		var ord = fam === '4' ? table.order4 : table.order6;
		var direct = fam === '4' ? (table.rows4 || table.ipv4) : (table.rows6 || table.ipv6);
		var rowMap = Object.create(null);
		var sources = [table.rows, table.rowMap, table.ruleMap];
		var i, j;
		for (i = 0; i < sources.length; i++) {
			var src = sources[i];
			if (Array.isArray(src)) {
				for (j = 0; j < src.length; j++) {
					var item = src[j];
					if (!isObj(item)) continue;
					var ik = String(firstPresent(item, ['ruleId', 'id', 'rowId']) || '');
					if (ik && (!item.family || String(item.family) === fam || !own(rowMap, ik))) {
						rowMap[ik] = item;
					}
				}
			} else if (isObj(src)) {
				var ks = Object.keys(src);
				for (j = 0; j < ks.length; j++) rowMap[ks[j]] = src[ks[j]];
			}
		}

		if (Array.isArray(ord)) {
			var out = [];
			for (i = 0; i < ord.length; i++) {
				var it = ord[i];
				if (isObj(it)) {
					out.push(it);
				} else {
					var k = String(it);
					if (own(rowMap, k)) {
						out.push(rowMap[k]);
					} else if (k === 'def' || k === 'default') {
						out.push({ruleId: k, target: String((isObj(kv) && kv.ss_basic_shunt_default_node) || sysLoc || ''), action: 'proxy', matchKey: 'shunt:default'});
					} else if (k === 'rtc') {
						out.push({ruleId: 'rtc', target: String((isObj(kv) && kv.ss_basic_block_webrtc_node) || ''), action: String((isObj(kv) && kv.ss_basic_block_webrtc_action) || 'reject'), matchKey: 'shunt:webrtc'});
					} else if (own(idxAll.byUid, k) || own(idxAll.byLoc, k)) {
						out.push({ruleId: 'item_' + i, target: k, action: 'proxy', matchKey: 'item:' + k});
					} else {
						out.push({ruleId: k, __err: 'INVALID_TABLE_ROW'});
					}
				}
			}
			return out;
		}
		if (Array.isArray(direct)) return direct.slice();
		if (Array.isArray(table.routes)) {
			var byFam = [];
			for (i = 0; i < table.routes.length; i++) {
				if (isObj(table.routes[i]) && String(table.routes[i].family || '4') === fam) {
					byFam.push(table.routes[i]);
				}
			}
			return byFam;
		}
		return [];
	}

	function buildFallbackTableFromKv(kv, caps) {
		var parsed = tryParseJsonOrB64(isObj(kv) ? kv.ss_basic_shunt_rules : '');
		var rawRules = Array.isArray(parsed) ? parsed : [];
		var rules = [];
		var i;
		for (i = 0; i < rawRules.length; i++) {
			var r = rawRules[i];
			if (!isObj(r)) continue;
			if (r.enabled === false || String(r.enabled) === '0') continue;
			var copy = deepClone(r);
			copy.ruleId = String(firstPresent(r, ['ruleId', 'id']) || ('rule_' + i));
			rules.push(copy);
		}
		var sysL = systemLocatorOf(kv);
		var defRaw = trim((isObj(kv) && kv.ss_basic_shunt_default_node) || '');
		var defT = (defRaw && upper(defRaw) !== 'NONE') ? defRaw : sysL;
		var order4 = [];
		var rowMap = {};
		if (isObj(kv) && String(kv.ss_basic_block_webrtc || '0') === '1') {
			order4.push('rtc');
			rowMap.rtc = {ruleId: 'rtc', action: String(kv.ss_basic_block_webrtc_action || 'reject'), target: String(kv.ss_basic_block_webrtc_node || ''), matchKey: 'shunt:webrtc'};
		}
		for (i = 0; i < rules.length; i++) {
			order4.push(rules[i].ruleId);
			rowMap[rules[i].ruleId] = rules[i];
		}
		order4.push('def');
		rowMap.def = {ruleId: 'def', action: lower(defT) === 'direct' ? 'direct' : (lower(defT) === 'reject' ? 'reject' : 'proxy'), target: defT, matchKey: 'shunt:default'};

		/* Fix #5: Respect ss_basic_proxy_ipv6="0" and caps.entry6=false on KV fallback! */
		var kvV6On = String((isObj(kv) && kv.ss_basic_proxy_ipv6 !== undefined) ? kv.ss_basic_proxy_ipv6 : '1') !== '0';
		var v6Allowed = kvV6On && (!isObj(caps) || caps.entry6 !== false);
		var rows6 = [];

		if (v6Allowed) {
			var policy6 = isObj(kv) && kv.ss_basic_proxy_ipv6_priority === 'override' ? 'override' : 'fallback';
			var g6Out = isObj(kv) ? lower(trim(kv.ss_basic_proxy_ipv6_outbound || 'follow')) : 'follow';
			var g6Node = isObj(kv) ? trim(kv.ss_basic_proxy_ipv6_node || '') : '';
			for (i = 0; i < rules.length; i++) {
				var rr = rules[i];
				var v6m = lower(trim(rr.ipv6_mode || 'inherit'));
				var v4a = lower(trim(rr.action || 'proxy'));
				var v4t = lower(trim(String(rr.target_node_id || rr.target || '')));
				if (v4t === 'direct') v4a = 'direct';
				else if (v4t === 'reject' || v4t === 'block') v4a = 'reject';
				/* S108-11: Preserve direct/reject priority on IPv6 when ipv6_mode is inherit, even under override! */
				var eff6Action = v6m === 'reject' ? 'reject' : (v6m === 'direct' ? 'direct' : (v6m === 'node' ? 'proxy' : v4a));
				var r6 = deepClone(rr);
				r6.family = '6';
				r6.action = eff6Action;
				if (v6m === 'inherit' && (v4a === 'direct' || v4a === 'reject')) {
					r6.ipv6_node_id = v4a;
					r6.target_node_id = v4a;
					r6.usedGlobal6 = false;
				} else if (v6m === 'inherit' && policy6 === 'override' && g6Out === 'node' && g6Node) {
					/* Fix #4: override global6 target resolves IPv6 to g6Node, NOT IPv4 target_node_id! */
					r6.ipv6_mode = 'node';
					r6.ipv6_node_id = g6Node;
					delete r6.ipv6_node_identity;
					r6.usedGlobal6 = true;
				} else if (v6m === 'inherit' && policy6 === 'override' && (g6Out === 'direct' || g6Out === 'reject')) {
					r6.action = g6Out;
					r6.ipv6_mode = g6Out;
					r6.ipv6_node_id = g6Out;
					r6.usedGlobal6 = true;
				}
				rows6.push(r6);
			}
			rows6.push({
				ruleId: 'def6', family: '6',
				action: g6Out === 'reject' ? 'reject' : (g6Out === 'direct' ? 'direct' : 'proxy'),
				target: (g6Node && upper(g6Node) !== 'NONE') ? g6Node : defT,
				matchKey: 'shunt:default6'
			});
		}

		return {
			entry6: v6Allowed,
			order4: order4,
			rowMap: rowMap,
			rows6: rows6,
			storedRows: rawRules.length
		};
	}

	function buildNormalizedRouteSet(rows, fam, kv, sysUid, idxAll, byUidSpec) {
		var routes = [];
		var i;
		for (i = 0; i < rows.length; i++) {
			var row = rows[i];
			if (!isObj(row)) continue;
			if (row.enabled === false || String(row.enabled) === '0') continue;
			if (row.__err) return {err: {code: row.__err, path: 'table.' + fam}};
			var nr = normalizeRouteRow(row, i, fam, kv, sysUid, idxAll, byUidSpec);
			if (!nr.ok) return {err: {code: nr.code, path: nr.path}};
			routes.push(nr.route);
		}
		var fixedRoutes = [];
		var tagRoutes = [];
		for (i = 0; i < routes.length; i++) {
			if (routes[i].explicitTag) fixedRoutes.push(routes[i]);
			else tagRoutes.push(routes[i]);
		}
		var ordered = pairwiseDisjoint(tagRoutes)
			? tagRoutes.slice().sort(function(a, b) {
				var ka = a.matchKey + '|' + a.action + '|' + a.landingUid;
				var kb = b.matchKey + '|' + b.action + '|' + b.landingUid;
				return ka < kb ? -1 : (ka > kb ? 1 : 0);
			})
			: tagRoutes.slice();
		ordered = ordered.concat(fixedRoutes);
		var out = [];
		for (i = 0; i < ordered.length; i++) {
			var copy = deepClone(ordered[i]);
			copy.slot = i;
			out.push(copy);
		}
		return {routes: out, err: null};
	}

	function buildOutboundMapFromRoutes(routes, byUidSpec, dnsRecords, nodeV4Only) {
		var out = Object.create(null);
		var noACount = 0;
		var ipv6OnlyServerUids = [];
		var i, k, pi, ei;

		for (i = 0; i < routes.length; i++) {
			var r = routes[i];
			if (r.action !== 'proxy') continue;
			for (k = 1; k <= r.pathUids.length; k++) {
				var pu = r.pathUids.slice(0, k);
				var hu = pu[k - 1];
				var hn = own(byUidSpec, hu) ? byUidSpec[hu] : null;
				var sk = prefixSpecKey(r.pathUids, k, byUidSpec, r.binding, r.frontMode);
				var tag = tagFromSpecKey(sk);
				var dialerSk = k > 1 ? prefixSpecKey(r.pathUids, k - 1, byUidSpec, r.binding, r.frontMode) : '';
				var dialerTag = dialerSk ? tagFromSpecKey(dialerSk) : '';
				var excMap = Object.create(null);
				var excIds = [];
				var excMeta = {};
				for (pi = 0; pi < pu.length; pi++) {
					var puid = pu[pi];
					var pn = own(byUidSpec, puid) ? byUidSpec[puid] : null;
					if (!pn) continue;
					var bp = resolveServerBypass(pn, dnsRecords, nodeV4Only);
					if (bp.noA) noACount++;
					if (bp.ipv6OnlyServer && ipv6OnlyServerUids.indexOf(puid) === -1) ipv6OnlyServerUids.push(puid);
					for (ei = 0; ei < bp.entries.length; ei++) {
						var ent = bp.entries[ei];
						if (!excMap[ent.id]) {
							excMap[ent.id] = true;
							excIds.push(ent.id);
							excMeta[ent.id] = ent;
						}
					}
				}
				excIds.sort();
				out[tag] = {
					tag: tag,
					uid: hu,
					pathUids: pu,
					hopDepth: k,
					dialerTag: dialerTag,
					specDigest: sha256Hex(sk),
					connDigest: hn ? hn.connDigest : '',
					obfsTransportDigest: hn ? hn.obfsTransportDigest : '',
					helper: hn ? hn.helper : false,
					helperUid: (hn && hn.helper) ? hu : '',
					obfsHotReload: hn ? hn.obfsHotReload : true,
					serverPort: hn ? hn.serverPort : '',
					exceptions: excIds,
					exceptionMeta: excMeta,
					builtin: false
				};
			}
		}

		out.direct = {
			tag: 'direct', uid: '', pathUids: [], hopDepth: 0, dialerTag: '',
			specDigest: 'builtin:direct', connDigest: '', obfsTransportDigest: '',
			helper: false, helperUid: '', obfsHotReload: true, serverPort: '',
			exceptions: [], exceptionMeta: {}, builtin: true
		};
		out.reject = {
			tag: 'reject', uid: '', pathUids: [], hopDepth: 0, dialerTag: '',
			specDigest: 'builtin:reject', connDigest: '', obfsTransportDigest: '',
			helper: false, helperUid: '', obfsHotReload: true, serverPort: '',
			exceptions: [], exceptionMeta: {}, builtin: true
		};

		return {
			outbounds: out,
			noACount: noACount,
			ipv6OnlyServerUids: sortStr(ipv6OnlyServerUids)
		};
	}

	function expandDialerClosure(outMap, seedTags) {
		var set = sortStr(seedTags);
		var changed = true;
		while (changed) {
			changed = false;
			for (var i = 0; i < set.length; i++) {
				var ob = outMap[set[i]];
				if (ob && ob.dialerTag && set.indexOf(ob.dialerTag) === -1) {
					set.push(ob.dialerTag);
					changed = true;
				}
			}
			if (changed) set.sort();
		}
		return set;
	}

	function routeSig(routes) {
		var out = [];
		for (var i = 0; i < routes.length; i++) {
			out.push([routes[i].matchKey, routes[i].action, routes[i].tag]);
		}
		return out;
	}

	function tableSpecDigest(obj) {
		return sha256Hex(canonicalJson(obj));
	}

	/* Fix #8: Respect Fss4Acl HOST_REQUIRED errors and reject invalid ACL mode '6' in fallback! */
	function validateAclIfProvided(aclInput, opts) {
		if (!aclInput) return {ok: true, issues: [], decisions: [], wildcards: 0};
		var AclApi = (isObj(opts) && own(opts, 'aclApi')) ? opts.aclApi : (DefaultAcl || (root && root.Fss4Acl) || null);
		if (AclApi && typeof AclApi.computeAclNormalizeModel === 'function') {
			var normIn = (typeof AclApi.makeData === 'function' && isObj(aclInput))
				? AclApi.makeData(aclInput)
				: aclInput;
			var res = AclApi.computeAclNormalizeModel(normIn);
			if (isObj(res) && own(res, '__fault')) {
				return {ok: false, code: 'ACL_INVALID', path: 'acl', issues: [{code: 'ACL_INVALID', path: 'acl'}], decisions: [], wildcards: 0};
			}
			var iss = Array.isArray(res && res.issues) ? res.issues : [];
			var invalidIss = [];
			for (var i = 0; i < iss.length; i++) {
				if (iss[i] && (iss[i].code === 'ACL_INVALID' || iss[i].code === 'HOST_REQUIRED' ||
					startsWithStr(iss[i].code, 'ACL_') || iss[i].code === 'INVALID_REQUEST' || iss[i].code === 'INVALID_INPUT')) {
					invalidIss.push(iss[i]);
				}
			}
			return {
				ok: invalidIss.length === 0,
				code: invalidIss.length > 0 ? invalidIss[0].code : null,
				path: invalidIss.length > 0 ? (invalidIss[0].path || 'acl') : null,
				issues: iss,
				acl4: res.acl4 || [],
				acl6: res.acl6 || [],
				decisions: Array.isArray(res.decisions) ? res.decisions : [],
				wildcards: 0
			};
		}
		/* Fallback strict validator when Fss4Acl is not loaded (ROW_MODES strictly excludes '6') */
		var rows = Array.isArray(aclInput.rows) ? aclInput.rows : (Array.isArray(aclInput) ? aclInput : []);
		var validModes = ['0', '1', '2', '3', '5', '7'];
		var macRe = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
		var issues = [];
		for (var j = 0; j < rows.length; j++) {
			var row = rows[j];
			if (!isObj(row)) {
				issues.push({code: 'ACL_INVALID', path: 'acl.' + j});
				continue;
			}
			var matchKind = lower(trim(row.match || ''));
			var mac = trim(row.mac || '');
			var ip = trim(row.ip || '');
			var mode = trim(String(row.mode !== undefined && row.mode !== null ? row.mode : ''));
			if (matchKind && !hasItem(['mac', 'ip', 'ip_mac'], matchKind)) {
				issues.push({code: 'ACL_INVALID', path: 'acl.' + j + '.match'});
			}
			if (mode !== '' && !hasItem(validModes, mode)) {
				issues.push({code: 'ACL_INVALID', path: 'acl.' + j + '.mode'});
			}
			if (mac && !macRe.test(mac)) {
				issues.push({code: 'ACL_INVALID', path: 'acl.' + j + '.mac'});
			}
			if (matchKind === 'ip_mac' && ip && ip.indexOf('/') !== -1) {
				issues.push({code: 'HOST_REQUIRED', path: 'acl.' + j + '.ip'});
			}
			if ((matchKind === 'mac' && !mac) || (matchKind === 'ip' && !ip) || (matchKind === 'ip_mac' && (!ip || !mac)) || (!matchKind && !ip && !mac)) {
				issues.push({code: 'ACL_INVALID', path: 'acl.' + j});
			}
		}
		return {
			ok: issues.length === 0,
			code: issues.length > 0 ? issues[0].code : null,
			path: issues.length > 0 ? issues[0].path : null,
			issues: issues,
			decisions: [],
			wildcards: 0
		};
	}

	function evaluateOneFingerprint(enabled, storedRaw, expectedSig, targetPort, wanEpoch, bootId, liveProcess, sameCountDigestChanged) {
		var stored = isObj(storedRaw) ? storedRaw : (typeof storedRaw === 'string' ? {sig: storedRaw} : {});
		if (!enabled) {
			return {flag: '0', hit: false, invalidated: false, reason: 'disabled', sig: expectedSig, driftReasons: []};
		}
		if (sameCountDigestChanged === true || String(stored.sig || '') !== String(expectedSig)) {
			return {flag: '1', hit: false, invalidated: true, reason: 'input_changed', sig: expectedSig, driftReasons: []};
		}
		var drift = [];
		if (stored.alive === false || (isObj(liveProcess) && liveProcess.alive === false)) {
			drift.push('PROCESS_NOT_RUNNING');
		}
		if (own(stored, 'port') && String(stored.port) !== String(targetPort)) {
			drift.push('PROCESS_PORT_DRIFT');
		}
		if (isObj(liveProcess) && own(liveProcess, 'port') && liveProcess.port !== null && String(liveProcess.port) !== String(targetPort)) {
			if (drift.indexOf('PROCESS_PORT_DRIFT') === -1) drift.push('PROCESS_PORT_DRIFT');
		}
		if (own(stored, 'wanEpoch') && stored.wanEpoch !== null && Number(stored.wanEpoch) !== Number(wanEpoch)) {
			drift.push('WAN_EPOCH_CHANGED');
		}
		if (own(stored, 'bootId') && stored.bootId !== null && String(stored.bootId) !== String(bootId)) {
			drift.push('BOOT_EPOCH_CHANGED');
		}
		if (own(stored, 'pid') && stored.pid !== null && isObj(liveProcess) && liveProcess.pid !== null && Number(stored.pid) !== Number(liveProcess.pid)) {
			drift.push('PROCESS_PID_CHANGED');
		}
		if (drift.length > 0) {
			return {flag: '1', hit: false, invalidated: true, reason: 'runtime_drift', sig: expectedSig, driftReasons: drift};
		}
		return {flag: '1', hit: true, invalidated: false, reason: 'match', sig: expectedSig, driftReasons: []};
	}

	function extractAclEntries(kv) {
		var out = [];
		if (!isObj(kv)) return out;
		var keys = Object.keys(kv).sort();
		for (var i = 0; i < keys.length; i++) {
			if (startsWithStr(keys[i], 'ss_acl_')) {
				out.push([keys[i], String(kv[keys[i]])]);
			}
		}
		return out;
	}

	/* =====================================================================
	 * Pillar 1: Decomposed Read-Only Plan & 4-List Diff (buildShuntExecPlan)
	 * Stage 1: prepareCandidateContext
	 * Stage 2: resolveTargetAndFronts
	 * Stage 3: classifyExecLists
	 * Stage 4: computeFingerprintsAndMode
	 * ===================================================================== */
	function resolveFailoverAuth(inp, scopeState, o) {
		var authObj = isObj(inp.failoverAuth) ? inp.failoverAuth : (isObj(scopeState.failoverAuth) ? scopeState.failoverAuth : (isObj(o.failoverAuth) ? o.failoverAuth : {}));
		var grantId = trim(firstPresent(inp, ['grantId']) || firstPresent(scopeState, ['grantId']) || firstPresent(o, ['grantId']) || firstPresent(authObj, ['grantId']) || '');
		var chainVerified = inp.candidateChainVerified === true || scopeState.candidateChainVerified === true || o.candidateChainVerified === true || authObj.candidateChainVerified === true;
		var verifiedDigest = trim(firstPresent(inp, ['verifiedPathDigest']) || firstPresent(scopeState, ['verifiedPathDigest']) || firstPresent(o, ['verifiedPathDigest']) || firstPresent(authObj, ['verifiedPathDigest']) || '');
		if (!grantId || !isId(grantId)) {
			return {ok: false, code: 'GRANT_REQUIRED', path: 'grantId'};
		}
		if (!chainVerified || verifiedDigest.length < 16) {
			return {ok: false, code: 'CANDIDATE_CHAIN_UNVERIFIED', path: 'candidate'};
		}
		return {ok: true, grantDigest: sha256Hex(grantId), verifiedPathDigest: verifiedDigest};
	}

	function prepareCandidateContext(inp, o, secrets) {
		var store = isObj(inp.store) ? inp.store : {};
		var scopeState = isObj(inp.scopeState) ? inp.scopeState : inp;
		var changes = Array.isArray(inp.changes) ? inp.changes : [];
		var baseKv = isObj(store.kv) ? deepClone(store.kv) : (isObj(inp.kv) ? deepClone(inp.kv) : {});

		var runnerRaw = lower(trim(inp.runner || scopeState.runner || scopeState.applyMode || ''));
		var i;
		for (i = 0; i < changes.length; i++) {
			if (isObj(changes[i]) && (changes[i].field === 'shunt.runner' || changes[i].field === 'shunt.applyMode')) {
				runnerRaw = lower(trim(changes[i].after));
			}
		}
		var runner = hasItem(RUNNERS, runnerRaw) ? runnerRaw : 'hot';
		var isFailoverRunner = runner === 'failover';

		/* Fix #7: Enforce failover key scope isolation & grant/chain gate! */
		var candKv = deepClone(baseKv);
		for (i = 0; i < changes.length; i++) {
			var ch = changes[i];
			if (!isObj(ch) || typeof ch.field !== 'string') continue;
			var cf = ch.field;
			if (cf === 'ss_basic_dns_plan') {
				return {err: errorPlan('SCOPE_DENIED', 'changes.' + cf, {field: cf, reason: 'dns.plan key denied in shunt.apply scope'}, secrets)};
			}
			if (hasItem(FAILOVER_WRITE_KEYS, cf)) {
				if (cf === 'fss_failover_node_identity' && !changes.some(function(c) {
					return c && c.field === 'ss_failover_s4_3';
				})) return {err: errorPlan('SCOPE_DENIED', 'changes.' + cf, {field:cf}, secrets)};
				if (!isFailoverRunner) {
					return {err: errorPlan('SCOPE_DENIED', 'changes.' + cf, {field: cf, reason: 'failover-owned keys require failover runner'}, secrets)};
				}
				candKv[cf] = String(ch.after);
			} else if (cf === 'node.ipv4Only' || cf === 'ss_basic_node_ipv4_only') {
				candKv.ss_basic_node_ipv4_only = String(ch.after);
			} else if (cf === 'shunt.kvPatch') {
				var patched = tryParseJsonOrB64(ch.after);
				if (isObj(patched)) {
					var pKeys = Object.keys(patched);
					for (var pi = 0; pi < pKeys.length; pi++) {
						if (!isFailoverRunner && hasItem(FAILOVER_WRITE_KEYS, pKeys[pi])) {
							return {err: errorPlan('SCOPE_DENIED', 'changes.shunt.kvPatch.' + pKeys[pi], {field: pKeys[pi]}, secrets)};
						}
					}
					candKv = extendObj(candKv, patched);
				}
			} else if (/^(ss_basic_shunt_|ss_basic_proxy_ipv6|ss_acl_|fss_node_\d+$|ssconf_basic_(?!node$)|ss_basic_fw_batch_restore$|ss_basic_fp_reuse_)/.test(cf)) {
				candKv[cf] = String(ch.after);
			}
		}

		var failoverAuth = null;
		if (isFailoverRunner) {
			var authRes = resolveFailoverAuth(inp, scopeState, o);
			if (!authRes.ok) {
				return {err: errorPlan(authRes.code, authRes.path, {runner: 'failover'}, secrets)};
			}
			failoverAuth = authRes;
		}

		if (isObj(scopeState.candidateKv)) candKv = extendObj(candKv, scopeState.candidateKv);
		var loadKv = isObj(scopeState.loadedKv) && Object.keys(scopeState.loadedKv).length > 0
			? deepClone(scopeState.loadedKv)
			: (isObj(store.loadedKv) && Object.keys(store.loadedKv).length > 0 ? deepClone(store.loadedKv) : deepClone(baseKv));

		var aclResult = null;
		if (inp.acl || scopeState.acl) {
			aclResult = validateAclIfProvided(inp.acl || scopeState.acl, o);
			if (!aclResult.ok) {
				return {err: errorPlan(aclResult.code || 'ACL_INVALID', aclResult.path || 'acl', {issues: aclResult.issues}, secrets)};
			}
		}

		var extraCommon = normalizeExtraNodeList(scopeState.nodes || inp.nodes || []);
		var cIdx = buildNodeIndex(candKv, extraCommon.concat(normalizeExtraNodeList(scopeState.candidateNodes || inp.candidateNodes || [])));
		var lIdx = buildNodeIndex(loadKv, extraCommon.concat(normalizeExtraNodeList(scopeState.loadedNodes || inp.loadedNodes || [])));
		var mergedKv = extendObj({}, loadKv, candKv);
		var allIdx = buildNodeIndex(mergedKv, extraCommon.concat(
			normalizeExtraNodeList(scopeState.loadedNodes || inp.loadedNodes || []),
			normalizeExtraNodeList(scopeState.candidateNodes || inp.candidateNodes || [])
		));
		var allConflicts = sortStr(allIdx.conflicts.concat(cIdx.conflicts, lIdx.conflicts));
		if (allConflicts.length > 0) {
			return {err: errorPlan('IDENTITY_CONFLICT', 'nodes', {conflictingUids: allConflicts}, secrets)};
		}

		var capIn = isObj(scopeState.capabilities) ? scopeState.capabilities : (isObj(inp.capabilities) ? inp.capabilities : {});
		var caps = {
			hotReload: capIn.hotReload !== false,
			apiAdd: capIn.apiAdd !== false,
			apiRemove: capIn.apiRemove !== false,
			liveListQueryable: capIn.liveListQueryable !== false && capIn.queryTags !== false && capIn.queryCapable !== false,
			entry6: capIn.entry6 !== false,
			tproxy6: capIn.tproxy6 !== false,
			udp: capIn.udp !== false,
			batchRestore: capIn.batchRestore !== false,
			helperHotStart: capIn.helperHotStart === true,
			obfsHotReload: capIn.obfsHotReload === true,
			ipv6Bypass: capIn.ipv6Bypass !== false,
			coldRebuild: capIn.coldRebuild !== false,
			hotListenerChange: capIn.hotListenerChange !== false
		};

		return {
			err: null,
			inp: inp,
			o: o,
			secrets: secrets,
			store: store,
			scopeState: scopeState,
			changes: changes,
			runner: runner,
			failoverAuth: failoverAuth,
			candKv: candKv,
			loadKv: loadKv,
			aclResult: aclResult,
			cIdx: cIdx,
			lIdx: lIdx,
			allIdx: allIdx,
			cSpecByUid: extendObj({}, allIdx.byUid, cIdx.byUid),
			lSpecByUid: extendObj({}, allIdx.byUid, lIdx.byUid),
			optPrefs: resolveOptimizationFlags(candKv, inp.preferences || scopeState.preferences),
			nodeV4Only: String(candKv.ss_basic_node_ipv4_only || '0') === '1' || inp.nodeV4Only === true,
			loadedV4Only: String(loadKv.ss_basic_node_ipv4_only || '0') === '1',
			caps: caps
		};
	}

	function resolveTargetAndFronts(ctx) {
		var inp = ctx.inp;
		var scopeState = ctx.scopeState;
		var candKv = ctx.candKv;
		var loadKv = ctx.loadKv;
		var allIdx = ctx.allIdx;
		var caps = ctx.caps;
		var i, j;

		var tFromChg = null;
		for (i = 0; i < ctx.changes.length; i++) {
			if (isObj(ctx.changes[i]) && ctx.changes[i].field === 'shunt.table') {
				tFromChg = tryParseJsonOrB64(ctx.changes[i].after);
			}
		}
		var explicitCandTable = tFromChg || scopeState.candidateTable || scopeState.decisionTable || scopeState.table || inp.candidateTable || null;
		var ct = explicitCandTable || buildFallbackTableFromKv(candKv, caps);
		var rt = isObj(scopeState.runtime) ? scopeState.runtime : (isObj(inp.runtime) ? inp.runtime : {});
		var lt = scopeState.loadedTable || rt.loadedTable || inp.loadedTable || null;

		var cSysRes = ct.systemUid ? resolveNodeUid(ct.systemUid, '', allIdx) : resolveNodeUid(systemLocatorOf(candKv), candKv.fss_node_current_identity || '', allIdx);
		var lSysRes = (lt && lt.systemUid) ? resolveNodeUid(lt.systemUid, '', allIdx) : resolveNodeUid(systemLocatorOf(loadKv), loadKv.fss_node_current_identity || '', allIdx);
		var cSysUid = cSysRes.uid;
		var lSysUid = lSysRes.uid;

		/* Fix #5: Respect ss_basic_proxy_ipv6="0" and caps.entry6=false unless explicitly overridden with entry6:true */
		var v6Pref = String(candKv.ss_basic_proxy_ipv6 !== undefined ? candKv.ss_basic_proxy_ipv6 : '');
		var explicitV6On = ct.entry6 === true || inp.entry6 === true || scopeState.entry6 === true;
		var entry6Enabled;
		if (ct.entry6 === false || inp.entry6 === false || scopeState.entry6 === false) {
			entry6Enabled = false;
		} else if (v6Pref === '0' && !explicitV6On) {
			entry6Enabled = false;
		} else if (!caps.entry6 && !explicitV6On) {
			entry6Enabled = false;
		} else {
			entry6Enabled = true;
		}

		var cRows4Raw = extractFamilyRows(ct, '4', allIdx, candKv, systemLocatorOf(candKv));
		var cRows6Raw = entry6Enabled ? extractFamilyRows(ct, '6', allIdx, candKv, systemLocatorOf(candKv)) : [];
		var cN4 = buildNormalizedRouteSet(cRows4Raw, '4', candKv, cSysUid, allIdx, ctx.cSpecByUid);
		var cN6 = buildNormalizedRouteSet(cRows6Raw, '6', candKv, cSysUid, allIdx, ctx.cSpecByUid);
		var cErr = cN4.err || cN6.err;
		if (cErr) return {err: errorPlan(cErr.code, cErr.path, null, ctx.secrets)};

		var storedRows = typeof ct.storedRows === 'number' ? ct.storedRows : (cRows4Raw.length + cRows6Raw.length);
		var allCRoutes = cN4.routes.concat(cN6.routes);
		var proxyTargets = [];
		for (i = 0; i < allCRoutes.length; i++) {
			if (allCRoutes[i].action === 'proxy' && allCRoutes[i].landingUid && proxyTargets.indexOf(allCRoutes[i].landingUid) === -1) {
				proxyTargets.push(allCRoutes[i].landingUid);
			}
		}
		if (storedRows > MAX_STORED_ROWS) {
			return {err: errorPlan('ROW_LIMIT', 'rules', {expected: MAX_STORED_ROWS, observed: storedRows}, ctx.secrets)};
		}
		if (proxyTargets.length > MAX_CONFIGURED_TARGETS) {
			return {err: errorPlan('TARGET_LIMIT', 'configuredTargets', {expected: MAX_CONFIGURED_TARGETS, observed: proxyTargets.length}, ctx.secrets)};
		}

		var rtR4Raw = Array.isArray(rt.routes4) ? rt.routes4 : (Array.isArray(rt.routes) ? rt.routes.filter(function(x) { return String(x.family || '4') === '4'; }) : []);
		var rtR6Raw = Array.isArray(rt.routes6) ? rt.routes6 : (Array.isArray(rt.routes) ? rt.routes.filter(function(x) { return String(x.family || '4') === '6'; }) : []);
		var lRows4Raw = lt ? extractFamilyRows(lt, '4', allIdx, loadKv, systemLocatorOf(loadKv)) : rtR4Raw;
		var lRows6Raw = lt ? extractFamilyRows(lt, '6', allIdx, loadKv, systemLocatorOf(loadKv)) : rtR6Raw;
		var lN4 = buildNormalizedRouteSet(lRows4Raw, '4', loadKv, lSysUid, allIdx, ctx.lSpecByUid);
		var lN6 = buildNormalizedRouteSet(lRows6Raw, '6', loadKv, lSysUid, allIdx, ctx.lSpecByUid);
		var liveR4 = (Array.isArray(rt.routes4) || Array.isArray(rt.routes))
			? buildNormalizedRouteSet(rtR4Raw, '4', loadKv, lSysUid, allIdx, ctx.lSpecByUid)
			: lN4;
		var liveR6 = (Array.isArray(rt.routes6) || Array.isArray(rt.routes))
			? buildNormalizedRouteSet(rtR6Raw, '6', loadKv, lSysUid, allIdx, ctx.lSpecByUid)
			: lN6;
		var lErr = lN4.err || lN6.err || liveR4.err || liveR6.err;
		if (lErr) return {err: errorPlan(lErr.code, lErr.path, null, ctx.secrets)};

		var dnsRecords = isObj(scopeState.dnsRecords) ? scopeState.dnsRecords : (isObj(inp.dnsRecords) ? inp.dnsRecords : {});
		var cOutBuilt = buildOutboundMapFromRoutes(allCRoutes, ctx.cSpecByUid, dnsRecords, ctx.nodeV4Only);
		if (cOutBuilt.noACount > 0) return {err: errorPlan('NO_NODE_A', 'nodeV4Only', null, ctx.secrets)};
		var lOutBuilt = buildOutboundMapFromRoutes(lN4.routes.concat(lN6.routes), ctx.lSpecByUid, dnsRecords, ctx.loadedV4Only);

		var cOutAll = cOutBuilt.outbounds;
		var lOutAll = lOutBuilt.outbounds;

		var rtOutIn = Object.create(null);
		if (Array.isArray(rt.outbounds)) {
			for (i = 0; i < rt.outbounds.length; i++) {
				if (isObj(rt.outbounds[i]) && rt.outbounds[i].tag) rtOutIn[String(rt.outbounds[i].tag)] = rt.outbounds[i];
			}
		} else if (isObj(rt.outbounds)) {
			rtOutIn = deepClone(rt.outbounds);
		}
		var liveTagsProvided = Array.isArray(rt.liveTags) || Array.isArray(rt.labels);
		var rawLiveTags = Array.isArray(rt.liveTags) ? rt.liveTags : (Array.isArray(rt.labels) ? rt.labels : null);
		var loadedActiveTags = sortStr(
			Object.keys(lOutAll).filter(function(k) { return k !== 'direct' && k !== 'reject'; })
				.concat(lN4.routes.map(function(r) { return r.tag; }))
				.concat(lN6.routes.map(function(r) { return r.tag; }))
		);
		var baseLiveTags = (Object.keys(rtOutIn).length > 0 || liveTagsProvided)
			? sortStr(Object.keys(rtOutIn).concat(rawLiveTags || []))
			: loadedActiveTags;

		var liveOut = Object.create(null);
		for (i = 0; i < baseLiveTags.length; i++) {
			var btag = baseLiveTags[i];
			var defOb = lOutAll[btag] || cOutAll[btag] || {
				tag: btag, uid: '', pathUids: [], hopDepth: 1, dialerTag: '',
				specDigest: 'live:' + btag, connDigest: '', obfsTransportDigest: '',
				helper: false, helperUid: '', obfsHotReload: true, serverPort: '',
				exceptions: [], exceptionMeta: {}, builtin: (btag === 'direct' || btag === 'reject')
			};
			var inOb = rtOutIn[btag] || {};
			liveOut[btag] = extendObj({}, defOb, inOb, {
				tag: btag,
				specDigest: (inOb.specDigest || inOb.spec || defOb.specDigest),
				dialerTag: own(inOb, 'dialerTag') ? String(inOb.dialerTag || '') : String(defOb.dialerTag || ''),
				exceptions: sortStr(Array.isArray(inOb.exceptions) ? inOb.exceptions.map(function(x) { return isObj(x) ? (x.id || x.key) : String(x); }) : (defOb.exceptions || [])),
				builtin: Boolean(own(inOb, 'builtin') ? inOb.builtin : defOb.builtin)
			});
		}
		liveOut.direct = liveOut.direct || cOutAll.direct;
		liveOut.reject = liveOut.reject || cOutAll.reject;

		var liveTagsArr;
		if (liveTagsProvided) {
			liveTagsArr = sortStr(rawLiveTags);
		} else if (Object.keys(rtOutIn).length > 0) {
			liveTagsArr = sortStr(
				Object.keys(liveOut).filter(function(k) { return !liveOut[k].builtin; })
					.concat(liveR4.routes.concat(liveR6.routes).map(function(r) { return r.tag; }).filter(function(t) { return t === 'direct' || t === 'reject'; }))
			);
		} else {
			liveTagsArr = loadedActiveTags;
		}

		var extraRefsRaw = rt.extraRefs || scopeState.extraRefs || inp.extraRefs || {};
		var extraRefs = Object.create(null);
		if (Array.isArray(extraRefsRaw)) {
			for (i = 0; i < extraRefsRaw.length; i++) {
				var erTag = String(extraRefsRaw[i]);
				extraRefs[erTag] = (extraRefs[erTag] || 0) + 1;
			}
		} else if (isObj(extraRefsRaw)) {
			var erKeys = Object.keys(extraRefsRaw);
			for (i = 0; i < erKeys.length; i++) {
				var ev = Number(extraRefsRaw[erKeys[i]]);
				if (isFinite(ev) && ev > 0) extraRefs[erKeys[i]] = Math.floor(ev);
			}
		}

		var candActiveTags = sortStr(
			Object.keys(cOutAll).filter(function(k) { return k !== 'direct' && k !== 'reject'; })
				.concat(allCRoutes.map(function(r) { return r.tag; }))
		);
		var extraSeeds = Object.keys(extraRefs).filter(function(k) { return extraRefs[k] > 0 && own(liveOut, k); });
		var extraKeep = expandDialerClosure(liveOut, extraSeeds);
		var finalActiveTags = sortStr(candActiveTags.concat(extraKeep));

		var finalOut = Object.create(null);
		for (i = 0; i < finalActiveTags.length; i++) {
			var ft = finalActiveTags[i];
			finalOut[ft] = cOutAll[ft] || liveOut[ft];
		}

		var finalRefs = Object.create(null);
		var curRefs = Object.create(null);
		for (i = 0; i < finalActiveTags.length; i++) {
			var tagF = finalActiveTags[i];
			var rc = 0;
			for (j = 0; j < allCRoutes.length; j++) if (allCRoutes[j].tag === tagF) rc++;
			var cc = 0;
			var fKeys = Object.keys(finalOut);
			for (j = 0; j < fKeys.length; j++) {
				if (fKeys[j] !== tagF && finalOut[fKeys[j]] && finalOut[fKeys[j]].dialerTag === tagF) cc++;
			}
			finalRefs[tagF] = rc + cc + (extraRefs[tagF] || 0);
		}
		var liveAllRoutes = liveR4.routes.concat(liveR6.routes);
		var liveOutKeys = Object.keys(liveOut);
		for (i = 0; i < liveOutKeys.length; i++) {
			var tagL = liveOutKeys[i];
			var lrc = 0;
			for (j = 0; j < liveAllRoutes.length; j++) if (liveAllRoutes[j].tag === tagL) lrc++;
			var lcc = 0;
			for (j = 0; j < liveOutKeys.length; j++) {
				if (liveOutKeys[j] !== tagL && liveOut[liveOutKeys[j]] && liveOut[liveOutKeys[j]].dialerTag === tagL) lcc++;
			}
			curRefs[tagL] = lrc + lcc + (extraRefs[tagL] || 0);
		}

		/* Helpers with connDigest & obfsTransportDigest tracking (Fix #6!) */
		var liveHelpers = Object.create(null);
		if (isObj(rt.helpers)) {
			var hk = Object.keys(rt.helpers);
			for (i = 0; i < hk.length; i++) {
				var hv = rt.helpers[hk[i]];
				var lRecH = ctx.lIdx.byUid[hk[i]] || null;
				if (isObj(hv)) {
					var hUid = String(hv.uid || hk[i]);
					var hRec = ctx.lIdx.byUid[hUid] || lRecH;
					liveHelpers[hUid] = extendObj({}, hv, {
						uid: hUid,
						running: hv.running !== false,
						refs: hv.refs || 0,
						connDigest: hv.connDigest || (hRec ? hRec.connDigest : ''),
						obfsTransportDigest: hv.obfsTransportDigest || (hRec ? hRec.obfsTransportDigest : '')
					});
				} else {
					liveHelpers[hk[i]] = {
						uid: hk[i], running: Boolean(hv && hv !== '0'), refs: 0,
						connDigest: lRecH ? lRecH.connDigest : '',
						obfsTransportDigest: lRecH ? lRecH.obfsTransportDigest : ''
					};
				}
			}
		} else {
			for (i = 0; i < liveOutKeys.length; i++) {
				var lob = liveOut[liveOutKeys[i]];
				if (hasItem(liveTagsArr, liveOutKeys[i]) && lob && lob.helperUid) {
					var lhu = lob.helperUid;
					var lhRec = ctx.lIdx.byUid[lhu] || null;
					liveHelpers[lhu] = {
						uid: lhu,
						running: true,
						refs: (liveHelpers[lhu] ? liveHelpers[lhu].refs : 0) + 1,
						connDigest: lob.connDigest || (lhRec ? lhRec.connDigest : ''),
						obfsTransportDigest: lob.obfsTransportDigest || (lhRec ? lhRec.obfsTransportDigest : '')
					};
				}
			}
		}

		var finalHelpers = Object.create(null);
		var finalExceptions = Object.create(null);
		for (i = 0; i < finalActiveTags.length; i++) {
			var fob = finalOut[finalActiveTags[i]];
			if (!fob || fob.builtin) continue;
			if (fob.helperUid) {
				var fhu = fob.helperUid;
				var fhRec = ctx.cSpecByUid[fhu] || null;
				finalHelpers[fhu] = {
					uid: fhu,
					running: true,
					refs: (finalHelpers[fhu] ? finalHelpers[fhu].refs : 0) + 1,
					connDigest: fob.connDigest || (fhRec ? fhRec.connDigest : ''),
					obfsTransportDigest: fob.obfsTransportDigest || (fhRec ? fhRec.obfsTransportDigest : '')
				};
			}
			var fex = fob.exceptions || [];
			for (j = 0; j < fex.length; j++) {
				var exId = fex[j];
				var fam = startsWithStr(exId, 'e6_') ? 'ipv6' : 'ipv4';
				var exMeta = fob.exceptionMeta && fob.exceptionMeta[exId];
				finalExceptions[exId] = {
					id: exId,
					family: fam,
					ipv6OnlyServer: Boolean(exMeta && exMeta.ipv6OnlyServer),
					refs: (finalExceptions[exId] ? finalExceptions[exId].refs : 0) + 1
				};
			}
		}

		var liveExceptions = Object.create(null);
		if (isObj(rt.exceptions)) {
			var ek = Object.keys(rt.exceptions);
			for (i = 0; i < ek.length; i++) {
				var exv = rt.exceptions[ek[i]];
				liveExceptions[ek[i]] = isObj(exv) ? extendObj({}, exv, {id: ek[i], family: exv.family || (startsWithStr(ek[i], 'e6_') ? 'ipv6' : 'ipv4')}) : {id: ek[i], family: startsWithStr(ek[i], 'e6_') ? 'ipv6' : 'ipv4'};
			}
		} else if (Array.isArray(rt.exceptions)) {
			for (i = 0; i < rt.exceptions.length; i++) {
				var exi = isObj(rt.exceptions[i]) ? (rt.exceptions[i].id || rt.exceptions[i].key) : String(rt.exceptions[i]);
				if (exi) liveExceptions[exi] = {id: exi, family: startsWithStr(exi, 'e6_') ? 'ipv6' : 'ipv4'};
			}
		} else {
			for (i = 0; i < liveOutKeys.length; i++) {
				if (!hasItem(liveTagsArr, liveOutKeys[i])) continue;
				var lex = (liveOut[liveOutKeys[i]] && liveOut[liveOutKeys[i]].exceptions) || [];
				for (j = 0; j < lex.length; j++) {
					liveExceptions[lex[j]] = {id: lex[j], family: startsWithStr(lex[j], 'e6_') ? 'ipv6' : 'ipv4'};
				}
			}
		}

		/* Obfs / transport & helper spec change detection (Fix #6) */
		var obfsChangedUids = [];
		var obfsNeedsRestartUids = [];
		var helperSpecChangedUids = [];
		var activePathUids = [];
		for (i = 0; i < allCRoutes.length; i++) {
			for (j = 0; j < allCRoutes[i].pathUids.length; j++) {
				var pu0 = allCRoutes[i].pathUids[j];
				if (activePathUids.indexOf(pu0) === -1) activePathUids.push(pu0);
			}
		}
		for (i = 0; i < activePathUids.length; i++) {
			var uCheck = activePathUids[i];
			var cRec = ctx.cIdx.byUid[uCheck] || ctx.cSpecByUid[uCheck];
			var lRec = ctx.lIdx.byUid[uCheck];
			var obfsDiff = Boolean(cRec && lRec && cRec.obfsTransportDigest !== lRec.obfsTransportDigest);
			var connDiff = Boolean(cRec && lRec && cRec.connDigest !== lRec.connDigest);
			if (obfsDiff) {
				obfsChangedUids.push(uCheck);
				if (!caps.obfsHotReload || !cRec.obfsHotReload || (cRec.helper && !caps.helperHotStart) || inp.obfsRequiresRestart === true) {
					obfsNeedsRestartUids.push(uCheck);
				}
			}
			if (cRec && cRec.helper && (obfsDiff || connDiff)) {
				helperSpecChangedUids.push(uCheck);
				if (!caps.helperHotStart && obfsNeedsRestartUids.indexOf(uCheck) === -1) {
					obfsNeedsRestartUids.push(uCheck);
				}
			}
		}

		var frontIdentities = [];
		for (i = 0; i < allCRoutes.length; i++) {
			var pr = allCRoutes[i].pathUids;
			for (j = 0; j < pr.length - 1; j++) {
				if (frontIdentities.indexOf(pr[j]) === -1) frontIdentities.push(pr[j]);
			}
		}
		frontIdentities.sort();

		return {
			err: null,
			ct: ct,
			lt: lt,
			rt: rt,
			entry6Enabled: entry6Enabled,
			cN4: cN4,
			cN6: cN6,
			lN4: lN4,
			lN6: lN6,
			liveR4: liveR4,
			liveR6: liveR6,
			allCRoutes: allCRoutes,
			storedRows: storedRows,
			proxyTargets: proxyTargets,
			cOutAll: cOutAll,
			cOutBuilt: cOutBuilt,
			liveOut: liveOut,
			liveOutKeys: liveOutKeys,
			liveTagsArr: liveTagsArr,
			candActiveTags: candActiveTags,
			finalActiveTags: finalActiveTags,
			finalOut: finalOut,
			extraKeep: extraKeep,
			finalRefs: finalRefs,
			curRefs: curRefs,
			liveHelpers: liveHelpers,
			finalHelpers: finalHelpers,
			liveExceptions: liveExceptions,
			finalExceptions: finalExceptions,
			obfsChangedUids: sortStr(obfsChangedUids),
			obfsNeedsRestartUids: sortStr(obfsNeedsRestartUids),
			helperSpecChangedUids: sortStr(helperSpecChangedUids),
			frontIdentities: frontIdentities
		};
	}

	function classifyExecLists(ctx, tf) {
		var caps = ctx.caps;
		var added = [];
		var reused = [];
		var toReclaim = [];
		var retained = [];
		var i;

		var candOutTags = tf.candActiveTags.filter(function(t) { return t !== 'direct' && t !== 'reject'; });
		candOutTags.sort(function(a, b) {
			var da = (tf.cOutAll[a] && tf.cOutAll[a].hopDepth) || 1;
			var db = (tf.cOutAll[b] && tf.cOutAll[b].hopDepth) || 1;
			if (da !== db) return da - db;
			return a < b ? -1 : (a > b ? 1 : 0);
		});
		for (i = 0; i < candOutTags.length; i++) {
			var t = candOutTags[i];
			var co = tf.cOutAll[t];
			var canReuse = caps.liveListQueryable &&
				hasItem(tf.liveTagsArr, t) &&
				own(tf.liveOut, t) &&
				tf.liveOut[t].specDigest === co.specDigest &&
				String(tf.liveOut[t].dialerTag || '') === String(co.dialerTag || '');
			if (canReuse) {
				reused.push({
					kind: 'outbound', tag: t, id: t, uid: co.uid, pathUids: co.pathUids.slice(),
					hopDepth: co.hopDepth, dialerTag: co.dialerTag,
					refs: tf.finalRefs[t] || 0, shared: (tf.finalRefs[t] || 0) > 1,
					reason: (tf.finalRefs[t] || 0) > 1 ? 'shared_in_use' : 'in_use'
				});
			} else {
				var outboundAddReason = !caps.liveListQueryable ? 'NO_LIVE_QUERY_CAPABILITY'
					: (hasItem(tf.obfsChangedUids, co.uid) ? 'OBFS_TRANSPORT_CHANGED'
					: (!hasItem(tf.liveTagsArr, t) ? 'LIVE_TAG_MISSING'
					: (!own(tf.liveOut, t) ? 'OUTBOUND_MISSING' : 'OUTBOUND_SPEC_DRIFT')));
				added.push({
					kind: 'outbound', tag: t, id: t, uid: co.uid, pathUids: co.pathUids.slice(),
					hopDepth: co.hopDepth, dialerTag: co.dialerTag,
					refs: tf.finalRefs[t] || 0, reason: outboundAddReason
				});
			}
		}

		/* Fix #6: Modified helper obfs/connDigest MUST NOT stay in reused! */
		var fHelpKeys = Object.keys(tf.finalHelpers).sort();
		for (i = 0; i < fHelpKeys.length; i++) {
			var huKey = fHelpKeys[i];
			var fh = tf.finalHelpers[huKey];
			var lh = tf.liveHelpers[huKey];
			var helperChanged = hasItem(tf.obfsChangedUids, huKey) ||
				hasItem(tf.helperSpecChangedUids, huKey) ||
				Boolean(lh && lh.connDigest && fh.connDigest && lh.connDigest !== fh.connDigest) ||
				Boolean(lh && lh.obfsTransportDigest && fh.obfsTransportDigest && lh.obfsTransportDigest !== fh.obfsTransportDigest);
			if (lh && lh.running === true && !helperChanged) {
				reused.push({kind: 'helper', id: huKey, uid: huKey, refs: fh.refs, shared: fh.refs > 1, reason: fh.refs > 1 ? 'shared_in_use' : 'in_use'});
			} else {
				added.push({
					kind: 'helper', id: huKey, uid: huKey, refs: fh.refs,
					reason: helperChanged ? 'HELPER_OBFS_CHANGED' : (own(tf.liveHelpers, huKey) ? 'HELPER_NOT_RUNNING' : 'NEW_HELPER')
				});
				if (lh && lh.running === true && helperChanged) {
					toReclaim.push({
						kind: 'helper', id: huKey, uid: huKey,
						currentRefs: lh.refs || 0, remainingRefs: 0,
						requiresLiveAbsenceProof: true, diskCleanupBlockedUntilVerified: true,
						reason: 'HELPER_OBFS_CHANGED'
					});
				}
			}
		}

		var fExcKeys = Object.keys(tf.finalExceptions).sort();
		for (i = 0; i < fExcKeys.length; i++) {
			var eKey = fExcKeys[i];
			var fe = tf.finalExceptions[eKey];
			if (own(tf.liveExceptions, eKey)) {
				reused.push({kind: 'exception', id: eKey, family: fe.family, ipv6OnlyServer: fe.ipv6OnlyServer, refs: fe.refs, reason: 'in_use'});
			} else {
				added.push({kind: 'exception', id: eKey, family: fe.family, ipv6OnlyServer: fe.ipv6OnlyServer, refs: fe.refs, reason: 'EXCEPTION_MISSING'});
			}
		}

		var rmOutTags = tf.liveOutKeys.filter(function(k) {
			return !tf.liveOut[k].builtin && !hasItem(tf.finalActiveTags, k);
		});
		rmOutTags.sort(function(a, b) {
			var da = (tf.liveOut[a] && tf.liveOut[a].pathUids) ? tf.liveOut[a].pathUids.length : 1;
			var db = (tf.liveOut[b] && tf.liveOut[b].pathUids) ? tf.liveOut[b].pathUids.length : 1;
			if (da !== db) return db - da;
			return a < b ? -1 : (a > b ? 1 : 0);
		});
		for (i = 0; i < rmOutTags.length; i++) {
			var rTag = rmOutTags[i];
			toReclaim.push({
				kind: 'outbound', tag: rTag, id: rTag, uid: tf.liveOut[rTag].uid || '',
				currentRefs: tf.curRefs[rTag] || 0, remainingRefs: 0,
				requiresLiveAbsenceProof: true, diskCleanupBlockedUntilVerified: true,
				reason: 'UNREFERENCED'
			});
		}
		var lHelpKeys = Object.keys(tf.liveHelpers).sort();
		for (i = 0; i < lHelpKeys.length; i++) {
			var lhk = lHelpKeys[i];
			if (!own(tf.finalHelpers, lhk)) {
				toReclaim.push({
					kind: 'helper', id: lhk, uid: lhk,
					currentRefs: tf.liveHelpers[lhk].refs || 0, remainingRefs: 0,
					requiresLiveAbsenceProof: true, diskCleanupBlockedUntilVerified: true,
					reason: 'UNREFERENCED_HELPER'
				});
			}
		}
		var lExcKeys = Object.keys(tf.liveExceptions).sort();
		for (i = 0; i < lExcKeys.length; i++) {
			var lek = lExcKeys[i];
			if (!own(tf.finalExceptions, lek)) {
				toReclaim.push({
					kind: 'exception', id: lek, family: tf.liveExceptions[lek].family || 'ipv4',
					currentRefs: 0, remainingRefs: 0,
					requiresLiveAbsenceProof: true, diskCleanupBlockedUntilVerified: true,
					reason: 'UNREFERENCED_EXCEPTION'
				});
			}
		}

		for (i = 0; i < tf.extraKeep.length; i++) {
			var ekTag = tf.extraKeep[i];
			if (!hasItem(tf.candActiveTags, ekTag)) {
				retained.push({tag: ekTag, id: ekTag, refs: tf.finalRefs[ekTag] || 0, reason: 'EXTERNAL_REF'});
			}
		}

		function appendRouteDiff(candRs, liveRs, fam) {
			var maxLen = Math.max(candRs.length, liveRs.length);
			for (var si = 0; si < maxLen; si++) {
				var cR = si < candRs.length ? candRs[si] : null;
				var lR = si < liveRs.length ? liveRs[si] : null;
				var same = Boolean(cR && lR && cR.matchKey === lR.matchKey && cR.action === lR.action && cR.tag === lR.tag);
				if (cR && !same) {
					added.push({kind: 'route', id: fam + '_r_' + si, family: fam === '6' ? 'ipv6' : 'ipv4', tag: cR.tag, ruleId: cR.ruleId, action: cR.action, reason: 'ROUTE_CHANGED'});
				}
				if (lR && !same) {
					toReclaim.push({kind: 'route', id: fam + '_old_' + si, family: fam === '6' ? 'ipv6' : 'ipv4', tag: lR.tag, ruleId: lR.ruleId, action: lR.action, currentRefs: 1, remainingRefs: 0, reason: 'ROUTE_REMOVED'});
				}
			}
		}
		appendRouteDiff(tf.cN4.routes, tf.liveR4.routes, '4');
		appendRouteDiff(tf.cN6.routes, tf.liveR6.routes, '6');

		return {
			candOutTags: candOutTags,
			added: added,
			reused: reused,
			toReclaim: toReclaim,
			retained: retained
		};
	}

	function computeFingerprintsAndMode(ctx, tf, lists) {
		var inp = ctx.inp;
		var scopeState = ctx.scopeState;
		var store = ctx.store;
		var candKv = ctx.candKv;
		var loadKv = ctx.loadKv;
		var caps = ctx.caps;
		var ct = tf.ct;
		var lt = tf.lt;
		var rt = tf.rt;
		var i;

		var tListen = isObj(ct.listeners) ? ct.listeners : {};
		var inb = isObj(scopeState.inbound) ? scopeState.inbound : {};
		var cListeners = {
			port: Number(tListen.port !== undefined ? tListen.port : (inb.port !== undefined ? inb.port : (candKv.ss_basic_port || 1080))),
			tcp: own(tListen, 'tcp') ? (tListen.tcp !== false) : (own(inb, 'tcp') ? inb.tcp !== false : true),
			udp: (own(tListen, 'udp') ? (tListen.udp !== false) : (own(inb, 'udp') ? inb.udp !== false : String(candKv.ss_basic_udp || '1') !== '0')) && caps.udp,
			ipv6: tf.entry6Enabled
		};
		var lListenRaw = isObj(rt.listeners) ? rt.listeners : (lt && isObj(lt.listeners) ? lt.listeners : {});
		var liveListeners = {
			port: Number(lListenRaw.port !== undefined ? lListenRaw.port : 1080),
			tcp: own(lListenRaw, 'tcp') ? (lListenRaw.tcp !== false) : true,
			udp: own(lListenRaw, 'udp') ? (lListenRaw.udp !== false) : true,
			ipv6: own(lListenRaw, 'ipv6') ? (lListenRaw.ipv6 !== false) : (own(rt, 'entry6Active') ? rt.entry6Active !== false : tf.entry6Enabled)
		};
		var dedicatedV6Changed = Boolean(
			(own(ct, 'needsDedicatedIpv6Inbound') && lt && own(lt, 'needsDedicatedIpv6Inbound') && Boolean(ct.needsDedicatedIpv6Inbound) !== Boolean(lt.needsDedicatedIpv6Inbound)) ||
			(own(ct, 'dedicatedIpv6Inbound') && own(rt, 'dedicatedIpv6Inbound') && Boolean(ct.dedicatedIpv6Inbound) !== Boolean(rt.dedicatedIpv6Inbound))
		);
		var listenersChanged = canonicalJson(cListeners) !== canonicalJson(liveListeners) || dedicatedV6Changed;
		var ruleListenerChange = Boolean(ct.listenerChanged === true || ct.rulesListenerChange === true || dedicatedV6Changed);

		var epoch = isObj(store.epoch) ? deepClone(store.epoch) : (isObj(inp.epoch) ? deepClone(inp.epoch) : {
			bootId: 'B1', wanEpoch: 4, runEpoch: 7,
			savedRevision: isUint(inp.savedRevision) ? inp.savedRevision : 12,
			loadedRevision: inp.loadedRevision === null ? null : (isUint(inp.loadedRevision) ? inp.loadedRevision : 12),
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		});
		var savedRev = isUint(store.savedRevision) ? store.savedRevision : (isUint(inp.savedRevision) ? inp.savedRevision : epoch.savedRevision);
		var loadedRev = own(store, 'loadedRevision') ? store.loadedRevision : (own(inp, 'loadedRevision') ? inp.loadedRevision : epoch.loadedRevision);

		var liveProcess = extendObj({
			alive: true, port: liveListeners.port, tcp: liveListeners.tcp, udp: liveListeners.udp, pid: 1000, helperAlive: true
		}, isObj(rt.process) ? rt.process : {});
		liveProcess.port = Number(liveProcess.port !== undefined ? liveProcess.port : 1080);

		var aclC = extractAclEntries(candKv);
		var aclL = extractAclEntries(loadKv);
		var lr4 = tf.cN4.routes.map(function(r) { return {m: r.matchKey, a: r.action, p: r.pathUids, f: r.frontMode, b: r.binding, s: r.source}; });
		var lr6 = tf.cN6.routes.map(function(r) { return {m: r.matchKey, a: r.action, p: r.pathUids, f: r.frontMode, b: r.binding, s: r.source}; });
		var llr4 = tf.lN4.routes.map(function(r) { return {m: r.matchKey, a: r.action, p: r.pathUids, f: r.frontMode, b: r.binding, s: r.source}; });
		var llr6 = tf.lN6.routes.map(function(r) { return {m: r.matchKey, a: r.action, p: r.pathUids, f: r.frontMode, b: r.binding, s: r.source}; });

		var candTables = {
			nat4: {digest: tableSpecDigest({fam: 4, kind: 'nat', rows: lr4, nat: ct.nat4 || ct.nat || null, p: [cListeners.port, cListeners.tcp, cListeners.udp]}), committed: true},
			mangle4: {digest: tableSpecDigest({fam: 4, kind: 'mangle', rows: lr4, p: [cListeners.port, cListeners.tcp, cListeners.udp]}), committed: true},
			acl4: {digest: tableSpecDigest({fam: 4, kind: 'acl', acl: aclC, aclTab: ct.acl4 || ct.acl || null}), committed: true},
			nat6: {digest: tableSpecDigest({fam: 6, kind: 'nat', on: tf.entry6Enabled, rows: lr6, nat: ct.nat6 || null, p: [cListeners.ipv6]}), committed: true},
			mangle6: {digest: tableSpecDigest({fam: 6, kind: 'mangle', on: tf.entry6Enabled, rows: lr6, p: [cListeners.ipv6]}), committed: true},
			acl6: {digest: tableSpecDigest({fam: 6, kind: 'acl', on: tf.entry6Enabled, acl: aclC, aclTab: ct.acl6 || null}), committed: true}
		};
		var loadTables0 = {
			nat4: {digest: tableSpecDigest({fam: 4, kind: 'nat', rows: llr4, nat: (lt && (lt.nat4 || lt.nat)) || null, p: [liveListeners.port, liveListeners.tcp, liveListeners.udp]}), committed: true},
			mangle4: {digest: tableSpecDigest({fam: 4, kind: 'mangle', rows: llr4, p: [liveListeners.port, liveListeners.tcp, liveListeners.udp]}), committed: true},
			acl4: {digest: tableSpecDigest({fam: 4, kind: 'acl', acl: aclL, aclTab: (lt && (lt.acl4 || lt.acl)) || null}), committed: true},
			nat6: {digest: tableSpecDigest({fam: 6, kind: 'nat', on: liveListeners.ipv6, rows: llr6, nat: (lt && lt.nat6) || null, p: [liveListeners.ipv6]}), committed: true},
			mangle6: {digest: tableSpecDigest({fam: 6, kind: 'mangle', on: liveListeners.ipv6, rows: llr6, p: [liveListeners.ipv6]}), committed: true},
			acl6: {digest: tableSpecDigest({fam: 6, kind: 'acl', on: liveListeners.ipv6, acl: aclL, aclTab: (lt && lt.acl6) || null}), committed: true}
		};
		var liveTables = deepClone(loadTables0);
		if (isObj(rt.tables)) {
			for (i = 0; i < FIREWALL_TABLES.length; i++) {
				var tn0 = FIREWALL_TABLES[i];
				if (!own(rt.tables, tn0)) continue;
				var tv = rt.tables[tn0];
				if (typeof tv === 'string') liveTables[tn0] = {digest: tv, committed: true};
				else if (isObj(tv)) liveTables[tn0] = {digest: tv.digest || loadTables0[tn0].digest, committed: tv.committed !== false};
			}
		}

		var changedTables = [];
		for (i = 0; i < FIREWALL_TABLES.length; i++) {
			var tn = FIREWALL_TABLES[i];
			if (liveTables[tn].digest !== candTables[tn].digest || liveTables[tn].committed === false) {
				changedTables.push(tn);
			}
		}

		var xrayFpSig = sha256Hex({
			r4: lr4, r6: lr6,
			specs: lists.candOutTags,
			lis: cListeners,
			boot: epoch.bootId, wan: epoch.wanEpoch,
			res: epoch.resourceDigest, cap: epoch.capabilityDigest
		});
		var dnsmasqFpSig = sha256Hex({r4: lr4, dns: String(candKv.ss_basic_dns_plan || '1')});
		var chnrouteFpSig = sha256Hex({geo: String(scopeState.geoipSig || inp.geoipSig || 'geo1'), rules: lr4, digestChanged: Boolean(inp.digestChanged)});
		var airportDnsFpSig = sha256Hex({dns: String(candKv.ss_basic_dns_plan || '1'), r4: lr4});

		var rtFps = isObj(rt.fingerprints) ? rt.fingerprints : {};
		var fpReport = {
			xray: evaluateOneFingerprint(ctx.optPrefs.fpReuse.xray, rtFps.xray, xrayFpSig, cListeners.port, epoch.wanEpoch, epoch.bootId, liveProcess, false),
			dnsmasq: evaluateOneFingerprint(ctx.optPrefs.fpReuse.dnsmasq, rtFps.dnsmasq, dnsmasqFpSig, cListeners.port, epoch.wanEpoch, epoch.bootId, null, false),
			chnroute: evaluateOneFingerprint(ctx.optPrefs.fpReuse.chnroute, rtFps.chnroute, chnrouteFpSig, cListeners.port, epoch.wanEpoch, epoch.bootId, null, Boolean(inp.sameCount && inp.digestChanged)),
			airportDns: evaluateOneFingerprint(ctx.optPrefs.fpReuse.airportDns, rtFps.airportDns, airportDnsFpSig, cListeners.port, epoch.wanEpoch, epoch.bootId, null, false)
		};

		var reasonsMap = Object.create(null);
		function addReason(code, component, detail) {
			if (!own(reasonsMap, code)) {
				reasonsMap[code] = {code: code, reason: code, component: component, detail: detail};
			}
		}

		var r4Changed = canonicalJson(routeSig(tf.cN4.routes)) !== canonicalJson(routeSig(tf.liveR4.routes));
		var r6Changed = canonicalJson(routeSig(tf.cN6.routes)) !== canonicalJson(routeSig(tf.liveR6.routes));
		var hasDiff = r4Changed || r6Changed || lists.added.length > 0 || lists.toReclaim.length > 0 || changedTables.length > 0 || listenersChanged || ruleListenerChange;
		var nodeV4OnlyChanged = ctx.nodeV4Only !== ctx.loadedV4Only;

		if (!caps.liveListQueryable) addReason('NO_LIVE_QUERY_CAPABILITY', 'routing', 'live outbound query capability unavailable; cannot verify hot reuse or reclaim');
		if (hasDiff && !caps.hotReload) addReason('HOT_RELOAD_UNSUPPORTED', 'xray', 'hot reload capability disabled');
		if (lists.added.filter(function(x) { return x.kind === 'outbound'; }).length > 0 && !caps.apiAdd) addReason('API_ADD_UNSUPPORTED', 'xray', 'Xray API outbound add unavailable');
		if (lists.toReclaim.filter(function(x) { return x.kind === 'outbound'; }).length > 0 && !caps.apiRemove) addReason('API_REMOVE_UNSUPPORTED', 'xray', 'Xray API outbound remove unavailable');
		if (ruleListenerChange || listenersChanged) addReason('LISTENER_CHANGED', 'inbound', 'listener port, protocol, or dedicated IPv6 inbound changed');
		if (listenersChanged && !caps.hotListenerChange) addReason('LISTENER_CAP_MISSING', 'inbound', 'hot listener reconfiguration unsupported');
		if (nodeV4OnlyChanged) addReason('NODE_IPV4_ONLY_CHANGE', 'node_resolution', 'node IPv4-only resolution toggle requires full restart');
		if (tf.cN6.routes.filter(function(x) { return x.action === 'proxy'; }).length > 0 && (!caps.entry6 || !caps.tproxy6)) addReason('IPV6_CAPABILITY_MISSING', 'firewall6', 'IPv6 TPROXY/entry capability unavailable');
		if (tf.cOutBuilt.ipv6OnlyServerUids.length > 0 && (!caps.ipv6Bypass || inp.ipv6BypassFailed === true)) addReason('IPV6_SERVER_BYPASS_FAILED', 'bypass6', 'IPv6-only node server direct bypass verification failed');
		if (tf.obfsNeedsRestartUids.length > 0) addReason('OBFS_TRANSPORT_CHANGED', 'outbound', 'obfs/transport parameter change requires protected rebuild');
		if (liveProcess.alive === false) addReason('PROCESS_NOT_RUNNING', 'xray', 'running xray process absent');
		if (liveProcess.port !== cListeners.port) addReason('PROCESS_PORT_DRIFT', 'xray', 'live process listening port drifted from target');
		if (rt.wanEpoch !== undefined && rt.wanEpoch !== null && Number(rt.wanEpoch) !== Number(epoch.wanEpoch)) addReason('WAN_EPOCH_CHANGED', 'epoch', 'WAN epoch changed since loaded runtime');
		if (rt.bootId !== undefined && rt.bootId !== null && String(rt.bootId) !== String(epoch.bootId)) addReason('BOOT_EPOCH_CHANGED', 'epoch', 'boot ID changed since loaded runtime');
		if (lists.added.filter(function(x) { return x.kind === 'helper'; }).length > 0 && !caps.helperHotStart) {
			addReason('HELPER_HOT_UNSUPPORTED', 'helper', 'auxiliary helper process cannot be hot-started');
		}
		if (fpReport.xray.reason === 'runtime_drift' || fpReport.dnsmasq.reason === 'runtime_drift' ||
			fpReport.chnroute.reason === 'runtime_drift' || fpReport.airportDns.reason === 'runtime_drift') {
			addReason('FINGERPRINT_RUNTIME_DRIFT', 'fingerprint', 'fingerprint matched spec but live process, port, or WAN epoch drifted');
		}
		if (ctx.runner === 'cold') addReason('COLD_START_REQUESTED', 'xray', 'cold start runner requested');
		if (ctx.runner === 'failover') addReason('FAILOVER_GUARDED_SWITCH', 'xray', 'failover switch uses fail-closed guarded commit');

		var protectedRestartReasons = Object.keys(reasonsMap).sort().map(function(k) { return reasonsMap[k]; });
		var restartReasonCodes = protectedRestartReasons.map(function(x) { return x.code; });

		var fullFlag = nodeV4OnlyChanged || ctx.runner === 'cold';
		var protFlag = fullFlag || protectedRestartReasons.length > 0;
		var nonAclChanged = changedTables.filter(function(x) { return x !== 'acl4' && x !== 'acl6'; });
		var nonNatChanged = changedTables.filter(function(x) { return x !== 'nat4' && x !== 'nat6'; });
		var nonRouteAdds = lists.added.filter(function(x) { return x.kind !== 'route'; });

		var reloadScope;
		if (fullFlag) reloadScope = 'full_restart';
		else if (protFlag) reloadScope = 'protected_rebuild';
		else if (!hasDiff) reloadScope = 'noop';
		else if (nonAclChanged.length === 0 && !r4Changed && !r6Changed && nonRouteAdds.length === 0) reloadScope = 'acl_reload';
		else if (nonNatChanged.length === 0 && !r4Changed && !r6Changed && nonRouteAdds.length === 0) reloadScope = 'nat_reload';
		else reloadScope = 'hot';

		var reloadMode = reloadScope === 'noop' ? 'no_op'
			: (reloadScope === 'full_restart' ? 'full_restart'
			: (reloadScope === 'protected_rebuild' ? 'protected_rebuild' : 'hot_reload'));

		var tablesToCommit;
		if (reloadScope === 'full_restart' || reloadScope === 'protected_rebuild') {
			tablesToCommit = tf.entry6Enabled ? FIREWALL_TABLES.slice() : ['nat4', 'mangle4', 'acl4'];
		} else if (reloadScope === 'noop') {
			tablesToCommit = [];
		} else if (reloadScope === 'acl_reload' || reloadScope === 'nat_reload') {
			tablesToCommit = changedTables.slice();
		} else if (r4Changed || r6Changed) {
			var unionT = changedTables.concat(['nat4', 'mangle4']).concat(tf.entry6Enabled ? ['nat6', 'mangle6'] : []);
			tablesToCommit = FIREWALL_TABLES.filter(function(tName) { return hasItem(unionT, tName); });
		} else {
			tablesToCommit = changedTables.slice();
		}

		var firewallMode = (ctx.optPrefs.batchRestore && caps.batchRestore) ? 'batch' : 'legacy';
		var batchFallback = (ctx.optPrefs.batchRestore && !caps.batchRestore) ? 'batch_capability_missing' : '';
		var useGuard = (reloadMode === 'full_restart' || reloadMode === 'protected_rebuild' || ctx.runner === 'failover' || firewallMode === 'batch');

		var untouched = [];
		if (!r6Changed) untouched.push('ipv6');
		var directUnchanged = true;
		var rejectUnchanged = true;
		for (i = 0; i < lists.added.length; i++) {
			if (lists.added[i].kind === 'route' && lists.added[i].action === 'direct') directUnchanged = false;
			if (lists.added[i].kind === 'route' && lists.added[i].action === 'reject') rejectUnchanged = false;
		}
		if (directUnchanged) untouched.push('direct');
		if (rejectUnchanged) untouched.push('reject');
		if (lists.reused.filter(function(x) { return x.kind === 'outbound' && x.shared; }).length > 0) untouched.push('sharedFronts');
		if (lists.reused.filter(function(x) { return x.kind === 'helper'; }).length > 0) untouched.push('sharedHelpers');
		untouched.push('dns', 'binaryVersion', 'otherDrafts');

		var desiredNormalized = buildNormalizedStateSummary(
			tf.cN4.routes, tf.cN6.routes, tf.finalOut,
			Object.keys(tf.finalExceptions), candTables, cListeners,
			Object.keys(tf.finalHelpers)
		);
		var liveNormalized = buildNormalizedStateSummary(
			tf.liveR4.routes, tf.liveR6.routes, tf.liveOut,
			Object.keys(tf.liveExceptions), liveTables, liveListeners,
			Object.keys(tf.liveHelpers).filter(function(u) { return tf.liveHelpers[u].running !== false; })
		);

		/* Fix #3: NEVER serialize raw KV into SHA-256 — project sanitized structural map first! */
		var candKvDigest = sha256Hex(projectKvForDigest(candKv));
		var loadKvDigest = sha256Hex(projectKvForDigest(loadKv));
		var kvChanged = candKvDigest !== loadKvDigest;
		var hasRuntimeChanges = reloadMode !== 'no_op' || lists.added.length > 0 || lists.toReclaim.length > 0 || changedTables.length > 0 || protectedRestartReasons.length > 0;

		var planCore = {
			ok: true,
			scope: SCOPE,
			runner: ctx.runner,
			failoverAuthorized: ctx.runner === 'failover' ? Boolean(ctx.failoverAuth && ctx.failoverAuth.ok) : false,
			grantDigest: ctx.failoverAuth ? ctx.failoverAuth.grantDigest : null,
			verifiedPathDigest: ctx.failoverAuth ? ctx.failoverAuth.verifiedPathDigest : null,
			reloadMode: reloadMode,
			reloadScope: reloadScope,
			shellMode: reloadScope,
			hasRuntimeChanges: hasRuntimeChanges,
			requiresProtectedGuard: useGuard,
			requiresFullRestart: reloadMode === 'full_restart',
			entry6Enabled: tf.entry6Enabled,
			v6EntryState: tf.entry6Enabled ? 'entered' : 'not_entered',
			nodeV4Only: ctx.nodeV4Only,
			savedRevision: savedRev,
			loadedRevision: loadedRev,
			targetRevision: kvChanged ? (savedRev + 1) : savedRev,
			epoch: deepClone(epoch),
			added: lists.added,
			reused: lists.reused,
			toReclaim: lists.toReclaim,
			protectedRestartReasons: protectedRestartReasons,
			restartReasonCodes: restartReasonCodes,
			retained: lists.retained,
			untouched: untouched,
			frontIdentities: tf.frontIdentities,
			obfsChangedUids: tf.obfsChangedUids,
			ipv6OnlyServerUids: tf.cOutBuilt.ipv6OnlyServerUids,
			aclDecisions: ctx.aclResult ? deepClone(ctx.aclResult.decisions || []) : [],
			tablesToCommit: tablesToCommit,
			changedTables: changedTables,
			tableCheckpoints: tablesToCommit.map(function(tId) {
				var meta = FIREWALL_TABLE_META[tId];
				return {
					id: tId, family: meta.family, table: meta.table, guardChain: meta.guardChain,
					digestBefore: liveTables[tId].digest, digestAfter: candTables[tId].digest
				};
			}),
			firewallMode: firewallMode,
			batchFallback: batchFallback,
			guardChains: {
				ipv4: GUARD_CHAINS.ipv4,
				ipv6: tf.entry6Enabled ? GUARD_CHAINS.ipv6 : null
			},
			optimizationFlags: ctx.optPrefs,
			fpReuseReport: fpReport,
			capabilities: caps,
			counts: {
				storedRows: tf.storedRows,
				configuredTargets: tf.proxyTargets.length,
				runtimeTargets: tf.proxyTargets.length
			},
			interruption: {
				unit: 'ms',
				simulated: true,
				hardwareMeasured: false,
				estimateMs: own(INTERRUPT_ESTIMATES_MS, reloadScope) ? INTERRUPT_ESTIMATES_MS[reloadScope] : 0
			},
			kvChanged: kvChanged,
			candidateKvDigest: candKvDigest,
			loadedKvDigest: loadKvDigest,
			normalizedLive: liveNormalized,
			normalizedDesired: desiredNormalized,
			writes: 0,
			businessWrites: 0
		};
		planCore.planDigest = sha256Hex({
			scope: planCore.scope,
			reloadMode: planCore.reloadMode,
			reloadScope: planCore.reloadScope,
			added: planCore.added,
			reused: planCore.reused,
			toReclaim: planCore.toReclaim,
			restartReasonCodes: planCore.restartReasonCodes,
			tablesToCommit: planCore.tablesToCommit,
			candidateKvDigest: planCore.candidateKvDigest
		});

		return redactTree(planCore, ctx.secrets);
	}

	function buildShuntExecPlan(input, opts) {
		var inp = isObj(input) ? input : {};
		var o = isObj(opts) ? opts : {};
		var secrets = collectSecrets(inp, o);

		var ctx = prepareCandidateContext(inp, o, secrets);
		if (ctx.err) return ctx.err;

		var tf = resolveTargetAndFronts(ctx);
		if (tf.err) return tf.err;

		var lists = classifyExecLists(ctx, tf);
		return computeFingerprintsAndMode(ctx, tf, lists);
	}

	/* =====================================================================
	 * Shared Commit Preview (#82 / #88) & #107 v1 Preview Envelope Builder
	 * ===================================================================== */
	function ensurePlan(planOrInput, opts) {
		if (isObj(planOrInput) && planOrInput.scope === SCOPE && own(planOrInput, 'planDigest') && Array.isArray(planOrInput.added)) {
			return deepClone(planOrInput);
		}
		return buildShuntExecPlan(planOrInput, opts);
	}

	function buildCommitPreview(planOrInput, opts) {
		var secrets = collectSecrets(planOrInput, opts);
		var plan = ensurePlan(planOrInput, opts);
		if (!plan.ok) {
			return redactTree({
				ok: false,
				scope: SCOPE,
				code: plan.code || 'INVALID_INPUT',
				path: plan.path || 'plan',
				added: [],
				kept: [],
				reused: [],
				reclaimed: [],
				restartReasons: [],
				writes: 0
			}, secrets);
		}
		var preview = {
			ok: true,
			scope: SCOPE,
			op: 'apply',
			runner: plan.runner,
			reloadMode: plan.reloadMode,
			reloadScope: plan.reloadScope,
			hasRuntimeChanges: plan.hasRuntimeChanges,
			requiresProtectedGuard: plan.requiresProtectedGuard,
			requiresFullRestart: plan.requiresFullRestart,
			savedRevision: plan.savedRevision,
			loadedRevision: plan.loadedRevision,
			targetRevision: plan.targetRevision,
			added: deepClone(plan.added),
			kept: deepClone(plan.reused),
			reused: deepClone(plan.reused),
			reclaimed: deepClone(plan.toReclaim),
			restartReasons: deepClone(plan.protectedRestartReasons),
			restartReasonCodes: deepClone(plan.restartReasonCodes),
			retained: deepClone(plan.retained),
			untouched: deepClone(plan.untouched),
			frontIdentities: deepClone(plan.frontIdentities),
			tables: deepClone(plan.tableCheckpoints),
			tablesToCommit: deepClone(plan.tablesToCommit),
			firewallMode: plan.firewallMode,
			batchFallback: plan.batchFallback,
			guardChains: deepClone(plan.guardChains),
			optimizationFlags: deepClone(plan.optimizationFlags),
			fpReuseReport: deepClone(plan.fpReuseReport),
			interruption: deepClone(plan.interruption),
			planDigest: plan.planDigest,
			writes: 0,
			businessWrites: 0
		};
		return redactTree(preview, secrets);
	}

	/* Shared read-only UI preview projection consumed by #82 (fss4-drafts.js) & #88 (fss4-dualstack.js) */
	function summarizePreviewForUi(previewOrInput, opts) {
		var secrets = collectSecrets(previewOrInput, opts);
		var prev = (isObj(previewOrInput) && own(previewOrInput, 'ok') && Array.isArray(previewOrInput.added) &&
			Array.isArray(previewOrInput.reused) && own(previewOrInput, 'reclaimed'))
			? previewOrInput
			: buildCommitPreview(previewOrInput, opts);
		return redactTree({
			available: true,
			ok: Boolean(prev.ok),
			code: prev.ok ? null : (prev.code || null),
			scope: prev.scope || SCOPE,
			reloadMode: prev.ok ? prev.reloadMode : 'no_op',
			reloadScope: prev.ok ? prev.reloadScope : 'noop',
			hasRuntimeChanges: Boolean(prev.hasRuntimeChanges),
			added: Array.isArray(prev.added) ? deepClone(prev.added) : [],
			reused: Array.isArray(prev.reused) ? deepClone(prev.reused) : [],
			toReclaim: Array.isArray(prev.reclaimed) ? deepClone(prev.reclaimed) : [],
			protectedRestartReasons: Array.isArray(prev.restartReasons) ? deepClone(prev.restartReasons) : [],
			tables: Array.isArray(prev.tables) ? deepClone(prev.tables) : [],
			frontIdentities: Array.isArray(prev.frontIdentities) ? prev.frontIdentities.slice() : [],
			firewallMode: prev.firewallMode || 'legacy',
			guardChains: prev.guardChains ? deepClone(prev.guardChains) : {ipv4: GUARD_CHAINS.ipv4, ipv6: null},
			optimizationFlags: prev.optimizationFlags ? deepClone(prev.optimizationFlags) : null,
			planDigest: prev.planDigest || null,
			writes: 0
		}, secrets);
	}

	/* Fix #2: NEVER return unredacted raw envelope on forWire:true!
	 * Always redact changes, epoch, and every secret; preserve ONLY a validated non-secret grantId when forWire:true. */
	function buildPreviewEnvelope(planOrInput, opts) {
		var o = isObj(opts) ? opts : {};
		var secrets = collectSecrets(planOrInput, o);
		var plan = ensurePlan(planOrInput, o);
		var baseRev = isUint(o.baseRevision) ? o.baseRevision : (isUint(plan.savedRevision) ? plan.savedRevision : 0);
		var epoch = isObj(o.epoch) ? deepClone(o.epoch) : deepClone(plan.epoch);
		var rawChanges = Array.isArray(o.changes) ? deepClone(o.changes) : [];
		var rawGrantId = typeof o.grantId === 'string' && o.grantId ? trim(o.grantId) : null;
		var envelope = {
			v: 1,
			method: 'change.preview',
			kind: 'request',
			data: {
				baseRevision: baseRev,
				epoch: epoch,
				op: 'apply',
				scope: [SCOPE],
				changes: rawChanges,
				inputHandle: null,
				grantId: rawGrantId
			}
		};
		var safeEnvelope = redactTree(envelope, secrets);
		if (o.forWire === true && rawGrantId && isId(rawGrantId) && redactText(rawGrantId) === rawGrantId) {
			safeEnvelope.data.grantId = rawGrantId;
		}
		return safeEnvelope;
	}

	/* =====================================================================
	 * Pillar 2 & 3: Decomposed Ordered Execution Lifecycle, Two-Phase
	 * Reclaim Gate, FSS_FC_GUARD / FSS_FC_GUARD6 & Reverse Rollback
	 * ===================================================================== */
	function normalizeFaultSpec(execOpts) {
		var eo = isObj(execOpts) ? execOpts : {};
		var rawFault = lower(trim(eo.fault || (isObj(eo.faultSpec) ? eo.faultSpec.fault : '') || ''));
		var spec = isObj(eo.faultSpec) ? eo.faultSpec : {};
		var f = rawFault;
		if (f === 'prewrite' || f === 'before_write' || f === 'prepared') f = 'pre_write';
		else if (f === 'write_fail' || f === 'write_mid') f = 'mid_write';
		else if (f === 'undo_ok' || f === 'rollback_success') f = 'rollback_ok';
		else if (f === 'undo_fail' || f === 'rollback_failed') f = 'rollback_fail';
		else if (f === 'load' || f === 'loading') f = 'load_fail';
		else if (f === 'table2_fail' || f === 'second_table' || f === 'second_table_fail' || f === 'commit_table2') f = 'table2';
		else if (f === 'family2_fail' || f === 'ipv6_fail' || f === 'ipv6_table_fail' || f === 'second_family' || f === 'second_family_fail') f = 'family2';
		else if (f === 'old_label_stuck' || f === 'label_stuck' || f === 'remove_stuck' || f === 'old_tag_still_present') f = 'stale_label';
		else if (f === 'helper_reclaim_fail' || f === 'helper_stuck') f = 'stale_helper';
		else if (f === 'exception_reclaim_fail' || f === 'bypass_stuck') f = 'stale_exception';
		else if (f === 'helper_exited' || f === 'aux_exit') f = 'helper_exit';
		else if (f === 'no_live_query' || f === 'no_tag_query') f = 'no_query';
		else if (f === 'listener_verify_fail' || f === 'port_verify_fail') f = 'listen_verify_fail';
		else if (f === 'prepare_fail' || f === 'outbound_fail') f = 'add_fail';
		else if (f === 'ipv6_bypass_check_fail') f = 'ipv6_bypass_fail';
		return {
			fault: f,
			undoAllowed: spec.undo !== false && f !== 'rollback_fail',
			readbackAllowed: spec.readback !== false && spec.undoTable1 !== 'unknown',
			undoTable1Unknown: spec.undoTable1 === 'unknown',
			guardWriteFail: spec.guardWrite === false,
			tableName: typeof spec.table === 'string' ? spec.table : '',
			tableIndex: isUint(spec.tableIndex) ? spec.tableIndex : 0,
			staleTag: typeof spec.staleTag === 'string' ? spec.staleTag : ''
		};
	}

	function buildTxnReceipt(fields) {
		return {
			requestId: fields.requestId,
			state: fields.state,
			savedRevision: fields.savedRevision,
			loadedRevision: fields.loadedRevision,
			bootId: fields.bootId,
			wanEpoch: fields.wanEpoch,
			runEpoch: fields.runEpoch,
			components: fields.components,
			guardState: fields.txnGuardState,
			rollback: fields.rollbackStatus,
			nextAction: fields.nextAction,
			failure: fields.failure || null
		};
	}

	function buildProtectedReceipt(rt, causeCode, causePath, rbStatus) {
		rt.guardIpv4Active = true;
		if (rt.plan.entry6Enabled) rt.guardIpv6Active = true;
		var tGuard = rt.fs.guardWriteFail ? 'unknown' : 'active';
		return buildTxnReceipt({
			requestId: rt.rid,
			state: 'protected',
			savedRevision: rt.savedMutated ? rt.candidateSaved : rt.oldSaved,
			loadedRevision: null,
			bootId: rt.bootId,
			wanEpoch: rt.wanEpoch,
			runEpoch: rt.oldRun,
			components: {config: 'unknown', runtime: 'unknown', protection: 'verified'},
			txnGuardState: tGuard,
			rollbackStatus: rbStatus,
			nextAction: 'reconcile',
			failure: {code: causeCode, path: causePath}
		});
	}

	function finalizeLifecycleResult(rt, txnRec, meta) {
		var normRec = normalizeReceipt(txnRec, {
			targetRevision: rt.plan.targetRevision,
			tables: rt.tableCheckpoints,
			frontIdentities: rt.plan.frontIdentities,
			unreclaimedObjects: rt.unreclaimedObjects,
			guards: {
				ipv4: {chain: GUARD_CHAINS.ipv4, active: rt.guardIpv4Active},
				ipv6: {chain: GUARD_CHAINS.ipv6, active: rt.guardIpv6Active}
			},
			guardStateOverride: meta.guardState124,
			releaseGuard: meta.releaseGuard,
			rollbackDetail: {
				status: txnRec.rollback,
				verified: meta.rollbackVerified,
				reverseOrder: meta.reverseOrder,
				restoredTables: meta.restoredTables,
				addedBypassRemaining: meta.addedBypassRemaining
			},
			readbackVerified: meta.readbackVerified,
			evidenceLevel: meta.evidenceLevel,
			reloadMode: rt.plan.reloadMode,
			reloadScope: rt.plan.reloadScope,
			firewallMode: rt.plan.firewallMode,
			batchFallback: rt.plan.batchFallback,
			optimizationFlags: rt.plan.optimizationFlags,
			interruption: rt.plan.interruption,
			cleanedDisk: rt.cleanedDisk,
			cleanedHelpers: rt.cleanedHelpers,
			cleanedExceptions: rt.cleanedExceptions,
			oldFilesPreserved: rt.oldFilesPreserved,
			causeCode: meta.causeCode
		}, {secrets: rt.secrets});

		return redactTree({
			ok: normRec.loadedVerified,
			requestId: rt.rid,
			state: normRec.state,
			runner: rt.plan.runner,
			reloadMode: rt.plan.reloadMode,
			reloadScope: rt.plan.reloadScope,
			firewallMode: rt.plan.firewallMode,
			batchFallback: rt.plan.batchFallback,
			optimizationFlags: rt.plan.optimizationFlags,
			stages: rt.stages,
			tables: rt.tableCheckpoints,
			guards: {
				ipv4: {chain: GUARD_CHAINS.ipv4, active: rt.guardIpv4Active},
				ipv6: {chain: GUARD_CHAINS.ipv6, active: rt.guardIpv6Active},
				releaseGuard: normRec.releaseGuard
			},
			reclaim: {
				cleanedDisk: rt.cleanedDisk,
				cleanedHelpers: rt.cleanedHelpers,
				cleanedExceptions: rt.cleanedExceptions,
				unreclaimedObjects: rt.unreclaimedObjects,
				oldFilesPreserved: rt.oldFilesPreserved,
				addedBypassRemaining: meta.addedBypassRemaining
			},
			rollback: {
				status: txnRec.rollback,
				verified: meta.rollbackVerified,
				reverseOrder: meta.reverseOrder,
				restoredTables: meta.restoredTables,
				addedBypassRemaining: meta.addedBypassRemaining
			},
			normalizedOutput: meta.normalizedOutput,
			receipt: normRec,
			txnReceipt: txnRec,
			interruption: rt.plan.interruption
		}, rt.secrets);
	}

	function execReverseRollback(rt, causeCode, causePath) {
		rt.logStage('rollback', 'intent');
		var rbOk = rt.fs.undoAllowed;
		var reverseOrder = [];
		var restoredTables = [];
		var addedBypassRemaining = rt.addedBypasses.length;

		if (!rbOk) {
			rt.logStage('rollback', 'failed');
		} else {
			for (var ji = rt.journal.length - 1; ji >= 0; ji--) {
				var entry = rt.journal[ji];
				reverseOrder.push(entry.kind + ':' + entry.id);
				if (entry.kind === 'table') {
					if (rt.fs.undoTable1Unknown && entry.firstCommit) {
						entry.cp.compensation = 'unverified';
						rbOk = false;
					} else {
						entry.cp.compensation = 'restored';
						restoredTables.push(entry.id);
					}
					rt.logStage('rollback_' + entry.id, (rt.fs.undoTable1Unknown && entry.firstCommit) ? 'unverified' : 'compensated');
				} else if (entry.kind === 'bypass') {
					addedBypassRemaining = Math.max(0, addedBypassRemaining - 1);
					rt.logStage('rollback_bypass', 'compensated');
				} else if (entry.kind === 'outbound') {
					rt.logStage('rollback_outbound', 'compensated');
				} else if (entry.kind === 'helper') {
					rt.logStage('rollback_helper', 'compensated');
				} else if (entry.kind === 'routes') {
					rt.logStage('rollback_routes', 'compensated');
				}
			}
		}

		var readbackVerified = rt.oldLoaded !== null && rbOk && rt.fs.readbackAllowed && !rt.noQuery && addedBypassRemaining === 0;
		if (readbackVerified) {
			var postSaved = rt.savedMutated ? (rt.candidateSaved + 1) : rt.oldSaved;
			rt.guardIpv4Active = false;
			rt.guardIpv6Active = false;
			rt.logStage('rollback', 'compensated');
			rt.logStage('rollback_readback', 'readback');
			var txnRecOk = buildTxnReceipt({
				requestId: rt.rid,
				state: 'old_running',
				savedRevision: postSaved,
				loadedRevision: rt.oldLoaded,
				bootId: rt.bootId,
				wanEpoch: rt.wanEpoch,
				runEpoch: rt.oldRun,
				components: {config: 'restored', runtime: 'restored', tables: 'restored', outbounds: 'restored', fronts: 'restored', exceptions: 'restored'},
				txnGuardState: 'restored',
				rollbackStatus: 'restored',
				nextAction: 'apply',
				failure: {code: 'ROLLBACK_VERIFIED', path: causePath}
			});
			return finalizeLifecycleResult(rt, txnRecOk, {
				causeCode: causeCode,
				causePath: causePath,
				releaseGuard: true,
				guardState124: 'restored',
				reverseOrder: reverseOrder,
				restoredTables: restoredTables,
				addedBypassRemaining: addedBypassRemaining,
				rollbackVerified: true,
				readbackVerified: true,
				evidenceLevel: 'loaded',
				normalizedOutput: deepClone(rt.plan.normalizedLive)
			});
		}

		rt.logStage('rollback', 'unverified');
		if (rt.fs.undoAllowed) addedBypassRemaining = 0;
		var rbStatus = rt.noQuery ? 'unavailable' : 'failed';
		var txnRecProt = buildProtectedReceipt(rt, 'ROLLBACK_UNVERIFIED', causePath, rbStatus);
		return finalizeLifecycleResult(rt, txnRecProt, {
			causeCode: causeCode,
			causePath: causePath,
			releaseGuard: false,
			guardState124: rt.fs.guardWriteFail ? 'unknown' : 'protected',
			reverseOrder: reverseOrder,
			restoredTables: restoredTables,
			addedBypassRemaining: addedBypassRemaining,
			rollbackVerified: false,
			readbackVerified: false,
			evidenceLevel: 'unknown',
			normalizedOutput: null
		});
	}

	function execDirectProtected(rt, causeCode, causePath, rbStatus) {
		rt.logStage('protected', 'intent');
		if (rt.addedBypasses.length > 0) rt.logStage('revoke_added_bypass', 'compensated');
		var txnRec = buildProtectedReceipt(rt, causeCode, causePath, rbStatus || 'unavailable');
		rt.logStage('protected', 'ok');
		return finalizeLifecycleResult(rt, txnRec, {
			causeCode: causeCode,
			causePath: causePath,
			releaseGuard: false,
			guardState124: rt.fs.guardWriteFail ? 'unknown' : 'protected',
			reverseOrder: [],
			restoredTables: [],
			addedBypassRemaining: 0,
			rollbackVerified: false,
			readbackVerified: false,
			evidenceLevel: 'unknown',
			normalizedOutput: null
		});
	}

	function runPrepareStages(rt) {
		var i;
		rt.logStage('verify_recovery', 'intent');
		if (rt.fs.fault === 'pre_write') {
			rt.logStage('pre_write', 'failed');
			var preRec = buildTxnReceipt({
				requestId: rt.rid,
				state: 'failed',
				savedRevision: rt.oldSaved,
				loadedRevision: rt.oldLoaded,
				bootId: rt.bootId,
				wanEpoch: rt.wanEpoch,
				runEpoch: rt.oldRun,
				components: {config: 'unchanged', runtime: 'unchanged'},
				txnGuardState: 'unchanged',
				rollbackStatus: 'not_required',
				nextAction: 'preview',
				failure: {code: 'PRE_WRITE_ABORT', path: 'candidate'}
			});
			return finalizeLifecycleResult(rt, preRec, {
				causeCode: 'PRE_WRITE_ABORT', causePath: 'candidate',
				releaseGuard: false, guardState124: 'unchanged',
				reverseOrder: [], restoredTables: [], addedBypassRemaining: 0,
				rollbackVerified: true, readbackVerified: true,
				evidenceLevel: rt.oldLoaded !== null ? 'loaded' : 'unknown',
				normalizedOutput: deepClone(rt.plan.normalizedLive)
			});
		}
		rt.logStage('verify_recovery', 'ok');

		rt.logStage('prepare_outbounds', 'intent');
		var addHelpers = rt.plan.added.filter(function(x) { return x.kind === 'helper'; });
		for (i = 0; i < addHelpers.length; i++) {
			rt.addedHelpers.push(addHelpers[i].uid);
			rt.journal.push({kind: 'helper', id: addHelpers[i].uid});
		}
		var addOuts = rt.plan.added.filter(function(x) { return x.kind === 'outbound'; });
		for (i = 0; i < addOuts.length; i++) {
			rt.addedOutbounds.push(addOuts[i].tag);
			rt.journal.push({kind: 'outbound', id: addOuts[i].tag});
			if (rt.fs.fault === 'add_fail') {
				rt.logStage('prepare_outbounds', 'failed');
				return execReverseRollback(rt, 'OUTBOUND_PREPARE_FAILED', 'outbounds');
			}
		}
		rt.logStage('prepare_outbounds', 'ok');

		rt.logStage('prepare_exceptions', 'intent');
		var addExcs = rt.plan.added.filter(function(x) { return x.kind === 'exception'; });
		for (i = 0; i < addExcs.length; i++) {
			rt.addedBypasses.push(addExcs[i].id);
			rt.journal.push({kind: 'bypass', id: addExcs[i].id});
			if (rt.fs.fault === 'exception_fail') {
				rt.logStage('prepare_exceptions', 'failed');
				return execReverseRollback(rt, 'EXCEPTION_PREPARE_FAILED', 'exceptions');
			}
		}
		rt.logStage('prepare_exceptions', 'ok');

		rt.logStage('verify_hops', 'intent');
		if (rt.fs.fault === 'hop_verify_fail') {
			rt.logStage('verify_hops', 'failed');
			return execReverseRollback(rt, 'HOP_VERIFY_FAILED', 'outbounds');
		}
		if (rt.fs.fault === 'ipv6_bypass_fail' || hasItem(rt.plan.restartReasonCodes, 'IPV6_SERVER_BYPASS_FAILED')) {
			rt.logStage('verify_hops', 'failed');
			return execReverseRollback(rt, 'IPV6_SERVER_BYPASS_FAILED', 'bypass6');
		}
		rt.logStage('verify_hops', 'ok');

		rt.logStage('save_candidate', 'intent');
		if (rt.plan.kvChanged) rt.savedMutated = true;
		rt.logStage('save_candidate', 'ok');
		rt.logStage('readback_candidate', 'readback');

		if (rt.fs.fault === 'load_fail') {
			rt.logStage('load_candidate', 'failed');
			if (rt.plan.runner === 'failover') {
				return execReverseRollback(rt, 'LOAD_PROOF_UNAVAILABLE', 'load');
			}
			return execDirectProtected(rt, 'LOAD_PROOF_UNAVAILABLE', 'load', 'unavailable');
		}
		return null;
	}

	function runFirewallStages(rt) {
		var i;
		if (rt.plan.requiresProtectedGuard) {
			rt.logStage('guard', 'intent');
			rt.guardIpv4Active = true;
			if (rt.plan.entry6Enabled) rt.guardIpv6Active = true;
			rt.logStage('guard', 'ok');
		}

		var commitList = rt.plan.tablesToCommit.slice();
		if (commitList.length < 2 && (rt.fs.fault === 'table2' || rt.fs.fault === 'mid_write' || rt.fs.fault === 'rollback_ok' || rt.fs.fault === 'rollback_fail')) {
			if (!hasItem(commitList, 'nat4')) commitList.unshift('nat4');
			if (!hasItem(commitList, 'mangle4')) commitList.push('mangle4');
		}
		if (rt.fs.fault === 'family2' && !hasItem(commitList, 'nat6') && rt.plan.entry6Enabled) {
			if (!hasItem(commitList, 'nat4')) commitList.unshift('nat4');
			commitList.push('nat6');
		}

		var fam2Hit = false;
		var midHit = false;
		for (i = 0; i < commitList.length; i++) {
			var tId = commitList[i];
			var tMeta = FIREWALL_TABLE_META[tId] || {id: tId, family: 'ipv4', table: tId, guardChain: GUARD_CHAINS.ipv4};
			var cp = {
				id: tId, family: tMeta.family, table: tMeta.table, guardChain: tMeta.guardChain,
				intent: true, done: false, readback: false, compensation: 'not_required'
			};
			rt.tableCheckpoints.push(cp);
			rt.logStage('table_' + tId, 'intent');
			rt.journal.push({kind: 'table', id: tId, firstCommit: i === 0, cp: cp});

			var tFault = false;
			if (rt.fs.fault === 'table2' && i === 1) tFault = true;
			if (rt.fs.fault === 'table_fail' && ((rt.fs.tableName && rt.fs.tableName === tId) || (rt.fs.tableIndex > 0 && rt.fs.tableIndex === i + 1))) tFault = true;
			if (rt.fs.fault === 'family2' && tMeta.family === 'ipv6' && !fam2Hit) {
				fam2Hit = true;
				tFault = true;
			}
			if (tFault) {
				cp.done = false;
				cp.readback = false;
				rt.logStage('table_' + tId, 'failed');
				return execReverseRollback(rt, 'TABLE_COMMIT_FAILED', 'table.' + tId);
			}

			cp.done = true;
			cp.readback = true;
			rt.committedTables.push(tId);
			rt.logStage('table_' + tId, 'ok');
			rt.logStage('table_' + tId, 'readback');

			if (!midHit && (rt.fs.fault === 'mid_write' || rt.fs.fault === 'rollback_ok' || rt.fs.fault === 'rollback_fail')) {
				midHit = true;
				rt.logStage('mid_apply', 'failed');
				return execReverseRollback(rt, 'PARTIAL_COMMIT_ABORT', 'table.' + tId);
			}
		}
		return null;
	}

	/* Fix #8: Two-phase live absence check across ALL outbounds, helpers, and exceptions BEFORE deleting ANY disk file;
	 * clear oldFilesPreserved=false accurately when clean reclaim succeeds! */
	function runReclaimAndVerify(rt) {
		var i;
		rt.logStage('switch_routes', 'intent');
		rt.journal.push({kind: 'routes', id: 'routes_and_listeners'});
		rt.logStage('switch_routes', 'ok');
		rt.logStage('switch_routes', 'readback');

		rt.logStage('verify_routes', 'intent');
		if (rt.noQuery) {
			rt.logStage('verify_routes', 'unverified');
			return execReverseRollback(rt, 'NO_LIVE_QUERY_CAPABILITY', 'liveTags');
		}
		if (rt.fs.fault === 'helper_exit') {
			rt.logStage('verify_routes', 'unverified');
			return execReverseRollback(rt, 'HELPER_EXITED', 'helpers');
		}
		rt.logStage('verify_routes', 'readback');

		rt.logStage('verify_listeners', 'intent');
		if (rt.fs.fault === 'listen_verify_fail') {
			rt.logStage('verify_listeners', 'unverified');
			return execReverseRollback(rt, 'LISTENER_VERIFY_FAILED', 'inbound');
		}
		rt.logStage('verify_listeners', 'readback');

		rt.logStage('retire_old', 'intent');
		var rmOuts = rt.plan.toReclaim.filter(function(x) { return x.kind === 'outbound' && x.remainingRefs === 0; });
		var rmHelpers = rt.plan.toReclaim.filter(function(x) { return x.kind === 'helper' && x.remainingRefs === 0; });
		var rmExcs = rt.plan.toReclaim.filter(function(x) { return x.kind === 'exception' && x.remainingRefs === 0; });

		/* Phase 8A: Prove live disappearance across ALL outbounds, helpers & exceptions BEFORE any disk cleanup! */
		var staleHit = false;
		for (i = 0; i < rmOuts.length; i++) {
			var rmItem = rmOuts[i];
			var isStuck = false;
			if (rt.fs.fault === 'stale_label') {
				if (rt.fs.staleTag) isStuck = (rt.fs.staleTag === rmItem.tag);
				else if (!staleHit) isStuck = true;
			}
			if (isStuck) {
				staleHit = true;
				rt.oldFilesPreserved = true;
				rt.unreclaimedObjects.push({
					tag: rmItem.tag, id: rmItem.id, kind: 'outbound',
					reason: 'OLD_TAG_STILL_PRESENT', diskPreserved: true, remainingRefs: rmItem.remainingRefs
				});
			}
		}
		if (rt.unreclaimedObjects.length > 0) {
			rt.logStage('retire_outbound', 'unverified');
			return execReverseRollback(rt, 'OLD_LABEL_STILL_PRESENT', 'retire');
		}

		for (i = 0; i < rmHelpers.length; i++) {
			var rmH = rmHelpers[i];
			if (rt.fs.fault === 'stale_helper' && (!rt.fs.staleTag || rt.fs.staleTag === rmH.uid || rt.fs.staleTag === rmH.id)) {
				rt.oldFilesPreserved = true;
				rt.unreclaimedObjects.push({
					tag: rmH.id, id: rmH.id, uid: rmH.uid, kind: 'helper',
					reason: 'OLD_HELPER_STILL_RUNNING', diskPreserved: true, remainingRefs: rmH.remainingRefs
				});
			}
		}
		if (rt.unreclaimedObjects.length > 0) {
			rt.logStage('retire_helper', 'unverified');
			return execReverseRollback(rt, 'OLD_HELPER_STILL_RUNNING', 'retire.helpers');
		}

		for (i = 0; i < rmExcs.length; i++) {
			var rmE = rmExcs[i];
			if (rt.fs.fault === 'stale_exception' && (!rt.fs.staleTag || rt.fs.staleTag === rmE.id)) {
				rt.oldFilesPreserved = true;
				rt.unreclaimedObjects.push({
					tag: rmE.id, id: rmE.id, kind: 'exception', family: rmE.family,
					reason: 'OLD_EXCEPTION_STILL_PRESENT', diskPreserved: true, remainingRefs: rmE.remainingRefs
				});
			}
		}
		if (rt.unreclaimedObjects.length > 0) {
			rt.logStage('retire_exception', 'unverified');
			return execReverseRollback(rt, 'OLD_EXCEPTION_STILL_PRESENT', 'retire.exceptions');
		}

		/* Phase 8B: ALL live removals verified absent -> safe to clean disk, marks, helper state & bypass entries! */
		for (i = 0; i < rmOuts.length; i++) rt.cleanedDisk.push(rmOuts[i].tag);
		for (i = 0; i < rmHelpers.length; i++) rt.cleanedHelpers.push(rmHelpers[i].uid || rmHelpers[i].id);
		for (i = 0; i < rmExcs.length; i++) rt.cleanedExceptions.push(rmExcs[i].id);
		if (rmOuts.length + rmHelpers.length + rmExcs.length > 0) {
			rt.oldFilesPreserved = false;
		}
		rt.logStage('retire_old', 'ok');
		rt.logStage('retire_old', 'readback');

		if (rt.fs.fault === 'verify_fail') {
			rt.logStage('verify_loaded', 'unverified');
			if (rt.plan.runner === 'failover') {
				return execReverseRollback(rt, 'LOAD_VERIFY_FAILED', 'load');
			}
			return execDirectProtected(rt, 'LOAD_VERIFY_FAILED', 'load', 'unavailable');
		}

		if (rt.plan.requiresProtectedGuard) {
			rt.logStage('release_guard', 'intent');
			rt.guardIpv4Active = false;
			rt.guardIpv6Active = false;
			rt.logStage('release_guard', 'ok');
		}

		var finalSaved = rt.candidateSaved;
		var finalRun = (rt.plan.reloadMode === 'no_op' && rt.oldLoaded === finalSaved) ? rt.oldRun : (rt.oldRun + 1);
		var txnGuardFinal = rt.plan.requiresProtectedGuard ? 'restored' : 'unchanged';
		rt.logStage('verify_loaded', 'ok');

		var loadedTxnRec = buildTxnReceipt({
			requestId: rt.rid,
			state: 'loaded',
			savedRevision: finalSaved,
			loadedRevision: finalSaved,
			bootId: rt.bootId,
			wanEpoch: rt.wanEpoch,
			runEpoch: finalRun,
			components: {config: 'verified', runtime: 'verified', tables: 'verified', outbounds: 'verified', fronts: 'verified', exceptions: 'verified'},
			txnGuardState: txnGuardFinal,
			rollbackStatus: 'not_required',
			nextAction: 'none',
			failure: null
		});

		return finalizeLifecycleResult(rt, loadedTxnRec, {
			causeCode: null,
			causePath: null,
			releaseGuard: true,
			guardState124: txnGuardFinal,
			reverseOrder: [],
			restoredTables: [],
			addedBypassRemaining: 0,
			rollbackVerified: true,
			readbackVerified: true,
			evidenceLevel: 'loaded',
			normalizedOutput: deepClone(rt.plan.normalizedDesired)
		});
	}

	function evaluateExecLifecycle(planOrInput, execOpts) {
		var eo = isObj(execOpts) ? execOpts : {};
		var secrets = collectSecrets(planOrInput, eo);
		var plan = ensurePlan(planOrInput, eo);
		var rid = isId(eo.requestId) ? eo.requestId : 'U_SHUNT_1';

		if (!plan.ok) {
			return redactTree({
				ok: false,
				requestId: rid,
				state: 'failed',
				code: plan.code || 'INVALID_INPUT',
				path: plan.path || 'plan',
				stages: [{stage: 'verify_plan', outcome: 'failed'}],
				receipt: null,
				txnReceipt: null
			}, secrets);
		}

		/* Fix #7: Re-enforce failover grant & verified candidate chain gate at lifecycle execution too! */
		if (plan.runner === 'failover' && plan.failoverAuthorized !== true) {
			var reAuth = resolveFailoverAuth(eo, plan, eo);
			if (!reAuth.ok) {
				return redactTree({
					ok: false,
					requestId: rid,
					state: 'failed',
					code: reAuth.code,
					path: reAuth.path,
					stages: [{stage: 'verify_failover_auth', outcome: 'failed'}],
					receipt: null,
					txnReceipt: null
				}, secrets);
			}
		}

		var oldSaved = isUint(plan.savedRevision) ? plan.savedRevision : 12;
		var rt = {
			plan: plan,
			eo: eo,
			secrets: secrets,
			rid: rid,
			fs: normalizeFaultSpec(eo),
			stages: [],
			logStage: function(stage, outcome) { this.stages.push({stage: stage, outcome: outcome}); },
			oldSaved: oldSaved,
			oldLoaded: plan.loadedRevision === null ? null : (isUint(plan.loadedRevision) ? plan.loadedRevision : 12),
			oldRun: isUint(plan.epoch && plan.epoch.runEpoch) ? plan.epoch.runEpoch : 7,
			bootId: String((plan.epoch && plan.epoch.bootId) || 'B1'),
			wanEpoch: isUint(plan.epoch && plan.epoch.wanEpoch) ? plan.epoch.wanEpoch : 4,
			candidateSaved: plan.kvChanged ? (oldSaved + 1) : oldSaved,
			savedMutated: false,
			noQuery: !plan.capabilities.liveListQueryable || normalizeFaultSpec(eo).fault === 'no_query',
			guardIpv4Active: false,
			guardIpv6Active: false,
			addedOutbounds: [],
			addedHelpers: [],
			addedBypasses: [],
			committedTables: [],
			tableCheckpoints: [],
			unreclaimedObjects: [],
			cleanedDisk: [],
			cleanedHelpers: [],
			cleanedExceptions: [],
			oldFilesPreserved: true,
			journal: []
		};

		var r1 = runPrepareStages(rt);
		if (r1) return r1;

		var r2 = runFirewallStages(rt);
		if (r2) return r2;

		return runReclaimAndVerify(rt);
	}

	/* =====================================================================
	 * Pillar 4: Shared Receipt Presenter (#82 / #88 / #83 / #91 / #92)
	 * ===================================================================== */
	function validateTxnReceiptStrict(r) {
		if (!isObj(r)) return false;
		if (DefaultTxn && typeof DefaultTxn.validateReceipt === 'function') {
			return DefaultTxn.validateReceipt(r, null);
		}
		if (!isId(r.requestId) || !hasItem(RECEIPT_STATES, r.state)) return false;
		if (!isUint(r.savedRevision)) return false;
		if (r.loadedRevision !== null && !isUint(r.loadedRevision)) return false;
		if (typeof r.bootId !== 'string' || !isUint(r.wanEpoch) || !isUint(r.runEpoch)) return false;
		if (!isObj(r.components) || Object.keys(r.components).length < 1) return false;
		var ck = Object.keys(r.components);
		for (var i = 0; i < ck.length; i++) {
			if (!hasItem(COMPONENT_STATES, r.components[ck[i]])) return false;
		}
		if (!hasItem(TXN_GUARD_STATES, r.guardState)) return false;
		if (!hasItem(ROLLBACK_STATES, r.rollback)) return false;
		if (!hasItem(NEXT_ACTIONS, r.nextAction)) return false;
		return true;
	}

	function normalizeReceipt(rawReceiptOrEnvelope, execContext, opts) {
		var ctx = isObj(execContext) ? execContext : {};
		var secrets = collectSecrets({raw: rawReceiptOrEnvelope, ctx: ctx}, opts);
		var raw = rawReceiptOrEnvelope;
		if (isObj(raw) && own(raw, 'v') && own(raw, 'kind') && own(raw, 'data')) {
			if (raw.kind === 'error') {
				return redactTree({
					ok: false,
					kind: 'fault',
					taskId: (raw.data && raw.data.requestId) || null,
					requestId: (raw.data && raw.data.requestId) || null,
					code: (raw.data && raw.data.code) || 'INVALID_RESPONSE',
					path: (raw.data && raw.data.path) || 'response',
					writes: (raw.data && raw.data.writes !== undefined) ? raw.data.writes : 0,
					targetRevision: null,
					loadedRevision: null,
					loadedVerified: false,
					tables: [],
					frontIdentities: [],
					unreclaimedObjects: [],
					guardState: 'unknown',
					releaseGuard: false,
					rollback: {status: 'not_attempted', verified: false, reverseOrder: [], restoredTables: [], addedBypassRemaining: 0},
					evidenceLevel: 'unknown',
					nextAction: (raw.data && raw.data.retry) || 'preview',
					manualRepair: {required: false, action: null, steps: []}
				}, secrets);
			}
			raw = raw.data;
		}

		if (!validateTxnReceiptStrict(raw)) {
			return redactTree({
				ok: false,
				kind: 'invalid_receipt',
				taskId: (isObj(raw) && typeof raw.requestId === 'string') ? raw.requestId : null,
				requestId: (isObj(raw) && typeof raw.requestId === 'string') ? raw.requestId : null,
				state: 'unknown',
				targetRevision: null,
				savedRevision: null,
				loadedRevision: null,
				loadedVerified: false,
				tables: [],
				frontIdentities: [],
				unreclaimedObjects: [],
				guardState: 'unknown',
				txnGuardState: 'unknown',
				releaseGuard: false,
				rollback: {status: 'unavailable', verified: false, reverseOrder: [], restoredTables: [], addedBypassRemaining: 0},
				evidenceLevel: 'unknown',
				nextAction: 'reconcile',
				manualRepair: {required: true, action: 'reconcile_and_repair', reason: 'INVALID_RECEIPT', steps: ['按原任务号重新查单', '人工核对运行态与防火墙保护链']}
			}, secrets);
		}

		var tablesOut = Array.isArray(ctx.tables) ? deepClone(ctx.tables) : [];
		var frontsOut = Array.isArray(ctx.frontIdentities) ? sortStr(ctx.frontIdentities) : [];
		var unreclaimedOut = Array.isArray(ctx.unreclaimedObjects) ? deepClone(ctx.unreclaimedObjects) : [];

		/* Fix #4 & Round 2: Hardened loadedVerified gate — EVERY table entry must prove done===true && readback===true,
		 * ctx.guards ipv4/ipv6 active blocks loadedVerified, and guardStateOverride uses strict allowlist! */
		var comps = raw.components || {};
		var compKeys = Object.keys(comps);
		var compsAllLoadedOk = compKeys.length > 0;
		var hasAnyVerifiedComp = false;
		for (var ci = 0; ci < compKeys.length; ci++) {
			if (!hasItem(LOADED_COMPONENT_STATES, comps[compKeys[ci]])) compsAllLoadedOk = false;
			if (comps[compKeys[ci]] === 'verified') hasAnyVerifiedComp = true;
		}
		var tablesAllVerified = true;
		for (var ti = 0; ti < tablesOut.length; ti++) {
			var tb = tablesOut[ti];
			if (!isObj(tb) || tb.done !== true || tb.readback !== true) {
				tablesAllVerified = false;
				break;
			}
		}
		var ctxGuardActive = Boolean(
			isObj(ctx.guards) && (
				(isObj(ctx.guards.ipv4) && ctx.guards.ipv4.active === true) ||
				(isObj(ctx.guards.ipv6) && ctx.guards.ipv6.active === true)
			)
		);
		var hasGuardOverride = ctx.guardStateOverride !== undefined && ctx.guardStateOverride !== null && ctx.guardStateOverride !== '';
		var guardOverrideAllowsLoaded = !hasGuardOverride || ctx.guardStateOverride === 'unchanged' || ctx.guardStateOverride === 'restored';
		var readbackOk = ctx.readbackVerified !== false && ctx.readbackVerified !== null &&
			(ctx.readbackVerified === true || hasAnyVerifiedComp);
		var guardAllowsLoaded = (raw.guardState === 'unchanged' || raw.guardState === 'restored') &&
			guardOverrideAllowsLoaded &&
			!ctxGuardActive;
		var detail = isObj(ctx.rollbackDetail) ? ctx.rollbackDetail : {};
		var rollbackConsistent = (!own(detail, 'status') || detail.status === raw.rollback) &&
			(!own(detail, 'verified') || detail.verified === true) &&
			(!own(detail, 'addedBypassRemaining') || detail.addedBypassRemaining === 0);
		var rollbackAllowsLoaded = rollbackConsistent && raw.rollback !== 'failed' && raw.rollback !== 'unavailable';

		var loadedVerified = Boolean(
			raw.state === 'loaded' &&
			raw.loadedRevision !== null &&
			raw.loadedRevision === raw.savedRevision &&
			compsAllLoadedOk &&
			tablesAllVerified &&
			guardAllowsLoaded &&
			rollbackAllowsLoaded &&
			unreclaimedOut.length === 0 &&
			readbackOk
		);

		var guardState124;
		if (typeof ctx.guardStateOverride === 'string' && ctx.guardStateOverride) {
			guardState124 = ctx.guardStateOverride;
		} else if (ctxGuardActive || raw.guardState === 'active') {
			guardState124 = 'protected';
		} else {
			guardState124 = raw.guardState;
		}

		var effState = raw.state;
		var rollbackComponentsOk = compKeys.length > 0;
		for (var ri = 0; ri < compKeys.length; ri++) {
			var component = comps[compKeys[ri]];
			if (component !== 'restored' && !hasItem(LOADED_COMPONENT_STATES, component)) rollbackComponentsOk = false;
		}
		/* Preserve a reported old version separately from permission to release a guard. */
		var oldVersionKnown = rollbackConsistent && rollbackComponentsOk && raw.loadedRevision !== null &&
			(raw.rollback === 'restored' || raw.rollback === 'verified') && guardAllowsLoaded;
		if ((raw.state === 'loaded' && !loadedVerified) ||
			(raw.state === 'old_running' && (!oldVersionKnown || ctx.readbackVerified === false))) {
			effState = (ctxGuardActive || guardState124 === 'protected' || guardState124 === 'active') ? 'protected' : 'unknown';
		}
		var effLoadedRev = (effState === 'unknown' || effState === 'protected') ? null : raw.loadedRevision;
		var effNextAction = (effState === 'unknown' || effState === 'protected') ? 'reconcile' : raw.nextAction;

		var evidenceLevel;
		if (!readbackOk || effState === 'unknown' || effState === 'protected') {
			evidenceLevel = 'unknown';
		} else if (typeof ctx.evidenceLevel === 'string' && hasItem(EVIDENCE_LEVELS, ctx.evidenceLevel)) {
			evidenceLevel = (ctx.evidenceLevel === 'loaded' && effLoadedRev === null) ? 'unknown' : ctx.evidenceLevel;
		} else if (loadedVerified || (effState === 'old_running' && effLoadedRev !== null && raw.rollback === 'restored')) {
			evidenceLevel = 'loaded';
		} else if (effState === 'saved_only' || effState === 'saved' || effState === 'accepted') {
			evidenceLevel = 'predicted';
		} else {
			evidenceLevel = 'unknown';
		}

		var manualRequired = effState === 'protected' || effState === 'unknown' || ctxGuardActive ||
			(guardState124 !== 'unchanged' && guardState124 !== 'restored');
		var manualRepair = manualRequired
			? {
				required: true,
				action: 'reconcile_and_repair',
				reason: (raw.failure && raw.failure.code) || ctx.causeCode || 'GUARD_PROTECTED',
				retainRecoveryPoint: true,
				steps: [
					'保留已验证恢复点，禁止盲目覆盖或放行冲突写',
					'按原任务号执行 change.query 核对保存版与已加载版',
					'确认 FSS_FC_GUARD / FSS_FC_GUARD6 与运行态一致后再人工修复或受控重启'
				]
			}
			: {required: false, action: null, reason: null, retainRecoveryPoint: false, steps: []};

		var rbDetail = isObj(ctx.rollbackDetail)
			? extendObj({
				status: raw.rollback,
				verified: raw.rollback === 'restored' || raw.rollback === 'verified' || raw.rollback === 'not_required',
				reverseOrder: [],
				restoredTables: [],
				addedBypassRemaining: 0
			}, ctx.rollbackDetail)
			: {
				status: raw.rollback,
				verified: raw.rollback === 'restored' || raw.rollback === 'verified' || raw.rollback === 'not_required',
				reverseOrder: [],
				restoredTables: [],
				addedBypassRemaining: 0
			};

		/* Fix #5 & Round 2: Hardened FSS_FC_GUARD release gate — allowlist guard states & block active ctx.guards! */
		var guardHeldOrUnknown = ctxGuardActive ||
			!guardOverrideAllowsLoaded ||
			(guardState124 !== 'unchanged' && guardState124 !== 'restored') ||
			(raw.guardState !== 'unchanged' && raw.guardState !== 'restored');
		var rollbackReadbackVerified = oldVersionKnown && ctx.readbackVerified === true &&
			rbDetail.verified === true && rbDetail.addedBypassRemaining === 0;
		if (raw.state === 'old_running' && !rollbackReadbackVerified) rbDetail.verified = false;
		var releaseGuardAllowed = !guardHeldOrUnknown &&
			raw.rollback !== 'failed' &&
			raw.rollback !== 'unavailable' &&
			(loadedVerified || (effState === 'old_running' && rollbackReadbackVerified));
		var releaseGuard = releaseGuardAllowed && (ctx.releaseGuard !== false);

		var guardsOut = isObj(ctx.guards) ? deepClone(ctx.guards) : {
			ipv4: {chain: GUARD_CHAINS.ipv4, active: guardState124 === 'protected' || guardState124 === 'active'},
			ipv6: {chain: GUARD_CHAINS.ipv6, active: false}
		};

		var normalized = {
			ok: loadedVerified,
			kind: 'shunt_exec_receipt',
			scope: SCOPE,
			taskId: raw.requestId,
			requestId: raw.requestId,
			state: effState,
			targetRevision: isUint(ctx.targetRevision) ? ctx.targetRevision : raw.savedRevision,
			savedRevision: raw.savedRevision,
			loadedRevision: effLoadedRev,
			loadedVerified: loadedVerified,
			bootId: raw.bootId,
			wanEpoch: raw.wanEpoch,
			runEpoch: raw.runEpoch,
			components: deepClone(raw.components),
			tables: tablesOut,
			frontIdentities: frontsOut,
			unreclaimedObjects: unreclaimedOut,
			guardState: guardState124,
			txnGuardState: raw.guardState,
			guards: guardsOut,
			releaseGuard: releaseGuard,
			rollback: rbDetail,
			evidenceLevel: evidenceLevel,
			nextAction: effNextAction,
			failure: deepClone(raw.failure),
			manualRepair: manualRepair,
			reloadMode: ctx.reloadMode || null,
			reloadScope: ctx.reloadScope || null,
			firewallMode: ctx.firewallMode || null,
			batchFallback: ctx.batchFallback || '',
			optimizationFlags: ctx.optimizationFlags ? deepClone(ctx.optimizationFlags) : null,
			interruption: ctx.interruption ? deepClone(ctx.interruption) : null,
			cleanedDisk: Array.isArray(ctx.cleanedDisk) ? ctx.cleanedDisk.slice() : [],
			cleanedHelpers: Array.isArray(ctx.cleanedHelpers) ? ctx.cleanedHelpers.slice() : [],
			cleanedExceptions: Array.isArray(ctx.cleanedExceptions) ? ctx.cleanedExceptions.slice() : [],
			oldFilesPreserved: ctx.oldFilesPreserved !== false,
			txnReceipt: deepClone(raw),
			manualOnly: true,
			autoRetry: false
		};

		return redactTree(normalized, secrets);
	}

	/* =====================================================================
	 * #83 / #109 Failover Handoff Contract (Persists ONLY After Full Chain Proof)
	 * ===================================================================== */
	function buildFailoverHandoff(input, opts) {
		var inp = isObj(input) ? input : {};
		var o = isObj(opts) ? opts : {};
		var secrets = collectSecrets(inp, o);

		var grantId = trim(inp.grantId || '');
		if (!grantId || !isId(grantId)) {
			return redactTree({
				ok: false,
				persistAllowed: false,
				code: 'GRANT_REQUIRED',
				path: 'grantId',
				writes: 0,
				changes: [],
				previewRequest: null
			}, secrets);
		}

		var candidate = isObj(inp.candidate) ? inp.candidate : {};
		var candUid = trim(candidate.uid || candidate.identity || '');
		var candLoc = trim(candidate.locator !== undefined && candidate.locator !== null ? String(candidate.locator) : '');
		var verifiedDigest = trim(inp.verifiedPathDigest || '');
		var chainVerified = inp.candidateChainVerified === true &&
			verifiedDigest.length >= 16 &&
			Boolean(candUid) &&
			Boolean(candLoc) &&
			candidate.chainOk !== false &&
			candidate.frontOk !== false &&
			candidate.cycle !== true;

		if (!chainVerified) {
			return redactTree({
				ok: false,
				persistAllowed: false,
				code: 'CANDIDATE_CHAIN_UNVERIFIED',
				path: 'candidate',
				writes: 0,
				reason: 'primary and backup may only be persisted after full candidate chain verification',
				changes: [],
				previewRequest: null
			}, secrets);
		}

		var curSysLoc = trim(String(inp.currentSystemLocator !== undefined ? inp.currentSystemLocator : (inp.system !== undefined ? inp.system : '')));
		var curSysUid = trim(String(inp.currentSystemUid || inp.currentSystemIdentity || ''));
		var curBakLoc = trim(String(inp.currentBackupLocator !== undefined ? inp.currentBackupLocator : (inp.backup !== undefined ? inp.backup : '')));
		var curBakUid = trim(String(inp.currentBackupUid || inp.currentBackupIdentity || ''));

		var nextBakLoc = inp.nextBackupLocator !== undefined && inp.nextBackupLocator !== null
			? trim(String(inp.nextBackupLocator))
			: (candLoc === curBakLoc ? curSysLoc : curBakLoc);
		var nextBakUid = inp.nextBackupUid !== undefined && inp.nextBackupUid !== null
			? trim(String(inp.nextBackupUid))
			: (candLoc === curBakLoc ? curSysUid : curBakUid);

		var followOwners = Array.isArray(inp.followOwners) ? sortStr(inp.followOwners) : [];
		var fixedRoles = Array.isArray(inp.fixedRoles) ? sortStr(inp.fixedRoles) : [];
		var schema = inp.schema === 1 ? 1 : 2;

		var changes = [
			{field: 'shunt.runner', before: String(inp.previousRunner || 'hot'), after: 'failover'},
			{field: 'fss_node_current', before: curSysLoc, after: candLoc},
			{field: 'fss_node_failover_backup', before: curBakLoc, after: nextBakLoc},
			{field: 'fss_node_current_identity', before: curSysUid, after: candUid},
			{field: 'fss_node_failover_identity', before: curBakUid, after: nextBakUid},
			{field: 'ssconf_basic_node', before: curSysLoc, after: candLoc},
			{field: 'ss_failover_s4_3', before: curBakLoc, after: nextBakLoc}
		];
		if (schema === 1 && nextBakUid && nextBakUid !== curBakUid) {
			changes.push({field:'fss_failover_node_identity', before:curBakUid, after:nextBakUid});
		}

		var epoch = isObj(inp.epoch) ? deepClone(inp.epoch) : {
			bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		};
		var baseRev = isUint(inp.baseRevision) ? inp.baseRevision : epoch.savedRevision;

		var wirePreviewReq = {
			v: 1,
			method: 'change.preview',
			kind: 'request',
			data: {
				baseRevision: baseRev,
				epoch: epoch,
				op: 'apply',
				scope: [SCOPE],
				changes: changes,
				inputHandle: null,
				grantId: grantId
			}
		};

		/* Fix #2: Always redact everything inside wirePreviewReq (changes, epoch, secrets);
		 * ONLY preserve validated non-secret grantId when caller explicitly sets forWire:true! */
		var safeWireReq = redactTree(wirePreviewReq, secrets);
		var preserveWireGrant = o.forWire === true && isId(grantId) && redactText(grantId) === grantId;
		if (preserveWireGrant) {
			safeWireReq.data.grantId = grantId;
		}

		var out = {
			ok: true,
			scope: SCOPE,
			runner: 'failover',
			schema: schema,
			persistAllowed: true,
			candidateChainVerified: true,
			verifiedPathDigest: verifiedDigest,
			chosenLocator: candLoc,
			chosenUid: candUid,
			newBackupLocator: nextBakLoc,
			newBackupUid: nextBakUid,
			authorizedFollowOwners: followOwners,
			untouchedFixedRoles: fixedRoles,
			failoverKeys: FAILOVER_WRITE_KEYS.slice(),
			grantDigest: sha256Hex(grantId),
			changes: changes,
			previewRequest: safeWireReq,
			writes: 0
		};

		var safeOut = redactTree(out, secrets);
		if (preserveWireGrant) {
			safeOut.previewRequest.data.grantId = grantId;
		}
		return safeOut;
	}

	/* =====================================================================
	 * #91 Read-Only Path Diagnostics & Cold/Hot/Failover Output Comparison
	 * ===================================================================== */
	function buildDiagnosticProjection(planOrReceipt, opts) {
		var secrets = collectSecrets(planOrReceipt, opts);
		var src = isObj(planOrReceipt) ? planOrReceipt : {};
		var isRec = src.kind === 'shunt_exec_receipt' || (own(src, 'requestId') && own(src, 'txnReceipt'));
		var isLifecycle = isObj(src.receipt) && src.receipt.kind === 'shunt_exec_receipt';
		var rec = isLifecycle ? src.receipt : (isRec ? src : null);
		var plan = (!rec && src.scope === SCOPE && own(src, 'planDigest')) ? src : null;

		if (!rec && !plan) {
			return redactTree({
				ok: false,
				readOnly: true,
				writes: 0,
				evidenceLevel: 'unknown',
				code: 'INPUT_UNRECOGNIZED',
				frontIdentities: [],
				unreclaimedObjects: [],
				tables: [],
				guardState: 'unknown'
			}, secrets);
		}

		if (rec) {
			return redactTree({
				ok: true,
				readOnly: true,
				writes: 0,
				sourceKind: 'receipt',
				taskId: rec.requestId,
				requestId: rec.requestId,
				state: rec.state,
				evidenceLevel: rec.evidenceLevel,
				loadedVerified: rec.loadedVerified,
				targetRevision: rec.targetRevision,
				loadedRevision: rec.loadedRevision,
				reloadMode: rec.reloadMode,
				reloadScope: rec.reloadScope,
				firewallMode: rec.firewallMode,
				guardState: rec.guardState,
				guards: deepClone(rec.guards),
				frontIdentities: deepClone(rec.frontIdentities),
				unreclaimedObjects: deepClone(rec.unreclaimedObjects),
				tables: deepClone(rec.tables),
				rollback: deepClone(rec.rollback),
				manualRepair: deepClone(rec.manualRepair),
				normalizedRuntime: isLifecycle ? deepClone(src.normalizedOutput) : null,
				interruption: deepClone(rec.interruption)
			}, secrets);
		}

		return redactTree({
			ok: plan.ok,
			readOnly: true,
			writes: 0,
			sourceKind: 'plan',
			evidenceLevel: 'predicted',
			loadedVerified: false,
			targetRevision: plan.targetRevision,
			loadedRevision: plan.loadedRevision,
			reloadMode: plan.reloadMode,
			reloadScope: plan.reloadScope,
			firewallMode: plan.firewallMode,
			guardState: plan.requiresProtectedGuard ? 'protected_required' : 'unchanged',
			guards: {
				ipv4: {chain: GUARD_CHAINS.ipv4, active: false},
				ipv6: {chain: GUARD_CHAINS.ipv6, active: false}
			},
			frontIdentities: deepClone(plan.frontIdentities),
			reusedFronts: plan.reused.filter(function(x) { return x.kind === 'outbound' && x.shared; }),
			unreclaimedObjects: deepClone(plan.toReclaim),
			restartReasons: deepClone(plan.protectedRestartReasons),
			tables: deepClone(plan.tableCheckpoints),
			fpReuseReport: deepClone(plan.fpReuseReport),
			optimizationFlags: deepClone(plan.optimizationFlags),
			normalizedRuntime: deepClone(plan.normalizedDesired),
			interruption: deepClone(plan.interruption)
		}, secrets);
	}

	function normalizeRuntimeProjection(runtimeOrScope, opts) {
		var secrets = collectSecrets(runtimeOrScope, opts);
		var s = isObj(runtimeOrScope) ? runtimeOrScope : {};
		if (isObj(s.scopeState)) s = s.scopeState;
		var r = isObj(s.runtime) ? s.runtime : s;
		var oi = r.outbounds || {};
		var om = {};
		var i;
		if (Array.isArray(oi)) {
			for (i = 0; i < oi.length; i++) {
				if (isObj(oi[i]) && oi[i].tag) om[String(oi[i].tag)] = oi[i];
			}
		} else if (isObj(oi)) {
			om = oi;
		}
		var excs = [];
		if (Array.isArray(r.exceptions)) {
			for (i = 0; i < r.exceptions.length; i++) {
				excs.push(isObj(r.exceptions[i]) ? String(r.exceptions[i].id || '') : String(r.exceptions[i]));
			}
		} else if (isObj(r.exceptions)) {
			excs = Object.keys(r.exceptions);
		}
		var helpers = [];
		if (isObj(r.helpers)) {
			var hks = Object.keys(r.helpers).sort();
			for (i = 0; i < hks.length; i++) {
				if (isObj(r.helpers[hks[i]]) && r.helpers[hks[i]].running !== false) helpers.push(hks[i]);
			}
		} else if (Array.isArray(r.activeHelpers)) {
			helpers = r.activeHelpers;
		}
		return redactTree(buildNormalizedStateSummary(
			r.routes4, r.routes6, om, excs, r.tables, r.listeners, helpers
		), secrets);
	}

	function compareNormalizedOutputs(outputsByRunner, opts) {
		var secrets = collectSecrets(outputsByRunner, opts);
		var map = isObj(outputsByRunner) ? outputsByRunner : {};
		var names = Object.keys(map).sort();
		if (names.length < 2) {
			return redactTree({
				ok: false,
				equal: false,
				runners: names,
				orderedDiff: 0,
				dnsDiff: 0,
				aclDiff: 0,
				diffs: [{field: 'runners', reason: 'AT_LEAST_TWO_RUNNERS_REQUIRED'}]
			}, secrets);
		}
		var normalized = {};
		var i;
		for (i = 0; i < names.length; i++) {
			var rawOut = map[names[i]];
			var inner = (isObj(rawOut) && isObj(rawOut.normalizedOutput)) ? rawOut.normalizedOutput
				: ((isObj(rawOut) && isObj(rawOut.normalized)) ? rawOut.normalized : rawOut);
			normalized[names[i]] = normalizeRuntimeProjection(inner, opts);
		}
		var baseName = names[0];
		var baseObj = normalized[baseName];
		var fields = ['routes4', 'routes6', 'outbounds', 'exceptions', 'tables', 'listeners', 'activeHelpers'];
		var diffs = [];
		var orderedDiff = 0;
		var aclDiff = 0;
		var dnsDiff = 0;

		for (i = 1; i < names.length; i++) {
			var curName = names[i];
			var curObj = normalized[curName];
			for (var fi = 0; fi < fields.length; fi++) {
				var f = fields[fi];
				var bJson = canonicalJson(baseObj[f]);
				var cJson = canonicalJson(curObj[f]);
				if (bJson !== cJson) {
					diffs.push({base: baseName, compare: curName, field: f});
					if (f === 'routes4' || f === 'routes6') orderedDiff++;
					if (f === 'tables') {
						if ((baseObj.tables.acl4 || '') !== (curObj.tables.acl4 || '') || (baseObj.tables.acl6 || '') !== (curObj.tables.acl6 || '')) {
							aclDiff++;
						}
					}
					if (f === 'exceptions') dnsDiff++;
				}
			}
		}

		return redactTree({
			ok: diffs.length === 0,
			equal: diffs.length === 0,
			runners: names,
			orderedDiff: orderedDiff,
			dnsDiff: dnsDiff,
			aclDiff: aclDiff,
			digest: sha256Hex(baseObj),
			diffs: diffs
		}, secrets);
	}

	return {
		SCOPE: SCOPE,
		RELOAD_MODES: RELOAD_MODES.slice(),
		RELOAD_SCOPES: RELOAD_SCOPES.slice(),
		RUNNERS: RUNNERS.slice(),
		FIREWALL_TABLES: FIREWALL_TABLES.slice(),
		FIREWALL_TABLE_META: deepClone(FIREWALL_TABLE_META),
		GUARD_CHAINS: deepClone(GUARD_CHAINS),
		OPT_FLAG_KEYS: OPT_FLAG_KEYS.slice(),
		OPT_FLAG_DEFAULTS: deepClone(OPT_FLAG_DEFAULTS),
		FAILOVER_WRITE_KEYS: FAILOVER_WRITE_KEYS.slice(),
		MAX_CHAIN_HOPS: MAX_CHAIN_HOPS,
		MAX_STORED_ROWS: MAX_STORED_ROWS,
		MAX_CONFIGURED_TARGETS: MAX_CONFIGURED_TARGETS,
		EVIDENCE_LEVELS: EVIDENCE_LEVELS.slice(),
		canonicalJson: canonicalJson,
		sha256Hex: sha256Hex,
		redactText: redactText,
		redactTree: redactTree,
		resolveOptimizationFlags: resolveOptimizationFlags,
		buildShuntExecPlan: buildShuntExecPlan,
		buildCommitPreview: buildCommitPreview,
		summarizePreviewForUi: summarizePreviewForUi,
		buildPreviewEnvelope: buildPreviewEnvelope,
		evaluateExecLifecycle: evaluateExecLifecycle,
		normalizeReceipt: normalizeReceipt,
		buildFailoverHandoff: buildFailoverHandoff,
		buildDiagnosticProjection: buildDiagnosticProjection,
		normalizeRuntimeProjection: normalizeRuntimeProjection,
		compareNormalizedOutputs: compareNormalizedOutputs
	};
}));
