/* Fancyss Horizon 4.0 Share Links, Local YAML/TXT Import & ssLinks Login (Issue #99).
 *
 * Pure ES5 UMD module (window.Fss4Imports / module.exports):
 * - Three mutually switchable sources inside #imports (#fss4-page-import-login):
 *   1) uri     : Share links (10 protocol families, single-pass RFC 3986 percent-decode, zero double-decoding)
 *   2) file    : Local YAML/TXT picker & drag-and-drop unified pipeline, strict 4 MiB boundary, generation+SHA-256 guard
 *   3) sslinks : Ephemeral in-memory credentials, pre-login scope confirmation, account/generation isolation,
 *                real #98 Fss4Subscribe independent profile handoff & split login/sync retry
 * - Shares port normalization (incl. HY2 port ranges), XHTTP downlink inspection, TLS/cert policy, and
 *   Lite/Full capability gating with real #96 Fss4NodeEditor and real #106 Fss4Refs.
 * - Strict DOM safety: createElement/textContent/addEventListener only (zero innerHTML, zero inline handlers,
 *   zero localStorage/sessionStorage, zero legacy DBus writes, full recursive secret redaction).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-node-editor.js'),
			tryReq('./fss4-subscribe.js'),
			tryReq('./fss4-refs.js'),
			tryReq('./fss4-drafts.js'),
			tryReq('./fss4-txn.js')
		);
	} else {
		root.Fss4Imports = factory(
			root,
			root.Fss4NodeEditor || null,
			root.Fss4Subscribe || null,
			root.Fss4Refs || null,
			root.Fss4Drafts || null,
			root.Fss4Txn || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, NodeEditor, Subscribe, Refs, Drafts, Txn) {
	'use strict';

	var ROUTE = 'imports';
	var MAX_FILE_BYTES = 4194304; /* 4 MiB = 4 * 1024 * 1024 */
	var ALLOWED_FILE_EXTS = ['yaml', 'yml', 'txt', 'conf'];
	var SOURCE_TABS = ['uri', 'file', 'sslinks'];
	var URI_SCHEMES = [
		'ss', 'ssr', 'vmess', 'vless', 'trojan',
		'hy2', 'hysteria2', 'tuic', 'naive+https', 'naive+quic', 'anytls',
		'wg', 'wireguard', 'masque'
	];
	var ITEM_CLASSIFICATIONS = ['added', 'duplicate', 'skipped', 'incompatible', 'needs_fix', 'failed'];
	var NAV_ALLOWED_KEYS = ['field', 'focus', 'anchor', 'q', 'limitation', 'return', 'notice', 'editor', 'source'];

	/* Authoritative 3.6.10 9-item parity catalog for Issue #99 (#imports). */
	var LEGACY_CONTROLS_9 = [
		{id: 'submgr_uri_input', kind: 'control', source: 'uri', label: 'URI链接导入'},
		{id: 'submgr_yaml_file', kind: 'control', source: 'file', label: '本地YAML文件'},
		{id: 'sslinks_login_email', kind: 'control', source: 'sslinks', label: 'ssLinks账号'},
		{id: 'sslinks_login_password', kind: 'control', source: 'sslinks', label: 'ssLinks密码', sensitive: true},
		{id: 'sslinks_sync_profile', kind: 'action', source: 'sslinks', label: 'ssLinks同步订阅'},
		{id: 'submit_subscription_uri_from_manager', kind: 'action', source: 'uri', label: '批量链接导入'},
		{id: 'submit_subscription_yaml_from_manager', kind: 'action', source: 'file', label: '拖放导入'},
		{id: 'submit_sslinks_login', aliasId: 'sslinks_login_submit', kind: 'action', source: 'sslinks', label: '登录与自动订阅'},
		{id: 'show_sslinks_login_form', kind: 'action', source: 'sslinks', label: '切换账号'}
	];

	var PROTOCOLS = {
		'0': {type: 0, name: 'Shadowsocks (SS)', shortName: 'SS', fullOnly: false},
		'1': {type: 1, name: 'ShadowsocksR (SSR)', shortName: 'SSR', fullOnly: false},
		'3': {type: 3, name: 'VMess', shortName: 'VMess', fullOnly: false},
		'4': {type: 4, name: 'VLESS', shortName: 'VLESS', fullOnly: false},
		'5': {type: 5, name: 'Trojan', shortName: 'Trojan', fullOnly: false},
		'6': {type: 6, name: 'NaïveProxy', shortName: 'Naïve', fullOnly: true},
		'7': {type: 7, name: 'TUIC', shortName: 'TUIC', fullOnly: true},
		'8': {type: 8, name: 'Hysteria2 (HY2)', shortName: 'HY2', fullOnly: false},
		'9': {type: 9, name: 'AnyTLS', shortName: 'AnyTLS', fullOnly: true},
		'10': {type: 10, name: 'L3 隧道 (WireGuard / MASQUE)', shortName: 'L3隧道', fullOnly: false}
	};

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ssconf_basic_.*_json_\d+$|^ss_basic_.*_pass$|^sslinks_login_password$|^sslinks_login_result$|ss_subscribe_profile_payload|password|passwd|passphrase|secret|token|cookie|authorization|auth_data|uuid|publickey|private[_-]?key|privateKey|privkey|shortid|psk|pre[_-]?shared[_-]?key|preSharedKey|fmpass|fm_pass|finalmask|api[_-]?key|apiKey|subscribe[_-]?url|sub[_-]?url|sub_bak_url|naive_user|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|rss_protocol_param|trojan_uuid|xray_uuid|v2ray_uuid|v2ray_json|xray_json|tuic_json|input[_-]?handle|grant[_-]?id|credential|rawUri|raw_uri|rawLine|raw_line|rawContent|raw_content|rawYaml|raw_yaml|rawText|raw_text|rawUrl|raw_url|(^|[_.-])(pass|auth|private|rss|link|links|url|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var SAFE_DISPLAY_KEYS = [
		'urlMasked', 'maskedUrls', 'urlDigest', 'hasUrl', 'source', 'sourceTab', 'sourceKey',
		'sourceFormat', 'credentialDigest', 'connectionDigest', 'inputDigest', 'contentDigest',
		'accountKey', 'emailDisplay', 'emailMasked', 'returnHash', 'targetHash',
		'loggedRawContent', 'hasEphemeralPassword', 'passwordPersisted', 'passwordCleared', 'passwordRequired',
		'ss_basic_online_links_proxy', 'ss_subprof_ids'
	];
	var AUTH_HEADER_RE = /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token|Digest)\s+[^\s"',;]+/gi;
	var BEARER_BARE_RE = /\b(Bearer|Basic|Token)\s+[^\s,;"'<>}]+/gi;
	var SHARE_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|naive\+https|naive\+quic|tuic|hysteria2|hy2|anytls|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var CRED_HTTP_RE = /\b(https?:\/\/)([^@\s/]+)@/gi;
	var HTTP_URI_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
	var MASKED_HTTP_URI_RE = /^https?:\/\/[^/\s:?#@]+(?::\d+)?\/\[redacted\]$/i;
	var QUERY_SECRET_RE = /([?&](?:token|access_token|auth|key|api[_-]?key|apiKey|private[_-]?key|privateKey|privkey|secretkey|secret_key|pass|password|passwd|secret|sig|signature|uuid|pwd|sub|obfs-password|fmpass|fm_pass|pbk|sid|psk|pre[_-]?shared[_-]?key|preSharedKey)=)([^&#\s"'<>]+)/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|hy2_pass|hy2_obfs_pass|naive_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|secret|secretKey|secret_key|privkey|fmpass|fm_pass|token|auth_data|uuid|xray_uuid|v2ray_uuid|trojan_uuid|authorization|auth|cookie|publicKey|publickey|shortId|shortid|private[_-]?key|privateKey|api[_-]?key|apiKey|pbk|sid|psk|pre[_-]?shared[_-]?key|preSharedKey|pwd|pw|subscribe_url|sub_bak_url|rawUrl|raw_url)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,&;\s}"']+)/gi;
	var UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;
	var sslinksReqSeq = 0;

	/* ---------------- Pure ES5 Helpers ---------------- */

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function trimStr(v) { return nstr(v).replace(/^\s+|\s+$/g, ''); }
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }

	function deepClone(v) {
		if (Array.isArray(v)) {
			var a = [];
			for (var i = 0; i < v.length; i++) a.push(deepClone(v[i]));
			return a;
		}
		if (isObj(v)) {
			var o = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) o[ks[j]] = deepClone(v[ks[j]]);
			return o;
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

	function toBool(v, fallback) {
		if (typeof v === 'boolean') return v;
		if (typeof v === 'number') return v !== 0;
		if (typeof v === 'string') {
			var s = trimStr(v).toLowerCase();
			if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
			if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
		}
		return fallback === undefined ? false : Boolean(fallback);
	}

	function filterNavParams(params) {
		var out = {};
		if (!isObj(params)) return out;
		for (var i = 0; i < NAV_ALLOWED_KEYS.length; i++) {
			var k = NAV_ALLOWED_KEYS[i];
			if (own(params, k) && params[k] !== null && params[k] !== undefined && String(params[k]) !== '') {
				out[k] = String(params[k]);
			}
		}
		return out;
	}

	/* ---------------- Pure ES5 UTF-8 & SHA-256 ---------------- */

	function utf8ToBytes(str) {
		var s = nstr(str);
		var bytes = [];
		for (var i = 0; i < s.length; i++) {
			var cp = s.charCodeAt(i);
			if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.length) {
				var lo = s.charCodeAt(i + 1);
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
		var out = '';
		var i = 0;
		while (i < bytes.length) {
			var b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if ((b0 & 0xE0) === 0xC0 && i < bytes.length && (bytes[i] & 0xC0) === 0x80) {
				var b1 = bytes[i++];
				var cp2 = ((b0 & 0x1F) << 6) | (b1 & 0x3F);
				out += String.fromCharCode(cp2);
			} else if ((b0 & 0xF0) === 0xE0 && i + 1 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80) {
				var c1 = bytes[i++], c2 = bytes[i++];
				var cp3 = ((b0 & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
				out += String.fromCharCode(cp3);
			} else if ((b0 & 0xF8) === 0xF0 && i + 2 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80 && (bytes[i + 2] & 0xC0) === 0x80) {
				var d1 = bytes[i++], d2 = bytes[i++], d3 = bytes[i++];
				var cp4 = ((b0 & 0x07) << 18) | ((d1 & 0x3F) << 12) | ((d2 & 0x3F) << 6) | (d3 & 0x3F);
				cp4 -= 0x10000;
				out += String.fromCharCode(0xD800 + (cp4 >> 10), 0xDC00 + (cp4 & 0x3FF));
			} else {
				out += String.fromCharCode(b0);
			}
		}
		return out;
	}

	function utf8ByteLength(str) {
		return utf8ToBytes(str).length;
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
		var offset, i;

		for (offset = 0; offset < msg.length; offset += 64) {
			for (i = 0; i < 16; i++) {
				var p = offset + i * 4;
				w[i] = ((msg[p] << 24) | (msg[p + 1] << 16) | (msg[p + 2] << 8) | msg[p + 3]) >>> 0;
			}
			for (i = 16; i < 64; i++) {
				var s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
				var s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
				w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
			}
			var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
			for (i = 0; i < 64; i++) {
				var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
				var ch = ((e & f) ^ ((~e) & g)) >>> 0;
				var t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
				var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
				var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				var t2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var hs = [h0, h1, h2, h3, h4, h5, h6, h7];
		var hex = '';
		for (i = 0; i < 8; i++) {
			var s = hs[i].toString(16);
			while (s.length < 8) s = '0' + s;
			hex += s;
		}
		return hex;
	}

	function shortDigest(v) {
		var s = typeof v === 'string' ? v : JSON.stringify(v);
		return sha256Hex(s).slice(0, 16);
	}

	/* ---------------- Single-Pass URI Percent-Decode & Base64 ---------------- */

	function hexNibble(ch) {
		var c = ch.charCodeAt(0);
		if (c >= 48 && c <= 57) return c - 48;
		if (c >= 65 && c <= 70) return c - 55;
		if (c >= 97 && c <= 102) return c - 87;
		return -1;
	}

	/* Exact parity with ss_node_subscribe.sh::sub_uri_percent_decode & test_uri_credentials_decode.py:
	 * - Decodes valid %XX sequences ONCE.
	 * - Preserves literal '+' as '+' (never space).
	 * - Preserves malformed escapes like %zz or trailing %2 verbatim.
	 * - NEVER double-decodes (%253D -> %3D, NOT '=').
	 */
	function uriPercentDecodeOnce(raw) {
		var s = nstr(raw);
		if (!s || s.indexOf('%') === -1) return s;
		var bytes = [];
		var i = 0;
		while (i < s.length) {
			var ch = s.charAt(i);
			if (ch === '%' && i + 2 < s.length) {
				var hi = hexNibble(s.charAt(i + 1));
				var lo = hexNibble(s.charAt(i + 2));
				if (hi >= 0 && lo >= 0) {
					bytes.push((hi << 4) | lo);
					i += 3;
					continue;
				}
			}
			var sub = utf8ToBytes(ch);
			for (var j = 0; j < sub.length; j++) bytes.push(sub[j]);
			i += 1;
		}
		return bytesToUtf8(bytes);
	}

	function decodeBase64Utf8Once(raw) {
		if (typeof raw !== 'string') return null;
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned || (cleaned.length % 4) === 1 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return null;
		var std = cleaned.replace(/-/g, '+').replace(/_/g, '/');
		while ((std.length % 4) !== 0) std += '=';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(std, 'base64').toString('utf8'); } catch (e1) { return null; }
		}
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var bytes = [], buf = 0, bits = 0, i;
		for (i = 0; i < std.length; i++) {
			var c = std.charAt(i);
			if (c === '=') break;
			var idx = chars.indexOf(c);
			if (idx < 0) return null;
			buf = (buf << 6) | idx;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		return bytesToUtf8(bytes);
	}

	function encodeBase64Utf8(str) {
		var s = nstr(str);
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			return Buffer.from(s, 'utf8').toString('base64');
		}
		var bytes = utf8ToBytes(s);
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var out = '', i;
		for (i = 0; i < bytes.length; i += 3) {
			var b0 = bytes[i];
			var has1 = i + 1 < bytes.length;
			var has2 = i + 2 < bytes.length;
			var b1 = has1 ? bytes[i + 1] : 0;
			var b2 = has2 ? bytes[i + 2] : 0;
			var trip = (b0 << 16) | (b1 << 8) | b2;
			out += chars.charAt((trip >> 18) & 63);
			out += chars.charAt((trip >> 12) & 63);
			out += has1 ? chars.charAt((trip >> 6) & 63) : '=';
			out += has2 ? chars.charAt(trip & 63) : '=';
		}
		return out;
	}

	function parseJsonOrBase64(raw) {
		if (Array.isArray(raw) || isObj(raw)) return deepClone(raw);
		if (typeof raw !== 'string') return null;
		var t = trimStr(raw);
		if (!t) return null;
		if (t.charAt(0) === '{' || t.charAt(0) === '[') {
			try { return JSON.parse(t); } catch (e1) {}
		}
		var dec = decodeBase64Utf8Once(t);
		if (dec) {
			var dt = trimStr(dec);
			if (dt.charAt(0) === '{' || dt.charAt(0) === '[') {
				try { return JSON.parse(dt); } catch (e2) {}
			}
		}
		return null;
	}

	/* ---------------- Secret Redaction & Display Masks ---------------- */

	function maskUrlForDisplay(rawUrl, secrets) {
		var s = trimStr(rawUrl);
		if (!s) return '（无链接）';
		var m = /^(https?):\/\/(?:[^@\s/]+@)?([^/\s:?#]+)(?::(\d+))?/i.exec(s);
		if (!m) return '[redacted-url]';
		var scheme = m[1].toLowerCase();
		var host = m[2];
		var port = m[3] ? (':' + m[3]) : '';
		if (Array.isArray(secrets)) {
			for (var i = 0; i < secrets.length; i++) {
				var sec = secrets[i];
				if (typeof sec === 'string' && sec.length >= 3 && host.indexOf(sec) !== -1) {
					return scheme + '://[redacted-host]/[redacted]';
				}
			}
		}
		return scheme + '://' + host + port + '/[redacted]';
	}

	function maskEmailForDisplay(rawEmail) {
		var s = trimStr(rawEmail);
		if (!s) return '';
		var at = s.indexOf('@');
		if (at <= 0) return s.length <= 2 ? '**' : (s.slice(0, 2) + '***');
		var local = s.slice(0, at);
		var dom = s.slice(at + 1);
		var head = local.length <= 2 ? local.charAt(0) : local.slice(0, 2);
		return head + '***@' + dom;
	}

	function addSecretToken(list, seen, val) {
		if (typeof val !== 'string') return;
		var s = trimStr(val);
		if (!s || s.length < 3 || own(seen, s)) return;
		seen[s] = true;
		list.push(s);
	}

	function collectSecretsFromText(text, list, seen) {
		if (typeof text !== 'string' || !text) return;
		var lines = text.split(/\r?\n/);
		for (var i = 0; i < lines.length; i++) {
			var ln = trimStr(lines[i]);
			if (!ln) continue;
			var iniSec = /^(?:PrivateKey|PresharedKey|SecretKey)\s*=\s*(.+)$/i.exec(ln);
			if (iniSec && iniSec[1]) {
				addSecretToken(list, seen, trimStr(iniSec[1].replace(/[#;].*$/, '')));
			}
			if (/^[a-z][a-z0-9+.-]*:\/\//i.test(ln)) {
				addSecretToken(list, seen, ln);
				var cm = /^(?:wg|wireguard):\/\//i.test(ln)
					? /:\/\/([^@\s]+)@/.exec(ln)
					: /:\/\/([^@\s/]+)@/.exec(ln);
				if (cm && cm[1]) {
					addSecretToken(list, seen, cm[1]);
					var decAuth = uriPercentDecodeOnce(cm[1]);
					addSecretToken(list, seen, decAuth);
					var cp = cm[1].indexOf(':');
					if (cp !== -1) {
						addSecretToken(list, seen, cm[1].slice(cp + 1));
						addSecretToken(list, seen, uriPercentDecodeOnce(cm[1].slice(cp + 1)));
					}
				}
				var qm = /[?&](?:token|access_token|auth|key|api[_-]?key|apiKey|private[_-]?key|privateKey|privkey|secretkey|secret_key|pass|password|passwd|secret|sig|signature|uuid|pwd|sub|obfs-password|fmpass|fm_pass|pbk|sid|psk|pre[_-]?shared[_-]?key|preSharedKey)=([^&#\s]+)/gi;
				var match;
				while ((match = qm.exec(ln)) !== null) {
					if (match[1]) {
						addSecretToken(list, seen, match[1]);
						addSecretToken(list, seen, uriPercentDecodeOnce(match[1]));
					}
				}
			}
		}
	}

	function collectSecretsFromKv(kv, extraSecrets) {
		var list = [];
		var seen = Object.create(null);
		function walk(obj, depth) {
			if (depth > 5 || !obj) return;
			if (Array.isArray(obj)) {
				for (var i = 0; i < obj.length; i++) walk(obj[i], depth + 1);
				return;
			}
			if (!isObj(obj)) return;
			var ks = Object.keys(obj);
			for (var j = 0; j < ks.length; j++) {
				var k = ks[j], v = obj[k];
				if (typeof v === 'string' && v.length > 0) {
					var isContainer = /^fss_node_\d+$/.test(k) || (k.indexOf('ss_subprof_') === 0 && k !== 'ss_subprof_ids') ||
						k === 'sslinks_login_result' || /_json(?:_\d+)?$/i.test(k);
					if (isContainer) {
						var parsed = parseJsonOrBase64(v);
						if (parsed) walk(parsed, depth + 1);
						else addSecretToken(list, seen, v);
					} else if (k === 'ss_online_links' || k === 'ss_base64_links') {
						collectSecretsFromText(v, list, seen);
						var dec = decodeBase64Utf8Once(v);
						if (dec) collectSecretsFromText(dec, list, seen);
						addSecretToken(list, seen, v);
					} else if (SENSITIVE_KEY_RE.test(k) && !includes(SAFE_DISPLAY_KEYS, k)) {
						addSecretToken(list, seen, v);
						collectSecretsFromText(v, list, seen);
						/* Schema 1 Base64 secret fields: decode once and also collect decoded plaintext */
						if (/^ssconf_basic_(?:password|naive_pass|tuic_json|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json)_\d+$/i.test(k) ||
							/^ss_basic_(?:password|naive_pass|tuic_json|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json)$/i.test(k)) {
							var decS1 = decodeBase64Utf8Once(v);
							if (decS1 && !/[\x00-\x08\x0e-\x1f]/.test(decS1)) {
								addSecretToken(list, seen, decS1);
								var parsedS1 = parseJsonOrBase64(decS1);
								if (parsedS1) walk(parsedS1, depth + 1);
							}
						}
					}
				} else if (isObj(v) || Array.isArray(v)) {
					walk(v, depth + 1);
				}
			}
		}
		if (isObj(kv)) walk(kv, 0);
		if (Array.isArray(extraSecrets)) {
			for (var e = 0; e < extraSecrets.length; e++) {
				addSecretToken(list, seen, extraSecrets[e]);
				collectSecretsFromText(extraSecrets[e], list, seen);
			}
		}
		return list;
	}

	function redactText(text, secrets) {
		var s = nstr(text);
		if (!s) return '';
		/* Scrub known secrets FIRST (longest-first) before regex tokenization can split on spaces/commas! */
		if (Array.isArray(secrets) && secrets.length > 0) {
			var sorted = [];
			for (var i = 0; i < secrets.length; i++) {
				if (typeof secrets[i] === 'string' && secrets[i].length >= 3) sorted.push(secrets[i]);
			}
			sorted.sort(function(a, b) { return b.length - a.length; });
			for (var j = 0; j < sorted.length; j++) {
				if (s.indexOf(sorted[j]) !== -1) s = s.split(sorted[j]).join('[redacted]');
			}
		}
		s = s.replace(AUTH_HEADER_RE, '$1[redacted]');
		s = s.replace(BEARER_BARE_RE, '$1 [redacted]');
		s = s.replace(SHARE_URI_RE, '[redacted-uri]');
		s = s.replace(CRED_HTTP_RE, '$1[redacted]@');
		s = s.replace(QUERY_SECRET_RE, '$1[redacted]');
		s = s.replace(INLINE_SECRET_RE, '$1[redacted]');
		s = s.replace(UUID_RE, '[redacted-uuid]');
		s = s.replace(HTTP_URI_RE, function(uri) {
			if (MASKED_HTTP_URI_RE.test(uri)) return uri;
			return '[redacted-url]';
		});
		return s;
	}

	function redactTree(val, secrets) {
		if (typeof val === 'string') return redactText(val, secrets);
		if (Array.isArray(val)) {
			var arr = [];
			for (var i = 0; i < val.length; i++) arr.push(redactTree(val[i], secrets));
			return arr;
		}
		if (isObj(val)) {
			var out = {};
			var keys = Object.keys(val);
			for (var j = 0; j < keys.length; j++) {
				var k = keys[j];
				if (k.charAt(0) === '_') continue; /* Strip internal private fields like _node / _secret */
				if (k === 'fieldEncodings' && isObj(val[k])) {
					var feOut = {};
					var fks = Object.keys(val[k]);
					for (var fi = 0; fi < fks.length; fi++) {
						var fk = fks[fi];
						var fv = val[k][fk];
						if (isObj(fv)) {
							feOut[fk] = {
								source: redactText(fv.source, secrets),
								encoding: redactText(fv.encoding, secrets),
								decodePasses: Number(fv.decodePasses || 0)
							};
						}
					}
					out[k] = feOut;
				} else if (!includes(SAFE_DISPLAY_KEYS, k) && SENSITIVE_KEY_RE.test(k)) {
					out[k] = '[redacted]';
				} else {
					out[k] = redactTree(val[k], secrets);
				}
			}
			return out;
		}
		return val;
	}

	function sanitizeKv(kv, extraSecrets) {
		var secs = collectSecretsFromKv(kv, extraSecrets);
		return redactTree(isObj(kv) ? kv : {}, secs);
	}

	/* ---------------- Shared #96 & #106 Capability, Port & TLS/XHTTP Helpers ---------------- */

	function getProtocolCapability(typeVal, edition, opts) {
		opts = isObj(opts) ? opts : {};
		var ed = edition === 'lite' ? 'lite' : 'full';
		if (NodeEditor && typeof NodeEditor.getProtocolCapability === 'function') {
			return NodeEditor.getProtocolCapability(typeVal, ed, opts);
		}
		var tn = Number(typeVal);
		var proto = own(PROTOCOLS, String(tn)) ? PROTOCOLS[String(tn)] : null;
		var fullOnly = Boolean(proto && proto.fullOnly);
		var unsupportedInLite = fullOnly && ed === 'lite';
		var obfs = nstr(opts.ss_obfs || opts.ssObfs || '0');
		var ssOk = obfs === '' || obfs === '0' || obfs === 'http';
		var canRun = Boolean(proto) && !unsupportedInLite;
		var canShunt = canRun && ((tn === 0 && ssOk) || includes([3, 4, 5, 8, 10], tn));
		var canFront = canRun && ((tn === 0 && ssOk) || includes([3, 4, 5, 8], tn));
		return {
			type: proto ? tn : null,
			protocolName: proto ? proto.name : ('未知协议(' + nstr(typeVal) + ')'),
			shortName: proto ? proto.shortName : ('T' + nstr(typeVal)),
			edition: ed,
			fullOnly: fullOnly,
			unsupportedInLite: unsupportedInLite,
			save: canRun,
			run: canRun,
			shunt: canShunt,
			front: canFront,
			udp: canRun && tn !== 6 && tn !== 9,
			share: canRun,
			ssTlsObfs: tn === 0 && obfs === 'tls',
			ssHttpObfs: tn === 0 && obfs === 'http',
			limitation: unsupportedInLite
				? (proto.name + ' 为 Full 专属协议；当前 Lite 安装包不支持导入运行。')
				: ''
		};
	}

	function normalizePortForProtocol(typeVal, rawPort) {
		var tn = Number(typeVal);
		if (tn === 8) {
			if (NodeEditor && typeof NodeEditor.normalizeHy2PortSpec === 'function') {
				return NodeEditor.normalizeHy2PortSpec(rawPort);
			}
			var s8 = trimStr(rawPort);
			if (!s8) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: 'Hysteria2 端口不能为空'};
			var parts = s8.split(/[,/]/);
			var out = [], first = null, hop = false;
			for (var i = 0; i < parts.length; i++) {
				var it = trimStr(parts[i]);
				if (!it) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口分组包含空项'};
				var b = it.split(/[-:]/);
				if (b.length > 2) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口区间格式无效'};
				var n0 = parseInt(trimStr(b[0]), 10);
				if (!/^[0-9]+$/.test(trimStr(b[0])) || n0 < 1 || n0 > 65535) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口超出 1-65535'};
				if (b.length === 2) {
					var n1 = parseInt(trimStr(b[1]), 10);
					if (!/^[0-9]+$/.test(trimStr(b[1])) || n1 < 1 || n1 > 65535 || n1 < n0) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口区间无效'};
					hop = true;
					out.push(String(n0) + '-' + String(n1));
				} else {
					out.push(String(n0));
				}
				if (first === null) first = n0;
			}
			if (parts.length > 1) hop = true;
			return {ok: true, normalized: out.join(','), firstPort: first, isHopping: hop, code: null, reason: null};
		}
		if (NodeEditor && typeof NodeEditor.validateSinglePort === 'function') {
			var vp = NodeEditor.validateSinglePort(rawPort);
			return {ok: vp.ok, normalized: vp.ok ? String(vp.port) : '', firstPort: vp.port, isHopping: false, code: vp.ok ? null : 'INVALID_PORT', reason: vp.reason};
		}
		var s = trimStr(rawPort);
		if (!s || !/^[0-9]+$/.test(s)) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_PORT', reason: '端口必须为 1-65535 的正整数'};
		var n = parseInt(s, 10);
		if (isNaN(n) || n < 1 || n > 65535) return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_PORT', reason: '端口超出 1-65535'};
		return {ok: true, normalized: String(n), firstPort: n, isHopping: false, code: null, reason: null};
	}

	function evaluateCertificateAndXhttpPolicy(node) {
		var t = Number(node.type);
		var warnings = [];
		var errors = [];
		var xhttpChannels = null;

		if (t === 4 && trimStr(node.xray_network || '').toLowerCase() === 'xhttp') {
			if (NodeEditor && typeof NodeEditor.inspectXhttpChannels === 'function') {
				xhttpChannels = NodeEditor.inspectXhttpChannels(node);
				if (xhttpChannels) {
					if (Array.isArray(xhttpChannels.errors)) errors = errors.concat(xhttpChannels.errors);
					if (Array.isArray(xhttpChannels.warnings)) warnings = warnings.concat(xhttpChannels.warnings);
				}
			}
		}
		/* General certificate & Reality policy matching #96 (applies to ALL VLESS networks including xhttp!) */
		if (t === 4 && String(node.xray_use_json || '') !== '1') {
			var sec = trimStr(node.xray_network_security || 'none').toLowerCase();
			if (sec === 'tls' && String(node.xray_network_security_ai || '') === '1' && !trimStr(node.xray_pcs || '')) {
				var hasAiWarn = false;
				for (var wi = 0; wi < warnings.length; wi++) {
					if (warnings[wi] && warnings[wi].code === 'ALLOW_INSECURE_NO_PCS') { hasAiWarn = true; break; }
				}
				if (!hasAiWarn) {
					warnings.push({code: 'ALLOW_INSECURE_NO_PCS', message: 'VLESS TLS 开启 allowInsecure 且未填 pinnedPeerCertSha256'});
				}
			}
			if (sec === 'reality' && !trimStr(node.xray_publickey || '')) {
				var hasPbkErr = false;
				for (var ei = 0; ei < errors.length; ei++) {
					if (errors[ei] && errors[ei].code === 'REALITY_PUBLICKEY_REQUIRED') { hasPbkErr = true; break; }
				}
				if (!hasPbkErr) {
					errors.push({code: 'REALITY_PUBLICKEY_REQUIRED', message: 'VLESS Reality 缺少 publicKey (pbk)'});
				}
			}
		} else if (t === 5) {
			if (String(node.trojan_ai || '') === '1' && !trimStr(node.trojan_pcs || '')) {
				warnings.push({code: 'ALLOW_INSECURE_NO_PCS', message: 'Trojan 开启 allowInsecure 且未填 pinnedPeerCertSha256'});
			}
		} else if (t === 8) {
			if (String(node.hy2_ai || '') === '1' && !trimStr(node.hy2_pcs || '')) {
				warnings.push({code: 'ALLOW_INSECURE_NO_PCS', message: 'Hysteria2 开启 insecure 且未填 pinSHA256'});
			}
		} else if (t === 3) {
			if (String(node.v2ray_network_security_ai || '') === '1') {
				warnings.push({code: 'ALLOW_INSECURE_ENABLED', message: 'VMess 开启了跳过证书验证 (allowInsecure)'});
			}
		} else if (t === 9) {
			if (String(node.anytls_ai || '') === '1') {
				warnings.push({code: 'ALLOW_INSECURE_ENABLED', message: 'AnyTLS 开启了跳过证书验证 (insecure)'});
			}
		} else if (t === 7) {
			if (NodeEditor && typeof NodeEditor.validateCustomJson === 'function') {
				var vj = NodeEditor.validateCustomJson(7, node.tuic_json || '');
				if (!vj.ok) errors.push({code: vj.code || 'TUIC_INVALID', message: vj.reason || 'TUIC 配置无效'});
			}
		}
		var verifyCert = true;
		if (t === 3) verifyCert = String(node.v2ray_network_security_ai || '') !== '1';
		else if (t === 4) verifyCert = String(node.xray_network_security_ai || '') !== '1';
		else if (t === 5) verifyCert = String(node.trojan_ai || '') !== '1';
		else if (t === 8) verifyCert = String(node.hy2_ai || '') !== '1';
		else if (t === 9) verifyCert = String(node.anytls_ai || '') !== '1';
		return {
			verifyCert: verifyCert,
			xhttpChannels: xhttpChannels,
			errors: errors,
			warnings: warnings
		};
	}

	/* ---------------- URI Component Splitting & 10-Protocol Parsers ---------------- */

	function splitHostPort(rawHostPort, defaultPort) {
		var hp = trimStr(rawHostPort).replace(/\/+$/, '');
		if (!hp) return {host: '', port: ''};
		if (hp.charAt(0) === '[') {
			var closeIdx = hp.indexOf(']');
			if (closeIdx <= 1) return {host: '', port: ''};
			var host6 = hp.slice(1, closeIdx);
			var rest6 = hp.slice(closeIdx + 1);
			if (!rest6) return {host: host6, port: defaultPort || ''};
			if (rest6.charAt(0) !== ':') return {host: '', port: ''};
			return {host: host6, port: rest6.slice(1)};
		}
		var firstColon = hp.indexOf(':');
		if (firstColon === -1) return {host: hp, port: defaultPort || ''};
		var lastColon = hp.lastIndexOf(':');
		if (firstColon !== lastColon) {
			/* Either bare IPv6 OR host with HY2 port range containing ':' like host:20000:20010 */
			var candHost = hp.slice(0, firstColon);
			var candPort = hp.slice(firstColon + 1);
			if (/[^0-9a-fA-F:]/.test(hp)) {
				return {host: candHost, port: candPort};
			}
			return {host: hp, port: defaultPort || ''};
		}
		return {host: hp.slice(0, firstColon), port: hp.slice(firstColon + 1)};
	}

	function parseQuerySinglePass(queryStr) {
		var out = Object.create(null);
		var rawMap = Object.create(null);
		var q = nstr(queryStr);
		if (!q) return {decoded: out, raw: rawMap};
		if (q.charAt(0) === '?') q = q.slice(1);
		var parts = q.split('&');
		for (var i = 0; i < parts.length; i++) {
			var seg = parts[i];
			if (!seg) continue;
			var eq = seg.indexOf('=');
			var rk = eq === -1 ? seg : seg.slice(0, eq);
			var rv = eq === -1 ? '' : seg.slice(eq + 1);
			var k = uriPercentDecodeOnce(rk);
			if (!k) continue;
			var kl = k.toLowerCase();
			rawMap[kl] = rv;
			out[kl] = uriPercentDecodeOnce(rv);
		}
		return {decoded: out, raw: rawMap};
	}

	function queryBool(qmap, keys) {
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i].toLowerCase();
			if (own(qmap, k) && trimStr(qmap[k]) !== '') {
				return toBool(qmap[k], false) ? '1' : '0';
			}
		}
		return '';
	}

	function isValidHostPortLiteral(hp) {
		var s = nstr(hp).replace(/\/+$/, '');
		if (!s) return false;
		var host = '', port = '';
		if (s.charAt(0) === '[') {
			var end = s.indexOf(']');
			if (end <= 1 || s.charAt(end + 1) !== ':') return false;
			host = s.slice(1, end);
			port = s.slice(end + 2);
		} else {
			var c = s.indexOf(':');
			if (c <= 0) return false;
			host = s.slice(0, c);
			port = s.slice(c + 1);
			if (port.indexOf(':') !== -1) return false;
		}
		if (!host || /[ \t\r\n@#\/]/.test(host)) return false;
		if (!/^[0-9]+$/.test(port)) return false;
		var pn = parseInt(port, 10);
		return pn >= 1 && pn <= 65535;
	}

	/* Exact parity with ss_node_subscribe.sh::add_ss_node legacy full-Base64 split algorithm */
	function findLegacySsSplitIndex(decoded) {
		var mp = decoded.indexOf(':');
		if (mp <= 0) return -1;
		var fb = -1, candidate = -1;
		for (var i = mp + 1; i < decoded.length; i++) {
			var ch = decoded.charAt(i);
			if (ch === '@') { fb = i; candidate = i; }
			if (ch === '#' && candidate !== -1) {
				if (isValidHostPortLiteral(decoded.slice(candidate + 1, i))) return candidate;
				candidate = -1;
			}
		}
		return fb;
	}

	function parseSsUri(body) {
		var hashIdx = body.indexOf('#');
		var outerRemark = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)).replace(/^\s+/, '') : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var qParsed = parseQuerySinglePass(queryStr);
		var q = qParsed.decoded;

		var method = '', password = '', server = '', port = '', remarks = outerRemark;
		var fieldEncodings = {};

		var atIdx = authority.lastIndexOf('@');
		if (atIdx !== -1) {
			var rawUserinfo = authority.slice(0, atIdx);
			var hostport = authority.slice(atIdx + 1);
			var pctUserinfo = rawUserinfo.indexOf('%') !== -1 ? uriPercentDecodeOnce(rawUserinfo) : rawUserinfo;
			var colonIdx = pctUserinfo.indexOf(':');
			if (colonIdx !== -1) {
				method = pctUserinfo.slice(0, colonIdx);
				password = pctUserinfo.slice(colonIdx + 1);
				fieldEncodings.method = {source: 'uri.userinfo', encoding: rawUserinfo.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawUserinfo.indexOf('%') !== -1 ? 1 : 0};
				fieldEncodings.password = {source: 'uri.userinfo', encoding: rawUserinfo.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawUserinfo.indexOf('%') !== -1 ? 1 : 0};
			} else {
				var decInfo = decodeBase64Utf8Once(pctUserinfo);
				if (decInfo !== null && decInfo.indexOf(':') !== -1) {
					var c2 = decInfo.indexOf(':');
					method = decInfo.slice(0, c2);
					password = decInfo.slice(c2 + 1);
					fieldEncodings.method = {source: 'uri.userinfo_base64', encoding: 'base64_single_pass', decodePasses: 1};
					fieldEncodings.password = {source: 'uri.userinfo_base64', encoding: 'base64_single_pass_no_pct', decodePasses: 1};
				}
			}
			var hp = splitHostPort(hostport, '');
			server = hp.host;
			port = hp.port;
		} else {
			/* Legacy full-Base64: ss://base64(method:password@host:port[#innerRemark])[#outerRemark] */
			var pctBody = authority.indexOf('%') !== -1 ? uriPercentDecodeOnce(authority) : authority;
			var decFull = decodeBase64Utf8Once(pctBody);
			if (decFull !== null) {
				var splitIdx = findLegacySsSplitIndex(decFull);
				if (splitIdx !== -1) {
					var uinfo = decFull.slice(0, splitIdx);
					var after = decFull.slice(splitIdx + 1);
					var innerHash = after.indexOf('#');
					var hpStr = innerHash !== -1 ? after.slice(0, innerHash) : after;
					var innerRemark = innerHash !== -1 ? after.slice(innerHash + 1) : '';
					if (!remarks && innerRemark) {
						remarks = uriPercentDecodeOnce(innerRemark).replace(/^\s+/, '');
					}
					var c3 = uinfo.indexOf(':');
					if (c3 !== -1) {
						method = uinfo.slice(0, c3);
						password = uinfo.slice(c3 + 1);
					}
					var hp2 = splitHostPort(hpStr, '');
					server = hp2.host;
					port = hp2.port;
					fieldEncodings.method = {source: 'uri.legacy_base64', encoding: 'base64_single_pass', decodePasses: 1};
					fieldEncodings.password = {source: 'uri.legacy_base64', encoding: 'base64_single_pass_no_pct', decodePasses: 1};
				}
			}
		}

		var ssObfs = '0', ssObfsHost = '';
		var pluginRaw = own(q, 'plugin') ? q.plugin : '';
		if (pluginRaw) {
			if (pluginRaw.toLowerCase().indexOf('shadow-tls') !== -1) {
				return {ok: false, classification: 'skipped', code: 'UNSUPPORTED_PLUGIN_SHADOWTLS', reason: 'SS shadow-tls 插件暂不支持，已跳过'};
			}
			var pParts = pluginRaw.split(';');
			var prog = trimStr(pParts[0]).toLowerCase();
			if (prog === 'obfs-local' || prog === 'simple-obfs') {
				for (var pi = 1; pi < pParts.length; pi++) {
					var kv = pParts[pi];
					if (kv.indexOf('obfs=') === 0) ssObfs = trimStr(kv.slice(5)).toLowerCase();
					else if (kv.indexOf('obfs-host=') === 0) ssObfsHost = trimStr(kv.slice(10));
				}
			}
		}

		if (!remarks && server && port) remarks = server + ':' + port;
		return {
			ok: true,
			node: {
				type: 0,
				name: remarks,
				server: server,
				port: port,
				method: method,
				password: password,
				ss_obfs: ssObfs || '0',
				ss_obfs_host: ssObfsHost,
				mode: '2'
			},
			fieldEncodings: fieldEncodings
		};
	}

	function parseSsrUri(body) {
		var dec = decodeBase64Utf8Once(body.replace(/#.*$/, ''));
		if (!dec) return {ok: false, classification: 'failed', code: 'INVALID_SSR_BASE64', reason: 'SSR Base64 解码失败'};
		var mainPart = dec;
		var queryPart = '';
		var qIdx = dec.indexOf('/?');
		if (qIdx !== -1) {
			mainPart = dec.slice(0, qIdx);
			queryPart = dec.slice(qIdx + 2);
		}
		var parts = mainPart.split(':');
		if (parts.length < 6) return {ok: false, classification: 'failed', code: 'INVALID_SSR_FORMAT', reason: 'SSR 字段不足（需 server:port:protocol:method:obfs:password）'};
		var passB64 = parts.slice(5).join(':');
		var password = decodeBase64Utf8Once(passB64);
		if (password === null) return {ok: false, classification: 'failed', code: 'INVALID_SSR_PASSWORD', reason: 'SSR 密码 Base64 解码失败'};
		var q = parseQuerySinglePass(queryPart).raw;
		var remarks = own(q, 'remarks') ? (decodeBase64Utf8Once(q.remarks) || '') : '';
		var obfsParam = own(q, 'obfsparam') ? (decodeBase64Utf8Once(q.obfsparam) || '') : '';
		var protoParam = own(q, 'protoparam') ? (decodeBase64Utf8Once(q.protoparam) || '') : '';
		var server = parts[0];
		var port = parts[1];
		return {
			ok: true,
			node: {
				type: 1,
				name: remarks || (server + ':' + port),
				server: server,
				port: port,
				rss_protocol: parts[2] || 'origin',
				method: parts[3] || 'aes-256-cfb',
				rss_obfs: parts[4] || 'plain',
				password: password,
				rss_obfs_param: obfsParam,
				rss_protocol_param: protoParam,
				mode: '2'
			},
			fieldEncodings: {
				password: {source: 'uri.ssr_base64', encoding: 'base64_single_pass_no_pct', decodePasses: 1}
			}
		};
	}

	function parseVmessUri(body) {
		var trimmed = trimStr(body);
		/* Strip #fragment BEFORE checking '@' so vmess://<base64>#team@home parses as standard Base64 VMess! */
		var hashIdx = trimmed.indexOf('#');
		var beforeHash = hashIdx !== -1 ? trimmed.slice(0, hashIdx) : trimmed;
		var outerRemark = hashIdx !== -1 ? uriPercentDecodeOnce(trimmed.slice(hashIdx + 1)) : '';
		if (beforeHash.indexOf('@') !== -1) {
			return parseVlessOrVmessUri(trimmed, true);
		}
		var dec = decodeBase64Utf8Once(beforeHash);
		if (!dec) return {ok: false, classification: 'failed', code: 'INVALID_VMESS_BASE64', reason: 'VMess Base64 解码失败'};
		var doc = null;
		try { doc = JSON.parse(dec); } catch (e) { doc = null; }
		if (!isObj(doc)) return {ok: false, classification: 'failed', code: 'INVALID_VMESS_JSON', reason: 'VMess JSON 内容无效'};
		var server = trimStr(doc.add || doc.server || '');
		var port = trimStr(doc.port !== undefined ? String(doc.port) : '');
		var uuid = trimStr(doc.id || doc.uuid || '');
		var net = trimStr(doc.net || 'tcp').toLowerCase();
		var tlsVal = trimStr(doc.tls || 'none').toLowerCase() === 'tls' ? 'tls' : 'none';
		var sni = trimStr(doc.sni || doc.host || '');
		var alpnStr = trimStr(doc.alpn || '').toLowerCase();
		var ai = (doc.allowInsecure === true || String(doc.allowInsecure || '') === '1' || doc.insecure === true) ? '1' : '';
		return {
			ok: true,
			node: {
				type: 3,
				name: trimStr(doc.ps || doc.name || '') || outerRemark || (server ? (server + ':' + port) : ''),
				server: server,
				port: port,
				v2ray_uuid: uuid,
				v2ray_alterid: trimStr(doc.aid !== undefined ? String(doc.aid) : '0') || '0',
				v2ray_security: trimStr(doc.scy || doc.security || 'auto') || 'auto',
				v2ray_network: net || 'tcp',
				v2ray_headtype_tcp: net === 'tcp' ? (trimStr(doc.type || 'none') || 'none') : '',
				v2ray_headtype_kcp: net === 'kcp' ? (trimStr(doc.type || 'none') || 'none') : '',
				v2ray_headtype_quic: net === 'quic' ? (trimStr(doc.type || 'none') || 'none') : '',
				v2ray_network_host: trimStr(doc.host || ''),
				v2ray_network_path: trimStr(doc.path || ''),
				v2ray_network_security: tlsVal,
				v2ray_network_security_sni: sni,
				v2ray_network_security_ai: ai,
				v2ray_network_security_alpn_h2: alpnStr.indexOf('h2') !== -1 ? '1' : '',
				v2ray_network_security_alpn_http: alpnStr.indexOf('http/1.1') !== -1 ? '1' : '',
				mode: '2'
			},
			fieldEncodings: {
				v2ray_uuid: {source: 'uri.vmess_json', encoding: 'base64_json_single_pass', decodePasses: 1}
			}
		};
	}

	function parseVlessOrVmessUri(body, isVmess) {
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var uuid = atIdx !== -1 ? uriPercentDecodeOnce(authority.slice(0, atIdx)) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var hp = splitHostPort(hostport, '');
		var q = parseQuerySinglePass(queryStr).decoded;
		var net = trimStr(q.type || 'tcp').toLowerCase();
		if (net === 'splithttp') net = 'xhttp';
		var sec = trimStr(q.security || 'none').toLowerCase();
		var alpnRaw = trimStr(q.alpn || '').toLowerCase();
		var alpnList = alpnRaw ? alpnRaw.split(',').map(function(x) { return trimStr(x); }) : [];
		var ai = queryBool(q, ['allowinsecure', 'insecure', 'skip_cert_verify']);
		var extraStr = own(q, 'extra') ? trimStr(q.extra) : '';
		var extraObj = null;
		var extraInvalid = false;
		if (extraStr) {
			try { extraObj = JSON.parse(extraStr); } catch (e) { extraInvalid = true; }
		}

		if (isVmess) {
			return {
				ok: true,
				node: {
					type: 3,
					name: remarks || hp.host,
					server: hp.host,
					port: hp.port,
					v2ray_uuid: uuid,
					v2ray_alterid: trimStr(q.alterid || '0') || '0',
					v2ray_security: trimStr(q.encryption || 'auto') || 'auto',
					v2ray_network: net || 'tcp',
					v2ray_network_host: trimStr(q.host || ''),
					v2ray_network_path: trimStr(q.path || q.servicename || ''),
					v2ray_network_security: sec === 'tls' ? 'tls' : 'none',
					v2ray_network_security_sni: trimStr(q.sni || ''),
					v2ray_network_security_ai: ai,
					v2ray_network_security_alpn_h2: includes(alpnList, 'h2') ? '1' : '',
					v2ray_network_security_alpn_http: includes(alpnList, 'http/1.1') ? '1' : '',
					mode: '2'
				},
				fieldEncodings: {
					v2ray_uuid: {source: 'uri.userinfo', encoding: 'percent_single_pass', decodePasses: 1}
				}
			};
		}

		var node = {
			type: 4,
			name: remarks || hp.host,
			server: hp.host,
			port: hp.port,
			xray_uuid: uuid,
			xray_encryption: trimStr(q.encryption || 'none') || 'none',
			xray_flow: trimStr(q.flow || ''),
			xray_network: net || 'tcp',
			xray_headtype_tcp: net === 'tcp' ? (trimStr(q.headertype || 'none') || 'none') : '',
			xray_headtype_kcp: net === 'kcp' ? (trimStr(q.headertype || 'none') || 'none') : '',
			xray_headtype_quic: net === 'quic' ? (trimStr(q.headertype || 'none') || 'none') : '',
			xray_grpc_mode: net === 'grpc' ? (trimStr(q.mode || 'gun') || 'gun') : '',
			xray_grpc_authority: net === 'grpc' ? trimStr(q.authority || '') : '',
			xray_xhttp_mode: net === 'xhttp' ? (trimStr(q.mode || 'auto') || 'auto') : '',
			xray_network_host: trimStr(q.host || ''),
			xray_network_path: trimStr(net === 'grpc' ? (q.servicename || q.path || '') : (q.path || '')),
			xray_network_security: sec || 'none',
			xray_network_security_sni: trimStr(q.sni || ''),
			xray_network_security_ai: ai,
			xray_pcs: trimStr(q.pcs || q.pinsha256 || ''),
			xray_vcn: trimStr(q.vcn || ''),
			xray_fingerprint: trimStr(q.fp || ''),
			xray_publickey: trimStr(q.pbk || ''),
			xray_shortid: trimStr(q.sid || ''),
			xray_spiderx: trimStr(q.spx || ''),
			xray_network_security_alpn_h3: includes(alpnList, 'h3') ? '1' : '',
			xray_network_security_alpn_h2: includes(alpnList, 'h2') ? '1' : '',
			xray_network_security_alpn_http: includes(alpnList, 'http/1.1') ? '1' : '',
			xray_xhttp_extra: extraObj ? JSON.stringify(extraObj) : (extraStr || ''),
			mode: '2'
		};
		return {
			ok: true,
			node: node,
			extraInvalid: extraInvalid,
			fieldEncodings: {
				xray_uuid: {source: 'uri.userinfo', encoding: 'percent_single_pass', decodePasses: 1},
				xray_xhttp_extra: extraStr ? {source: 'uri.query.extra', encoding: 'percent_single_pass_json', decodePasses: 1} : undefined
			}
		};
	}

	function parseTrojanUri(body) {
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var rawAuth = atIdx !== -1 ? authority.slice(0, atIdx) : '';
		var password = atIdx !== -1 ? uriPercentDecodeOnce(rawAuth) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var hp = splitHostPort(hostport, '');
		var q = parseQuerySinglePass(queryStr).decoded;
		var sni = trimStr(q.sni || q.peer || '');
		var ai = queryBool(q, ['allowinsecure', 'insecure', 'skip_cert_verify']);
		var tfo = queryBool(q, ['tfo']);
		return {
			ok: true,
			node: {
				type: 5,
				name: remarks || hp.host,
				server: hp.host,
				port: hp.port,
				trojan_uuid: password,
				trojan_sni: sni,
				trojan_ai: ai,
				trojan_pcs: trimStr(q.pcs || ''),
				trojan_vcn: trimStr(q.vcn || ''),
				trojan_tfo: tfo,
				mode: '2'
			},
			fieldEncodings: {
				trojan_uuid: {source: 'uri.userinfo', encoding: rawAuth.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawAuth.indexOf('%') !== -1 ? 1 : 0}
			}
		};
	}

	function parseNaiveUri(scheme, body) {
		var prot = scheme.slice('naive+'.length).toLowerCase();
		if (prot !== 'https' && prot !== 'quic') {
			return {ok: false, classification: 'failed', code: 'UNSUPPORTED_NAIVE_PROT', reason: 'NaïveProxy 仅支持 https 与 quic'};
		}
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var auth = atIdx !== -1 ? authority.slice(0, atIdx) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var user = '', pass = '';
		var colonIdx = auth.indexOf(':');
		if (colonIdx !== -1) {
			user = uriPercentDecodeOnce(auth.slice(0, colonIdx));
			pass = uriPercentDecodeOnce(auth.slice(colonIdx + 1));
		}
		var hp = splitHostPort(hostport, '443');
		return {
			ok: true,
			node: {
				type: 6,
				name: remarks || hp.host,
				naive_prot: prot,
				naive_server: hp.host,
				naive_port: hp.port || '443',
				naive_user: user,
				naive_pass: pass,
				server: hp.host,
				port: hp.port || '443',
				mode: '2'
			},
			fieldEncodings: {
				naive_user: {source: 'uri.userinfo', encoding: 'percent_single_pass', decodePasses: 1},
				naive_pass: {source: 'uri.userinfo', encoding: 'percent_single_pass', decodePasses: 1}
			}
		};
	}

	function parseTuicUri(body) {
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var auth = atIdx !== -1 ? authority.slice(0, atIdx) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var q = parseQuerySinglePass(queryStr).decoded;
		var uuid = '', pass = '';
		var colonIdx = auth.indexOf(':');
		if (colonIdx !== -1) {
			uuid = uriPercentDecodeOnce(auth.slice(0, colonIdx));
			pass = uriPercentDecodeOnce(auth.slice(colonIdx + 1));
		}
		if (!uuid) uuid = trimStr(q.uuid || q.id || '');
		if (!pass) pass = nstr(q.password || q.passwd || q.token || '');
		var hp = splitHostPort(hostport, '443');
		var host = hp.host;
		var port = hp.port || '443';
		var sni = trimStr(q.sni || '');
		var ip = trimStr(q.ip || '');
		var isIp = /^[0-9.]+$/.test(host) || host.indexOf(':') !== -1;
		var relayHost = host;
		if (sni && isIp) {
			ip = host;
			relayHost = sni;
		}
		var serverFull = (relayHost.indexOf(':') !== -1 ? ('[' + relayHost + ']') : relayHost) + ':' + port;
		var relay = {server: serverFull, uuid: uuid, password: pass};
		if (ip) relay.ip = ip;
		if (q.alpn) {
			relay.alpn = q.alpn.split(',').map(function(x) { return trimStr(x); }).filter(function(x) { return !!x; });
		}
		if (q.congestion_control) relay.congestion_control = trimStr(q.congestion_control);
		var ai = queryBool(q, ['allow_insecure', 'allowinsecure', 'insecure', 'skip_cert_verify']);
		if (ai === '1') relay.skip_cert_verify = true;
		return {
			ok: true,
			node: {
				type: 7,
				name: remarks || host,
				server: relayHost,
				port: port,
				tuic_json: JSON.stringify({relay: relay}),
				_tuic_uuid: uuid,
				_tuic_pass: pass,
				mode: '2'
			},
			fieldEncodings: {
				tuic_uuid: {source: 'uri.userinfo_or_query', encoding: 'percent_single_pass', decodePasses: 1},
				tuic_pass: {source: 'uri.userinfo_or_query', encoding: 'percent_single_pass', decodePasses: 1}
			}
		};
	}

	function parseHy2Uri(body) {
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var rawPass = atIdx !== -1 ? authority.slice(0, atIdx) : '';
		var password = atIdx !== -1 ? uriPercentDecodeOnce(rawPass) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var hp = splitHostPort(hostport, '443');
		var q = parseQuerySinglePass(queryStr).decoded;
		var rawPort = trimStr(q.mport || '') || hp.port || '443';
		var obfsRaw = trimStr(q.obfs || '').toLowerCase();
		var obfs = (!obfsRaw || obfsRaw === 'none' || obfsRaw === '0') ? '0' : (obfsRaw === 'salamander' ? '1' : obfsRaw);
		var obfsPass = own(q, 'obfs-password') ? q['obfs-password'] : (own(q, 'obfspassword') ? q.obfspassword : '');
		var ai = queryBool(q, ['insecure', 'allowinsecure', 'skip_cert_verify']);
		var tfo = queryBool(q, ['tfo']);
		var hopRaw = trimStr(q.hopinterval || q['hop-interval'] || q.hop_interval || '');
		return {
			ok: true,
			node: {
				type: 8,
				name: remarks || hp.host,
				hy2_server: hp.host,
				hy2_port: rawPort,
				hy2_pass: password,
				hy2_obfs: obfs,
				hy2_obfs_pass: obfsPass,
				hy2_sni: trimStr(q.sni || ''),
				hy2_ai: ai,
				hy2_tfo: tfo,
				hy2_pcs: trimStr(q.pinsha256 || q.pcs || ''),
				hy2_vcn: trimStr(q.vcn || ''),
				hy2_hop_interval: hopRaw,
				hy2_cg: 'bbr',
				server: hp.host,
				port: rawPort,
				mode: '2'
			},
			fieldEncodings: {
				hy2_pass: {source: 'uri.userinfo', encoding: rawPass.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawPass.indexOf('%') !== -1 ? 1 : 0},
				hy2_obfs_pass: obfsPass ? {source: 'uri.query.obfs-password', encoding: 'percent_single_pass', decodePasses: 1} : undefined
			}
		};
	}

	function parseAnyTlsUri(body) {
		var hashIdx = body.indexOf('#');
		var remarks = hashIdx !== -1 ? uriPercentDecodeOnce(body.slice(hashIdx + 1)) : '';
		var main = hashIdx !== -1 ? body.slice(0, hashIdx) : body;
		var qIdx = main.indexOf('?');
		var queryStr = qIdx !== -1 ? main.slice(qIdx + 1) : '';
		var authority = (qIdx !== -1 ? main.slice(0, qIdx) : main).replace(/\/+$/, '');
		var atIdx = authority.lastIndexOf('@');
		var rawAuth = atIdx !== -1 ? authority.slice(0, atIdx) : '';
		var password = atIdx !== -1 ? uriPercentDecodeOnce(rawAuth) : '';
		var hostport = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
		var hp = splitHostPort(hostport, '443');
		var q = parseQuerySinglePass(queryStr).decoded;
		if (!password) password = nstr(q.password || q.passwd || q.token || '');
		var ai = queryBool(q, ['insecure', 'allowinsecure', 'allow_insecure', 'skip_cert_verify']);
		return {
			ok: true,
			node: {
				type: 9,
				name: remarks || hp.host,
				anytls_server: hp.host,
				anytls_port: hp.port || '443',
				anytls_pass: password,
				anytls_sni: trimStr(q.sni || ''),
				anytls_ai: ai,
				server: hp.host,
				port: hp.port || '443',
				mode: '2'
			},
			fieldEncodings: {
				anytls_pass: {source: 'uri.userinfo', encoding: rawAuth.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawAuth.indexOf('%') !== -1 ? 1 : 0}
			}
		};
	}

	function parseWgUri(body) {
		var s = body;
		var remark = '';
		var hashIdx = s.indexOf('#');
		if (hashIdx !== -1) {
			remark = uriPercentDecodeOnce(s.slice(hashIdx + 1));
			s = s.slice(0, hashIdx);
		}
		var queryStr = '';
		var qIdx = s.indexOf('?');
		if (qIdx !== -1) {
			queryStr = s.slice(qIdx + 1);
			s = s.slice(0, qIdx);
		}
		var rawAuth = '';
		var hostport = s.replace(/\/+$/, '');
		var atIdx = hostport.lastIndexOf('@');
		if (atIdx !== -1) {
			rawAuth = hostport.slice(0, atIdx);
			hostport = hostport.slice(atIdx + 1);
		}
		var hp = splitHostPort(hostport, '51820');
		if (!hp.host) {
			return {ok: false, classification: 'failed', code: 'WG_INVALID_ENDPOINT', reason: 'WireGuard 链接缺少有效的服务器地址'};
		}
		var qp = parseQuerySinglePass(queryStr);
		var q = qp.decoded;
		var secretKey = rawAuth ? uriPercentDecodeOnce(rawAuth) : nstr(q.secretkey || q.privatekey || '');
		var psk = nstr(q.psk || q.presharedkey || '');
		var fmMode = trimStr(q.fm || q.fm_mode || q.fmmode || '0').toLowerCase();
		var fmPass = nstr(q.fmpass || q.fm_pass || '');
		var enc = {};
		if (rawAuth) {
			enc.wg_secret_key = {source: 'uri.userinfo', encoding: rawAuth.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawAuth.indexOf('%') !== -1 ? 1 : 0};
		} else if (secretKey) {
			enc.wg_secret_key = {source: 'uri.query', encoding: 'percent_single_pass', decodePasses: 1};
		}
		if (psk) enc.wg_preshared_key = {source: 'uri.query', encoding: 'percent_single_pass', decodePasses: 1};
		if (fmPass) enc.wg_fm_pass = {source: 'uri.query', encoding: 'percent_single_pass', decodePasses: 1};
		return {
			ok: true,
			node: {
				type: 10,
				name: remark || (hp.host + ':' + (hp.port || '51820')),
				server: hp.host,
				port: hp.port || '51820',
				l3_proto: 'wireguard',
				wg_secret_key: secretKey,
				wg_public_key: trimStr(q.publickey || ''),
				wg_preshared_key: psk,
				wg_local_addr: trimStr(q.address || q.localaddress || ''),
				wg_reserved: trimStr(q.reserved || ''),
				wg_mtu: trimStr(q.mtu || '1280'),
				wg_keepalive: trimStr(q.keepalive || '25'),
				wg_no_kernel_tun: '1',
				wg_fm_mode: fmMode || '0',
				wg_fm_pass: fmPass,
				l3_domain_strategy: trimStr(q.ds || q.domainstrategy || 'ForceIP'),
				l3_remote_dns: trimStr(q.dns || q.remotedns || ''),
				l3_finalmask_json: '',
				mode: '2'
			},
			fieldEncodings: enc
		};
	}

	function parseMasqueUri(body) {
		var s = body;
		var remark = '';
		var hashIdx = s.indexOf('#');
		if (hashIdx !== -1) {
			remark = uriPercentDecodeOnce(s.slice(hashIdx + 1));
			s = s.slice(0, hashIdx);
		}
		var queryStr = '';
		var qIdx = s.indexOf('?');
		if (qIdx !== -1) {
			queryStr = s.slice(qIdx + 1);
			s = s.slice(0, qIdx);
		}
		var rawAuth = '';
		var hostport = s.replace(/\/+$/, '');
		var atIdx = hostport.lastIndexOf('@');
		if (atIdx !== -1) {
			rawAuth = hostport.slice(0, atIdx);
			hostport = hostport.slice(atIdx + 1);
		}
		var hp = splitHostPort(hostport, '443');
		if (!hp.host) {
			return {ok: false, classification: 'failed', code: 'MASQUE_INVALID_ENDPOINT', reason: 'MASQUE 链接缺少有效的服务器地址'};
		}
		var qp = parseQuerySinglePass(queryStr);
		var q = qp.decoded;
		var authLow = trimStr(rawAuth).toLowerCase();
		var isWarp = (trimStr(q.mode || '').toLowerCase() === 'warp' || authLow === 'warp' || Boolean(q.privkey) || Boolean(q.privatekey));
		var alpn = trimStr(q.alpn || 'h3').toLowerCase() === 'h2' ? 'h2' : 'h3';
		var mUser = '';
		var mPass = '';
		var enc = {};
		if (!isWarp) {
			if (rawAuth) {
				var cIdx = rawAuth.indexOf(':');
				if (cIdx !== -1) {
					mUser = uriPercentDecodeOnce(rawAuth.slice(0, cIdx));
					var rawPass = rawAuth.slice(cIdx + 1);
					mPass = uriPercentDecodeOnce(rawPass);
					enc.masque_pass = {source: 'uri.userinfo', encoding: rawPass.indexOf('%') !== -1 ? 'percent_single_pass' : 'uri_plain', decodePasses: rawPass.indexOf('%') !== -1 ? 1 : 0};
				} else {
					mUser = uriPercentDecodeOnce(rawAuth);
				}
			}
			if (q.user) mUser = nstr(q.user);
			if (q.pass) {
				mPass = nstr(q.pass);
				enc.masque_pass = {source: 'uri.query', encoding: 'percent_single_pass', decodePasses: 1};
			}
		}
		var warpPriv = isWarp ? nstr(q.privkey || q.privatekey || '') : '';
		if (warpPriv) enc.masque_warp_privkey = {source: 'uri.query', encoding: 'percent_single_pass', decodePasses: 1};
		var stackRaw = trimStr(q.stack || q.ip_stack || q.ipstack || 'dual').toLowerCase();
		return {
			ok: true,
			node: {
				type: 10,
				name: remark || (hp.host + ':' + (hp.port || '443')),
				server: hp.host,
				port: hp.port || '443',
				l3_proto: 'masque',
				masque_mode: isWarp ? 'warp' : 'standard',
				masque_alpn: alpn,
				masque_sni: trimStr(q.sni || ''),
				masque_fingerprint: trimStr(q.fp || q.fingerprint || 'chrome'),
				masque_pcs: trimStr(q.pcs || ''),
				masque_vcn: trimStr(q.vcn || ''),
				masque_host: trimStr(q.host || ''),
				masque_path: trimStr(q.path || ''),
				masque_user: mUser,
				masque_pass: mPass,
				masque_ip_stack: (stackRaw === 'v4only' || stackRaw === 'v6only') ? stackRaw : 'dual',
				masque_warp_privkey: warpPriv,
				masque_warp_pubkey: isWarp ? trimStr(q.pubkey || q.publickey || '') : '',
				masque_local_addr: isWarp ? trimStr(q.address || '') : '',
				l3_domain_strategy: trimStr(q.ds || q.domainstrategy || 'ForceIP'),
				l3_remote_dns: trimStr(q.dns || q.remotedns || ''),
				l3_finalmask_json: '',
				mode: '2'
			},
			fieldEncodings: enc
		};
	}

	function parseWireGuardConfBlock(rawText, defaultName) {
		var lines = nstr(rawText).replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
		var section = '';
		var iface = {};
		var peers = [];
		var curPeer = null;
		for (var i = 0; i < lines.length; i++) {
			var ln = trimStr(lines[i].replace(/[#;].*$/, ''));
			if (!ln) continue;
			var secM = /^\[([^\]]+)\]$/.exec(ln);
			if (secM) {
				section = trimStr(secM[1]).toLowerCase();
				if (section === 'peer') {
					curPeer = {lineNo: i + 1};
					peers.push(curPeer);
				}
				continue;
			}
			var eq = ln.indexOf('=');
			if (eq <= 0) continue;
			var k = trimStr(ln.slice(0, eq)).toLowerCase();
			var v = trimStr(ln.slice(eq + 1));
			if (section === 'peer' && curPeer) {
				if (k === 'allowedips' && curPeer[k]) curPeer[k] = curPeer[k] + ',' + v;
				else curPeer[k] = v;
			} else {
				if ((k === 'address' || k === 'dns' || k === 'allowedips') && iface[k]) iface[k] = iface[k] + ',' + v;
				else iface[k] = v;
			}
		}
		if (peers.length === 0) {
			peers.push({
				lineNo: 1,
				publickey: iface.publickey || '',
				presharedkey: iface.presharedkey || '',
				endpoint: iface.endpoint || '',
				persistentkeepalive: iface.persistentkeepalive || ''
			});
		}
		var out = [];
		for (var pi = 0; pi < peers.length; pi++) {
			var pr = peers[pi];
			var hp = splitHostPort(pr.endpoint || '', '51820');
			var nmBase = trimStr(defaultName || '').replace(/\.conf$/i, '').replace(/\.txt$/i, '');
			var nm = nmBase ? (peers.length > 1 ? (nmBase + '-' + String(pi + 1)) : nmBase) : (hp.host ? ('WG-' + hp.host) : ('WG-' + String(pi + 1)));
			var secKey = nstr(iface.privatekey || '');
			var psk = nstr(pr.presharedkey || iface.presharedkey || '');
			out.push({
				lineNo: pr.lineNo || 1,
				parsed: {
					ok: true,
					node: {
						type: 10,
						name: nm,
						server: hp.host,
						port: hp.port || '51820',
						l3_proto: 'wireguard',
						wg_secret_key: secKey,
						wg_public_key: trimStr(pr.publickey || ''),
						wg_preshared_key: psk,
						wg_local_addr: trimStr(iface.address || '').replace(/\s+/g, ''),
						wg_reserved: trimStr(pr.reserved || iface.reserved || ''),
						wg_mtu: trimStr(iface.mtu || '1280'),
						wg_keepalive: trimStr(pr.persistentkeepalive || '25'),
						wg_no_kernel_tun: '1',
						wg_fm_mode: '0',
						wg_fm_pass: '',
						l3_domain_strategy: 'ForceIP',
						l3_remote_dns: trimStr(iface.dns || '').replace(/\s+/g, ''),
						l3_finalmask_json: '',
						mode: '2'
					},
					fieldEncodings: {
						wg_secret_key: {source: 'wg.conf', encoding: 'ini_plain', decodePasses: 0},
						wg_preshared_key: psk ? {source: 'wg.conf', encoding: 'ini_plain', decodePasses: 0} : undefined
					}
				}
			});
		}
		return out;
	}

	function parseSingleUriLine(rawLine) {
		var line = trimStr(rawLine);
		if (!line) return null;
		var m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/.exec(line);
		if (!m) {
			return {ok: false, classification: 'failed', code: 'INVALID_URI_SCHEME', reason: '无法识别分享链接协议前缀'};
		}
		var scheme = m[1].toLowerCase();
		var body = m[2];
		if (!body) {
			return {ok: false, classification: 'failed', code: 'EMPTY_URI_BODY', reason: '分享链接内容为空'};
		}
		if (scheme === 'ss') return parseSsUri(body);
		if (scheme === 'ssr') return parseSsrUri(body);
		if (scheme === 'vmess') return parseVmessUri(body);
		if (scheme === 'vless') return parseVlessOrVmessUri(body, false);
		if (scheme === 'trojan') return parseTrojanUri(body);
		if (scheme === 'hy2' || scheme === 'hysteria2') return parseHy2Uri(body);
		if (scheme === 'tuic') return parseTuicUri(body);
		if (scheme === 'naive+https' || scheme === 'naive+quic') return parseNaiveUri(scheme, body);
		if (scheme === 'anytls') return parseAnyTlsUri(body);
		if (scheme === 'wg' || scheme === 'wireguard') return parseWgUri(body);
		if (scheme === 'masque') return parseMasqueUri(body);
		return {ok: false, classification: 'failed', code: 'UNSUPPORTED_SCHEME', reason: '不支持的协议方案：' + scheme};
	}

	/* ---------------- Clash / Mihomo YAML Parser (Pure ES5, Zero Double-Decode) ---------------- */

	function parseYamlScalar(raw) {
		var s = trimStr(raw);
		if (s === '') return '';
		if (s.charAt(0) === '\'') {
			if (s.length < 2 || s.charAt(s.length - 1) !== '\'') {
				throw new Error('YAML_UNCLOSED_SINGLE_QUOTE');
			}
			/* YAML single-quoted literal: only '' -> ', NO backslash or percent decoding! */
			return s.slice(1, -1).replace(/''/g, '\'');
		}
		if (s.charAt(0) === '"') {
			if (s.length < 2 || s.charAt(s.length - 1) !== '"') {
				throw new Error('YAML_UNCLOSED_DOUBLE_QUOTE');
			}
			var inner = s.slice(1, -1);
			var out = '';
			for (var i = 0; i < inner.length; i++) {
				var c = inner.charAt(i);
				if (c === '\\' && i + 1 < inner.length) {
					var nx = inner.charAt(++i);
					if (nx === 'n') out += '\n';
					else if (nx === 'r') out += '\r';
					else if (nx === 't') out += '\t';
					else if (nx === '\\') out += '\\';
					else if (nx === '"') out += '"';
					else out += '\\' + nx;
				} else {
					out += c;
				}
			}
			return out;
		}
		if (s === 'true' || s === 'True' || s === 'TRUE') return true;
		if (s === 'false' || s === 'False' || s === 'FALSE') return false;
		if (s === 'null' || s === '~') return null;
		if (/^-?[0-9]+$/.test(s)) return parseInt(s, 10);
		return s;
	}

	function stripInlineYamlComment(line) {
		var inSq = false, inDq = false;
		for (var i = 0; i < line.length; i++) {
			var c = line.charAt(i);
			if (inSq) {
				if (c === '\'') {
					if (i + 1 < line.length && line.charAt(i + 1) === '\'') { i += 1; continue; }
					inSq = false;
				}
				continue;
			}
			if (inDq) {
				if (c === '\\') { i += 1; continue; }
				if (c === '"') inDq = false;
				continue;
			}
			if (c === '\'') { inSq = true; continue; }
			if (c === '"') { inDq = true; continue; }
			if (c === '#' && (i === 0 || line.charAt(i - 1) === ' ' || line.charAt(i - 1) === '\t')) {
				return line.slice(0, i);
			}
		}
		return line;
	}

	function splitFlowTokens(inner) {
		var parts = [];
		var cur = '';
		var inSq = false, inDq = false, depthBrace = 0, depthBrack = 0;
		for (var i = 0; i < inner.length; i++) {
			var c = inner.charAt(i);
			if (inSq) {
				cur += c;
				if (c === '\'') {
					if (i + 1 < inner.length && inner.charAt(i + 1) === '\'') { cur += inner.charAt(++i); continue; }
					inSq = false;
				}
				continue;
			}
			if (inDq) {
				cur += c;
				if (c === '\\' && i + 1 < inner.length) { cur += inner.charAt(++i); continue; }
				if (c === '"') inDq = false;
				continue;
			}
			if (c === '\'') { inSq = true; cur += c; continue; }
			if (c === '"') { inDq = true; cur += c; continue; }
			if (c === '{') { depthBrace += 1; cur += c; continue; }
			if (c === '}') { depthBrace -= 1; if (depthBrace < 0) throw new Error('YAML_FLOW_UNBALANCED'); cur += c; continue; }
			if (c === '[') { depthBrack += 1; cur += c; continue; }
			if (c === ']') { depthBrack -= 1; if (depthBrack < 0) throw new Error('YAML_FLOW_UNBALANCED'); cur += c; continue; }
			if (c === ',' && depthBrace === 0 && depthBrack === 0) {
				parts.push(cur);
				cur = '';
				continue;
			}
			cur += c;
		}
		if (inSq || inDq || depthBrace !== 0 || depthBrack !== 0) throw new Error('YAML_FLOW_UNBALANCED');
		if (trimStr(cur) !== '') parts.push(cur);
		return parts;
	}

	function findKeyColonOutsideQuotes(str) {
		var inSq = false, inDq = false, depth = 0;
		for (var i = 0; i < str.length; i++) {
			var c = str.charAt(i);
			if (inSq) {
				if (c === '\'') {
					if (i + 1 < str.length && str.charAt(i + 1) === '\'') { i += 1; continue; }
					inSq = false;
				}
				continue;
			}
			if (inDq) {
				if (c === '\\') { i += 1; continue; }
				if (c === '"') inDq = false;
				continue;
			}
			if (c === '\'') { inSq = true; continue; }
			if (c === '"') { inDq = true; continue; }
			if (c === '{' || c === '[') { depth += 1; continue; }
			if (c === '}' || c === ']') { depth -= 1; continue; }
			if (c === ':' && depth === 0) {
				var nx = i + 1 < str.length ? str.charAt(i + 1) : '';
				if (nx === '' || nx === ' ' || nx === '\t') return i;
			}
		}
		return -1;
	}

	function parseYamlValue(raw) {
		var s = trimStr(raw);
		if (!s) return '';
		if (s.charAt(0) === '{') {
			if (s.charAt(s.length - 1) !== '}') throw new Error('YAML_FLOW_UNCLOSED');
			var obj = {};
			var toks = splitFlowTokens(s.slice(1, -1));
			for (var i = 0; i < toks.length; i++) {
				var cIdx = findKeyColonOutsideQuotes(toks[i]);
				if (cIdx <= 0) throw new Error('YAML_FLOW_BAD_PAIR');
				var k = String(parseYamlScalar(toks[i].slice(0, cIdx)));
				var v = parseYamlValue(toks[i].slice(cIdx + 1));
				obj[k] = v;
			}
			return obj;
		}
		if (s.charAt(0) === '[') {
			if (s.charAt(s.length - 1) !== ']') throw new Error('YAML_FLOW_UNCLOSED');
			var arr = [];
			var items = splitFlowTokens(s.slice(1, -1));
			for (var j = 0; j < items.length; j++) arr.push(parseYamlValue(items[j]));
			return arr;
		}
		return parseYamlScalar(s);
	}

	function parseClashYamlProxies(rawText) {
		var lines = nstr(rawText).replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
		var tokens = [];
		for (var i = 0; i < lines.length; i++) {
			var cleaned = stripInlineYamlComment(lines[i]);
			if (!trimStr(cleaned)) continue;
			var indent = 0;
			while (indent < cleaned.length && cleaned.charAt(indent) === ' ') indent += 1;
			if (cleaned.charAt(indent) === '\t') {
				return {ok: false, code: 'MALFORMED_YAML', line: i + 1, reason: 'YAML 不允许使用 Tab 缩进（第 ' + String(i + 1) + ' 行）'};
			}
			tokens.push({lineNo: i + 1, indent: indent, text: cleaned.slice(indent)});
		}
		var proxiesIdx = -1;
		var proxiesIndent = 0;
		for (var t = 0; t < tokens.length; t++) {
			/* Require top-level indent === 0 so proxy-groups[].proxies before proxies: never hijacks parsing! */
			if (tokens[t].indent !== 0) continue;
			var mProx = /^proxies\s*:(.*)$/.exec(tokens[t].text);
			if (mProx) {
				proxiesIdx = t;
				proxiesIndent = tokens[t].indent;
				var inlineRest = trimStr(mProx[1]);
				if (inlineRest) {
					try {
						var parsedInline = parseYamlValue(inlineRest);
						if (Array.isArray(parsedInline)) {
							var outIn = [];
							for (var ii = 0; ii < parsedInline.length; ii++) {
								outIn.push({lineNo: tokens[t].lineNo, proxy: parsedInline[ii]});
							}
							return {ok: true, proxies: outIn};
						}
					} catch (eIn) {
						return {ok: false, code: 'MALFORMED_YAML', line: tokens[t].lineNo, reason: 'YAML proxies 语法无效（第 ' + String(tokens[t].lineNo) + ' 行）'};
					}
				}
				break;
			}
		}
		if (proxiesIdx === -1) {
			return {ok: false, code: 'YAML_MISSING_PROXIES', line: 1, reason: 'YAML 中未找到顶层 proxies 列表'};
		}

		var idx = proxiesIdx + 1;
		var proxies = [];

		function parseBlockMapping(minIndent, seedObj) {
			var obj = seedObj || {};
			while (idx < tokens.length) {
				var tk = tokens[idx];
				if (tk.indent < minIndent) break;
				if (tk.indent === minIndent && (tk.text === '-' || tk.text.indexOf('- ') === 0)) break;
				var cPos = findKeyColonOutsideQuotes(tk.text);
				if (cPos <= 0) throw new Error('YAML_BAD_LINE:' + String(tk.lineNo));
				var key = String(parseYamlScalar(tk.text.slice(0, cPos)));
				var rest = trimStr(tk.text.slice(cPos + 1));
				idx += 1;
				if (rest !== '') {
					obj[key] = parseYamlValue(rest);
				} else if (idx < tokens.length && tokens[idx].indent > tk.indent) {
					var childIndent = tokens[idx].indent;
					if (tokens[idx].text === '-' || tokens[idx].text.indexOf('- ') === 0) {
						obj[key] = parseBlockSequence(childIndent, false);
					} else {
						obj[key] = parseBlockMapping(childIndent, {});
					}
				} else if (idx < tokens.length && tokens[idx].indent === tk.indent && (tokens[idx].text === '-' || tokens[idx].text.indexOf('- ') === 0)) {
					/* Valid YAML same-indent block sequence under mapping key (e.g. alpn:\n  - h2) */
					obj[key] = parseBlockSequence(tokens[idx].indent, false);
				} else {
					obj[key] = '';
				}
			}
			return obj;
		}

		function parseBlockSequence(seqIndent, withLineNo) {
			var arr = [];
			while (idx < tokens.length) {
				var tk = tokens[idx];
				if (tk.indent < seqIndent) break;
				if (tk.indent !== seqIndent || !(tk.text === '-' || tk.text.indexOf('- ') === 0)) break;
				var afterDash = trimStr(tk.text.slice(1));
				var lineNo = tk.lineNo;
				var itemVal;
				idx += 1;
				if (!afterDash) {
					if (idx < tokens.length && tokens[idx].indent > seqIndent) {
						itemVal = parseBlockMapping(tokens[idx].indent, {});
					} else {
						itemVal = null;
					}
				} else if (afterDash.charAt(0) === '{' || afterDash.charAt(0) === '[') {
					itemVal = parseYamlValue(afterDash);
				} else {
					var cPos = findKeyColonOutsideQuotes(afterDash);
					if (cPos > 0) {
						var k = String(parseYamlScalar(afterDash.slice(0, cPos)));
						var r = trimStr(afterDash.slice(cPos + 1));
						var itemObj = {};
						var itemBaseIndent = seqIndent + 2;
						if (r !== '') {
							itemObj[k] = parseYamlValue(r);
						} else if (idx < tokens.length && tokens[idx].indent > itemBaseIndent) {
							if (tokens[idx].text === '-' || tokens[idx].text.indexOf('- ') === 0) {
								itemObj[k] = parseBlockSequence(tokens[idx].indent, false);
							} else {
								itemObj[k] = parseBlockMapping(tokens[idx].indent, {});
							}
						} else if (idx < tokens.length && tokens[idx].indent === itemBaseIndent && (tokens[idx].text === '-' || tokens[idx].text.indexOf('- ') === 0)) {
							itemObj[k] = parseBlockSequence(tokens[idx].indent, false);
						} else {
							itemObj[k] = '';
						}
						if (idx < tokens.length && tokens[idx].indent > seqIndent) {
							itemObj = parseBlockMapping(tokens[idx].indent, itemObj);
						}
						itemVal = itemObj;
					} else {
						itemVal = parseYamlScalar(afterDash);
					}
				}
				arr.push(withLineNo ? {lineNo: lineNo, value: itemVal} : itemVal);
			}
			return arr;
		}

		if (idx < tokens.length && tokens[idx].indent >= proxiesIndent) {
			var listIndent = tokens[idx].indent;
			if (!(tokens[idx].text === '-' || tokens[idx].text.indexOf('- ') === 0)) {
				if (listIndent > proxiesIndent) {
					return {ok: false, code: 'MALFORMED_YAML', line: tokens[idx].lineNo, reason: 'YAML proxies 下必须为序列项（第 ' + String(tokens[idx].lineNo) + ' 行）'};
				}
				return {ok: true, proxies: []};
			}
			try {
				var seq = parseBlockSequence(listIndent, true);
				for (var s = 0; s < seq.length; s++) {
					proxies.push({lineNo: seq[s].lineNo, proxy: seq[s].value});
				}
			} catch (eSeq) {
				var msg = nstr(eSeq && eSeq.message);
				var lm = /:(\d+)$/.exec(msg);
				return {
					ok: false,
					code: 'MALFORMED_YAML',
					line: lm ? parseInt(lm[1], 10) : tokens[proxiesIdx].lineNo,
					reason: 'YAML 格式错误，请检查引号、括号或缩进（已隐藏原始内容）'
				};
			}
		}
		return {ok: true, proxies: proxies};
	}

	function unwrapSeqValues(val) {
		if (!Array.isArray(val)) return val;
		var out = [];
		for (var i = 0; i < val.length; i++) {
			var it = val[i];
			if (isObj(it) && own(it, 'lineNo') && own(it, 'value')) out.push(unwrapSeqValues(it.value));
			else out.push(unwrapSeqValues(it));
		}
		return out;
	}

	function mapClashProxyToNode(rawProxy) {
		if (!isObj(rawProxy)) {
			return {ok: false, classification: 'failed', code: 'INVALID_YAML_PROXY', reason: 'YAML 代理项不是有效对象'};
		}
		var p = rawProxy;
		var ptype = trimStr(p.type || '').toLowerCase();
		var name = trimStr(p.name || '');
		var server = trimStr(p.server || '');
		var portStr = p.port !== undefined && p.port !== null ? trimStr(String(p.port)) : '';
		var ai = (p['skip-cert-verify'] === true || String(p['skip-cert-verify'] || '') === 'true' || p.allowInsecure === true) ? '1' : '';
		var encMeta = function(field) {
			return {source: 'yaml.proxies.' + field, encoding: 'yaml_literal_no_pct', decodePasses: 0};
		};

		if (ptype === 'ss' || ptype === 'shadowsocks') {
			var plugin = trimStr(p.plugin || '').toLowerCase();
			var popts = isObj(p['plugin-opts']) ? p['plugin-opts'] : {};
			var ssObfs = '0', ssObfsHost = '';
			if (plugin === 'shadow-tls') {
				return {ok: false, classification: 'skipped', code: 'UNSUPPORTED_PLUGIN_SHADOWTLS', reason: 'SS shadow-tls 插件暂不支持，已跳过'};
			}
			if (plugin === 'obfs' || plugin === 'obfs-local' || plugin === 'simple-obfs') {
				ssObfs = trimStr(popts.mode || 'http').toLowerCase();
				ssObfsHost = trimStr(popts.host || '');
			}
			return {
				ok: true,
				node: {
					type: 0,
					name: name || (server + ':' + portStr),
					server: server,
					port: portStr,
					method: trimStr(p.cipher || p.method || ''),
					password: nstr(p.password !== undefined ? p.password : ''),
					ss_obfs: ssObfs,
					ss_obfs_host: ssObfsHost,
					mode: '2'
				},
				fieldEncodings: {password: encMeta('password'), method: encMeta('cipher')}
			};
		}
		if (ptype === 'ssr' || ptype === 'shadowsocksr') {
			return {
				ok: true,
				node: {
					type: 1,
					name: name || (server + ':' + portStr),
					server: server,
					port: portStr,
					method: trimStr(p.cipher || p.method || ''),
					password: nstr(p.password !== undefined ? p.password : ''),
					rss_protocol: trimStr(p.protocol || 'origin'),
					rss_protocol_param: nstr(p['protocol-param'] || ''),
					rss_obfs: trimStr(p.obfs || 'plain'),
					rss_obfs_param: trimStr(p['obfs-param'] || ''),
					mode: '2'
				},
				fieldEncodings: {password: encMeta('password')}
			};
		}
		if (ptype === 'vmess') {
			var vnet = trimStr(p.network || 'tcp').toLowerCase();
			var wsOpts = isObj(p['ws-opts']) ? p['ws-opts'] : {};
			var grpcOpts = isObj(p['grpc-opts']) ? p['grpc-opts'] : {};
			var alpnArr = unwrapSeqValues(p.alpn);
			var alpnList = Array.isArray(alpnArr) ? alpnArr.map(function(x) { return trimStr(x).toLowerCase(); }) : [];
			return {
				ok: true,
				node: {
					type: 3,
					name: name || (server + ':' + portStr),
					server: server,
					port: portStr,
					v2ray_uuid: nstr(p.uuid || ''),
					v2ray_alterid: trimStr(p.alterId !== undefined ? String(p.alterId) : '0') || '0',
					v2ray_security: trimStr(p.cipher || 'auto') || 'auto',
					v2ray_network: vnet,
					v2ray_network_host: trimStr((isObj(wsOpts.headers) ? wsOpts.headers.Host : '') || p.servername || ''),
					v2ray_network_path: trimStr(wsOpts.path || grpcOpts['grpc-service-name'] || ''),
					v2ray_network_security: p.tls === true ? 'tls' : 'none',
					v2ray_network_security_sni: trimStr(p.servername || p.sni || ''),
					v2ray_network_security_ai: ai,
					v2ray_network_security_alpn_h2: includes(alpnList, 'h2') ? '1' : '',
					v2ray_network_security_alpn_http: includes(alpnList, 'http/1.1') ? '1' : '',
					mode: '2'
				},
				fieldEncodings: {v2ray_uuid: encMeta('uuid')}
			};
		}
		if (ptype === 'vless') {
			var xnet = trimStr(p.network || 'tcp').toLowerCase();
			if (xnet === 'splithttp') xnet = 'xhttp';
			var xWs = isObj(p['ws-opts']) ? p['ws-opts'] : {};
			var xGrpc = isObj(p['grpc-opts']) ? p['grpc-opts'] : {};
			var xHttp = isObj(p['xhttp-opts']) ? p['xhttp-opts'] : (isObj(p['splithttp-opts']) ? p['splithttp-opts'] : {});
			var xReal = isObj(p['reality-opts']) ? p['reality-opts'] : null;
			var xAlpnArr = unwrapSeqValues(p.alpn);
			var xAlpn = Array.isArray(xAlpnArr) ? xAlpnArr.map(function(x) { return trimStr(x).toLowerCase(); }) : [];
			var xSec = xReal ? 'reality' : (p.tls === true ? 'tls' : 'none');
			var xExtraObj = null;
			if (isObj(xHttp.extra)) xExtraObj = xHttp.extra;
			else if (isObj(xHttp.downloadSettings)) xExtraObj = {downloadSettings: xHttp.downloadSettings};
			else if (isObj(p.downloadSettings)) xExtraObj = {downloadSettings: p.downloadSettings};
			return {
				ok: true,
				node: {
					type: 4,
					name: name || (server + ':' + portStr),
					server: server,
					port: portStr,
					xray_uuid: nstr(p.uuid || ''),
					xray_encryption: trimStr(p.encryption || 'none') || 'none',
					xray_flow: trimStr(p.flow || ''),
					xray_network: xnet,
					xray_xhttp_mode: xnet === 'xhttp' ? (trimStr(xHttp.mode || 'auto') || 'auto') : '',
					xray_network_host: trimStr(xHttp.host || (isObj(xWs.headers) ? xWs.headers.Host : '') || ''),
					xray_network_path: trimStr(xHttp.path || xWs.path || xGrpc['grpc-service-name'] || ''),
					xray_network_security: xSec,
					xray_network_security_sni: trimStr(p.servername || p.sni || ''),
					xray_network_security_ai: ai,
					xray_pcs: trimStr(p.pcs || p.fingerprint_sha256 || p['pinned-peer-cert-sha256'] || ''),
					xray_vcn: trimStr(p.vcn || ''),
					xray_fingerprint: trimStr(p['client-fingerprint'] || ''),
					xray_publickey: xReal ? trimStr(xReal['public-key'] || '') : '',
					xray_shortid: xReal ? trimStr(xReal['short-id'] || '') : '',
					xray_network_security_alpn_h3: includes(xAlpn, 'h3') ? '1' : '',
					xray_network_security_alpn_h2: includes(xAlpn, 'h2') ? '1' : '',
					xray_network_security_alpn_http: includes(xAlpn, 'http/1.1') ? '1' : '',
					xray_xhttp_extra: xExtraObj ? JSON.stringify(xExtraObj) : '',
					mode: '2'
				},
				fieldEncodings: {
					xray_uuid: encMeta('uuid'),
					xray_xhttp_extra: xExtraObj ? encMeta('xhttp-opts.extra') : undefined
				}
			};
		}
		if (ptype === 'trojan') {
			return {
				ok: true,
				node: {
					type: 5,
					name: name || (server + ':' + portStr),
					server: server,
					port: portStr,
					trojan_uuid: nstr(p.password !== undefined ? p.password : ''),
					trojan_sni: trimStr(p.sni || p.servername || ''),
					trojan_ai: ai,
					trojan_pcs: trimStr(p.pcs || p['pinned-peer-cert-sha256'] || ''),
					trojan_vcn: trimStr(p.vcn || ''),
					trojan_tfo: p.tfo === true ? '1' : '',
					mode: '2'
				},
				fieldEncodings: {trojan_uuid: encMeta('password')}
			};
		}
		if (ptype === 'naive' || ptype === 'naive+https' || ptype === 'naive+quic') {
			var nprot = ptype === 'naive+quic' ? 'quic' : trimStr(p.protocol || p.scheme || 'https').toLowerCase();
			return {
				ok: true,
				node: {
					type: 6,
					name: name || (server + ':' + portStr),
					naive_prot: nprot === 'quic' ? 'quic' : 'https',
					naive_server: server,
					naive_port: portStr || '443',
					naive_user: nstr(p.username !== undefined ? p.username : (p.user !== undefined ? p.user : '')),
					naive_pass: nstr(p.password !== undefined ? p.password : ''),
					server: server,
					port: portStr || '443',
					mode: '2'
				},
				fieldEncodings: {naive_user: encMeta('username'), naive_pass: encMeta('password')}
			};
		}
		if (ptype === 'tuic') {
			var tPort = portStr || '443';
			var tAlpn = unwrapSeqValues(p.alpn);
			var tServerFull = (server.indexOf(':') !== -1 ? ('[' + server + ']') : server) + ':' + tPort;
			var tRelay = {
				server: tServerFull,
				uuid: nstr(p.uuid || ''),
				password: nstr(p.password !== undefined ? p.password : '')
			};
			if (p.ip) tRelay.ip = trimStr(p.ip);
			if (Array.isArray(tAlpn) && tAlpn.length) tRelay.alpn = tAlpn;
			if (p['congestion-controller']) tRelay.congestion_control = trimStr(p['congestion-controller']);
			if (ai === '1') tRelay.skip_cert_verify = true;
			return {
				ok: true,
				node: {
					type: 7,
					name: name || (server + ':' + tPort),
					server: server,
					port: tPort,
					tuic_json: JSON.stringify({relay: tRelay}),
					_tuic_uuid: tRelay.uuid,
					_tuic_pass: tRelay.password,
					mode: '2'
				},
				fieldEncodings: {tuic_uuid: encMeta('uuid'), tuic_pass: encMeta('password')}
			};
		}
		if (ptype === 'hysteria2' || ptype === 'hy2') {
			var rawPorts = p.ports !== undefined && p.ports !== null && trimStr(String(p.ports)) !== ''
				? trimStr(String(p.ports))
				: (portStr || '443');
			var hObfs = trimStr(p.obfs || '').toLowerCase();
			return {
				ok: true,
				node: {
					type: 8,
					name: name || (server + ':' + rawPorts),
					hy2_server: server,
					hy2_port: rawPorts,
					hy2_pass: nstr(p.password !== undefined ? p.password : ''),
					hy2_obfs: hObfs === 'salamander' ? '1' : '0',
					hy2_obfs_pass: nstr(p['obfs-password'] !== undefined ? p['obfs-password'] : ''),
					hy2_sni: trimStr(p.sni || ''),
					hy2_ai: ai,
					hy2_tfo: p.tfo === true ? '1' : '',
					hy2_pcs: trimStr(p.pcs || p['pin-sha256'] || p.fingerprint || ''),
					hy2_vcn: trimStr(p.vcn || ''),
					hy2_up: p.up !== undefined ? trimStr(String(p.up)).replace(/mbps$/i, '') : '',
					hy2_dl: p.down !== undefined ? trimStr(String(p.down)).replace(/mbps$/i, '') : '',
					hy2_cg: 'bbr',
					server: server,
					port: rawPorts,
					mode: '2'
				},
				fieldEncodings: {
					hy2_pass: encMeta('password'),
					hy2_obfs_pass: p['obfs-password'] !== undefined ? encMeta('obfs-password') : undefined
				}
			};
		}
		if (ptype === 'anytls') {
			return {
				ok: true,
				node: {
					type: 9,
					name: name || (server + ':' + (portStr || '443')),
					anytls_server: server,
					anytls_port: portStr || '443',
					anytls_pass: nstr(p.password !== undefined ? p.password : ''),
					anytls_sni: trimStr(p.sni || ''),
					anytls_ai: ai,
					server: server,
					port: portStr || '443',
					mode: '2'
				},
				fieldEncodings: {anytls_pass: encMeta('password')}
			};
		}
		if (ptype === 'wireguard' || ptype === 'wg') {
			var wgAddrs = [];
			if (p.ip) wgAddrs.push(trimStr(p.ip));
			if (p.ipv6) wgAddrs.push(trimStr(p.ipv6));
			if (p.address) {
				var aSeq = unwrapSeqValues(p.address);
				if (Array.isArray(aSeq) && aSeq.length) {
					for (var ai0 = 0; ai0 < aSeq.length; ai0++) wgAddrs.push(trimStr(aSeq[ai0]));
				} else if (typeof p.address === 'string') {
					wgAddrs.push(trimStr(p.address));
				}
			}
			var wgResv = '';
			if (p.reserved !== undefined && p.reserved !== null) {
				var rSeq = unwrapSeqValues(p.reserved);
				wgResv = Array.isArray(rSeq) ? rSeq.join(',') : trimStr(String(p.reserved));
			}
			var wgDns = '';
			if (p.dns !== undefined && p.dns !== null) {
				var dSeq = unwrapSeqValues(p.dns);
				wgDns = Array.isArray(dSeq) ? dSeq.join(',') : trimStr(String(p.dns));
			}
			var wgSec = nstr(p['private-key'] !== undefined ? p['private-key'] : (p['secret-key'] !== undefined ? p['secret-key'] : ''));
			var wgPsk = nstr(p['pre-shared-key'] !== undefined ? p['pre-shared-key'] : (p['preshared-key'] !== undefined ? p['preshared-key'] : ''));
			var wgFmPass = nstr(p['fm-pass'] !== undefined ? p['fm-pass'] : (p.fmpass !== undefined ? p.fmpass : ''));
			var wgEnc = {wg_secret_key: encMeta(p['private-key'] !== undefined ? 'private-key' : 'secret-key')};
			if (wgPsk) wgEnc.wg_preshared_key = encMeta(p['pre-shared-key'] !== undefined ? 'pre-shared-key' : 'preshared-key');
			if (wgFmPass) wgEnc.wg_fm_pass = encMeta(p['fm-pass'] !== undefined ? 'fm-pass' : 'fmpass');
			return {
				ok: true,
				node: {
					type: 10,
					name: name || (server + ':' + (portStr || '51820')),
					server: server,
					port: portStr || '51820',
					l3_proto: 'wireguard',
					wg_secret_key: wgSec,
					wg_public_key: trimStr(p['public-key'] || ''),
					wg_preshared_key: wgPsk,
					wg_local_addr: wgAddrs.filter(Boolean).join(','),
					wg_reserved: wgResv,
					wg_mtu: p.mtu !== undefined && p.mtu !== null ? trimStr(String(p.mtu)) : '1280',
					wg_keepalive: p['persistent-keepalive'] !== undefined && p['persistent-keepalive'] !== null ? trimStr(String(p['persistent-keepalive'])) : '25',
					wg_no_kernel_tun: '1',
					wg_fm_mode: trimStr(p['fm-mode'] || p.fm || '0').toLowerCase(),
					wg_fm_pass: wgFmPass,
					l3_domain_strategy: trimStr(p['domain-strategy'] || 'ForceIP'),
					l3_remote_dns: wgDns,
					l3_finalmask_json: '',
					mode: '2'
				},
				fieldEncodings: wgEnc
			};
		}
		if (ptype === 'masque') {
			var mqMode = trimStr(p.mode || (p['private-key'] ? 'warp' : 'standard')).toLowerCase() === 'warp' ? 'warp' : 'standard';
			var mqAlpnRaw = unwrapSeqValues(p.alpn);
			var mqAlpnStr = Array.isArray(mqAlpnRaw) && mqAlpnRaw.length ? trimStr(String(mqAlpnRaw[0])).toLowerCase() : trimStr(String(p.alpn || 'h3')).toLowerCase();
			var mqAlpn = mqAlpnStr === 'h2' ? 'h2' : 'h3';
			var mqAddrs = [];
			if (p.ip) mqAddrs.push(trimStr(p.ip));
			if (p.ipv6) mqAddrs.push(trimStr(p.ipv6));
			if (p.address) {
				var maSeq = unwrapSeqValues(p.address);
				if (Array.isArray(maSeq) && maSeq.length) {
					for (var mai = 0; mai < maSeq.length; mai++) mqAddrs.push(trimStr(maSeq[mai]));
				} else if (typeof p.address === 'string') {
					mqAddrs.push(trimStr(p.address));
				}
			}
			var mqPass = nstr(p.password !== undefined ? p.password : (p.pass !== undefined ? p.pass : ''));
			var mqPriv = nstr(p['private-key'] !== undefined ? p['private-key'] : (p.privkey !== undefined ? p.privkey : ''));
			var mqEnc = {};
			if (mqPass) mqEnc.masque_pass = encMeta(p.password !== undefined ? 'password' : 'pass');
			if (mqPriv) mqEnc.masque_warp_privkey = encMeta(p['private-key'] !== undefined ? 'private-key' : 'privkey');
			var mqStack = trimStr(p['ip-stack'] || p.stack || 'dual').toLowerCase();
			return {
				ok: true,
				node: {
					type: 10,
					name: name || (server + ':' + (portStr || '443')),
					server: server,
					port: portStr || '443',
					l3_proto: 'masque',
					masque_mode: mqMode,
					masque_alpn: mqAlpn,
					masque_sni: trimStr(p.sni || p.servername || ''),
					masque_fingerprint: trimStr(p['client-fingerprint'] || p.fingerprint || 'chrome'),
					masque_pcs: trimStr(p.pcs || p['pin-sha256'] || ''),
					masque_vcn: trimStr(p.vcn || ''),
					masque_host: trimStr(p.host || ''),
					masque_path: trimStr(p.path || ''),
					masque_user: mqMode === 'standard' ? nstr(p.username !== undefined ? p.username : (p.user !== undefined ? p.user : '')) : '',
					masque_pass: mqMode === 'standard' ? mqPass : '',
					masque_ip_stack: (mqStack === 'v4only' || mqStack === 'v6only') ? mqStack : 'dual',
					masque_warp_privkey: mqMode === 'warp' ? mqPriv : '',
					masque_warp_pubkey: mqMode === 'warp' ? trimStr(p['public-key'] || p.pubkey || '') : '',
					masque_local_addr: mqMode === 'warp' ? mqAddrs.filter(Boolean).join(',') : '',
					l3_domain_strategy: trimStr(p['domain-strategy'] || 'ForceIP'),
					l3_remote_dns: trimStr(p.dns || ''),
					l3_finalmask_json: '',
					mode: '2'
				},
				fieldEncodings: mqEnc
			};
		}
		return {ok: false, classification: 'failed', code: 'UNSUPPORTED_YAML_TYPE', reason: '不支持的 YAML 代理类型：' + (ptype || '未知')};
	}

	/* ---------------- Node Identity, Credential Digest & Duplicate Classification ---------------- */

	function extractNodeCredentials(node) {
		var n = isObj(node) ? node : {};
		var creds = [];
		var keys = [
			'password', 'trojan_uuid', 'v2ray_uuid', 'xray_uuid', 'naive_user', 'naive_pass',
			'hy2_pass', 'hy2_obfs_pass', 'anytls_pass', 'rss_protocol_param', 'xray_publickey',
			'xray_shortid', '_tuic_uuid', '_tuic_pass',
			'wg_secret_key', 'wg_preshared_key', 'wg_fm_pass', 'masque_pass', 'masque_warp_privkey', 'l3_finalmask_json'
		];
		for (var i = 0; i < keys.length; i++) {
			var v = n[keys[i]];
			if (typeof v === 'string' && v.length > 0) creds.push(v);
		}
		return creds;
	}

	function computeNodeFingerprints(node) {
		var n = isObj(node) ? node : {};
		var t = String(n.type !== undefined ? n.type : '');
		var srv = trimStr(n.hy2_server || n.naive_server || n.anytls_server || n.server || '').toLowerCase();
		var port = trimStr(n.hy2_port || n.naive_port || n.anytls_port || n.port || '');
		var credParts = [
			nstr(n.password), nstr(n.trojan_uuid), nstr(n.v2ray_uuid), nstr(n.xray_uuid),
			nstr(n.naive_user), nstr(n.naive_pass), nstr(n.hy2_pass), nstr(n.hy2_obfs_pass),
			nstr(n.anytls_pass), nstr(n._tuic_uuid), nstr(n._tuic_pass), nstr(n.tuic_json)
		];
		if (t === '10') {
			credParts.push(
				nstr(n.wg_secret_key), nstr(n.wg_preshared_key), nstr(n.wg_fm_pass),
				nstr(n.masque_pass), nstr(n.masque_warp_privkey), nstr(n.l3_finalmask_json)
			);
		}
		var credJoined = credParts.join('\x00');
		var credDigest = 'cred:' + sha256Hex(credJoined).slice(0, 16);
		var obfsRaw = trimStr(n.ss_obfs || n.hy2_obfs || n.rss_obfs || '').toLowerCase();
		if (obfsRaw === '0' || obfsRaw === 'none' || obfsRaw === 'plain') obfsRaw = '';
		var secRaw = trimStr(n.xray_network_security || n.v2ray_network_security || '').toLowerCase();
		if (secRaw === 'none') secRaw = '';
		var connKeyObj = {
			t: t,
			s: srv,
			p: port,
			m: trimStr(n.method || ''),
			o: obfsRaw,
			oh: trimStr(n.ss_obfs_host || ''),
			net: trimStr(n.xray_network || n.v2ray_network || n.naive_prot || '').toLowerCase(),
			sec: secRaw,
			sni: trimStr(n.xray_network_security_sni || n.v2ray_network_security_sni || n.trojan_sni || n.hy2_sni || n.anytls_sni || ''),
			xextra: trimStr(n.xray_xhttp_extra || ''),
			cd: credDigest
		};
		if (t === '10') {
			connKeyObj.l3p = trimStr(n.l3_proto || 'wireguard').toLowerCase();
			connKeyObj.mqm = trimStr(n.masque_mode || '').toLowerCase();
			connKeyObj.mqa = trimStr(n.masque_alpn || '').toLowerCase();
			connKeyObj.wgp = trimStr(n.wg_public_key || '');
			connKeyObj.wga = trimStr(n.wg_local_addr || '');
			connKeyObj.mqs = trimStr(n.masque_sni || '');
			connKeyObj.mqh = trimStr(n.masque_host || '');
			connKeyObj.mqpath = trimStr(n.masque_path || '');
			connKeyObj.mqpk = trimStr(n.masque_warp_pubkey || '');
			connKeyObj.mqa6 = trimStr(n.masque_local_addr || '');
		}
		var connDigest = 'conn:' + sha256Hex(JSON.stringify(connKeyObj)).slice(0, 16);
		var hasSpecial = /[%+:\/@=\\ ]/.test(credJoined.replace(/\x00/g, ''));
		return {
			connectionDigest: connDigest,
			credentialDigest: credDigest,
			identity: 'imp_' + connDigest.slice(5),
			specialCharsPreserved: hasSpecial
		};
	}

	function validateParsedNodeFields(node, extraInvalid) {
		var t = Number(node.type);
		var srv = trimStr(node.hy2_server || node.naive_server || node.anytls_server || node.server || '');
		var rawPort = trimStr(node.hy2_port || node.naive_port || node.anytls_port || node.port || '');

		if (!srv) return {ok: false, code: 'MISSING_SERVER', reason: '缺少服务器地址'};
		var portRes = normalizePortForProtocol(t, rawPort);
		if (!portRes.ok) {
			return {ok: false, code: portRes.code || 'INVALID_PORT', reason: portRes.reason || '端口无效'};
		}
		/* Apply normalized port back onto node */
		node.port = portRes.normalized;
		if (t === 8) node.hy2_port = portRes.normalized;
		if (t === 6) node.naive_port = portRes.normalized;
		if (t === 9) node.anytls_port = portRes.normalized;

		if (t === 0) {
			if (!trimStr(node.method)) return {ok: false, code: 'MISSING_METHOD', reason: 'SS 缺少加密方式'};
			if (!nstr(node.password)) return {ok: false, code: 'MISSING_PASSWORD', reason: 'SS 缺少密码'};
		} else if (t === 1) {
			if (!trimStr(node.method) || !nstr(node.password)) return {ok: false, code: 'MISSING_SSR_CRED', reason: 'SSR 缺少加密方式或密码'};
		} else if (t === 3) {
			if (!trimStr(node.v2ray_uuid)) return {ok: false, code: 'MISSING_UUID', reason: 'VMess 缺少 UUID'};
		} else if (t === 4) {
			if (!trimStr(node.xray_uuid)) return {ok: false, code: 'MISSING_UUID', reason: 'VLESS 缺少 UUID'};
			if (extraInvalid) return {ok: false, code: 'INVALID_XHTTP_EXTRA', reason: 'VLESS XHTTP extra JSON 格式无效'};
		} else if (t === 5) {
			if (!nstr(node.trojan_uuid)) return {ok: false, code: 'MISSING_PASSWORD', reason: 'Trojan 缺少密码'};
		} else if (t === 6) {
			if (!nstr(node.naive_user) || !nstr(node.naive_pass)) return {ok: false, code: 'MISSING_NAIVE_CRED', reason: 'NaïveProxy 缺少用户名或密码'};
		} else if (t === 7) {
			if (!nstr(node._tuic_uuid) || !nstr(node._tuic_pass)) return {ok: false, code: 'MISSING_TUIC_CRED', reason: 'TUIC 缺少 UUID 或密码'};
		} else if (t === 8) {
			if (!nstr(node.hy2_pass)) return {ok: false, code: 'MISSING_HY2_PASS', reason: 'Hysteria2 缺少认证密码'};
			if (node.hy2_obfs === '1' && !nstr(node.hy2_obfs_pass)) {
				return {ok: false, code: 'MISSING_HY2_OBFS_PASS', reason: 'Hysteria2 启用 salamander 混淆时缺少混淆密码'};
			}
		} else if (t === 9) {
			if (!nstr(node.anytls_pass)) return {ok: false, code: 'MISSING_ANYTLS_PASS', reason: 'AnyTLS 缺少认证密码'};
		} else if (t === 10) {
			if (NodeEditor && typeof NodeEditor.validateL3DraftFields === 'function') {
				var l3Errs = NodeEditor.validateL3DraftFields(node, node);
				if (l3Errs && l3Errs.length > 0) {
					return {ok: false, code: l3Errs[0].code || 'INVALID_L3', reason: l3Errs[0].message || 'L3 隧道参数无效'};
				}
			} else {
				var l3p = trimStr(node.l3_proto || 'wireguard').toLowerCase();
				if (l3p === 'wireguard') {
					if (!trimStr(node.wg_secret_key) || !trimStr(node.wg_public_key) || !trimStr(node.wg_local_addr)) {
						return {ok: false, code: 'MISSING_WG_FIELDS', reason: 'WireGuard 缺少私钥、对端公钥或本地隧道地址'};
					}
				} else if (l3p === 'masque' && trimStr(node.masque_mode || '').toLowerCase() === 'warp') {
					if (!trimStr(node.masque_warp_privkey) || !trimStr(node.masque_warp_pubkey) || !trimStr(node.masque_local_addr)) {
						return {ok: false, code: 'MISSING_WARP_FIELDS', reason: 'MASQUE WARP 缺少私钥、公钥或本地地址'};
					}
				}
			}
		}

		var policy = evaluateCertificateAndXhttpPolicy(node);
		if (policy.errors.length > 0) {
			return {
				ok: false,
				code: policy.errors[0].code,
				reason: policy.errors[0].message,
				portInfo: portRes,
				policy: policy
			};
		}
		return {ok: true, portInfo: portRes, policy: policy};
	}

	function classifyParsedEntries(entries, opts) {
		opts = isObj(opts) ? opts : {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp === true || String(opts.anytlsUdp || '') === '1';
		var existingNodes = Array.isArray(opts.existingNodes) ? opts.existingNodes : [];
		var secrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var secSeen = Object.create(null);
		for (var si = 0; si < secrets.length; si++) secSeen[secrets[si]] = true;

		var existingByConn = Object.create(null);
		var existingByName = Object.create(null);
		for (var ei = 0; ei < existingNodes.length; ei++) {
			var en = existingNodes[ei];
			var ef = computeNodeFingerprints(en);
			existingByConn[ef.connectionDigest] = en;
			var eName = trimStr(en.name || '');
			if (eName) existingByName[eName] = en;
		}
		var batchConnSeen = Object.create(null);

		var rows = [];
		var counts = {
			total: 0,
			added: 0,
			duplicate: 0,
			skipped: 0,
			incompatible: 0,
			needsFix: 0,
			failed: 0
		};

		for (var i = 0; i < entries.length; i++) {
			var ent = entries[i];
			var rowId = 'row_' + String(i + 1);
			var lineNo = ent.lineNo || (i + 1);

			if (!ent.parsed || !ent.parsed.ok) {
				var clsFail = (ent.parsed && ent.parsed.classification === 'skipped') ? 'skipped' : 'failed';
				var rFail = {
					rowId: rowId,
					lineNo: lineNo,
					classification: clsFail,
					code: (ent.parsed && ent.parsed.code) || 'PARSE_FAILED',
					reason: redactText((ent.parsed && ent.parsed.reason) || '解析失败', secrets),
					name: '',
					protocolType: null,
					protocolName: '未知',
					server: '',
					port: '',
					sourceFormat: ent.sourceFormat || 'uri',
					fieldEncodings: {},
					capability: null,
					warnings: [],
					sameNameDifferentIdentity: false
				};
				rows.push(rFail);
				counts.total += 1;
				if (clsFail === 'skipped') counts.skipped += 1;
				else counts.failed += 1;
				continue;
			}

			var node = deepClone(ent.parsed.node);
			var nodeCreds = extractNodeCredentials(node);
			for (var ci = 0; ci < nodeCreds.length; ci++) addSecretToken(secrets, secSeen, nodeCreds[ci]);

			var cap = getProtocolCapability(node.type, edition, {ss_obfs: node.ss_obfs, anytlsUdp: anytlsUdp});
			var val = validateParsedNodeFields(node, ent.parsed.extraInvalid === true);
			var fp = computeNodeFingerprints(node);

			var classification = 'added';
			var code = 'OK';
			var reason = '可接纳';
			var warnings = (val.policy && Array.isArray(val.policy.warnings)) ? val.policy.warnings.slice() : [];
			var matchedExisting = null;
			var sameNameDiffId = false;

			if (cap.unsupportedInLite) {
				classification = 'incompatible';
				code = 'FULL_ONLY_IN_LITE';
				reason = cap.protocolName + ' 为 Full 专属协议；当前 Lite 安装包不支持导入此项，可继续导入其余支持项。';
			} else if (!val.ok) {
				classification = 'needs_fix';
				code = val.code || 'NEEDS_FIX';
				reason = val.reason || '参数需要手动修正';
			} else if (own(existingByConn, fp.connectionDigest)) {
				classification = 'duplicate';
				code = 'EXISTING_NODE_DUPLICATE';
				matchedExisting = existingByConn[fp.connectionDigest];
				reason = '与已有节点重复（' + redactText(matchedExisting.name || ('#' + nstr(matchedExisting.locator)), secrets) + '）';
			} else if (own(batchConnSeen, fp.connectionDigest)) {
				classification = 'duplicate';
				code = 'BATCH_DUPLICATE';
				reason = '与本次输入第 ' + String(batchConnSeen[fp.connectionDigest]) + ' 行重复';
			} else {
				batchConnSeen[fp.connectionDigest] = lineNo;
				if (trimStr(node.name) && own(existingByName, trimStr(node.name))) {
					sameNameDiffId = true;
					warnings.push({
						code: 'SAME_NAME_DIFFERENT_IDENTITY',
						message: '与已有节点同名但连接/凭据身份不同，将按独立新节点导入（不按同名合并）'
					});
				}
				if (cap.ssTlsObfs) {
					warnings.push({
						code: 'SS_TLS_OBFS_SINGLE_ONLY',
						message: 'SS TLS 混淆仅支持单节点运行，不可分配为分流出口或前置代理'
					});
				}
				if (cap.ssHttpObfs) {
					reason = '可接纳（SS HTTP 混淆支持单节点与分流/前置）';
				}
				if (val.portInfo && val.portInfo.isHopping) {
					reason = '可接纳（Hysteria2 端口跳跃范围已标准化为 ' + val.portInfo.normalized + '）';
				}
				if (val.policy && val.policy.xhttpChannels && val.policy.xhttpChannels.hasIndependentDownlink) {
					reason = '可接纳（已保留 XHTTP 主通道与独立下行 downloadSettings）';
				}
			}

			var safeFieldEncodings = {};
			if (isObj(ent.parsed.fieldEncodings)) {
				var eks = Object.keys(ent.parsed.fieldEncodings);
				for (var ek = 0; ek < eks.length; ek++) {
					if (ent.parsed.fieldEncodings[eks[ek]] !== undefined) {
						safeFieldEncodings[eks[ek]] = deepClone(ent.parsed.fieldEncodings[eks[ek]]);
					}
				}
			}

			var row = {
				rowId: rowId,
				lineNo: lineNo,
				classification: classification,
				code: code,
				reason: redactText(reason, secrets),
				name: redactText(node.name || '', secrets),
				protocolType: Number(node.type),
				protocolName: cap.protocolName,
				protocolShort: cap.shortName,
				server: redactText(node.hy2_server || node.naive_server || node.anytls_server || node.server || '', secrets),
				port: nstr(node.hy2_port || node.naive_port || node.anytls_port || node.port || ''),
				portHopping: Boolean(val.portInfo && val.portInfo.isHopping),
				sourceFormat: ent.sourceFormat || 'uri',
				fieldEncodings: safeFieldEncodings,
				connectionDigest: fp.connectionDigest,
				credentialDigest: fp.credentialDigest,
				identity: fp.identity,
				specialCharsPreserved: fp.specialCharsPreserved,
				capability: {
					edition: cap.edition,
					fullOnly: cap.fullOnly,
					unsupportedInLite: cap.unsupportedInLite,
					run: cap.run,
					shunt: cap.shunt,
					front: cap.front,
					udp: cap.udp,
					ssHttpObfs: cap.ssHttpObfs,
					ssTlsObfs: cap.ssTlsObfs
				},
				certificatePolicy: val.policy ? {
					verifyCert: val.policy.verifyCert,
					hasXhttpDownlink: Boolean(val.policy.xhttpChannels && val.policy.xhttpChannels.hasIndependentDownlink),
					xhttpChannels: val.policy.xhttpChannels ? redactTree(val.policy.xhttpChannels, secrets) : null
				} : null,
				warnings: redactTree(warnings, secrets),
				sameNameDifferentIdentity: sameNameDiffId,
				_node: node
			};

			rows.push(row);
			counts.total += 1;
			if (classification === 'added') counts.added += 1;
			else if (classification === 'duplicate') counts.duplicate += 1;
			else if (classification === 'skipped') counts.skipped += 1;
			else if (classification === 'incompatible') counts.incompatible += 1;
			else if (classification === 'needs_fix') counts.needsFix += 1;
			else counts.failed += 1;
		}

		return {
			rows: rows,
			summary: counts,
			fourCategoryCounts: {
				acceptable: counts.added,
				duplicate: counts.duplicate,
				versionRestricted: counts.incompatible,
				needsManualFix: counts.needsFix + counts.failed
			},
			secrets: secrets
		};
	}

	/* ---------------- Standalone Export / Round-Trip Helpers (For Tests & Verification) ---------------- */

	function formatRemoteHostPort(host, port) {
		var h = trimStr(host);
		var p = trimStr(port);
		if (h.indexOf(':') !== -1 && h.charAt(0) !== '[') h = '[' + h + ']';
		return p ? (h + ':' + p) : h;
	}

	function encodeUriUserinfoComponent(raw) {
		/* RFC 3986 percent-encoding for URI userinfo components: encodes %, :, @, +, #, ?, /, space, quotes */
		return encodeURIComponent(nstr(raw)).replace(/[!'()*]/g, function(ch) {
			return '%' + ch.charCodeAt(0).toString(16).toUpperCase();
		});
	}

	function buildShareUriForNode(node) {
		var n = isObj(node) ? node : {};
		var t = Number(n.type);
		var frag = n.name ? ('#' + encodeUriUserinfoComponent(n.name)) : '';
		if (t === 0) {
			var u0 = encodeUriUserinfoComponent(n.method || '') + ':' + encodeUriUserinfoComponent(n.password || '');
			var q0 = '';
			if (n.ss_obfs === 'http' || n.ss_obfs === 'tls') {
				var plug = 'obfs-local;obfs=' + n.ss_obfs + (n.ss_obfs_host ? (';obfs-host=' + n.ss_obfs_host) : '');
				q0 = '?plugin=' + encodeUriUserinfoComponent(plug);
			}
			return 'ss://' + u0 + '@' + formatRemoteHostPort(n.server, n.port) + q0 + frag;
		}
		if (t === 4) {
			var qp4 = [];
			if (n.xray_encryption) qp4.push('encryption=' + encodeUriUserinfoComponent(n.xray_encryption));
			if (n.xray_network) qp4.push('type=' + encodeUriUserinfoComponent(n.xray_network));
			if (n.xray_xhttp_mode) qp4.push('mode=' + encodeUriUserinfoComponent(n.xray_xhttp_mode));
			if (n.xray_network_host) qp4.push('host=' + encodeUriUserinfoComponent(n.xray_network_host));
			if (n.xray_network_path) qp4.push('path=' + encodeUriUserinfoComponent(n.xray_network_path));
			if (n.xray_network_security) qp4.push('security=' + encodeUriUserinfoComponent(n.xray_network_security));
			if (n.xray_network_security_sni) qp4.push('sni=' + encodeUriUserinfoComponent(n.xray_network_security_sni));
			if (n.xray_network_security_ai === '1') qp4.push('allowInsecure=1');
			if (n.xray_pcs) qp4.push('pcs=' + encodeUriUserinfoComponent(n.xray_pcs));
			if (n.xray_vcn) qp4.push('vcn=' + encodeUriUserinfoComponent(n.xray_vcn));
			if (n.xray_xhttp_extra) qp4.push('extra=' + encodeUriUserinfoComponent(n.xray_xhttp_extra));
			return 'vless://' + encodeUriUserinfoComponent(n.xray_uuid || '') + '@' + formatRemoteHostPort(n.server, n.port) + (qp4.length ? ('?' + qp4.join('&')) : '') + frag;
		}
		if (t === 5) {
			var qp5 = [];
			if (n.trojan_sni) qp5.push('sni=' + encodeUriUserinfoComponent(n.trojan_sni));
			if (n.trojan_ai === '1') qp5.push('allowInsecure=1');
			if (n.trojan_pcs) qp5.push('pcs=' + encodeUriUserinfoComponent(n.trojan_pcs));
			if (n.trojan_vcn) qp5.push('vcn=' + encodeUriUserinfoComponent(n.trojan_vcn));
			return 'trojan://' + encodeUriUserinfoComponent(n.trojan_uuid || '') + '@' + formatRemoteHostPort(n.server, n.port) + (qp5.length ? ('?' + qp5.join('&')) : '') + frag;
		}
		if (t === 6) {
			var prot = n.naive_prot === 'quic' ? 'quic' : 'https';
			return 'naive+' + prot + '://' + encodeUriUserinfoComponent(n.naive_user || '') + ':' + encodeUriUserinfoComponent(n.naive_pass || '') + '@' + formatRemoteHostPort(n.naive_server || n.server, n.naive_port || n.port) + frag;
		}
		if (t === 8) {
			var qp8 = [];
			if (n.hy2_sni) qp8.push('sni=' + encodeUriUserinfoComponent(n.hy2_sni));
			if (n.hy2_obfs === '1') {
				qp8.push('obfs=salamander');
				if (n.hy2_obfs_pass) qp8.push('obfs-password=' + encodeUriUserinfoComponent(n.hy2_obfs_pass));
			}
			if (n.hy2_ai === '1') qp8.push('insecure=1');
			if (n.hy2_pcs) qp8.push('pinSHA256=' + encodeUriUserinfoComponent(n.hy2_pcs));
			var hp8 = n.hy2_port || n.port || '443';
			if (/[-,]/.test(hp8)) {
				qp8.push('mport=' + encodeUriUserinfoComponent(hp8));
				hp8 = hp8.split(/[-,]/)[0];
			}
			return 'hy2://' + encodeUriUserinfoComponent(n.hy2_pass || '') + '@' + formatRemoteHostPort(n.hy2_server || n.server, hp8) + (qp8.length ? ('?' + qp8.join('&')) : '') + frag;
		}
		if (t === 9) {
			var qp9 = [];
			if (n.anytls_sni) qp9.push('sni=' + encodeUriUserinfoComponent(n.anytls_sni));
			if (n.anytls_ai === '1') qp9.push('insecure=1');
			return 'anytls://' + encodeUriUserinfoComponent(n.anytls_pass || '') + '@' + formatRemoteHostPort(n.anytls_server || n.server, n.anytls_port || n.port) + (qp9.length ? ('?' + qp9.join('&')) : '') + frag;
		}
		if (t === 10) {
			var l3p = trimStr(n.l3_proto || 'wireguard').toLowerCase();
			if (l3p === 'masque') {
				var qm = [];
				var isWarp = trimStr(n.masque_mode || '').toLowerCase() === 'warp';
				qm.push('alpn=' + encodeUriUserinfoComponent(trimStr(n.masque_alpn || 'h3').toLowerCase() === 'h2' ? 'h2' : 'h3'));
				if (n.masque_sni) qm.push('sni=' + encodeUriUserinfoComponent(n.masque_sni));
				if (n.masque_fingerprint) qm.push('fp=' + encodeUriUserinfoComponent(n.masque_fingerprint));
				if (n.masque_pcs) qm.push('pcs=' + encodeUriUserinfoComponent(n.masque_pcs));
				if (n.masque_vcn) qm.push('vcn=' + encodeUriUserinfoComponent(n.masque_vcn));
				if (n.masque_host) qm.push('host=' + encodeUriUserinfoComponent(n.masque_host));
				if (n.masque_path) qm.push('path=' + encodeUriUserinfoComponent(n.masque_path));
				if (n.l3_domain_strategy && n.l3_domain_strategy !== 'ForceIP') qm.push('ds=' + encodeUriUserinfoComponent(n.l3_domain_strategy));
				if (n.l3_remote_dns) qm.push('dns=' + encodeUriUserinfoComponent(n.l3_remote_dns));
				var mAuth = '';
				if (isWarp) {
					qm.push('mode=warp');
					if (n.masque_warp_privkey) qm.push('privkey=' + encodeUriUserinfoComponent(n.masque_warp_privkey));
					if (n.masque_warp_pubkey) qm.push('pubkey=' + encodeUriUserinfoComponent(n.masque_warp_pubkey));
					if (n.masque_local_addr) qm.push('address=' + encodeUriUserinfoComponent(n.masque_local_addr));
					mAuth = 'warp@';
				} else {
					if (n.masque_user || n.masque_pass) {
						mAuth = encodeUriUserinfoComponent(n.masque_user || '') + (n.masque_pass ? (':' + encodeUriUserinfoComponent(n.masque_pass)) : '') + '@';
					}
					if (n.masque_ip_stack === 'v4only' || n.masque_ip_stack === 'v6only') qm.push('stack=' + encodeUriUserinfoComponent(n.masque_ip_stack));
				}
				return 'masque://' + mAuth + formatRemoteHostPort(n.server, n.port || '443') + (qm.length ? ('?' + qm.join('&')) : '') + frag;
			}
			var qw = [];
			if (n.wg_public_key) qw.push('publickey=' + encodeUriUserinfoComponent(n.wg_public_key));
			if (n.wg_preshared_key) qw.push('psk=' + encodeUriUserinfoComponent(n.wg_preshared_key));
			if (n.wg_local_addr) qw.push('address=' + encodeUriUserinfoComponent(n.wg_local_addr));
			if (n.wg_reserved) qw.push('reserved=' + encodeUriUserinfoComponent(n.wg_reserved));
			if (n.wg_mtu && n.wg_mtu !== '1280') qw.push('mtu=' + encodeUriUserinfoComponent(n.wg_mtu));
			if (n.wg_keepalive && n.wg_keepalive !== '25') qw.push('keepalive=' + encodeUriUserinfoComponent(n.wg_keepalive));
			if (n.wg_fm_mode && n.wg_fm_mode !== '0') qw.push('fm=' + encodeUriUserinfoComponent(n.wg_fm_mode));
			if (n.wg_fm_pass) qw.push('fmpass=' + encodeUriUserinfoComponent(n.wg_fm_pass));
			if (n.l3_domain_strategy && n.l3_domain_strategy !== 'ForceIP') qw.push('ds=' + encodeUriUserinfoComponent(n.l3_domain_strategy));
			if (n.l3_remote_dns) qw.push('dns=' + encodeUriUserinfoComponent(n.l3_remote_dns));
			return 'wg://' + encodeUriUserinfoComponent(n.wg_secret_key || '') + '@' + formatRemoteHostPort(n.server, n.port || '51820') + (qw.length ? ('?' + qw.join('&')) : '') + frag;
		}
		return '';
	}

	function yamlSingleQuote(str) {
		return '\'' + nstr(str).replace(/'/g, '\'\'') + '\'';
	}

	function buildClashYamlForNodes(nodes) {
		var list = Array.isArray(nodes) ? nodes : [];
		var lines = ['proxies:'];
		for (var i = 0; i < list.length; i++) {
			var n = list[i];
			if (!isObj(n)) continue;
			var t = Number(n.type);
			if (t === 0) {
				var parts0 = ['name: ' + yamlSingleQuote(n.name || 'ss'), 'type: ss', 'server: ' + yamlSingleQuote(n.server || ''), 'port: ' + nstr(n.port || '443'), 'cipher: ' + yamlSingleQuote(n.method || ''), 'password: ' + yamlSingleQuote(n.password || '')];
				if (n.ss_obfs === 'http' || n.ss_obfs === 'tls') {
					parts0.push('plugin: obfs');
					parts0.push('plugin-opts: {mode: ' + n.ss_obfs + (n.ss_obfs_host ? (', host: ' + yamlSingleQuote(n.ss_obfs_host)) : '') + '}');
				}
				lines.push('  - {' + parts0.join(', ') + '}');
			} else if (t === 5) {
				var parts5 = ['name: ' + yamlSingleQuote(n.name || 'trojan'), 'type: trojan', 'server: ' + yamlSingleQuote(n.server || ''), 'port: ' + nstr(n.port || '443'), 'password: ' + yamlSingleQuote(n.trojan_uuid || '')];
				if (n.trojan_sni) parts5.push('sni: ' + yamlSingleQuote(n.trojan_sni));
				lines.push('  - {' + parts5.join(', ') + '}');
			} else if (t === 6) {
				lines.push('  - {name: ' + yamlSingleQuote(n.name || 'naive') + ', type: naive, protocol: ' + yamlSingleQuote(n.naive_prot || 'https') + ', server: ' + yamlSingleQuote(n.naive_server || n.server || '') + ', port: ' + nstr(n.naive_port || n.port || '443') + ', username: ' + yamlSingleQuote(n.naive_user || '') + ', password: ' + yamlSingleQuote(n.naive_pass || '') + '}');
			} else if (t === 8) {
				var p8 = nstr(n.hy2_port || n.port || '443');
				var parts8 = ['name: ' + yamlSingleQuote(n.name || 'hy2'), 'type: hysteria2', 'server: ' + yamlSingleQuote(n.hy2_server || n.server || ''), 'port: ' + p8.split(/[-,]/)[0]];
				if (/[-,]/.test(p8)) parts8.push('ports: ' + yamlSingleQuote(p8));
				parts8.push('password: ' + yamlSingleQuote(n.hy2_pass || ''));
				if (n.hy2_sni) parts8.push('sni: ' + yamlSingleQuote(n.hy2_sni));
				if (n.hy2_obfs === '1') {
					parts8.push('obfs: salamander');
					parts8.push('obfs-password: ' + yamlSingleQuote(n.hy2_obfs_pass || ''));
				}
				lines.push('  - {' + parts8.join(', ') + '}');
			} else if (t === 9) {
				lines.push('  - {name: ' + yamlSingleQuote(n.name || 'anytls') + ', type: anytls, server: ' + yamlSingleQuote(n.anytls_server || n.server || '') + ', port: ' + nstr(n.anytls_port || n.port || '443') + ', password: ' + yamlSingleQuote(n.anytls_pass || '') + (n.anytls_sni ? (', sni: ' + yamlSingleQuote(n.anytls_sni)) : '') + '}');
			} else if (t === 10) {
				var l3yp = trimStr(n.l3_proto || 'wireguard').toLowerCase();
				if (l3yp === 'masque') {
					var partsM = [
						'name: ' + yamlSingleQuote(n.name || 'masque'),
						'type: masque',
						'server: ' + yamlSingleQuote(n.server || ''),
						'port: ' + nstr(n.port || '443'),
						'mode: ' + yamlSingleQuote(n.masque_mode || 'standard'),
						'alpn: ' + yamlSingleQuote(n.masque_alpn || 'h3')
					];
					if (n.masque_sni) partsM.push('sni: ' + yamlSingleQuote(n.masque_sni));
					if (n.masque_fingerprint) partsM.push('client-fingerprint: ' + yamlSingleQuote(n.masque_fingerprint));
					if (n.masque_pcs) partsM.push('pcs: ' + yamlSingleQuote(n.masque_pcs));
					if (n.masque_vcn) partsM.push('vcn: ' + yamlSingleQuote(n.masque_vcn));
					if (n.masque_host) partsM.push('host: ' + yamlSingleQuote(n.masque_host));
					if (n.masque_path) partsM.push('path: ' + yamlSingleQuote(n.masque_path));
					if (n.masque_mode === 'warp') {
						if (n.masque_warp_privkey) partsM.push('private-key: ' + yamlSingleQuote(n.masque_warp_privkey));
						if (n.masque_warp_pubkey) partsM.push('public-key: ' + yamlSingleQuote(n.masque_warp_pubkey));
						if (n.masque_local_addr) partsM.push('address: ' + yamlSingleQuote(n.masque_local_addr));
					} else {
						if (n.masque_user) partsM.push('username: ' + yamlSingleQuote(n.masque_user));
						if (n.masque_pass) partsM.push('password: ' + yamlSingleQuote(n.masque_pass));
						if (n.masque_ip_stack === 'v4only' || n.masque_ip_stack === 'v6only') partsM.push('ip-stack: ' + yamlSingleQuote(n.masque_ip_stack));
					}
					if (n.l3_domain_strategy && n.l3_domain_strategy !== 'ForceIP') partsM.push('domain-strategy: ' + yamlSingleQuote(n.l3_domain_strategy));
					if (n.l3_remote_dns) partsM.push('dns: ' + yamlSingleQuote(n.l3_remote_dns));
					lines.push('  - {' + partsM.join(', ') + '}');
				} else {
					var partsW = [
						'name: ' + yamlSingleQuote(n.name || 'wg'),
						'type: wireguard',
						'server: ' + yamlSingleQuote(n.server || ''),
						'port: ' + nstr(n.port || '51820'),
						'private-key: ' + yamlSingleQuote(n.wg_secret_key || ''),
						'public-key: ' + yamlSingleQuote(n.wg_public_key || '')
					];
					if (n.wg_preshared_key) partsW.push('pre-shared-key: ' + yamlSingleQuote(n.wg_preshared_key));
					if (n.wg_local_addr) partsW.push('address: ' + yamlSingleQuote(n.wg_local_addr));
					if (n.wg_reserved) partsW.push('reserved: ' + yamlSingleQuote(n.wg_reserved));
					if (n.wg_mtu) partsW.push('mtu: ' + nstr(n.wg_mtu));
					if (n.wg_keepalive && n.wg_keepalive !== '25') partsW.push('persistent-keepalive: ' + nstr(n.wg_keepalive));
					if (n.wg_fm_mode && n.wg_fm_mode !== '0') partsW.push('fm-mode: ' + yamlSingleQuote(n.wg_fm_mode));
					if (n.wg_fm_pass) partsW.push('fm-pass: ' + yamlSingleQuote(n.wg_fm_pass));
					if (n.l3_domain_strategy && n.l3_domain_strategy !== 'ForceIP') partsW.push('domain-strategy: ' + yamlSingleQuote(n.l3_domain_strategy));
					if (n.l3_remote_dns) partsW.push('dns: ' + yamlSingleQuote(n.l3_remote_dns));
					lines.push('  - {' + partsW.join(', ') + '}');
				}
			}
		}
		return lines.join('\n') + '\n';
	}

	function sanitizeParseOutput(res, extraSecrets) {
		if (!res) return null;
		var secs = [];
		var seen = Object.create(null);
		var sources = [res._secrets, extraSecrets];
		for (var si = 0; si < sources.length; si++) {
			var arr = sources[si];
			if (!Array.isArray(arr)) continue;
			for (var j = 0; j < arr.length; j++) addSecretToken(secs, seen, arr[j]);
		}
		var copy = deepClone(res);
		delete copy._secrets;
		if (Array.isArray(copy.rows)) {
			for (var i = 0; i < copy.rows.length; i++) {
				if (isObj(copy.rows[i])) delete copy.rows[i]._node;
			}
		}
		return redactTree(copy, secs);
	}

	function parseUriBlockInternal(rawText, opts) {
		opts = isObj(opts) ? opts : {};
		var text = nstr(rawText);
		var trimmed = trimStr(text);
		var inputDigest = sha256Hex(text);
		if (!trimmed) {
			return {
				ok: false,
				code: 'EMPTY_INPUT',
				reason: '分享链接内容为空，请输入至少一条链接',
				sourceFormat: 'uri',
				inputDigest: inputDigest,
				byteSize: utf8ByteLength(text),
				rows: [],
				summary: {total: 0, added: 0, duplicate: 0, skipped: 0, incompatible: 0, needsFix: 0, failed: 0},
				fourCategoryCounts: {acceptable: 0, duplicate: 0, versionRestricted: 0, needsManualFix: 0},
				canConfirm: false,
				writes: 0
			};
		}

		/* Detect WireGuard .conf INI pasted directly into URI box or loaded from .conf/.txt file */
		if (/\[Interface\]/i.test(trimmed) && /(?:PrivateKey|Endpoint)\s*=/i.test(trimmed)) {
			var wgExtraSec = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
			var wgSecSeen = Object.create(null);
			for (var ws0 = 0; ws0 < wgExtraSec.length; ws0++) wgSecSeen[wgExtraSec[ws0]] = true;
			collectSecretsFromText(text, wgExtraSec, wgSecSeen);
			var wgSrcFmt = opts.fromFile ? 'conf_wg' : 'uri_wg_conf';
			var wgRawEntries = parseWireGuardConfBlock(text, opts.fileName || '');
			var wgEntries = [];
			for (var wj = 0; wj < wgRawEntries.length; wj++) {
				wgEntries.push({
					lineNo: wgRawEntries[wj].lineNo,
					sourceFormat: wgSrcFmt,
					parsed: wgRawEntries[wj].parsed
				});
			}
			var wgCls = classifyParsedEntries(wgEntries, mergeObj(opts, {secrets: wgExtraSec}));
			var wgCanConfirm = wgCls.summary.added > 0;
			return {
				ok: true,
				code: wgCanConfirm ? 'PARSED_OK' : 'NO_VALID_NODES',
				reason: wgCanConfirm ? 'WireGuard .conf 解析完成，确认后仅保存可接纳节点' : 'WireGuard .conf 中无可接纳的有效节点，禁止确认导入',
				sourceFormat: wgSrcFmt,
				inputDigest: inputDigest,
				byteSize: utf8ByteLength(text),
				rows: wgCls.rows,
				summary: wgCls.summary,
				fourCategoryCounts: wgCls.fourCategoryCounts,
				canConfirm: wgCanConfirm,
				writes: 0,
				_secrets: wgCls.secrets
			};
		}

		var effectiveLines = [];
		var sourceFormat = 'uri';
		var rawLines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
		var nonEmpty = [];
		var anyHasScheme = false;
		for (var i = 0; i < rawLines.length; i++) {
			var t = trimStr(rawLines[i]);
			if (!t || t.charAt(0) === '#') continue;
			if (t.indexOf('://') !== -1) anyHasScheme = true;
			nonEmpty.push({lineNo: i + 1, text: t});
		}
		/* Support both single-line AND multi-line wrapped Base64 URI bundles! */
		if (nonEmpty.length >= 1 && !anyHasScheme) {
			var joinedB64 = '';
			for (var bi = 0; bi < nonEmpty.length; bi++) joinedB64 += nonEmpty[bi].text;
			var b64Bundle = decodeBase64Utf8Once(joinedB64);
			if (b64Bundle && /:\/\/./.test(b64Bundle)) {
				sourceFormat = opts.fromFile ? 'txt_base64_bundle' : 'uri_base64_bundle';
				var decLines = b64Bundle.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
				for (var d = 0; d < decLines.length; d++) {
					var dt = trimStr(decLines[d]);
					if (!dt || dt.charAt(0) === '#') continue;
					effectiveLines.push({lineNo: d + 1, text: dt});
				}
			} else {
				if (opts.fromFile) sourceFormat = 'txt_uri';
				effectiveLines = nonEmpty;
			}
		} else {
			if (opts.fromFile) sourceFormat = 'txt_uri';
			effectiveLines = nonEmpty;
		}

		var entries = [];
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var secSeen = Object.create(null);
		for (var s0 = 0; s0 < extraSecrets.length; s0++) secSeen[extraSecrets[s0]] = true;
		for (var j = 0; j < effectiveLines.length; j++) {
			collectSecretsFromText(effectiveLines[j].text, extraSecrets, secSeen);
			entries.push({
				lineNo: effectiveLines[j].lineNo,
				sourceFormat: sourceFormat,
				parsed: parseSingleUriLine(effectiveLines[j].text)
			});
		}

		var classified = classifyParsedEntries(entries, mergeObj(opts, {secrets: extraSecrets}));
		var canConfirm = classified.summary.added > 0;
		return {
			ok: true,
			code: canConfirm ? 'PARSED_OK' : 'NO_VALID_NODES',
			reason: canConfirm ? '解析完成，确认后仅保存可接纳节点' : '没有可接纳的有效节点，禁止确认导入',
			sourceFormat: sourceFormat,
			inputDigest: inputDigest,
			byteSize: utf8ByteLength(text),
			rows: classified.rows,
			summary: classified.summary,
			fourCategoryCounts: classified.fourCategoryCounts,
			canConfirm: canConfirm,
			writes: 0,
			_secrets: classified.secrets
		};
	}

	function parseUriBlock(rawText, opts) {
		var internalRes = parseUriBlockInternal(rawText, opts);
		return sanitizeParseOutput(internalRes, opts && opts.secrets);
	}

	function validateFileMeta(fileSpec) {
		if (!isObj(fileSpec)) {
			return {ok: false, code: 'NO_FILE', reason: '未选择本地文件', ext: '', byteSize: 0};
		}
		var name = trimStr(fileSpec.name || '');
		var dot = name.lastIndexOf('.');
		var ext = dot >= 0 ? name.slice(dot + 1).toLowerCase() : '';
		if (!includes(ALLOWED_FILE_EXTS, ext)) {
			return {
				ok: false,
				code: 'UNSUPPORTED_FILE_TYPE',
				reason: '仅支持 .yaml、.yml、.txt 或 .conf 文件',
				ext: ext,
				byteSize: typeof fileSpec.size === 'number' ? fileSpec.size : 0
			};
		}
		var contentStr = typeof fileSpec.content === 'string' ? fileSpec.content : '';
		var contentBytes = typeof fileSpec.content === 'string' ? utf8ByteLength(contentStr) : 0;
		var reportedSize = typeof fileSpec.size === 'number' && isFinite(fileSpec.size) ? Math.floor(fileSpec.size) : contentBytes;
		var effectiveSize = Math.max(reportedSize, contentBytes);

		if (effectiveSize === 0 || (typeof fileSpec.content === 'string' && trimStr(contentStr) === '')) {
			return {
				ok: false,
				code: 'EMPTY_FILE',
				reason: '文件内容为空，无法解析（禁止写入）',
				ext: ext,
				byteSize: effectiveSize
			};
		}
		if (effectiveSize > MAX_FILE_BYTES) {
			return {
				ok: false,
				code: 'FILE_TOO_LARGE',
				reason: '文件大小超过 4 MiB 上限（' + String(effectiveSize) + ' / ' + String(MAX_FILE_BYTES) + ' 字节），拒绝解析且不写入错误日志',
				ext: ext,
				byteSize: effectiveSize,
				limitBytes: MAX_FILE_BYTES
			};
		}
		return {
			ok: true,
			code: 'FILE_META_OK',
			reason: '',
			ext: ext,
			byteSize: effectiveSize,
			limitBytes: MAX_FILE_BYTES
		};
	}

	/* Backend-equivalent size & integrity guard (mirrors ss_node_subscribe.sh 4194304 byte check) */
	function validateBackendFilePayload(payload) {
		var meta = validateFileMeta(payload);
		if (!meta.ok) {
			return {
				ok: false,
				layer: 'backend',
				code: meta.code,
				reason: meta.reason,
				byteSize: meta.byteSize,
				limitBytes: MAX_FILE_BYTES,
				loggedRawContent: false,
				writes: 0
			};
		}
		return {
			ok: true,
			layer: 'backend',
			code: 'BACKEND_SIZE_OK',
			byteSize: meta.byteSize,
			limitBytes: MAX_FILE_BYTES,
			inputDigest: sha256Hex(nstr(payload.content)),
			loggedRawContent: false,
			writes: 0
		};
	}

	function parseLocalFileInternal(fileSpec, opts) {
		opts = isObj(opts) ? opts : {};
		var meta = validateFileMeta(fileSpec);
		var name = isObj(fileSpec) ? trimStr(fileSpec.name || '') : '';
		var content = isObj(fileSpec) && typeof fileSpec.content === 'string' ? fileSpec.content : '';
		var inputDigest = sha256Hex(content);
		if (!meta.ok) {
			return {
				ok: false,
				code: meta.code,
				reason: meta.reason,
				fileName: name,
				fileExt: meta.ext,
				byteSize: meta.byteSize,
				detectedType: meta.ext || 'unknown',
				parseStage: 'rejected',
				inputDigest: inputDigest,
				rows: [],
				summary: {total: 0, added: 0, duplicate: 0, skipped: 0, incompatible: 0, needsFix: 0, failed: 0},
				fourCategoryCounts: {acceptable: 0, duplicate: 0, versionRestricted: 0, needsManualFix: 0},
				canConfirm: false,
				writes: 0,
				loggedRawContent: false
			};
		}
		var backendCheck = validateBackendFilePayload(fileSpec);
		if (!backendCheck.ok) {
			return mergeObj(backendCheck, {
				fileName: name,
				fileExt: meta.ext,
				detectedType: meta.ext,
				parseStage: 'rejected',
				inputDigest: inputDigest,
				rows: [],
				summary: {total: 0, added: 0, duplicate: 0, skipped: 0, incompatible: 0, needsFix: 0, failed: 0},
				fourCategoryCounts: {acceptable: 0, duplicate: 0, versionRestricted: 0, needsManualFix: 0},
				canConfirm: false
			});
		}

		var trimmed = trimStr(content);
		var isWgConfCandidate = meta.ext === 'conf' || (/\[Interface\]/i.test(trimmed) && /(?:PrivateKey|Endpoint)\s*=/i.test(trimmed));
		if (isWgConfCandidate) {
			var wgRes = parseUriBlockInternal(content, mergeObj(opts, {fromFile: true, fileName: name}));
			return mergeObj(wgRes, {
				fileName: name,
				fileExt: meta.ext,
				byteSize: meta.byteSize,
				detectedType: 'wireguard_conf',
				parseStage: wgRes.ok ? 'parsed' : 'parse_failed',
				loggedRawContent: false
			});
		}
		var isYamlCandidate = meta.ext === 'yaml' || meta.ext === 'yml' || /^proxies\s*:/m.test(trimmed);
		if (isYamlCandidate) {
			var yRes = parseClashYamlProxies(content);
			if (!yRes.ok) {
				/* If .txt accidentally failed YAML check, fall back to URI list; for .yaml/.yml report malformed YAML */
				if (meta.ext !== 'txt') {
					var failCode = yRes.code || 'MALFORMED_YAML';
					var failReason = yRes.reason || 'YAML 解析失败（已隐藏原始文件内容）';
					return {
						ok: false,
						code: failCode,
						reason: failReason,
						fileName: name,
						fileExt: meta.ext,
						byteSize: meta.byteSize,
						detectedType: 'clash_yaml',
						parseStage: 'parse_failed',
						inputDigest: inputDigest,
						rows: [{
							rowId: 'row_1',
							lineNo: yRes.line || 1,
							classification: 'failed',
							code: failCode,
							reason: failReason,
							name: '',
							protocolType: null,
							protocolName: '未知',
							server: '',
							port: '',
							sourceFormat: 'yaml',
							fieldEncodings: {},
							capability: null,
							warnings: [],
							sameNameDifferentIdentity: false
						}],
						summary: {total: 1, added: 0, duplicate: 0, skipped: 0, incompatible: 0, needsFix: 0, failed: 1},
						fourCategoryCounts: {acceptable: 0, duplicate: 0, versionRestricted: 0, needsManualFix: 1},
						canConfirm: false,
						writes: 0,
						loggedRawContent: false
					};
				}
			} else {
				var entries = [];
				for (var i = 0; i < yRes.proxies.length; i++) {
					entries.push({
						lineNo: yRes.proxies[i].lineNo,
						sourceFormat: 'yaml',
						parsed: mapClashProxyToNode(yRes.proxies[i].proxy)
					});
				}
				var classified = classifyParsedEntries(entries, opts);
				var canConfirm = classified.summary.added > 0;
				return {
					ok: true,
					code: canConfirm ? 'PARSED_OK' : 'NO_VALID_NODES',
					reason: canConfirm ? 'YAML 解析完成，确认后仅保存可接纳节点' : 'YAML 中无可接纳的有效节点，禁止确认导入',
					fileName: name,
					fileExt: meta.ext,
					byteSize: meta.byteSize,
					detectedType: 'clash_yaml',
					parseStage: 'parsed',
					sourceFormat: 'yaml',
					inputDigest: inputDigest,
					rows: classified.rows,
					summary: classified.summary,
					fourCategoryCounts: classified.fourCategoryCounts,
					canConfirm: canConfirm,
					writes: 0,
					loggedRawContent: false,
					_secrets: classified.secrets
				};
			}
		}

		/* TXT link list (plain URI lines or Base64 bundle) */
		var uRes = parseUriBlockInternal(content, mergeObj(opts, {fromFile: true, fileName: name}));
		return mergeObj(uRes, {
			fileName: name,
			fileExt: meta.ext,
			byteSize: meta.byteSize,
			detectedType: uRes.sourceFormat === 'txt_base64_bundle' ? 'txt_base64_links' : 'txt_uri_links',
			parseStage: uRes.ok ? 'parsed' : 'parse_failed',
			loggedRawContent: false
		});
	}

	function parseLocalFile(fileSpec, opts) {
		var internalRes = parseLocalFileInternal(fileSpec, opts);
		return sanitizeParseOutput(internalRes, opts && opts.secrets);
	}

	/* ---------------- Storage Hydration (Read-Only, Zero Writes, Schema 1 & Schema 2) ---------------- */

	function detectStorageSchema(kv, explicitSchema) {
		if (explicitSchema === 1 || explicitSchema === 2) return explicitSchema;
		if (!isObj(kv)) return 1;
		if (String(kv.fss_data_schema || '') === '2') return 2;
		if (String(kv.fss_data_schema || '') === '1') return 1;
		if (trimStr(kv.fss_node_order || '') !== '') return 2;
		var ks = Object.keys(kv);
		for (var i = 0; i < ks.length; i++) {
			if (/^fss_node_\d+$/.test(ks[i])) return 2;
		}
		return 1;
	}

	function decodeSchema1SecretOnce(rawVal) {
		var s = nstr(rawVal);
		if (!s) return '';
		if (NodeEditor && typeof NodeEditor.decodeStoredSecretOnce === 'function') {
			return NodeEditor.decodeStoredSecretOnce(s, {schema: 1}).text;
		}
		var dec = decodeBase64Utf8Once(s);
		if (dec !== null && !/[\x00-\x08\x0e-\x1f]/.test(dec)) return dec;
		return s;
	}

	function decodeSchema1JsonOnce(rawVal) {
		var s = nstr(rawVal);
		if (!s) return '';
		if (NodeEditor && typeof NodeEditor.decodeStoredJsonOnce === 'function') {
			return NodeEditor.decodeStoredJsonOnce(s, {schema: 1}).text;
		}
		var t = trimStr(s);
		if (t.charAt(0) === '{' || t.charAt(0) === '[') return s;
		var dec = decodeBase64Utf8Once(t);
		return dec !== null ? dec : s;
	}

	function extractExistingNodesFromKv(kv, explicitSchema) {
		kv = isObj(kv) ? kv : {};
		var schema = detectStorageSchema(kv, explicitSchema);
		var nodes = [];
		var keys = Object.keys(kv).sort();
		if (schema === 2) {
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				var m = /^fss_node_(\d+)$/.exec(k);
				if (!m) continue;
				var loc = parseInt(m[1], 10);
				var parsed = parseJsonOrBase64(kv[k]);
				if (!isObj(parsed)) continue;
				var n = deepClone(parsed);
				n.locator = loc;
				n.type = Number(n.type !== undefined ? n.type : 0);
				n.uid = n.uid || ((n._profile_id || 'manual') + ':' + (n._identity || ('loc_' + String(loc))));
				nodes.push(n);
			}
			nodes.sort(function(a, b) { return a.locator - b.locator; });
			return nodes;
		}
		var byLoc = Object.create(null);
		for (var j = 0; j < keys.length; j++) {
			var k1 = keys[j];
			var m1 = /^ssconf_basic_([a-z0-9_]+)_(\d+)$/.exec(k1);
			if (!m1) continue;
			var field = m1[1], loc1 = parseInt(m1[2], 10);
			if (!byLoc[loc1]) byLoc[loc1] = {locator: loc1};
			byLoc[loc1][field] = nstr(kv[k1]);
		}
		var locs = Object.keys(byLoc).map(function(x) { return parseInt(x, 10); }).sort(function(a, b) { return a - b; });
		for (var l = 0; l < locs.length; l++) {
			var rn = byLoc[locs[l]];
			if (rn.type === undefined && !rn.server && !rn.name && !rn.hy2_server && !rn.naive_server && !rn.anytls_server && !rn.tuic_json) continue;
			rn.type = Number(rn.type !== undefined ? rn.type : 0);
			if (rn.password) rn.password = decodeSchema1SecretOnce(rn.password);
			if (rn.naive_pass) rn.naive_pass = decodeSchema1SecretOnce(rn.naive_pass);
			if (rn.tuic_json) {
				rn.tuic_json = decodeSchema1JsonOnce(rn.tuic_json);
				try {
					var tj = JSON.parse(rn.tuic_json);
					if (isObj(tj) && isObj(tj.relay)) {
						if (tj.relay.uuid) rn._tuic_uuid = nstr(tj.relay.uuid);
						if (tj.relay.password) rn._tuic_pass = nstr(tj.relay.password);
					}
				} catch (eTj) {}
			}
			rn.uid = (rn._profile_id || 'manual') + ':' + (rn._identity || ('loc_' + String(rn.locator)));
			nodes.push(rn);
		}
		return nodes;
	}

	function extractRoleSnapshotFromKv(kv) {
		kv = isObj(kv) ? kv : {};
		var shuntRaw = kv.ss_basic_shunt_rules;
		var shuntRules = [];
		if (shuntRaw) {
			var parsed = parseJsonOrBase64(shuntRaw);
			if (Array.isArray(parsed)) shuntRules = parsed;
		}
		var shuntRefs = [];
		for (var i = 0; i < shuntRules.length; i++) {
			var r = shuntRules[i];
			if (!isObj(r)) continue;
			shuntRefs.push({
				id: nstr(r.id || ('rule_' + String(i + 1))),
				target_node_id: nstr(r.target_node_id || ''),
				target_node_identity: nstr(r.target_node_identity || ''),
				dialer_node_id: nstr(r.dialer_node_id || ''),
				enabled: toBool(r.enabled, true)
			});
		}
		return {
			serviceRunning: toBool(kv.ss_basic_enable, false),
			mode: nstr(kv.ss_basic_mode || ''),
			systemNode: nstr(kv.fss_node_current || kv.ssconf_basic_node || ''),
			fallbackNode: nstr(kv.ss_basic_shunt_default_node || ''),
			fallbackFront: nstr(kv.ss_basic_shunt_default_dialer_node || ''),
			ipv6Node: nstr(kv.ss_basic_proxy_ipv6_node || ''),
			webrtcNode: nstr(kv.ss_basic_block_webrtc_node || ''),
			shuntRules: shuntRefs
		};
	}

	/* ---------------- Imports Center State Machine ---------------- */

	function createImportsCenter(options) {
		options = isObj(options) ? options : {};
		var baseKv = isObj(options.kv) ? deepClone(options.kv) : {};
		var edition = options.edition === 'lite' ? 'lite' : (options.pkgType === 'lite' ? 'lite' : 'full');
		var schema = detectStorageSchema(baseKv, options.schema);
		var anytlsUdp = options.anytlsUdp === true || String(baseKv.ss_basic_anytls_udp || '') === '1';
		var nowFn = typeof options.nowMs === 'function' ? options.nowMs : function() { return Date.now(); };
		var onNavigate = typeof options.onNavigate === 'function' ? options.onNavigate : null;
		var draftSession = options.draftSession || null;
		var refsApi = options.refsApi || Refs || null;
		var defaultSubEpoch = {
			bootId: 'B1', wanEpoch: 1, runEpoch: 1,
			savedRevision: typeof options.savedRevision === 'number' ? options.savedRevision : 1,
			loadedRevision: typeof options.savedRevision === 'number' ? options.savedRevision : 1,
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		};
		var subscribeCenter = options.subscribeCenter || (Subscribe && typeof Subscribe.createSubscribeCenter === 'function'
			? Subscribe.createSubscribeCenter({
				edition: edition,
				schema: schema,
				kv: baseKv,
				epoch: defaultSubEpoch,
				loadedNodes: [],
				loadedRefs: [],
				loadedEvidence: {verified: true, loadedRevision: defaultSubEpoch.loadedRevision, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: 'kv_imp'},
				loadedKvDigest: 'kv_imp',
				draftSession: draftSession,
				refsApi: refsApi,
				nowMs: nowFn,
				onNavigate: onNavigate,
				secrets: options.secrets
			})
			: null);

		var loginExecutor = typeof options.loginExecutor === 'function' ? options.loginExecutor : null;
		var syncExecutor = typeof options.syncExecutor === 'function' ? options.syncExecutor : null;

		var savedNodes = Array.isArray(options.nodes) ? deepClone(options.nodes) : extractExistingNodesFromKv(baseKv, schema);
		var initialNodeCount = savedNodes.length;
		var rolesSnapshot = extractRoleSnapshotFromKv(baseKv);
		var serviceRunning = options.serviceRunning !== undefined ? Boolean(options.serviceRunning) : rolesSnapshot.serviceRunning;
		var savedRevision = typeof options.savedRevision === 'number' ? options.savedRevision : 1;
		var loadedRevision = options.loadedRevision !== undefined ? options.loadedRevision : (serviceRunning ? savedRevision : null);

		var initialSource = includes(SOURCE_TABS, options.initialSource) ? options.initialSource : 'uri';
		var returnOrigin = trimStr(options.returnOrigin || options.returnHash || '').replace(/^#/, '');
		if (!returnOrigin) returnOrigin = initialNodeCount === 0 ? 'welcome' : 'nodes';

		var baseSecrets = collectSecretsFromKv(baseKv, options.secrets);
		var runtimeSecrets = [];
		var runtimeSecretSeen = Object.create(null);

		function rememberSecret(s) {
			addSecretToken(runtimeSecrets, runtimeSecretSeen, s);
		}
		function activeSecrets() {
			var out = baseSecrets.slice();
			for (var i = 0; i < runtimeSecrets.length; i++) {
				if (out.indexOf(runtimeSecrets[i]) === -1) out.push(runtimeSecrets[i]);
			}
			if (sslinksEphemeralPassword && sslinksEphemeralPassword.length >= 3 && out.indexOf(sslinksEphemeralPassword) === -1) {
				out.push(sslinksEphemeralPassword);
			}
			return out;
		}

		/* Per-source independent state (switching tabs NEVER discards or submits previous tab) */
		var activeTab = initialSource;
		var planSeq = 0;
		var taskSeq = 0;
		var confirmHistory = Object.create(null);
		var logs = [];
		var listeners = [];

		var uriState = {
			rawText: '',
			inputGeneration: 0,
			inputDigest: sha256Hex(''),
			lastParse: null,
			pendingPlan: null,
			focusRequestCount: 0
		};

		var fileState = {
			via: null, /* 'picker' | 'drop' */
			selectionSeq: 0,
			fileName: '',
			fileExt: '',
			byteSize: 0,
			detectedType: '',
			parseStage: 'idle', /* 'idle' | 'reading' | 'parsed' | 'parse_failed' | 'rejected' */
			rawContent: '',
			inputGeneration: 0,
			inputDigest: sha256Hex(''),
			lastParse: null,
			pendingPlan: null,
			focusRequestCount: 0
		};

		/* Ephemeral in-memory password ONLY for current login submission — NEVER in DOM/VM/storage/logs/drafts! */
		var sslinksEphemeralPassword = '';
		var sslinksAccountProfileMap = Object.create(null);
		var sslinksInFlightLogin = null;
		var sslinksInFlightSync = null;

		/* Seed existing ssLinks profile mapping if already present in subscribeCenter */
		if (subscribeCenter && typeof subscribeCenter.getViewModel === 'function') {
			var initSubVm = subscribeCenter.getViewModel('profiles');
			if (initSubVm && Array.isArray(initSubVm.profiles)) {
				for (var sp = 0; sp < initSubVm.profiles.length; sp++) {
					if (trimStr(initSubVm.profiles[sp].name).toLowerCase() === 'sslinks') {
						sslinksAccountProfileMap['__default__'] = initSubVm.profiles[sp].id;
					}
				}
			}
		}

		var sslinksState = {
			email: '',
			preLoginConfirmed: false,
			scheduleEnabledDefault: true,
			scheduleHourDefault: '3',
			scheduleMinuteDefault: '5',
			loginState: 'idle', /* 'idle' | 'logging_in' | 'logged_in' | 'login_failed' */
			loginError: null,
			syncState: 'idle', /* 'idle' | 'syncing' | 'synced' | 'sync_failed' | 'blocked_expired' */
			syncError: null,
			activeAccountKey: '',
			activeSourceKey: '',
			requestGeneration: 0,
			accountSummary: null,
			profileId: null,
			lastSyncSummary: null,
			discardedStaleCount: 0
		};

		var accounting = {
			uriParses: 0,
			fileParses: 0,
			fileRejections: 0,
			importsConfirmed: 0,
			nodesWritten: 0,
			profilesCreatedFromOneOff: 0,
			sslinksLogins: 0,
			sslinksProfilesCreated: 0,
			sslinksProfileUpdates: 0,
			sslinksSyncs: 0,
			sslinksRetrySyncOnly: 0,
			staleDiscarded: 0,
			writes: 0,
			serviceStarts: 0
		};

		var lastImportResult = null;
		var lastError = null;
		var wizardExited = false;

		function notify() {
			for (var i = 0; i < listeners.length; i++) {
				try { listeners[i](); } catch (e) {}
			}
		}

		function appendLog(scope, level, message) {
			taskSeq += 1;
			var entry = {
				id: 'IMP_LOG_' + String(taskSeq),
				ts: nowFn(),
				scope: scope,
				level: level,
				message: redactText(message, activeSecrets())
			};
			logs.push(entry);
			if (logs.length > 100) logs.shift();
			return entry;
		}

		function normalizeEmailKey(email) {
			return trimStr(email).toLowerCase();
		}

		function nextLocId() {
			var max = 0;
			for (var i = 0; i < savedNodes.length; i++) {
				var l = Number(savedNodes[i].locator);
				if (isFinite(l) && l > max) max = l;
			}
			return max + 1;
		}

		function buildPostImportReturn(wasFirstImport, importedCount) {
			if (wasFirstImport) {
				return {
					behavior: 'first_import_return_welcome',
					isFirstTimeImport: true,
					targetHash: '#welcome',
					params: filterNavParams({source: 'imports', notice: 'first_import_saved'}),
					label: '返回首次配置（#welcome）确认模式与范围',
					serviceStarted: false,
					serviceRunning: serviceRunning,
					requiresSeparateEnableConfirm: true,
					exitKeepsServiceStopped: true,
					rolesUntouched: ['system', 'fallback', 'front', 'shuntRules'],
					importedCount: importedCount
				};
			}
			var retHash = '#' + (returnOrigin === 'profiles' || returnOrigin === 'welcome' || returnOrigin === 'nodes' ? returnOrigin : 'nodes');
			return {
				behavior: 'multi_node_return_caller',
				isFirstTimeImport: false,
				targetHash: retHash,
				params: filterNavParams({source: 'imports', notice: 'import_saved'}),
				label: retHash === '#profiles' ? '返回订阅档案（#profiles）' : (retHash === '#welcome' ? '返回首次配置（#welcome）' : '返回节点库（#nodes）'),
				serviceStarted: false,
				serviceRunning: serviceRunning,
				requiresSeparateEnableConfirm: false,
				exitKeepsServiceStopped: !serviceRunning,
				rolesUntouched: ['system', 'fallback', 'front', 'shuntRules'],
				importedCount: importedCount
			};
		}

		function sanitizeParseResult(res) {
			if (!res) return null;
			var secs = activeSecrets();
			var copy = deepClone(res);
			delete copy._secrets;
			if (Array.isArray(copy.rows)) {
				for (var i = 0; i < copy.rows.length; i++) delete copy.rows[i]._node;
			}
			return redactTree(copy, secs);
		}

		function readConcurrentDraftCount() {
			if (draftSession && typeof draftSession.getDiffModel === 'function') {
				try {
					var dm = draftSession.getDiffModel();
					return dm && typeof dm.count === 'number' ? dm.count : 0;
				} catch (e) {}
			}
			return 0;
		}

		/* ---------------- Tab Switching (Zero Side Effects, Preserves Inputs) ---------------- */

		function setActiveTab(tab) {
			if (!includes(SOURCE_TABS, tab)) return {ok: false, code: 'INVALID_TAB', activeTab: activeTab, writes: 0};
			activeTab = tab;
			lastError = null;
			notify();
			return {ok: true, activeTab: activeTab, writes: 0, submittedPrevious: false};
		}

		function setReturnOrigin(origin) {
			var clean = trimStr(origin).replace(/^#/, '');
			if (clean === 'welcome' || clean === 'nodes' || clean === 'profiles' || clean === 'home') {
				returnOrigin = clean;
				notify();
			}
			return returnOrigin;
		}

		/* ---------------- Source 1: Share Links (URI) ---------------- */

		function setUriInput(text, setOpts) {
			setOpts = isObj(setOpts) ? setOpts : {};
			var nextText = nstr(text);
			if (nextText !== uriState.rawText) {
				uriState.rawText = nextText;
				uriState.inputGeneration += 1;
				uriState.inputDigest = sha256Hex(nextText);
				/* Editing text invalidates any older pending plan without discarding the text! */
				uriState.pendingPlan = null;
				collectSecretsFromText(nextText, runtimeSecrets, runtimeSecretSeen);
			}
			if (!setOpts.silent) notify();
			return {
				ok: true,
				inputGeneration: uriState.inputGeneration,
				inputDigest: uriState.inputDigest,
				writes: 0
			};
		}

		function parseUriInput(overrideText) {
			if (overrideText !== undefined) setUriInput(overrideText, {silent: true});
			if (uriState.inputGeneration === 0) {
				uriState.inputGeneration = 1;
				uriState.inputDigest = sha256Hex(uriState.rawText);
			}
			accounting.uriParses += 1;
			var res = parseUriBlockInternal(uriState.rawText, {
				edition: edition,
				anytlsUdp: anytlsUdp,
				existingNodes: savedNodes,
				secrets: activeSecrets()
			});
			if (Array.isArray(res._secrets)) {
				for (var i = 0; i < res._secrets.length; i++) rememberSecret(res._secrets[i]);
			}
			var gen = uriState.inputGeneration;
			var digest = res.inputDigest;
			var plan = null;
			if (res.canConfirm) {
				planSeq += 1;
				plan = {
					planId: 'IMP_URI_' + String(planSeq),
					source: 'uri',
					inputGeneration: gen,
					inputDigest: digest,
					baseRevision: savedRevision,
					createsProfile: false,
					startsService: false,
					replacesFixedRefs: false,
					summary: deepClone(res.summary),
					fourCategoryCounts: deepClone(res.fourCategoryCounts),
					_rows: res.rows
				};
			}
			uriState.lastParse = mergeObj(res, {inputGeneration: gen, planId: plan ? plan.planId : null});
			uriState.pendingPlan = plan;
			lastError = res.canConfirm ? null : {code: res.code, message: res.reason};
			appendLog('uri', res.canConfirm ? 'info' : 'warn',
				'分享链接解析完成（代次 #' + String(gen) + '）：可接纳 ' + String(res.summary.added) +
				' / 重复 ' + String(res.summary.duplicate) +
				' / 版本受限 ' + String(res.summary.incompatible) +
				' / 待修 ' + String(res.summary.needsFix) +
				' / 失败 ' + String(res.summary.failed));
			notify();
			return mergeObj(sanitizeParseResult(uriState.lastParse), {
				planId: plan ? plan.planId : null,
				inputGeneration: gen,
				createsProfile: false,
				writes: 0
			});
		}

		/* ---------------- Source 2: Local File (Picker & Drag-and-Drop Unified Pipeline) ---------------- */

		function beginFileRead(file, via) {
			var generation = ++fileState.inputGeneration;
			fileState.pendingPlan = null;
			fileState.lastParse = null;
			fileState.rawContent = fileState.inputDigest = '';
			fileState.fileName = trimStr(file.name);
			fileState.fileExt = fileState.detectedType = '';
			fileState.byteSize = file.size;
			fileState.parseStage = 'reading';
			fileState.via = via;
			lastError = null;
			notify();
			return function(content) {
				if (fileState.inputGeneration !== generation || fileState.parseStage !== 'reading') return;
				if (content === null) return cancelImport('file');
				return ingestFile({name: file.name, size: file.size, content: content}, {via: via});
			};
		}

		function ingestFile(fileSpec, ingestOpts) {
			ingestOpts = isObj(ingestOpts) ? ingestOpts : {};
			var via = ingestOpts.via === 'drop' ? 'drop' : 'picker';
			fileState.selectionSeq += 1;
			fileState.inputGeneration += 1;
			var gen = fileState.inputGeneration;
			fileState.via = via;
			/* Replacing or re-selecting a file ALWAYS invalidates any older pending plan! */
			fileState.pendingPlan = null;

			var res = parseLocalFileInternal(fileSpec, {
				edition: edition,
				anytlsUdp: anytlsUdp,
				existingNodes: savedNodes,
				secrets: activeSecrets()
			});
			if (Array.isArray(res._secrets)) {
				for (var i = 0; i < res._secrets.length; i++) rememberSecret(res._secrets[i]);
			}

			fileState.fileName = res.fileName || (isObj(fileSpec) ? trimStr(fileSpec.name || '') : '');
			fileState.fileExt = res.fileExt || '';
			fileState.byteSize = res.byteSize || 0;
			fileState.detectedType = res.detectedType || '';
			fileState.parseStage = res.parseStage || (res.ok ? 'parsed' : 'rejected');
			fileState.inputDigest = res.inputDigest || sha256Hex('');
			fileState.rawContent = (res.ok && isObj(fileSpec) && typeof fileSpec.content === 'string') ? fileSpec.content : '';

			if (!res.ok) accounting.fileRejections += 1;
			else accounting.fileParses += 1;

			var plan = null;
			if (res.ok && res.canConfirm) {
				planSeq += 1;
				plan = {
					planId: 'IMP_FILE_' + String(planSeq),
					source: 'file',
					via: via,
					fileName: fileState.fileName,
					inputGeneration: gen,
					inputDigest: res.inputDigest,
					baseRevision: savedRevision,
					createsProfile: false,
					startsService: false,
					replacesFixedRefs: false,
					summary: deepClone(res.summary),
					fourCategoryCounts: deepClone(res.fourCategoryCounts),
					_rows: res.rows
				};
			}
			fileState.lastParse = mergeObj(res, {
				via: via,
				selectionSeq: fileState.selectionSeq,
				inputGeneration: gen,
				planId: plan ? plan.planId : null
			});
			fileState.pendingPlan = plan;
			lastError = (res.ok && res.canConfirm) ? null : {code: res.code, message: res.reason};

			/* NEVER log raw file contents — log only metadata, counts, and sanitized stage! */
			appendLog('file', (res.ok && res.canConfirm) ? 'info' : 'warn',
				'本地文件[' + via + '] ' + (fileState.fileName || '未命名') + '（' + String(fileState.byteSize) + ' B，代次 #' + String(gen) + '，阶段：' + fileState.parseStage + '）：' +
				(res.ok ? ('可接纳 ' + String(res.summary.added) + ' / 重复 ' + String(res.summary.duplicate) + ' / 受限 ' + String(res.summary.incompatible) + ' / 失败 ' + String(res.summary.failed)) : res.code));
			notify();
			return mergeObj(sanitizeParseResult(fileState.lastParse), {
				planId: plan ? plan.planId : null,
				via: via,
				selectionSeq: fileState.selectionSeq,
				inputGeneration: gen,
				createsProfile: false,
				writes: 0
			});
		}

		/* ---------------- Confirm / Cancel / Return-to-Fix for URI & File Imports ---------------- */

		function cancelImport(source) {
			var src = source === 'file' ? 'file' : (source === 'uri' ? 'uri' : activeTab);
			if (src === 'uri') {
				uriState.pendingPlan = null;
				uriState.lastParse = null;
			} else if (src === 'file') {
				fileState.pendingPlan = null;
				fileState.lastParse = null;
				fileState.parseStage = 'idle';
			}
			lastError = null;
			appendLog(src, 'info', '已取消导入（0 次写入，不创建订阅档案，保留可编辑输入）');
			notify();
			return {
				ok: true,
				cancelled: true,
				source: src,
				writes: 0,
				profilesCreated: 0,
				serviceRunning: serviceRunning,
				editableInputPreserved: src === 'uri' ? (uriState.rawText.length > 0) : Boolean(fileState.fileName)
			};
		}

		function returnToFix(source) {
			var src = source === 'file' ? 'file' : 'uri';
			activeTab = src;
			if (src === 'uri') uriState.focusRequestCount += 1;
			else fileState.focusRequestCount += 1;
			notify();
			return redactTree({
				ok: true,
				source: src,
				writes: 0,
				editableInputPreserved: true,
				failedLines: getFailedLinesForSource(src)
			}, activeSecrets());
		}

		function getFailedLinesForSource(src) {
			var p = src === 'file' ? fileState.lastParse : uriState.lastParse;
			if (!p || !Array.isArray(p.rows)) return [];
			var secs = activeSecrets();
			var out = [];
			for (var i = 0; i < p.rows.length; i++) {
				var r = p.rows[i];
				if (r.classification === 'needs_fix' || r.classification === 'failed') {
					out.push({lineNo: r.lineNo, code: r.code, reason: redactText(r.reason, secs)});
				}
			}
			return out;
		}

		function buildRefsGraphSignature() {
			if (!refsApi || typeof refsApi.buildUsageGraph !== 'function') return null;
			var refNodes = [];
			for (var i = 0; i < savedNodes.length; i++) {
				var sn = savedNodes[i];
				refNodes.push({
					locator: Number(sn.locator),
					uid: sn.uid || ('manual:' + String(sn.locator)),
					identity: sn._identity || ('id_' + String(sn.locator)),
					source: sn._profile_id || sn.source || 'manual',
					type: Number(sn.type || 0),
					state: 'ready'
				});
			}
			var refList = [];
			if (rolesSnapshot.systemNode && /^[1-9]\d*$/.test(rolesSnapshot.systemNode)) {
				refList.push({owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: null, locator: parseInt(rolesSnapshot.systemNode, 10), front: 'inherit', frontUid: null});
			}
			if (rolesSnapshot.fallbackNode && /^[1-9]\d*$/.test(rolesSnapshot.fallbackNode)) {
				refList.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: null, locator: parseInt(rolesSnapshot.fallbackNode, 10), front: rolesSnapshot.fallbackFront ? 'fixed' : 'inherit', frontUid: null});
			}
			for (var r = 0; r < rolesSnapshot.shuntRules.length; r++) {
				var sr = rolesSnapshot.shuntRules[r];
				if (sr.target_node_id && /^[1-9]\d*$/.test(sr.target_node_id)) {
					refList.push({owner: sr.id, role: 'service', family: '4', active: sr.enabled, binding: 'fixed', uid: null, locator: parseInt(sr.target_node_id, 10), front: 'inherit', frontUid: null});
				}
			}
			try {
				var g = refsApi.buildUsageGraph({nodes: refNodes, refs: refList, extras: {}, fronts: {}, kvFlags: {mode: rolesSnapshot.mode}}, {}, anytlsUdp ? '1' : '0', edition);
				return JSON.stringify(g.paths);
			} catch (e) {
				return null;
			}
		}

		function confirmImport(opts) {
			opts = isObj(opts) ? opts : {};
			var src = opts.source === 'file' ? 'file' : (opts.source === 'uri' ? 'uri' : activeTab);
			if (src !== 'uri' && src !== 'file') {
				return {ok: false, code: 'INVALID_IMPORT_SOURCE', writes: 0};
			}
			var st = src === 'file' ? fileState : uriState;
			var plan = st.pendingPlan;

			if (!plan) {
				var hasPrevParse = Boolean(st.lastParse);
				var errCode = hasPrevParse && st.lastParse.summary && st.lastParse.summary.added === 0 ? 'NO_VALID_NODES' : 'INPUT_CHANGED';
				var errMsg = errCode === 'NO_VALID_NODES'
					? '当前无有效可导入节点，禁止确认写入'
					: '输入已在确认前发生变化或尚未解析，请重新解析后再确认（零写入）';
				lastError = {code: errCode, message: errMsg};
				notify();
				return {ok: false, code: errCode, reason: errMsg, writes: 0, affectedRequestOnly: true, profilesCreated: 0};
			}

			/* Generation & SHA-256 Digest Guard: reject stale confirmations after file replacement or text edit! */
			if (opts.planId && opts.planId !== plan.planId) {
				var stalePlanErr = {ok: false, code: 'INPUT_CHANGED', reason: '确认计划已过期（输入或文件已被替换），拒绝旧请求写入', writes: 0, affectedRequestOnly: true, profilesCreated: 0};
				lastError = {code: stalePlanErr.code, message: stalePlanErr.reason};
				notify();
				return stalePlanErr;
			}
			if (opts.inputGeneration !== undefined && Number(opts.inputGeneration) !== st.inputGeneration) {
				var staleGenErr = {ok: false, code: 'INPUT_CHANGED', reason: '输入代次已更新，已拒绝过期确认请求（仅影响当前请求，零写入）', writes: 0, affectedRequestOnly: true, profilesCreated: 0};
				lastError = {code: staleGenErr.code, message: staleGenErr.reason};
				notify();
				return staleGenErr;
			}
			if (opts.inputDigest && opts.inputDigest !== st.inputDigest) {
				var staleDigErr = {ok: false, code: 'INPUT_CHANGED', reason: '输入摘要不匹配（文件或内容在确认前被替换），拒绝写入', writes: 0, affectedRequestOnly: true, profilesCreated: 0};
				lastError = {code: staleDigErr.code, message: staleDigErr.reason};
				notify();
				return staleDigErr;
			}
			if (plan.inputGeneration !== st.inputGeneration || plan.inputDigest !== st.inputDigest) {
				var misErr = {ok: false, code: 'INPUT_CHANGED', reason: '待确认计划与当前输入摘要不一致，拒绝写入', writes: 0, affectedRequestOnly: true, profilesCreated: 0};
				lastError = {code: misErr.code, message: misErr.reason};
				notify();
				return misErr;
			}

			/* Idempotent double-click guard on planId */
			if (own(confirmHistory, plan.planId)) {
				return redactTree(mergeObj(confirmHistory[plan.planId], {idempotentReplay: true}), activeSecrets());
			}

			var validRows = [];
			var skippedRows = [];
			for (var i = 0; i < plan._rows.length; i++) {
				var row = plan._rows[i];
				if (row.classification === 'added' && row._node) {
					validRows.push(row);
				} else {
					skippedRows.push({
						rowId: row.rowId,
						lineNo: row.lineNo,
						classification: row.classification,
						code: row.code,
						reason: row.reason
					});
				}
			}
			if (validRows.length === 0) {
				lastError = {code: 'NO_VALID_NODES', message: '没有可接纳的有效节点，禁止确认导入'};
				notify();
				return {ok: false, code: 'NO_VALID_NODES', reason: lastError.message, writes: 0, profilesCreated: 0};
			}

			var wasFirstImport = savedNodes.length === 0;
			var importedSummaries = [];
			var rolesBefore = JSON.stringify(rolesSnapshot);
			var refsPathsBefore = buildRefsGraphSignature();

			for (var v = 0; v < validRows.length; v++) {
				var vr = validRows[v];
				var loc = nextLocId();
				var storedNode = deepClone(vr._node);
				storedNode.locator = loc;
				storedNode.source = 'manual';
				storedNode._profile_id = '';
				storedNode._identity = vr.identity;
				storedNode.uid = 'manual:' + vr.identity;
				savedNodes.push(storedNode);
				importedSummaries.push({
					locator: loc,
					uid: storedNode.uid,
					name: vr.name,
					protocolType: vr.protocolType,
					protocolName: vr.protocolName,
					server: vr.server,
					port: vr.port,
					connectionDigest: vr.connectionDigest,
					credentialDigest: vr.credentialDigest,
					fieldEncodings: vr.fieldEncodings
				});
			}

			savedRevision += 1;
			accounting.importsConfirmed += 1;
			accounting.nodesWritten += importedSummaries.length;
			accounting.writes += importedSummaries.length;

			/* Assert invariants: zero service start, zero role mutation, zero profile creation for one-off imports! */
			var refsPathsAfter = buildRefsGraphSignature();
			var rolesUnchanged = (JSON.stringify(rolesSnapshot) === rolesBefore) &&
				(refsPathsBefore === null || refsPathsBefore === refsPathsAfter);
			var retInfo = buildPostImportReturn(wasFirstImport, importedSummaries.length);

			var result = {
				ok: true,
				planId: plan.planId,
				source: src,
				mode: opts.mode || 'valid_only',
				inputGeneration: plan.inputGeneration,
				inputDigest: plan.inputDigest,
				savedRevision: savedRevision,
				loadedRevision: loadedRevision,
				importedCount: importedSummaries.length,
				skippedCount: skippedRows.length,
				writes: importedSummaries.length,
				profilesCreated: 0,
				serviceStarted: false,
				serviceRunning: serviceRunning,
				rolesUnchanged: rolesUnchanged,
				refsGraphVerified: refsPathsBefore !== null,
				concurrentDraftsUntouched: true,
				concurrentDraftCount: readConcurrentDraftCount(),
				rolesSnapshot: deepClone(rolesSnapshot),
				importedNodes: importedSummaries,
				skippedRows: skippedRows,
				postImportReturn: retInfo,
				links: [
					{label: retInfo.label, hash: retInfo.targetHash, params: retInfo.params},
					{label: '前往节点库（#nodes）', hash: '#nodes', params: filterNavParams({source: 'imports', notice: 'import_saved'})},
					{label: '前往订阅档案（#profiles）', hash: '#profiles', params: filterNavParams({source: 'imports'})},
					{label: '查看历史与日志（#logs）', hash: '#logs', params: filterNavParams({source: 'imports'})}
				]
			};

			confirmHistory[plan.planId] = deepClone(result);
			lastImportResult = deepClone(result);
			st.pendingPlan = null;
			lastError = null;
			appendLog(src, 'info',
				'确认导入完成（计划 ' + plan.planId + '）：新增节点 ' + String(importedSummaries.length) +
				'，跳过/受限/失败 ' + String(skippedRows.length) +
				'，建档 0，服务启停保持不变（' + (serviceRunning ? '运行中' : '停用') + '）');
			notify();
			return redactTree(result, activeSecrets());
		}

		function exitWizard() {
			wizardExited = true;
			notify();
			return {
				ok: true,
				wizardExited: true,
				serviceRunning: serviceRunning,
				serviceStarted: false,
				writes: 0
			};
		}

		/* ---------------- Source 3: ssLinks Login + Real #98 Profile Integration ---------------- */

		function setSsLinksEmail(email, setOpts) {
			setOpts = isObj(setOpts) ? setOpts : {};
			sslinksState.email = trimStr(email);
			if (!setOpts.silent) notify();
			return {ok: true, writes: 0};
		}

		function setSsLinksPassword(pw) {
			/* Strictly ephemeral in-memory ONLY! Never triggers DOM value echo or storage write. */
			sslinksEphemeralPassword = nstr(pw);
			if (sslinksEphemeralPassword.length >= 3) rememberSecret(sslinksEphemeralPassword);
			return {ok: true, hasPassword: sslinksEphemeralPassword.length > 0, persisted: false, writes: 0};
		}

		function clearSsLinksEphemeralPassword() {
			sslinksEphemeralPassword = '';
			return {cleared: true};
		}

		function setSsLinksPreLoginConfirmed(confirmed) {
			sslinksState.preLoginConfirmed = Boolean(confirmed);
			if (sslinksState.preLoginConfirmed && lastError && lastError.code === 'PRELOGIN_CONFIRM_REQUIRED') {
				lastError = null;
			}
			notify();
			return {ok: true, preLoginConfirmed: sslinksState.preLoginConfirmed, writes: 0};
		}

		function switchSsLinksAccount() {
			/* Immediately clear password and advance generation so all older in-flight responses are discarded! */
			clearSsLinksEphemeralPassword();
			sslinksState.requestGeneration += 1;
			sslinksInFlightLogin = null;
			sslinksInFlightSync = null;
			sslinksState.email = '';
			sslinksState.activeAccountKey = '';
			sslinksState.activeSourceKey = '';
			sslinksState.loginState = 'idle';
			sslinksState.loginError = null;
			sslinksState.syncState = 'idle';
			sslinksState.syncError = null;
			sslinksState.accountSummary = null;
			sslinksState.profileId = null;
			sslinksState.lastSyncSummary = null;
			lastError = null;
			appendLog('sslinks', 'info', '已切换 ssLinks 账号：口令已清理，旧请求代次已隔离（代次 #' + String(sslinksState.requestGeneration) + '）');
			notify();
			return {
				ok: true,
				passwordCleared: true,
				requestGeneration: sslinksState.requestGeneration,
				writes: 0
			};
		}

		function resolveUnredactedProfileId(row, fallbackPid) {
			if (row && row.id && row.id.indexOf('[redacted]') === -1) return row.id;
			var rawIds = trimStr(baseKv.ss_subprof_ids || '').split(/[\s,]+/);
			for (var ri = 0; ri < rawIds.length; ri++) {
				var cid = trimStr(rawIds[ri]);
				if (!cid) continue;
				if (cid === fallbackPid) return cid;
				var pRaw = parseJsonOrBase64(baseKv['ss_subprof_' + cid]);
				if (isObj(pRaw) && row && trimStr(pRaw.name) === trimStr(row.name)) return cid;
			}
			return fallbackPid;
		}

		function findOrUpsertSsLinksProfileInSubscribe(accountKey, subUrl, subOpts) {
			subOpts = isObj(subOpts) ? subOpts : {};
			if (!subscribeCenter) {
				return {ok: false, code: 'SUBSCRIBE_CENTER_UNAVAILABLE', reason: '订阅档案模块（#98）未就绪'};
			}
			var profId = 'sslinks_' + shortDigest(accountKey).slice(0, 8);
			var profName = 'ssLinks (' + maskEmailForDisplay(accountKey) + ')';
			var subVm = subscribeCenter.getViewModel('profiles');
			var profList = (subVm && Array.isArray(subVm.profiles)) ? subVm.profiles : [];
			var existingRow = null;
			var resolvedPid = null;

			/* 1. Check in-memory account map, 2. Deterministic account profId (survives reload!),
			 * 3. Account-scoped name, 4. Legacy single 'ssLinks' profile not claimed by another account. */
			var mappedPid = own(sslinksAccountProfileMap, accountKey) ? sslinksAccountProfileMap[accountKey] : null;
			var i;
			if (mappedPid) {
				for (i = 0; i < profList.length; i++) {
					if (resolveUnredactedProfileId(profList[i], mappedPid) === mappedPid) {
						existingRow = profList[i];
						resolvedPid = mappedPid;
						break;
					}
				}
			}
			if (!existingRow) {
				for (i = 0; i < profList.length; i++) {
					var candId = resolveUnredactedProfileId(profList[i], '');
					if (candId === profId || trimStr(profList[i].name) === profName) {
						existingRow = profList[i];
						resolvedPid = resolveUnredactedProfileId(profList[i], profId);
						break;
					}
				}
			}
			if (!existingRow) {
				var claimed = Object.create(null);
				var mks = Object.keys(sslinksAccountProfileMap);
				for (var mk = 0; mk < mks.length; mk++) {
					if (mks[mk] !== '__default__') claimed[sslinksAccountProfileMap[mks[mk]]] = true;
				}
				for (i = 0; i < profList.length; i++) {
					var legId = resolveUnredactedProfileId(profList[i], profId);
					if (trimStr(profList[i].name).toLowerCase() === 'sslinks' && !own(claimed, legId)) {
						existingRow = profList[i];
						resolvedPid = legId;
						break;
					}
				}
			}

			var nextUrlDigest = 'url:' + shortDigest(subUrl);

			if (existingRow && resolvedPid) {
				sslinksAccountProfileMap[accountKey] = resolvedPid;
				/* Check if URL changed via #98 preview diff: update ONLY url so manually edited schedule & filter settings are NEVER overwritten! */
				var prevUpd = subscribeCenter.previewSaveProfile(resolvedPid, {url: subUrl});
				if (!prevUpd.ok) {
					return {ok: false, code: prevUpd.code || 'PROFILE_UPDATE_FAILED', reason: '更新 ssLinks 订阅地址预览失败'};
				}
				var urlActuallyChanged = false;
				if (Array.isArray(prevUpd.changes)) {
					for (var c = 0; c < prevUpd.changes.length; c++) {
						if (prevUpd.changes[c].field === 'submgr_profile_url') { urlActuallyChanged = true; break; }
					}
				}
				if (!urlActuallyChanged) {
					subscribeCenter.cancelPreview();
					return {
						ok: true,
						created: false,
						updatedUrlOnly: false,
						preservedManualSettings: true,
						profileId: resolvedPid,
						urlDigest: existingRow.urlDigest || nextUrlDigest
					};
				}
				sslinksReqSeq += 1;
				var confUpd = subscribeCenter.confirmSaveProfile(prevUpd.planId, {
					requestId: 'SSL_UPD_' + String(sslinksReqSeq) + '_' + String(sslinksState.requestGeneration),
					inputDigest: prevUpd.inputDigest
				});
				if (!confUpd.ok) {
					return {ok: false, code: confUpd.code || 'PROFILE_UPDATE_FAILED', reason: '更新 ssLinks 订阅地址确认失败'};
				}
				accounting.sslinksProfileUpdates += 1;
				accounting.writes += 1;
				return {
					ok: true,
					created: false,
					updatedUrlOnly: true,
					preservedManualSettings: true,
					profileId: resolvedPid,
					urlDigest: nextUrlDigest
				};
			}

			/* Create ONE new independent managed profile in #98 */
			var prevNew = subscribeCenter.previewSaveProfile(null, {
				id: profId,
				name: profName,
				url: subUrl,
				enabled: true,
				subscribe_mode: '2',
				download_policy: 'auto',
				ua_mode: 'custom',
				ua_custom: 'fancyss_sslinks',
				exclude: '',
				include: '',
				allow_insecure: false,
				schedule_enabled: sslinksState.scheduleEnabledDefault,
				schedule_type: '1',
				schedule_hour: sslinksState.scheduleHourDefault,
				schedule_minute: sslinksState.scheduleMinuteDefault
			});
			if (!prevNew.ok) {
				return {ok: false, code: prevNew.code || 'PROFILE_CREATE_FAILED', reason: '创建 ssLinks 独立档案预览失败'};
			}
			sslinksReqSeq += 1;
			var confNew = subscribeCenter.confirmSaveProfile(prevNew.planId, {
				requestId: 'SSL_NEW_' + String(sslinksReqSeq) + '_' + String(sslinksState.requestGeneration),
				inputDigest: prevNew.inputDigest
			});
			if (!confNew.ok) {
				return {ok: false, code: confNew.code || 'PROFILE_CREATE_FAILED', reason: '创建 ssLinks 独立档案确认失败'};
			}
			sslinksAccountProfileMap[accountKey] = profId;
			accounting.sslinksProfilesCreated += 1;
			accounting.writes += 1;
			return {
				ok: true,
				created: true,
				updatedUrlOnly: false,
				preservedManualSettings: true,
				profileId: profId,
				urlDigest: nextUrlDigest
			};
		}

		function submitSsLinksLogin(submitOpts) {
			submitOpts = isObj(submitOpts) ? submitOpts : {};
			var email = submitOpts.email !== undefined ? trimStr(submitOpts.email) : sslinksState.email;
			var password = submitOpts.password !== undefined ? nstr(submitOpts.password) : sslinksEphemeralPassword;
			if (submitOpts.confirmAutoProfile === true) sslinksState.preLoginConfirmed = true;
			sslinksState.email = email;
			if (password.length >= 3) rememberSecret(password);

			if (!sslinksState.preLoginConfirmed) {
				var preErr = {
					ok: false,
					code: 'PRELOGIN_CONFIRM_REQUIRED',
					reason: '登录前请先确认自动创建/更新独立 ssLinks 订阅档案、计划与同步范围',
					writes: 0
				};
				lastError = {code: preErr.code, message: preErr.reason};
				notify();
				return preErr;
			}
			if (!email || !password) {
				var credErr = {ok: false, code: 'MISSING_CREDENTIALS', reason: '请填写 ssLinks 邮箱与密码', writes: 0};
				sslinksState.loginState = 'login_failed';
				sslinksState.loginError = credErr;
				lastError = {code: credErr.code, message: credErr.reason};
				notify();
				return credErr;
			}

			/* Duplicate-click guard: never submit a second login while one is in-flight! */
			if (sslinksState.loginState === 'logging_in' && sslinksInFlightLogin) {
				return {
					ok: false,
					code: 'LOGIN_IN_FLIGHT',
					reason: '正在登录中，请勿重复点击',
					duplicateClickBlocked: true,
					requestGeneration: sslinksInFlightLogin.requestGeneration,
					writes: 0
				};
			}

			var accountKey = normalizeEmailKey(email);
			var sourceKey = 'sslinks:' + shortDigest(accountKey);
			sslinksState.requestGeneration += 1;
			var gen = sslinksState.requestGeneration;
			sslinksState.activeAccountKey = accountKey;
			sslinksState.activeSourceKey = sourceKey;
			sslinksState.loginState = 'logging_in';
			sslinksState.loginError = null;
			sslinksState.syncError = null;
			lastError = null;
			accounting.sslinksLogins += 1;

			var requestToken = {
				requestGeneration: gen,
				accountKey: accountKey,
				sourceKey: sourceKey
			};
			sslinksInFlightLogin = requestToken;

			/* Pass ephemeral password ONLY to the executor (never stored in state/logs/DOM), then clear immediately! */
			var ephemeralForCall = password;
			clearSsLinksEphemeralPassword();

			appendLog('sslinks', 'info', '发起 ssLinks 登录请求（账号 ' + maskEmailForDisplay(email) + '，代次 #' + String(gen) + '）');
			notify();

			if (loginExecutor && submitOpts.deferSettlement !== true) {
				var execResp;
				try {
					execResp = loginExecutor({
						email: email,
						password: ephemeralForCall,
						requestGeneration: gen,
						accountKey: accountKey,
						sourceKey: sourceKey
					});
				} catch (eExec) {
					execResp = {ok: false, code: 'LOGIN_TRANSPORT_ERROR', reason: 'ssLinks 登录请求异常'};
				}
				ephemeralForCall = '';
				if (execResp && typeof execResp.then === 'function') {
					return {
						ok: true,
						pending: true,
						requestToken: deepClone(requestToken),
						promise: execResp.then(function(r) {
							return settleSsLinksLogin(requestToken, r, submitOpts);
						}, function() {
							return settleSsLinksLogin(requestToken, {ok: false, code: 'LOGIN_TIMEOUT', reason: 'ssLinks 登录超时，请重试'}, submitOpts);
						})
					};
				}
				return settleSsLinksLogin(requestToken, execResp, submitOpts);
			}
			ephemeralForCall = '';
			return {
				ok: true,
				pending: true,
				requestToken: deepClone(requestToken),
				passwordCleared: sslinksEphemeralPassword === '',
				writes: 0
			};
		}

		function settleSsLinksLogin(requestToken, response, settleOpts) {
			settleOpts = isObj(settleOpts) ? settleOpts : {};
			clearSsLinksEphemeralPassword();
			var tok = isObj(requestToken) ? requestToken : {};
			if (tok.requestGeneration !== sslinksState.requestGeneration ||
				tok.accountKey !== sslinksState.activeAccountKey ||
				tok.sourceKey !== sslinksState.activeSourceKey) {
				sslinksState.discardedStaleCount += 1;
				accounting.staleDiscarded += 1;
				appendLog('sslinks', 'warn', '已丢弃迟到的旧账号/旧代次 ssLinks 登录响应（代次 #' + String(tok.requestGeneration || 0) + '）');
				notify();
				return {
					ok: false,
					discarded: true,
					code: 'STALE_REQUEST_DISCARDED',
					reason: '旧账号或旧代次登录响应迟到，已安全丢弃（不建档、不覆盖当前状态）',
					writes: 0,
					profileCreated: false
				};
			}

			sslinksInFlightLogin = null;
			var resp = isObj(response) ? response : {ok: false, code: 'INVALID_RESPONSE', reason: '登录返回无效'};
			if (resp.auth_data) rememberSecret(nstr(resp.auth_data));
			if (resp.subscribe_url) {
				rememberSecret(nstr(resp.subscribe_url));
				collectSecretsFromText(nstr(resp.subscribe_url), runtimeSecrets, runtimeSecretSeen);
			}
			if (resp.sub_bak_url) {
				rememberSecret(nstr(resp.sub_bak_url));
				collectSecretsFromText(nstr(resp.sub_bak_url), runtimeSecrets, runtimeSecretSeen);
			}

			if (!resp.ok) {
				var errCode = trimStr(resp.code || (resp.timeout ? 'LOGIN_TIMEOUT' : 'AUTH_FAILED'));
				var errReason = redactText(resp.reason || resp.message || '登录失败，请检查账号或密码', activeSecrets());
				sslinksState.loginState = 'login_failed';
				sslinksState.loginError = {code: errCode, message: errReason};
				lastError = sslinksState.loginError;
				appendLog('sslinks', 'error', 'ssLinks 登录失败 [' + errCode + ']：' + errReason);
				notify();
				return redactTree({
					ok: false,
					loginState: 'login_failed',
					syncState: sslinksState.syncState,
					code: errCode,
					reason: errReason,
					writes: 0,
					profileCreated: false
				}, activeSecrets());
			}

			var subUrl = trimStr(resp.subscribe_url || resp.sub_bak_url || '');
			if (!subUrl) {
				sslinksState.loginState = 'logged_in';
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: 'NO_SUBSCRIBE_URL', message: '登录成功，但账号未返回有效订阅地址'};
				notify();
				return redactTree({
					ok: false,
					loginState: 'logged_in',
					syncState: 'sync_failed',
					code: 'NO_SUBSCRIBE_URL',
					reason: sslinksState.syncError.message,
					writes: 0,
					profileCreated: false
				}, activeSecrets());
			}

			var profRes = findOrUpsertSsLinksProfileInSubscribe(tok.accountKey, subUrl, settleOpts);
			if (!profRes.ok) {
				sslinksState.loginState = 'logged_in';
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: profRes.code, message: profRes.reason};
				notify();
				return redactTree({
					ok: false,
					loginState: 'logged_in',
					syncState: 'sync_failed',
					code: profRes.code,
					reason: profRes.reason,
					writes: 0
				}, activeSecrets());
			}

			var totalBytes = Number(resp.transfer_enable || 0);
			var usedBytes = Number(resp.transfer_used !== undefined ? resp.transfer_used : (Number(resp.u || 0) + Number(resp.d || 0)));
			var remainBytes = totalBytes > usedBytes ? (totalBytes - usedBytes) : 0;
			var expired = resp.expired === true || (Number(resp.expired_at || 0) > 0 && Number(resp.expired_at) * 1000 < nowFn());
			var syncAllowed = resp.sync_allowed !== undefined ? Boolean(resp.sync_allowed) : !expired;

			sslinksState.loginState = 'logged_in';
			sslinksState.loginError = null;
			sslinksState.profileId = profRes.profileId;
			sslinksState.accountSummary = {
				emailMasked: maskEmailForDisplay(resp.email || sslinksState.email),
				planName: trimStr(resp.plan_name || (isObj(resp.plan) ? resp.plan.name : '') || 'ssLinks'),
				expiredAt: Number(resp.expired_at || 0),
				expiredAtFormatted: formatEpochDateTime(Number(resp.expired_at || 0)),
				expired: expired,
				syncAllowed: syncAllowed,
				transferUsed: usedBytes,
				transferEnable: totalBytes,
				transferRemaining: remainBytes,
				urlMasked: maskUrlForDisplay(subUrl, activeSecrets()),
				profileId: profRes.profileId
			};

			appendLog('sslinks', 'info',
				'ssLinks 登录成功：档案 ' + profRes.profileId + (profRes.created ? '（新建独立档案）' : (profRes.updatedUrlOnly ? '（仅更新链接，保留手工计划与过滤）' : '（复核已有档案，零重复建档）')));

			if (!syncAllowed) {
				sslinksState.syncState = 'blocked_expired';
				sslinksState.syncError = {code: 'PLAN_EXPIRED', message: '登录成功，但套餐已过期，已停止自动同步'};
				notify();
				return redactTree({
					ok: true,
					loginState: 'logged_in',
					syncState: 'blocked_expired',
					profileId: profRes.profileId,
					profileCreated: profRes.created,
					updatedUrlOnly: profRes.updatedUrlOnly,
					preservedManualSettings: profRes.preservedManualSettings,
					accountSummary: sslinksState.accountSummary,
					canRetrySyncOnly: false
				}, activeSecrets());
			}

			/* Auto-trigger sync phase unless caller explicitly defers sync settlement */
			if (settleOpts.autoSync !== false && (settleOpts.incomingSpec !== undefined || syncExecutor)) {
				return triggerSsLinksSync({
					incomingSpec: settleOpts.incomingSpec,
					deferSettlement: settleOpts.deferSyncSettlement === true,
					isRetryOnly: false,
					profileResult: profRes
				});
			}

			sslinksState.syncState = 'idle';
			notify();
			return redactTree({
				ok: true,
				loginState: 'logged_in',
				syncState: 'idle',
				profileId: profRes.profileId,
				profileCreated: profRes.created,
				updatedUrlOnly: profRes.updatedUrlOnly,
				preservedManualSettings: profRes.preservedManualSettings,
				accountSummary: sslinksState.accountSummary,
				canRetrySyncOnly: true
			}, activeSecrets());
		}

		function triggerSsLinksSync(syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			if (sslinksState.loginState !== 'logged_in' || !sslinksState.profileId) {
				return {ok: false, code: 'NOT_LOGGED_IN', reason: '请先登录 ssLinks', writes: 0};
			}
			if (sslinksState.syncState === 'syncing' && sslinksInFlightSync) {
				return {ok: false, code: 'SYNC_IN_FLIGHT', reason: '订阅同步正在执行中，请勿重复点击', duplicateClickBlocked: true, writes: 0};
			}
			var tok = {
				requestGeneration: sslinksState.requestGeneration,
				accountKey: sslinksState.activeAccountKey,
				sourceKey: sslinksState.activeSourceKey,
				profileId: sslinksState.profileId,
				isRetryOnly: syncOpts.isRetryOnly === true
			};
			sslinksInFlightSync = tok;
			sslinksState.syncState = 'syncing';
			sslinksState.syncError = null;
			accounting.sslinksSyncs += 1;
			if (tok.isRetryOnly) accounting.sslinksRetrySyncOnly += 1;
			notify();

			if (syncOpts.deferSettlement === true) {
				return {
					ok: true,
					pending: true,
					loginState: sslinksState.loginState,
					syncState: 'syncing',
					requestToken: deepClone(tok),
					passwordRequired: false,
					profileId: sslinksState.profileId
				};
			}

			var incoming = syncOpts.incomingSpec;
			if (incoming === undefined && syncExecutor) {
				try {
					incoming = syncExecutor({
						profileId: sslinksState.profileId,
						accountKey: sslinksState.activeAccountKey,
						requestGeneration: sslinksState.requestGeneration
					});
				} catch (eSync) {
					incoming = {status: 'failed', code: 'SYNC_TRANSPORT_ERROR', reason: '订阅拉取失败'};
				}
			}
			if (incoming && typeof incoming.then === 'function') {
				return {
					ok: true,
					pending: true,
					requestToken: deepClone(tok),
					promise: incoming.then(function(r) {
						return settleSsLinksSync(tok, r, syncOpts);
					}, function() {
						return settleSsLinksSync(tok, {status: 'failed', code: 'SYNC_TIMEOUT', reason: '订阅同步超时'}, syncOpts);
					})
				};
			}
			return settleSsLinksSync(tok, incoming || {status: 'ok', nodes: []}, syncOpts);
		}

		function settleSsLinksSync(requestToken, incomingSpec, syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			var tok = isObj(requestToken) ? requestToken : {};
			if (tok.requestGeneration !== sslinksState.requestGeneration ||
				tok.accountKey !== sslinksState.activeAccountKey ||
				tok.sourceKey !== sslinksState.activeSourceKey) {
				sslinksState.discardedStaleCount += 1;
				accounting.staleDiscarded += 1;
				appendLog('sslinks', 'warn', '已丢弃迟到的旧代次 ssLinks 同步响应（代次 #' + String(tok.requestGeneration || 0) + '）');
				notify();
				return {
					ok: false,
					discarded: true,
					code: 'STALE_REQUEST_DISCARDED',
					reason: '旧账号或旧代次同步响应迟到，已安全丢弃',
					writes: 0
				};
			}

			sslinksInFlightSync = null;
			var spec = isObj(incomingSpec) ? incomingSpec : {status: 'failed', code: 'SYNC_FAILED', reason: '订阅同步失败'};
			if (!subscribeCenter) {
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: 'SUBSCRIBE_CENTER_UNAVAILABLE', message: '订阅档案模块（#98）未就绪'};
				notify();
				return {ok: false, loginState: 'logged_in', syncState: 'sync_failed', canRetrySyncOnly: true, writes: 0};
			}

			if (spec.ok === false || spec.status === 'failed' || spec.status === 'empty') {
				var fCode = trimStr(spec.code || (spec.status === 'empty' ? 'SUBSCRIPTION_EMPTY_RESULT' : 'SUBSCRIPTION_SYNC_FAILED'));
				var fReason = redactText(spec.reason || '登录成功，但同步订阅失败；可仅重试同步而无需重新输入密码', activeSecrets());
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: fCode, message: fReason};
				appendLog('sslinks', 'warn', 'ssLinks 同步失败（登录状态仍保持已登录）[' + fCode + ']：' + fReason);
				notify();
				return redactTree({
					ok: false,
					loginState: 'logged_in',
					syncState: 'sync_failed',
					code: fCode,
					reason: fReason,
					profileId: sslinksState.profileId,
					profileCreated: Boolean(syncOpts.profileResult && syncOpts.profileResult.created),
					canRetrySyncOnly: true,
					passwordRequired: false,
					writes: 0
				}, activeSecrets());
			}

			/* Execute real #98 previewSyncProfile + confirmSyncProfile on the independent ssLinks profile! */
			var prev = subscribeCenter.previewSyncProfile(sslinksState.profileId, spec);
			if (!prev.ok) {
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: prev.code || 'SYNC_PREVIEW_FAILED', message: redactText(prev.reason || '同步预览失败', activeSecrets())};
				notify();
				return redactTree({
					ok: false,
					loginState: 'logged_in',
					syncState: 'sync_failed',
					code: sslinksState.syncError.code,
					reason: sslinksState.syncError.message,
					profileId: sslinksState.profileId,
					canRetrySyncOnly: true,
					passwordRequired: false,
					writes: 0
				}, activeSecrets());
			}
			sslinksReqSeq += 1;
			var conf = subscribeCenter.confirmSyncProfile(prev.planId, {
				requestId: 'SSL_SYNC_' + String(sslinksReqSeq) + '_' + String(sslinksState.requestGeneration),
				inputDigest: prev.inputDigest
			});
			if (!conf.ok) {
				sslinksState.syncState = 'sync_failed';
				sslinksState.syncError = {code: conf.code || 'SYNC_COMMIT_FAILED', message: redactText(conf.reason || '同步写入未完成，可重试同步', activeSecrets())};
				appendLog('sslinks', 'warn', 'ssLinks 同步确认未完成 [' + sslinksState.syncError.code + ']');
				notify();
				return redactTree({
					ok: false,
					loginState: 'logged_in',
					syncState: 'sync_failed',
					code: sslinksState.syncError.code,
					reason: sslinksState.syncError.message,
					profileId: sslinksState.profileId,
					canRetrySyncOnly: true,
					passwordRequired: false,
					writes: 0
				}, activeSecrets());
			}

			sslinksState.syncState = 'synced';
			sslinksState.syncError = null;
			sslinksState.lastSyncSummary = {
				profileId: sslinksState.profileId,
				added: conf.added || 0,
				updated: conf.updated || 0,
				missing: conf.missing || 0,
				unchanged: conf.unchanged || 0,
				writes: conf.writes || 0
			};
			if (conf.writes) accounting.writes += conf.writes;
			appendLog('sslinks', 'info',
				'ssLinks 订阅同步完成（档案 ' + sslinksState.profileId + '）：新增 ' + String(conf.added || 0) +
				' / 更新 ' + String(conf.updated || 0) + ' / 未改 ' + String(conf.unchanged || 0));
			notify();
			return redactTree({
				ok: true,
				loginState: 'logged_in',
				syncState: 'synced',
				profileId: sslinksState.profileId,
				profileCreated: Boolean(syncOpts.profileResult && syncOpts.profileResult.created),
				updatedUrlOnly: Boolean(syncOpts.profileResult && syncOpts.profileResult.updatedUrlOnly),
				preservedManualSettings: true,
				accountSummary: sslinksState.accountSummary,
				syncSummary: sslinksState.lastSyncSummary,
				serviceRunning: serviceRunning,
				serviceStarted: false,
				rolesUntouched: ['system', 'fallback', 'front', 'shuntRules'],
				canRetrySyncOnly: true,
				passwordRequired: false
			}, activeSecrets());
		}

		function retrySsLinksSyncOnly(incomingSpec, retryOpts) {
			return triggerSsLinksSync(mergeObj(retryOpts || {}, {
				incomingSpec: incomingSpec,
				isRetryOnly: true
			}));
		}

		function triggerNavigate(targetHash, params) {
			var safeParams = filterNavParams(params);
			if (onNavigate) onNavigate(targetHash, safeParams);
			return {hash: targetHash, params: safeParams};
		}

		/* ---------------- Redacted ViewModel ---------------- */

		function getViewModel() {
			var secs = activeSecrets();
			var subProfiles = [];
			if (subscribeCenter && typeof subscribeCenter.getViewModel === 'function') {
				subProfiles = subscribeCenter.getViewModel('profiles').profiles || [];
			}
			var vm = {
				route: ROUTE,
				activeTab: activeTab,
				edition: edition,
				storageSchema: schema,
				serviceRunning: serviceRunning,
				wizardExited: wizardExited,
				returnOrigin: returnOrigin,
				isFirstTimeImport: savedNodes.length === 0,
				savedNodeCount: savedNodes.length,
				savedRevision: savedRevision,
				loadedRevision: loadedRevision,
				concurrentDraftCount: readConcurrentDraftCount(),
				rolesSnapshot: deepClone(rolesSnapshot),
				uri: {
					hasInput: trimStr(uriState.rawText).length > 0,
					inputLineCount: uriState.rawText ? uriState.rawText.split(/\r?\n/).filter(function(l) { return trimStr(l).length > 0; }).length : 0,
					inputGeneration: uriState.inputGeneration,
					inputDigest: uriState.inputDigest,
					lastParse: sanitizeParseResult(uriState.lastParse),
					canConfirm: Boolean(uriState.pendingPlan),
					pendingPlanId: uriState.pendingPlan ? uriState.pendingPlan.planId : null,
					focusRequestCount: uriState.focusRequestCount,
					createsProfile: false
				},
				file: {
					via: fileState.via,
					selectionSeq: fileState.selectionSeq,
					fileName: fileState.fileName,
					fileExt: fileState.fileExt,
					byteSize: fileState.byteSize,
					maxBytes: MAX_FILE_BYTES,
					detectedType: fileState.detectedType,
					parseStage: fileState.parseStage,
					inputGeneration: fileState.inputGeneration,
					inputDigest: fileState.inputDigest,
					lastParse: sanitizeParseResult(fileState.lastParse),
					canConfirm: Boolean(fileState.pendingPlan),
					pendingPlanId: fileState.pendingPlan ? fileState.pendingPlan.planId : null,
					focusRequestCount: fileState.focusRequestCount,
					createsProfile: false
				},
				sslinks: {
					email: sslinksState.email,
					hasEphemeralPassword: sslinksEphemeralPassword.length > 0,
					passwordPersisted: false,
					preLoginConfirmed: sslinksState.preLoginConfirmed,
					preLoginDisclosure: {
						createsIndependentProfile: true,
						targetModule: '#98 订阅档案（#profiles）',
						defaultSchedule: '每天 ' + sslinksState.scheduleHourDefault + ':' + (sslinksState.scheduleMinuteDefault.length < 2 ? ('0' + sslinksState.scheduleMinuteDefault) : sslinksState.scheduleMinuteDefault),
						syncScope: '仅同步 ssLinks 独立档案节点；不改动手工节点、其他订阅档案、系统/兜底/前置/分流规则，也不自动启动服务。',
						urlChangePolicy: '后续重登或订阅地址变化仅更新链接，不覆盖人工修改的定时计划或过滤规则。'
					},
					loginState: sslinksState.loginState,
					loginError: sslinksState.loginError ? deepClone(sslinksState.loginError) : null,
					syncState: sslinksState.syncState,
					syncError: sslinksState.syncError ? deepClone(sslinksState.syncError) : null,
					requestGeneration: sslinksState.requestGeneration,
					accountSummary: sslinksState.accountSummary ? deepClone(sslinksState.accountSummary) : null,
					profileId: sslinksState.profileId,
					lastSyncSummary: sslinksState.lastSyncSummary ? deepClone(sslinksState.lastSyncSummary) : null,
					canRetrySyncOnly: sslinksState.loginState === 'logged_in' && Boolean(sslinksState.profileId) && sslinksState.syncState !== 'blocked_expired',
					discardedStaleCount: sslinksState.discardedStaleCount,
					managedProfileCount: subProfiles.length
				},
				lastImportResult: lastImportResult ? deepClone(lastImportResult) : null,
				lastError: lastError ? deepClone(lastError) : null,
				logs: deepClone(logs),
				accounting: deepClone(accounting),
				controlsParityCount: LEGACY_CONTROLS_9.length
			};
			return redactTree(vm, secs);
		}

		return {
			getViewModel: getViewModel,
			getSanitizedKv: function() { return sanitizeKv(baseKv, activeSecrets()); },
			getSavedNodes: function() { return redactTree(deepClone(savedNodes), activeSecrets()); },
			getSavedNodeCount: function() { return savedNodes.length; },
			getRawSavedNodeForTest: function(locator) {
				for (var i = 0; i < savedNodes.length; i++) {
					if (Number(savedNodes[i].locator) === Number(locator)) return deepClone(savedNodes[i]);
				}
				return null;
			},
			getSubscribeCenter: function() { return subscribeCenter; },
			getRolesSnapshot: function() { return deepClone(rolesSnapshot); },
			getAccounting: function() { return deepClone(accounting); },
			getLogs: function() { return redactTree(deepClone(logs), activeSecrets()); },
			isDirty: function() {
				return Boolean(
					trimStr(uriState.rawText) ||
					fileState.parseStage === 'reading' ||
					fileState.pendingPlan ||
					uriState.pendingPlan ||
					sslinksState.loginState === 'logging_in' ||
					sslinksState.loginState === 'logged_in' ||
					sslinksState.syncState === 'syncing' ||
					sslinksState.syncState === 'sync_failed' ||
					trimStr(sslinksState.email) ||
					sslinksEphemeralPassword.length > 0
				);
			},
			_getUriInputValue: function() { return uriState.rawText; },
			_hasEphemeralPassword: function() { return sslinksEphemeralPassword.length > 0; },
			setActiveTab: setActiveTab,
			setReturnOrigin: setReturnOrigin,
			setUriInput: setUriInput,
			parseUriInput: parseUriInput,
			beginFileRead: beginFileRead,
			ingestFile: ingestFile,
			confirmImport: confirmImport,
			cancelImport: cancelImport,
			returnToFix: returnToFix,
			exitWizard: exitWizard,
			setSsLinksEmail: setSsLinksEmail,
			setSsLinksPassword: setSsLinksPassword,
			clearSsLinksEphemeralPassword: clearSsLinksEphemeralPassword,
			setSsLinksPreLoginConfirmed: setSsLinksPreLoginConfirmed,
			submitSsLinksLogin: submitSsLinksLogin,
			settleSsLinksLogin: settleSsLinksLogin,
			triggerSsLinksSync: triggerSsLinksSync,
			settleSsLinksSync: settleSsLinksSync,
			retrySsLinksSyncOnly: retrySsLinksSyncOnly,
			switchSsLinksAccount: switchSsLinksAccount,
			triggerNavigate: triggerNavigate,
			subscribe: function(fn) {
				if (typeof fn === 'function') listeners.push(fn);
				return function() {
					var ix = listeners.indexOf(fn);
					if (ix !== -1) listeners.splice(ix, 1);
				};
			}
		};
	}

	/* ---------------- Strict No-innerHTML DOM Renderer ---------------- */

	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}
	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}
	function mkBtn(doc, label, cls, onClick, attrs) {
		var b = mkEl(doc, 'button', cls || 'fss4-imp-btn', label);
		b.type = 'button';
		if (isObj(attrs)) {
			var ks = Object.keys(attrs);
			for (var i = 0; i < ks.length; i++) b.setAttribute(ks[i], String(attrs[ks[i]]));
		}
		if (typeof onClick === 'function') b.addEventListener('click', onClick, false);
		return b;
	}
	function isDescendant(rootEl, targetEl) {
		if (!rootEl || !targetEl) return false;
		if (typeof rootEl.contains === 'function') {
			try { return Boolean(rootEl.contains(targetEl)); } catch (e) {}
		}
		var cur = targetEl;
		while (cur) {
			if (cur === rootEl) return true;
			cur = cur.parentNode || null;
		}
		return false;
	}
	function findByFocusKey(rootEl, key) {
		if (!rootEl || !key) return null;
		if (rootEl.getAttribute && rootEl.getAttribute('data-fss4-imp-focus-key') === key) return rootEl;
		var kids = rootEl.childNodes || [];
		for (var i = 0; i < kids.length; i++) {
			var hit = findByFocusKey(kids[i], key);
			if (hit) return hit;
		}
		return null;
	}
	function formatBytes(n) {
		var v = Number(n) || 0;
		if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MiB';
		if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
		return String(v) + ' B';
	}
	function formatEpochDateTime(ts) {
		var num = parseInt(ts, 10);
		if (isNaN(num) || num <= 0) return '长期/未知';
		var d = new Date(num * 1000);
		var pad = function(v) { return v < 10 ? ('0' + String(v)) : String(v); };
		return String(d.getFullYear()) + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
	}
	function attachFocusSafeInput(inputEl, onInput) {
		var composing = false;
		inputEl.addEventListener('compositionstart', function() { composing = true; }, false);
		inputEl.addEventListener('compositionend', function() {
			composing = false;
			onInput(inputEl.value);
		}, false);
		inputEl.addEventListener('input', function(ev) {
			if (composing || (ev && ev.isComposing)) return;
			onInput(inputEl.value);
		}, false);
	}

	function renderParsePreviewCard(doc, center, source, parseRes, canConfirm) {
		var card = mkEl(doc, 'div', 'fss4-imp-card fss4-imp-preview');
		card.setAttribute('data-fss4-imp-preview', source);
		card.appendChild(mkEl(doc, 'div', 'fss4-imp-subheading', '解析与影响预览（凭据已脱敏 · 确认前零写入）'));

		var s = parseRes.summary || {total: 0, added: 0, duplicate: 0, skipped: 0, incompatible: 0, needsFix: 0, failed: 0};
		var fc = parseRes.fourCategoryCounts || {acceptable: s.added, duplicate: s.duplicate, versionRestricted: s.incompatible, needsManualFix: s.needsFix + s.failed};
		card.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
			'汇总（总计 ' + String(s.total) + '）：新增 ' + String(s.added) +
			' · 重复 ' + String(s.duplicate) +
			' · 跳过 ' + String(s.skipped) +
			' · 不兼容（版本受限）' + String(s.incompatible) +
			' · 待修 ' + String(s.needsFix) +
			' · 失败 ' + String(s.failed)));
		card.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
			'四类核对：可接纳 ' + String(fc.acceptable) +
			' · 重复 ' + String(fc.duplicate) +
			' · 受版本限制 ' + String(fc.versionRestricted) +
			' · 需手动修正 ' + String(fc.needsManualFix)));
		card.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
			'输入代次：#' + String(parseRes.inputGeneration || 0) +
			' · 输入摘要：' + nstr(parseRes.inputDigest).slice(0, 16) + '…' +
			' · 一次性导入不生成订阅档案 · 不启动服务 · 不替换系统/兜底/前置/分流规则'));

		if (parseRes.reason) {
			card.appendChild(mkEl(doc, 'div', canConfirm ? 'fss4-imp-line' : 'fss4-imp-line fss4-imp-warn', parseRes.reason));
		}

		var rows = Array.isArray(parseRes.rows) ? parseRes.rows : [];
		var listEl = mkEl(doc, 'div', 'fss4-imp-rows');
		listEl.setAttribute('data-fss4-imp-row-count', String(rows.length));
		for (var i = 0; i < rows.length; i++) {
			var r = rows[i];
			var rowEl = mkEl(doc, 'div', 'fss4-imp-row');
			rowEl.setAttribute('data-fss4-imp-row-class', r.classification);
			rowEl.setAttribute('data-fss4-imp-line', String(r.lineNo));
			var head = '第 ' + String(r.lineNo) + ' 行 [' + r.classification + '] ' +
				(r.protocolName || '未知') +
				(r.name ? (' · ' + r.name) : '') +
				(r.server ? (' (' + r.server + ':' + r.port + ')') : '');
			rowEl.appendChild(mkEl(doc, 'div', 'fss4-imp-line', head));
			rowEl.appendChild(mkEl(doc, 'div', 'fss4-imp-line', '处理说明：' + r.reason));
			if (Array.isArray(r.warnings) && r.warnings.length > 0) {
				for (var w = 0; w < r.warnings.length; w++) {
					rowEl.appendChild(mkEl(doc, 'div', 'fss4-imp-line fss4-imp-warn', '提示：' + r.warnings[w].message));
				}
			}
			listEl.appendChild(rowEl);
		}
		card.appendChild(listEl);

		var acts = mkEl(doc, 'div', 'fss4-imp-actions');
		var confBtn = mkBtn(doc,
			s.added > 0 && (s.duplicate + s.skipped + s.incompatible + s.needsFix + s.failed > 0)
				? ('仅导入有效项（' + String(s.added) + ' 条）')
				: ('确认导入节点（' + String(s.added) + ' 条）'),
			'fss4-imp-btn fss4-imp-btn-primary',
			function() {
				center.confirmImport({
					source: source,
					mode: 'valid_only',
					planId: parseRes.planId,
					inputGeneration: parseRes.inputGeneration,
					inputDigest: parseRes.inputDigest
				});
			},
			{'data-fss4-imp-action': 'confirm-import'}
		);
		confBtn.disabled = !canConfirm;
		acts.appendChild(confBtn);
		acts.appendChild(mkBtn(doc, '返回修正', 'fss4-imp-btn', function() {
			center.returnToFix(source);
		}, {'data-fss4-imp-action': 'return-to-fix'}));
		acts.appendChild(mkBtn(doc, '取消（0 写入）', 'fss4-imp-btn', function() {
			center.cancelImport(source);
		}, {'data-fss4-imp-action': 'cancel-import'}));
		card.appendChild(acts);
		return card;
	}

	function readBrowserFile(fileObj, via, center, readGuard) {
		if (!fileObj) return;
		var guard = isObj(readGuard) ? readGuard : {};
		guard.complete = null;
		/* Support both fake/plain test objects with .content AND real browser File/Blob objects */
		if (typeof fileObj.content === 'string') {
			center.ingestFile({name: fileObj.name, size: fileObj.size, content: fileObj.content}, {via: via});
			return;
		}
		var preCheck = validateFileMeta({name: fileObj.name, size: fileObj.size});
		if (!preCheck.ok && preCheck.code !== 'EMPTY_FILE') {
			center.ingestFile({name: fileObj.name, size: fileObj.size, content: ''}, {via: via});
			return;
		}
		if (typeof fileObj.size === 'number' && fileObj.size === 0) {
			center.ingestFile({name: fileObj.name, size: 0, content: ''}, {via: via});
			return;
		}
		var ReaderCtor = guard.Reader || (typeof FileReader === 'function' ? FileReader : (root && root.FileReader));
		var complete = center.beginFileRead(fileObj, via);
		guard.complete = complete;
		function finish(content) {
			if (guard.complete !== complete) return;
			guard.complete = null;
			complete(content);
		}
		if (typeof ReaderCtor !== 'function') return finish('');
		try {
			var reader = new ReaderCtor();
			reader.onload = function() { finish(String(reader.result || '')); };
			reader.onerror = reader.onabort = function() { finish(''); };
			reader.readAsText(fileObj);
		} catch (err) { finish(''); }
	}

	function mountImports(target, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountImports requires document');
		var host = typeof target === 'string' ? doc.getElementById(target) : target;
		if (!host) throw new Error('mountImports target element not found');
		var center = opts.center || createImportsCenter(opts.centerOptions || opts);
		mountSeq += 1;
		var prefix = 'fss4-imp-m' + String(mountSeq);
		var mounted = true;
		var visible = false;
		var fileReadGuard = {Reader: opts.FileReader, complete: null};
		var lastUriFocusReq = 0;
		var lastFileFocusReq = 0;

		function mkId(suffix) { return prefix + '-' + suffix; }

		function render() {
			if (!mounted) return;
			var activeEl = doc.activeElement || null;
			var activeInside = Boolean(activeEl && isDescendant(host, activeEl));
			var focusKey = (activeInside && activeEl.getAttribute) ? activeEl.getAttribute('data-fss4-imp-focus-key') : null;
			var selStart = (activeInside && typeof activeEl.selectionStart === 'number') ? activeEl.selectionStart : null;
			var selEnd = (activeInside && typeof activeEl.selectionEnd === 'number') ? activeEl.selectionEnd : null;

			var vm = center.getViewModel();
			var wrap = mkEl(doc, 'div', 'fss4-imp-view');
			wrap.setAttribute('data-fss4-imp-edition', vm.edition);
			wrap.setAttribute('data-fss4-imp-active-tab', vm.activeTab);

			/* Header Card */
			var hdr = mkEl(doc, 'div', 'fss4-imp-card');
			hdr.appendChild(mkEl(doc, 'div', 'fss4-imp-heading', '导入与登录（#imports · Issue #99）'));
			hdr.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
				'安装包版本：' + (vm.edition === 'lite' ? 'Lite（6 协议，Full 专属协议仅标注限制）' : 'Full（9 协议完整支持）') +
				' · 存储格式：Schema ' + String(vm.storageSchema) +
				' · 当前节点数：' + String(vm.savedNodeCount) +
				' · 服务状态：' + (vm.serviceRunning ? '运行中' : '已停用（导入不自动启动）') +
				' · 返回入口：#' + vm.returnOrigin));

			/* Source Tabs */
			var tabs = mkEl(doc, 'div', 'fss4-imp-tabs');
			var tabDefs = [
				['uri', '分享链接导入'],
				['file', '本地 YAML / TXT'],
				['sslinks', 'ssLinks 登录']
			];
			for (var ti = 0; ti < tabDefs.length; ti++) {
				(function(td) {
					var btn = mkBtn(doc, td[1],
						'fss4-imp-btn' + (vm.activeTab === td[0] ? ' fss4-imp-btn-active' : ''),
						function() { center.setActiveTab(td[0]); },
						{'data-fss4-imp-tab': td[0], 'aria-pressed': vm.activeTab === td[0] ? 'true' : 'false'}
					);
					tabs.appendChild(btn);
				}(tabDefs[ti]));
			}
			hdr.appendChild(tabs);
			wrap.appendChild(hdr);

			/* Error Notice */
			if (vm.lastError) {
				var errBox = mkEl(doc, 'div', 'fss4-imp-card fss4-imp-warn');
				errBox.setAttribute('data-fss4-imp-notice', 'error');
				errBox.setAttribute('data-fss4-imp-error-code', vm.lastError.code);
				errBox.appendChild(mkEl(doc, 'div', 'fss4-imp-line', '提示 [' + vm.lastError.code + ']：' + vm.lastError.message));
				wrap.appendChild(errBox);
			}

			/* Source 1 Panel: Share Links (URI) */
			if (vm.activeTab === 'uri') {
				var uriCard = mkEl(doc, 'div', 'fss4-imp-card');
				uriCard.setAttribute('data-fss4-imp-panel', 'uri');
				uriCard.appendChild(mkEl(doc, 'div', 'fss4-imp-subheading', '分享链接（每行一条 · 一次性导入不生成订阅档案）'));
				uriCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
					'支持：SS、SSR、VMess、VLESS、Trojan、Hy2 / Hysteria2、TUIC、naive+https、naive+quic、AnyTLS、WireGuard (wg:///.conf)、MASQUE (masque://)（含单块 Base64 链接包）。'));
				var uriLbl = mkEl(doc, 'label', 'fss4-imp-label', '分享链接输入（对应原控件 submgr_uri_input）');
				var uriTaId = mkId('uri-input');
				uriLbl.setAttribute('for', uriTaId);
				uriCard.appendChild(uriLbl);
				var uriTa = mkEl(doc, 'textarea', 'fss4-imp-textarea');
				uriTa.setAttribute('id', uriTaId);
				uriTa.setAttribute('data-fss4-imp-field', 'submgr_uri_input');
				uriTa.setAttribute('data-fss4-imp-focus-key', 'submgr_uri_input');
				uriTa.value = center._getUriInputValue();
				attachFocusSafeInput(uriTa, function(val) {
					center.setUriInput(val, {silent: true});
				});
				uriCard.appendChild(uriTa);
				var uriActs = mkEl(doc, 'div', 'fss4-imp-actions');
				uriActs.appendChild(mkBtn(doc, '解析并预览（submit_subscription_uri_from_manager）', 'fss4-imp-btn fss4-imp-btn-primary', function() {
					center.parseUriInput();
				}, {'data-fss4-imp-action': 'parse-uri'}));
				uriActs.appendChild(mkBtn(doc, '清空输入', 'fss4-imp-btn', function() {
					center.setUriInput('');
					center.cancelImport('uri');
				}, {'data-fss4-imp-action': 'clear-uri'}));
				uriCard.appendChild(uriActs);
				wrap.appendChild(uriCard);

				if (vm.uri.lastParse) {
					wrap.appendChild(renderParsePreviewCard(doc, center, 'uri', vm.uri.lastParse, vm.uri.canConfirm));
				}
			}

			/* Source 2 Panel: Local YAML / TXT (Unified Picker + Drag-and-Drop) */
			if (vm.activeTab === 'file') {
				var fileCard = mkEl(doc, 'div', 'fss4-imp-card');
				fileCard.setAttribute('data-fss4-imp-panel', 'file');
				fileCard.appendChild(mkEl(doc, 'div', 'fss4-imp-subheading', '本地 YAML / TXT / WireGuard .conf 文件导入（文件选择与拖放共用同一通道 · 上限 4 MiB）'));
				fileCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
					'支持 Clash / Mihomo YAML（.yaml/.yml）、分享链接文本（.txt）与 WireGuard 配置（.conf）；重新选择同一文件将重新校验并刷新输入代次与 SHA-256 摘要。'));

				var fileInputId = mkId('yaml-file');
				var fileInput = mkEl(doc, 'input', 'fss4-imp-file-input');
				fileInput.type = 'file';
				fileInput.setAttribute('id', fileInputId);
				fileInput.setAttribute('accept', '.yaml,.yml,.txt,.conf');
				fileInput.setAttribute('data-fss4-imp-field', 'submgr_yaml_file');
				fileInput.setAttribute('data-fss4-imp-focus-key', 'submgr_yaml_file');
				fileInput.addEventListener('change', function() {
					var files = fileInput.files;
					if (files && files.length > 0) {
						var chosen = files[0];
						/* Reset value so re-selecting the exact same file always fires change cleanly */
						try { fileInput.value = ''; } catch (eReset) {}
						readBrowserFile(chosen, 'picker', center, fileReadGuard);
					}
				}, false);
				fileCard.appendChild(fileInput);

				var dropZone = mkEl(doc, 'div', 'fss4-imp-dropzone', '拖放 .yaml / .yml / .txt / .conf 文件到此处，或使用上方文件选择器（最大 4 MiB）');
				dropZone.setAttribute('data-fss4-imp-dropzone', '1');
				dropZone.addEventListener('dragover', function(ev) {
					if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
				}, false);
				dropZone.addEventListener('drop', function(ev) {
					if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
					var dt = ev && ev.dataTransfer;
					var files = dt && dt.files;
					if (files && files.length > 0) {
						readBrowserFile(files[0], 'drop', center, fileReadGuard);
					}
				}, false);
				fileCard.appendChild(dropZone);

				if (vm.file.fileName || vm.file.parseStage !== 'idle') {
					var metaEl = mkEl(doc, 'div', 'fss4-imp-line');
					metaEl.setAttribute('data-fss4-imp-file-meta', '1');
					metaEl.textContent = '文件：' + (vm.file.fileName || '未命名') +
						' · 大小：' + formatBytes(vm.file.byteSize) + '（' + String(vm.file.byteSize) + ' B）' +
						' · 类型：' + (vm.file.detectedType || vm.file.fileExt || '未知') +
						' · 阶段：' + (vm.file.parseStage === 'reading' ? '正在读取' : vm.file.parseStage) +
						' · 通道：' + (vm.file.via || 'picker') +
						' · 摘要：' + nstr(vm.file.inputDigest).slice(0, 16) + '…';
					fileCard.appendChild(metaEl);
				}
				if (vm.file.parseStage === 'reading') {
					fileCard.appendChild(mkBtn(doc, '取消读取', 'fss4-imp-btn', function() {
						center.cancelImport('file');
					}, {'data-fss4-imp-cancel-read': '1'}));
				}
				wrap.appendChild(fileCard);

				if (vm.file.lastParse) {
					wrap.appendChild(renderParsePreviewCard(doc, center, 'file', vm.file.lastParse, vm.file.canConfirm));
				}
			}

			/* Source 3 Panel: ssLinks Login */
			if (vm.activeTab === 'sslinks') {
				var sslCard = mkEl(doc, 'div', 'fss4-imp-card');
				sslCard.setAttribute('data-fss4-imp-panel', 'sslinks');
				sslCard.appendChild(mkEl(doc, 'div', 'fss4-imp-subheading', 'ssLinks 登录与独立档案同步（委托 #98 管理）'));

				var disc = vm.sslinks.preLoginDisclosure;
				var discEl = mkEl(doc, 'div', 'fss4-imp-line');
				discEl.setAttribute('data-fss4-imp-sslinks-disclosure', '1');
				discEl.textContent = '登录前说明：凭据仅在本次登录内存中使用、绝不写入浏览器持久存储或日志；登录后自动在 ' +
					disc.targetModule + ' 创建/更新独立档案（默认计划：' + disc.defaultSchedule + '）。' +
					disc.syncScope + ' ' + disc.urlChangePolicy;
				sslCard.appendChild(discEl);

				var statusEl = mkEl(doc, 'div', 'fss4-imp-line');
				statusEl.setAttribute('data-fss4-imp-sslinks-status', vm.sslinks.loginState + ':' + vm.sslinks.syncState);
				statusEl.textContent = '登录状态：' + vm.sslinks.loginState +
					' ｜ 同步状态：' + vm.sslinks.syncState +
					' ｜ 请求代次：#' + String(vm.sslinks.requestGeneration);
				sslCard.appendChild(statusEl);

				if (vm.sslinks.loginError) {
					sslCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line fss4-imp-warn',
						'登录失败 [' + vm.sslinks.loginError.code + ']：' + vm.sslinks.loginError.message));
				}
				if (vm.sslinks.syncError) {
					sslCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line fss4-imp-warn',
						'同步失败 [' + vm.sslinks.syncError.code + ']：' + vm.sslinks.syncError.message));
				}

				if (vm.sslinks.loginState !== 'logged_in') {
					var emRow = mkEl(doc, 'div', 'fss4-imp-field-row');
					var emId = mkId('sslinks-email');
					var emLbl = mkEl(doc, 'label', 'fss4-imp-label', 'ssLinks 邮箱（sslinks_login_email）');
					emLbl.setAttribute('for', emId);
					var emInp = mkEl(doc, 'input', 'fss4-imp-input');
					emInp.type = 'text';
					emInp.setAttribute('id', emId);
					emInp.setAttribute('data-fss4-imp-field', 'sslinks_login_email');
					emInp.setAttribute('data-fss4-imp-focus-key', 'sslinks_login_email');
					emInp.value = vm.sslinks.email;
					emInp.disabled = vm.sslinks.loginState === 'logging_in';
					attachFocusSafeInput(emInp, function(val) { center.setSsLinksEmail(val, {silent: true}); });
					emRow.appendChild(emLbl);
					emRow.appendChild(emInp);
					sslCard.appendChild(emRow);

					var pwRow = mkEl(doc, 'div', 'fss4-imp-field-row');
					var pwId = mkId('sslinks-password');
					var pwLbl = mkEl(doc, 'label', 'fss4-imp-label', 'ssLinks 密码（仅本次内存使用，sslinks_login_password）');
					pwLbl.setAttribute('for', pwId);
					var pwInp = mkEl(doc, 'input', 'fss4-imp-input');
					pwInp.type = 'password';
					pwInp.setAttribute('id', pwId);
					pwInp.setAttribute('data-fss4-imp-field', 'sslinks_login_password');
					pwInp.setAttribute('data-fss4-imp-focus-key', 'sslinks_login_password');
					pwInp.value = ''; /* NEVER echo password back into DOM! */
					pwInp.disabled = vm.sslinks.loginState === 'logging_in';
					attachFocusSafeInput(pwInp, function(val) { center.setSsLinksPassword(val); });
					pwRow.appendChild(pwLbl);
					pwRow.appendChild(pwInp);
					sslCard.appendChild(pwRow);

					var preRow = mkEl(doc, 'div', 'fss4-imp-field-row');
					var preId = mkId('sslinks-preconfirm');
					var preChk = mkEl(doc, 'input', 'fss4-imp-check');
					preChk.type = 'checkbox';
					preChk.setAttribute('id', preId);
					preChk.checked = vm.sslinks.preLoginConfirmed;
					preChk.setAttribute('data-fss4-imp-field', 'sslinks_prelogin_confirm');
					preChk.addEventListener('change', function() { center.setSsLinksPreLoginConfirmed(preChk.checked); }, false);
					var preLbl = mkEl(doc, 'label', 'fss4-imp-label', '我已确认登录后自动建立/更新独立 ssLinks 订阅档案、定时计划与同步范围');
					preLbl.setAttribute('for', preId);
					preRow.appendChild(preChk);
					preRow.appendChild(preLbl);
					sslCard.appendChild(preRow);

					var loginActs = mkEl(doc, 'div', 'fss4-imp-actions');
					var loginBtn = mkBtn(doc,
						vm.sslinks.loginState === 'logging_in' ? '登录中…' : '登录并同步订阅（submit_sslinks_login）',
						'fss4-imp-btn fss4-imp-btn-primary',
						function() { center.submitSsLinksLogin(); },
						{'data-fss4-imp-action': 'sslinks-login'}
					);
					loginBtn.disabled = vm.sslinks.loginState === 'logging_in';
					loginActs.appendChild(loginBtn);
					sslCard.appendChild(loginActs);
				} else if (vm.sslinks.accountSummary) {
					var acc = vm.sslinks.accountSummary;
					var sumBox = mkEl(doc, 'div', 'fss4-imp-row');
					sumBox.setAttribute('data-fss4-imp-sslinks-summary', '1');
					sumBox.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
						'账号：' + acc.emailMasked +
						' · 套餐：' + acc.planName +
						' · 独立档案：' + acc.profileId +
						' · 订阅目标：' + acc.urlMasked));
					sumBox.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
						'剩余流量：' + formatBytes(acc.transferRemaining) + ' / ' + formatBytes(acc.transferEnable) +
						' · 有效期至：' + (acc.expiredAtFormatted || formatEpochDateTime(acc.expiredAt)) +
						'（' + (acc.expired ? '已过期' : '有效') + '）'));
					sslCard.appendChild(sumBox);

					var loggedActs = mkEl(doc, 'div', 'fss4-imp-actions');
					if (vm.sslinks.canRetrySyncOnly) {
						loggedActs.appendChild(mkBtn(doc,
							vm.sslinks.syncState === 'sync_failed' ? '仅重试同步订阅（无需重输密码）' : '同步订阅（sslinks_sync_profile）',
							'fss4-imp-btn fss4-imp-btn-primary',
							function() { center.retrySsLinksSyncOnly(); },
							{'data-fss4-imp-action': 'sslinks-retry-sync'}
						));
					}
					loggedActs.appendChild(mkBtn(doc, '切换账号（show_sslinks_login_form）', 'fss4-imp-btn', function() {
						center.switchSsLinksAccount();
					}, {'data-fss4-imp-action': 'sslinks-switch-account'}));
					loggedActs.appendChild(mkBtn(doc, '前往订阅档案（#profiles）', 'fss4-imp-btn', function() {
						center.triggerNavigate('#profiles', {source: 'imports'});
					}, {'data-fss4-imp-action': 'goto-profiles'}));
					sslCard.appendChild(loggedActs);
				}
				wrap.appendChild(sslCard);
			}

			/* Post-Import Result & Return Actions */
			if (vm.lastImportResult) {
				var res = vm.lastImportResult;
				var resCard = mkEl(doc, 'div', 'fss4-imp-card');
				resCard.setAttribute('data-fss4-imp-result', res.planId);
				resCard.appendChild(mkEl(doc, 'div', 'fss4-imp-subheading', '最近导入结果（服务状态不变 · 固定引用未替换）'));
				resCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line',
					'已保存节点：' + String(res.importedCount) +
					' · 跳过/受限/失败：' + String(res.skippedCount) +
					' · 建档数：' + String(res.profilesCreated) +
					' · 服务状态：' + (res.serviceRunning ? '运行中' : '仍保持停用')));
				if (res.postImportReturn && res.postImportReturn.isFirstTimeImport) {
					resCard.appendChild(mkEl(doc, 'div', 'fss4-imp-line fss4-imp-warn',
						'首次导入完成：请返回首次配置（#welcome）确认使用方式与作用范围，并另行确认启用；退出引导将保持服务停用。'));
				}
				var rActs = mkEl(doc, 'div', 'fss4-imp-actions');
				var links = Array.isArray(res.links) ? res.links : [];
				for (var li = 0; li < links.length; li++) {
					(function(lk) {
						rActs.appendChild(mkBtn(doc, lk.label, 'fss4-imp-btn', function() {
							center.triggerNavigate(lk.hash, lk.params);
						}, {'data-fss4-imp-nav': lk.hash}));
					}(links[li]));
				}
				if (res.postImportReturn && res.postImportReturn.isFirstTimeImport) {
					rActs.appendChild(mkBtn(doc, '退出首次引导（保持停用）', 'fss4-imp-btn', function() {
						center.exitWizard();
					}, {'data-fss4-imp-action': 'exit-wizard'}));
				}
				resCard.appendChild(rActs);
				wrap.appendChild(resCard);
			}

			/* Footer Navigation Bar */
			var navFoot = mkEl(doc, 'div', 'fss4-imp-actions');
			navFoot.appendChild(mkBtn(doc, '节点库（#nodes）', 'fss4-imp-btn', function() {
				center.triggerNavigate('#nodes', {source: 'imports'});
			}, {'data-fss4-imp-action': 'nav-nodes'}));
			navFoot.appendChild(mkBtn(doc, '订阅档案（#profiles）', 'fss4-imp-btn', function() {
				center.triggerNavigate('#profiles', {source: 'imports'});
			}, {'data-fss4-imp-action': 'nav-profiles'}));
			navFoot.appendChild(mkBtn(doc, '历史与日志（#logs）', 'fss4-imp-btn', function() {
				center.triggerNavigate('#logs', {source: 'imports'});
			}, {'data-fss4-imp-action': 'nav-logs'}));
			navFoot.appendChild(mkBtn(doc, '首次配置（#welcome）', 'fss4-imp-btn', function() {
				center.triggerNavigate('#welcome', {source: 'imports'});
			}, {'data-fss4-imp-action': 'nav-welcome'}));
			wrap.appendChild(navFoot);

			clearChildren(host);
			host.appendChild(wrap);

			var explicitFocusKey = null;
			if (vm.uri && vm.uri.focusRequestCount > lastUriFocusReq) {
				lastUriFocusReq = vm.uri.focusRequestCount;
				if (vm.activeTab === 'uri') explicitFocusKey = 'submgr_uri_input';
			}
			if (vm.file && vm.file.focusRequestCount > lastFileFocusReq) {
				lastFileFocusReq = vm.file.focusRequestCount;
				if (vm.activeTab === 'file') explicitFocusKey = 'submgr_yaml_file';
			}
			var targetFocusKey = explicitFocusKey || focusKey;
			if (targetFocusKey) {
				var restored = findByFocusKey(host, targetFocusKey);
				if (restored && typeof restored.focus === 'function') {
					try { restored.focus(); } catch (eF1) {}
					if (!explicitFocusKey && selStart !== null && typeof restored.setSelectionRange === 'function') {
						try { restored.setSelectionRange(selStart, selEnd !== null ? selEnd : selStart); } catch (eF2) {}
					}
				}
			}
			return true;
		}

		var unsub = center.subscribe(render);
		render();

		return {
			route: ROUTE,
			element: host,
			center: center,
			render: render,
			show: function() {
				visible = true;
				if (host.style) host.style.display = 'block';
				render();
			},
			hide: function() {
				visible = false;
				if (host.style) host.style.display = 'none';
			},
			unmount: function() {
				mounted = false;
				visible = false;
				if (fileReadGuard.complete) fileReadGuard.complete(null);
				fileReadGuard.complete = null;
				center.clearSsLinksEphemeralPassword();
				unsub();
				clearChildren(host);
				if (host.style) host.style.display = 'none';
				return true;
			},
			isVisible: function() { return visible; }
		};
	}

	return {
		ROUTE: ROUTE,
		MAX_FILE_BYTES: MAX_FILE_BYTES,
		ALLOWED_FILE_EXTS: ALLOWED_FILE_EXTS.slice(),
		SOURCE_TABS: SOURCE_TABS.slice(),
		URI_SCHEMES: URI_SCHEMES.slice(),
		ITEM_CLASSIFICATIONS: ITEM_CLASSIFICATIONS.slice(),
		NAV_ALLOWED_KEYS: NAV_ALLOWED_KEYS.slice(),
		LEGACY_CONTROLS_9: deepClone(LEGACY_CONTROLS_9),
		PROTOCOLS: deepClone(PROTOCOLS),

		utf8ByteLength: utf8ByteLength,
		sha256Hex: sha256Hex,
		uriPercentDecodeOnce: uriPercentDecodeOnce,
		decodeBase64Utf8Once: decodeBase64Utf8Once,
		encodeBase64Utf8: encodeBase64Utf8,
		maskUrlForDisplay: maskUrlForDisplay,
		maskEmailForDisplay: maskEmailForDisplay,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactTree: redactTree,
		sanitizeKv: sanitizeKv,
		getProtocolCapability: getProtocolCapability,
		normalizePortForProtocol: normalizePortForProtocol,
		evaluateCertificateAndXhttpPolicy: evaluateCertificateAndXhttpPolicy,
		parseSingleUriLine: parseSingleUriLine,
		parseWireGuardConfBlock: parseWireGuardConfBlock,
		parseUriBlock: parseUriBlock,
		buildShareUriForNode: buildShareUriForNode,
		buildClashYamlForNodes: buildClashYamlForNodes,
		parseClashYamlProxies: parseClashYamlProxies,
		mapClashProxyToNode: mapClashProxyToNode,
		validateFileMeta: validateFileMeta,
		validateBackendFilePayload: validateBackendFilePayload,
		parseLocalFile: parseLocalFile,
		detectStorageSchema: detectStorageSchema,
		extractExistingNodesFromKv: extractExistingNodesFromKv,
		extractRoleSnapshotFromKv: extractRoleSnapshotFromKv,
		createImportsCenter: createImportsCenter,
		mountImports: mountImports
	};
}));
