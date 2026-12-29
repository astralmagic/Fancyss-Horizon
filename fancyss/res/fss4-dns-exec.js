/* Fancyss Horizon 4.0 Node DNS Grouping, Dual-Protocol Readiness & WAN Recovery (Issue #125).
 * Pure ES5 UMD module: window.Fss4DnsExec / module.exports.
 *
 * Responsibilities (strictly read-only / pure client model + mock fixture verifier):
 * 1. Generation & Precheck (compileDnsExecPlan):
 *    - Consumes source identities, node domains, front domains, business domains, nodeV4Only
 *      (ss_basic_node_ipv4_only), DNS plan (chinadns-ng | smartdns), resourceDigest, #108 tableId,
 *      and #107 epoch (bootId, wanEpoch, runEpoch, savedRevision, loadedRevision).
 *    - Strictly separates node server domains, front server domains, business domains, and
 *      bootstrap DNS targets: nodeV4Only NEVER mutates business IPv6 outbound or business AAAA.
 *    - Aggregates dedicated & normal sources by normalized domain: identical policy merges cleanly;
 *      conflicting policies emit minimal redacted source names + redacted domains + active choice
 *      (choiceOrder or encounter order) WITHOUT inventing new override priorities.
 *    - Produces cold-start-equivalent direct groups, upstreams, SmartDNS anti-inheritance sets,
 *      ChinaDNS-NG groups/tags, configRefs, and byte-identical candidateCore/candidateDigest
 *      matching fancyss/scripts/ss_fss4_dns.sh.
 * 2. Staging, Dual-Protocol Switch & Honest Verification (evaluateDnsPublish, normalizeDnsReceipt):
 *    - Publishes ONLY after upstream bootstrap resolution AND all-group prechecks pass; bootstrap
 *      lookup results stay strictly scoped to that precheck (never leaking into persistent cache).
 *    - Preserves previous config, cache, and readiness records on failure; independently verifies
 *      local UDP listener, TCP listener, bind address/owner, and controlled A/AAAA queries
 *      (including domain-level AAAA refusal/NODATA matching #108).
 *    - Single-protocol readiness (UDP-only or TCP-only) STRICTLY blocks advancing loadedRevision:
 *      rolls back to verified old_running (monotonic savedRevision) or enters Fail-Closed protected
 *      with releaseGuard:false when old DNS is unverified.
 *    - Separates DNS readiness from firewall readiness and overall host readiness; NEVER sends
 *      probes to external sites by default.
 * 3. WAN6 & Concurrency Event Recovery (processRecoveryEvents, evaluateNodeLookup, trackIdleConnection):
 *    - Binds WAN6 delayed ready, redial, DNS reload, subscription domain change, plan switch, and
 *      source removal to (configVersion, wanEpoch, tableId): stale callbacks exit cleanly with
 *      STALE_EVENT_DISCARDED (writes:0, duplicateRules:0).
 *    - Preserves persistent IPv6 switches while WAN6 is waiting; cancels queued tasks on disable or
 *      user_close; enforces bounded backoff [60, 180, 300]s with maxAttempts exhaustion.
 *    - Discards stale IPv6 node/front cache when nodeV4Only turns on; pure-AAAA nodes fail
 *      explicitly with NO_NODE_A and NEVER fall back to direct; keeps DNS-learned dynamic sets
 *      isolated from static wblist sets and shunt-derived sets.
 *    - Controlled TCP/DoT upstream idle-close reconnect tracker (cfaf202) with honest untested
 *      markers for real network transport and router hardware.
 * 4. Shared Page Linkage ViewModel (buildPageObservation) for #90, #91, #102, #103.
 *
 * Security & Hygiene:
 * - Pure ES5 only, zero DOM/raw-HTML injection, zero web storage, zero DBus / network
 *   writes, zero external probes, full recursive secret redaction across all exports and returns.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-routes.js'),
			tryReq('./fss4-health.js')
		);
	} else {
		root.Fss4DnsExec = factory(
			root,
			root.Fss4Routes || null,
			root.Fss4Health || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Routes, Health) {
	'use strict';

	var VERSION = 1;
	var SCOPE = 'dns.apply';
	var RETRY_BACKOFF_SCHEDULE = [60, 180, 300];
	var DEFAULT_MAX_ATTEMPTS = 3;
	var MAX_ATTEMPTS_CAP = 10;
	var SMARTDNS_GROUP_MIN = 1;
	var SMARTDNS_GROUP_MAX = 16;
	var FULL_ONLY_NODE_TYPES = [6, 7, 9];
	var EVIDENCE_LEVELS = ['predicted', 'loaded', 'probe', 'unknown'];
	var LINKED_PAGES = ['#90', '#91', '#102', '#103'];
	var PAGE_ALIAS_MAP = {
		'#90': '#90', '90': '#90', 'devices': '#90', 'rtc': '#90', 'network': '#90', 'net': '#90', 'wan': '#90', 'dualstack': '#90',
		'#91': '#91', '91': '#91', 'diag': '#91', 'checks': '#91',
		'#102': '#102', '102': '#102', 'dns': '#102', 'dns-config': '#102', 'smart': '#102', 'china': '#102',
		'#103': '#103', '103': '#103', 'dig': '#103', 'logs': '#103', 'dns-test': '#103', 'history-logs': '#103'
	};
	var INDEXED_STAGE0_CASES = [
		'S107-07', 'S107-11', 'S107-14', 'S107-15',
		'S108-02', 'S108-05', 'S108-06', 'S108-08', 'S108-09', 'S108-20',
		'S109-05', 'S109-08'
	];

	var SET_ISOLATION_BASE = {
		nodeDirectSetsV4Only: ['ignlist'],
		nodeDirectSetsDual: ['ignlist', 'ignlist6'],
		staticWblistSets: ['white_static', 'white_static6', 'black_static', 'black_static6'],
		dnsDynamicSets: ['white_list', 'white_list6', 'black_list', 'black_list6'],
		shuntDerivedSets: ['fss_shunt_rule6', 'fss_shunt_dns6', 'fss_shunt_dns_net6']
	};

	var RECEIPT_STATES = [
		'accepted', 'saved', 'loading', 'loaded', 'saved_only',
		'old_running', 'failed', 'protected', 'unknown'
	];
	var COMP_STATES = ['pending', 'unchanged', 'verified', 'restored', 'failed', 'unknown', 'skipped'];
	var LOADED_COMP_STATES = ['verified', 'unchanged', 'skipped'];
	var GUARD_STATES = ['unchanged', 'active', 'restored', 'unknown'];
	var ROLLBACK_STATES = ['not_required', 'verified', 'restored', 'unavailable', 'failed', 'not_attempted'];
	var NEXT_ACTIONS = ['none', 'apply', 'query', 'reconcile', 'preview', 'repair'];

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|^ssconf_basic_(password|v2ray_uuid|xray_uuid|trojan_uuid|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|v2ray_json|xray_json|tuic_json)_|password|passwd|secret|token|cookie|authorization|uuid|public[_-]?key|private[_-]?key|privkey|preshared|pre[_-]?shared[_-]?key|fm_pass|fmpass|finalmask|shortid|subscription|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|rss_protocol_param|protocol_param|obfs_param|credential|api[_-]?key|grantId|inputHandle)/i;
	var DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
	var IPV4_SHAPE_RE = /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/;
	var UPSTREAM_ADDR_RE = /^[A-Za-z0-9.:%_-]+$/;
	var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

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

	var hasOwn = Object.prototype.hasOwnProperty;

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function strVal(v, dflt) {
		if (v === null || v === undefined) return dflt === undefined ? '' : dflt;
		return String(v);
	}
	function trimStr(v) { return strVal(v, '').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, ''); }
	function lowerStr(v) { return strVal(v, '').toLowerCase(); }
	function upperStr(v) { return strVal(v, '').toUpperCase(); }
	function idxOf(arr, item) {
		if (!Array.isArray(arr)) return -1;
		for (var i = 0; i < arr.length; i++) {
			if (arr[i] === item) return i;
		}
		return -1;
	}
	function hasItem(arr, item) { return idxOf(arr, item) !== -1; }
	function isUint(n) {
		return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991;
	}
	function numVal(v, dflt) {
		if (typeof v === 'number' && isFinite(v)) return v;
		if (typeof v === 'string' && trimStr(v) !== '') {
			var n = Number(v);
			if (isFinite(n)) return n;
		}
		return dflt;
	}
	function boolVal(v, dflt) {
		if (v === null || v === undefined) return dflt;
		if (v === true || v === '1' || v === 'true') return true;
		if (v === false || v === '0' || v === 'false') return false;
		return dflt;
	}
	function enabledOk(v) {
		if (v === null || v === undefined) return true;
		if (v === false || v === '0' || v === 'false') return false;
		return true;
	}
	function deepClone(v) {
		var i, out, keys;
		if (Array.isArray(v)) {
			out = [];
			for (i = 0; i < v.length; i++) out.push(deepClone(v[i]));
			return out;
		}
		if (isObj(v)) {
			out = {};
			keys = Object.keys(v);
			for (i = 0; i < keys.length; i++) out[keys[i]] = deepClone(v[keys[i]]);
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
	function uniqueSorted(arr) {
		var seen = Object.create(null);
		var out = [];
		var i, s;
		if (!Array.isArray(arr)) return out;
		for (i = 0; i < arr.length; i++) {
			s = strVal(arr[i], '');
			if (s && !seen[s]) {
				seen[s] = true;
				out.push(s);
			}
		}
		out.sort();
		return out;
	}
	function uniqueOrder(arr) {
		var seen = Object.create(null);
		var out = [];
		var i, s;
		if (!Array.isArray(arr)) return out;
		for (i = 0; i < arr.length; i++) {
			s = strVal(arr[i], '');
			if (s && !seen[s]) {
				seen[s] = true;
				out.push(s);
			}
		}
		return out;
	}
	function escapeRegExp(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}
	function startsWithStr(s, pfx) {
		return typeof s === 'string' && typeof pfx === 'string' && s.slice(0, pfx.length) === pfx;
	}

	/* =========================================================================
	 * Pure ES5 Canonical JSON & SHA-256 (byte-identical with jq -cS | sha256sum)
	 * ========================================================================= */
	function utf8ToBytes(str) {
		var s = strVal(str, '');
		var out = [];
		var i, c, c2, cp;
		for (i = 0; i < s.length; i++) {
			c = s.charCodeAt(i);
			if (c < 0x80) {
				out.push(c);
			} else if (c < 0x800) {
				out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
			} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
				c2 = s.charCodeAt(i + 1);
				if (c2 >= 0xdc00 && c2 <= 0xdfff) {
					i++;
					cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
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

	function canonicalJson(val) {
		var i, arr, keys, parts, k;
		if (val === null || val === undefined) return 'null';
		if (typeof val === 'boolean') return val ? 'true' : 'false';
		if (typeof val === 'number') return isFinite(val) ? JSON.stringify(val) : 'null';
		if (typeof val === 'string') return JSON.stringify(val);
		if (Array.isArray(val)) {
			arr = [];
			for (i = 0; i < val.length; i++) arr.push(canonicalJson(val[i]));
			return '[' + arr.join(',') + ']';
		}
		keys = Object.keys(val).sort();
		parts = [];
		for (i = 0; i < keys.length; i++) {
			k = keys[i];
			if (val[k] === undefined) continue;
			parts.push(JSON.stringify(k) + ':' + canonicalJson(val[k]));
		}
		return '{' + parts.join(',') + '}';
	}

	function sha256Hex(str) {
		var bytes = utf8ToBytes(strVal(str, ''));
		var bitLen = bytes.length * 8;
		bytes.push(0x80);
		while ((bytes.length % 64) !== 56) bytes.push(0);
		var hi = Math.floor(bitLen / 4294967296);
		var lo = bitLen >>> 0;
		bytes.push(
			(hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
			(lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255
		);
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		var i, t, a, b, c, d, e, f, g, h, s0, s1, ch, maj, t1, t2;
		for (i = 0; i < bytes.length; i += 64) {
			for (t = 0; t < 16; t++) {
				w[t] = ((bytes[i + t * 4] << 24) | (bytes[i + t * 4 + 1] << 16) |
					(bytes[i + t * 4 + 2] << 8) | bytes[i + t * 4 + 3]) >>> 0;
			}
			for (t = 16; t < 64; t++) {
				s0 = (((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3)) >>> 0;
				s1 = (((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10)) >>> 0;
				w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
			}
			a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; h = h7;
			for (t = 0; t < 64; t++) {
				s1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
				ch = ((e & f) ^ ((~e) & g)) >>> 0;
				t1 = (h + s1 + ch + SHA_K[t] + w[t]) >>> 0;
				s0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
				maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				t2 = (s0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var words = [h0, h1, h2, h3, h4, h5, h6, h7];
		var hex = '';
		for (t = 0; t < words.length; t++) {
			var part = words[t].toString(16);
			while (part.length < 8) part = '0' + part;
			hex += part;
		}
		return hex;
	}

	function canonicalDigest(val) {
		return sha256Hex(canonicalJson(val));
	}

	function base64DecodeUtf8(raw) {
		if (typeof raw !== 'string') return null;
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned) return '';
		if ((cleaned.length % 4) !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return null;
		var bytes = [], buf = 0, bits = 0, i, c, v;
		for (i = 0; i < cleaned.length; i++) {
			c = cleaned.charAt(i);
			if (c === '=') break;
			v = B64_CHARS.indexOf(c);
			if (v < 0) return null;
			buf = (buf << 6) | v;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		var out = '', j = 0, b0, b1, b2, b3, cp;
		while (j < bytes.length) {
			b0 = bytes[j++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if (b0 >= 0xc2 && b0 <= 0xdf) {
				if (j >= bytes.length) return null;
				b1 = bytes[j++];
				if ((b1 & 0xc0) !== 0x80) return null;
				out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
			} else if (b0 >= 0xe0 && b0 <= 0xef) {
				if (j + 1 >= bytes.length) return null;
				b1 = bytes[j++]; b2 = bytes[j++];
				if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return null;
				out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
			} else if (b0 >= 0xf0 && b0 <= 0xf4) {
				if (j + 2 >= bytes.length) return null;
				b1 = bytes[j++]; b2 = bytes[j++]; b3 = bytes[j++];
				if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return null;
				cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
				cp -= 0x10000;
				out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
			} else {
				return null;
			}
		}
		return out;
	}

	/* =========================================================================
	 * Complete Secret Redaction & Minimal Domain/Source Sanitization
	 * ========================================================================= */
	function collectSplitSecrets(extraSecrets) {
		var tokens = [];
		var generic = {
			bearer: 1, basic: 1, token: 1, digest: 1, cookie: 1,
			authorization: 1, https: 1, http: 1, password: 1, secret: 1
		};
		var i, j, sec, parts, pt;
		if (!Array.isArray(extraSecrets)) return tokens;
		for (i = 0; i < extraSecrets.length; i++) {
			sec = strVal(extraSecrets[i], '');
			if (sec.length >= 4 && !hasItem(tokens, sec)) tokens.push(sec);
			if (sec.length >= 8 && /[\s:=@?&]/.test(sec)) {
				parts = sec.split(/[\s:=@?&;,/"'<>]+/);
				for (j = 0; j < parts.length; j++) {
					pt = parts[j];
					if (pt.length >= 6 && !generic[lowerStr(pt)] && !hasItem(tokens, pt)) {
						tokens.push(pt);
					}
				}
			}
		}
		tokens.sort(function(a, b) { return b.length - a.length; });
		return tokens;
	}

	function collectSecretsFromKv(kv, extraSecrets) {
		var out = Array.isArray(extraSecrets) ? extraSecrets.slice() : [];
		if (!isObj(kv)) return out;
		var keys = Object.keys(kv);
		var i, k, v, parsed, pkeys, j, pk;
		for (i = 0; i < keys.length; i++) {
			k = keys[i];
			v = kv[k];
			if (typeof v !== 'string' || !v) continue;
			if (/^fss_node_\d+$/.test(k)) {
				parsed = null;
				try { parsed = JSON.parse(v); } catch (e1) {}
				if (!parsed) {
					var dec = base64DecodeUtf8(v);
					if (dec) {
						try { parsed = JSON.parse(dec); } catch (e2) {}
					}
				}
				if (isObj(parsed)) {
					pkeys = Object.keys(parsed);
					for (j = 0; j < pkeys.length; j++) {
						pk = pkeys[j];
						if (SENSITIVE_KEY_RE.test(pk) && typeof parsed[pk] === 'string' && parsed[pk].length >= 4) {
							out.push(parsed[pk]);
						}
					}
				}
			} else if (SENSITIVE_KEY_RE.test(k) && v.length >= 4) {
				out.push(v);
			}
		}
		return out;
	}

	function redactText(input, extraSecrets) {
		var s = strVal(input, '');
		if (!s) return '';
		s = s.replace(/\b(?:ss|ssr|vmess|vless|trojan|hy2|hysteria2|tuic|anytls|naive\+https|naive\+quic|wg|wireguard|masque|socks5|socks5h):\/\/[^\s"'<>}\]]+/gi, '[REDACTED_URI]');
		s = s.replace(/https?:\/\/[^@\s"'<>]+@[^\s"'<>}\]]+/gi, '[REDACTED_URL]');
		s = s.replace(/https?:\/\/[^\s"'<>}\]]*(?:subscribe|sub(?![a-z])|token|auth|secret|key|pass|uuid)[^\s"'<>}\]]*/gi, '[REDACTED_URL]');
		s = s.replace(/\b([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^\/\s@"'<>}\]]+@/g, '$1[REDACTED]@');
		s = s.replace(/\bauthorization\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?([^\s"',;<>}\]]+)/gi, function(m, val) {
			if (startsWithStr(val, '[REDACTED')) return m;
			return 'Authorization: [REDACTED]';
		});
		s = s.replace(/(^|[\s"'({\[,;:=])(Bearer|Basic|Token)\s+([A-Za-z0-9._~+\/=-]{6,})/gi, '$1$2 [REDACTED]');
		s = s.replace(/\b((?:Set-)?Cookie)\s*:\s*([^\r\n"'<>}\]]+)/gi, function(m, k, val) {
			if (startsWithStr(trimStr(val), '[REDACTED')) return m;
			return k + ': [REDACTED]';
		});
		s = s.replace(/\b([A-Za-z0-9._%+-]{1,64}):([^@\s"'<>\/]{2,128})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, '$1:[REDACTED]@$3');
		s = s.replace(/(["']?)\b(password|passwd|secret|token|cookie|authorization|api[_-]?key|private[_-]?key|public[_-]?key|uuid|shortid|subscribe[_-]?url|sub[_-]?url|rss_protocol_param|protocol_param|obfs_param|credential)\1\s*([:=])\s*(["'])([^"'\r\n]*)\4/gi, '$1$2$1$3$4[REDACTED]$4');
		s = s.replace(/\b(password|passwd|secret|token|cookie|authorization|bearer|api[_-]?key|private[_-]?key|public[_-]?key|uuid|shortid|subscribe[_-]?url|sub[_-]?url|rss_protocol_param|protocol_param|obfs_param|credential)\s*([:=])\s*([^\s,;&"'<>}\]]+)/gi, function(m, k, sep, val) {
			if (startsWithStr(val, '[REDACTED')) return m;
			return k + sep + '[REDACTED]';
		});
		var extra = collectSplitSecrets(extraSecrets);
		for (var i = 0; i < extra.length; i++) {
			s = s.replace(new RegExp(escapeRegExp(extra[i]), 'g'), '[REDACTED]');
		}
		return s;
	}

	function redactTree(value, extraSecrets) {
		var i, out, keys, k;
		if (value === null || value === undefined) return value;
		if (typeof value === 'string') return redactText(value, extraSecrets);
		if (typeof value === 'number' || typeof value === 'boolean') return value;
		if (Array.isArray(value)) {
			out = [];
			for (i = 0; i < value.length; i++) out.push(redactTree(value[i], extraSecrets));
			return out;
		}
		if (isObj(value)) {
			out = {};
			keys = Object.keys(value);
			for (i = 0; i < keys.length; i++) {
				k = keys[i];
				if (SENSITIVE_KEY_RE.test(k)) {
					out[k] = '[REDACTED]';
				} else {
					out[k] = redactTree(value[k], extraSecrets);
				}
			}
			return out;
		}
		return value;
	}

	function safeToken(raw) {
		return strVal(raw, '').replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 48);
	}

	function safeGroupName(raw) {
		return strVal(raw, '').replace(/[^A-Za-z0-9_]/g, '_').slice(0, 48);
	}

	function sanitizeSourceName(raw, extraSecrets) {
		var s = trimStr(raw);
		if (!s) return 'local';
		if (/:\/\//.test(s) || /@/.test(s) || /\?/.test(s)) {
			return 'subscription_source';
		}
		var red = redactText(s, extraSecrets);
		if (red.indexOf('[REDACTED') !== -1) return 'subscription_source';
		var clean = red.split('/')[0].split('?')[0].split('#')[0];
		clean = clean.replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 48);
		return clean || 'local';
	}

	function sanitizeSourceId(raw, extraSecrets) {
		var s = trimStr(raw);
		if (!s) return '';
		if (/:\/\//.test(s) || /@/.test(s) || /\?/.test(s)) {
			return 'subscription_source';
		}
		var red = redactText(s, extraSecrets);
		if (red.indexOf('[REDACTED') !== -1) return 'subscription_source';
		var clean = red.split('/')[0].split('?')[0].split('#')[0];
		return safeToken(clean);
	}

	function normalizeDomain(raw) {
		var s = lowerStr(trimStr(raw)).replace(/\.$/, '');
		return s;
	}

	function isIpv4Shape(s) {
		return typeof s === 'string' && IPV4_SHAPE_RE.test(s);
	}

	// Unspecified domains can use the offline fixture. Explicit answers must supply their own A data.
	function nodeAddresses(answer, key) {
		if (!isObj(answer)) return [];
		var values = own(answer, key) ? answer[key] : answer[key.toLowerCase()];
		if (!Array.isArray(values)) return [];
		if (key !== 'A') return values;
		return values.filter(function(ip) {
			return isIpv4Shape(ip) && ip.split('.').every(function(part) {
				return Number(part) <= 255 && String(Number(part)) === part;
			});
		});
	}

	function isValidDomain(s) {
		if (typeof s !== 'string') return false;
		if (s.indexOf(':') !== -1 || isIpv4Shape(s)) return false;
		return DOMAIN_RE.test(s);
	}

	function cleanHost(raw) {
		var s = lowerStr(trimStr(raw));
		if (!s) return '';
		if (s.charAt(0) === '[') {
			var m6 = /^\[([^\]]+)\]/.exec(s);
			return m6 ? m6[1] : s;
		}
		if (/^[^:]+:[0-9]+$/.test(s)) {
			return s.split(':')[0];
		}
		return s;
	}

	function maskLabel(lbl) {
		var s = strVal(lbl, '');
		if (s.length <= 2) return '***';
		if (s.length <= 4) return s.charAt(0) + '***';
		return s.charAt(0) + '***' + s.charAt(s.length - 1);
	}

	/* Redacts identifying hostname labels while keeping suffix structure for page/conflict views. */
	function maskDomain(raw, extraSecrets) {
		var scrubbed = redactText(strVal(raw, ''), extraSecrets);
		if (!scrubbed || scrubbed.indexOf('[REDACTED') !== -1) return '[REDACTED_DOMAIN]';
		if (/:\/\//.test(scrubbed) || /@/.test(scrubbed)) return '[REDACTED_DOMAIN]';
		var dom = normalizeDomain(cleanHost(scrubbed));
		if (!isValidDomain(dom)) return '[REDACTED_DOMAIN]';
		var labels = dom.split('.');
		if (labels.length === 2) {
			return maskLabel(labels[0]) + '.' + labels[1];
		}
		var out = [];
		var i;
		for (i = 0; i < labels.length; i++) {
			if (i < labels.length - 2) {
				out.push(maskLabel(labels[i]));
			} else {
				out.push(labels[i]);
			}
		}
		return out.join('.');
	}

	function normalizeKind(raw) {
		var k = lowerStr(strVal(raw, 'node'));
		if (k === 'front' || k === 'front_server' || k === 'dialer') return 'front';
		if (k === 'business' || k === 'business_domain') return 'business';
		if (k === 'bootstrap' || k === 'dns' || k === 'dns_bootstrap') return 'bootstrap';
		return 'node';
	}

	function normalizeDnsPlan(raw) {
		var p = lowerStr(trimStr(raw));
		if (p === '2' || p === 'smartdns' || p === 'smart') return '2';
		return '1';
	}

	function planNameFor(plan) {
		return plan === '2' ? 'smartdns' : 'chinadns-ng';
	}

	function resolverFor(plan) {
		return plan === '2' ? 'smart' : 'china';
	}

	/* =========================================================================
	 * 1. Generation & Precheck (compileDnsExecPlan)
	 *    Matches ss_fss4_dns.sh compile + precheck semantics and candidateDigest
	 * ========================================================================= */
	function extractNodeIds(kv) {
		var seen = Object.create(null);
		var ids = [];
		var i, k, m;
		var orderRaw = strVal(kv.fss_node_order, '');
		if (orderRaw) {
			var parts = orderRaw.split(',');
			for (i = 0; i < parts.length; i++) {
				var tok = trimStr(parts[i]);
				if (/^[1-9][0-9]*$/.test(tok) && !seen[tok]) {
					seen[tok] = true;
					ids.push(tok);
				}
			}
		}
		var keys = Object.keys(kv);
		for (i = 0; i < keys.length; i++) {
			k = keys[i];
			m = /^fss_node_([0-9]+)$/.exec(k);
			if (m && !seen[m[1]]) {
				seen[m[1]] = true;
				ids.push(m[1]);
				continue;
			}
			m = /^ssconf_basic_server_([0-9]+)$/.exec(k);
			if (m && !seen[m[1]]) {
				seen[m[1]] = true;
				ids.push(m[1]);
			}
		}
		ids.sort(function(a, b) { return Number(a) - Number(b); });
		return ids;
	}

	function readNodeField(kv, nd, id, f) {
		if (isObj(nd) && own(nd, f) && nd[f] !== null && nd[f] !== undefined && nd[f] !== '') {
			return strVal(nd[f], '');
		}
		var legacyKey = 'ssconf_basic_' + f + '_' + id;
		if (own(kv, legacyKey) && kv[legacyKey] !== null && kv[legacyKey] !== undefined && kv[legacyKey] !== '') {
			return strVal(kv[legacyKey], '');
		}
		return '';
	}

	function parseNodeDoc(rawStr) {
		if (typeof rawStr !== 'string' || !rawStr) return {};
		try {
			var parsed = JSON.parse(rawStr);
			if (isObj(parsed)) return parsed;
		} catch (e1) {}
		var dec = base64DecodeUtf8(rawStr);
		if (dec) {
			try {
				var p2 = JSON.parse(dec);
				if (isObj(p2)) return p2;
			} catch (e2) {}
		}
		return {};
	}

	function buildNodeEntry(fields, isLite, literalIpNodes, dormantFullOnlyNodes) {
		var id = fields.id;
		var ntype = fields.type;
		var host = cleanHost(fields.host);
		var ap = fields.airport;
		var src0 = fields.source0;
		var uid = fields.uid || ('locator:' + id);
		var frontRef = fields.frontRef;
		var dom = isValidDomain(host) ? host : '';
		var dormant = isLite && hasItem(FULL_ONLY_NODE_TYPES, ntype);
		if (dormant) dormantFullOnlyNodes.push({id: id, uid: uid, type: ntype});
		if (host && !dom) literalIpNodes.push({id: id, uid: uid, literal: true});
		return {
			id: id,
			uid: uid,
			type: ntype,
			airport: ap,
			source: ap ? ap : (src0 ? src0 : 'local'),
			frontRef: frontRef,
			domain: dom,
			dormantInLite: dormant
		};
	}

	function extractNodesFromKv(kv, explicitNodes, edition) {
		var out = [];
		var literalIpNodes = [];
		var dormantFullOnlyNodes = [];
		var isLite = lowerStr(edition) === 'lite';
		var i, j, id, nd, ids = extractNodeIds(kv);
		for (i = 0; i < ids.length; i++) {
			id = ids[i];
			nd = parseNodeDoc(kv['fss_node_' + id]);
			out.push(buildNodeEntry({
				id: id,
				type: numVal(readNodeField(kv, nd, id, 'type'), 0),
				host: readNodeField(kv, nd, id, 'server') ||
					readNodeField(kv, nd, id, 'hy2_server') ||
					readNodeField(kv, nd, id, 'naive_server') ||
					readNodeField(kv, nd, id, 'anytls_server'),
				airport: readNodeField(kv, nd, id, '_airport_identity'),
				source0: readNodeField(kv, nd, id, '_source'),
				uid: readNodeField(kv, nd, id, '_identity'),
				frontRef: readNodeField(kv, nd, id, '_dialer_proxy')
			}, isLite, literalIpNodes, dormantFullOnlyNodes));
		}
		if (Array.isArray(explicitNodes)) {
			for (i = 0; i < explicitNodes.length; i++) {
				var en = explicitNodes[i];
				if (!isObj(en)) continue;
				id = strVal(en.locator !== undefined ? en.locator : (en.id !== undefined ? en.id : (en._id !== undefined ? en._id : (i + 1))), '');
				var dup = false;
				for (j = 0; j < out.length; j++) {
					if (out[j].id === id) { dup = true; break; }
				}
				if (dup) continue;
				out.push(buildNodeEntry({
					id: id,
					type: numVal(en.type, 0),
					host: en.server || en.host || en.hy2_server || en.naive_server || en.anytls_server || '',
					airport: strVal(en._airport_identity || en.airport, ''),
					source0: strVal(en.source || en._source, ''),
					uid: strVal(en.uid || en._identity, ''),
					frontRef: strVal(en._dialer_proxy || en.frontRef || en.dialerProxy, '')
				}, isLite, literalIpNodes, dormantFullOnlyNodes));
			}
		}
		return {
			nodes: out,
			literalIpNodes: literalIpNodes,
			dormantFullOnlyNodes: dormantFullOnlyNodes
		};
	}

	function normalizeUpstream(rawU, defaultGroup) {
		var u = isObj(rawU) ? rawU : {address: rawU};
		var g = safeGroupName(u.group || u.policyGroup || defaultGroup || 'chn');
		var raw = trimStr(u.address !== undefined ? u.address : (u.addr !== undefined ? u.addr : (u.server !== undefined ? u.server : (u.ip !== undefined ? u.ip : ''))));
		var hasCreds = raw.indexOf('@') !== -1;
		var spProto = null;
		var spRest = raw;
		var idxScheme = raw.indexOf('://');
		if (idxScheme !== -1) {
			spProto = raw.slice(0, idxScheme);
			spRest = raw.slice(idxScheme + 3);
		}
		var praw = lowerStr(strVal(u.proto || u.type || spProto || 'udp', 'udp'));
		var proto = 'udp';
		if (praw === 'dot' || praw === 'tls') proto = 'tls';
		else if (praw === 'https' || praw === 'doh') proto = 'https';
		else if (praw === 'tcp') proto = 'tcp';
		var rest = trimStr(spRest.split('/')[0]);
		var addr = '';
		var pstr = '';
		if (rest.charAt(0) === '[') {
			var m6 = /^\[([^\]]+)\](.*)$/.exec(rest);
			if (m6) {
				addr = lowerStr(m6[1]);
				if (/^:[0-9]+$/.test(m6[2])) pstr = m6[2].slice(1);
			} else {
				addr = lowerStr(rest);
			}
		} else {
			addr = lowerStr(rest);
			if (/^[^:]+:[0-9]+$/.test(rest)) {
				var cpos = rest.lastIndexOf(':');
				addr = lowerStr(rest.slice(0, cpos));
				pstr = rest.slice(cpos + 1);
			}
		}
		var defPort = proto === 'tls' ? 853 : (proto === 'https' ? 443 : 53);
		var port = u.port !== undefined && u.port !== null ? u.port : (pstr !== '' ? Number(pstr) : defPort);
		var addrIsDom = isValidDomain(addr);
		var host = '';
		if (u.host !== undefined && u.host !== null && strVal(u.host, '') !== '') {
			host = normalizeDomain(u.host);
		} else if (addrIsDom) {
			host = addr;
		}
		var portOk = typeof port === 'number' && isFinite(port) && Math.floor(port) === port && port >= 1 && port <= 65535;
		var ok = addr.length > 0 && !hasCreds && (UPSTREAM_ADDR_RE.test(addr) || addrIsDom) && portOk;
		return {
			group: g,
			proto: proto,
			address: addr,
			port: port,
			host: host,
			ok: ok
		};
	}

	function extractUpstreams(kv, sx) {
		var rawList = [];
		var i, g, entries, k, v, arr, j, t, tk, addr, rawJ, parsedJ, items;
		if (Array.isArray(sx.upstreams)) {
			rawList = sx.upstreams.slice();
		} else if (isObj(sx.upstreams)) {
			entries = Object.keys(sx.upstreams).sort();
			for (i = 0; i < entries.length; i++) {
				g = entries[i];
				v = sx.upstreams[g];
				arr = Array.isArray(v) ? v : [v];
				for (j = 0; j < arr.length; j++) {
					if (isObj(arr[j])) {
						rawList.push(mergeObj(arr[j], {group: g}));
					} else {
						rawList.push({group: g, address: arr[j]});
					}
				}
			}
		} else {
			for (i = 1; i <= 3; i++) {
				if (kv['ss_basic_chng_china_dns_' + i + '_chk'] === '1') {
					t = lowerStr(kv['ss_basic_chng_china_net_' + i + '_typ'] || 'UDP');
					tk = t.indexOf('dot') !== -1 ? 'dot' : (t.indexOf('tcp') !== -1 ? 'tcp' : 'udp');
					addr = kv['ss_basic_chng_china_' + tk + '_' + i + '_usr'] || kv['ss_basic_chng_china_udp_' + i + '_opt'] || '';
					rawList.push({
						group: 'chn',
						proto: tk === 'dot' ? 'tls' : (tk === 'tcp' ? 'tcp' : 'udp'),
						address: addr
					});
				}
			}
			for (i = 1; i <= 3; i++) {
				if (kv['ss_basic_chng_trust_dns_' + i + '_chk'] === '1') {
					t = lowerStr(kv['ss_basic_chng_trust_net_' + i + '_typ'] || 'UDP');
					tk = t.indexOf('dot') !== -1 ? 'dot' : (t.indexOf('tcp') !== -1 ? 'tcp' : 'udp');
					addr = kv['ss_basic_chng_trust_' + tk + '_' + i + '_usr'] || kv['ss_basic_chng_trust_udp_' + i + '_opt'] || '';
					rawList.push({
						group: 'gfw',
						proto: tk === 'dot' ? 'tls' : (tk === 'tcp' ? 'tcp' : 'udp'),
						address: addr
					});
				}
			}
			var smPairs = [['chn', 'ss_basic_smrt_chn_dns'], ['gfw', 'ss_basic_smrt_gfw_dns']];
			for (i = 0; i < smPairs.length; i++) {
				g = smPairs[i][0];
				k = smPairs[i][1];
				rawJ = strVal(kv[k], '');
				if (startsWithStr(rawJ, 'j1:')) {
					var body = rawJ.slice(3);
					parsedJ = null;
					try { parsedJ = JSON.parse(body); } catch (e1) {}
					if (!parsedJ) {
						var decSm = base64DecodeUtf8(body);
						if (decSm) {
							try { parsedJ = JSON.parse(decSm); } catch (e2) {}
						}
					}
					if (isObj(parsedJ) && Array.isArray(parsedJ.items)) {
						items = parsedJ.items;
						for (j = 0; j < items.length; j++) {
							var it = items[j] || {};
							if (it.enabled === false) continue;
							rawList.push({
								group: g,
								proto: it.proto || it.type || 'udp',
								address: it.addr || it.address || it.server || it.host_ip || '',
								port: it.port || 53,
								host: it.host || ''
							});
						}
					}
				}
			}
			if (rawList.length === 0) {
				rawList = [
					{group: 'chn', proto: 'udp', address: '192.0.2.53'},
					{group: 'gfw', proto: 'udp', address: '198.51.100.53'}
				];
			}
		}

		var upstreams = [];
		var invalidUpstreams = [];
		var seenKey = Object.create(null);
		for (i = 0; i < rawList.length; i++) {
			var nu = normalizeUpstream(rawList[i], 'chn');
			if (!nu.ok) {
				invalidUpstreams.push({group: nu.group, reason: 'invalid_upstream'});
				continue;
			}
			var item = {
				group: nu.group,
				proto: nu.proto,
				address: nu.address,
				port: nu.port,
				host: nu.host
			};
			var dedKey = canonicalJson(item);
			if (!seenKey[dedKey]) {
				seenKey[dedKey] = true;
				upstreams.push(item);
			}
		}
		upstreams.sort(function(a, b) {
			if (a.address !== b.address) return a.address < b.address ? -1 : 1;
			if (a.group !== b.group) return a.group < b.group ? -1 : 1;
			if (a.host !== b.host) return a.host < b.host ? -1 : 1;
			if (a.port !== b.port) return a.port - b.port;
			return a.proto < b.proto ? -1 : (a.proto > b.proto ? 1 : 0);
		});

		var upstreamsByGroup = {};
		for (i = 0; i < upstreams.length; i++) {
			g = upstreams[i].group;
			if (!own(upstreamsByGroup, g)) upstreamsByGroup[g] = [];
			upstreamsByGroup[g].push(upstreams[i]);
		}
		var bTargets = [];
		for (i = 0; i < upstreams.length; i++) {
			if (upstreams[i].host && isValidDomain(upstreams[i].host)) {
				bTargets.push(upstreams[i].host);
			}
		}
		if (Array.isArray(sx.bootstrapTargets)) {
			for (i = 0; i < sx.bootstrapTargets.length; i++) {
				var bt = normalizeDomain(sx.bootstrapTargets[i]);
				if (bt) bTargets.push(bt);
			}
		}
		return {
			upstreams: upstreams,
			upstreamsByGroup: upstreamsByGroup,
			invalidUpstreams: invalidUpstreams,
			bootstrapTargets: uniqueSorted(bTargets)
		};
	}

	function precheckFail(bt, code, path, retry, failures, scopedLookup, groupSummary) {
		return {
			ok: false,
			code: code,
			path: path,
			retry: retry,
			bootstrap: {
				targets: bt,
				failures: failures || [],
				scopedLookup: scopedLookup || {},
				scope: 'precheck_only',
				persistedToRuntimeCache: false
			},
			groupSummary: groupSummary || {checkedDomains: 0, groups: 0, conflicts: 0}
		};
	}

	function runPrecheck(cand, sx, fault, extraSecrets) {
		var bt = Array.isArray(cand.bootstrapTargets) ? cand.bootstrapTargets.slice() : [];
		var fl = isObj(fault) ? fault : {};
		var i, d;

		if (cand.invalidUpstreams.length > 0) {
			return precheckFail(bt, 'INVALID_DNS_UPSTREAM', 'upstreams', 'preview');
		}
		if (cand.invalidDomains.length > 0) {
			return precheckFail(bt, 'INVALID_INPUT', 'sources', 'preview');
		}
		if (cand.upstreams.length === 0) {
			return precheckFail(bt, 'INVALID_DNS_UPSTREAM', 'upstreams', 'preview');
		}
		if (cand.dnsPlan === '2') {
			var chnLen = (cand.upstreamsByGroup.chn || []).length;
			var gfwLen = (cand.upstreamsByGroup.gfw || []).length;
			if (chnLen < SMARTDNS_GROUP_MIN || chnLen > SMARTDNS_GROUP_MAX) {
				return precheckFail(bt, 'INVALID_DNS_UPSTREAM', 'upstreams.chn', 'preview');
			}
			if (gfwLen < SMARTDNS_GROUP_MIN || gfwLen > SMARTDNS_GROUP_MAX) {
				return precheckFail(bt, 'INVALID_DNS_UPSTREAM', 'upstreams.gfw', 'preview');
			}
		}
		if (sx.bootstrapFail === true || fl.fault === 'bootstrap_fail') {
			return precheckFail(bt, 'BOOTSTRAP_FAILED', 'bootstrap', 'later', bt.slice());
		}

		/* Scoped bootstrap lookup: strictly ephemeral to this precheck (NEVER leaked to runtime cache). */
		var bm = isObj(sx.bootstrap) ? sx.bootstrap : {};
		var bFail = [];
		var scopedLookup = {};
		for (i = 0; i < bt.length; i++) {
			d = bt[i];
			if (!own(bm, d)) {
				scopedLookup[d] = {ok: true, addresses: [], ephemeral: true};
				continue;
			}
			var e = bm[d];
			var eok = false;
			var addrs = [];
			if (typeof e === 'boolean') {
				eok = e;
			} else if (typeof e === 'string') {
				eok = e !== 'fail';
			} else if (isObj(e)) {
				var okFlag = e.ok !== false;
				var aOk = own(e, 'A') ? (Array.isArray(e.A) && e.A.length > 0) : true;
				var adOk = own(e, 'addresses') ? (Array.isArray(e.addresses) && e.addresses.length > 0) : true;
				eok = okFlag && aOk && adOk;
				if (Array.isArray(e.A)) addrs = e.A.slice();
				else if (Array.isArray(e.addresses)) addrs = e.addresses.slice();
			}
			scopedLookup[d] = {ok: eok, addresses: addrs, ephemeral: true};
			if (!eok) bFail.push(d);
		}
		if (bFail.length > 0) {
			return precheckFail(bt, 'BOOTSTRAP_FAILED', 'bootstrap', 'later', bFail, scopedLookup);
		}
		if (sx.precheckFail === true || fl.fault === 'group_precheck_fail' || fl.fault === 'empty_cache') {
			return precheckFail(bt, 'GROUP_PRECHECK_FAILED', fl.fault === 'empty_cache' ? 'cache' : 'groups', 'later', [], scopedLookup);
		}

		var bg = cand.directGroups.byGroup || {};
		var gKeys = Object.keys(bg).sort();
		var gnames = [];
		var dDomList = [];
		for (i = 0; i < gKeys.length; i++) {
			var gk = gKeys[i];
			if (Array.isArray(bg[gk]) && bg[gk].length > 0) {
				gnames.push(gk);
				for (var j = 0; j < bg[gk].length; j++) dDomList.push(bg[gk][j]);
			}
		}
		var dDomains = uniqueSorted(dDomList);
		var gfail = Array.isArray(sx.groupFail) ? sx.groupFail.map(function(x) { return strVal(x, ''); }) : [];
		var pa = isObj(sx.precheckAnswers) ? sx.precheckAnswers : {};
		var ans = isObj(sx.answers) ? sx.answers : (isObj(sx.resolve) ? sx.resolve : {});
		var wan6Ready = boolVal(sx.wan6Ready, true);

		var noADom = null;
		var badDom = null;
		var checked = 0;
		for (i = 0; i < dDomains.length; i++) {
			d = dDomains[i];
			checked++;
			var po = own(pa, d) ? pa[d] : (own(ans, d) ? ans[d] : {A: ['192.0.2.10']});
			var an = nodeAddresses(po, 'A').length;
			var aan = nodeAddresses(po, 'AAAA').length;
			if (noADom === null && cand.nodeV4Only && an === 0) {
				noADom = d;
			} else if (badDom === null && (!isObj(po) || po.ok === false || (an === 0 && aan === 0) || (an === 0 && wan6Ready === false))) {
				badDom = d;
			}
		}

		var failedGroup = null;
		for (i = 0; i < gnames.length; i++) {
			if (hasItem(gfail, gnames[i])) {
				failedGroup = gnames[i];
				break;
			}
		}
		if (failedGroup !== null) {
			return precheckFail(bt, 'GROUP_PRECHECK_FAILED', 'groups', 'later', [], scopedLookup, {
				checkedDomains: checked, groups: gnames.length, conflicts: cand.conflicts.length, failedGroup: failedGroup
			});
		}
		if (noADom !== null) {
			return precheckFail(bt, 'NO_NODE_A', 'nodeV4Only', 'repair', [], scopedLookup, {
				checkedDomains: checked, groups: gnames.length, conflicts: cand.conflicts.length, failedDomain: maskDomain(noADom, extraSecrets)
			});
		}
		if (badDom !== null) {
			return precheckFail(bt, 'GROUP_PRECHECK_FAILED', 'groups', 'repair', [], scopedLookup, {
				checkedDomains: checked, groups: gnames.length, conflicts: cand.conflicts.length, failedDomain: maskDomain(badDom, extraSecrets)
			});
		}
		return {
			ok: true, code: null, path: null, retry: null,
			bootstrap: {targets: bt, failures: [], scopedLookup: scopedLookup, scope: 'precheck_only', persistedToRuntimeCache: false},
			groupSummary: {checkedDomains: checked, groups: gnames.length, conflicts: cand.conflicts.length}
		};
	}

	function compileDnsExecPlan(input) {
		var inp = isObj(input) ? input : {};
		var st = isObj(inp.store) ? inp.store : {};
		var kv = isObj(st.kv) ? st.kv : (isObj(inp.kv) ? inp.kv : {});
		var sx = isObj(inp.scopeState) ? inp.scopeState : (isObj(inp.scope) ? inp.scope : {});
		var rq = isObj(inp.req) ? inp.req : {};
		var changes = Array.isArray(inp.changes) ? inp.changes : (Array.isArray(rq.changes) ? rq.changes : []);
		var edition = lowerStr(inp.edition || inp.pkgType || kv.ss_basic_pkg_type || 'full') === 'lite' ? 'lite' : 'full';
		var runner = strVal(inp.runner, 'cold');
		var extraSecrets = collectSecretsFromKv(kv, inp.secrets);
		var rt0 = isObj(sx.runtime) ? sx.runtime : {};
		var domOv = isObj(rt0.domainOverrides) ? rt0.domainOverrides : {};
		var removedSources = Array.isArray(rt0.removedSources) ? rt0.removedSources.map(function(x) { return strVal(x, ''); }) : [];

		/* Resolve DNS plan and nodeV4Only from changes -> explicit input -> scopeState -> kv */
		var chPlan = null;
		var chV4 = null;
		var v4Changed = false;
		var i, j, c;
		for (i = 0; i < changes.length; i++) {
			c = changes[i];
			if (!isObj(c)) continue;
			if (c.field === 'ss_basic_dns_plan' && chPlan === null) chPlan = c.after;
			if ((c.field === 'ss_basic_node_ipv4_only' || c.field === 'node.ipv4Only') && chV4 === null) {
				chV4 = c.after;
				if (c.before !== c.after) v4Changed = true;
			}
		}
		var rtPlanRaw = lowerStr(trimStr(rt0.planSwitch));
		var rtPlan = (rtPlanRaw === '1' || rtPlanRaw === '2' || rtPlanRaw === 'chinadns-ng' || rtPlanRaw === 'smartdns' || rtPlanRaw === 'china' || rtPlanRaw === 'smart')
			? rtPlanRaw : null;
		var planRaw = chPlan !== null ? chPlan
			: (inp.dnsPlan !== undefined ? inp.dnsPlan
				: (sx.dnsPlan !== undefined ? sx.dnsPlan
					: (rtPlan !== null ? rtPlan : (kv.ss_basic_dns_plan || '1'))));
		var dnsPlan = normalizeDnsPlan(planRaw);
		var storeV4 = strVal(kv.ss_basic_node_ipv4_only, '0') === '1';
		var nodeV4Only;
		if (chV4 !== null) {
			nodeV4Only = chV4 === '1' || chV4 === true;
		} else if (typeof inp.nodeV4Only === 'boolean') {
			nodeV4Only = inp.nodeV4Only;
		} else if (typeof sx.nodeV4Only === 'boolean') {
			nodeV4Only = sx.nodeV4Only;
		} else {
			nodeV4Only = storeV4;
		}
		if (nodeV4Only !== storeV4) v4Changed = true;
		var nodeIpset = nodeV4Only ? 'ignlist' : 'ignlist,ignlist6';

		/* Bind #107 epoch + #108 tableId + resourceDigest */
		var epSrc = isObj(inp.epoch) ? inp.epoch : (isObj(rq.epoch) ? rq.epoch : (isObj(st.epoch) ? st.epoch : {}));
		var epoch = {
			bootId: strVal(epSrc.bootId, ''),
			wanEpoch: numVal(epSrc.wanEpoch, 0),
			runEpoch: numVal(epSrc.runEpoch, 0),
			savedRevision: numVal(epSrc.savedRevision !== undefined ? epSrc.savedRevision : st.savedRevision, 0),
			loadedRevision: epSrc.loadedRevision === null || epSrc.loadedRevision === undefined
				? (st.loadedRevision === undefined ? null : st.loadedRevision)
				: numVal(epSrc.loadedRevision, null),
			resourceDigest: strVal(inp.resourceDigest !== undefined ? inp.resourceDigest : epSrc.resourceDigest, ''),
			capabilityDigest: strVal(epSrc.capabilityDigest, '')
		};
		var tableId = inp.tableId !== undefined && inp.tableId !== null ? strVal(inp.tableId, '') : (sx.tableId ? strVal(sx.tableId, '') : null);

		/* Business IPv6 policy (STRICTLY independent of nodeV4Only!) */
		var b6in = isObj(sx.businessIPv6) ? sx.businessIPv6 : (isObj(inp.businessIPv6) ? inp.businessIPv6 : {});
		var b6pol = strVal(b6in.policy6 !== undefined ? b6in.policy6 : (b6in.policy !== undefined ? b6in.policy : (kv.ss_basic_proxy_ipv6_outbound || 'follow')), 'follow');
		var b6enabled = boolVal(b6in.enabled, strVal(kv.ss_basic_proxy_ipv6, '0') === '1');
		var b6aaaa = strVal(b6in.aaaa !== undefined ? b6in.aaaa : (sx.businessAaaa !== undefined ? sx.businessAaaa : ((b6pol === 'reject' || b6pol === 'filter') ? 'filter' : 'keep')), 'keep');
		var businessIPv6 = {enabled: b6enabled, policy6: b6pol, aaaa: b6aaaa};

		/* Extract nodes & upstreams */
		var nodeInfoRes = extractNodesFromKv(kv, inp.nodes, edition);
		var nodes = nodeInfoRes.nodes;
		var upRes = extractUpstreams(kv, sx);
		var upstreams = upRes.upstreams;
		var upstreamsByGroup = upRes.upstreamsByGroup;
		var invalidUpstreams = upRes.invalidUpstreams;
		var bootstrapTargets = upRes.bootstrapTargets;

		function isSourceRemoved(src, sid) {
			if (removedSources.length === 0) return false;
			if (sid && hasItem(removedSources, sid)) return true;
			if (src && hasItem(removedSources, src)) return true;
			var sSid = sanitizeSourceId(sid, extraSecrets);
			if (sSid && hasItem(removedSources, sSid)) return true;
			var sSrc = sanitizeSourceName(src, extraSecrets);
			if (sSrc && hasItem(removedSources, sSrc)) return true;
			return false;
		}

		function applyDomainOverride(rawDom, sid, src) {
			if (sid && own(domOv, sid)) return domOv[sid];
			var sSid = sanitizeSourceId(sid, extraSecrets);
			if (sSid && own(domOv, sSid)) return domOv[sSid];
			if (src && own(domOv, src)) return domOv[src];
			var sSrc = sanitizeSourceName(src, extraSecrets);
			if (sSrc && own(domOv, sSrc)) return domOv[sSrc];
			return rawDom;
		}

		function mkOcc(dom, kind, src, sid, grp, up, aaaa) {
			var gname = safeGroupName(grp);
			var upStr = typeof up === 'string' ? up : canonicalJson(up);
			var ipsetVal;
			if (gname === 'business') ipsetVal = 'business';
			else if ((kind === 'node' || kind === 'front') && nodeV4Only) ipsetVal = 'ignlist';
			else ipsetVal = nodeIpset;
			return {
				domain: normalizeDomain(dom),
				kind: kind,
				source: sanitizeSourceName(src, extraSecrets),
				sourceId: sanitizeSourceId(sid, extraSecrets),
				policy: {
					group: gname,
					upstream: upStr,
					aaaa: aaaa,
					ipset: ipsetVal
				}
			};
		}

		/* Build occurrences in exact parity order with ss_fss4_dns.sh */
		var occ = [];
		var n, target, fid, ovDom;
		for (i = 0; i < nodes.length; i++) {
			n = nodes[i];
			if (!n.domain) continue;
			if (n.dormantInLite) continue;
			if (isSourceRemoved(n.source, n.uid)) continue;
			ovDom = own(domOv, n.uid) ? domOv[n.uid] : (own(domOv, n.id) ? domOv[n.id] : n.domain);
			occ.push(mkOcc(ovDom, 'node', n.source, n.uid, 'node', 'chn', nodeV4Only ? 'filter' : 'keep'));
		}
		for (i = 0; i < nodes.length; i++) {
			n = nodes[i];
			if (!/^[1-9][0-9]*$/.test(n.frontRef)) continue;
			fid = n.frontRef;
			target = null;
			for (j = 0; j < nodes.length; j++) {
				if (nodes[j].id === fid && nodes[j].domain && !nodes[j].dormantInLite) {
					target = nodes[j];
					break;
				}
			}
			if (target && !isSourceRemoved(target.source, target.uid)) {
				ovDom = own(domOv, target.uid) ? domOv[target.uid] : (own(domOv, target.id) ? domOv[target.id] : target.domain);
				occ.push(mkOcc(ovDom, 'front', target.source, target.uid, 'node', 'chn', nodeV4Only ? 'filter' : 'keep'));
			}
		}
		var frontDomsIn = Array.isArray(sx.frontDomains) ? sx.frontDomains : (Array.isArray(inp.frontDomains) ? inp.frontDomains : []);
		for (i = 0; i < frontDomsIn.length; i++) {
			var fd = isObj(frontDomsIn[i]) ? frontDomsIn[i] : {domain: frontDomsIn[i]};
			var fpol = isObj(fd.policy) ? fd.policy : {};
			var fsrc = fd.source || 'front_explicit';
			var fsid = fd.sourceId || fd.uid || 'front_explicit';
			if (isSourceRemoved(fsrc, fsid)) continue;
			var fdom = applyDomainOverride(fd.domain || fd.host || '', fsid, fsrc);
			occ.push(mkOcc(
				fdom,
				'front',
				fsrc,
				fsid,
				fd.group || fpol.group || 'node',
				fd.upstream || fpol.upstream || 'chn',
				nodeV4Only ? 'filter' : (fd.aaaa || fpol.aaaa || 'keep')
			));
		}
		var frontNodesIn = Array.isArray(sx.frontNodes) ? sx.frontNodes : [];
		for (i = 0; i < frontNodesIn.length; i++) {
			var fnid = strVal(frontNodesIn[i], '');
			target = null;
			for (j = 0; j < nodes.length; j++) {
				if (nodes[j].id === fnid && nodes[j].domain && !nodes[j].dormantInLite) {
					target = nodes[j];
					break;
				}
			}
			if (target && !isSourceRemoved(target.source, target.uid)) {
				ovDom = own(domOv, target.uid) ? domOv[target.uid] : target.domain;
				occ.push(mkOcc(ovDom, 'front', target.source, target.uid, 'node', 'chn', nodeV4Only ? 'filter' : 'keep'));
			}
		}
		var expSources = [];
		var sList1 = Array.isArray(sx.sources) ? sx.sources : (Array.isArray(sx.domainSources) ? sx.domainSources : (Array.isArray(inp.sources) ? inp.sources : []));
		var sList2 = Array.isArray(sx.dedicatedSources) ? sx.dedicatedSources : (Array.isArray(inp.dedicatedSources) ? inp.dedicatedSources : []);
		for (i = 0; i < sList1.length; i++) expSources.push(sList1[i]);
		for (i = 0; i < sList2.length; i++) expSources.push(sList2[i]);
		for (i = 0; i < expSources.length; i++) {
			var rawS = expSources[i];
			if (isObj(rawS) && !enabledOk(rawS.enabled)) continue;
			var s = isObj(rawS) ? rawS : {domain: rawS};
			var ssrc = s.source || s.sourceId || s.origin || (s.dedicated === true ? 'dedicated' : 'explicit');
			var ssid = s.sourceId || s.uid || s.id || '';
			if (isSourceRemoved(ssrc, ssid)) continue;
			var sk = normalizeKind(s.kind || s.role || 'node');
			var sdom = applyDomainOverride(s.domain || s.host || '', ssid, ssrc);
			var spol = isObj(s.policy) ? s.policy : {};
			var sgrp = spol.group || s.group || ((sk === 'node' || sk === 'front') ? 'node' : (sk === 'bootstrap' ? 'bootstrap' : 'business'));
			var sup = spol.upstream || s.upstream || ((sk === 'node' || sk === 'front') ? 'chn' : (sk === 'bootstrap' ? 'direct' : 'default'));
			var saaaa = spol.aaaa || s.aaaa || (((sk === 'node' || sk === 'front') && nodeV4Only) ? 'filter' : (sk === 'business' ? b6aaaa : 'keep'));
			occ.push(mkOcc(sdom, sk, ssrc, ssid, sgrp, sup, saaaa));
		}
		var bizIn = Array.isArray(sx.businessDomains) ? sx.businessDomains : (Array.isArray(inp.businessDomains) ? inp.businessDomains : []);
		for (i = 0; i < bizIn.length; i++) {
			var bd = isObj(bizIn[i]) ? bizIn[i] : {domain: bizIn[i]};
			var bp = isObj(bd.policy) ? bd.policy : {};
			occ.push(mkOcc(
				bd.domain || bd.host || '',
				'business',
				bd.source || 'business',
				bd.id || '',
				bp.group || bd.group || 'business',
				bp.upstream || bd.upstream || 'default',
				bp.aaaa || bd.aaaa || b6aaaa
			));
		}

		var invalidDomainsRaw = [];
		var validOcc = [];
		for (i = 0; i < occ.length; i++) {
			if (isValidDomain(occ[i].domain)) {
				validOcc.push(occ[i]);
			} else {
				invalidDomainsRaw.push(occ[i].domain);
			}
		}
		var invalidDomains = uniqueSorted(invalidDomainsRaw);
		var allDomains = uniqueSorted(validOcc.map(function(o) { return o.domain; }));
		var choiceOrder = Array.isArray(sx.choiceOrder) ? sx.choiceOrder : (Array.isArray(inp.choiceOrder) ? inp.choiceOrder : null);

		/* Aggregate occurrences by normalized domain */
		var recMap = {};
		var domainRecords = [];
		var warnings = [];
		var conflicts = [];
		var grpRaw = {};
		var nodeDomains = [];
		var frontDomains = [];
		var businessDomains = [];

		for (i = 0; i < allDomains.length; i++) {
			var dom = allDomains[i];
			var rows = [];
			var roleList = [];
			var pols = [];
			var polSeen = Object.create(null);
			var srcObjs = [];
			var srcSeen = Object.create(null);
			var srcNamesRaw = [];
			for (j = 0; j < validOcc.length; j++) {
				var o = validOcc[j];
				if (o.domain !== dom) continue;
				rows.push(o);
				roleList.push(o.kind);
				var pk = canonicalJson(o.policy);
				if (!polSeen[pk]) {
					polSeen[pk] = true;
					pols.push(o.policy);
				}
				var so = {source: o.source, sourceId: o.sourceId, kind: o.kind};
				var skey = canonicalJson(so);
				if (!srcSeen[skey]) {
					srcSeen[skey] = true;
					srcObjs.push(so);
				}
				srcNamesRaw.push(o.source);
			}
			var roles = uniqueSorted(roleList);
			var sourceNames = uniqueSorted(srcNamesRaw);
			srcObjs.sort(function(a, b) {
				if (a.source !== b.source) return a.source < b.source ? -1 : 1;
				if (a.kind !== b.kind) return a.kind < b.kind ? -1 : 1;
				return a.sourceId < b.sourceId ? -1 : (a.sourceId > b.sourceId ? 1 : 0);
			});

			/* Active policy choice: NEVER invent new override priority */
			var chosenPolicy = pols[0];
			var chosenBy = 'single';
			if (pols.length > 1) {
				chosenBy = 'input_order';
				if (choiceOrder) {
					for (var ci = 0; ci < choiceOrder.length; ci++) {
						var co = choiceOrder[ci];
						var hit = null;
						for (var pi = 0; pi < pols.length; pi++) {
							var p = pols[pi];
							if (isObj(co)) {
								if (canonicalJson(p) === canonicalJson(co) || p.group === strVal(co.group, '')) {
									hit = p; break;
								}
							} else {
								var cs = strVal(co, '');
								if (p.group === cs || p.upstream === cs) {
									hit = p; break;
								}
							}
						}
						if (hit !== null) {
							chosenPolicy = hit;
							chosenBy = 'choice_order';
							break;
						}
					}
				}
			}
			var isNodeOrFront = hasItem(roles, 'node') || hasItem(roles, 'front');
			var effAaaa = (isNodeOrFront && nodeV4Only) ? 'filter' : (chosenPolicy.aaaa || 'keep');
			var rec = {
				domain: dom,
				roles: roles,
				sources: srcObjs,
				sourceNames: sourceNames,
				policies: pols,
				policyConflict: pols.length > 1,
				policy: chosenPolicy,
				chosenBy: chosenBy,
				aaaa: effAaaa
			};
			recMap[dom] = rec;
			domainRecords.push(rec);
			if (hasItem(roles, 'node')) nodeDomains.push(dom);
			if (hasItem(roles, 'front')) frontDomains.push(dom);
			if (hasItem(roles, 'business')) businessDomains.push(dom);
			if (isNodeOrFront) {
				var dg = chosenPolicy.group;
				if (!own(grpRaw, dg)) grpRaw[dg] = [];
				grpRaw[dg].push(dom);
			}
			if (rec.policyConflict) {
				var masked = maskDomain(dom, extraSecrets);
				warnings.push({
					code: 'DNS_POLICY_CONFLICT',
					domain: dom,
					redactedDomain: masked,
					sources: sourceNames.slice(),
					chosenGroup: chosenPolicy.group
				});
				conflicts.push({
					code: 'DNS_POLICY_CONFLICT',
					domain: masked,
					domainDigest: sha256Hex(dom).slice(0, 12),
					sources: sourceNames.slice(),
					sourceCount: sourceNames.length,
					activeChoice: deepClone(chosenPolicy),
					chosenBy: chosenBy,
					policyCount: pols.length,
					affectedRoles: roles.slice()
				});
			}
		}

		/* Direct groups: "node" first (anti-loop order & jq insertion-order parity), then remaining groups sorted */
		var byGroup = {node: []};
		var grpKeys = Object.keys(grpRaw).sort();
		for (i = 0; i < grpKeys.length; i++) {
			byGroup[grpKeys[i]] = uniqueSorted(grpRaw[grpKeys[i]]);
		}
		var otherGroupKeys = [];
		var rawBgKeys = Object.keys(byGroup).sort();
		for (i = 0; i < rawBgKeys.length; i++) {
			if (rawBgKeys[i] !== 'node') otherGroupKeys.push(rawBgKeys[i]);
		}
		var allByGroupKeys = ['node'].concat(otherGroupKeys);
		var groupObjs = [];
		for (i = 0; i < allByGroupKeys.length; i++) {
			var bgk = allByGroupKeys[i];
			if (byGroup[bgk].length > 0) {
				groupObjs.push({
					group: bgk,
					set: bgk === 'node' ? 'node_direct' : safeGroupName(bgk),
					domains: byGroup[bgk].slice()
				});
			}
		}

		/* SmartDNS sets, rules, anti-inheritance & IPv6 policy (exact parity with ss_fss4_dns.sh) */
		var domainSets = [];
		var sdRules = [];
		for (i = 0; i < groupObjs.length; i++) {
			var go = groupObjs[i];
			domainSets.push({
				name: go.set,
				logical: go.group,
				file: go.group === 'node' ? 'ss_node_domains.txt' : ('dns_group_' + go.set + '.txt')
			});
			sdRules.push({
				set: go.set,
				group: go.group,
				upstreamPolicy: recMap[go.domains[0]].policy.upstream,
				rule: 'direct_explicit',
				antiInherit: true,
				afterProxy: true,
				ipset: nodeV4Only ? '#4:ignlist,#6:-' : '#4:ignlist,#6:ignlist6'
			});
		}
		if (bootstrapTargets.length > 0) {
			domainSets.push({name: 'bootstrap_dns', logical: 'bootstrap', file: 'dns_bootstrap.txt'});
		}
		var aiDomsRaw = [];
		if (Array.isArray(sx.antiInheritDomains)) {
			for (i = 0; i < sx.antiInheritDomains.length; i++) {
				var aid = normalizeDomain(sx.antiInheritDomains[i]);
				if (isValidDomain(aid)) aiDomsRaw.push(aid);
			}
		}
		var aiDoms = uniqueSorted(aiDomsRaw);
		if (aiDoms.length > 0) {
			sdRules.push({
				set: 'chnlist_noipset',
				group: 'direct_exception',
				upstreamPolicy: 'chn',
				rule: 'direct_override_proxy_parent',
				antiInherit: true,
				afterProxy: true,
				ipset: '#4:chnlist,#6:chnlist6'
			});
		}
		if (bootstrapTargets.length > 0) {
			sdRules.push({
				set: 'bootstrap_dns',
				group: 'bootstrap',
				upstreamPolicy: 'direct',
				rule: 'bootstrap_direct',
				antiInherit: false,
				afterProxy: true,
				ipset: '#4:ignlist,#6:ignlist6'
			});
		}
		var antiInheritRaw = [];
		for (i = 0; i < sdRules.length; i++) {
			if (sdRules[i].antiInherit) antiInheritRaw.push(sdRules[i].set);
		}
		var antiInherit = uniqueSorted(antiInheritRaw);

		var sdIpv6 = [];
		for (i = 0; i < groupObjs.length; i++) {
			if (groupObjs[i].group === 'node') {
				sdIpv6.push('address /domain-set:' + groupObjs[i].set + '/' + (nodeV4Only ? '#6' : '-6'));
			}
		}
		for (i = 0; i < groupObjs.length; i++) {
			if (groupObjs[i].group !== 'node') {
				sdIpv6.push('address /domain-set:' + groupObjs[i].set + '/' + (nodeV4Only ? '#6' : '-6'));
			}
		}
		if (bootstrapTargets.length > 0) sdIpv6.push('address /domain-set:bootstrap_dns/-6');
		if (aiDoms.length > 0) sdIpv6.push('address /domain-set:chnlist_noipset/-6');

		var smartdns = {
			domainSets: domainSets,
			rules: sdRules,
			antiInherit: antiInherit,
			ipv6Policy: sdIpv6,
			directExceptions: aiDoms
		};

		/* ChinaDNS-NG groups & no-ipv6 tags */
		var cdGroups = [];
		for (i = 0; i < groupObjs.length; i++) {
			var cg = groupObjs[i];
			cdGroups.push({
				name: cg.group === 'node' ? 'node' : cg.group,
				tag: cg.group === 'node' ? 'tag:node' : ('tag:' + cg.group),
				domainFile: cg.group === 'node' ? 'ss_node_domains.txt' : ('dns_group_' + cg.set + '.txt'),
				upstreamGroup: cg.group === 'node' ? 'chn' : cg.group,
				ipset: nodeV4Only ? 'ignlist' : 'ignlist,ignlist6',
				noIpv6: nodeV4Only
			});
		}
		var noIpv6TagsRaw = Array.isArray(sx.noIpv6Tags) ? sx.noIpv6Tags.slice() : [];
		if (nodeV4Only) {
			for (i = 0; i < cdGroups.length; i++) {
				noIpv6TagsRaw.push(cdGroups[i].tag);
			}
		}
		var noIpv6Tags = uniqueOrder(noIpv6TagsRaw);
		var chinaDnsNg = {
			groups: cdGroups,
			noIpv6Tags: noIpv6Tags,
			nodeTag: 'tag:node'
		};

		/* Config references (exact parity with ss_fss4_dns.sh) */
		var cfgRefsRaw = [];
		for (i = 0; i < groupObjs.length; i++) {
			var gName = groupObjs[i].group;
			cfgRefsRaw.push('group:' + (gName === 'node' ? 'node' : gName));
			cfgRefsRaw.push('upstream:' + (gName === 'node' ? 'chn' : gName));
		}
		if (dnsPlan === '1') {
			for (i = 0; i < cdGroups.length; i++) {
				cfgRefsRaw.push('chinadns-ng.group.' + cdGroups[i].name);
				if (nodeV4Only) cfgRefsRaw.push('chinadns-ng.no-ipv6.' + cdGroups[i].tag);
			}
		} else {
			for (i = 0; i < domainSets.length; i++) cfgRefsRaw.push('smartdns.domain-set.' + domainSets[i].name);
			for (i = 0; i < sdRules.length; i++) cfgRefsRaw.push('smartdns.domain-rules.' + sdRules[i].set);
			for (i = 0; i < sdIpv6.length; i++) cfgRefsRaw.push('smartdns.ipv6:' + sdIpv6[i]);
		}
		cfgRefsRaw.push(nodeV4Only ? 'policy:nodeV4Only=1' : 'policy:nodeV4Only=0');
		var configRefs = uniqueSorted(cfgRefsRaw);

		/* Node availability map */
		var ansMap = isObj(sx.answers) ? sx.answers : (isObj(sx.resolve) ? sx.resolve : {});
		var nodeAvailability = {};
		for (i = 0; i < domainRecords.length; i++) {
			var dr = domainRecords[i];
			if (!hasItem(dr.roles, 'node') && !hasItem(dr.roles, 'front')) continue;
			var ao = isObj(ansMap[dr.domain]) ? ansMap[dr.domain] : {};
			var answered = own(ansMap, dr.domain);
			var aList = nodeAddresses(ao, 'A');
			var aaaaList = nodeAddresses(ao, 'AAAA');
			var noA = answered && aList.length === 0 && nodeV4Only;
			var bothEmpty = answered && aList.length === 0 && aaaaList.length === 0;
			var prefFam = (aList.length > 0 || !answered) ? 'A' : (aaaaList.length > 0 ? (nodeV4Only ? 'none' : 'AAAA') : 'none');
			nodeAvailability[dr.domain] = {
				domain: dr.domain,
				preferredFamily: prefFam,
				query: (nodeV4Only || aList.length > 0 || !answered) ? 'A' : 'AAAA',
				reuseCachedAAAA: !nodeV4Only,
				dropAAAA: nodeV4Only,
				unavailable: noA || bothEmpty,
				code: noA ? 'NO_NODE_A' : (bothEmpty ? 'DOMAIN_UNRESOLVED' : null),
				silentDirect: false,
				routeToDirect: false,
				dropAllAAAA: false
			};
		}

		/* Exact candidateCore matching ss_fss4_dns.sh for cryptographic candidateDigest parity! */
		var domainPolicies = {};
		for (i = 0; i < domainRecords.length; i++) {
			var r = domainRecords[i];
			domainPolicies[r.domain] = {
				group: r.policy.group,
				upstream: r.policy.upstream,
				aaaa: r.aaaa,
				roles: r.roles
			};
		}
		var directGroups = {byGroup: byGroup, node: byGroup.node.slice()};
		var candidateCore = {
			dnsPlan: dnsPlan,
			nodeV4Only: nodeV4Only,
			wanEpoch: epoch.wanEpoch,
			resourceDigest: epoch.resourceDigest,
			directGroups: directGroups,
			upstreams: upstreams,
			upstreamsByGroup: upstreamsByGroup,
			bootstrapDomains: bootstrapTargets,
			bootstrapTargets: bootstrapTargets,
			smartdns: smartdns,
			chinaDnsNg: chinaDnsNg,
			configRefs: configRefs,
			businessIPv6: businessIPv6,
			domainPolicies: domainPolicies
		};
		/* Matches ss_fss4_dns.sh: jq -cS '.candidateCore' > file && sha256sum < file (includes trailing LF). */
		var candidateDigest = sha256Hex(canonicalJson(candidateCore) + '\n');

		/* Effects & restart scope */
		var effects = ['bootstrap_upstream', 'precheck_groups', 'reload_dns', 'verify_udp_tcp', 'verify_query'];
		if (nodeV4Only) effects.push('filter_node_aaaa');
		if (v4Changed) effects.push('full_restart');

		/* Anti-loop ordering & set isolation proof */
		var smartAntiLoopOrder = ['shunt_proxy', 'gfwlist', 'black_list', 'rotlist'];
		if (byGroup.node.length > 0) smartAntiLoopOrder.push('node_direct');
		for (i = 0; i < groupObjs.length; i++) {
			if (groupObjs[i].group !== 'node') smartAntiLoopOrder.push(groupObjs[i].set);
		}
		if (bootstrapTargets.length > 0) smartAntiLoopOrder.push('bootstrap_dns');

		var chinaGroupOrder = [];
		if (byGroup.node.length > 0) chinaGroupOrder.push('node');
		for (i = 0; i < groupObjs.length; i++) {
			if (groupObjs[i].group !== 'node') chinaGroupOrder.push(groupObjs[i].group);
		}
		chinaGroupOrder.push('black');

		var setIsolation = {
			nodeDirectSets: nodeV4Only ? SET_ISOLATION_BASE.nodeDirectSetsV4Only.slice() : SET_ISOLATION_BASE.nodeDirectSetsDual.slice(),
			staticWblistSets: SET_ISOLATION_BASE.staticWblistSets.slice(),
			dnsDynamicSets: SET_ISOLATION_BASE.dnsDynamicSets.slice(),
			shuntDerivedSets: SET_ISOLATION_BASE.shuntDerivedSets.slice(),
			dnsDynamicIsolatedFromStatic: true,
			dnsDynamicIsolatedFromShunt: true
		};

		var result = {
			schema: VERSION,
			scope: SCOPE,
			runner: runner,
			edition: edition,
			dnsPlan: dnsPlan,
			planName: planNameFor(dnsPlan),
			resolver: planNameFor(dnsPlan),
			routesResolver: resolverFor(dnsPlan),
			nodeV4Only: nodeV4Only,
			wanEpoch: epoch.wanEpoch,
			bootId: epoch.bootId,
			resourceDigest: epoch.resourceDigest,
			tableId: tableId,
			epoch: epoch,
			businessIPv6: businessIPv6,
			businessIPv6Unchanged: true,
			businessDomains: businessDomains.sort(),
			nodeDomains: nodeDomains.sort(),
			frontDomains: frontDomains.sort(),
			bootstrapDomains: bootstrapTargets.slice(),
			literalIpNodes: nodeInfoRes.literalIpNodes,
			dormantFullOnlyNodes: nodeInfoRes.dormantFullOnlyNodes,
			domainRecords: domainRecords,
			byDomain: recMap,
			directGroups: directGroups,
			upstreams: upstreams,
			upstreamsByGroup: upstreamsByGroup,
			bootstrapTargets: bootstrapTargets,
			smartdns: smartdns,
			chinaDnsNg: chinaDnsNg,
			antiLoopOrder: dnsPlan === '2' ? smartAntiLoopOrder : chinaGroupOrder,
			configRefs: configRefs,
			setIsolation: setIsolation,
			nodeAvailability: nodeAvailability,
			warnings: warnings,
			conflicts: conflicts,
			invalidUpstreams: invalidUpstreams,
			invalidDomains: invalidDomains,
			effects: effects,
			restartScope: v4Changed ? 'full_restart' : 'dns_reload',
			coldStartEquivalent: true,
			candidateCore: candidateCore,
			candidateDigest: candidateDigest,
			binding: {
				tableId: tableId,
				bootId: epoch.bootId,
				wanEpoch: epoch.wanEpoch,
				runEpoch: epoch.runEpoch,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				resourceDigest: epoch.resourceDigest,
				candidateDigest: candidateDigest,
				bindingDigest: canonicalDigest({
					tableId: tableId,
					bootId: epoch.bootId,
					wanEpoch: epoch.wanEpoch,
					savedRevision: epoch.savedRevision,
					resourceDigest: epoch.resourceDigest,
					candidateDigest: candidateDigest
				})
			},
			evidenceLevel: 'predicted',
			externalProbesSent: 0,
			defaultExternalProbe: false
		};

		result.precheck = runPrecheck(result, sx, inp.fault, extraSecrets);
		return redactTree(result, extraSecrets);
	}

	/* =========================================================================
	 * 2. Staging, Dual-Protocol Switch & Honest Verification
	 * ========================================================================= */
	function verifyBindAddress(observedBind, expectedBind) {
		if (!expectedBind) return true;
		var exp = lowerStr(trimStr(expectedBind)).replace(/^\[|\]$/g, '');
		var obs = lowerStr(trimStr(observedBind)).replace(/^\[|\]$/g, '');
		if (!obs) return false;
		if (exp === '::') return obs === '::';
		if (exp === '0.0.0.0') return obs === '0.0.0.0';
		return obs === exp;
	}

	function evaluateLocalVerification(plan, obs, fault, extraSecrets) {
		var l = isObj(obs.listeners) ? obs.listeners : {};
		var fl = isObj(fault) ? fault : {};
		var lu0 = boolVal(l.udp, false);
		var lt0 = boolVal(l.tcp, false);
		var lu1 = obs.udpListener !== undefined ? boolVal(obs.udpListener, lu0) : lu0;
		var lt1 = obs.tcpListener !== undefined ? boolVal(obs.tcpListener, lt0) : lt0;
		var udpL = (fl.udpReady === false || fl.fault === 'tcp_only') ? false : lu1;
		var tcpL = (fl.tcpReady === false || fl.fault === 'udp_only' || fl.fault === 'tcp_missing' || fl.fault === 'protocol_udp_only') ? false : lt1;

		var owner = strVal(l.owner, '');
		var udpOwner = strVal(l.udpOwner, owner);
		var tcpOwner = strVal(l.tcpOwner, owner);
		var splitOwner = l.splitOwner === true || (udpOwner !== '' && tcpOwner !== '' && udpOwner !== tcpOwner);
		var ownerOk = !splitOwner && (owner === '' || owner === plan.resolver) &&
			(udpOwner === '' || udpOwner === plan.resolver) &&
			(tcpOwner === '' || tcpOwner === plan.resolver);

		var expectedBind = strVal(l.expectedBindAddr !== undefined ? l.expectedBindAddr : obs.expectedBind, '');
		var fallbackBind = l.bindAddr !== undefined ? l.bindAddr : (l.observedBind !== undefined ? l.observedBind : obs.observedBind);
		var udpBindOk = verifyBindAddress(l.udpBindAddr !== undefined ? l.udpBindAddr : fallbackBind, expectedBind);
		var tcpBindOk = verifyBindAddress(l.tcpBindAddr !== undefined ? l.tcpBindAddr : fallbackBind, expectedBind);
		var bindAddrOk = udpBindOk && tcpBindOk;

		var udpBase = udpL && ownerOk && udpBindOk;
		var tcpBase = tcpL && ownerOk && tcpBindOk;

		var ans = isObj(obs.answers) ? obs.answers : (isObj(obs.resolve) ? obs.resolve : {});
		var qf = isObj(obs.queryFail) ? obs.queryFail : {};
		var lq = isObj(obs.localQueries) ? obs.localQueries : {};
		var vds;
		if (Array.isArray(obs.verifyDomains) && obs.verifyDomains.length > 0) {
			vds = obs.verifyDomains.map(function(x) { return lowerStr(strVal(x, '')); });
		} else {
			vds = uniqueSorted(plan.nodeDomains.concat(plan.frontDomains, plan.businessDomains));
		}
		if (vds.length === 0) vds = ['dns-check.invalid'];

		function normArr(arr) {
			if (!Array.isArray(arr)) return [];
			return arr.map(function(x) { return strVal(x, ''); }).sort();
		}
		function pickBool2(a, b, d) {
			if (a === true || a === false) return a;
			if (b === true || b === false) return b;
			return d;
		}
		function eqArr(a, b) {
			if (a.length !== b.length) return false;
			for (var k = 0; k < a.length; k++) if (a[k] !== b[k]) return false;
			return true;
		}

		var rows = [];
		var udpOk = udpBase;
		var tcpOk = tcpBase;
		var aOk = true;
		var aaaaOk = true;
		var i, d;
		for (i = 0; i < vds.length; i++) {
			d = vds[i];
			var aObj = isObj(ans[d]) ? ans[d] : null;
			var ao = aObj || {A: ['192.0.2.80'], AAAA: ['2001:db8::80']};
			var expA = (aObj !== null && own(ao, 'A')) ? normArr(ao.A) : ['192.0.2.80'];
			var isNodeOrFront = hasItem(plan.nodeDomains, d) || hasItem(plan.frontDomains, d);
			var recDom = plan.byDomain && plan.byDomain[d];
			var pol = (recDom && recDom.aaaa) ? recDom.aaaa
				: ((plan.nodeV4Only && isNodeOrFront) ? 'filter' : (plan.businessIPv6 ? plan.businessIPv6.aaaa : 'keep'));
			var refusedAAAA = ao.aaaaRefused === true || ao.aaaaRefused === 'true';
			var expAAAA;
			if (pol === 'filter' || refusedAAAA) {
				expAAAA = [];
			} else if (aObj !== null && own(ao, 'AAAA')) {
				expAAAA = normArr(ao.AAAA);
			} else {
				expAAAA = ['2001:db8::80'];
			}

			var q = isObj(lq[d]) ? lq[d] : {};
			var qfD = isObj(qf[d]) ? qf[d] : {};
			var qUdp = pickBool2(q.udp, q.udpA, true);
			var qTcp = pickBool2(q.tcp, q.tcpA, true);
			var obsA;
			if (own(q, 'A')) obsA = normArr(q.A);
			else if (qfD.A === true || qf.udpA === true || qf.tcpA === true || fl.aFail === true) obsA = [];
			else obsA = expA.slice();

			var obsAAAA;
			if (own(q, 'AAAA')) obsAAAA = normArr(q.AAAA);
			else if (qfD.AAAA === true) obsAAAA = pol === 'filter' ? ['2001:db8::dead'] : [];
			else if ((fl.dropBusinessAAAA === true && pol === 'keep') || (fl.aaaaLeak === true && pol === 'filter')) {
				obsAAAA = pol === 'filter' ? ['2001:db8::dead'] : [];
			} else {
				obsAAAA = expAAAA.slice();
			}

			var rcode = upperStr(trimStr(q.aaaaRcode));
			var rcodeOk = rcode === '' ||
				((pol === 'filter' || refusedAAAA || expAAAA.length === 0)
					? (rcode === 'NODATA' || rcode === 'REFUSED' || rcode === 'NOERROR')
					: (rcode === 'NOERROR'));
			var domAOk = eqArr(obsA, expA) && ((pol !== 'filter' || !isNodeOrFront) || expA.length > 0);
			var domAAAAOk = eqArr(obsAAAA, expAAAA) && rcodeOk;
			var uok = udpBase && qUdp;
			var tok = tcpBase && qTcp;
			rows.push({
				domain: maskDomain(d, extraSecrets),
				domainDigest: sha256Hex(d).slice(0, 12),
				policy: pol,
				udpOk: uok,
				tcpOk: tok,
				aOk: domAOk,
				aaaaOk: domAAAAOk,
				aCount: obsA.length,
				aaaaCount: obsAAAA.length,
				expectedFilterAAAA: pol === 'filter',
				refusedAAAAExpected: refusedAAAA
			});
			udpOk = udpOk && uok;
			tcpOk = tcpOk && tok;
			aOk = aOk && domAOk;
			aaaaOk = aaaaOk && domAAAAOk;
		}

		var dualOk = udpOk && tcpOk;
		var qOk = aOk && aaaaOk;
		var firstFailure = null;
		if (!dualOk) {
			firstFailure = {kind: 'protocol', path: !udpOk ? 'udp' : 'tcp', domain: null};
		} else if (!aOk) {
			for (i = 0; i < rows.length; i++) {
				if (!rows[i].aOk) { firstFailure = {kind: 'query', path: 'A', domain: rows[i].domain}; break; }
			}
		} else if (!aaaaOk) {
			for (i = 0; i < rows.length; i++) {
				if (!rows[i].aaaaOk) { firstFailure = {kind: 'query', path: 'AAAA', domain: rows[i].domain}; break; }
			}
		}

		return {
			udpReady: udpBase,
			tcpReady: tcpBase,
			dualProtocolReady: dualOk && ownerOk && bindAddrOk,
			queryReady: qOk,
			aReady: aOk,
			aaaaReady: aaaaOk,
			udpQueriesOk: udpOk,
			tcpQueriesOk: tcpOk,
			dnsReady: dualOk && qOk && ownerOk && bindAddrOk,
			owner: owner,
			ownerOk: ownerOk,
			splitOwner: splitOwner,
			bindAddrOk: bindAddrOk,
			perDomain: rows,
			firstFailure: firstFailure,
			firewallReady: 'unverified',
			hostReady: 'unverified',
			dnsOnly: true
		};
	}

	function buildReadinessLayers(verify, obs) {
		var fwIn = isObj(obs && obs.firewall) ? obs.firewall : {};
		var hostIn = isObj(obs && obs.host) ? obs.host : {};
		var fwStatus = fwIn.status ? strVal(fwIn.status, 'unverified') : (fwIn.verified === true ? 'verified' : 'unverified');
		var hostStatus = hostIn.status ? strVal(hostIn.status, 'unverified') : (hostIn.verified === true ? 'verified' : 'unverified');
		return {
			dns: {
				ready: verify.dnsReady === true,
				status: verify.dnsReady ? 'verified' : 'failed',
				udp: verify.udpReady === true,
				tcp: verify.tcpReady === true,
				dualProtocolReady: verify.dualProtocolReady === true,
				query: verify.queryReady === true,
				a: verify.aReady === true,
				aaaa: verify.aaaaReady === true,
				evidenceLevel: verify.dnsReady ? 'loaded' : 'unknown'
			},
			firewall: {
				ready: fwStatus === 'verified',
				status: fwStatus,
				evidenceLevel: fwStatus === 'verified' ? 'loaded' : 'unknown'
			},
			host: {
				ready: hostStatus === 'verified',
				status: hostStatus,
				evidenceLevel: hostStatus === 'verified' ? 'loaded' : 'unknown'
			},
			dnsOnly: true,
			dnsImpliesFirewallReady: false,
			dnsImpliesHostReady: false
		};
	}

	function evaluateDnsPublish(planOrInput, runtimeObs, options) {
		var opts = isObj(options) ? options : {};
		var obs = isObj(runtimeObs) ? runtimeObs : {};
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var plan = (isObj(planOrInput) && own(planOrInput, 'candidateDigest') && own(planOrInput, 'precheck'))
			? deepClone(planOrInput)
			: compileDnsExecPlan(planOrInput);
		var fl = isObj(obs.fault) ? obs.fault : (isObj(opts.fault) ? opts.fault : {});
		var prevRt = isObj(obs.previousRuntime) ? deepClone(obs.previousRuntime) : {
			published: false,
			version: plan.epoch.savedRevision,
			loadedRevision: plan.epoch.loadedRevision,
			runEpoch: plan.epoch.runEpoch,
			candidateDigest: null,
			directGroups: {byGroup: {node: []}, node: []},
			cache: {A: {}, AAAA: {}},
			ready: null,
			publishCount: 0
		};
		if (!isObj(prevRt.cache)) prevRt.cache = {A: {}, AAAA: {}};
		if (!isObj(prevRt.cache.A)) prevRt.cache.A = {};
		if (!isObj(prevRt.cache.AAAA)) prevRt.cache.AAAA = {};
		var oldSaved = numVal(plan.epoch.savedRevision, 0);
		var oldLoaded = plan.epoch.loadedRevision === null || plan.epoch.loadedRevision === undefined ? null : numVal(plan.epoch.loadedRevision, null);
		var oldRun = numVal(plan.epoch.runEpoch, 0);
		var reqId = strVal(opts.requestId || obs.requestId, 'R_DNS_EVAL');
		var prevCount = numVal(prevRt.publishCount, 0);

		/* S107-11: prior preview plan drift / effects expansion -> REPLAN, reusePlan: false, 0 writes */
		if (isObj(obs.priorPlan)) {
			var priorEff = Array.isArray(obs.priorPlan.effects) ? obs.priorPlan.effects : [];
			var effExpanded = false;
			for (var ei = 0; ei < plan.effects.length; ei++) {
				if (!hasItem(priorEff, plan.effects[ei])) {
					effExpanded = true;
					break;
				}
			}
			if (effExpanded || (obs.priorPlan.candidateDigest && obs.priorPlan.candidateDigest !== plan.candidateDigest)) {
				return redactTree({
					ok: false,
					published: false,
					state: 'failed',
					code: effExpanded ? 'REPLAN' : 'INPUT_CHANGED',
					path: effExpanded ? 'effects' : 'dns.candidateDigest',
					reusePlan: false,
					writes: 0,
					savedRevision: oldSaved,
					loadedRevision: oldLoaded,
					loadedVerified: false,
					guardState: 'unchanged',
					releaseGuard: false,
					rollback: 'not_required',
					nextAction: 'preview',
					effects: plan.effects.slice(),
					runtime: prevRt,
					publishCount: prevCount,
					bootstrapCacheLeaked: false,
					evidenceLevel: 'predicted',
					externalProbesSent: 0,
					defaultExternalProbe: false
				}, extraSecrets);
			}
		}

		/* Epoch drift guard before write */
		if (isObj(obs.epoch)) {
			if ((obs.epoch.wanEpoch !== undefined && numVal(obs.epoch.wanEpoch, -1) !== plan.epoch.wanEpoch) ||
				(obs.epoch.bootId !== undefined && strVal(obs.epoch.bootId, '') !== plan.epoch.bootId)) {
				return redactTree({
					ok: false,
					published: false,
					state: 'failed',
					code: 'STALE_WAN_EPOCH',
					path: 'wanEpoch',
					writes: 0,
					savedRevision: oldSaved,
					loadedRevision: oldLoaded,
					loadedVerified: false,
					guardState: 'unchanged',
					releaseGuard: false,
					rollback: 'not_required',
					nextAction: 'preview',
					runtime: prevRt,
					publishCount: prevCount,
					bootstrapCacheLeaked: false,
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				}, extraSecrets);
			}
		}

		/* S107-14 / S107-15 crash/disconnect cut reconciliation */
		if (obs.cut === 'saved') {
			var cutSaved = obs.saved !== undefined ? numVal(obs.saved, oldSaved + 1) : (oldSaved + 1);
			var cutLoaded = obs.loaded !== undefined ? obs.loaded : oldLoaded;
			var cutVerified = obs.verified !== false;
			return redactTree({
				ok: false,
				published: false,
				state: cutVerified ? 'old_running' : 'unknown',
				savedRevision: cutSaved,
				loadedRevision: cutVerified ? cutLoaded : null,
				loadedVerified: false,
				autoApply: false,
				autoRetry: false,
				guardState: cutVerified ? 'unchanged' : 'unknown',
				releaseGuard: false,
				rollback: 'not_required',
				nextAction: cutVerified ? 'apply' : 'reconcile',
				failure: {code: 'LOAD_NOT_COMPLETED', path: 'saved'},
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'unknown',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}
		if (obs.cut === 'loading') {
			var hasGuard = obs.guard === true || obs.guardState === 'active';
			var rtProof = obs.runtimeProof === true;
			if (!rtProof && hasGuard) {
				return redactTree({
					ok: false,
					published: false,
					state: 'protected',
					savedRevision: obs.saved !== undefined ? numVal(obs.saved, oldSaved + 1) : (oldSaved + 1),
					loadedRevision: null,
					loadedVerified: false,
					autoApply: false,
					autoRetry: false,
					guardState: 'active',
					releaseGuard: false,
					retainSnapshot: true,
					rollback: 'unavailable',
					nextAction: 'reconcile',
					failure: {code: 'LOAD_INTERRUPTED_GUARDED', path: 'loading'},
					runtime: prevRt,
					publishCount: prevCount,
					bootstrapCacheLeaked: false,
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				}, extraSecrets);
			}
			return redactTree({
				ok: false,
				published: false,
				state: 'unknown',
				savedRevision: obs.saved !== undefined ? numVal(obs.saved, oldSaved + 1) : (oldSaved + 1),
				loadedRevision: null,
				loadedVerified: false,
				autoApply: false,
				autoRetry: false,
				guardState: 'unknown',
				releaseGuard: false,
				retainSnapshot: true,
				rollback: 'unavailable',
				nextAction: 'reconcile',
				failure: {code: 'RECONCILE_REQUIRED', path: 'loading'},
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'unknown',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}
		if (obs.cut === 'load_written') {
			return redactTree({
				ok: false,
				published: false,
				state: 'unknown',
				savedRevision: oldSaved + 1,
				loadedRevision: null,
				loadedVerified: false,
				autoApply: false,
				autoRetry: false,
				guardState: 'unknown',
				releaseGuard: false,
				retainSnapshot: true,
				rollback: 'unavailable',
				nextAction: 'reconcile',
				failure: {code: 'RECONCILE_REQUIRED', path: 'load_written'},
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'unknown',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}

		/* Pre-publish gate: bootstrap + all-group precheck MUST pass before any write or publish */
		var preErr = !plan.precheck.ok;
		var preCode = plan.precheck.code;
		var prePath = plan.precheck.path;
		if (!preErr && (fl.fault === 'bootstrap_fail' || fl.fault === 'group_precheck_fail' || fl.fault === 'empty_cache')) {
			preErr = true;
			preCode = fl.fault === 'bootstrap_fail' ? 'BOOTSTRAP_FAILED' : 'GROUP_PRECHECK_FAILED';
			prePath = fl.fault === 'bootstrap_fail' ? 'bootstrap' : (fl.fault === 'empty_cache' ? 'cache' : 'groups');
		}
		if (preErr) {
			return redactTree({
				ok: false,
				published: false,
				state: 'failed',
				savedRevision: oldSaved,
				loadedRevision: oldLoaded,
				loadedVerified: false,
				writes: 0,
				guardState: 'unchanged',
				releaseGuard: false,
				rollback: 'not_required',
				nextAction: preCode === 'NO_NODE_A' ? 'repair' : 'preview',
				failure: {code: preCode || 'GROUP_PRECHECK_FAILED', path: prePath || 'groups'},
				precheck: plan.precheck,
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'predicted',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}

		/* Idempotent replay guard: same candidateDigest + same version already published once.
		 * NEVER fabricate state='loaded' / loadedVerified=true without passing real fault + live verification. */
		if (prevRt.published === true && prevRt.candidateDigest === plan.candidateDigest &&
			prevRt.lastPublish && prevRt.lastPublish.requestId === reqId) {
			var repVerify = evaluateLocalVerification(plan, obs, fl, extraSecrets);
			var repReadiness = buildReadinessLayers(repVerify, obs);
			var repOk = fl.fault !== 'load_fail' &&
				repVerify.dnsReady === true &&
				repVerify.udpReady === true &&
				repVerify.tcpReady === true &&
				repVerify.queryReady === true &&
				isObj(prevRt.ready) && prevRt.ready.verified === true;
			if (!repOk) {
				var repProtected = obs.oldDns === 'unverified' || oldLoaded === null;
				var repCode = fl.fault === 'load_fail' ? 'LOAD_PROOF_UNAVAILABLE'
					: ((!repVerify.udpReady || !repVerify.tcpReady || !repVerify.ownerOk || !repVerify.bindAddrOk)
						? 'DNS_PROTOCOL_NOT_READY' : 'RECONCILE_REQUIRED');
				var repPath = fl.fault === 'load_fail' ? 'load'
					: (!repVerify.udpReady ? 'udp' : (!repVerify.tcpReady ? 'tcp' : ((repVerify.firstFailure && repVerify.firstFailure.path) || 'query')));
				return redactTree({
					ok: false,
					published: false,
					replayed: true,
					state: repProtected ? 'protected' : 'unknown',
					savedRevision: prevRt.version,
					loadedRevision: null,
					loadedVerified: false,
					writes: 0,
					guardState: repProtected ? 'active' : 'unknown',
					releaseGuard: false,
					rollback: 'not_required',
					nextAction: 'reconcile',
					failure: {code: repCode, path: repPath},
					verify: repVerify,
					readiness: repReadiness,
					runtime: prevRt,
					publishCount: prevCount,
					bootstrapCacheLeaked: false,
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				}, extraSecrets);
			}
			return redactTree({
				ok: true,
				published: true,
				replayed: true,
				state: 'loaded',
				savedRevision: prevRt.version,
				loadedRevision: prevRt.version,
				loadedVerified: true,
				writes: 0,
				guardState: 'unchanged',
				releaseGuard: true,
				rollback: 'not_required',
				nextAction: 'none',
				failure: null,
				verify: repVerify,
				readiness: repReadiness,
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'loaded',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}

		/* Independent listener + controlled local A/AAAA query verification */
		var verify = evaluateLocalVerification(plan, obs, fl, extraSecrets);
		var readiness = buildReadinessLayers(verify, obs);
		var loadFail = fl.fault === 'load_fail';
		var allDnsVerified = !loadFail && verify.dnsReady === true && verify.udpReady === true && verify.tcpReady === true && verify.queryReady === true;

		if (!allDnsVerified) {
			var failCode = loadFail ? 'LOAD_PROOF_UNAVAILABLE'
				: ((!verify.udpReady || !verify.tcpReady || !verify.ownerOk || !verify.bindAddrOk) ? 'DNS_PROTOCOL_NOT_READY' : 'DNS_QUERY_VERIFY_FAILED');
			var failPath = loadFail ? 'load'
				: ((!verify.udpReady) ? 'udp' : ((!verify.tcpReady) ? 'tcp' : ((verify.firstFailure && verify.firstFailure.path) || 'query')));
			var oldDnsVerified = oldLoaded !== null &&
				obs.oldDns !== 'unverified' &&
				obs.rollbackVerified !== false &&
				fl.undo !== false &&
				fl.readback !== false;
			if (oldDnsVerified) {
				/* Rollback verified -> old_running with monotonic savedRevision (+2), old runtime/cache/ready preserved */
				return redactTree({
					ok: false,
					published: false,
					state: 'old_running',
					savedRevision: oldSaved + 2,
					loadedRevision: oldLoaded,
					runEpoch: oldRun,
					loadedVerified: false,
					writes: 1,
					guardState: 'restored',
					releaseGuard: true,
					retainSnapshot: false,
					rollback: 'restored',
					nextAction: 'apply',
					failure: {code: failCode, path: failPath},
					components: {dns: 'restored', config: 'restored', firewall: 'unchanged'},
					verify: verify,
					readiness: readiness,
					runtime: prevRt,
					publishCount: prevCount,
					bootstrapCacheLeaked: false,
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				}, extraSecrets);
			}
			/* Old DNS unverified or rollback failed -> Fail-Closed protected, loadedRevision: null, releaseGuard: false */
			var gState = fl.guardWrite === false ? 'unknown' : 'active';
			return redactTree({
				ok: false,
				published: false,
				state: 'protected',
				savedRevision: oldSaved + 1,
				loadedRevision: null,
				runEpoch: oldRun + 1,
				loadedVerified: false,
				writes: 1,
				guardState: gState,
				releaseGuard: false,
				retainSnapshot: true,
				rollback: (oldLoaded === null || obs.oldDns === 'unverified') ? 'unavailable' : 'failed',
				nextAction: 'reconcile',
				failure: {code: failCode, path: failPath},
				components: {dns: 'failed', config: 'unknown', firewall: 'unchanged'},
				verify: verify,
				readiness: readiness,
				runtime: prevRt,
				publishCount: prevCount,
				bootstrapCacheLeaked: false,
				evidenceLevel: 'unknown',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}

		/* Verified publish: purge stale node/front AAAA cache ONLY when nodeV4Only=true; keep business AAAA cache intact! */
		var nextSaved = oldSaved + 1;
		var nextRun = oldRun + 1;
		var nextCacheA = deepClone(prevRt.cache.A || {});
		var nextCacheAAAA = deepClone(prevRt.cache.AAAA || {});
		var nodeAndFront = plan.nodeDomains.concat(plan.frontDomains);
		var purgedNodeAAAA = [];
		if (plan.nodeV4Only) {
			for (var pi = 0; pi < nodeAndFront.length; pi++) {
				var nfDom = nodeAndFront[pi];
				if (own(nextCacheAAAA, nfDom)) {
					delete nextCacheAAAA[nfDom];
					purgedNodeAAAA.push(maskDomain(nfDom, extraSecrets));
				}
			}
		}

		var nextRt = {
			published: true,
			version: nextSaved,
			loadedRevision: nextSaved,
			wanEpoch: plan.epoch.wanEpoch,
			bootId: plan.epoch.bootId,
			runEpoch: nextRun,
			tableId: plan.tableId,
			dnsPlan: plan.dnsPlan,
			planName: plan.planName,
			nodeV4Only: plan.nodeV4Only,
			resourceDigest: plan.resourceDigest,
			candidateDigest: plan.candidateDigest,
			directGroups: deepClone(plan.directGroups),
			upstreams: deepClone(plan.upstreams),
			antiInherit: plan.smartdns.antiInherit.slice(),
			smartdns: deepClone(plan.smartdns),
			chinaDnsNg: deepClone(plan.chinaDnsNg),
			configRefs: plan.configRefs.slice(),
			businessIPv6: deepClone(plan.businessIPv6),
			cache: {A: nextCacheA, AAAA: nextCacheAAAA},
			ready: {
				udp: true,
				tcp: true,
				query: true,
				a: true,
				aaaa: true,
				version: nextSaved,
				wanEpoch: plan.epoch.wanEpoch,
				verified: true,
				dnsOnly: true,
				firewallReady: readiness.firewall.status,
				hostReady: readiness.host.status
			},
			publishCount: prevCount + 1,
			lastPublish: {
				requestId: reqId,
				version: nextSaved,
				wanEpoch: plan.epoch.wanEpoch,
				tableId: plan.tableId,
				dnsPlan: plan.dnsPlan,
				nodeV4Only: plan.nodeV4Only,
				candidateDigest: plan.candidateDigest
			},
			lastFailure: null,
			backoff: {attempts: 0, delaySec: 0, nextAtSec: 0}
		};

		var receipt = {
			requestId: reqId,
			state: 'loaded',
			savedRevision: nextSaved,
			loadedRevision: nextSaved,
			bootId: plan.epoch.bootId,
			wanEpoch: plan.epoch.wanEpoch,
			runEpoch: nextRun,
			components: {dns: 'verified', config: 'verified', firewall: readiness.firewall.status === 'verified' ? 'verified' : 'unchanged'},
			guardState: 'unchanged',
			rollback: 'not_required',
			nextAction: 'none',
			failure: null
		};

		return redactTree({
			ok: true,
			published: true,
			replayed: false,
			state: 'loaded',
			savedRevision: nextSaved,
			loadedRevision: nextSaved,
			runEpoch: nextRun,
			loadedVerified: true,
			writes: 1,
			guardState: 'unchanged',
			releaseGuard: true,
			rollback: 'not_required',
			nextAction: 'none',
			failure: null,
			receipt: receipt,
			verify: verify,
			readiness: readiness,
			purgedNodeAAAA: purgedNodeAAAA,
			runtime: nextRt,
			publishCount: nextRt.publishCount,
			bootstrapCacheLeaked: false,
			evidenceLevel: 'loaded',
			externalProbesSent: 0,
			defaultExternalProbe: false
		}, extraSecrets);
	}

	function normalizeDnsReceipt(rawReceipt, options) {
		var opts = isObj(options) ? options : {};
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var src = (isObj(rawReceipt) && rawReceipt.kind === 'response' && isObj(rawReceipt.data))
			? rawReceipt.data
			: (isObj(rawReceipt) ? rawReceipt : null);
		if (!src) {
			return {
				valid: false,
				state: 'unknown',
				loadedVerified: false,
				savedRevision: null,
				loadedRevision: null,
				guardState: 'unknown',
				releaseGuard: false,
				rollback: 'unavailable',
				nextAction: 'reconcile',
				evidenceLevel: 'unknown',
				failure: {code: 'INVALID_RECEIPT', path: 'receipt'}
			};
		}
		var state = hasItem(RECEIPT_STATES, src.state) ? src.state : 'unknown';
		var saved = isUint(src.savedRevision) ? src.savedRevision : null;
		var loaded = src.loadedRevision === null ? null : (isUint(src.loadedRevision) ? src.loadedRevision : null);
		var guard = hasItem(GUARD_STATES, src.guardState) ? src.guardState : 'unknown';
		var rollback = hasItem(ROLLBACK_STATES, src.rollback) ? src.rollback : 'unavailable';
		var nextAction = hasItem(NEXT_ACTIONS, src.nextAction) ? src.nextAction : 'reconcile';
		var comps = isObj(src.components) ? deepClone(src.components) : {};
		var compKeys = Object.keys(comps);
		var compsOkForLoaded = compKeys.length > 0;
		for (var i = 0; i < compKeys.length; i++) {
			if (!hasItem(COMP_STATES, comps[compKeys[i]])) comps[compKeys[i]] = 'unknown';
			if (!hasItem(LOADED_COMP_STATES, comps[compKeys[i]])) compsOkForLoaded = false;
		}
		var listeners = isObj(opts.listeners) ? opts.listeners : (isObj(src.listeners) ? src.listeners : null);
		var verify = isObj(opts.verify) ? opts.verify : (isObj(src.verify) ? src.verify : null);
		var lUdp = listeners ? boolVal(listeners.udp, null) : null;
		var lTcp = listeners ? boolVal(listeners.tcp, null) : null;
		var vUdp = verify ? boolVal(verify.udpReady, null) : null;
		var vTcp = verify ? boolVal(verify.tcpReady, null) : null;
		var udpReady;
		if (lUdp === false || vUdp === false) {
			udpReady = false;
		} else if (listeners !== null && verify !== null) {
			udpReady = (lUdp === true && vUdp !== false) ? true : null;
		} else {
			udpReady = lUdp !== null ? lUdp : vUdp;
		}
		var tcpReady;
		if (lTcp === false || vTcp === false) {
			tcpReady = false;
		} else if (listeners !== null && verify !== null) {
			tcpReady = (lTcp === true && vTcp !== false) ? true : null;
		} else {
			tcpReady = lTcp !== null ? lTcp : vTcp;
		}
		var vQuery = verify ? boolVal(verify.queryReady, null) : null;
		var vAReady = verify ? boolVal(verify.aReady, null) : null;
		var vAaaaReady = verify ? boolVal(verify.aaaaReady, null) : null;
		var queryReady = (vQuery === false || vAReady === false || vAaaaReady === false) ? false : vQuery;
		var protocolBlocked = udpReady === false || tcpReady === false || queryReady === false;
		var hasFullReadback = listeners !== null && verify !== null &&
			udpReady === true && tcpReady === true && queryReady === true &&
			(verify.dnsReady !== false) && (verify.ownerOk !== false) && (verify.bindAddrOk !== false);
		var dnsCompVerified = comps.dns === 'verified' ||
			(opts.unchangedNoopVerified === true && comps.dns === 'unchanged' && hasFullReadback);

		var loadedVerified = state === 'loaded' &&
			saved !== null &&
			loaded !== null &&
			loaded === saved &&
			compsOkForLoaded &&
			dnsCompVerified &&
			(guard === 'unchanged' || guard === 'restored') &&
			rollback !== 'failed' &&
			!protocolBlocked &&
			hasFullReadback;

		var effectiveState = state;
		if (state === 'loaded' && !loadedVerified) {
			if (protocolBlocked && opts.oldDns === 'unverified') {
				effectiveState = 'protected';
				loaded = null;
				guard = 'active';
				nextAction = 'reconcile';
			} else {
				effectiveState = 'unknown';
				loaded = null;
				nextAction = 'reconcile';
			}
		}

		var failure = isObj(src.failure)
			? {code: strVal(src.failure.code, 'UNKNOWN_ERROR'), path: strVal(src.failure.path, 'dns')}
			: null;
		var evidenceLevel = loadedVerified ? 'loaded' : (effectiveState === 'saved_only' ? 'predicted' : 'unknown');
		var releaseGuard = (effectiveState === 'loaded' || effectiveState === 'old_running') &&
			guard !== 'active' &&
			guard !== 'unknown' &&
			rollback !== 'failed' &&
			rollback !== 'unavailable';

		return redactTree({
			valid: true,
			requestId: strVal(src.requestId, ''),
			state: effectiveState,
			rawState: state,
			savedRevision: saved,
			loadedRevision: loaded,
			bootId: strVal(src.bootId, ''),
			wanEpoch: isUint(src.wanEpoch) ? src.wanEpoch : 0,
			runEpoch: isUint(src.runEpoch) ? src.runEpoch : 0,
			components: comps,
			guardState: guard,
			releaseGuard: releaseGuard,
			rollback: rollback,
			nextAction: nextAction,
			failure: failure,
			loadedVerified: loadedVerified,
			listeners: {
				udpReady: udpReady,
				tcpReady: tcpReady,
				dualProtocolReady: udpReady === true && tcpReady === true
			},
			dnsOnlyScope: true,
			dnsImpliesFirewallReady: false,
			dnsImpliesHostReady: false,
			evidenceLevel: evidenceLevel
		}, extraSecrets);
	}

	/* =========================================================================
	 * 3. WAN6 & Concurrency Event Recovery, Node Lookup & Idle-Close Tracking
	 * ========================================================================= */
	var EVENT_DESCRIPTORS = {
		wan6_defer: {
			aliases: ['wan6_delayed', 'wan6_defer', 'ipv6_delayed'],
			itemType: 'wan6_wait',
			status: 'waiting',
			needsWan6: function() { return true; },
			keepOldAttempts: true,
			buildPayload: function(pl) { return pl; },
			applyEffect: function(s) { s.runtime6 = 'ready'; }
		},
		wan6_ready: {
			aliases: ['wan6_ready', 'wan6_callback', 'callback'],
			itemType: 'wan6_apply',
			status: 'queued',
			needsWan6: function() { return true; },
			keepOldAttempts: false,
			buildPayload: function(pl) { return pl; },
			applyEffect: function(s) { s.runtime6 = 'ready'; }
		},
		redial: {
			aliases: ['redial', 'wan_redial', 'wan_redial_up'],
			itemType: 'redial_recover',
			status: 'queued',
			needsWan6: function(eo) { return eo.needsWan6 === true; },
			keepOldAttempts: true,
			buildPayload: function(pl) { return pl; },
			applyEffect: function(s, item, wan6Ready) {
				s.runtime6 = wan6Ready ? 'ready' : 'pending';
			}
		},
		dns_reload: {
			aliases: ['dns_reload', 'reload'],
			itemType: 'dns_reload',
			status: 'queued',
			needsWan6: function() { return false; },
			keepOldAttempts: false,
			buildPayload: function(pl) { return pl; },
			applyEffect: function() {}
		},
		sub_domain: {
			aliases: ['sub_domain', 'subscription_domain', 'subscription_change'],
			itemType: 'sub_domain',
			status: 'queued',
			needsWan6: function() { return false; },
			keepOldAttempts: false,
			buildPayload: function(pl, eo, extraSecrets) {
				var out = deepClone(pl);
				var rawSid = out.sourceId || out.uid || out.source || eo.sourceId || eo.uid || eo.source || '';
				var cleanSid = sanitizeSourceId(rawSid, extraSecrets) || 'subscription';
				delete out.source;
				delete out.uid;
				out.sourceId = cleanSid;
				out.domain = strVal(out.domain || eo.domain || eo.newDomain, '');
				return out;
			},
			applyEffect: function(s, item, wan6Ready, extraSecrets) {
				var nd = normalizeDomain(item.payload && item.payload.domain);
				var rawSid = (item.payload && (item.payload.sourceId || item.payload.uid || item.payload.source)) || 'subscription';
				var sid = sanitizeSourceId(rawSid, extraSecrets) || 'subscription';
				if (isValidDomain(nd)) {
					s.domainOverrides[sid] = nd;
				}
			}
		},
		plan_switch: {
			aliases: ['plan_switch', 'switch_plan'],
			itemType: 'plan_switch',
			status: 'queued',
			needsWan6: function() { return false; },
			keepOldAttempts: false,
			buildPayload: function(pl, eo) {
				var out = deepClone(pl);
				out.dnsPlan = strVal(out.dnsPlan || eo.dnsPlan || eo.plan, '');
				return out;
			},
			applyEffect: function(s, item) {
				var pl = lowerStr(strVal(item.payload && (item.payload.dnsPlan || item.payload.plan), ''));
				if (pl === '2' || pl === 'smartdns') s.planSwitch = '2';
				else if (pl === '1' || pl === 'china' || pl === 'chinadns-ng') s.planSwitch = '1';
			}
		},
		source_remove: {
			aliases: ['source_remove', 'remove_source', 'source_removed'],
			itemType: 'source_remove',
			status: 'queued',
			needsWan6: function() { return false; },
			keepOldAttempts: false,
			buildPayload: function(pl, eo, extraSecrets) {
				var out = deepClone(pl);
				var rawRm = out.sourceId || out.uid || out.source || eo.sourceId || eo.uid || eo.source || '';
				delete out.source;
				delete out.uid;
				out.sourceId = sanitizeSourceId(rawRm, extraSecrets);
				return out;
			},
			applyEffect: function(s, item, wan6Ready, extraSecrets) {
				var rawRm = (item.payload && (item.payload.sourceId || item.payload.uid || item.payload.source)) || '';
				var rmId = sanitizeSourceId(rawRm, extraSecrets);
				if (rmId) {
					if (own(s.domainOverrides, rmId)) delete s.domainOverrides[rmId];
					if (!hasItem(s.removedSources, rmId)) s.removedSources.push(rmId);
				}
			}
		},
		disable: {
			aliases: ['disable'],
			itemType: null,
			cancelQueue: true
		},
		user_close: {
			aliases: ['user_close', 'close'],
			itemType: null,
			cancelQueue: true
		}
	};

	var EVENT_ALIAS_MAP = Object.create(null);
	var ITEM_TYPE_TO_DESC = Object.create(null);
	(function initEventTables() {
		var keys = Object.keys(EVENT_DESCRIPTORS);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var d = EVENT_DESCRIPTORS[k];
			for (var j = 0; j < d.aliases.length; j++) {
				EVENT_ALIAS_MAP[d.aliases[j]] = k;
			}
			if (d.itemType) {
				ITEM_TYPE_TO_DESC[d.itemType] = d;
			}
		}
	}());

	function normalizeEventType(raw) {
		var t = lowerStr(strVal(raw, ''));
		return EVENT_ALIAS_MAP[t] || 'other';
	}

	function delayForAttempt(delays, n) {
		var ds = (Array.isArray(delays) && delays.length > 0) ? delays : RETRY_BACKOFF_SCHEDULE;
		var idx = n - 1;
		if (idx < 0) idx = 0;
		if (idx >= ds.length) idx = ds.length - 1;
		var d = ds[idx];
		return (typeof d === 'number' && isFinite(d) && d > 0) ? d : 60;
	}

	function normalizeRuntimeState(rawState) {
		var base = {
			enabled: true,
			userClosed: false,
			runtime6: 'unknown',
			config6: 'inherit',
			queue: [],
			backoff: {attempts: 0, delaySec: 0, nextAtSec: 0},
			domainOverrides: {},
			removedSources: [],
			planSwitch: null,
			failedRetries: [],
			seenEventIds: []
		};
		if (!isObj(rawState)) return base;
		var out = mergeObj(base, rawState);
		if (!Array.isArray(out.queue)) out.queue = [];
		if (!isObj(out.backoff)) out.backoff = {attempts: 0, delaySec: 0, nextAtSec: 0};
		if (!isObj(out.domainOverrides)) out.domainOverrides = {};
		if (!Array.isArray(out.removedSources)) out.removedSources = [];
		if (!Array.isArray(out.failedRetries)) out.failedRetries = [];
		if (!Array.isArray(out.seenEventIds)) out.seenEventIds = [];
		return out;
	}

	function processRecoveryEvents(state, events, context) {
		var origState = isObj(state) ? deepClone(state) : {};
		var cin = isObj(context) ? context : {};
		var extraSecrets = Array.isArray(cin.secrets) ? cin.secrets.slice() : [];
		var nowSec = (typeof cin.nowSec === 'number' && isFinite(cin.nowSec) && cin.nowSec >= 0) ? cin.nowSec : 0;
		var maxRaw = (typeof cin.maxAttempts === 'number' && isFinite(cin.maxAttempts)) ? Math.floor(cin.maxAttempts) : DEFAULT_MAX_ATTEMPTS;
		var maxAttempts = maxRaw < 1 ? 1 : (maxRaw > MAX_ATTEMPTS_CAP ? MAX_ATTEMPTS_CAP : maxRaw);
		var rawDelays = Array.isArray(cin.retryDelays) ? cin.retryDelays : RETRY_BACKOFF_SCHEDULE;
		var retryDelays = [];
		var i;
		for (i = 0; i < rawDelays.length; i++) {
			if (typeof rawDelays[i] === 'number' && isFinite(rawDelays[i]) && rawDelays[i] > 0) {
				retryDelays.push(rawDelays[i]);
			}
		}
		if (retryDelays.length === 0) retryDelays = RETRY_BACKOFF_SCHEDULE.slice();
		var wan6Ready = cin.wan6Ready === true;
		var curVer = cin.currentVersion;
		var curWan = cin.wanEpoch;
		var bound = isUint(curVer) && isUint(curWan);
		var curTableId = (typeof cin.tableId === 'string' && cin.tableId !== '') ? cin.tableId : null;
		var drainQueue = cin.drainQueue !== false;

		var baseS = normalizeRuntimeState(origState);
		var s = deepClone(baseS);
		var report = {
			processed: 0,
			accepted: 0,
			applied: 0,
			discarded: 0,
			duplicates: 0,
			cancelled: 0,
			cancelEvents: 0,
			deferred: 0,
			retried: 0,
			completed: 0,
			exhausted: 0,
			businessWrites: 0,
			persistentWrites: 0,
			duplicateRules: 0,
			lastAction: null,
			discardedEvents: []
		};

		var evList = Array.isArray(events) ? events : (isObj(events) ? [events] : []);
		var seenItemKeys = Object.create(null);

		function tableIdMatches(evTableId) {
			if (curTableId === null) return evTableId === null || evTableId === undefined || evTableId === '';
			if (typeof evTableId !== 'string' || evTableId === '') return false;
			return evTableId === curTableId;
		}

		var generation = {version: curVer, wanEpoch: curWan, tableId: curTableId};
		function current(item) {
			return bound && isObj(item) && item.version === curVer && item.wanEpoch === curWan && tableIdMatches(item.tableId);
		}

		function remember(id) {
			if (s.seenGeneration && !current(s.seenGeneration)) s.seenEventIds = [];
			s.seenGeneration = generation;
			s.seenEventIds.push(id);
			if (s.seenEventIds.length > 64) s.seenEventIds = s.seenEventIds.slice(-64);
		}

		function findOldAttempts(q, eid) {
			for (var qi = 0; qi < q.length; qi++) {
				if (current(q[qi]) && q[qi].id === eid) return numVal(q[qi].attempts, 0);
			}
			return 0;
		}

		function makeItem(nt, eid, eo) {
			var desc = own(EVENT_DESCRIPTORS, nt) ? EVENT_DESCRIPTORS[nt] : null;
			if (!desc || !desc.itemType) return null;
			var oldAtt = desc.keepOldAttempts ? findOldAttempts(s.queue, eid) : 0;
			var pl = isObj(eo.payload) ? deepClone(eo.payload) : {};
			var evTid = (typeof eo.tableId === 'string' && eo.tableId !== '') ? eo.tableId : curTableId;
			return {
				id: eid,
				type: desc.itemType,
				version: curVer,
				wanEpoch: curWan,
				tableId: evTid,
				status: desc.status,
				needsWan6: desc.needsWan6(eo),
				attempts: oldAtt,
				nextAtSec: nowSec,
				payload: desc.buildPayload(pl, eo, extraSecrets),
				ok: eo.ok !== false
			};
		}

		function applyItemEffect(item) {
			var desc = item && item.type ? ITEM_TYPE_TO_DESC[item.type] : null;
			if (desc && typeof desc.applyEffect === 'function') {
				desc.applyEffect(s, item, wan6Ready, extraSecrets);
			}
		}

		for (i = 0; i < evList.length; i++) {
			var eo = isObj(evList[i]) ? evList[i] : {};
			var nt = normalizeEventType(eo.type);
			var eid = (eo.id !== undefined && eo.id !== null)
				? strVal(eo.id, '')
				: ((eo.eventId !== undefined && eo.eventId !== null)
					? strVal(eo.eventId, '')
					: (nt + '-' + curVer + '-' + curWan));
			var vMatch = typeof eo.version === 'number' && eo.version === curVer;
			var wMatch = typeof eo.wanEpoch === 'number' && eo.wanEpoch === curWan;
			var tMatch = tableIdMatches(eo.tableId);
			var isCur = bound && vMatch && wMatch && tMatch;

			report.processed++;
			if (nt === 'disable' || nt === 'user_close') {
				if (!isCur) {
					report.discarded++;
					report.discardedEvents.push({id: eid, type: nt, code: 'STALE_EVENT_DISCARDED', writes: 0, duplicateRules: 0});
				} else {
					var ql = s.queue.length;
					s.enabled = false;
					if (nt === 'user_close') s.userClosed = true;
					s.queue = [];
					remember(eid);
					report.cancelled += ql;
					report.accepted++;
					report.cancelEvents++;
					report.lastAction = 'cancel_queue';
				}
			} else if (!isCur) {
				report.discarded++;
				report.discardedEvents.push({
					id: eid,
					type: nt,
					code: 'STALE_EVENT_DISCARDED',
					reason: !wMatch ? 'wanEpoch_mismatch' : (!vMatch ? 'version_mismatch' : 'tableId_mismatch'),
					writes: 0,
					duplicateRules: 0
				});
			} else if ((!s.seenGeneration || current(s.seenGeneration)) && hasItem(s.seenEventIds, eid)) {
				report.duplicates++;
			} else {
				var item = makeItem(nt, eid, eo);
				if (item === null) {
					report.discarded++;
					report.discardedEvents.push({id: eid, type: nt, code: 'STALE_EVENT_DISCARDED', writes: 0, duplicateRules: 0});
				} else {
					remember(eid);
					report.accepted++;
					if (s.enabled && !s.userClosed) {
						if (nt === 'wan6_defer') s.runtime6 = 'pending';
						var nextQ = [];
						for (var qi = 0; qi < s.queue.length; qi++) {
							var qit = s.queue[qi];
							if (nt === 'wan6_ready') {
								if (qit.type !== 'wan6_wait' && qit.type !== 'wan6_apply') nextQ.push(qit);
							} else if (qit.id !== eid) {
								nextQ.push(qit);
							}
						}
						nextQ.push(item);
						s.queue = nextQ;
					} else {
						report.cancelled++;
						report.cancelEvents++;
					}
				}
			}
		}

		if (drainQueue) {
			var keep = [];
			for (i = 0; i < s.queue.length; i++) {
				var qiItem = s.queue[i];
				var itemCur = current(qiItem) && !(qiItem.type === 'sub_domain' && qiItem.payload &&
					hasItem(s.removedSources, qiItem.payload.sourceId));
				if (!itemCur) {
					report.discarded++;
					report.discardedEvents.push({id: qiItem && qiItem.id, type: qiItem && qiItem.type, code: 'STALE_EVENT_DISCARDED', writes: 0, duplicateRules: 0});
				} else if (s.enabled === false || s.userClosed === true) {
					report.cancelled++;
				} else if ((qiItem.needsWan6 === true || qiItem.type === 'wan6_apply' || qiItem.type === 'wan6_wait') && !wan6Ready) {
					keep.push(mergeObj(qiItem, {status: 'waiting'}));
					report.deferred++;
				} else if (numVal(qiItem.nextAtSec, 0) > nowSec) {
					keep.push(qiItem);
					report.deferred++;
				} else if (qiItem.ok === false) {
					var na = numVal(qiItem.attempts, 0) + 1;
					var dSec = delayForAttempt(retryDelays, na);
					if (na >= maxAttempts) {
						s.backoff = {attempts: na, delaySec: dSec, nextAtSec: nowSec + dSec};
						s.failedRetries.push({type: qiItem.type || 'dns', attempts: na, code: 'RETRY_EXHAUSTED'});
						if (s.failedRetries.length > 8) s.failedRetries = s.failedRetries.slice(0, 8);
						report.exhausted++;
					} else {
						keep.push(mergeObj(qiItem, {attempts: na, status: 'retry', nextAtSec: nowSec + dSec}));
						s.backoff = {attempts: na, delaySec: dSec, nextAtSec: nowSec + dSec};
						report.retried++;
					}
				} else {
					var execKey = qiItem.id + '|' + qiItem.version + '|' + qiItem.wanEpoch;
					if (!seenItemKeys[execKey]) {
						seenItemKeys[execKey] = true;
						s.backoff = {attempts: 0, delaySec: 0, nextAtSec: 0};
						applyItemEffect(qiItem);
						report.applied++;
						report.completed++;
					}
				}
			}
			s.queue = keep;
		}

		var dirty = canonicalJson(s) !== canonicalJson(baseS);
		var outState = dirty ? s : origState;
		return redactTree({
			state: outState,
			report: report,
			dirty: dirty,
			persistentIpv6Preserved: true,
			setIsolation: {
				dnsDynamicSets: SET_ISOLATION_BASE.dnsDynamicSets.slice(),
				staticWblistSets: SET_ISOLATION_BASE.staticWblistSets.slice(),
				shuntDerivedSets: SET_ISOLATION_BASE.shuntDerivedSets.slice(),
				isolated: true
			}
		}, extraSecrets);
	}

	/* Node lookup & multi-hop dialer decision (parity with ss_fss4_dns.sh node-lookup & Fss4Routes.nodeLookupDecision) */
	function evaluateNodeLookup(input) {
		var x = isObj(input) ? input : {};
		var extraSecrets = Array.isArray(x.secrets) ? x.secrets.slice() : [];
		var v4 = x.nodeV4Only === true || x.nodeV4Only === '1';
		var naSrc = (x.nodeA !== null && x.nodeA !== undefined) ? x.nodeA : ((x.landingA !== null && x.landingA !== undefined) ? x.landingA : 0);
		var na = numVal(naSrc, 0);
		var na6 = numVal(x.nodeAAAA, 0);
		var daRaw = (x.dialerA !== undefined && x.dialerA !== null) ? x.dialerA : ((x.landingA !== undefined && x.landingA !== null) ? x.landingA : 1);
		var da = numVal(daRaw, 0);
		var wan6 = !(x.wan6 === false || x.wan6 === '0');
		var bizIn = Array.isArray(x.business6) ? x.business6 : [];
		var bizAAAA = [];
		var i;
		for (i = 0; i < bizIn.length; i++) {
			bizAAAA.push(bizIn[i] === 'reject' ? 'filter' : 'keep');
		}

		/* Optional multi-hop chain verification */
		var hopResults = null;
		var allHopsOk = true;
		if (Array.isArray(x.hops) && x.hops.length > 0) {
			hopResults = [];
			for (i = 0; i < x.hops.length; i++) {
				var hp = isObj(x.hops[i]) ? x.hops[i] : {};
				var ha = numVal(hp.a !== undefined ? hp.a : hp.A, 0);
				var ha6 = numVal(hp.aaaa !== undefined ? hp.aaaa : hp.AAAA, 0);
				var hopCacheDrop = v4 && hp.cachedFamily === 'AAAA';
				var hopOk = v4 ? (ha > 0) : (ha > 0 || (ha6 > 0 && wan6));
				if (!hopOk) allHopsOk = false;
				hopResults.push({
					role: strVal(hp.role, i === 0 ? 'landing' : 'dialer'),
					domain: maskDomain(hp.domain || '', extraSecrets),
					query: v4 ? 'A' : (ha > 0 ? 'A' : 'AAAA'),
					reuseAAAA: !v4,
					cacheDropped: hopCacheDrop,
					ok: hopOk,
					code: hopOk ? null : 'NO_NODE_A'
				});
			}
		}

		var res;
		if (v4 && na === 0 && na6 > 0) {
			res = {
				code: 'NO_NODE_A',
				silentDirect: false,
				dropAllAAAA: false,
				unavailable: true,
				server: 'unavailable',
				routeToDirect: false,
				preferredFamily: 'none',
				query: 'A',
				reuseAAAA: false,
				path: 'NO_NODE_A',
				businessAAAA: bizAAAA,
				businessIPv6Changed: false
			};
		} else if (v4) {
			var dialerOk = (x.dialerA === undefined || x.dialerA === null || da > 0);
			var pathOk4 = na > 0 && dialerOk && allHopsOk;
			res = {
				code: pathOk4 ? null : 'NO_NODE_A',
				silentDirect: false,
				dropAllAAAA: false,
				unavailable: !pathOk4,
				server: na > 0 ? 'A' : 'unavailable',
				routeToDirect: false,
				preferredFamily: na > 0 ? 'A' : 'none',
				query: 'A',
				reuseAAAA: false,
				path: pathOk4 ? 'ok' : 'NO_NODE_A',
				dialer: {
					reuseAAAA: false,
					query: 'A',
					cacheDropped: x.dialerCache === 'AAAA',
					ok: dialerOk
				},
				businessAAAA: bizAAAA,
				businessIPv6Changed: false
			};
		} else {
			var pathOkDual = (na > 0 || (na6 > 0 && wan6)) && allHopsOk;
			res = {
				code: pathOkDual ? null : 'NO_NODE_A',
				silentDirect: false,
				dropAllAAAA: false,
				unavailable: !pathOkDual,
				server: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'unavailable'),
				routeToDirect: false,
				preferredFamily: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'none'),
				query: na > 0 ? 'A' : 'AAAA',
				reuseAAAA: true,
				path: pathOkDual ? 'ok' : 'NO_NODE_A',
				businessAAAA: bizAAAA,
				businessIPv6Changed: false
			};
		}
		if (hopResults !== null) res.hops = hopResults;
		return redactTree(res, extraSecrets);
	}

	/* Controlled TCP/DoT upstream idle-connection close tracker (upstream ref cfaf202).
	 * Explicitly marks realNetworkTransport & routerHardware as 'untested' when running offline. */
	function trackIdleConnection(trackerState, events, options) {
		var opts = isObj(options) ? options : {};
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var prev = isObj(trackerState) ? deepClone(trackerState) : {};
		var protoRaw = lowerStr(strVal(opts.protocol || prev.protocol || 'dot', 'dot'));
		var proto = (protoRaw === 'tcp' || protoRaw === 'tls' || protoRaw === 'dot') ? protoRaw : 'dot';
		var mode = strVal(opts.transportMode || prev.transportMode || 'simulated', 'simulated');
		var upstreamRaw = opts.upstream || prev.upstream || 'dot-upstream.example.invalid:853';
		var upstreamSafe = sanitizeSourceName(upstreamRaw, extraSecrets);
		if (upstreamSafe === 'subscription_source') upstreamSafe = '[REDACTED_UPSTREAM]';

		var st = {
			protocol: proto,
			upstream: upstreamSafe,
			transportMode: mode,
			activeConnections: numVal(prev.activeConnections, 0),
			peakConnections: numVal(prev.peakConnections, 0),
			closedIdleCount: numVal(prev.closedIdleCount, 0),
			reconnectCount: numVal(prev.reconnectCount, 0),
			reconnectFailedCount: numVal(prev.reconnectFailedCount, 0),
			timeoutErrorCount: numVal(prev.timeoutErrorCount, 0),
			unrecoveredTimeoutCount: numVal(prev.unrecoveredTimeoutCount, 0),
			retrySucceededCount: numVal(prev.retrySucceededCount, 0),
			leakedConnections: numVal(prev.leakedConnections, 0),
			maxConnections: numVal(opts.maxConnections || prev.maxConnections, 8),
			history: Array.isArray(prev.history) ? prev.history.slice(-32) : []
		};

		var evs = Array.isArray(events) ? events : (isObj(events) ? [events] : []);
		var i, ev, kind;
		for (i = 0; i < evs.length; i++) {
			ev = isObj(evs[i]) ? evs[i] : {type: strVal(evs[i], '')};
			kind = lowerStr(strVal(ev.type, ''));
			if (kind === 'connect') {
				st.activeConnections++;
				if (st.activeConnections > st.peakConnections) st.peakConnections = st.activeConnections;
				st.history.push({type: 'connect', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'idle_close') {
				st.closedIdleCount++;
				if (ev.cleaned === false) {
					st.leakedConnections++;
				} else if (st.activeConnections > 0) {
					st.activeConnections--;
				}
				st.history.push({type: 'idle_close', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'reconnect_ok') {
				st.reconnectCount++;
				st.activeConnections++;
				if (st.activeConnections > st.peakConnections) st.peakConnections = st.activeConnections;
				if (ev.queryRecovered !== false) {
					st.retrySucceededCount++;
					if (st.unrecoveredTimeoutCount > 0) st.unrecoveredTimeoutCount--;
				}
				st.history.push({type: 'reconnect_ok', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'reconnect_fail') {
				st.reconnectFailedCount++;
				st.history.push({type: 'reconnect_fail', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'query_timeout') {
				st.timeoutErrorCount++;
				st.unrecoveredTimeoutCount++;
				if (ev.closeConn !== false && st.activeConnections > 0) st.activeConnections--;
				st.history.push({type: 'query_timeout', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'query_ok') {
				if (ev.recoveredTimeout === true && st.unrecoveredTimeoutCount > 0) st.unrecoveredTimeoutCount--;
				st.history.push({type: 'query_ok', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			} else if (kind === 'close') {
				if (st.activeConnections > 0) st.activeConnections--;
				st.history.push({type: 'close', active: st.activeConnections, tsSec: numVal(ev.tsSec, 0)});
			}
		}
		if (st.history.length > 32) st.history = st.history.slice(st.history.length - 32);

		var strictTimeoutFail = opts.strictZeroTimeouts === true && st.timeoutErrorCount > 0;
		var healthy = st.leakedConnections === 0 &&
			st.activeConnections <= st.maxConnections &&
			st.reconnectFailedCount === 0 &&
			st.unrecoveredTimeoutCount === 0 &&
			!strictTimeoutFail;
		var realNetPass = opts.realNetworkVerified === true && mode === 'real_network';
		st.healthy = healthy;
		st.externalProbesSent = 0;
		st.telemetry = {
			reconnectCount: st.reconnectCount,
			reconnectFailedCount: st.reconnectFailedCount,
			timeoutErrorCount: st.timeoutErrorCount,
			unrecoveredTimeoutCount: st.unrecoveredTimeoutCount,
			activeConnections: st.activeConnections,
			peakConnections: st.peakConnections,
			maxConnections: st.maxConnections,
			occupancyRatio: st.maxConnections > 0 ? Math.round((st.activeConnections / st.maxConnections) * 1000) / 1000 : 0,
			leakedConnections: st.leakedConnections
		};
		st.evidence = {
			simulatedHarness: evs.length > 0 || st.history.length > 0 ? (healthy ? 'pass' : 'fail') : 'untested',
			realNetworkTransport: realNetPass ? 'pass' : 'untested',
			routerHardware: 'untested'
		};
		return redactTree(st, extraSecrets);
	}

	/* =========================================================================
	 * 4. Shared Page Linkage ViewModel (#90, #91, #102, #103)
	 * ========================================================================= */
	function resolvePageId(rawPage, rawPageId) {
		var cand = rawPageId !== undefined && rawPageId !== null && strVal(rawPageId, '') !== ''
			? trimStr(rawPageId)
			: (rawPage !== undefined && rawPage !== null && strVal(rawPage, '') !== '' ? trimStr(rawPage) : '');
		if (!cand) return '#102';
		var key = lowerStr(cand);
		if (own(PAGE_ALIAS_MAP, key)) return PAGE_ALIAS_MAP[key];
		return null;
	}

	function buildPageObservation(input) {
		var inp = isObj(input) ? input : {};
		var extraSecrets = Array.isArray(inp.secrets) ? inp.secrets.slice() : [];
		var page = strVal(inp.page !== undefined ? inp.page : (inp.pageId !== undefined ? inp.pageId : '#102'), '#102');
		var pageId = resolvePageId(inp.page, inp.pageId);
		if (pageId === null) {
			return redactTree({
				ok: false,
				code: 'UNSUPPORTED_PAGE',
				page: page,
				pageId: null,
				linkedPages: LINKED_PAGES.slice(),
				evidenceLevel: 'unknown',
				externalProbesSent: 0,
				defaultExternalProbe: false
			}, extraSecrets);
		}
		var plan = isObj(inp.plan) ? inp.plan : (isObj(inp.planInput) ? compileDnsExecPlan(inp.planInput) : null);
		var pub = isObj(inp.publishResult) ? inp.publishResult : null;
		var receipt = isObj(inp.receipt) ? normalizeDnsReceipt(inp.receipt, {
			listeners: inp.listeners,
			verify: inp.verify,
			oldDns: inp.oldDns,
			unchangedNoopVerified: inp.unchangedNoopVerified === true,
			secrets: extraSecrets
		}) : null;
		var rt = isObj(inp.runtime) ? inp.runtime : (pub && isObj(pub.runtime) ? pub.runtime : {});
		var idle = isObj(inp.idleConnection) ? inp.idleConnection : trackIdleConnection(null, [], {secrets: extraSecrets});

		var expPlan = plan ? plan.dnsPlan : normalizeDnsPlan(inp.expectedDnsPlan || '1');
		var runPlan = rt.dnsPlan ? normalizeDnsPlan(rt.dnsPlan) : null;
		var expDigest = plan ? plan.candidateDigest : strVal(inp.expectedCandidateDigest, '');
		var runDigest = rt.candidateDigest ? strVal(rt.candidateDigest, '') : null;
		var expResDigest = plan ? plan.resourceDigest : strVal(inp.resourceDigest, '');
		var runResDigest = rt.resourceDigest !== undefined ? strVal(rt.resourceDigest, '') : null;

		var loadedVerified = false;
		var loadedRev = null;
		var effState = 'unknown';
		if (pub) {
			loadedVerified = pub.loadedVerified === true;
			effState = pub.state;
			loadedRev = pub.loadedRevision;
			if (effState === 'loaded' && !loadedVerified) {
				effState = 'unknown';
				loadedRev = null;
			}
		} else if (receipt) {
			loadedVerified = receipt.loadedVerified === true;
			effState = receipt.state;
			loadedRev = receipt.loadedRevision;
		} else {
			/* NEVER fabricate running.state='loaded' or non-null loadedRevision solely from rt.published! */
			loadedVerified = false;
			loadedRev = null;
			effState = rt.published === true ? 'reconcile_required' : 'unknown';
		}
		var savedRev = plan ? plan.epoch.savedRevision
			: (pub ? pub.savedRevision : (receipt ? receipt.savedRevision : null));

		var ver = pub && isObj(pub.verify) ? pub.verify : (isObj(inp.verify) ? inp.verify : null);
		var lIn = isObj(inp.listeners) ? inp.listeners : (rt.ready && isObj(rt.ready) ? {udp: rt.ready.udp, tcp: rt.ready.tcp} : null);
		var udpReady = ver ? boolVal(ver.udpReady, null) : (lIn ? boolVal(lIn.udp, null) : (receipt ? receipt.listeners.udpReady : null));
		var tcpReady = ver ? boolVal(ver.tcpReady, null) : (lIn ? boolVal(lIn.tcp, null) : (receipt ? receipt.listeners.tcpReady : null));
		var queryReady = ver ? boolVal(ver.queryReady, null) : (rt.ready ? boolVal(rt.ready.query, null) : null);
		var dualReady = udpReady === true && tcpReady === true;

		/* Source conflicts: strictly minimal safe source names + masked domains ONLY */
		var rawConflicts = plan && Array.isArray(plan.conflicts) ? plan.conflicts : (Array.isArray(inp.sourceConflicts) ? inp.sourceConflicts : []);
		var sourceConflicts = [];
		for (var i = 0; i < rawConflicts.length; i++) {
			var cf = rawConflicts[i];
			if (!isObj(cf)) continue;
			var cleanSrcs = [];
			var cfSrcs = Array.isArray(cf.sources) ? cf.sources : [];
			for (var j = 0; j < cfSrcs.length; j++) {
				cleanSrcs.push(sanitizeSourceName(cfSrcs[j], extraSecrets));
			}
			var domOut = strVal(cf.domain, '');
			if (domOut && domOut.indexOf('***') === -1 && domOut !== '[REDACTED_DOMAIN]') {
				domOut = maskDomain(domOut, extraSecrets);
			}
			sourceConflicts.push({
				code: strVal(cf.code, 'DNS_POLICY_CONFLICT'),
				domain: domOut || '[REDACTED_DOMAIN]',
				domainDigest: strVal(cf.domainDigest, ''),
				sources: uniqueSorted(cleanSrcs),
				activeChoice: isObj(cf.activeChoice) ? {
					group: safeGroupName(cf.activeChoice.group || ''),
					upstream: redactText(strVal(cf.activeChoice.upstream, ''), extraSecrets),
					aaaa: strVal(cf.activeChoice.aaaa, 'keep')
				} : {group: safeGroupName(cf.chosenGroup || ''), upstream: '', aaaa: 'keep'},
				chosenBy: strVal(cf.chosenBy, 'input_order')
			});
		}

		var rawFail = (pub && pub.failure) || (receipt && receipt.failure) || rt.lastFailure || inp.lastFailure || null;
		var lastFailure = isObj(rawFail) ? {
			code: strVal(rawFail.code, 'UNKNOWN_ERROR'),
			path: strVal(rawFail.path, 'dns'),
			version: rawFail.version !== undefined ? rawFail.version : savedRev,
			wanEpoch: rawFail.wanEpoch !== undefined ? rawFail.wanEpoch : (plan ? plan.epoch.wanEpoch : null),
			dnsPlan: rawFail.dnsPlan !== undefined ? normalizeDnsPlan(rawFail.dnsPlan) : expPlan
		} : null;

		var backoff = isObj(rt.backoff) ? rt.backoff : (isObj(inp.backoff) ? inp.backoff : {attempts: 0, delaySec: 0, nextAtSec: 0});
		var maxA = numVal(inp.maxAttempts, DEFAULT_MAX_ATTEMPTS);
		var attempts = numVal(backoff.attempts, 0);
		var nextAtSec = numVal(backoff.nextAtSec, 0);
		var failedRetries = Array.isArray(rt.failedRetries) ? rt.failedRetries : [];
		var exhausted = attempts >= maxA || (failedRetries.length > 0 && failedRetries[failedRetries.length - 1].code === 'RETRY_EXHAUSTED');

		var evidenceLevel = loadedVerified ? 'loaded'
			: ((effState === 'unknown' || effState === 'protected' || effState === 'reconcile_required') ? 'unknown' : (plan ? 'predicted' : 'unknown'));

		var readinessLayers = pub && isObj(pub.readiness)
			? deepClone(pub.readiness)
			: {
				dns: {
					ready: loadedVerified && dualReady && queryReady === true,
					status: (loadedVerified && dualReady && queryReady === true) ? 'verified' : (udpReady === false || tcpReady === false || queryReady === false ? 'failed' : 'unknown'),
					udp: udpReady,
					tcp: tcpReady,
					query: queryReady,
					evidenceLevel: (loadedVerified && dualReady && queryReady === true) ? 'loaded' : 'unknown'
				},
				firewall: {ready: false, status: 'unverified', evidenceLevel: 'unknown'},
				host: {ready: false, status: 'unverified', evidenceLevel: 'unknown'},
				dnsOnly: true,
				dnsImpliesFirewallReady: false,
				dnsImpliesHostReady: false
			};

		return redactTree({
			ok: true,
			page: page,
			pageId: pageId,
			linkedPages: LINKED_PAGES.slice(),
			expected: {
				dnsPlan: expPlan,
				planName: planNameFor(expPlan),
				resolver: planNameFor(expPlan),
				nodeV4Only: plan ? plan.nodeV4Only : false,
				savedRevision: savedRev,
				tableId: plan ? plan.tableId : null,
				wanEpoch: plan ? plan.epoch.wanEpoch : null,
				bootId: plan ? plan.epoch.bootId : null,
				resourceDigest: expResDigest,
				candidateDigest: expDigest,
				directGroupCount: plan ? Object.keys(plan.directGroups.byGroup).filter(function(k) { return plan.directGroups.byGroup[k].length > 0; }).length : 0,
				upstreamCount: plan ? plan.upstreams.length : 0,
				antiInheritSets: plan ? plan.smartdns.antiInherit.slice() : [],
				businessIPv6: plan ? deepClone(plan.businessIPv6) : null
			},
			running: {
				published: rt.published === true,
				dnsPlan: runPlan,
				planName: runPlan ? planNameFor(runPlan) : null,
				resolver: runPlan ? planNameFor(runPlan) : null,
				nodeV4Only: typeof rt.nodeV4Only === 'boolean' ? rt.nodeV4Only : null,
				loadedRevision: loadedRev,
				runEpoch: rt.runEpoch !== undefined ? rt.runEpoch : (receipt ? receipt.runEpoch : null),
				wanEpoch: rt.wanEpoch !== undefined ? rt.wanEpoch : (receipt ? receipt.wanEpoch : null),
				bootId: rt.bootId !== undefined ? rt.bootId : (receipt ? receipt.bootId : null),
				resourceDigest: runResDigest,
				candidateDigest: runDigest,
				publishCount: numVal(rt.publishCount, 0),
				loadedVerified: loadedVerified,
				state: effState,
				runtime6: strVal(rt.runtime6, 'unknown'),
				config6: strVal(rt.config6, 'inherit')
			},
			drift: {
				hasDrift: (runPlan !== null && runPlan !== expPlan) ||
					(runDigest !== null && expDigest !== '' && runDigest !== expDigest) ||
					(savedRev !== null && loadedRev !== savedRev),
				planMismatch: runPlan !== null && runPlan !== expPlan,
				digestMismatch: runDigest !== null && expDigest !== '' && runDigest !== expDigest,
				revisionMismatch: savedRev !== null && loadedRev !== savedRev,
				wanEpochMismatch: plan !== null && rt.wanEpoch !== undefined && rt.wanEpoch !== plan.epoch.wanEpoch
			},
			sourceConflicts: sourceConflicts,
			listeners: {
				udp: {ready: udpReady, status: udpReady === true ? 'verified' : (udpReady === false ? 'failed' : 'unknown')},
				tcp: {ready: tcpReady, status: tcpReady === true ? 'verified' : (tcpReady === false ? 'failed' : 'unknown')},
				dualProtocolReady: dualReady,
				owner: ver ? strVal(ver.owner, '') : '',
				ownerOk: ver ? boolVal(ver.ownerOk, null) : null,
				query: {
					ready: queryReady,
					aReady: ver ? boolVal(ver.aReady, null) : null,
					aaaaReady: ver ? boolVal(ver.aaaaReady, null) : null
				}
			},
			readinessLayers: readinessLayers,
			setIsolation: plan ? deepClone(plan.setIsolation) : {
				nodeDirectSets: SET_ISOLATION_BASE.nodeDirectSetsDual.slice(),
				staticWblistSets: SET_ISOLATION_BASE.staticWblistSets.slice(),
				dnsDynamicSets: SET_ISOLATION_BASE.dnsDynamicSets.slice(),
				shuntDerivedSets: SET_ISOLATION_BASE.shuntDerivedSets.slice(),
				dnsDynamicIsolatedFromStatic: true,
				dnsDynamicIsolatedFromShunt: true
			},
			resourceDigest: {
				expected: expResDigest,
				running: runResDigest,
				matched: expResDigest !== '' && runResDigest !== null && expResDigest === runResDigest
			},
			lastFailure: lastFailure,
			nextRetryAt: {
				scheduled: nextAtSec > 0 && !exhausted,
				attempts: attempts,
				maxAttempts: maxA,
				delaySec: numVal(backoff.delaySec, 0),
				nextAtSec: nextAtSec,
				exhausted: exhausted
			},
			idleConnection: {
				protocol: idle.protocol,
				healthy: idle.healthy === true,
				activeConnections: idle.activeConnections,
				peakConnections: idle.peakConnections,
				maxConnections: idle.maxConnections,
				closedIdleCount: idle.closedIdleCount,
				reconnectCount: idle.reconnectCount,
				timeoutErrorCount: idle.timeoutErrorCount,
				unrecoveredTimeoutCount: idle.unrecoveredTimeoutCount,
				leakedConnections: idle.leakedConnections,
				evidence: deepClone(idle.evidence)
			},
			evidenceLevel: evidenceLevel,
			externalProbesSent: 0,
			defaultExternalProbe: false
		}, extraSecrets);
	}

	/* =========================================================================
	 * 5. #108 Dual-Resolver Parity & #109 WAN/Failover Conflict Helpers
	 * ========================================================================= */
	function evaluateDualResolverParity(input) {
		var inp = isObj(input) ? input : {};
		var extraSecrets = Array.isArray(inp.secrets) ? inp.secrets.slice() : [];
		if (!Routes || typeof Routes.computeRoutesCompileDetailed !== 'function' || typeof Routes.computeRoutesTraceDetailed !== 'function') {
			return {
				ok: false,
				code: 'DEPENDENCY_MISSING',
				message: 'Fss4Routes (#108) is required for dual-resolver routing parity'
			};
		}
		var snap = isObj(inp.snapshot) ? deepClone(inp.snapshot) : null;
		if (!snap) {
			return {ok: false, code: 'INVALID_INPUT', message: 'snapshot is required'};
		}
		var epoch = isObj(inp.epoch) ? deepClone(inp.epoch) : deepClone(snap.epoch);
		var samples = Array.isArray(inp.samples) ? inp.samples : [];
		var resolvers = ['china', 'smart'];
		var byResolver = {};
		var i, j, resName;
		for (i = 0; i < resolvers.length; i++) {
			resName = resolvers[i];
			var cData = Routes.makeCompileData({
				snapshotId: snap.snapshotId || 'DNS_EXEC',
				epoch: deepClone(epoch),
				view: inp.view || 'draft',
				resolver: resName,
				nodeV4Only: inp.nodeV4Only === true,
				entry6: inp.entry6 !== false,
				policy6: inp.policy6 || 'override'
			});
			var det = Routes.computeRoutesCompileDetailed(cData, snap);
			var traces = [];
			if (det.table && det.env.kind === 'response' && det.env.data && det.env.data.tableId) {
				for (j = 0; j < samples.length; j++) {
					var smp = samples[j] || {};
					var dev = Routes.makeDevice({
						entry: smp.entry || 'lan',
						source4: smp.source4 !== undefined ? smp.source4 : '192.0.2.26',
						mac: smp.mac !== undefined ? smp.mac : '02:00:00:00:00:26',
						family: smp.family === '6' ? '6' : '4',
						transport: smp.transport === 'udp' ? 'udp' : 'tcp',
						port: typeof smp.port === 'number' ? smp.port : 443,
						domain: smp.domain !== undefined ? smp.domain : null,
						address: smp.address !== undefined ? smp.address : null,
						dnsSource: smp.dnsSource || (resName === 'smart' ? 'smartdns' : 'chinadns-ng')
					});
					var tr = Routes.computeRoutesTraceDetailed(
						Routes.makeTraceData({tableId: det.table.tableId, epoch: deepClone(epoch), device: dev}),
						{table: det.table},
						inp.ctx || {}
					);
					traces.push({
						label: strVal(smp.label || smp.domain || smp.address || ('s' + j)),
						family: dev.family,
						trace: tr.env.kind === 'response' ? tr.env.data : null,
						env: tr.env
					});
				}
			}
			byResolver[resName] = {
				tableId: det.env.kind === 'response' && det.env.data ? det.env.data.tableId : null,
				compileEnv: det.env,
				traces: traces
			};
		}

		/* Compare order4/order6/acl4/acl6/trace semantic parity between ChinaDNS-NG & SmartDNS */
		var cOut = byResolver.china.compileEnv.data;
		var sOut = byResolver.smart.compileEnv.data;
		var orderedDiff = (cOut && sOut && canonicalJson(cOut.order4) === canonicalJson(sOut.order4) && canonicalJson(cOut.order6) === canonicalJson(sOut.order6)) ? 0 : 1;
		var aclDiff = (cOut && sOut && canonicalJson(cOut.acl4) === canonicalJson(sOut.acl4) && canonicalJson(cOut.acl6) === canonicalJson(sOut.acl6)) ? 0 : 1;
		var dnsDiff = 0;
		for (i = 0; i < samples.length; i++) {
			var ct = byResolver.china.traces[i] && byResolver.china.traces[i].trace;
			var st2 = byResolver.smart.traces[i] && byResolver.smart.traces[i].trace;
			if (!ct || !st2 || ct.action !== st2.action || ct.dnsA !== st2.dnsA || ct.dnsAAAA !== st2.dnsAAAA || canonicalJson(ct.path) !== canonicalJson(st2.path)) {
				dnsDiff++;
			}
		}
		return redactTree({
			ok: true,
			byResolver: byResolver,
			orderedDiff: orderedDiff,
			aclDiff: aclDiff,
			dnsDiff: dnsDiff,
			parityOk: orderedDiff === 0 && aclDiff === 0 && dnsDiff === 0
		}, extraSecrets);
	}

	/* S109-05 (redial + switch concurrency) & S109-08 (3-success recovery streak & restart cap).
	 * Integrates with real Fss4Health (#109) arbitration/streak/restart-lock + real callback queue replay check. */
	function evaluateWanFailoverConflict(input) {
		var inp = isObj(input) ? input : {};
		var extraSecrets = Array.isArray(inp.secrets) ? inp.secrets.slice() : [];
		var healthAvail = Health && typeof Health.initialHealthState === 'function' &&
			typeof Health.arbitrateEvents === 'function' &&
			typeof Health.stepHealth === 'function' &&
			typeof Health.applyActionOutcome === 'function' &&
			typeof Health.makeEpoch === 'function' &&
			typeof Health.makeSample === 'function' &&
			typeof Health.makePolicy === 'function';
		var bootId = strVal(inp.bootId, 'B1');
		var runEpoch = numVal(inp.runEpoch, 7);
		var savedRev = numVal(inp.savedRevision, 12);
		var loadedRev = numVal(inp.loadedRevision, 12);
		var sysUid = strVal(inp.systemUid, 'A:u2');

		if (inp.mode === 'streak' || Array.isArray(inp.successIds)) {
			var ids = Array.isArray(inp.successIds) ? inp.successIds : [];
			var attempts = numVal(inp.restartAttempts, 0);
			var cap = numVal(inp.restartCap, 3);
			var streak = [];
			var resetAt = null;
			var i;
			if (healthAvail) {
				var epStreak = Health.makeEpoch({
					bootId: bootId,
					wanEpoch: numVal(inp.wanEpoch, 5),
					runEpoch: runEpoch,
					savedRevision: savedRev,
					loadedRevision: loadedRev,
					resourceDigest: strVal(inp.resourceDigest, 'rules1'),
					capabilityDigest: strVal(inp.capabilityDigest, 'cap1')
				});
				var polRestart = Health.makePolicy({
					mode: 'auto',
					grantId: 'G_DNS_EXEC',
					action: 'restart',
					strategy: 'backup',
					backup: null,
					consecutive: 3
				});
				var hSt = Health.initialHealthState(epStreak, {systemUid: sysUid, warmup: 0});
				var lockSt = deepClone(hSt);
				for (i = 0; i < attempts; i++) {
					var aoRes = Health.applyActionOutcome(lockSt, {
						action: 'restart',
						status: 'finished',
						endMonoMs: 1000 + i * 500000
					});
					lockSt = aoRes.state;
				}
				var lockedBeforeReset = lockSt.restartLocked === true || lockSt.attempts >= cap;
				var stRun = deepClone(lockSt);
				stRun.warmupRemaining = 0;
				stRun.cooldownUntilMs = 0;
				stRun.lastActionEndMs = 0;
				var nextSeq = 1;
				for (i = 0; i < ids.length; i++) {
					var sid = strVal(ids[i], '');
					var smpOk = Health.makeSample({
						sampleId: sid || ('S_' + i),
						seq: nextSeq,
						batchId: null,
						epoch: epStreak,
						source: 'system',
						uid: sysUid,
						target: 'health.example.invalid',
						family: '4',
						method: 'tcp',
						protocol: 'vless',
						connectionDigest: 'conn1',
						chainDigest: 'chain1',
						sampledAt: '2026-12-27T00:00:0' + String(i % 10) + 'Z',
						monoMs: 2000000 + (i + 1) * 1000,
						result: 'ok',
						latencyMs: 35,
						layer: 'transport'
					});
					var stepRes = Health.stepHealth(stRun, smpOk, {
						policy: polRestart,
						candidates: [],
						nowMs: smpOk.monoMs,
						order: [sysUid],
						eventId: 'EV_STR_' + i
					});
					stRun = stepRes.state;
					if (stepRes.accepted) nextSeq++;
					streak.push(stRun.successStreak);
					if (stRun.successStreak >= 3 && resetAt === null) resetAt = sid;
				}
				return redactTree({
					engine: 'Fss4Health',
					streak: streak,
					resetAt: resetAt,
					restartAttempts: lockSt.attempts,
					restartCap: cap,
					restartLockedBeforeReset: lockedBeforeReset,
					restartLockedAfterStreak: stRun.restartLocked === true,
					fourthBeforeReset: !lockedBeforeReset
				}, extraSecrets);
			}
			var seen = Object.create(null);
			var cur = 0;
			for (i = 0; i < ids.length; i++) {
				var id = strVal(ids[i], '');
				if (id && !seen[id]) {
					seen[id] = true;
					cur++;
				}
				streak.push(cur);
				if (cur >= 3 && resetAt === null) resetAt = id;
			}
			return redactTree({
				engine: 'fallback',
				streak: streak,
				resetAt: resetAt,
				restartAttempts: attempts,
				restartCap: cap,
				fourthBeforeReset: attempts < cap
			}, extraSecrets);
		}

		var sampleEpoch = numVal(inp.sampleEpoch, 0);
		var wanEpoch = numVal(inp.wanEpoch, 0);
		var coreRestart = inp.coreRestart === true;
		var stale = sampleEpoch !== wanEpoch;
		var curVer = numVal(inp.currentVersion, savedRev);
		var curTid = (typeof inp.tableId === 'string' && inp.tableId !== '') ? inp.tableId : null;
		var nowSec = numVal(inp.nowSec, 100);

		/* Run real #109 Fss4Health arbitration (sample intentionally queued BEFORE wan/core event) */
		var firstLabel = (stale || coreRestart) ? 'wan' : 'switch';
		var effWan = wanEpoch;
		var effRun = coreRestart ? (runEpoch + 1) : runEpoch;
		var winLen = (stale || coreRestart) ? 0 : numVal(inp.windowSize, 1);
		var switches = (stale || coreRestart) ? 0 : 1;
		var acceptedSamples = 0;
		var engineName = 'fallback';
		var healthLogCount = 0;

		if (healthAvail) {
			engineName = 'Fss4Health';
			var startEp = Health.makeEpoch({
				bootId: bootId,
				wanEpoch: sampleEpoch,
				runEpoch: runEpoch,
				savedRevision: savedRev,
				loadedRevision: loadedRev,
				resourceDigest: strVal(inp.resourceDigest, 'rules1'),
				capabilityDigest: strVal(inp.capabilityDigest, 'cap1')
			});
			var initSt = Health.initialHealthState(startEp, {systemUid: sysUid, warmup: 0});
			var smp = Health.makeSample({
				sampleId: strVal(inp.sampleId, 'SMP_WAN_' + sampleEpoch),
				seq: 1,
				batchId: null,
				epoch: startEp,
				source: 'system',
				uid: sysUid,
				target: 'health.example.invalid',
				family: '4',
				method: 'tcp',
				protocol: 'vless',
				connectionDigest: 'conn1',
				chainDigest: 'chain1',
				sampledAt: '2026-12-27T00:00:01Z',
				monoMs: 10000,
				result: 'timeout',
				latencyMs: null,
				layer: 'transport'
			});
			var hEvents = [{type: 'sample', sample: smp}];
			if (stale || inp.wanRedial === true) {
				hEvents.push({type: 'wan', wanEpoch: wanEpoch, runEpoch: runEpoch});
			}
			if (coreRestart) {
				hEvents.push({type: 'core', runEpoch: runEpoch + 1});
			}
			var arb = Health.arbitrateEvents(initSt, hEvents);
			firstLabel = arb.first === 'sample' ? 'switch' : (arb.first || firstLabel);
			effWan = arb.state.epoch.wanEpoch;
			effRun = arb.state.epoch.runEpoch;
			winLen = arb.window;
			switches = (arb.first === 'wan' || arb.first === 'core') ? arb.switches : (arb.accepted > 0 ? 1 : 0);
			acceptedSamples = arb.accepted;
			healthLogCount = (arb.state.log && Array.isArray(arb.state.log.events)) ? arb.state.log.events.length : 0;
		}

		/* Real callback queue replay check: replay queued callbacks against refreshed epoch and count any old-epoch replays. */
		var rawCbs = Array.isArray(inp.queuedCallbacks) ? inp.queuedCallbacks : [
			{id: 'cb-old-wan-' + sampleEpoch, type: 'wan6_ready', version: curVer, wanEpoch: sampleEpoch, tableId: curTid}
		];
		var staleCbIds = Object.create(null);
		var ci;
		for (ci = 0; ci < rawCbs.length; ci++) {
			var cb = rawCbs[ci];
			if (isObj(cb)) {
				var cbId = strVal(cb.id || cb.eventId, 'cb_' + ci);
				var cbStale = (cb.wanEpoch !== effWan) || (cb.version !== curVer) ||
					(curTid !== null && cb.tableId !== curTid);
				if (cbStale) staleCbIds[cbId] = true;
			}
		}
		var cbInit = {
			config6: 'node',
			runtime6: 'pending',
			queue: Array.isArray(inp.preQueuedItems) ? deepClone(inp.preQueuedItems) : []
		};
		var cbRes = processRecoveryEvents(cbInit, rawCbs, {
			currentVersion: curVer,
			wanEpoch: effWan,
			tableId: curTid,
			wan6Ready: true,
			nowSec: nowSec,
			secrets: extraSecrets
		});
		var oldCallbacksReplayed = 0;
		var seenIds = Array.isArray(cbRes.state && cbRes.state.seenEventIds) ? cbRes.state.seenEventIds : [];
		for (ci = 0; ci < seenIds.length; ci++) {
			if (staleCbIds[seenIds[ci]]) oldCallbacksReplayed++;
		}

		return redactTree({
			engine: engineName,
			first: firstLabel,
			wanEpochRefreshedFirst: firstLabel === 'wan' || firstLabel === 'core',
			effectiveWanEpoch: effWan,
			effectiveRunEpoch: effRun,
			staleSampleDiscarded: stale && acceptedSamples === 0,
			window: winLen,
			switches: switches,
			acceptedSamples: acceptedSamples,
			staleCallbacksDiscarded: cbRes.report.discarded,
			currentCallbacksApplied: cbRes.report.applied,
			oldCallbacksReplayed: oldCallbacksReplayed,
			healthLogCount: healthLogCount
		}, extraSecrets);
	}

	/* =========================================================================
	 * 6. Read-Only Stateful Controller Facade
	 * ========================================================================= */
	function createDnsExecController(options) {
		var opts = isObj(options) ? deepClone(options) : {};
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var currentPlanInput = isObj(opts.planInput) ? deepClone(opts.planInput) : {
			store: opts.store || {},
			scopeState: opts.scopeState || {},
			epoch: opts.epoch || {},
			tableId: opts.tableId || null,
			edition: opts.edition || 'full',
			secrets: extraSecrets
		};
		var currentPlan = compileDnsExecPlan(currentPlanInput);
		var eventState = normalizeRuntimeState(opts.runtimeState || (currentPlanInput.scopeState && currentPlanInput.scopeState.runtime) || {});
		var lastPublish = null;
		var lastReceipt = null;
		var lastReceiptOpts = {};
		var idleState = trackIdleConnection(opts.idleConnection || null, [], {
			protocol: opts.idleProtocol || 'dot',
			upstream: opts.idleUpstream || 'dot.example.invalid:853',
			secrets: extraSecrets
		});

		return {
			getPlan: function() {
				return deepClone(currentPlan);
			},
			recompile: function(nextInput) {
				if (isObj(nextInput)) currentPlanInput = mergeObj(currentPlanInput, nextInput);
				currentPlanInput.secrets = extraSecrets;
				currentPlan = compileDnsExecPlan(currentPlanInput);
				return deepClone(currentPlan);
			},
			simulatePublish: function(runtimeObs, pubOpts) {
				var mergedOpts = mergeObj(pubOpts || {}, {secrets: extraSecrets});
				var mergedObs = mergeObj({previousRuntime: eventState}, runtimeObs || {});
				lastPublish = evaluateDnsPublish(currentPlan, mergedObs, mergedOpts);
				if (lastPublish.published && isObj(lastPublish.runtime)) {
					eventState = normalizeRuntimeState(mergeObj(eventState, lastPublish.runtime));
				}
				return deepClone(lastPublish);
			},
			applyReceipt: function(rawReceipt, recOpts) {
				lastReceiptOpts = isObj(recOpts) ? deepClone(recOpts) : {};
				lastReceipt = normalizeDnsReceipt(rawReceipt, mergeObj(lastReceiptOpts, {secrets: extraSecrets}));
				return deepClone(lastReceipt);
			},
			ingestEvents: function(events, ctx) {
				var res = processRecoveryEvents(eventState, events, mergeObj(ctx || {}, {secrets: extraSecrets}));
				eventState = normalizeRuntimeState(res.state);
				return deepClone(res);
			},
			recordIdleEvents: function(events, idleOpts) {
				idleState = trackIdleConnection(idleState, events, mergeObj(idleOpts || {}, {secrets: extraSecrets}));
				return deepClone(idleState);
			},
			getObservation: function(page) {
				return buildPageObservation({
					page: page || '#102',
					plan: currentPlan,
					publishResult: lastPublish,
					receipt: lastReceipt,
					listeners: lastReceiptOpts.listeners,
					verify: lastReceiptOpts.verify,
					oldDns: lastReceiptOpts.oldDns,
					unchangedNoopVerified: lastReceiptOpts.unchangedNoopVerified === true,
					runtime: eventState,
					idleConnection: idleState,
					secrets: extraSecrets
				});
			},
			getEventState: function() {
				return redactTree(deepClone(eventState), extraSecrets);
			},
			getIdleState: function() {
				return deepClone(idleState);
			}
		};
	}

	return {
		VERSION: VERSION,
		SCOPE: SCOPE,
		RETRY_BACKOFF_SCHEDULE: RETRY_BACKOFF_SCHEDULE.slice(),
		DEFAULT_MAX_ATTEMPTS: DEFAULT_MAX_ATTEMPTS,
		SMARTDNS_GROUP_MIN: SMARTDNS_GROUP_MIN,
		SMARTDNS_GROUP_MAX: SMARTDNS_GROUP_MAX,
		EVIDENCE_LEVELS: EVIDENCE_LEVELS.slice(),
		LINKED_PAGES: LINKED_PAGES.slice(),
		INDEXED_STAGE0_CASES: INDEXED_STAGE0_CASES.slice(),
		SET_ISOLATION_BASE: deepClone(SET_ISOLATION_BASE),

		/* Pure utilities */
		canonicalJson: canonicalJson,
		sha256Hex: sha256Hex,
		canonicalDigest: canonicalDigest,
		redactText: redactText,
		redactTree: redactTree,
		maskDomain: maskDomain,
		sanitizeSourceName: sanitizeSourceName,
		sanitizeSourceId: sanitizeSourceId,

		/* Core #125 engines */
		compileDnsExecPlan: compileDnsExecPlan,
		evaluateDnsPublish: evaluateDnsPublish,
		normalizeDnsReceipt: normalizeDnsReceipt,
		processRecoveryEvents: processRecoveryEvents,
		evaluateNodeLookup: evaluateNodeLookup,
		trackIdleConnection: trackIdleConnection,
		buildPageObservation: buildPageObservation,
		evaluateDualResolverParity: evaluateDualResolverParity,
		evaluateWanFailoverConflict: evaluateWanFailoverConflict,
		createDnsExecController: createDnsExecController
	};
}));
