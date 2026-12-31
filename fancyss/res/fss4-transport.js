/* Fancyss Horizon 4.0 controlled internal router transport client (Wave 2A, Issue #82 / #107).
 *
 * Security & transport invariants:
 * - ES5 UMD (window.Fss4Transport / module.exports), pure protocol transport with zero DOM HTML injection.
 * - HTTP /_api/ calls ALWAYS use method "ss_fss4_bridge.sh" with fields: "" (ZERO DBus pre-write, zero legacy script dispatch).
 * - Session token (S<64hex>) is cached strictly in memory-only closures (never persisted to browser storage, cookies, DOM, or logs).
 * - Authenticated WS stdin RPC frames (fss4_rpc <method>\n<json>, <= 65536 bytes) for change.preview / change.confirm / change.query.
 * - On WS disconnect mid-change.confirm: switches to query-first (HTTP /_api/ change.query with original requestId), NEVER blindly resends change.confirm.
 * - Fail-Closed: unproven capabilities or missing WS transport return TRANSPORT_UNAVAILABLE (writes: 0), while HTTP change.query stays available when QUERY_CAPABILITIES hold.
 * - Strict client-side + server-side dns.plan -> ss_basic_dns_plan write scope enforcement.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var ch = null, tx = null;
		try { ch = require('./fss4-change.js'); } catch (e1) {}
		try { tx = require('./fss4-txn.js'); } catch (e2) {}
		module.exports = factory(ch, tx);
	} else {
		root.Fss4Transport = factory(root.Fss4Change || null, root.Fss4Txn || null);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Change, Txn) {
	'use strict';

	var BRIDGE_METHOD = 'ss_fss4_bridge.sh';
	var PROBE_METHOD = 'transport.probe';
	var PREVIEW_METHOD = 'change.preview';
	var CONFIRM_METHOD = 'change.confirm';
	var QUERY_METHOD = 'change.query';
	var RECONCILE_METHOD = 'change.reconcile';
	var FAILOVER_SAVE_METHOD = 'failover.save';
	var REAL_WRITE_SCOPE = 'dns.plan';
	var REAL_WRITE_FIELD = 'ss_basic_dns_plan';
	var RPC_FRAME_BEGIN = '__FSS4_RPC_BEGIN__';
	var RPC_FRAME_END = '__FSS4_RPC_END__';
	var MAX_FRAME_BYTES = 65536;
	var DEFAULT_API_URL = '/_api/';
	var DEFAULT_WS_TIMEOUT_MS = 15000;
	var DEFAULT_HTTP_TIMEOUT_MS = 15000;
	var TOKEN_RE = /^S[0-9a-f]{64}$/;
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var REASON_RE = /^[A-Za-z0-9._: -]{1,128}$/;
	var FAILOVER_ALLOWED_KEYS = {
		ss_failover_enable: 1,
		ss_failover_c1: 1,
		ss_failover_c2: 1,
		ss_failover_c3: 1,
		ss_failover_s1: 1,
		ss_failover_s2_1: 1,
		ss_failover_s2_2: 1,
		ss_failover_s3_1: 1,
		ss_failover_s3_2: 1,
		ss_failover_s4_1: 1,
		ss_failover_s4_2: 1,
		ss_failover_s4_3: 1,
		ss_failover_s5: 1,
		ss_basic_interval: 1,
		fss_node_failover_backup: 1,
		fss_node_failover_identity: 1,
		fss_failover_node_identity: 1,
		ss_failover_node_identity: 1
	};
	var CAP_KEYS = ['authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated'];
	var QUERY_CAP_KEYS = ['authenticated', 'sameOrigin', 'queryableResponse'];
	var hasOwn = Object.prototype.hasOwnProperty;

	var requestSeq = 1;

	function own(obj, key) {
		return obj !== null && obj !== undefined && hasOwn.call(obj, key);
	}

	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}

	function isId(s) {
		if (Txn && typeof Txn.isId === 'function') return Txn.isId(s);
		return typeof s === 'string' && s.length >= 1 && s.length <= 128 &&
			s !== '.' && s !== '..' &&
			s.indexOf('\n') === -1 && s.indexOf('\r') === -1 && ID_RE.test(s);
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

	function allFalseCaps() {
		return {
			authenticated: false,
			sameOrigin: false,
			opaqueHandle: false,
			queryableResponse: false,
			prewriteIsolated: false
		};
	}

	function normalizeCaps(raw) {
		var out = allFalseCaps();
		if (!isObj(raw)) return out;
		for (var i = 0; i < CAP_KEYS.length; i++) {
			out[CAP_KEYS[i]] = raw[CAP_KEYS[i]] === true;
		}
		return out;
	}

	function hasCaps(caps, required) {
		if (!isObj(caps)) return false;
		for (var i = 0; i < required.length; i++) {
			if (caps[required[i]] !== true) return false;
		}
		return true;
	}

	function nextHttpId() {
		requestSeq = (requestSeq + 1) % 89999999;
		return 10000000 + requestSeq;
	}

	function makeRequestId(prefix) {
		var ts = String(typeof Date.now === 'function' ? Date.now() : (new Date()).getTime());
		return (prefix || 'U') + '_' + ts + '_' + String(nextHttpId());
	}

	function makeClientErrorResult(code, path, retry, writes, requestId, observed) {
		return {
			ok: false,
			code: typeof code === 'string' && code ? code : 'TRANSPORT_UNAVAILABLE',
			path: typeof path === 'string' ? path : 'transport',
			retry: typeof retry === 'string' ? retry : 'repair',
			writes: writes === undefined ? 0 : writes,
			requestId: requestId === undefined ? null : requestId,
			expected: null,
			observed: observed === undefined ? null : observed
		};
	}

	function faultToResult(env, fallbackReqId) {
		var ed = (isObj(env) && isObj(env.data)) ? env.data : {};
		return {
			ok: false,
			code: typeof ed.code === 'string' ? ed.code : 'INVALID_RESPONSE',
			path: typeof ed.path === 'string' ? ed.path : 'response',
			retry: typeof ed.retry === 'string' ? ed.retry : 'repair',
			writes: ed.writes === undefined ? 0 : ed.writes,
			requestId: ed.requestId !== undefined ? ed.requestId : (fallbackReqId || null),
			expected: ed.expected !== undefined ? ed.expected : null,
			observed: ed.observed !== undefined ? ed.observed : null
		};
	}

	function mergeOkResponseData(data) {
		var out = {ok: true};
		if (isObj(data)) {
			var keys = Object.keys(data);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				out[k] = deepClone(data[k]);
			}
		}
		out.ok = true;
		return out;
	}

	function hasDuplicateJsonKey(text) {
		if (Txn && typeof Txn.hasDuplicateJsonKey === 'function') return Txn.hasDuplicateJsonKey(text);
		if (Change && typeof Change.hasDuplicateJsonKey === 'function') return Change.hasDuplicateJsonKey(text);
		if (typeof text !== 'string') return true;
		var pos = 0, len = text.length;
		function ws() {
			while (pos < len) {
				var ch = text.charAt(pos);
				if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') pos++;
				else break;
			}
		}
		function str() {
			if (text.charAt(pos) !== '"') return null;
			var start = pos++;
			while (pos < len) {
				var c = text.charAt(pos++);
				if (c === '\\') pos++;
				else if (c === '"') {
					try { return JSON.parse(text.slice(start, pos)); } catch (e) { return null; }
				} else if (c.charCodeAt(0) < 0x20) return null;
			}
			return null;
		}
		function val() {
			ws();
			var ch = text.charAt(pos);
			if (ch === '{') {
				pos++; ws();
				var seen = Object.create(null);
				if (text.charAt(pos) === '}') { pos++; return true; }
				while (pos < len) {
					ws();
					var k = str();
					if (k === null || own(seen, k)) return false;
					seen[k] = true;
					ws();
					if (text.charAt(pos++) !== ':') return false;
					if (!val()) return false;
					ws();
					var sep = text.charAt(pos++);
					if (sep === '}') return true;
					if (sep !== ',') return false;
				}
				return false;
			}
			if (ch === '[') {
				pos++; ws();
				if (text.charAt(pos) === ']') { pos++; return true; }
				while (pos < len) {
					if (!val()) return false;
					ws();
					var asep = text.charAt(pos++);
					if (asep === ']') return true;
					if (asep !== ',') return false;
				}
				return false;
			}
			if (ch === '"') return str() !== null;
			var m = /^(true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(pos));
			if (!m) return false;
			pos += m[0].length;
			return true;
		}
		var ok = val();
		ws();
		return !ok || pos !== len;
	}

	function utf8ByteLength(str) {
		var s = String(str);
		if (typeof Buffer === 'function' && typeof Buffer.byteLength === 'function') {
			return Buffer.byteLength(s, 'utf8');
		}
		var bytes = 0;
		for (var i = 0; i < s.length; i++) {
			var code = s.charCodeAt(i);
			if (code <= 0x7f) bytes += 1;
			else if (code <= 0x7ff) bytes += 2;
			else if (code >= 0xd800 && code <= 0xdbff) { bytes += 4; i++; }
			else bytes += 3;
		}
		return bytes;
	}

	function decodeBase64Utf8(b64) {
		if (typeof b64 !== 'string') return null;
		// Accept both standard base64 and URL-safe base64 (- -> +, _ -> /, optional = padding).
		var cleaned = b64.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
		if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || (cleaned.length % 4) === 1) return null;
		while (cleaned.length % 4 !== 0) cleaned += '=';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(cleaned, 'base64').toString('utf8'); } catch (e1) { return null; }
		}
		var bin = '';
		if (typeof atob === 'function') {
			try { bin = atob(cleaned); } catch (e2) { return null; }
		} else {
			var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
			var buf = 0, bits = 0;
			for (var i = 0; i < cleaned.length; i++) {
				var c = cleaned.charAt(i);
				if (c === '=') break;
				var idx = alphabet.indexOf(c);
				if (idx === -1) return null;
				buf = (buf << 6) | idx;
				bits += 6;
				if (bits >= 8) {
					bits -= 8;
					bin += String.fromCharCode((buf >> bits) & 0xff);
				}
			}
		}
		if (typeof TextDecoder === 'function' && typeof Uint8Array === 'function') {
			try {
				var arr = new Uint8Array(bin.length);
				for (var j = 0; j < bin.length; j++) arr[j] = bin.charCodeAt(j);
				return new TextDecoder('utf-8').decode(arr);
			} catch (e3) {}
		}
		try {
			return decodeURIComponent(escape(bin));
		} catch (e4) {
			return bin;
		}
	}

	function parseStrictJson(raw) {
		if (typeof raw !== 'string' || !raw) return null;
		if (hasDuplicateJsonKey(raw)) return null;
		try { return JSON.parse(raw); } catch (e) { return null; }
	}

	function faultEnvelope(method, code, path, retry, writes, requestId, expected, observed) {
		return {
			v: 1,
			method: method,
			kind: 'error',
			data: {
				code: code,
				path: path,
				retry: retry,
				writes: writes === undefined ? 0 : writes,
				requestId: requestId === undefined ? null : requestId,
				expected: expected === undefined ? null : expected,
				observed: observed === undefined ? null : observed
			}
		};
	}

	function parseFramedRpcReply(text) {
		if (typeof text !== 'string') return null;
		var s = text.replace(/\r/g, '');
		var lines = s.split('\n');
		for (var i = 0; i < lines.length; i++) {
			var line = lines[i];
			var bIdx = line.indexOf(RPC_FRAME_BEGIN);
			if (bIdx === -1) continue;
			var eIdx = line.lastIndexOf(RPC_FRAME_END);
			if (eIdx === -1 || eIdx < bIdx + RPC_FRAME_BEGIN.length) continue;
			var body = line.slice(bIdx + RPC_FRAME_BEGIN.length, eIdx);
			return parseStrictJson(body);
		}
		return null;
	}

	function resolveSameOriginApiUrl(opts) {
		var url = (opts && typeof opts.apiUrl === 'string' && opts.apiUrl) ? opts.apiUrl : DEFAULT_API_URL;
		if (!opts || opts.allowCustomOrigin !== true) {
			if (url.charAt(0) !== '/' || url.indexOf('//') === 0) {
				throw new Error('apiUrl must be a same-origin path');
			}
		}
		return url;
	}

	function extractWsHostname(wsUrl) {
		var m = /^wss?:\/\/(\[[^\]]+\]|[^/:?#]+)(?::\d+)?(?:[/?#]|$)/i.exec(String(wsUrl || ''));
		if (!m) return null;
		var host = m[1];
		if (host.charAt(0) === '[' && host.charAt(host.length - 1) === ']') {
			host = host.slice(1, -1);
		}
		return host.toLowerCase();
	}

	function resolveDefaultWsUrl(opts) {
		var loc = (typeof window !== 'undefined' && window && window.location) ? window.location : null;
		var expectedHost = (loc && loc.hostname) ? String(loc.hostname).toLowerCase() : '127.0.0.1';
		if (opts && typeof opts.wsUrl === 'string' && opts.wsUrl) {
			if (opts.allowCustomOrigin !== true) {
				var targetHost = extractWsHostname(opts.wsUrl);
				var allowed = targetHost === expectedHost || (!loc && (targetHost === '127.0.0.1' || targetHost === 'localhost'));
				if (!targetHost || !allowed) {
					throw new Error('wsUrl hostname must match same-origin host');
				}
			}
			return opts.wsUrl;
		}
		if (loc && loc.origin==='http://127.0.0.1:18080') return 'ws://127.0.0.1:18083/';
		// Match ssconfig.sh (websocketd --port=803) and Module_shadowsocks.asp plaintext ws://<host>:803/.
		return 'ws://' + expectedHost + ':803/';
	}

	// Strictly enforce controlled /_api/ payload: method === ss_fss4_bridge.sh, fields === "".
	function postBridgeApi(params, opts) {
		opts = opts || {};
		var apiUrl;
		try {
			apiUrl = resolveSameOriginApiUrl(opts);
		} catch (eUrl) {
			return Promise.reject(eUrl);
		}
		var body = {
			id: nextHttpId(),
			method: BRIDGE_METHOD,
			params: params.slice(),
			fields: ''
		};
		if (typeof opts.httpPost === 'function') {
			try {
				return Promise.resolve(opts.httpPost(apiUrl, deepClone(body)));
			} catch (ePost) {
				return Promise.reject(ePost);
			}
		}
		var timeoutMs = (typeof opts.httpTimeoutMs === 'number' && opts.httpTimeoutMs > 0) ? opts.httpTimeoutMs : DEFAULT_HTTP_TIMEOUT_MS;
		var jqAjax = (opts && typeof opts.ajax === 'function') ? opts.ajax
			: ((typeof window !== 'undefined' && window && window.jQuery && typeof window.jQuery.ajax === 'function') ? window.jQuery.ajax
				: ((typeof $ !== 'undefined' && $ && typeof $.ajax === 'function') ? $.ajax : null));
		if (jqAjax) {
			return new Promise(function(resolve, reject) {
				try {
					jqAjax({
						type: 'POST',
						url: apiUrl,
						cache: false,
						timeout: timeoutMs,
						contentType: 'application/json',
						dataType: 'json',
						data: JSON.stringify(body),
						success: function(res) { resolve(res); },
						error: function(xhr, status) { reject(new Error('HTTP /_api/ failed: ' + status)); }
					});
				} catch (eAjax) {
					reject(eAjax);
				}
			});
		}
		if (typeof fetch === 'function') {
			return fetch(apiUrl, {
				method: 'POST',
				credentials: 'same-origin',
				cache: 'no-store',
				headers: {'Content-Type': 'application/json'},
				body: JSON.stringify(body)
			}).then(function(res) {
				if (!res || !res.ok) throw new Error('HTTP /_api/ status ' + (res ? res.status : 'unknown'));
				return res.json();
			});
		}
		if (typeof XMLHttpRequest === 'function') {
			return new Promise(function(resolve, reject) {
				var xhr = new XMLHttpRequest();
				xhr.open('POST', apiUrl, true);
				xhr.timeout = timeoutMs;
				xhr.setRequestHeader('Content-Type', 'application/json');
				xhr.onreadystatechange = function() {
					if (xhr.readyState !== 4) return;
					if (xhr.status >= 200 && xhr.status < 300) {
						var parsed = parseStrictJson(xhr.responseText);
						if (parsed) resolve(parsed);
						else reject(new Error('invalid JSON from /_api/'));
					} else {
						reject(new Error('HTTP /_api/ status ' + xhr.status));
					}
				};
				xhr.onerror = function() { reject(new Error('XHR network error')); };
				xhr.ontimeout = function() { reject(new Error('XHR timeout')); };
				xhr.send(JSON.stringify(body));
			});
		}
		return Promise.reject(new Error('no HTTP transport available'));
	}

	function decodeApiEnvelope(httpRes) {
		var rawB64 = null;
		if (typeof httpRes === 'string') {
			rawB64 = httpRes;
		} else if (isObj(httpRes)) {
			if (typeof httpRes.result === 'string') rawB64 = httpRes.result;
			else if (own(httpRes, 'v') && own(httpRes, 'method') && own(httpRes, 'kind')) return httpRes;
		}
		if (!rawB64) return null;
		var decoded = decodeBase64Utf8(rawB64);
		if (!decoded) return null;
		return parseStrictJson(decoded);
	}

	function observe(method, args, opts) {
		if (!Array.isArray(args) || (method === 'dig-sample' ?
			args.length !== 2 || ['cdn','apple-cn','google-cn','gfwlist','chnlist'].indexOf(args[0]) < 0 ||
			['A','AAAA'].indexOf(args[1]) < 0 :
			args.length !== 0 || ['runtime-read','router-control'].indexOf(method) < 0)) return Promise.resolve(null);
		return postBridgeApi([method].concat(args),opts).then(function(raw) {
			var r = decodeApiEnvelope(raw), d = r && r.data;
			if (!d || r.v !== 1 || r.kind !== 'response' || r.method !== method || d.schema !== 1 || d.writes !== 0) return null;
			return d;
		}).catch(function() { return null; });
	}

	function queryInstall(id, opts) {
		if (typeof id !== 'string' || !/^[0-9]{1,20}-[0-9]{1,10}$/.test(id)) return Promise.resolve(null);
		return postBridgeApi(['install-query',id],opts).then(function(raw) {
			var r = decodeApiEnvelope(raw), d = r && r.data;
			if (!d || r.v !== 1 || r.kind !== 'response' || r.method !== 'install.query' ||
				d.requestId !== id || d.writes !== 0 || d.nextAction !== 'reconcile' ||
				typeof d.current !== 'boolean' || typeof d.originalEnabled !== 'boolean' ||
				typeof d.version !== 'string' || !/^[a-zA-Z0-9.+_-]{1,64}$/.test(d.version) ||
				['prepared','files_failed','files_verified','returned','repair'].indexOf(d.phase) < 0 ||
				['pending','verified','repair'].indexOf(d.registration) < 0 ||
				['pending','unknown','disabled','restart_returned','failed'].indexOf(d.service) < 0 ||
				['unchanged','pending','failed','unknown'].indexOf(d.communication) < 0) return null;
			return {requestId:id, version:d.version, phase:d.phase, originalEnabled:d.originalEnabled,
				registration:d.registration, service:d.service, communication:d.communication, current:d.current,
				bootRelation:['same','changed'].indexOf(d.bootRelation) >= 0 ? d.bootRelation : 'unknown',
				interrupted:d.bootRelation === 'changed' && d.interrupted === true &&
					(d.phase === 'prepared' || d.phase === 'files_verified'),
				filesNow:d.current && d.filesNow === 'verified' ? 'verified' : 'unknown',
				registrationNow:d.current && d.registrationNow === 'verified' ? 'verified' : 'unknown',
				enableNow:d.current && ['enabled','disabled'].indexOf(d.enableNow) >= 0 ? d.enableNow : 'unknown',
				xrayNow:d.current && d.xrayNow === 'listening' ? 'listening' : 'unknown',
				websocketNow:d.current && d.websocketNow === 'listening' ? 'listening' : 'unknown',
				nextAction:'reconcile', writes:0};
		}).catch(function() { return null; });
	}

	// The workbench may expose DNS writes only on an explicit single-field grant.
	// Legacy defaults used to render a read-only snapshot cannot supply missing proof.
	function dnsPlanGrant(d, caps, token, transport) {
		function uint(n) {
			return typeof n === 'number' && n >= 0 && n <= 9007199254740991 && Math.floor(n) === n;
		}
		var epoch = d.epoch, rt = d.runtimeEvidence;
		if (!token || transport !== 'ws' || !hasCaps(caps, CAP_KEYS) || d.fallbackQueryTransport !== 'http' ||
			d.durabilityOk !== true || d.legacyLockBusy !== false || d.externalDrift !== false ||
			d.guardState !== 'unchanged' || typeof d.serviceEnabled !== 'boolean' ||
			!uint(d.sessionTtlSec) || d.sessionTtlSec < 1 ||
			!Array.isArray(d.allowedScopes) || d.allowedScopes.length !== 1 || d.allowedScopes[0] !== REAL_WRITE_SCOPE ||
			d.realWriteScope !== REAL_WRITE_SCOPE || d.field !== REAL_WRITE_FIELD ||
			(d.dnsBefore !== '1' && d.dnsBefore !== '2') || !isObj(epoch) ||
			!uint(d.savedRevision) || !uint(d.runEpoch) || !uint(d.wanEpoch) ||
			!['bootId','resourceDigest','capabilityDigest'].every(function(k) {
				return typeof d[k] === 'string' && d[k].length > 0 && epoch[k] === d[k];
			}) || !['wanEpoch','runEpoch','savedRevision','loadedRevision'].every(function(k) {
				return epoch[k] === d[k];
			})) return false;
		if (d.loadedRevision === null) return d.loadedDns === null && rt === null;
		return uint(d.loadedRevision) && d.loadedRevision <= d.savedRevision &&
			(d.loadedDns === '1' || d.loadedDns === '2') &&
			(d.loadedRevision !== d.savedRevision || d.loadedDns === d.dnsBefore) &&
			isObj(rt) && rt.verified === true && rt.dnsPlan === d.loadedDns &&
			rt.loadedRevision === d.loadedRevision && rt.savedRevision === d.loadedRevision &&
			rt.bootId === d.bootId && rt.wanEpoch === d.wanEpoch && rt.runEpoch === d.runEpoch &&
			rt.udp === 'verified' && rt.tcp === 'verified' && rt.query === 'verified';
	}

	function probeRouterTransport(opts) {
		opts = opts || {};
		return postBridgeApi(['probe'], opts).then(function(httpRes) {
			var env = decodeApiEnvelope(httpRes);
			if (!isObj(env) || env.v !== 1 || env.method !== PROBE_METHOD) {
				return {
					ok: false,
					code: 'TRANSPORT_UNAVAILABLE',
					path: 'probe',
					transport: null,
					fallbackQueryTransport: 'http',
					wsAvailable: false,
					durabilityOk: false,
					legacyLockBusy: false,
					capabilities: allFalseCaps(),
					hasSessionToken: false,
					writes: 0,
					error: faultEnvelope(PROBE_METHOD, 'TRANSPORT_UNAVAILABLE', 'probe', 'repair', 0, null, null, null)
				};
			}
			if (env.kind === 'error') {
				var ed = isObj(env.data) ? env.data : {};
				return {
					ok: false,
					code: typeof ed.code === 'string' ? ed.code : 'DURABILITY_UNAVAILABLE',
					path: typeof ed.path === 'string' ? ed.path : 'durability',
					transport: null,
					fallbackQueryTransport: 'http',
					wsAvailable: false,
					durabilityOk: false,
					legacyLockBusy: false,
					capabilities: allFalseCaps(),
					hasSessionToken: false,
					writes: 0,
					error: deepClone(env)
				};
			}
			if (env.kind !== 'response' || !isObj(env.data)) {
				return {
					ok: false,
					code: 'INVALID_RESPONSE',
					path: 'probe',
					transport: null,
					fallbackQueryTransport: 'http',
					wsAvailable: false,
					durabilityOk: false,
					legacyLockBusy: false,
					capabilities: allFalseCaps(),
					hasSessionToken: false,
					writes: 0,
					error: faultEnvelope(PROBE_METHOD, 'INVALID_RESPONSE', 'probe', 'repair', 0, null, null, null)
				};
			}

			var d = env.data;
			var tok = (typeof d.sessionToken === 'string' && TOKEN_RE.test(d.sessionToken)) ? d.sessionToken : null;
			// Cache sessionToken strictly in caller-supplied memory closure (never module global, browser storage, DOM, or public result).
			if (typeof opts._onSessionToken === 'function') {
				opts._onSessionToken(tok, {bootId: d.bootId || '', ttlSec: d.sessionTtlSec || 300});
			}

			var caps = normalizeCaps(d.capabilities);
			if (!tok) {
				caps.opaqueHandle = false;
			}
			var wsAvail = d.wsAvailable === true && caps.opaqueHandle === true;
			var effTransport = (d.transport === 'ws' && wsAvail) ? 'ws' : 'http';
			var epoch = isObj(d.epoch) ? deepClone(d.epoch) : {
				bootId: typeof d.bootId === 'string' ? d.bootId : '',
				wanEpoch: typeof d.wanEpoch === 'number' ? d.wanEpoch : 0,
				runEpoch: typeof d.runEpoch === 'number' ? d.runEpoch : 0,
				savedRevision: typeof d.savedRevision === 'number' ? d.savedRevision : 0,
				loadedRevision: d.loadedRevision === null || typeof d.loadedRevision === 'number' ? d.loadedRevision : null,
				resourceDigest: typeof d.resourceDigest === 'string' ? d.resourceDigest : 'dns-v1',
				capabilityDigest: typeof d.capabilityDigest === 'string' ? d.capabilityDigest : 'dns.plan-v1'
			};

			return {
				ok: true,
				code: null,
				path: null,
				transport: effTransport,
				fallbackQueryTransport: 'http',
				wsAvailable: d.wsAvailable === true,
				durabilityOk: d.durabilityOk === true,
				legacyLockBusy: d.legacyLockBusy === true,
				capabilities: caps,
				hasSessionToken: Boolean(tok),
				sessionTtlSec: typeof d.sessionTtlSec === 'number' ? d.sessionTtlSec : 300,
				dnsPlanAuthorized: dnsPlanGrant(d, caps, tok, effTransport),
				allowedScopes: Array.isArray(d.allowedScopes) ? d.allowedScopes.slice() : [],
				realWriteScope: d.realWriteScope === REAL_WRITE_SCOPE ? REAL_WRITE_SCOPE : null,
				field: d.field === REAL_WRITE_FIELD ? REAL_WRITE_FIELD : null,
				savedRevision: typeof d.savedRevision === 'number' ? d.savedRevision : epoch.savedRevision,
				loadedRevision: d.loadedRevision === null || typeof d.loadedRevision === 'number' ? d.loadedRevision : epoch.loadedRevision,
				dnsBefore: (d.dnsBefore === '1' || d.dnsBefore === '2') ? d.dnsBefore : '1',
				loadedDns: (d.loadedDns === '1' || d.loadedDns === '2') ? d.loadedDns : null,
				externalDrift: d.externalDrift === true,
				serviceEnabled: d.serviceEnabled === true,
				bootId: epoch.bootId,
				wanEpoch: epoch.wanEpoch,
				runEpoch: epoch.runEpoch,
				resourceDigest: epoch.resourceDigest,
				capabilityDigest: epoch.capabilityDigest,
				guardState: typeof d.guardState === 'string' ? d.guardState : 'unknown',
				snapshotId: typeof d.snapshotId === 'string' ? d.snapshotId : ('R' + epoch.savedRevision),
				epoch: epoch,
				runtimeEvidence: isObj(d.runtimeEvidence) ? deepClone(d.runtimeEvidence) : null,
				tools: isObj(d.tools) ? deepClone(d.tools) : {},
				writes: 0,
				error: null
			};
		}, function() {
			return {
				ok: false,
				code: 'TRANSPORT_UNAVAILABLE',
				path: 'transport',
				transport: null,
				fallbackQueryTransport: 'http',
				wsAvailable: false,
				durabilityOk: false,
				legacyLockBusy: false,
				capabilities: allFalseCaps(),
				hasSessionToken: false,
				writes: 0,
				error: faultEnvelope(PROBE_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, null, null, null)
			};
		});
	}

	function checkClientScopeForPreview(parsed) {
		if (!isObj(parsed) || !isObj(parsed.data)) {
			return faultEnvelope(PREVIEW_METHOD, 'INVALID_REQUEST', 'data', 'preview', 0, null, null, null);
		}
		var d = parsed.data;
		// Allow node.ipv4Only / ss_basic_node_ipv4_only to reach bridge (server returns REPLAN).
		var isDnsScope = Array.isArray(d.scope) && d.scope.length === 1 && d.scope[0] === REAL_WRITE_SCOPE;
		var isIpv4OnlyScope = Array.isArray(d.scope) && d.scope.length === 1 && d.scope[0] === 'node.ipv4Only';
		var hasIpv4OnlyField = Array.isArray(d.changes) && d.changes.some(function(ch) {
			return isObj(ch) && (ch.field === 'ss_basic_node_ipv4_only' || ch.field === 'node.ipv4Only');
		});
		if (hasIpv4OnlyField && (isDnsScope || isIpv4OnlyScope)) {
			return null;
		}
		if (!Array.isArray(d.scope) || d.scope.length !== 1 || d.scope[0] !== REAL_WRITE_SCOPE) {
			var badIdx = 0;
			if (Array.isArray(d.scope)) {
				for (var i = 0; i < d.scope.length; i++) {
					if (d.scope[i] !== REAL_WRITE_SCOPE) { badIdx = i; break; }
				}
			}
			return faultEnvelope(PREVIEW_METHOD, 'SCOPE_DENIED', Array.isArray(d.scope) && d.scope.length ? ('scope.' + badIdx) : 'scope', 'preview', 0, null, null, null);
		}
		if (Array.isArray(d.changes)) {
			for (var j = 0; j < d.changes.length; j++) {
				var ch = d.changes[j];
				if (!isObj(ch) || typeof ch.field !== 'string') {
					return faultEnvelope(PREVIEW_METHOD, 'INVALID_REQUEST', 'changes', 'preview', 0, null, null, null);
				}
				if (ch.field !== REAL_WRITE_FIELD) {
					return faultEnvelope(PREVIEW_METHOD, 'SCOPE_DENIED', 'changes.' + j + '.field', 'preview', 0, null, null, null);
				}
			}
		}
		return null;
	}

	function exactKeys(obj, keys) {
		if (!isObj(obj)) return false;
		var actual = Object.keys(obj);
		if (actual.length !== keys.length) return false;
		for (var i = 0; i < keys.length; i++) {
			if (!own(obj, keys[i])) return false;
		}
		return true;
	}

	function createRouterTransport(opts) {
		opts = opts || {};
		var sessionToken = null;
		var lastProbe = null;
		var lastRuntimeEvidence = null;
		var liveCaps = allFalseCaps();
		var wsInstance = null;
		var wsOpenPromise = null;
		var rpcQueue = Promise.resolve();
		var closed = false;
		var wsTimeoutMs = (typeof opts.wsTimeoutMs === 'number' && opts.wsTimeoutMs > 0) ? opts.wsTimeoutMs : DEFAULT_WS_TIMEOUT_MS;
		var autoProbeRuntimeAfterConfirm = opts.autoProbeRuntimeAfterConfirm !== false;

		var stats = {
			probes: 0,
			wsOpens: 0,
			wsSends: 0,
			wsConfirms: 0,
			httpQueries: 0,
			wsDisconnectRecoveries: 0,
			httpFallbackQueries: 0
		};

		function setLiveCaps(nextCaps) {
			for (var i = 0; i < CAP_KEYS.length; i++) {
				liveCaps[CAP_KEYS[i]] = nextCaps[CAP_KEYS[i]] === true;
			}
		}

		function closeWsOnly() {
			var ws = wsInstance;
			wsInstance = null;
			wsOpenPromise = null;
			if (ws) {
				try { ws.onopen = null; ws.onmessage = null; ws.onerror = null; ws.onclose = null; } catch (e1) {}
				try { if (typeof ws.close === 'function') ws.close(); } catch (e2) {}
			}
		}

		function openWs() {
			if (closed) return Promise.reject(new Error('transport closed'));
			if (wsInstance && wsInstance.readyState === 1) return Promise.resolve(wsInstance);
			if (wsOpenPromise) return wsOpenPromise;

			var wsUrl;
			try {
				wsUrl = resolveDefaultWsUrl(opts);
			} catch (eWsUrl) {
				return Promise.reject(eWsUrl);
			}
			var WsCtor = opts.WebSocket || (typeof window !== 'undefined' && window ? window.WebSocket : null) || (typeof WebSocket !== 'undefined' ? WebSocket : null);
			var wsFactory = typeof opts.wsFactory === 'function' ? opts.wsFactory : null;
			if (!wsFactory && typeof WsCtor !== 'function') {
				return Promise.reject(new Error('WebSocket unavailable'));
			}

			stats.wsOpens += 1;
			wsOpenPromise = new Promise(function(resolve, reject) {
				var ws;
				try {
					ws = wsFactory ? wsFactory(wsUrl) : new WsCtor(wsUrl);
				} catch (eCtor) {
					wsOpenPromise = null;
					reject(eCtor);
					return;
				}
				var settled = false;
				var timer = setTimeout(function() {
					if (settled) return;
					settled = true;
					closeWsOnly();
					reject(new Error('WebSocket open timeout'));
				}, wsTimeoutMs);

				function finishOpen() {
					if (settled) return;
					settled = true;
					clearTimeout(timer);
					wsInstance = ws;
					wsOpenPromise = null;
					resolve(ws);
				}
				function failOpen(reason) {
					if (settled) return;
					settled = true;
					clearTimeout(timer);
					wsOpenPromise = null;
					wsInstance = null;
					reject(reason instanceof Error ? reason : new Error(String(reason || 'WebSocket open failed')));
				}

				if (ws.readyState === 1) {
					finishOpen();
					return;
				}
				ws.onopen = finishOpen;
				ws.onerror = function() { failOpen('WebSocket error'); };
				ws.onclose = function() { failOpen('WebSocket closed'); };
			});
			return wsOpenPromise;
		}

		function sendWsRpcSerialized(method, parsedEnvelope, requiredSocket) {
			var task = function() {
				if (!sessionToken || !TOKEN_RE.test(sessionToken)) {
					return Promise.resolve(faultEnvelope(method, 'UNAUTHORIZED', 'sessionToken', 'preview', 0, null, null, null));
				}
				var frameObj = {sessionToken: sessionToken, envelope: parsedEnvelope};
				var frameJson = JSON.stringify(frameObj);
				if (utf8ByteLength(frameJson) > MAX_FRAME_BYTES) {
					return Promise.resolve(faultEnvelope(method, 'INVALID_REQUEST', 'payload', 'repair', 0, null, null, null));
				}
				if (requiredSocket && (requiredSocket!==wsInstance || requiredSocket.readyState!==1))
					return Promise.reject(new Error('TRANSPORT_UNAVAILABLE'));
				return openWs().then(function(ws) {
					if (requiredSocket && requiredSocket!==ws) throw new Error('TRANSPORT_UNAVAILABLE');
					return new Promise(function(resolve, reject) {
						var done = false;
						var timer = setTimeout(function() {
							if (done) return;
							done = true;
							closeWsOnly();
							reject(new Error('WS RPC timeout'));
						}, wsTimeoutMs);

						function cleanup() {
							clearTimeout(timer);
							try { ws.onmessage = null; ws.onerror = null; ws.onclose = null; } catch (e) {}
						}

						ws.onmessage = function(ev) {
							if (done) return;
							var data = ev && typeof ev.data === 'string' ? ev.data : String(ev || '');
							if (data.indexOf(RPC_FRAME_BEGIN) === -1) return;
							var reply = parseFramedRpcReply(data);
							done = true;
							cleanup();
							if (!reply) {
								resolve(faultEnvelope(method, 'INVALID_RESPONSE', 'response', method === QUERY_METHOD ? 'query' : 'repair', null, null, null, null));
								return;
							}
							resolve(reply);
						};
						ws.onerror = function() {
							if (done) return;
							done = true;
							cleanup();
							closeWsOnly();
							reject(new Error('WS error during RPC'));
						};
						ws.onclose = function() {
							if (done) return;
							done = true;
							cleanup();
							closeWsOnly();
							reject(new Error('WS closed during RPC'));
						};

						try {
							stats.wsSends += 1;
							if (method === CONFIRM_METHOD) stats.wsConfirms += 1;
							ws.send('fss4_rpc ' + method);
							ws.send(frameJson);
						} catch (eSend) {
							if (!done) {
								done = true;
								cleanup();
								closeWsOnly();
								reject(eSend);
							}
						}
					});
				});
			};
			var p = rpcQueue.then(task, task);
			rpcQueue = p.then(function() {}, function() {});
			return p;
		}

		function probe() {
			closed = false;
			stats.probes += 1;
			var probeOpts = Object.assign({}, opts, {
				_onSessionToken: function(tok) {
					sessionToken = tok;
				}
			});
			return probeRouterTransport(probeOpts).then(function(res) {
				lastProbe = deepClone(res);
				setLiveCaps(res.capabilities);
				if (res.ok) {
					lastRuntimeEvidence = res.runtimeEvidence ? deepClone(res.runtimeEvidence) : null;
				} else {
					sessionToken = null;
					lastRuntimeEvidence = null;
				}
				return deepClone(res);
			});
		}

		// Non-destructive runtime evidence refresh: never wipes active sessionToken or liveCaps on transient hiccup.
		function refreshRuntimeEvidence() {
			var probeOpts = Object.assign({}, opts, {
				_onSessionToken: function(tok) {
					if (tok) sessionToken = tok;
				}
			});
			return probeRouterTransport(probeOpts).then(function(res) {
				if (res && res.ok) {
					lastProbe = deepClone(res);
					setLiveCaps(res.capabilities);
					lastRuntimeEvidence = res.runtimeEvidence ? deepClone(res.runtimeEvidence) : null;
				}
				return lastRuntimeEvidence ? deepClone(lastRuntimeEvidence) : null;
			}, function() {
				return lastRuntimeEvidence ? deepClone(lastRuntimeEvidence) : null;
			});
		}

		// Never downgrade a custom domain to HTTP params, a draft or a log.
		function sampleDns(host, type) {
			if (typeof host !== 'string' || host.length > 253 || !/^[a-z0-9.-]+$/i.test(host) ||
				host.indexOf('.') < 0 || !/[a-z]/i.test(host.split('.').pop()) ||
				!host.split('.').every(function(s) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s); }) ||
				(type !== 'A' && type !== 'AAAA')) return Promise.resolve(null);
			var id = 'D' + nextHttpId();
			return probe().then(function(p) {
				if (closed || !p.ok || p.transport !== 'ws' || !p.epoch || p.epoch.loadedRevision === null ||
					!p.capabilities.sameOrigin || !p.capabilities.authenticated || !p.capabilities.prewriteIsolated) return null;
				return sendWsRpcSerialized('dns.sample',{v:1,kind:'request',method:'dns.sample',
					data:{requestId:id,type:type,domain:host.toLowerCase(),epoch:p.epoch}}).then(function(r) {
					var d = r && r.data;
					if (closed || !d || r.method !== 'dns.sample' || r.kind !== 'response' || r.v !== 1 ||
						d.requestId !== id || d.type !== type || d.group !== 'custom' || d.writes !== 0 ||
						d.loadedRevision !== p.epoch.loadedRevision) return null;
					return d;
				});
			}).catch(function() { return null; });
		}

		function reconcileGuard(callOpts) {
			callOpts = isObj(callOpts) ? callOpts : {};
			var reqId;
			if (callOpts.requestId !== undefined && callOpts.requestId !== null) {
				if (!isId(callOpts.requestId)) {
					return Promise.resolve(makeClientErrorResult('INVALID_REQUEST', 'requestId', 'repair', 0, null, null));
				}
				reqId = callOpts.requestId;
			} else {
				reqId = makeRequestId('REC');
			}
			var reason = 'operator_reconcile';
			if (callOpts.reason !== undefined && callOpts.reason !== null) {
				if (typeof callOpts.reason !== 'string' || !REASON_RE.test(callOpts.reason) || callOpts.reason.replace(/ /g, '').length === 0) {
					return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'reason', 'repair', 0, reqId, null));
				}
				reason = callOpts.reason;
			}
			return probe().then(function(p) {
				if (closed) {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
				}
				if (!p || !p.ok) {
					return makeClientErrorResult((p && p.code) || 'TRANSPORT_UNAVAILABLE', (p && p.path) || 'probe', 'repair', 0, reqId, null);
				}
				if (p.legacyLockBusy === true) {
					return makeClientErrorResult('BUSY', 'legacy_lock', 'query', 0, reqId, 'legacy_lock');
				}
				if (!hasCaps(liveCaps, CAP_KEYS) || !sessionToken) {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
				}
				var env = {
					v: 1,
					method: RECONCILE_METHOD,
					kind: 'request',
					data: {
						requestId: reqId,
						reason: reason
					}
				};
				return sendWsRpcSerialized(RECONCILE_METHOD, env).then(function(reply) {
					if (!isObj(reply) || reply.v !== 1 || reply.method !== RECONCILE_METHOD) {
						return makeClientErrorResult('INVALID_RESPONSE', 'response', 'repair', 0, reqId, null);
					}
					if (reply.kind === 'error') {
						return faultToResult(reply, reqId);
					}
					if (reply.kind !== 'response' || !isObj(reply.data) || reply.data.requestId !== reqId || reply.data.reconciled !== true) {
						return makeClientErrorResult('INVALID_RESPONSE', 'response', 'repair', 0, reqId, null);
					}
					var out = mergeOkResponseData(reply.data);
					return refreshRuntimeEvidence().then(function() { return out; }, function() { return out; });
				}, function() {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
				});
			}, function() {
				return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
			});
		}

		// Retargets do not widen change.confirm. A confirmation uses exactly the
		// session that issued the short-lived preview. Never replay a lost write.
		function scopedAction(scope, action, payload) {
			var method=scope+'.'+action;
			var speed=scope==='speed', last=speed && action==='query' && payload && payload.requestId==='';
			var methods=speed ? ['start','query','stop','clear'] : ['preview','confirm','query'];
			if (scope==='tunnel') methods=['check'];
			if ((scope==='workspace' || scope==='restore' || scope==='coreUpdate') && action==='recover' && isObj(payload) && Object.keys(payload).length===1)
				methods.push('recover');
			if (methods.indexOf(action)<0 || !isObj(payload) || (!last && !isId(payload.requestId)))
				return Promise.reject(new Error('INVALID_REQUEST'));
			function send(p) {
				// A rejected preflight dispatched no maintenance command. Do not
				// infer the outcome of a pending write from a failed reconnect.
				if (action==='preview' && (scope==='coreUpdate' || scope==='restore') &&
					p && p.ok===false && p.code==='DURABILITY_UNAVAILABLE' && p.writes===0)
					return {error:p.path==='space'?'JOURNAL_SPACE':'DURABILITY_UNAVAILABLE'};
				if (!p || !p.ok || !p.hasSessionToken || p.transport!=='ws') throw new Error('TRANSPORT_UNAVAILABLE');
				var envelope={v:1,method:method,kind:'request',data:deepClone(payload)};
				var forwarded=scope==='workspace' && (action==='preview' || action==='confirm') &&
					resolveDefaultWsUrl(opts)==='ws://127.0.0.1:18083/';
				function dispatch() {
					if (!forwarded) return sendWsRpcSerialized(method,envelope);
					// Check the authenticated connection itself. A reconnect must
					// never send the pending payload to an unchecked replacement.
					return sendWsRpcSerialized('tunnel.check',{v:1,kind:'request',method:'tunnel.check',
						data:{requestId:payload.requestId}}).then(function(reply){
						if (!reply || reply.v!==1 || reply.kind!=='response' || reply.method!=='tunnel.check' ||
							!reply.data || reply.data.requestId!==payload.requestId || reply.data.loopback!==true ||
							reply.data.writes!==0 || !wsInstance) throw new Error('TRANSPORT_UNAVAILABLE');
						return sendWsRpcSerialized(method,envelope,wsInstance);
					});
				}
				return dispatch().then(function(r) {
					if (!r || r.method!==method || r.v!==1 || !r.data ||
						(last ? !(r.data.requestId==='' || /^SP_[a-zA-Z0-9_-]{5,70}$/.test(r.data.requestId)) : r.data.requestId!==payload.requestId))
						throw new Error('UNKNOWN');
					if (r.kind==='error' && r.data.writes===0) return {error:r.data.code};
					if (r.kind!=='response') throw new Error('UNKNOWN');
					return r.data;
				});
			}
			return action==='confirm' && (scope==='workspace' || scope==='shunt') ? Promise.resolve().then(function(){return send(lastProbe);}) : probe().then(send);
		}

		function saveFailover(payload, callOpts) {
			callOpts = isObj(callOpts) ? callOpts : {};
			if (!isObj(payload)) {
				return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'payload', 'repair', 0, null, null));
			}
			var reqId;
			var rawReqId = (payload.requestId !== undefined && payload.requestId !== null) ? payload.requestId : callOpts.requestId;
			if (rawReqId !== undefined && rawReqId !== null) {
				if (!isId(rawReqId)) {
					return Promise.resolve(makeClientErrorResult('INVALID_REQUEST', 'requestId', 'repair', 0, null, null));
				}
				reqId = rawReqId;
			} else {
				reqId = makeRequestId('FO');
			}
			if (payload.schema !== 1 && payload.schema !== 2) {
				return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'schema', 'repair', 0, reqId, null));
			}
			var backupUid = null;
			if (payload.backupUid !== undefined && payload.backupUid !== null) {
				if (!isId(payload.backupUid)) {
					return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'backupUid', 'repair', 0, reqId, null));
				}
				backupUid = payload.backupUid;
			}
			if (!isObj(payload.fields)) {
				return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'fields', 'repair', 0, reqId, null));
			}
			var fKeys = Object.keys(payload.fields);
			if (fKeys.length < 1 || fKeys.length > 18) {
				return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'fields', 'repair', 0, reqId, null));
			}
			var cleanFields = {};
			for (var i = 0; i < fKeys.length; i++) {
				var fk = fKeys[i];
				if (!own(FAILOVER_ALLOWED_KEYS, fk)) {
					return Promise.resolve(makeClientErrorResult('SCOPE_DENIED', 'fields.' + fk, 'repair', 0, reqId, null));
				}
				if (payload.schema === 2 && (fk === 'ss_failover_s4_3' || fk === 'ss_failover_node_identity')) {
					return Promise.resolve(makeClientErrorResult('SCOPE_DENIED', 'fields.' + fk, 'repair', 0, reqId, null));
				}
				if (payload.schema === 1 && (fk === 'fss_node_failover_backup' || fk === 'fss_node_failover_identity')) {
					return Promise.resolve(makeClientErrorResult('SCOPE_DENIED', 'fields.' + fk, 'repair', 0, reqId, null));
				}
				if (typeof payload.fields[fk] !== 'string') {
					return Promise.resolve(makeClientErrorResult('INVALID_INPUT', 'fields.' + fk, 'repair', 0, reqId, null));
				}
				cleanFields[fk] = payload.fields[fk];
			}
			var schema = payload.schema;
			return probe().then(function(p) {
				if (closed) {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
				}
				if (!p || !p.ok) {
					return makeClientErrorResult((p && p.code) || 'TRANSPORT_UNAVAILABLE', (p && p.path) || 'probe', 'repair', 0, reqId, null);
				}
				if (p.legacyLockBusy === true) {
					return makeClientErrorResult('BUSY', 'legacy_lock', 'query', 0, reqId, 'legacy_lock');
				}
				if (!hasCaps(liveCaps, CAP_KEYS) || !sessionToken) {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
				}
				var env = {
					v: 1,
					method: FAILOVER_SAVE_METHOD,
					kind: 'request',
					data: {
						requestId: reqId,
						schema: schema,
						backupUid: backupUid,
						fields: cleanFields
					}
				};
				return sendWsRpcSerialized(FAILOVER_SAVE_METHOD, env).then(function(reply) {
					if (!isObj(reply) || reply.v !== 1 || reply.method !== FAILOVER_SAVE_METHOD) {
						return makeClientErrorResult('INVALID_RESPONSE', 'response', 'query', null, reqId, null);
					}
					if (reply.kind === 'error') {
						var fault = faultToResult(reply, reqId);
						if (!isObj(reply.data) || !own(reply.data,'writes') ||
							(reply.data.requestId != null && reply.data.requestId !== reqId)) {
							return makeClientErrorResult('INVALID_RESPONSE', 'response', 'query', null, reqId, null);
						}
						fault.requestId = reqId;
						return fault;
					}
					if (reply.kind !== 'response' || !isObj(reply.data) || reply.data.requestId !== reqId ||
						reply.data.schema !== schema || reply.data.backupUid !== backupUid ||
						reply.data.readbackVerified !== true || !Array.isArray(reply.data.appliedKeys) ||
						reply.data.writes !== fKeys.length ||
						JSON.stringify(reply.data.appliedKeys.slice().sort()) !== JSON.stringify(fKeys.slice().sort())) {
						return makeClientErrorResult('INVALID_RESPONSE', 'response', 'query', null, reqId, null);
					}
					return mergeOkResponseData(reply.data);
				}, function() {
					return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'query', null, reqId, null);
				});
			}, function() {
				return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, reqId, null);
			});
		}

		function queryViaHttp(requestId) {
			if (!isId(requestId)) {
				return Promise.resolve(faultEnvelope(QUERY_METHOD, 'INVALID_REQUEST', 'requestId', 'repair', 0, null, null, null));
			}
			stats.httpQueries += 1;
			return postBridgeApi(['query', requestId], opts).then(function(httpRes) {
				var env = decodeApiEnvelope(httpRes);
				if (!isObj(env)) {
					return faultEnvelope(QUERY_METHOD, 'INVALID_RESPONSE', 'response', 'query', null, requestId, null, null);
				}
				if (Txn && typeof Txn.validateResponseEnvelope === 'function' && !Txn.validateResponseEnvelope(env, QUERY_METHOD, requestId)) {
					return faultEnvelope(QUERY_METHOD, 'INVALID_RESPONSE', 'response', 'query', null, requestId, null, null);
				}
				return env;
			}, function() {
				return faultEnvelope(QUERY_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, requestId, null, null);
			});
		}

		function runtimeEvidenceMatchesReceipt(r) {
			if (!isObj(lastRuntimeEvidence) || !isObj(r)) return false;
			return lastRuntimeEvidence.lastRequestId === r.requestId &&
				String(lastRuntimeEvidence.loadedRevision) === String(r.loadedRevision) &&
				String(lastRuntimeEvidence.runEpoch) === String(r.runEpoch) &&
				lastRuntimeEvidence.bootId === r.bootId;
		}

		function maybeRefreshStateAfterConfirm(reply) {
			if (!autoProbeRuntimeAfterConfirm) return Promise.resolve(reply);
			if (!isObj(reply) || reply.kind !== 'response' || !isObj(reply.data)) {
				return Promise.resolve(reply);
			}
			var st = reply.data.state;
			if (st !== 'loaded' && st !== 'saved_only' && st !== 'old_running') {
				return Promise.resolve(reply);
			}
			return refreshRuntimeEvidence().then(function() { return reply; }, function() { return reply; });
		}

		function maybeRefreshRuntimeAfterQuery(reply) {
			if (!autoProbeRuntimeAfterConfirm) return Promise.resolve(reply);
			if (!isObj(reply) || reply.kind !== 'response' || !isObj(reply.data)) {
				return Promise.resolve(reply);
			}
			if (reply.data.state !== 'loaded' || runtimeEvidenceMatchesReceipt(reply.data)) {
				return Promise.resolve(reply);
			}
			return refreshRuntimeEvidence().then(function() { return reply; }, function() { return reply; });
		}

		function send(rawJson, meta) {
			meta = meta || {};
			if (meta.prewrite === true) {
				return Promise.resolve(faultEnvelope(meta.method || PREVIEW_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport.prewriteIsolated', 'repair', 0, null, null, null));
			}
			var parsed = typeof rawJson === 'string' ? parseStrictJson(rawJson) : (isObj(rawJson) ? deepClone(rawJson) : null);
			var method = meta.method || (parsed && typeof parsed.method === 'string' ? parsed.method : '');
			if (method !== PREVIEW_METHOD && method !== CONFIRM_METHOD && method !== QUERY_METHOD) {
				return Promise.resolve(faultEnvelope(PREVIEW_METHOD, 'INVALID_REQUEST', 'method', 'repair', 0, null, null, null));
			}
			if (!parsed || !exactKeys(parsed, ['v', 'method', 'kind', 'data']) || parsed.v !== 1 || parsed.method !== method || parsed.kind !== 'request' || !isObj(parsed.data)) {
				return Promise.resolve(faultEnvelope(method, 'INVALID_REQUEST', 'request', method === PREVIEW_METHOD ? 'preview' : 'repair', 0, null, null, null));
			}

			// Strict client-side dns.plan scope enforcement (server independently enforces as well).
			if (method === PREVIEW_METHOD) {
				var scopeFault = checkClientScopeForPreview(parsed);
				if (scopeFault) return Promise.resolve(scopeFault);
			}

			// Fail-Closed capability checks.
			if (method === QUERY_METHOD) {
				if (!exactKeys(parsed.data, ['requestId'])) {
					return Promise.resolve(faultEnvelope(QUERY_METHOD, 'INVALID_REQUEST', 'data', 'repair', 0, null, null, null));
				}
				var qReqId = parsed.data.requestId;
				if (!isId(qReqId)) {
					return Promise.resolve(faultEnvelope(QUERY_METHOD, 'INVALID_REQUEST', 'requestId', 'repair', 0, null, null, null));
				}
				if (!hasCaps(liveCaps, QUERY_CAP_KEYS)) {
					return Promise.resolve(faultEnvelope(QUERY_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, qReqId, null, null));
				}
				// Route change.query over HTTP /_api/ whenever WS is unavailable or preferred.
				if (!hasCaps(liveCaps, CAP_KEYS) || !sessionToken || opts.preferHttpQuery === true) {
					return queryViaHttp(qReqId).then(maybeRefreshRuntimeAfterQuery);
				}
				return sendWsRpcSerialized(QUERY_METHOD, parsed).then(maybeRefreshRuntimeAfterQuery, function() {
					stats.httpFallbackQueries += 1;
					return queryViaHttp(qReqId).then(maybeRefreshRuntimeAfterQuery);
				});
			}

			// change.preview & change.confirm require all 5 proven capabilities + active memory sessionToken.
			if (!hasCaps(liveCaps, CAP_KEYS) || !sessionToken) {
				var failReqId = (method === CONFIRM_METHOD && isId(parsed.data.requestId)) ? parsed.data.requestId : null;
				return Promise.resolve(faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, failReqId, null, null));
			}

			if (method === PREVIEW_METHOD) {
				return sendWsRpcSerialized(PREVIEW_METHOD, parsed).catch(function() {
					return faultEnvelope(PREVIEW_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, null, null, null);
				});
			}

			// change.confirm: on WS disconnect, switch to query-first over HTTP /_api/ with original requestId!
			var confirmReqId = parsed.data.requestId;
			if (!isId(confirmReqId)) {
				return Promise.resolve(faultEnvelope(CONFIRM_METHOD, 'INVALID_REQUEST', 'requestId', 'repair', 0, null, null, null));
			}
			return sendWsRpcSerialized(CONFIRM_METHOD, parsed).then(function(reply) {
				return maybeRefreshStateAfterConfirm(reply);
			}, function() {
				// NEVER resend change.confirm on WS disconnect: query original requestId via HTTP /_api/!
				stats.wsDisconnectRecoveries += 1;
				stats.httpFallbackQueries += 1;
				return queryViaHttp(confirmReqId).then(function(qEnv) {
					if (isObj(qEnv) && qEnv.v === 1 && qEnv.kind === 'response' && isObj(qEnv.data) && qEnv.data.requestId === confirmReqId) {
						var adapted = {
							v: 1,
							method: CONFIRM_METHOD,
							kind: 'response',
							data: deepClone(qEnv.data)
						};
						return maybeRefreshStateAfterConfirm(adapted);
					}
					return faultEnvelope(CONFIRM_METHOD, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, confirmReqId, null, null);
				});
			});
		}

		function getCapabilities() {
			return deepClone(liveCaps);
		}

		function getLastProbe() {
			return lastProbe ? deepClone(lastProbe) : null;
		}

		function getRuntimeEvidence() {
			return lastRuntimeEvidence ? deepClone(lastRuntimeEvidence) : null;
		}

		function getStats() {
			return deepClone(stats);
		}

		function close() {
			closed = true;
			sessionToken = null;
			closeWsOnly();
		}

		function createTxnAdapter() {
			if (!Txn || typeof Txn.createTxnAdapter !== 'function') {
				throw new Error('Fss4Txn module is required for createTxnAdapter');
			}
			var tKind = (lastProbe && lastProbe.transport === 'ws' && liveCaps.opaqueHandle) ? 'ws' : 'http';
			return Txn.createTxnAdapter({
				transport: tKind,
				capabilities: liveCaps,
				send: send
			});
		}

		function createDraftSessionOpts(overrides) {
			overrides = overrides || {};
			var p = lastProbe || {};
			var tKind = (p.transport === 'ws' && liveCaps.opaqueHandle) ? 'ws' : 'http';
			var kv = isObj(overrides.kv) ? deepClone(overrides.kv) : {};
			if (p.dnsBefore === '1' || p.dnsBefore === '2') {
				kv[REAL_WRITE_FIELD] = p.dnsBefore;
			}
			var loadedKv = isObj(overrides.loadedKv) ? deepClone(overrides.loadedKv) : {};
			if (p.loadedDns === '1' || p.loadedDns === '2') {
				loadedKv[REAL_WRITE_FIELD] = p.loadedDns;
			}
			var epoch = isObj(overrides.epoch) ? deepClone(overrides.epoch)
				: (isObj(p.epoch) ? deepClone(p.epoch) : {
					bootId: '', wanEpoch: 0, runEpoch: 0, savedRevision: 0, loadedRevision: null,
					resourceDigest: 'dns-v1', capabilityDigest: 'dns.plan-v1'
				});
			var out = {
				schema: overrides.schema === 1 ? 1 : 2,
				snapshotId: overrides.snapshotId || p.snapshotId || ('R' + epoch.savedRevision),
				baseRevision: overrides.baseRevision !== undefined ? overrides.baseRevision : epoch.savedRevision,
				savedRevision: overrides.savedRevision !== undefined ? overrides.savedRevision : epoch.savedRevision,
				loadedRevision: overrides.loadedRevision !== undefined ? overrides.loadedRevision : epoch.loadedRevision,
				epoch: epoch,
				kv: kv,
				loadedKv: loadedKv,
				transport: tKind,
				capabilities: liveCaps,
				send: send,
				readLiveKv: overrides.readLiveKv || function() {
					var cur = deepClone(kv);
					if (lastProbe && (lastProbe.dnsBefore === '1' || lastProbe.dnsBefore === '2')) {
						cur[REAL_WRITE_FIELD] = lastProbe.dnsBefore;
					}
					return cur;
				},
				readRuntimeEvidence: overrides.readRuntimeEvidence || function() {
					return lastRuntimeEvidence ? deepClone(lastRuntimeEvidence) : null;
				}
			};
			if (typeof overrides.now === 'function') out.now = overrides.now;
			if (overrides.page) out.page = overrides.page;
			return out;
		}

		return {
			probe: probe,
			sampleDns: sampleDns,
			reconcileGuard: reconcileGuard,
			retarget: function(action,payload){return scopedAction('shunt',action,payload);},
			nativeAction: function(action,payload){return scopedAction('workspace',action,payload);},
			tunnelCheck: function(requestId){return scopedAction('tunnel','check',{requestId:requestId});},
			restore: function(action,payload){return scopedAction('restore',action,payload);},
			coreUpdate: function(action,payload){return scopedAction('coreUpdate',action,payload);},
			checkpoint: function(action,payload){return scopedAction('checkpoint',action,payload);},
			ruleUpdate: function(action,payload){return scopedAction('ruleUpdate',action,payload);},
			speed: function(action,payload){return scopedAction('speed',action,payload);},
			saveFailover: saveFailover,
			refreshRuntimeEvidence: refreshRuntimeEvidence,
			send: send,
			queryViaHttp: queryViaHttp,
			getCapabilities: getCapabilities,
			getLastProbe: getLastProbe,
			getRuntimeEvidence: getRuntimeEvidence,
			getStats: getStats,
			close: close,
			createTxnAdapter: createTxnAdapter,
			createDraftSessionOpts: createDraftSessionOpts
		};
	}

	function reconcileGuard(opts) {
		var t = createRouterTransport(opts || {});
		return t.reconcileGuard(opts).then(function(res) {
			t.close();
			return res;
		}, function() {
			t.close();
			return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'repair', 0, null, null);
		});
	}

	function saveFailover(payload, opts) {
		var t = createRouterTransport(opts || {});
		return t.saveFailover(payload, opts).then(function(res) {
			t.close();
			return res;
		}, function() {
			t.close();
			return makeClientErrorResult('TRANSPORT_UNAVAILABLE', 'transport', 'query', null, null, null);
		});
	}

	function queryViaHttp(requestId, opts) {
		var t = createRouterTransport(opts || {});
		return t.queryViaHttp(requestId).then(function(reply) {
			t.close();
			return reply;
		}, function() {
			t.close();
			return null;
		});
	}

	return {
		BRIDGE_METHOD: BRIDGE_METHOD,
		PROBE_METHOD: PROBE_METHOD,
		PREVIEW_METHOD: PREVIEW_METHOD,
		CONFIRM_METHOD: CONFIRM_METHOD,
		QUERY_METHOD: QUERY_METHOD,
		RECONCILE_METHOD: RECONCILE_METHOD,
		FAILOVER_SAVE_METHOD: FAILOVER_SAVE_METHOD,
		REAL_WRITE_SCOPE: REAL_WRITE_SCOPE,
		REAL_WRITE_FIELD: REAL_WRITE_FIELD,
		RPC_FRAME_BEGIN: RPC_FRAME_BEGIN,
		RPC_FRAME_END: RPC_FRAME_END,
		MAX_FRAME_BYTES: MAX_FRAME_BYTES,
		decodeBase64Utf8: decodeBase64Utf8,
		parseFramedRpcReply: parseFramedRpcReply,
		hasDuplicateJsonKey: hasDuplicateJsonKey,
		observe: observe,
		queryInstall: queryInstall,
		probeRouterTransport: probeRouterTransport,
		reconcileGuard: reconcileGuard,
		saveFailover: saveFailover,
		queryViaHttp: queryViaHttp,
		createRouterTransport: createRouterTransport
	};
}));
