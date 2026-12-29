/* Fancyss Horizon 4.0 sample attribution, pure health.evaluate and server-only health.handoff (#109).
 * Pure model only: no DOM, DBus, network, probes, timers, localStorage, or process/file writes.
 * health.evaluate request data keys (12): epoch, policy, window, candidates, nowMs, order, system,
 *   cooldownUntilMs, attempts, successStreak, warmupRemaining, eventId.
 * health.evaluate response data keys (11): eventId, decision, hits, candidate, reason, rejected,
 *   cooldownUntilMs, requestId, successStreak, attempts, warmupRemaining.
 * health.handoff request data keys (8): eventId, sampleId, epoch, grantId, candidate,
 *   verifiedPathDigest, followOwners, proofId. Context (grant, proofs, round, currentEpoch) is
 *   supplied by the server, never by client request data. Acceptance is not execution success.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory();
	} else {
		root.Fss4Health = factory();
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function() {
	'use strict';

	var EVAL_METHOD = 'health.evaluate';
	var HANDOFF_METHOD = 'health.handoff';
	var EPOCH_KEYS = ['bootId', 'wanEpoch', 'runEpoch', 'savedRevision', 'loadedRevision', 'resourceDigest', 'capabilityDigest'];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var SAMPLE_KEYS = ['sampleId', 'seq', 'batchId', 'epoch', 'source', 'uid', 'target', 'family', 'method', 'protocol', 'connectionDigest', 'chainDigest', 'sampledAt', 'monoMs', 'result', 'latencyMs', 'layer'];
	var POLICY_KEYS = ['mode', 'grantId', 'action', 'strategy', 'backup', 'consecutive', 'countWindow', 'maxFailures', 'meanWindow', 'maxMeanMs', 'testPeriodSec', 'intervalClass', 'historyLines'];
	var CANDIDATE_META_KEYS = ['uid', 'protocol', 'connectionDigest', 'chainDigest', 'sampleSource', 'locator', 'type', 'ssObfs', 'edition', 'state', 'compatible', 'capOk', 'supported', 'protocolOk', 'linkOk', 'chainOk', 'frontOk', 'ok', 'missing', 'exists', 'identityValid', 'idReused', 'expectedUid', 'shuntRequired', 'cycle', 'code', 'skipChainCheck', 'chainChecked', 'identity'];
	var CANDIDATE_ENTRY_KEYS = CANDIDATE_META_KEYS.concat(['samples', 'sample', 'meta']);
	var EVAL_DATA_KEYS = ['epoch', 'policy', 'window', 'candidates', 'nowMs', 'order', 'system', 'cooldownUntilMs', 'attempts', 'successStreak', 'warmupRemaining', 'eventId'];
	var EVAL_OUT_KEYS = ['eventId', 'decision', 'hits', 'candidate', 'reason', 'rejected', 'cooldownUntilMs', 'requestId', 'successStreak', 'attempts', 'warmupRemaining'];
	var HANDOFF_DATA_KEYS = ['eventId', 'sampleId', 'epoch', 'grantId', 'candidate', 'verifiedPathDigest', 'followOwners', 'proofId'];
	var HANDOFF_OUT_KEYS = ['eventId', 'requestId', 'planId', 'decision', 'reason'];
	var DECISIONS = ['ignore', 'warmup', 'notify', 'hold', 'verify_candidate', 'request_action'];
	var MODES = ['off', 'notify', 'auto'];
	var T_VALUES = [100, 150, 200, 250, 300, 350, 400, 450, 500, 1000];
	var W_VALUES = [10, 15, 20];
	var PERIOD_VALUES = [900, 1200, 1800, 3600];
	var HISTORY_VALUES = [1000, 2000, 3000, 4000];
	var MAX_WINDOW = 20;
	var EVENT_MAX_COUNT = 256;
	var EVENT_MAX_BYTES = 256 * 1024;
	var WARMUP_COUNT = 2;
	var STREAK_RESET = 3;
	var RESTART_MAX = 3;
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var OK_RESULTS = ['ok', 'S', 'success'];
	var FAIL_RESULTS = ['timeout', 'T', 'fail', 'F', 'failure', 'error', 'failed'];
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(o, k) { return hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function alt(a, b) { return (a === null || a === undefined) ? b : a; }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}
	function exactKeys(o, ks) {
		if (!isObj(o)) return false;
		var a = Object.keys(o).sort(), b = ks.slice().sort();
		if (a.length !== b.length) return false;
		for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
		return true;
	}
	function cleanStr(s, max) {
		if (typeof s !== 'string' || s.length > max) return false;
		for (var i = 0; i < s.length; i++) if (s.charCodeAt(i) < 32) return false;
		return true;
	}
	function nonEmptyStr(s, max) { return cleanStr(s, max) && s.length > 0; }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isPosInt(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n > 0 && n <= 9007199254740991; }
	function isId(s) { return typeof s === 'string' && ID_RE.test(s) && s !== '.' && s !== '..'; }
	function uniq(arr) {
		var out = [];
		(arr || []).forEach(function(x) { if (out.indexOf(x) === -1) out.push(x); });
		return out;
	}
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }
	function numVal(v) {
		if (typeof v === 'number') return v;
		if (typeof v === 'string' && /^-?[0-9]+$/.test(v)) return parseInt(v, 10);
		return null;
	}

	function canon(v) {
		if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
		if (isObj(v)) return '{' + Object.keys(v).sort().map(function(k) { return JSON.stringify(k) + ':' + canon(v[k]); }).join(',') + '}';
		return JSON.stringify(v);
	}
	function hex8(n) {
		var h = '', x = n >>> 0;
		for (var i = 7; i >= 0; i--) h += '0123456789abcdef'.charAt(Math.floor(x / Math.pow(2, i * 4)) % 16);
		return h;
	}
	function lane(seed, mul, s) {
		var h = seed, cps = Array.from(s, function(ch) { return ch.codePointAt(0); });
		for (var i = 0; i < cps.length; i++) h = (h * mul + cps[i]) % 4294967296;
		return h;
	}
	function hash32(s) {
		return hex8(lane(2166136261, 65599, s)) + hex8(lane(2246822519, 65521, s)) +
			hex8(lane(3266489917, 65593, s)) + hex8(lane(668265263, 65537, s));
	}
	function digest(v) { return hash32(canon(v)); }
	function safeLabel(v) { return String(alt(v, '')).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 64); }

	function utf8Len(s) {
		var n = 0;
		for (var i = 0; i < s.length; i++) {
			var c = s.charCodeAt(i);
			if (c < 128) n += 1;
			else if (c < 2048) n += 2;
			else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length && s.charCodeAt(i + 1) >= 0xDC00 && s.charCodeAt(i + 1) <= 0xDFFF) { n += 4; i++; }
			else n += 3;
		}
		return n;
	}

	function hasDuplicateJsonKey(text) {
		if (typeof text !== 'string') return true;
		var i = 0, len = text.length;
		function ws() { while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; }
		function str() {
			if (text[i] !== '"') throw new Error('str');
			i++;
			while (i < len) {
				if (text[i] === '\\') { i += 2; continue; }
				if (text[i] === '"') { i++; return; }
				i++;
			}
			throw new Error('eof');
		}
		function parseVal() {
			ws();
			if (text[i] === '{') {
				i++; ws();
				var keys = Object.create(null);
				if (text[i] === '}') { i++; return; }
				for (;;) {
					ws();
					var ks = i;
					str();
					var key = JSON.parse(text.slice(ks, i));
					if (own(keys, key)) throw new Error('dup');
					keys[key] = true;
					ws();
					if (text[i] !== ':') throw new Error(':');
					i++;
					parseVal();
					ws();
					if (text[i] === ',') { i++; continue; }
					if (text[i] === '}') { i++; break; }
					throw new Error('obj');
				}
			} else if (text[i] === '[') {
				i++; ws();
				if (text[i] === ']') { i++; return; }
				for (;;) {
					parseVal();
					ws();
					if (text[i] === ',') { i++; continue; }
					if (text[i] === ']') { i++; break; }
					throw new Error('arr');
				}
			} else if (text[i] === '"') str();
			else {
				while (i < len && !/[\s,\]\}]/.test(text[i])) i++;
			}
		}
		try { parseVal(); ws(); return i !== len; } catch (e) { return true; }
	}

	function validEpoch(e) {
		return exactKeys(e, EPOCH_KEYS) && nonEmptyStr(e.bootId, 128) && cleanStr(e.resourceDigest, 128) && cleanStr(e.capabilityDigest, 128) &&
			isUint(e.wanEpoch) && isUint(e.runEpoch) && isUint(e.savedRevision) && (e.loadedRevision === null || isUint(e.loadedRevision));
	}
	function epochSameGen(a, b) {
		return isObj(a) && isObj(b) && a.bootId === b.bootId && a.wanEpoch === b.wanEpoch && a.runEpoch === b.runEpoch;
	}
	function epochMatches(a, b) {
		if (!epochSameGen(a, b)) return false;
		if (!isUint(a.loadedRevision) || !isUint(b.loadedRevision)) return false;
		if (a.loadedRevision !== b.loadedRevision) return false;
		if (a.resourceDigest !== b.resourceDigest || a.capabilityDigest !== b.capabilityDigest) return false;
		return true;
	}
	function epochStrictMatches(a, b) {
		return epochMatches(a, b) && isUint(a.savedRevision) && isUint(b.savedRevision) && a.savedRevision === b.savedRevision;
	}
	function isSuccessResult(r) { return includes(OK_RESULTS, r); }
	function isFailureResult(r) { return includes(FAIL_RESULTS, r); }
	function isCanceledResult(r) { return r === 'canceled' || r === 'cancelled'; }

	function validSample(s) {
		return exactKeys(s, SAMPLE_KEYS) && isId(s.sampleId) && isUint(s.seq) &&
			(s.batchId === null || isId(s.batchId)) && validEpoch(s.epoch) &&
			nonEmptyStr(s.source, 64) && isId(s.uid) && nonEmptyStr(s.target, 253) &&
			(s.family === '4' || s.family === '6') && nonEmptyStr(s.method, 64) &&
			nonEmptyStr(s.protocol, 64) && nonEmptyStr(s.connectionDigest, 128) && nonEmptyStr(s.chainDigest, 128) &&
			nonEmptyStr(s.sampledAt, 64) && isUint(s.monoMs) &&
			nonEmptyStr(s.result, 32) && (s.latencyMs === null || isUint(s.latencyMs)) && nonEmptyStr(s.layer, 32);
	}
	function validWindowSample(s) {
		if (!validSample(s)) return false;
		if (isSuccessResult(s.result)) return isUint(s.latencyMs);
		return isFailureResult(s.result);
	}
	function validPolicy(p) {
		if (!exactKeys(p, POLICY_KEYS)) return false;
		if (!includes(MODES, p.mode)) return false;
		if (p.grantId !== null && !isId(p.grantId)) return false;
		if (!includes(['switch', 'restart', 'close', 'stop'], p.action)) return false;
		if (!includes(['backup', 'next', 'best_latency', 1, 2, 3], p.strategy)) return false;
		if (p.backup !== null && !isId(p.backup)) return false;
		var nums = ['consecutive', 'countWindow', 'maxFailures', 'meanWindow', 'maxMeanMs', 'testPeriodSec'];
		for (var i = 0; i < nums.length; i++) {
			var v = p[nums[i]];
			if (v !== null && !isUint(v)) return false;
		}
		return isUint(p.intervalClass) && isUint(p.historyLines);
	}
	function validCandidateEntry(c) {
		if (!isObj(c)) return false;
		if (exactKeys(c, SAMPLE_KEYS)) return validSample(c);
		if (!isId(c.uid)) return false;
		var ck = Object.keys(c);
		for (var i = 0; i < ck.length; i++) if (!includes(CANDIDATE_ENTRY_KEYS, ck[i])) return false;
		if (c.samples !== undefined) {
			if (!Array.isArray(c.samples)) return false;
			for (var j = 0; j < c.samples.length; j++) if (!validSample(c.samples[j])) return false;
		}
		if (c.sample !== undefined && c.sample !== null && !validSample(c.sample)) return false;
		if (c.meta !== undefined) {
			if (!isObj(c.meta)) return false;
			var mk = Object.keys(c.meta);
			for (var m = 0; m < mk.length; m++) if (!includes(CANDIDATE_META_KEYS, mk[m])) return false;
		}
		return true;
	}
	function checkEvaluateData(d) {
		if (!exactKeys(d, EVAL_DATA_KEYS)) return false;
		if (!validEpoch(d.epoch) || !validPolicy(d.policy)) return false;
		if (!Array.isArray(d.window) || !Array.isArray(d.candidates)) return false;
		for (var i = 0; i < d.window.length; i++) if (!validWindowSample(d.window[i])) return false;
		for (var j = 0; j < d.candidates.length; j++) if (!validCandidateEntry(d.candidates[j])) return false;
		if (!isUint(d.nowMs) || !Array.isArray(d.order) || !isId(d.system)) return false;
		for (var k = 0; k < d.order.length; k++) if (!isId(d.order[k])) return false;
		return isUint(d.cooldownUntilMs) && isUint(d.attempts) && isUint(d.successStreak) && isUint(d.warmupRemaining) && isId(d.eventId);
	}
	function checkHandoffData(d) {
		return exactKeys(d, HANDOFF_DATA_KEYS) && isId(d.eventId) && isId(d.sampleId) && validEpoch(d.epoch) &&
			isId(d.grantId) && isId(d.candidate) && nonEmptyStr(d.verifiedPathDigest, 128) &&
			Array.isArray(d.followOwners) && d.followOwners.every(function(x) { return isId(x); }) && isId(d.proofId);
	}
	function checkRequestEnvelope(env, method) {
		return exactKeys(env, ENVELOPE_KEYS) && env.v === 1 && env.method === method && env.kind === 'request';
	}
	function validFault(f) {
		return exactKeys(f, FAULT_KEYS) && typeof f.code === 'string' && /^[A-Z0-9_]{1,64}$/.test(f.code) &&
			typeof f.path === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(f.path) &&
			typeof f.retry === 'string' && f.retry.length > 0 && f.retry.length <= 32 &&
			f.writes === 0 && f.requestId === null;
	}
	function validateFaultData(f) { return validFault(f); }
	function validateDecisionOut(o) {
		if (!exactKeys(o, EVAL_OUT_KEYS)) return false;
		if (!includes(DECISIONS, o.decision) || typeof o.eventId !== 'string' || !Array.isArray(o.hits)) return false;
		if (!o.hits.every(function(h) { return typeof h === 'string'; })) return false;
		if (o.candidate !== null && typeof o.candidate !== 'string') return false;
		if (!Array.isArray(o.rejected)) return false;
		if (!isUint(o.cooldownUntilMs) || !(o.requestId === null || isId(o.requestId))) return false;
		return isUint(o.successStreak) && isUint(o.attempts) && isUint(o.warmupRemaining);
	}
	function validateHandoffOut(o) {
		return exactKeys(o, HANDOFF_OUT_KEYS) && isId(o.eventId) && isId(o.requestId) && isId(o.planId) &&
			o.decision === 'submitted' && typeof o.reason === 'string';
	}
	function validateResponse(env) {
		if (!exactKeys(env, ENVELOPE_KEYS) || env.v !== 1 || (env.kind !== 'response' && env.kind !== 'error')) return false;
		if (env.method === EVAL_METHOD) return env.kind === 'response' ? validateDecisionOut(env.data) : validFault(env.data);
		if (env.method === HANDOFF_METHOD) return env.kind === 'response' ? validateHandoffOut(env.data) : validFault(env.data);
		return false;
	}
	function faultEnvelope(method, code, path, retry, exp, obs) {
		var p = String(alt(path, 'request')).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128) || 'request';
		return {
			v: 1, method: method || EVAL_METHOD, kind: 'error',
			data: {
				code: code || 'INVALID_REQUEST', path: p, retry: retry || 'preview', writes: 0, requestId: null,
				expected: redactFaultPrim(exp, p),
				observed: redactFaultPrim(obs, p)
			}
		};
	}

	function isSensitiveKey(k) {
		if (typeof k !== 'string' || !k) return false;
		return /password|passwd|passphrase|secret|token|uuid|api_?key|private_?key|privkey|preshared|pre_?shared_?key|fm_?pass|masque_pass|finalmask|sub_?url/i.test(k);
	}
	function isSensitiveString(s) {
		if (typeof s !== 'string' || s.length === 0) return false;
		if (/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(s)) return true;
		if (/(password|passwd|passphrase|secret|secretKey|token|uuid|api_?key|private_?key|privkey|preshared|preSharedKey|fm_?pass|masque_pass|finalmask|sub_?url)\s*[:=]\s*[^\s,;&]+/i.test(s)) return true;
		if (/(Bearer\s+[A-Za-z0-9._~+/=-]{4,}|Basic\s+[A-Za-z0-9+/=]{6,})/.test(s)) return true;
		if (s.indexOf('://') !== -1) return true;
		return false;
	}
	function redactValue(v, keyHint) {
		if (isSensitiveKey(keyHint)) return v === null || v === undefined ? null : ('sha:' + digest(v).slice(0, 16));
		if (typeof v === 'string') return isSensitiveString(v) ? ('sha:' + digest(v).slice(0, 16)) : v;
		if (Array.isArray(v)) return v.map(function(x) { return redactValue(x, null); });
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = redactValue(v[k], k); });
			return out;
		}
		return v === undefined ? null : v;
	}
	function redactFaultPrim(v, keyHint) {
		var r = redactValue(v === undefined ? null : v, keyHint || null);
		if (r === null || typeof r === 'number' || typeof r === 'boolean') return r;
		if (typeof r === 'string') return r.length > 64 ? r.slice(0, 64) : r;
		return 'sha:' + digest(r).slice(0, 16);
	}
	function modelFault(code, path, retry, exp, obs) {
		return {fault: {code: code, path: path, retry: retry || 'later',
			expected: redactFaultPrim(exp === undefined ? null : exp, path),
			observed: redactFaultPrim(obs === undefined ? null : obs, path)}};
	}

	function faultToEnvelope(method, f) {
		return faultEnvelope(method, f.code, f.path, f.retry, f.expected, f.observed);
	}

	function makeEpoch(overrides) {
		var e = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
		return Object.assign(e, overrides || {});
	}
	function makePolicy(overrides) {
		var p = {mode: 'auto', grantId: 'G1', action: 'switch', strategy: 'backup', backup: 'A:u8', consecutive: 3,
			countWindow: null, maxFailures: null, meanWindow: null, maxMeanMs: null, testPeriodSec: null, intervalClass: 2, historyLines: 2000};
		return Object.assign(p, overrides || {});
	}
	function makeSample(overrides) {
		var s = {sampleId: 's1', seq: 1, batchId: null, epoch: makeEpoch(), source: 'system', uid: 'A:u2', target: 'probe1', family: '4',
			method: 'http204', protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', sampledAt: '2026-12-22T07:00:01Z',
			monoMs: 1000, result: 'ok', latencyMs: 10, layer: 'transport'};
		var o = overrides || {};
		Object.keys(o).forEach(function(k) { s[k] = k === 'epoch' ? Object.assign(makeEpoch(), o.epoch || {}) : deepClone(o[k]); });
		if (o.monoMs !== undefined && o.sampledAt === undefined && typeof s.monoMs === 'number' && isFinite(s.monoMs)) s.sampledAt = new Date(Date.parse('2026-12-22T07:00:00Z') + s.monoMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
		return s;
	}
	function makeEvaluateData(overrides) {
		var d = {
			epoch: makeEpoch(), policy: makePolicy(),
			window: [
				makeSample({sampleId: 's3', seq: 3, monoMs: 25000, sampledAt: '2026-12-22T07:00:25Z', result: 'timeout', latencyMs: null}),
				makeSample({sampleId: 's4', seq: 4, monoMs: 30000, sampledAt: '2026-12-22T07:00:30Z', result: 'timeout', latencyMs: null}),
				makeSample({sampleId: 's5', seq: 5, monoMs: 35000, sampledAt: '2026-12-22T07:00:35Z', result: 'timeout', latencyMs: null})
			],
			candidates: [makeSample({sampleId: 's2', seq: 2, batchId: 'batch1', source: 'webtest', uid: 'A:u8', protocol: 'vmess',
				connectionDigest: 'c8', chainDigest: 'path8', monoMs: 20000, sampledAt: '2026-12-22T07:00:20Z', result: 'ok', latencyMs: 0, layer: 'none'})],
			nowMs: 36000, order: ['A:u2', 'A:u8', 'A:u41'], system: 'A:u2',
			cooldownUntilMs: 0, attempts: 0, successStreak: 0, warmupRemaining: 0, eventId: 'E17'
		};
		Object.keys(overrides || {}).forEach(function(k) { d[k] = deepClone(overrides[k]); });
		return d;
	}
	function makeHandoffData(overrides) {
		var d = {eventId: 'E17', sampleId: 's5', epoch: makeEpoch(), grantId: 'G1', candidate: 'A:u8', verifiedPathDigest: 'path8',
			followOwners: ['rtc.4'], proofId: 'verify8'};
		Object.keys(overrides || {}).forEach(function(k) { d[k] = deepClone(overrides[k]); });
		return d;
	}
	function makeRequest(method, data) { return {v: 1, method: method, kind: 'request', data: deepClone(data)}; }
	function makeEvaluateRequest(overrides) { return makeRequest(EVAL_METHOD, makeEvaluateData(overrides)); }
	function makeHandoffRequest(overrides) { return makeRequest(HANDOFF_METHOD, makeHandoffData(overrides)); }

	function normalizeStrategy(s) {
		if (s === 1 || s === '1' || s === 'backup') return 'backup';
		if (s === 2 || s === '2' || s === 'next') return 'next';
		if (s === 3 || s === '3' || s === 'best_latency' || s === 'latency' || s === 'min_latency') return 'best_latency';
		return 'backup';
	}
	function normalizeAction(a) {
		if (a === 0 || a === '0' || a === 'close' || a === 'stop') return 'close';
		if (a === 1 || a === '1' || a === 'restart') return 'restart';
		if (a === 2 || a === '2' || a === 'switch') return 'switch';
		return a;
	}
	function backgroundSamplingEnabled(mode) { return mode !== 'off'; }
	function intervalRange(cls) {
		var n = numVal(cls);
		if (n === 1) return {minSec: 2, maxSec: 3};
		if (n === 2) return {minSec: 4, maxSec: 7};
		if (n === 3) return {minSec: 8, maxSec: 15};
		if (n === 4) return {minSec: 16, maxSec: 31};
		if (n === 5) return {minSec: 32, maxSec: 63};
		return null;
	}

	function thresholdParams(p) {
		var n = p.consecutive, w = p.countWindow, k = p.maxFailures, mw = p.meanWindow, t = p.maxMeanMs;
		var nOk = isUint(n) && n >= 2 && n <= 5;
		var wOk = isUint(w) && includes(W_VALUES, w) && isUint(k) && k >= 2 && k <= 8;
		var mOk = isUint(mw) && includes(W_VALUES, mw) && isUint(t) && includes(T_VALUES, t);
		return {n: nOk ? n : null, w: wOk ? w : null, k: wOk ? k : null, mw: mOk ? mw : null, t: mOk ? t : null};
	}

	function policyError(p) {
		if (!isObj(p)) return 'policy';
		if (p.consecutive !== null && (!isUint(p.consecutive) || p.consecutive < 2 || p.consecutive > 5)) return 'policy.consecutive';
		if (p.countWindow !== null && (!isUint(p.countWindow) || !includes(W_VALUES, p.countWindow))) return 'policy.countWindow';
		if (p.maxFailures !== null && (!isUint(p.maxFailures) || p.maxFailures < 2 || p.maxFailures > 8)) return 'policy.maxFailures';
		if (p.countWindow !== null && p.maxFailures === null) return 'policy.maxFailures';
		if (p.maxFailures !== null && p.countWindow === null) return 'policy.countWindow';
		if (p.meanWindow !== null && (!isUint(p.meanWindow) || !includes(W_VALUES, p.meanWindow))) return 'policy.meanWindow';
		if (p.maxMeanMs !== null && (!isUint(p.maxMeanMs) || !includes(T_VALUES, p.maxMeanMs))) return 'policy.maxMeanMs';
		if (p.meanWindow !== null && p.maxMeanMs === null) return 'policy.maxMeanMs';
		if (p.maxMeanMs !== null && p.meanWindow === null) return 'policy.meanWindow';
		if (p.testPeriodSec !== null && (!isUint(p.testPeriodSec) || !includes(PERIOD_VALUES, p.testPeriodSec))) return 'policy.testPeriodSec';
		if (!isUint(p.intervalClass) || p.intervalClass < 1 || p.intervalClass > 5) return 'policy.intervalClass';
		if (!includes(HISTORY_VALUES, p.historyLines)) return 'policy.historyLines';
		if (p.mode === 'auto' && p.consecutive === null && p.countWindow === null && p.meanWindow === null) return 'policy';
		return null;
	}
	function policyThresholdsValid(p) {
		if (!isObj(p) || policyError(p) !== null) return false;
		return p.consecutive !== null || p.countWindow !== null || p.meanWindow !== null;
	}

	function hasAnyThreshold(p) {
		var t = thresholdParams(p);
		return t.n !== null || t.w !== null || t.mw !== null;
	}

	function evaluateThresholds(windowSamples, policy) {
		var win = (Array.isArray(windowSamples) ? windowSamples : []).filter(function(s) {
			if (!isObj(s)) return false;
			if (isSuccessResult(s.result)) return isUint(s.latencyMs);
			return isFailureResult(s.result) && (s.layer === undefined || s.layer === null || s.layer === 'transport');
		});
		var t = thresholdParams(policy || {}), hits = [];
		var cHit = false, kHit = false, mHit = false, meanVal = null;
		if (t.n !== null && win.length >= t.n) {
			var lastN = win.slice(-t.n);
			cHit = lastN.every(function(s) { return isFailureResult(s.result); });
		}
		if (t.w !== null && win.length >= t.w) {
			var lastW = win.slice(-t.w);
			var fails = lastW.filter(function(s) { return isFailureResult(s.result); }).length;
			kHit = fails > t.k;
		}
		if (t.mw !== null && win.length >= t.mw) {
			var lastM = win.slice(-t.mw).filter(function(s) { return isSuccessResult(s.result) && isUint(s.latencyMs); });
			var cnt = lastM.length;
			if (cnt > 0) {
				var sum = lastM.reduce(function(a, s) { return a + s.latencyMs; }, 0);
				meanVal = Math.floor((2 * sum + cnt) / (2 * cnt));
				mHit = meanVal > t.t;
			}
		}
		if (cHit) hits.push('consecutive');
		if (kHit) hits.push('countWindow');
		if (mHit) hits.push('meanWindow');
		return {hits: hits, consecutive: cHit, countWindow: kHit, meanWindow: mHit, meanMs: meanVal};
	}

	function policyPeriodSec(policy, explicitPeriodSec) {
		if (typeof explicitPeriodSec === 'number' && explicitPeriodSec > 0) return explicitPeriodSec;
		var tp = policy && policy.testPeriodSec;
		if (typeof tp === 'number' && includes(PERIOD_VALUES, tp)) return tp;
		return 900;
	}
	function sampleTimeCheck(s, nowMs, periodSec) {
		if (!isObj(s) || !isUint(s.monoMs) || !nonEmptyStr(s.sampledAt, 64)) return {ok: false, reason: 'NO_TIME', ageMs: null};
		var age = nowMs - s.monoMs;
		var periodMs = periodSec * 1000;
		if (age < 0) return {ok: false, reason: 'FUTURE_SAMPLE', ageMs: age};
		if (age >= periodMs) return {ok: false, reason: 'STALE_SAMPLE', ageMs: age};
		return {ok: true, reason: 'OK', ageMs: age};
	}
	function sampleAgeEligible(ageSec, periodSec) {
		return typeof ageSec === 'number' && isFinite(ageSec) && ageSec >= 0 && ageSec < periodSec;
	}
	function sampleIdentityMatch(s, ref, opts) {
		if (!isObj(s) || !isObj(ref)) return false;
		var o = opts || {};
		if (!o.ignoreUid && s.uid !== ref.uid) return false;
		if (ref.target !== undefined && ref.target !== null && s.target !== ref.target) return false;
		if (ref.method !== undefined && ref.method !== null && s.method !== ref.method) return false;
		if (ref.family !== undefined && ref.family !== null && String(s.family) !== String(ref.family)) return false;
		if (ref.protocol !== undefined && ref.protocol !== null && s.protocol !== ref.protocol) return false;
		if (ref.connectionDigest !== undefined && ref.connectionDigest !== null && s.connectionDigest !== ref.connectionDigest) return false;
		if (ref.chainDigest !== undefined && ref.chainDigest !== null && s.chainDigest !== ref.chainDigest) return false;
		if (ref.epoch && s.epoch) {
			if (s.epoch.wanEpoch !== ref.epoch.wanEpoch) return false;
			if (!o.ignoreBootRun && (s.epoch.bootId !== ref.epoch.bootId || s.epoch.runEpoch !== ref.epoch.runEpoch)) return false;
		}
		return true;
	}

	function clsOut(cls, category, wr, enter, sw, retry, reason) {
		return {class: cls, category: category || null, windowResult: wr, enterWindow: !!enter,
			switchable: !!sw, retry: retry || 'none', reason: reason || cls};
	}
	function classifySample(sample, prior) {
		var s = isObj(sample) ? sample : {}, p = prior || {};
		var src = typeof s.source === 'string' ? s.source : '';
		var fam = s.family !== undefined && s.family !== null ? String(s.family) : '';
		var layer = typeof s.layer === 'string' ? s.layer : '';
		var category = p.category || s.probeKind || s.category || null;
		if (!isObj(sample)) return clsOut('unattributable', null, null, false, false, 'later', 'SAMPLE_INVALID');

		if (p.canceled === true || p.cancelled === true || s.canceled === true || s.batchCanceled === true || p.batchCanceled === true || isCanceledResult(s.result)) {
			return clsOut('canceled', category, null, false, false, 'none', 'CANCELED');
		}
		if (p.fromLog === true || p.httpLog !== undefined || p.logText !== undefined || p.logStatus !== undefined || p.logLine !== undefined || p.logBody !== undefined || p.fromBackupFile === true ||
			includes(['log', 'http_log', 'webtest_backup', 'webtest_bakcup', 'webtest_bakcup.txt', 'history_log'], src)) {
			return clsOut('unattributable', category, null, false, false, 'none', 'UNTRUSTED_LOG');
		}
		if (p.processReady === false || p.processAlive === false || p.runnerReady === false || p.frameworkOk === false ||
			includes(['no_listener', 'no_process', 'not_started', 'not_ready', 'framework_failed', 'no_runner'], p.runner) ||
			layer === 'runner' || layer === 'framework') {
			return clsOut('runner_error', category, null, false, false, 'runner', 'RUNNER_NOT_READY');
		}
		if (p.pidOk === false || p.pidOwned === false || p.pidMatch === false || p.pidOwnerOk === false || p.runner === 'wrong_owner' || p.wrongOwner === true) {
			return clsOut('runner_error', category, null, false, false, 'runner', 'PID_OWNER_MISMATCH');
		}
		if (p.listenerReady === false || p.listenerMatch === false || p.listenerOk === false) {
			return clsOut('runner_error', category, null, false, false, 'runner', 'LISTENER_NOT_READY');
		}
		if (p.methodOk === false || p.methodSupported === false) {
			return clsOut('runner_error', category, null, false, false, 'runner', 'METHOD_UNAVAILABLE');
		}
		if (category === 'ipv6' || src === 'ipv6' || fam === '6') return clsOut('ipv6', 'ipv6', null, false, false, 'none', 'IPV6_INDEPENDENT');
		if (category === 'domestic' || src === 'domestic') return clsOut('domestic', 'domestic', null, false, false, 'none', 'DOMESTIC_INDEPENDENT');
		if (category === 'netflix' || category === 'business' || src === 'business' || src === 'netflix') {
			return clsOut('business', category || 'business', null, false, false, 'none', 'BUSINESS_INDEPENDENT');
		}
		if (category === 'dialer' || category === 'front' || src === 'dialer' || src === 'front' || p.frontFailed === true || p.frontOnlyFailed === true || layer === 'front' || p.layer === 'front') {
			return clsOut('front_failed', 'dialer', null, false, false, 'none', 'FRONT_INDEPENDENT');
		}
		if (src !== 'system') {
			if (src === 'webtest' || category === 'webtest') return clsOut('webtest', 'webtest', null, false, false, 'none', 'WEBTEST_POOL');
			return clsOut('unattributable', category, null, false, false, 'none', 'NON_SYSTEM_SOURCE');
		}

		if (p.targetMatch === false || p.targetAttributable === false || p.targetKnown === false || p.targetMismatch === true || p.hasProvenance === false) {
			return clsOut('unattributable', category, null, false, false, 'none', 'TARGET_UNATTRIBUTABLE');
		}
		if (p.sourceAnomaly === true) {
			return clsOut('source_anomaly', category, null, false, false, 'later', 'SOURCE_ANOMALY');
		}

		var expEpoch = p.epoch || p.currentEpoch || null;
		if (expEpoch && isObj(s.epoch)) {
			if (!epochMatches(s.epoch, expEpoch)) {
				return clsOut('stale_epoch', category, null, false, false, 'later', 'EPOCH_MISMATCH');
			}
		}
		var sysUid = alt(p.systemUid, null);
		if (sysUid !== null && s.uid !== sysUid) return clsOut('not_system', category, null, false, false, 'none', 'SYSTEM_UID_MISMATCH');
		if (p.expectedConnectionDigest && s.connectionDigest !== p.expectedConnectionDigest) {
			return clsOut('path_changed', category, null, false, false, 'none', 'CONNECTION_CHANGED');
		}
		if (p.expectedChainDigest && s.chainDigest !== p.expectedChainDigest) {
			return clsOut('path_changed', category, null, false, false, 'none', 'CHAIN_CHANGED');
		}
		if (p.target && s.target !== p.target) return clsOut('target_changed', category, null, false, false, 'none', 'TARGET_CHANGED');
		if (p.method && s.method !== p.method) return clsOut('method_changed', category, null, false, false, 'none', 'METHOD_CHANGED');

		if (isSuccessResult(s.result)) {
			if (!isUint(s.latencyMs)) return clsOut('unattributable', category, null, false, false, 'later', 'SAMPLE_INVALID');
			return clsOut('ok', category, 'S', true, true, 'none', 'OK');
		}
		if (s.result === 'timeout' || s.result === 'T') {
			if (layer === 'transport') return clsOut('timeout', category, 'F', true, true, 'none', 'TIMEOUT');
			return clsOut('unattributable', category, null, false, false, 'none', 'LAYER_UNATTRIBUTABLE');
		}
		if (isFailureResult(s.result)) {
			if (layer === 'transport') return clsOut('transport_fail', category, 'F', true, true, 'none', 'ATTRIBUTABLE_FAIL');
			return clsOut('unattributable', category, null, false, false, 'none', 'LAYER_UNATTRIBUTABLE');
		}
		return clsOut('unattributable', category, null, false, false, 'none', 'RESULT_UNCLASSIFIED');
	}

	function capForType(t, obfs0, ed, au) {
		var tn = numVal(t);
		var obfs = String(alt(obfs0, ''));
		var full = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10], lite = [0, 1, 3, 4, 5, 8, 10];
		var inPkg = ed === 'lite' ? includes(lite, tn) : includes(full, tn);
		var ssOk = obfs === '' || obfs === '0' || obfs === 'http';
		if (!inPkg || tn === null) return {save: false, run: false, shunt: false, front: false};
		return {
			save: true, run: true,
			shunt: (tn === 0 && ssOk) || includes([3, 4, 5, 8, 10], tn),
			front: (tn === 0 && ssOk) || includes([3, 4, 5, 8], tn)
		};
	}
	function parseDialer(raw) {
		var d = String(alt(raw, '')).replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, '');
		var dl = d.toLowerCase();
		if (dl === '' || dl === 'none' || dl === '0' || dl === 'inherit' || dl === 'direct') return {stop: true, loc: null, invalid: false};
		if (/^[0-9]{1,9}$/.test(d)) {
			var n = parseInt(d, 10);
			return n > 0 ? {stop: false, loc: n, invalid: false} : {stop: false, loc: null, invalid: true};
		}
		return {stop: false, loc: null, invalid: true};
	}
	function expandNodeChain(view, landingLoc, anytlsUdp, edition) {
		var v = isObj(view) ? view : {};
		var nodes = Array.isArray(v.nodes) ? v.nodes : [];
		var extras = isObj(v.extras) ? v.extras : {};
		var ed = edition || v.edition || 'full';
		var byLoc = {};
		nodes.forEach(function(n) { byLoc[String(n.locator)] = n; });
		function keyOf(loc) {
			var n = byLoc[String(loc)];
			return n && isId(n.uid) ? n.uid : ('loc:' + String(loc));
		}
		var seq = [], cur = numVal(landingLoc), cycle = [], code = null, expIdent = null;
		while (cur !== null) {
			var ix = seq.indexOf(cur);
			if (ix !== -1) { code = 'CHAIN_CYCLE'; cycle = seq.slice(ix).concat([cur]).map(keyOf); break; }
			var cn = byLoc[String(cur)];
			if (!cn || cn.state === 'invalid') { code = 'FRONT_DANGLING'; seq.push(cur); break; }
			if (seq.length > 0) {
				if (expIdent !== null && expIdent !== '') {
					var idOk = (cn.identity !== undefined && cn.identity !== null && cn.identity !== '' && String(cn.identity) === expIdent) ||
						(cn.uid !== undefined && cn.uid !== null && String(cn.uid) === expIdent);
					if (!idOk) { code = 'IDENTITY_MISMATCH'; seq.push(cur); break; }
				}
				if (cn.state !== undefined && cn.state !== null && cn.state !== 'ready') {
					code = 'FRONT_UNREADY'; seq.push(cur); break;
				}
				if (cn.type !== undefined && cn.type !== null) {
					var exF = extras[String(cur)] || {};
					var custF = String(alt(exF.customL3Proto, cn.customL3Proto) || '').toLowerCase();
					if (custF === 'wireguard' || custF === 'masque' || !capForType(cn.type, exF.ssObfs, ed, anytlsUdp).front) {
						code = 'FRONT_INCOMPATIBLE'; seq.push(cur); break;
					}
				}
			}
			seq.push(cur);
			if (seq.length > 8) { code = 'CHAIN_DEPTH'; seq = seq.slice(0, 8); break; }
			var exC = extras[String(cur)] || {};
			var dp = parseDialer(exC.dialerRaw);
			if (dp.invalid) { code = 'INVALID_FRONT_TARGET'; break; }
			if (dp.stop) { cur = null; expIdent = null; }
			else {
				cur = dp.loc;
				expIdent = (exC.dialerIdent !== undefined && exC.dialerIdent !== null && exC.dialerIdent !== '') ? String(exC.dialerIdent) : null;
			}
		}
		var rev = seq.slice().reverse();
		return {code: code, path: rev.map(keyOf).slice(0, 8), nodes: rev.map(keyOf).slice(0, 8), cycle: cycle.slice(0, 8)};
	}

	function candidateNodeCheck(uid, meta, view, opts) {
		var m = isObj(meta) ? meta : {}, o = opts || {};
		if (m.missing === true || m.exists === false || m.state === 'missing' || m.state === 'deleted') return {ok: false, reason: 'MISSING'};
		var node = null, byLocNode = null;
		if (isObj(view) && Array.isArray(view.nodes)) {
			for (var i = 0; i < view.nodes.length; i++) {
				var n = view.nodes[i];
				if (n && n.uid === uid) node = n;
				if (m.locator !== undefined && m.locator !== null && n && n.locator === m.locator) byLocNode = n;
			}
			if (!node) {
				if (byLocNode) return {ok: false, reason: 'IDENTITY_MISMATCH'};
				return {ok: false, reason: 'MISSING'};
			}
		}
		if (node && m.locator !== undefined && m.locator !== null && node.locator !== m.locator) return {ok: false, reason: 'IDENTITY_MISMATCH'};
		if (m.uid !== undefined && m.uid !== null && m.uid !== uid) return {ok: false, reason: 'IDENTITY_MISMATCH'};
		if (m.identityValid === false || m.idReused === true) return {ok: false, reason: 'IDENTITY_MISMATCH'};
		if (m.expectedUid && node && node.uid !== m.expectedUid) return {ok: false, reason: 'IDENTITY_MISMATCH'};
		if (m.compatible === false || m.capOk === false || m.supported === false || m.protocolOk === false) return {ok: false, reason: 'INCOMPATIBLE'};
		if (node) {
			var edition = (view && view.edition) || m.edition || 'full';
			var anytlsUdp = (view && view.anytlsUdp) || '0';
			var extras = (view && view.extras) || {};
			var exN = extras[String(node.locator)] || {};
			var candType = node.type !== undefined ? node.type : m.type;
			var cap = capForType(candType, alt(m.ssObfs, exN.ssObfs), edition, anytlsUdp);
			var kv = (view && isObj(view.kv)) ? view.kv : {};
			var kvMode = view && view.kvFlags ? view.kvFlags.mode : kv.ss_basic_mode;
			var needShunt = o.shunt === true || m.shuntRequired === true || String(alt(kvMode, '')) === '7';
			if (node.type !== undefined || m.type !== undefined) {
				if (needShunt && !cap.shunt) return {ok: false, reason: 'INCOMPATIBLE'};
				if (!needShunt && !cap.run) return {ok: false, reason: 'INCOMPATIBLE'};
			}
			var ipv6Active = String(alt(kv.ss_basic_proxy_ipv6, '')) === '1' || (view && view.entry6 === true);
			var g6Out = String(alt(kv.ss_basic_proxy_ipv6_outbound, 'follow') || 'follow').toLowerCase();
			if (ipv6Active && g6Out === 'follow') {
				var custCand = String(alt(exN.customL3Proto, node.customL3Proto) || '').toLowerCase();
				var isL3Cand = numVal(candType) === 10 || custCand === 'wireguard' || custCand === 'masque';
				if (isL3Cand) {
					var v6ReadyCand = typeof exN.l3V6Ready === 'boolean' ? exN.l3V6Ready
						: (typeof node.l3V6Ready === 'boolean' ? node.l3V6Ready
							: (isObj(node.l3Meta) && typeof node.l3Meta.v6Ready === 'boolean' ? node.l3Meta.v6Ready : true));
					if (v6ReadyCand === false) return {ok: false, reason: 'INCOMPATIBLE'};
				}
			}
			if (node.state === 'invalid' || (node.state !== undefined && node.state !== null && node.state !== 'ready')) {
				return {ok: false, reason: 'LINK_INVALID'};
			}
		}
		if (m.cycle === true || (Array.isArray(m.cycle) && m.cycle.length > 0) || m.code === 'CHAIN_CYCLE') return {ok: false, reason: 'CHAIN_CYCLE'};
		if (m.linkOk === false || m.chainOk === false || m.ok === false || m.frontOk === false) return {ok: false, reason: 'LINK_INVALID'};
		if (typeof m.code === 'string' && m.code.length > 0) return {ok: false, reason: 'LINK_INVALID'};

		if (node && !(m.skipChainCheck === true) && !(m.chainChecked === true)) {
			var ed2 = (view && view.edition) || m.edition || 'full';
			var au2 = (view && view.anytlsUdp) || '0';
			var ch = expandNodeChain(view, node.locator, au2, ed2);
			if (ch.code !== null || ch.cycle.length > 0) {
				if (ch.code === 'CHAIN_CYCLE' || ch.cycle.length > 0) return {ok: false, reason: 'CHAIN_CYCLE'};
				if (ch.code === 'IDENTITY_MISMATCH') return {ok: false, reason: 'IDENTITY_MISMATCH'};
				if (ch.code === 'FRONT_INCOMPATIBLE') return {ok: false, reason: 'INCOMPATIBLE'};
				return {ok: false, reason: 'LINK_INVALID'};
			}
		}
		return {ok: true, reason: 'OK'};
	}

	function normalizeMetaMap(candidates, extraMeta) {
		var byUid = {}, samplesByUid = {};
		function ensureMeta(u) { if (!byUid[u]) byUid[u] = {}; return byUid[u]; }
		function pushSample(s) {
			if (!isObj(s) || typeof s.uid !== 'string') return;
			if (!samplesByUid[s.uid]) samplesByUid[s.uid] = [];
			samplesByUid[s.uid].push(s);
		}
		(candidates || []).forEach(function(c) {
			if (!isObj(c) || typeof c.uid !== 'string') return;
			if (exactKeys(c, SAMPLE_KEYS) || (c.samples === undefined && c.sample === undefined && typeof c.result === 'string' && c.monoMs !== undefined && c.method !== undefined)) {
				pushSample(c);
			} else {
				var m = ensureMeta(c.uid);
				var srcMeta = isObj(c.meta) ? Object.assign({}, c, c.meta) : c;
				Object.keys(srcMeta).forEach(function(k) {
					if (!includes(['samples', 'sample', 'meta', 'uid'], k)) m[k] = srcMeta[k];
				});
				if (Array.isArray(c.samples)) c.samples.forEach(pushSample);
				else if (isObj(c.sample)) pushSample(c.sample);
				else if (typeof c.result === 'string' && c.monoMs !== undefined) pushSample(c);
			}
		});
		Object.keys(extraMeta || {}).forEach(function(u) {
			var m = ensureMeta(u);
			Object.keys(extraMeta[u] || {}).forEach(function(k) { m[k] = extraMeta[u][k]; });
		});
		return {meta: byUid, samples: samplesByUid};
	}

	function candidateProvMeta(uid, metaMap, samplesByUid, needSample) {
		var m = null, ssrc = 'webtest';
		if (metaMap && own(metaMap, uid) && isObj(metaMap[uid])) {
			m = metaMap[uid];
			ssrc = nonEmptyStr(m.sampleSource, 64) ? m.sampleSource : 'webtest';
			if (needSample && (!nonEmptyStr(m.protocol, 64) || !nonEmptyStr(m.connectionDigest, 128) || !nonEmptyStr(m.chainDigest, 128))) {
				return {ok: false, reason: 'CANDIDATE_METADATA_MISSING', meta: m, sampleSource: ssrc};
			}
			return {ok: true, reason: 'OK', meta: m, sampleSource: ssrc};
		}
		if (needSample) return {ok: false, reason: 'CANDIDATE_METADATA_MISSING', meta: null, sampleSource: 'webtest'};
		return {ok: true, reason: 'OK', meta: null, sampleSource: 'webtest'};
	}

	function selectCandidate(input) {
		var i = isObj(input) ? input : {};
		var pol = isObj(i.policy) ? i.policy : {};
		var strategy = normalizeStrategy(alt(i.strategy, alt(pol.strategy, 'backup')));
		var system = alt(i.system, null);
		var ord = uniq((Array.isArray(i.order) ? i.order : []).filter(function(x) { return typeof x === 'string'; }));
		var nowMs = isUint(i.nowMs) ? i.nowMs : 0;
		var epoch = i.epoch || (pol.epoch || null);
		var nm = normalizeMetaMap(i.candidates || [], i.meta || i.metaByUid);
		var metaMap = nm.meta, samplesByUid = nm.samples;
		var view = i.view || i.graph || null;
		var rejected = [];
		function nodeOk(uid) {
			if (uid === system) return {ok: false, reason: 'SELF'};
			return candidateNodeCheck(uid, metaMap[uid] || {}, view, {shunt: i.shunt});
		}

		if (strategy === 'backup') {
			var b = alt(i.backup, alt(pol.backup, null));
			if (!b || typeof b !== 'string') return {candidate: null, rejected: [{uid: null, reason: 'BACKUP_UNSET'}], strategy: strategy, reason: 'NO_CANDIDATE'};
			if (ord.length > 0 && ord.indexOf(b) === -1) return {candidate: null, rejected: [{uid: b, reason: 'MISSING'}], strategy: strategy, reason: 'NO_CANDIDATE'};
			if (b === system) return {candidate: null, rejected: [{uid: b, reason: 'SELF'}], strategy: strategy, reason: 'NO_CANDIDATE'};
			var pb = candidateProvMeta(b, metaMap, samplesByUid, false);
			if (!pb.ok) return {candidate: null, rejected: [{uid: b, reason: pb.reason}], strategy: strategy, reason: 'NO_CANDIDATE'};
			var nb = nodeOk(b);
			if (nb.ok) return {candidate: b, rejected: [], strategy: strategy, reason: 'OK'};
			return {candidate: null, rejected: [{uid: b, reason: nb.reason}], strategy: strategy, reason: 'NO_CANDIDATE'};
		}

		if (strategy === 'next') {
			if (ord.length === 0) return {candidate: null, rejected: [], strategy: strategy, reason: 'NO_CANDIDATE'};
			var si = ord.indexOf(system);
			var seqUids = [];
			for (var k = 0; k < ord.length; k++) seqUids.push(ord[(si >= 0 ? si + 1 + k : k) % ord.length]);
			for (var j = 0; j < seqUids.length; j++) {
				var u = seqUids[j];
				if (u === system) { rejected.push({uid: u, reason: 'SELF'}); continue; }
				var pnx = candidateProvMeta(u, metaMap, samplesByUid, false);
				if (!pnx.ok) { rejected.push({uid: u, reason: pnx.reason}); continue; }
				var chk = nodeOk(u);
				if (chk.ok) return {candidate: u, rejected: rejected, strategy: strategy, reason: 'OK'};
				rejected.push({uid: u, reason: chk.reason});
			}
			return {candidate: null, rejected: rejected, strategy: strategy, reason: 'NO_CANDIDATE'};
		}

		var refS = i.refSample || null;
		var refTarget = alt(i.target, refS ? refS.target : null);
		var refMethod = alt(i.method, refS ? refS.method : null);
		var refFamily = alt(i.family, refS ? refS.family : null);
		var periodSec = policyPeriodSec(pol, i.periodSec);
		var scored = [];
		for (var oi = 0; oi < ord.length; oi++) {
			var uid2 = ord[oi];
			if (uid2 === system) { rejected.push({uid: uid2, reason: 'SELF'}); continue; }
			var pm = candidateProvMeta(uid2, metaMap, samplesByUid, true);
			if (!pm.ok) { rejected.push({uid: uid2, reason: pm.reason}); continue; }
			var nchk = nodeOk(uid2);
			if (!nchk.ok) { rejected.push({uid: uid2, reason: nchk.reason}); continue; }
			var meta = pm.meta;
			var list = samplesByUid[uid2] || [];
			var seenIds = [], valid = [], lastReason = null;
			for (var si2 = 0; si2 < list.length; si2++) {
				var s = list[si2];
				if (!isObj(s)) { lastReason = 'CANDIDATE_METADATA_MISSING'; continue; }
				if (typeof s.sampleId === 'string' && seenIds.indexOf(s.sampleId) !== -1) continue;
				if (typeof s.sampleId === 'string') seenIds.push(s.sampleId);
				var rsn = null;
				if (!nonEmptyStr(s.source, 64) || !nonEmptyStr(s.protocol, 64) || !nonEmptyStr(s.connectionDigest, 128) || !nonEmptyStr(s.chainDigest, 128)) rsn = 'CANDIDATE_METADATA_MISSING';
				else if (s.source !== pm.sampleSource) rsn = 'SOURCE_MISMATCH';
				else if (s.canceled === true || isCanceledResult(s.result)) rsn = 'CANCELED';
				if (!rsn && refTarget !== null && s.target !== refTarget) rsn = 'TARGET_MISMATCH';
				if (!rsn && refMethod !== null && s.method !== refMethod) rsn = 'METHOD_MISMATCH';
				if (!rsn && refFamily !== null && String(s.family) !== String(refFamily)) rsn = 'FAMILY_MISMATCH';
				if (!rsn && s.protocol !== meta.protocol) rsn = 'PROTOCOL_MISMATCH';
				if (!rsn && s.connectionDigest !== meta.connectionDigest) rsn = 'CONNECTION_MISMATCH';
				if (!rsn && s.chainDigest !== meta.chainDigest) rsn = 'CHAIN_MISMATCH';
				if (!rsn) {
					var tc = sampleTimeCheck(s, nowMs, periodSec);
					if (!tc.ok) rsn = tc.reason;
				}
				if (!rsn && (!epoch || !isObj(epoch) || !isObj(s.epoch) || !epochMatches(s.epoch, epoch) ||
					(!i.configEquivalent && s.epoch.savedRevision !== epoch.savedRevision))) {
					rsn = 'OLD_GENERATION';
				}
				if (rsn) lastReason = rsn;
				else valid.push(s);
			}
			if (valid.length === 0) {
				rejected.push({uid: uid2, reason: lastReason || 'NO_FRESH_SAMPLE'});
				continue;
			}
			valid.sort(function(a, b) {
				var ma = isUint(a.monoMs) ? a.monoMs : 0, mb = isUint(b.monoMs) ? b.monoMs : 0;
				if (ma !== mb) return ma - mb;
				var qa = isUint(a.seq) ? a.seq : 0, qb = isUint(b.seq) ? b.seq : 0;
				return qa - qb;
			});
			var best = valid[valid.length - 1];
			if (!isSuccessResult(best.result) || !isUint(best.latencyMs)) {
				rejected.push({uid: uid2, reason: 'NO_SUCCESS'});
				continue;
			}
			scored.push({uid: uid2, latencyMs: best.latencyMs, orderIdx: oi, sample: best});
		}
		scored.sort(function(a, b) {
			if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
			return a.orderIdx - b.orderIdx;
		});
		if (scored.length === 0) return {candidate: null, rejected: rejected, strategy: strategy, reason: 'NO_CANDIDATE'};
		return {candidate: scored[0].uid, rejected: rejected, strategy: strategy, reason: 'OK'};
	}

	function refToken(r) { return String(r.owner) + '.' + String(r.family); }
	function applySwitchToRefs(refs, candidateUid, candidateLocator, opts) {
		var o = isObj(opts) ? opts : {};
		var swapBackup = o.swapBackup === true;
		var outRefs = [], changed = [], follows = [], untouched = [];
		(refs || []).forEach(function(r) {
			var nr = deepClone(r);
			if (r.role === 'system') {
				nr.uid = candidateUid;
				if (candidateLocator !== undefined && candidateLocator !== null) nr.locator = candidateLocator;
				changed.push(refToken(r));
			} else if (swapBackup && r.role === 'backup') {
				if (o.newBackupUid !== undefined) nr.uid = o.newBackupUid;
				if (o.newBackupLocator !== undefined && o.newBackupLocator !== null) nr.locator = o.newBackupLocator;
				changed.push(refToken(r));
			} else if (r.binding === 'follow' && r.active === true) {
				follows.push(refToken(r));
			} else {
				untouched.push(refToken(r));
			}
			outRefs.push(nr);
		});
		return {refs: outRefs, changed: changed, followOwners: uniq(follows), untouched: untouched, partialSwap: false};
	}
	function computePostSwitch(info) {
		var i = info || {};
		var strategy = normalizeStrategy(i.strategy);
		var candidate = i.candidate;
		var system = i.system, backup = alt(i.backup, null);
		var swapBackup = strategy === 'backup';
		var newBackup = swapBackup ? system : backup;
		var sysLoc = alt(i.systemLocator, null);
		if (sysLoc === null && Array.isArray(i.refs)) {
			for (var ri = 0; ri < i.refs.length; ri++) {
				if (i.refs[ri] && i.refs[ri].role === 'system' && i.refs[ri].locator !== undefined && i.refs[ri].locator !== null) {
					sysLoc = i.refs[ri].locator;
					break;
				}
			}
		}
		var refsRes = Array.isArray(i.refs) ? applySwitchToRefs(i.refs, candidate, i.candidateLocator, {
			swapBackup: swapBackup, newBackupUid: newBackup, newBackupLocator: sysLoc
		}) : null;
		return {
			newSystem: candidate, newBackup: newBackup, swapBackup: swapBackup,
			newFollow: refsRes ? refsRes.followOwners.map(function() { return candidate; }) : (i.follow !== undefined ? candidate : null),
			followOwners: refsRes ? refsRes.followOwners : (i.followOwners || []),
			refs: refsRes ? refsRes.refs : null, partialSwap: false, restoreMode: 'manual'
		};
	}

	function sameSampleSig(a, b) {
		return a.uid === b.uid && a.target === b.target && a.method === b.method &&
			a.connectionDigest === b.connectionDigest && a.chainDigest === b.chainDigest;
	}
	function usableSystemSample(s, sysUid, epoch, ctx) {
		if (!isObj(s) || s.source !== 'system' || s.family !== '4' || s.uid !== sysUid) return false;
		if (!epochMatches(s.epoch, epoch)) return false;
		if (isSuccessResult(s.result)) { if (!isUint(s.latencyMs)) return false; }
		else if (isFailureResult(s.result)) { if (s.layer !== 'transport') return false; }
		else return false;
		if (ctx.systemConnectionDigest && s.connectionDigest !== ctx.systemConnectionDigest) return false;
		if (ctx.systemChainDigest && s.chainDigest !== ctx.systemChainDigest) return false;
		return true;
	}
	function effectiveSystemWindow(d, ctx) {
		var c = ctx || {}, sysUid = alt(c.systemUid, d.system);
		var out = [], seenIds = [], seenSeq = [], maxSeq = null;
		(d.window || []).forEach(function(s) {
			if (!usableSystemSample(s, sysUid, d.epoch, c)) return;
			var sk = s.source + '|' + String(s.seq);
			if (seenIds.indexOf(s.sampleId) !== -1 || seenSeq.indexOf(sk) !== -1) return;
			if (maxSeq !== null && s.seq <= maxSeq) return;
			seenIds.push(s.sampleId); seenSeq.push(sk);
			maxSeq = s.seq;
			out.push(s);
		});
		if (out.length === 0) return out;
		var start = out.length - 1;
		while (start > 0) {
			var prev = out[start - 1], cur = out[start];
			if (prev.seq + 1 !== cur.seq || prev.monoMs > cur.monoMs || !sameSampleSig(prev, cur)) break;
			start--;
		}
		return out.slice(start).slice(-MAX_WINDOW);
	}

	function evaluateHealthModel(input, ctxArg) {
		var d = input && input.req ? input.req : input;
		var ctx = input && input.req ? (input.ctx || {}) : (ctxArg || {});
		if (!isObj(d) || !validEpoch(d.epoch) || !isObj(d.policy) || !Array.isArray(d.window) || !Array.isArray(d.candidates) ||
			!isUint(d.nowMs) || !Array.isArray(d.order) || typeof d.system !== 'string' ||
			!isUint(d.cooldownUntilMs) || !isUint(d.attempts) || !isUint(d.successStreak) || !isUint(d.warmupRemaining) || typeof d.eventId !== 'string') {
			return modelFault('INVALID_REQUEST', 'data', 'later', null, null);
		}
		for (var i = 0; i < d.window.length; i++) {
			if (!validWindowSample(d.window[i])) return modelFault('SAMPLE_INVALID', 'window.' + i, 'later', null, null);
		}
		for (var j = 0; j < d.candidates.length; j++) {
			if (!validCandidateEntry(d.candidates[j])) return modelFault('SAMPLE_INVALID', 'candidates.' + j, 'later', null, null);
		}
		var pol = d.policy;
		var perr = policyError(pol);
		if (perr !== null) return modelFault('INVALID_POLICY', perr, 'repair', null, null);
		function outObj(dec, hits, cand, reason, rej, cd, reqId, streak, attempts, warm) {
			return {
				out: {eventId: d.eventId, decision: dec, hits: hits || [], candidate: cand === undefined ? null : cand, reason: reason,
					rejected: rej || [], cooldownUntilMs: cd, requestId: reqId || null, successStreak: streak, attempts: attempts, warmupRemaining: warm}
			};
		}

		if (pol.mode === 'off') return outObj('ignore', [], null, 'MODE_OFF', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		if ((ctx.processedEventIds || []).indexOf(d.eventId) !== -1) {
			return outObj('ignore', [], null, 'DUPLICATE_EVENT', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}
		if (isObj(ctx.currentEpoch) && !epochMatches(d.epoch, ctx.currentEpoch)) {
			var wchg = ctx.currentEpoch.wanEpoch !== d.epoch.wanEpoch;
			return outObj('ignore', [], null, wchg ? 'WAN_CHANGED' : 'STALE_EPOCH', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}
		if (d.epoch.loadedRevision === null) {
			return outObj('ignore', [], null, 'LOADED_REVISION_UNKNOWN', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}

		var sysUidEff = alt(ctx.systemUid, d.system);
		var curFromCtx = isObj(ctx.currentSample) && usableSystemSample(ctx.currentSample, sysUidEff, d.epoch, ctx) ? ctx.currentSample : null;
		if (curFromCtx === null && d.window.length > 0) {
			var rawTail = d.window[d.window.length - 1];
			if (!usableSystemSample(rawTail, sysUidEff, d.epoch, ctx)) {
				return outObj('ignore', [], null, 'NON_SYSTEM_SAMPLE', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
			}
			var tailDupId = false, tailStale = false;
			for (var ti = 0; ti < d.window.length - 1; ti++) {
				var ts = d.window[ti];
				if (!usableSystemSample(ts, sysUidEff, d.epoch, ctx)) continue;
				if (ts.sampleId === rawTail.sampleId) { tailDupId = true; break; }
				if (ts.seq >= rawTail.seq) tailStale = true;
			}
			if (tailDupId) return outObj('ignore', [], null, 'DUPLICATE_SAMPLE', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
			if (tailStale) return outObj('ignore', [], null, 'STALE_SAMPLE', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}
		var win = effectiveSystemWindow(d, ctx);
		if (win.length === 0 && curFromCtx === null) return outObj('ignore', [], null, 'WINDOW_EMPTY', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		var last = curFromCtx || win[win.length - 1];
		if ((ctx.lastSampleId && ctx.lastSampleId === last.sampleId) ||
			(Array.isArray(ctx.processedSampleIds) && ctx.processedSampleIds.indexOf(last.sampleId) !== -1) ||
			(isUint(ctx.lastSeq) && last.seq <= ctx.lastSeq) ||
			(isUint(ctx.lastSampleMonoMs) && last.monoMs < ctx.lastSampleMonoMs)) {
			return outObj('ignore', [], null, ctx.lastSampleId === last.sampleId ? 'DUPLICATE_SAMPLE' : 'STALE_SAMPLE', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}
		var streakCapMs = isUint(ctx.maxSampleAgeMs) ? ctx.maxSampleAgeMs :
			(typeof pol.testPeriodSec === 'number' && isFinite(pol.testPeriodSec) && pol.testPeriodSec > 0 ? pol.testPeriodSec * 1000 : 900000);
		var sampleAgeMs = d.nowMs - last.monoMs;
		var freshForStreak = sampleAgeMs >= 0 && sampleAgeMs < streakCapMs;
		if (!freshForStreak && d.warmupRemaining > 0) {
			return outObj('ignore', [], null, sampleAgeMs < 0 ? 'FUTURE_SAMPLE' : 'STALE_SAMPLE', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining);
		}
		if (d.warmupRemaining > 0) {
			return outObj('warmup', [], null, 'WARMUP', [], d.cooldownUntilMs, null, d.successStreak, d.attempts, d.warmupRemaining - 1);
		}

		var lastOk = isSuccessResult(last.result);
		var newStreak = freshForStreak ? (lastOk ? Math.min(STREAK_RESET, d.successStreak + 1) : 0) : d.successStreak;
		var resetBackoff = freshForStreak && lastOk && newStreak >= STREAK_RESET;
		var newAttempts = resetBackoff ? 0 : d.attempts;
		var newCooldown = resetBackoff ? 0 : d.cooldownUntilMs;

		var lastActionEnd = isUint(ctx.lastActionEndMs) ? ctx.lastActionEndMs : null;
		var thWin = lastActionEnd !== null ? win.filter(function(s) { return s.monoMs > lastActionEnd; }) : win;
		var th = evaluateThresholds(thWin, pol), hits = th.hits;
		var hasCond = hasAnyThreshold(pol);

		if (!hasCond) {
			return outObj(pol.mode === 'auto' ? 'hold' : 'ignore', [], null, 'POLICY_INVALID', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (hits.length === 0) {
			return outObj('ignore', [], null, lastActionEnd !== null && thWin.length === 0 ? 'NO_POST_ACTION_WINDOW' : 'NO_HIT', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (pol.mode === 'notify') {
			return outObj('notify', hits, null, 'WINDOW_HIT', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (pol.mode !== 'auto') {
			return outObj('ignore', [], null, 'MODE_UNKNOWN', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (ctx.protection === true || ctx.unresolvedProtection === true || ctx.guardState === 'protected' || ctx.guardState === 'unknown') {
			return outObj('hold', hits, null, 'PENDING_PROTECTION', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (ctx.pendingReconcile === true || ctx.unreconciled === true) {
			return outObj('hold', hits, null, 'RECONCILE_REQUIRED', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (ctx.wanPending === true || ctx.wanRecovering === true) {
			return outObj('hold', hits, null, 'WAN_RECOVERING', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (newCooldown > 0 && d.nowMs < newCooldown) {
			return outObj('hold', hits, null, 'COOLDOWN', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (ctx.inFlight === true || ctx.actionInFlight === true) {
			return outObj('hold', hits, null, 'BUSY', [], newCooldown, isId(ctx.inFlightRequestId) ? ctx.inFlightRequestId : null, newStreak, newAttempts, d.warmupRemaining);
		}

		var grantRevoked = ctx.grantRevoked === true || (isObj(ctx.grant) && ctx.grant.revoked === true) ||
			ctx.grantActive === false || (isObj(ctx.grant) && ctx.grant.active === false);
		if (grantRevoked) {
			return outObj('hold', hits, null, 'GRANT_REVOKED', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		if (!pol.grantId || typeof pol.grantId !== 'string') {
			return outObj('hold', hits, null, 'NO_GRANT', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}

		var action = normalizeAction(pol.action);
		var shunt = ctx.shunt === true || String(ctx.mode || '') === '7';
		if (action === 'restart' || action === 'close') {
			if (shunt) return outObj('hold', hits, null, 'ACTION_FORBIDDEN', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
			if (action === 'close' && ctx.closeConfirmed !== true && pol.closeConfirmed !== true) {
				return outObj('hold', hits, null, 'CONFIRM_REQUIRED', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
			}
			if (action === 'restart' && (newAttempts >= RESTART_MAX || ctx.restartLocked === true)) {
				return outObj('hold', hits, null, 'RESTART_LIMIT', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
			}
			return outObj('request_action', hits, null, 'WINDOW_HIT', [], newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}

		var lastRef = {target: last.target, method: last.method, family: last.family};
		var sel = selectCandidate({
			policy: pol, strategy: pol.strategy, backup: pol.backup, order: d.order, system: d.system,
			candidates: d.candidates, nowMs: d.nowMs, epoch: d.epoch, meta: ctx.meta || ctx.metaByUid, view: ctx.view || ctx.graph || null,
			refSample: ctx.refSample || lastRef, target: ctx.target, method: ctx.method, family: ctx.family,
			configEquivalent: ctx.configEquivalent === true, shunt: ctx.shunt
		});
		if (!sel.candidate) {
			return outObj('notify', hits, null, 'NO_CANDIDATE', sel.rejected, newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		var ver = ctx.verification || (ctx.verifications && ctx.verifications[sel.candidate]) || null;
		if (ver && ver.candidate === sel.candidate && ver.ok !== false && ver.verified !== false &&
			(!ver.epoch || epochStrictMatches(ver.epoch, d.epoch)) && (!ver.sampleId || ver.sampleId === last.sampleId)) {
			return outObj('request_action', hits, sel.candidate, 'CANDIDATE_VERIFIED', sel.rejected, newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
		}
		return outObj('verify_candidate', hits, sel.candidate, 'WINDOW_HIT', sel.rejected, newCooldown, null, newStreak, newAttempts, d.warmupRemaining);
	}

	function computeEvaluateEnvelope(input, ctx) {
		var env = input && input.v !== undefined ? input : makeRequest(EVAL_METHOD, input);
		if (!checkRequestEnvelope(env, EVAL_METHOD)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'request', 'preview');
		var d = env.data;
		if (!exactKeys(d, EVAL_DATA_KEYS)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'data', 'preview');
		if (!validEpoch(d.epoch)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'epoch', 'preview');
		if (!validPolicy(d.policy)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'policy', 'preview');
		if (!Array.isArray(d.window)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'window', 'preview');
		for (var i = 0; i < d.window.length; i++) {
			if (!validWindowSample(d.window[i])) return faultEnvelope(EVAL_METHOD, 'SAMPLE_INVALID', 'window.' + i, 'later');
		}
		if (!Array.isArray(d.candidates)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'candidates', 'preview');
		for (var j = 0; j < d.candidates.length; j++) {
			if (!validCandidateEntry(d.candidates[j])) return faultEnvelope(EVAL_METHOD, 'SAMPLE_INVALID', 'candidates.' + j, 'later');
		}
		if (!checkEvaluateData(d)) return faultEnvelope(EVAL_METHOD, 'INVALID_REQUEST', 'data', 'preview');
		var r = evaluateHealthModel({req: d, ctx: ctx || {}});
		if (r.fault) return faultToEnvelope(EVAL_METHOD, r.fault);
		return {v: 1, method: EVAL_METHOD, kind: 'response', data: r.out};
	}

	function canonicalOwners(arr) {
		return uniq((Array.isArray(arr) ? arr : []).filter(function(x) { return typeof x === 'string'; })).sort();
	}
	function sameOwners(a, b) { return canon(canonicalOwners(a)) === canon(canonicalOwners(b)); }

	function deriveGrant(ctx) {
		var pol = isObj(ctx.policy) ? ctx.policy : null;
		if (isObj(ctx.grant)) {
			var g = ctx.grant;
			return {
				grantId: alt(g.grantId, pol ? pol.grantId : null),
				policyVersion: alt(g.policyVersion, alt(g.revision, ctx.policyVersion)),
				policyDigest: alt(g.policyDigest, ctx.policyDigest),
				systemRole: alt(g.systemRole, 'system'),
				mode: alt(g.mode, pol ? pol.mode : undefined),
				action: normalizeAction(alt(g.action, pol ? pol.action : undefined)),
				strategy: normalizeStrategy(alt(g.strategy, pol ? pol.strategy : undefined)),
				backup: alt(g.backup, pol ? pol.backup : null),
				followOwners: canonicalOwners(alt(g.followOwners, pol && pol.followOwners ? pol.followOwners : (ctx.authorizedFollowOwners || []))),
				revoked: g.revoked === true || ctx.grantRevoked === true,
				active: g.active !== false && ctx.grantActive !== false
			};
		}
		if (pol) {
			return {
				grantId: pol.grantId, policyVersion: ctx.policyVersion, policyDigest: ctx.policyDigest,
				systemRole: alt(ctx.systemRole, 'system'), mode: pol.mode, action: normalizeAction(pol.action),
				strategy: normalizeStrategy(pol.strategy), backup: pol.backup,
				followOwners: canonicalOwners(pol.followOwners || ctx.authorizedFollowOwners || []),
				revoked: ctx.grantRevoked === true, active: ctx.grantActive !== false
			};
		}
		return null;
	}

	function lookupProof(proofs, proofId) {
		if (Array.isArray(proofs)) {
			for (var i = 0; i < proofs.length; i++) if (proofs[i] && proofs[i].proofId === proofId) return proofs[i];
			return null;
		}
		if (isObj(proofs) && isObj(proofs[proofId])) return proofs[proofId];
		return null;
	}

	function findFollowVerification(ctx, tok) {
		var fv = isObj(ctx.followVerifications) && !Array.isArray(ctx.followVerifications) ? ctx.followVerifications[tok] : null;
		if (!fv && Array.isArray(ctx.followVerifications)) {
			for (var i = 0; i < ctx.followVerifications.length; i++) {
				var e = ctx.followVerifications[i];
				if (e && (e.token === tok || e.followOwner === tok || (e.owner && (String(e.owner) + '.' + String(e.family)) === tok))) { fv = e; break; }
			}
		}
		if (!fv && isObj(ctx.verification) && isObj(ctx.verification.followVerifications)) fv = ctx.verification.followVerifications[tok] || null;
		return fv || null;
	}

	function handoffHealthModel(input, ctxArg) {
		var d = input && input.req ? input.req : input;
		var ctx = input && input.req ? (input.ctx || {}) : (ctxArg || {});
		if (!checkHandoffData(d)) return modelFault('INVALID_REQUEST', 'data', 'later', null, null);
		if (!isUint(ctx.nowMs)) return modelFault('INVALID_REQUEST', 'nowMs', 'preview', null, null);

		var grant = deriveGrant(ctx);
		if (!grant || !grant.grantId) return modelFault('GRANT_CHANGED', 'grantId', 'repair', null, null);
		if (grant.revoked || !grant.active) return modelFault('GRANT_REVOKED', 'grantId', 'repair', null, null);
		if (d.grantId !== grant.grantId) return modelFault('GRANT_CHANGED', 'grantId', 'repair', null, null);
		if (isObj(ctx.policy) && ctx.policy.grantId && ctx.policy.grantId !== d.grantId) return modelFault('GRANT_CHANGED', 'grantId', 'repair', null, null);
		var ce = ctx.currentEpoch || ctx.epoch || null;
		var curVer = alt(ctx.policyVersion, alt(ctx.currentPolicyVersion, isObj(ce) ? ce.savedRevision : null));
		if (grant.policyVersion !== null && grant.policyVersion !== undefined && curVer !== null && curVer !== undefined && grant.policyVersion !== curVer) {
			return modelFault('GRANT_CHANGED', 'policyVersion', 'repair', null, null);
		}
		if (grant.policyDigest && ctx.policyDigest && grant.policyDigest !== ctx.policyDigest) return modelFault('GRANT_CHANGED', 'policyVersion', 'repair', null, null);
		if (grant.mode !== 'auto') return modelFault('GRANT_CHANGED', 'policy.mode', 'repair', null, null);
		if (grant.systemRole !== alt(ctx.systemRole, 'system')) return modelFault('GRANT_CHANGED', 'systemRole', 'repair', null, null);
		if (grant.action !== 'switch') return modelFault('ACTION_NOT_AUTHORIZED', 'grantId', 'repair', null, null);
		if (isObj(ctx.policy) && normalizeAction(ctx.policy.action) !== grant.action) return modelFault('GRANT_CHANGED', 'policy.action', 'repair', null, null);
		var polStrategy = normalizeStrategy(grant.strategy);
		if (isObj(ctx.policy) && normalizeStrategy(ctx.policy.strategy) !== polStrategy) return modelFault('GRANT_CHANGED', 'strategy', 'repair', null, null);

		var savedOrder = Array.isArray(ctx.order) ? ctx.order : (Array.isArray(ctx.savedOrder) ? ctx.savedOrder : null);
		if (!savedOrder || savedOrder.length === 0) return modelFault('CANDIDATE_METADATA_MISSING', 'order', 'repair', null, null);
		if (savedOrder.indexOf(d.candidate) === -1) return modelFault('CANDIDATE_NOT_IN_ORDER', 'candidate', 'repair', null, null);

		var metaMap = normalizeMetaMap(ctx.candidates || [], ctx.meta || {}).meta;
		var candMeta = own(metaMap, d.candidate) ? metaMap[d.candidate] : null;
		if (!candMeta || !nonEmptyStr(candMeta.protocol, 64) || !nonEmptyStr(candMeta.connectionDigest, 128) || !nonEmptyStr(candMeta.chainDigest, 128)) {
			return modelFault('CANDIDATE_METADATA_MISSING', 'candidate', 'repair', null, null);
		}
		var curSys = alt(ctx.system, alt(ctx.currentSystem, null));
		var bku = grant.backup;
		if (polStrategy === 'backup' && !isId(curSys)) return modelFault('SYSTEM_UNKNOWN', 'system', 'repair', null, null);
		if (polStrategy === 'backup' && (!bku || bku !== d.candidate)) return modelFault('CANDIDATE_NOT_AUTHORIZED', 'candidate', 'repair', null, null);
		if (curSys !== null && d.candidate === curSys) return modelFault('CANDIDATE_NOT_AUTHORIZED', 'candidate', 'repair', null, null);

		if (!sameOwners(grant.followOwners, d.followOwners)) return modelFault('GRANT_CHANGED', 'followOwners', 'repair', null, null);

		// Active explicit followers from server refs (inactive excluded). Fall back to authorized tokens when refs absent.
		var refsList = Array.isArray(ctx.refs) ? ctx.refs : (isObj(ctx.view) && Array.isArray(ctx.view.refs) ? ctx.view.refs : null);
		var activeFollowTokens = canonicalOwners(d.followOwners), ipv6FollowSet = {};
		if (refsList) {
			var act = [];
			refsList.forEach(function(r) {
				if (r && r.binding === 'follow' && r.active === true) {
					act.push(refToken(r));
					if (String(r.family) === '6') ipv6FollowSet[refToken(r)] = true;
				}
			});
			activeFollowTokens = canonicalOwners(act);
			if (!sameOwners(activeFollowTokens, d.followOwners)) return modelFault('GRANT_CHANGED', 'followOwners', 'repair', null, null);
		}
		var rsel = null;
		if (polStrategy === 'next') {
			rsel = selectCandidate({policy: ctx.policy || {strategy: polStrategy, backup: grant.backup}, strategy: polStrategy, backup: grant.backup,
				order: savedOrder, system: curSys || '', candidates: ctx.candidates || [], nowMs: ctx.nowMs, epoch: d.epoch,
				meta: metaMap, view: ctx.view || null, refSample: ctx.refSample || null,
				target: ctx.target, method: ctx.method, family: ctx.family, shunt: ctx.shunt === true,
				configEquivalent: ctx.configEquivalent === true});
		} else if (polStrategy === 'best_latency') {
			if (!Array.isArray(ctx.candidates) || ctx.candidates.length === 0) {
				return modelFault('NO_CANDIDATE', 'candidates', 'later', null, null);
			}
			rsel = selectCandidate({policy: ctx.policy || {strategy: polStrategy, backup: grant.backup}, strategy: polStrategy, backup: grant.backup,
				order: savedOrder, system: curSys || '', candidates: ctx.candidates, nowMs: ctx.nowMs, epoch: d.epoch,
				meta: metaMap, view: ctx.view || null, refSample: ctx.refSample || null,
				target: ctx.target, method: ctx.method, family: ctx.family, shunt: ctx.shunt === true,
				configEquivalent: ctx.configEquivalent === true});
		}
		if (Array.isArray(ctx.followOwners) && !sameOwners(ctx.followOwners, d.followOwners)) return modelFault('GRANT_CHANGED', 'followOwners', 'repair', null, null);
		if (rsel && rsel.candidate !== d.candidate) {
			return modelFault(rsel.candidate === null ? 'NO_CANDIDATE' : 'CANDIDATE_ORDER_MISMATCH', 'candidate', 'later', null, null);
		}
		d.followOwners.forEach(function(tok) { if (String(tok).slice(-2) === '.6') ipv6FollowSet[tok] = true; });

		if (ctx.protection === true || ctx.unresolvedProtection === true || ctx.guardState === 'protected' || ctx.guardState === 'unknown') return modelFault('PROTECTION_ACTIVE', 'eventId', 'later', null, null);
		if (ctx.pendingReconcile === true || ctx.unreconciled === true) return modelFault('RECONCILE_REQUIRED', 'eventId', 'later', null, null);
		if (ctx.inFlight === true || ctx.actionInFlight === true) return modelFault('BUSY', 'requestId', 'later', null, null);

		if (!isObj(ce) || !validEpoch(ce)) return modelFault('EPOCH_MISMATCH', 'epoch', 'later', null, null);
		if (d.epoch.wanEpoch !== ce.wanEpoch) return modelFault('WAN_CHANGED', 'epoch.wanEpoch', 'later', null, null);
		if (!epochStrictMatches(d.epoch, ce)) return modelFault('EPOCH_MISMATCH', 'epoch', 'later', null, null);
		if (ctx.wanPending === true || ctx.wanRecovering === true) return modelFault('WAN_CHANGED', 'epoch.wanEpoch', 'later', null, null);

		var round = ctx.round || ctx.event || (isObj(ctx.events) ? ctx.events[d.eventId] : null) || null;
		if (!isObj(round)) return modelFault('EVENT_UNKNOWN', 'eventId', 'later', null, null);
		if (round.eventId && round.eventId !== d.eventId) return modelFault('EVENT_MISMATCH', 'eventId', 'later', null, null);
		if (round.decision && !includes(['verify_candidate', 'request_action'], round.decision)) return modelFault('DECISION_NOT_ACTIONABLE', 'eventId', 'later', null, null);
		if (round.candidate && round.candidate !== d.candidate) return modelFault('CANDIDATE_MISMATCH', 'candidate', 'repair', null, null);
		var expSample = alt(round.sampleId, ctx.lastSampleId);
		if (expSample !== null && expSample !== undefined && expSample !== d.sampleId) return modelFault('SAMPLE_MISMATCH', 'sampleId', 'later', null, null);
		var seq = isUint(round.seq) ? round.seq : (isUint(round.lastSeq) ? round.lastSeq : null);
		var eventKey = [d.grantId, d.epoch.bootId, String(d.epoch.wanEpoch), String(d.epoch.runEpoch), seq !== null ? String(seq) : d.sampleId].join('|');

		// Proof reuse is checked before same-round collision so same-proof replay reports PROOF_CONSUMED.
		if (Array.isArray(ctx.usedProofIds) && ctx.usedProofIds.indexOf(d.proofId) !== -1) return modelFault('PROOF_CONSUMED', 'proofId', 'later', null, null);
		if (ctx.handoffs && isObj(ctx.handoffs[d.eventId])) {
			if (ctx.handoffs[d.eventId].proofId === d.proofId) return modelFault('PROOF_CONSUMED', 'proofId', 'later', null, null);
			return modelFault('ROUND_ALREADY_SUBMITTED', 'eventId', 'later', null, null);
		}
		if (round.submitted === true || (Array.isArray(ctx.submittedEventKeys) && ctx.submittedEventKeys.indexOf(eventKey) !== -1)) {
			return modelFault('ROUND_ALREADY_SUBMITTED', 'eventKey', 'later', null, null);
		}

		var proof = lookupProof(ctx.proofs, d.proofId) || (isObj(ctx.proof) && ctx.proof.proofId === d.proofId ? ctx.proof : null);
		if (!proof) return modelFault('PROOF_INVALID', 'proofId', 'later', null, null);
		if (proof.consumed === true) return modelFault('PROOF_CONSUMED', 'proofId', 'later', null, null);
		if (proof.epoch === undefined || proof.epoch === null || !validEpoch(proof.epoch) ||
			proof.grantId === undefined || proof.grantId === null || proof.grantId === '' ||
			proof.candidate === undefined || proof.candidate === null || proof.candidate === '' ||
			!isId(proof.eventId)) {
			return modelFault('PROOF_INVALID', 'proofId', 'later', null, null);
		}
		if (proof.ok === false || proof.verified === false) return modelFault('VERIFY_FAILED', 'proofId', 'later', null, null);
		if (!epochStrictMatches(proof.epoch, d.epoch)) {
			return modelFault('EPOCH_MISMATCH', 'proofId', 'later', null, null);
		}
		if (proof.eventId !== d.eventId) return modelFault('PROOF_MISMATCH', 'eventId', 'later', null, null);
		if (proof.grantId !== d.grantId) return modelFault('GRANT_CHANGED', 'grantId', 'repair', null, null);
		if (proof.candidate !== d.candidate) return modelFault('PROOF_MISMATCH', 'candidate', 'later', null, null);
		if (proof.sampleId && proof.sampleId !== d.sampleId) return modelFault('PROOF_MISMATCH', 'sampleId', 'later', null, null);
		if (isUint(proof.seq) && seq !== null && proof.seq !== seq) return modelFault('PROOF_MISMATCH', 'proofId', 'later', null, null);
		if (proof.verifiedPathDigest !== d.verifiedPathDigest) return modelFault('PATH_DIGEST_MISMATCH', 'verifiedPathDigest', 'later', null, null);
		if (proof.followOwners && !sameOwners(proof.followOwners, d.followOwners)) return modelFault('GRANT_CHANGED', 'followOwners', 'repair', null, null);
		if (proof.expiresAtMs !== undefined && proof.expiresAtMs !== null && (!isUint(proof.expiresAtMs) || ctx.nowMs >= proof.expiresAtMs)) {
			return modelFault(isUint(proof.expiresAtMs) ? 'PROOF_EXPIRED' : 'PROOF_INVALID', 'proofId', 'later', null, null);
		}
		if (isUint(proof.createdAtMs) && ctx.nowMs < proof.createdAtMs) return modelFault('PROOF_INVALID', 'proofId', 'later', null, null);

		var ver = ctx.verification || (isObj(ctx.verifications) ? ctx.verifications[d.candidate] : null) || null;
		if (!ver) return modelFault('VERIFICATION_MISSING', 'candidate', 'later', null, null);
		if (ver.candidate !== d.candidate || ver.ok === false || ver.verified === false) return modelFault('VERIFY_FAILED', 'candidate', 'later', null, null);
		if (!isObj(ver.epoch) || !validEpoch(ver.epoch) || !epochStrictMatches(ver.epoch, d.epoch)) {
			return modelFault('EPOCH_MISMATCH', 'verification', 'later', null, null);
		}
		if (ver.sampleId !== undefined && ver.sampleId !== null && ver.sampleId !== '' && ver.sampleId !== d.sampleId) {
			return modelFault('SAMPLE_MISMATCH', 'sampleId', 'later', null, null);
		}
		if (ver.verifiedPathDigest !== d.verifiedPathDigest) return modelFault('PATH_DIGEST_MISMATCH', 'verifiedPathDigest', 'later', null, null);
		var candPath = Array.isArray(ver.path) && ver.path.length > 0 ? ver.path :
			(isObj(ctx.candidatePaths) && Array.isArray(ctx.candidatePaths[d.candidate]) && ctx.candidatePaths[d.candidate].length > 0 ? ctx.candidatePaths[d.candidate] :
				(Array.isArray(proof.path) && proof.path.length > 0 ? proof.path : null));
		if (!candPath) return modelFault('PATH_UNVERIFIED', 'candidate', 'later', null, null);
		if ((Array.isArray(ver.cycle) && ver.cycle.length > 0) || (typeof ver.code === 'string' && ver.code.length > 0)) return modelFault('CHAIN_CYCLE', 'candidate', 'later', null, null);

		// Verify every active explicit follower's complete path, digest, and epoch evidence.
		var followPathDigests = {};
		for (var fi = 0; fi < activeFollowTokens.length; fi++) {
			var tok = activeFollowTokens[fi];
			var fvr = findFollowVerification(ctx, tok);
			if (!fvr) return modelFault('FOLLOW_PATH_UNVERIFIED', 'followOwners', 'later', null, null);
			var fDigest = fvr.verifiedPathDigest || fvr.pathDigest || null;
			if (fvr.ok === false || fvr.verified === false || !nonEmptyStr(fDigest, 128) || !Array.isArray(fvr.path) || fvr.path.length === 0 ||
				(Array.isArray(fvr.cycle) && fvr.cycle.length > 0) || (typeof fvr.code === 'string' && fvr.code.length > 0)) {
				return modelFault('FOLLOW_PATH_UNVERIFIED', 'followOwners', 'later', null, null);
			}
			if (!isObj(fvr.epoch) || !validEpoch(fvr.epoch) || !epochStrictMatches(fvr.epoch, d.epoch)) {
				return modelFault('EPOCH_MISMATCH', 'followOwners', 'later', null, null);
			}
			if (ipv6FollowSet[tok] && fvr.family !== '6') return modelFault('FOLLOW_PATH_UNVERIFIED', 'followOwners', 'later', null, null);
			if (fvr.landingUid && fvr.landingUid !== d.candidate) return modelFault('FOLLOW_PATH_UNVERIFIED', 'followOwners', 'later', null, null);
			if (isObj(proof.followPathDigests) && own(proof.followPathDigests, tok) && proof.followPathDigests[tok] !== fDigest) {
				return modelFault('PATH_DIGEST_MISMATCH', 'followOwners', 'later', null, null);
			}
			if (isObj(ctx.liveFollowDigests) && own(ctx.liveFollowDigests, tok) && ctx.liveFollowDigests[tok] !== fDigest) {
				return modelFault('PATH_DIGEST_MISMATCH', 'followOwners', 'later', null, null);
			}
			followPathDigests[tok] = fDigest;
		}

		if (isObj(ctx.verifiedPaths) && own(ctx.verifiedPaths, d.candidate) && ctx.verifiedPaths[d.candidate] !== d.verifiedPathDigest) return modelFault('PATH_DIGEST_MISMATCH', 'verifiedPathDigest', 'later', null, null);
		if (ctx.livePathDigest && ctx.livePathDigest !== d.verifiedPathDigest) return modelFault('PATH_DIGEST_MISMATCH', 'verifiedPathDigest', 'later', null, null);
		var nck = candidateNodeCheck(d.candidate, candMeta, ctx.view || null, {shunt: ctx.shunt === true});
		if (!nck.ok) return modelFault(nck.reason === 'CHAIN_CYCLE' ? 'CHAIN_CYCLE' : 'LINK_INVALID', 'candidate', 'later', null, null);

		function locFor(uid) {
			if (uid === null || uid === undefined || uid === '') return '';
			if (isObj(ctx.locatorByUid) && own(ctx.locatorByUid, uid) && ctx.locatorByUid[uid] !== null && ctx.locatorByUid[uid] !== undefined) return String(ctx.locatorByUid[uid]);
			if (own(metaMap, uid) && isObj(metaMap[uid]) && metaMap[uid].locator !== null && metaMap[uid].locator !== undefined) return String(metaMap[uid].locator);
			var vnodes = isObj(ctx.view) && Array.isArray(ctx.view.nodes) ? ctx.view.nodes : (Array.isArray(ctx.nodes) ? ctx.nodes : null);
			if (vnodes) {
				for (var vi = 0; vi < vnodes.length; vi++) {
					if (vnodes[vi] && vnodes[vi].uid === uid && vnodes[vi].locator !== null && vnodes[vi].locator !== undefined) return String(vnodes[vi].locator);
				}
			}
			if (refsList) {
				for (var ri2 = 0; ri2 < refsList.length; ri2++) {
					if (refsList[ri2] && refsList[ri2].uid === uid && refsList[ri2].locator !== null && refsList[ri2].locator !== undefined) return String(refsList[ri2].locator);
				}
			}
			return String(uid);
		}
		function identFor(uid) {
			if (uid === null || uid === undefined || uid === '') return null;
			if (isObj(ctx.identityByUid) && own(ctx.identityByUid, uid) && nonEmptyStr(ctx.identityByUid[uid], 128)) return ctx.identityByUid[uid];
			if (own(metaMap, uid) && isObj(metaMap[uid]) && nonEmptyStr(metaMap[uid].identity, 128)) return metaMap[uid].identity;
			return null;
		}

		var payload = {eventId: d.eventId, grantId: d.grantId, epoch: d.epoch, sampleId: d.sampleId, candidate: d.candidate,
			verifiedPathDigest: d.verifiedPathDigest, proofId: d.proofId};
		var planId = ctx.planId || ctx.nextPlanId || (ctx.ids && ctx.ids.planId) || ('P' + digest(payload));
		var requestId = ctx.requestId || ctx.nextRequestId || (ctx.ids && ctx.ids.requestId) || ('U' + digest({planId: planId, candidate: d.candidate, sampleId: d.sampleId}));
		if (!isId(planId) || !isId(requestId)) return modelFault('INVALID_REQUEST', 'planId', 'repair', null, null);

		var oldBackup = alt(grant.backup, ctx.policy ? ctx.policy.backup : null);
		var swapBackup = polStrategy === 'backup';
		var newBackup = swapBackup ? curSys : oldBackup;
		var schema = Number(alt(ctx.schema, 2)) === 1 ? 1 : 2;
		var previewChanges = [{field: 'shunt.runner', before: 'hot', after: 'failover'}];
		if (schema === 1) {
			previewChanges.push({field: 'ssconf_basic_node', before: locFor(curSys), after: locFor(d.candidate)});
			if (swapBackup) {
				previewChanges.push({field: 'ss_failover_s4_3', before: locFor(oldBackup), after: locFor(newBackup)});
				previewChanges.push({field: 'fss_failover_node_identity', before: oldBackup, after: newBackup});
			}
		} else {
			previewChanges.push({field: 'fss_node_current', before: locFor(curSys), after: locFor(d.candidate)});
			if (swapBackup) previewChanges.push({field: 'fss_node_failover_backup', before: locFor(oldBackup), after: locFor(newBackup)});
			var curId = identFor(curSys), candId = identFor(d.candidate), bkId = identFor(oldBackup);
			if (candId !== null) {
				previewChanges.push({field: 'fss_node_current_identity', before: curId || '', after: candId});
			}
			if (swapBackup && curId !== null) {
				previewChanges.push({field: 'fss_node_failover_identity', before: bkId || '', after: curId});
			}
		}
		var previewRequest = {
			v: 1, method: 'change.preview', kind: 'request',
			data: {
				baseRevision: d.epoch.savedRevision,
				epoch: deepClone(d.epoch),
				op: 'apply',
				scope: ['shunt.apply'],
				changes: previewChanges,
				inputHandle: null,
				grantId: d.grantId
			}
		};

		var nextCtx = deepClone(ctx);
		nextCtx.nowMs = ctx.nowMs;
		nextCtx.usedProofIds = uniq((Array.isArray(ctx.usedProofIds) ? ctx.usedProofIds : []).concat([d.proofId]));
		nextCtx.submittedEventKeys = uniq((Array.isArray(ctx.submittedEventKeys) ? ctx.submittedEventKeys : []).concat([eventKey]));
		if (isObj(nextCtx.proofs) && !Array.isArray(nextCtx.proofs)) nextCtx.proofs[d.proofId] = Object.assign({}, proof, {consumed: true});
		if (!isObj(nextCtx.handoffs)) nextCtx.handoffs = {};
		nextCtx.handoffs[d.eventId] = {eventId: d.eventId, planId: planId, requestId: requestId, proofId: d.proofId,
			eventKey: eventKey, candidate: d.candidate, verifiedPathDigest: d.verifiedPathDigest, grantId: d.grantId, state: 'submitted'};

		var plan = {
			planId: planId, requestId: requestId, op: 'apply', scope: ['shunt.apply'], method: 'change.preview',
			baseRevision: d.epoch.savedRevision, changes: deepClone(previewChanges),
			candidate: d.candidate, oldSystem: curSys, newSystem: d.candidate,
			oldBackup: oldBackup, newBackup: newBackup, swapBackup: swapBackup,
			followOwners: canonicalOwners(d.followOwners), followPathDigests: followPathDigests, verifiedPathDigest: d.verifiedPathDigest,
			epoch: deepClone(d.epoch), sampleId: d.sampleId, proofId: d.proofId,
			inputDigest: digest(payload), restoreMode: 'manual', partialSwap: false
		};
		return {
			out: {eventId: d.eventId, requestId: requestId, planId: planId, decision: 'submitted', reason: 'ACCEPTED'},
			nextCtx: nextCtx, previewRequest: previewRequest, plan: plan, detail: {submitted: true, executed: 0, eventKey: eventKey, partialSwap: false}
		};
	}

	function computeHandoffEnvelope(input, ctx) {
		var env = input && input.v !== undefined ? input : makeRequest(HANDOFF_METHOD, input);
		if (!checkRequestEnvelope(env, HANDOFF_METHOD)) return faultEnvelope(HANDOFF_METHOD, 'INVALID_REQUEST', 'request', 'preview');
		if (!checkHandoffData(env.data)) return faultEnvelope(HANDOFF_METHOD, 'INVALID_REQUEST', 'data', 'preview');
		var r = handoffHealthModel({req: env.data, ctx: ctx || {}});
		if (r.fault) return faultToEnvelope(HANDOFF_METHOD, r.fault);
		return {v: 1, method: HANDOFF_METHOD, kind: 'response', data: r.out};
	}

	var EVENT_FIELDS = ['eventId', 'sampleId', 'type', 'kind', 'class', 'category', 'reason', 'decision', 'action', 'strategy', 'hits', 'candidate', 'rejected',
		'fromUid', 'toUid', 'uid', 'family', 'target', 'method', 'protocol', 'connectionDigest', 'chainDigest', 'verifiedPathDigest', 'followOwners', 'grantId',
		'policyVersion', 'epoch', 'wanEpoch', 'runEpoch', 'seq', 'monoMs', 'sampledAt', 'layer', 'result', 'latencyMs', 'switchable', 'status', 'roundId',
		'createdAtMs', 'cooldownUntilMs', 'attempts', 'verification', 'verifyResult', 'compensation', 'planId', 'requestId', 'windowLen'];
	function sanitizeHealthEvent(ev) {
		var red = redactValue(isObj(ev) ? ev : {}, null);
		var out = {};
		EVENT_FIELDS.forEach(function(k) {
			if (own(red, k) && red[k] !== undefined) out[k] = deepClone(red[k]);
		});
		out.dropCount = isUint(red.dropCount) ? red.dropCount : 0;
		return out;
	}

	function eventSize(ev) { return utf8Len(JSON.stringify(ev)); }
	function sumEventBytes(events) { return events.reduce(function(a, e) { return a + eventSize(e); }, 0); }
	function createEventLog() { return {events: [], bytes: 0, evicted: 0, merged: 0}; }
	function appendHealthEvent(logState, ev) {
		var l = isObj(logState) && Array.isArray(logState.events) ? deepClone(logState) : createEventLog();
		var clean = sanitizeHealthEvent(ev);
		var mi = -1;
		if (clean.roundId !== undefined && clean.roundId !== null) {
			for (var i = l.events.length - 1; i >= 0; i--) {
				var e = l.events[i];
				if (e.roundId === clean.roundId && e.reason === clean.reason && e['class'] === clean['class'] && e.decision === clean.decision) { mi = i; break; }
			}
		}
		if (mi !== -1) {
			var m = deepClone(l.events[mi]);
			m.dropCount = (m.dropCount || 0) + 1;
			if (isUint(clean.monoMs)) m.monoMs = clean.monoMs;
			l.events[mi] = m;
			l.merged = (l.merged || 0) + 1;
		} else {
			l.events.push(clean);
		}
		while (l.events.length > EVENT_MAX_COUNT || sumEventBytes(l.events) > EVENT_MAX_BYTES) {
			var vi = 0;
			for (var j = 0; j < l.events.length; j++) {
				var st = l.events[j].status;
				if (st !== 'pending' && st !== 'open') { vi = j; break; }
			}
			l.events.splice(vi, 1);
			l.evicted = (l.evicted || 0) + 1;
		}
		l.bytes = sumEventBytes(l.events);
		return l;
	}

	function initialHealthState(epoch, opts) {
		var o = opts || {};
		return {
			epoch: deepClone(epoch), systemUid: alt(o.systemUid, 'A:u2'),
			target: alt(o.target, null), method: alt(o.method, null),
			connectionDigest: alt(o.connectionDigest, null), chainDigest: alt(o.chainDigest, null),
			window: [], warmupSamples: [], warmupRemaining: isUint(o.warmup) ? o.warmup : WARMUP_COUNT,
			seenSampleIds: [], seenSeqKeys: [], lastSeq: null, lastMonoMs: null, lastEvalSampleId: null, lastEvalSeq: null, lastEvalMonoMs: null,
			successStreak: 0, attempts: 0, cooldownUntilMs: 0, lastActionEndMs: null,
			guardState: alt(o.guardState, 'none'), duplicates: 0, gaps: 0, resets: 0,
			log: createEventLog(), inFlight: false, restartLocked: false
		};
	}
	function resetWindowFields(st) {
		st.window = []; st.warmupSamples = []; st.warmupRemaining = WARMUP_COUNT;
		st.lastSeq = null; st.lastMonoMs = null; st.lastEvalSeq = null; st.lastEvalMonoMs = null; st.lastEvalSampleId = null;
		st.successStreak = 0; st.resets = (st.resets || 0) + 1;
	}
	function capSeen(arr) { return arr.length > 512 ? arr.slice(arr.length - 512) : arr; }

	function ingestSample(state, sample, prior) {
		var st = deepClone(state), p = {};
		Object.keys(prior || {}).forEach(function(k) { p[k] = prior[k]; });
		if (p.systemUid === undefined || p.systemUid === null) p.systemUid = st.systemUid;
		if (!p.epoch && !p.currentEpoch) p.epoch = st.epoch;
		if (p.expectedConnectionDigest === undefined && st.connectionDigest !== null) p.expectedConnectionDigest = st.connectionDigest;
		if (p.expectedChainDigest === undefined && st.chainDigest !== null) p.expectedChainDigest = st.chainDigest;
		if (p.target === undefined && st.target !== null) p.target = st.target;
		if (p.method === undefined && st.method !== null) p.method = st.method;

		var cls = classifySample(sample, p);
		var sid = isObj(sample) && typeof sample.sampleId === 'string' ? sample.sampleId : null;
		function classEvent(statusTxt) {
			var ev = {kind: 'sample_class', type: 'sample', roundId: sid || ('seq:' + String(st.lastSeq)), reason: cls.reason, status: statusTxt || 'completed'};
			if (sid !== null) ev.sampleId = sid;
			ev['class'] = cls.class;
			if (cls.category) ev.category = cls.category;
			if (isObj(sample)) {
				if (sample.seq !== undefined) ev.seq = sample.seq;
				if (sample.monoMs !== undefined) ev.monoMs = sample.monoMs;
				if (sample.layer) ev.layer = sample.layer;
				if (sample.family) ev.family = sample.family;
			}
			st.log = appendHealthEvent(st.log, ev);
		}

		if (cls.class === 'source_anomaly') {
			resetWindowFields(st);
			classEvent('completed');
			return {state: st, accepted: false, failures: 0, warmup: false, cls: cls['class'], windowResult: null, reason: cls.reason};
		}
		if (!cls.enterWindow) {
			if (cls.class === 'path_changed' || cls.class === 'target_changed' || cls.class === 'method_changed') {
				resetWindowFields(st);
				if (isObj(sample)) {
					st.connectionDigest = sample.connectionDigest; st.chainDigest = sample.chainDigest;
					st.target = sample.target; st.method = sample.method;
				}
			}
			classEvent('completed');
			return {state: st, accepted: false, failures: 0, warmup: false, cls: cls['class'], windowResult: null, reason: cls.reason};
		}

		var seqKey = [sample.epoch.bootId, String(sample.epoch.wanEpoch), String(sample.epoch.runEpoch), sample.source, String(sample.seq)].join('|');
		if (st.seenSampleIds.indexOf(sample.sampleId) !== -1 || st.seenSeqKeys.indexOf(seqKey) !== -1) {
			st.duplicates = (st.duplicates || 0) + 1;
			return {state: st, accepted: false, failures: 0, warmup: false, cls: cls['class'], windowResult: cls.windowResult, reason: 'DUPLICATE'};
		}
		if (st.lastSeq !== null && sample.seq <= st.lastSeq) {
			st.seenSampleIds = capSeen(st.seenSampleIds.concat([sample.sampleId]));
			st.seenSeqKeys = capSeen(st.seenSeqKeys.concat([seqKey]));
			st.duplicates = (st.duplicates || 0) + 1;
			return {state: st, accepted: false, failures: 0, warmup: false, cls: cls['class'], windowResult: cls.windowResult, reason: 'OUT_OF_ORDER'};
		}
		if (st.lastSeq !== null && sample.seq > st.lastSeq + 1) { resetWindowFields(st); st.gaps = (st.gaps || 0) + 1; }
		if (st.lastMonoMs !== null && sample.monoMs < st.lastMonoMs) resetWindowFields(st);

		if (st.target === null) st.target = sample.target;
		if (st.method === null) st.method = sample.method;
		if (st.connectionDigest === null) st.connectionDigest = sample.connectionDigest;
		if (st.chainDigest === null) st.chainDigest = sample.chainDigest;
		st.seenSampleIds = capSeen(st.seenSampleIds.concat([sample.sampleId]));
		st.seenSeqKeys = capSeen(st.seenSeqKeys.concat([seqKey]));
		st.lastSeq = sample.seq; st.lastMonoMs = sample.monoMs;

		if (st.warmupRemaining > 0) {
			st.warmupSamples.push(sample);
			st.warmupRemaining = st.warmupRemaining - 1;
			return {state: st, accepted: true, failures: 0, warmup: true, cls: cls['class'], windowResult: cls.windowResult, reason: 'WARMUP'};
		}
		st.window = st.window.concat([sample]).slice(-MAX_WINDOW);
		return {state: st, accepted: true, failures: cls.windowResult === 'F' ? 1 : 0, warmup: false, cls: cls['class'], windowResult: cls.windowResult, reason: 'ACCEPTED'};
	}

	function applyEpochEvent(state, ev) {
		var st = deepClone(state), t = ev.type || ev.kind || '';
		var kindLabel = (t === 'wan' || t === 'wan_change') ? 'wan' : ((t === 'core' || t === 'core_restart') ? 'core' : t);
		if (kindLabel === 'wan') {
			var nw = numVal(ev.wanEpoch !== undefined ? ev.wanEpoch : (ev.epoch && ev.epoch.wanEpoch));
			if (nw === null || (nw === st.epoch.wanEpoch && ev.force !== true)) return {state: st, applied: false, kind: kindLabel, reason: nw === st.epoch.wanEpoch ? 'SAME_WAN' : 'BAD_WAN'};
			if (nw < st.epoch.wanEpoch) return {state: st, applied: false, kind: kindLabel, reason: 'STALE_WAN_CALLBACK'};
			st.epoch.wanEpoch = nw;
			if (isUint(ev.runEpoch)) st.epoch.runEpoch = ev.runEpoch;
			resetWindowFields(st);
		} else if (kindLabel === 'core') {
			st.epoch.runEpoch = isUint(ev.runEpoch) ? ev.runEpoch : st.epoch.runEpoch + 1;
			if (ev.bootId) st.epoch.bootId = ev.bootId;
			resetWindowFields(st);
		} else {
			resetWindowFields(st);
		}
		st.inFlightStale = st.inFlight === true;
		st.log = appendHealthEvent(st.log, {kind: 'epoch', roundId: 'epoch:' + st.epoch.wanEpoch + ':' + st.epoch.runEpoch,
			reason: kindLabel.toUpperCase() + '_RESET', status: 'completed', wanEpoch: st.epoch.wanEpoch, runEpoch: st.epoch.runEpoch});
		return {state: st, applied: true, kind: kindLabel, reason: 'EPOCH_RESET'};
	}

	function arbitrateEvents(state, events) {
		function prio(e) {
			var t = e.type || e.kind || '';
			if (t === 'wan' || t === 'wan_change') return 0;
			if (t === 'core' || t === 'core_restart') return 1;
			if (t === 'sample') return 3;
			return 2;
		}
		var list = (events || []).map(function(e, i) { return {e: e, i: i}; });
		list.sort(function(a, b) { return prio(a.e) - prio(b.e) || a.i - b.i; });
		var st = deepClone(state), first = list.length ? String(prio(list[0].e)) : null, firstLabel = null;
		if (list.length) {
			var ft = list[0].e.type || list[0].e.kind || '';
			firstLabel = (ft === 'wan' || ft === 'wan_change') ? 'wan' : (ft === 'core' || ft === 'core_restart' ? 'core' : ft);
		}
		var accepted = 0, failures = 0;
		list.forEach(function(x) {
			var e = x.e, t = e.type || e.kind || '';
			if (t === 'sample') {
				var r = ingestSample(st, e.sample, e.prior || {});
				st = r.state;
				if (r.accepted && !r.warmup) { accepted++; failures += r.failures; }
			} else st = applyEpochEvent(st, e).state;
		});
		return {state: st, first: firstLabel, window: st.window.length, switches: 0, accepted: accepted, failures: failures};
	}

	function stepHealth(state, sample, opts) {
		var o = opts || {};
		var r = ingestSample(state, sample, o.prior || {}), st = r.state;
		var evalWarm = r.warmup ? (st.warmupRemaining + 1) : 0;
		var prevEvalId = st.lastEvalSampleId, prevEvalSeq = st.lastEvalSeq, prevEvalMono = st.lastEvalMonoMs;
		var evId = o.eventId || ('EV_' + String(sample.seq));
		function pack(dec, accepted, warm) {
			return {state: st, accepted: accepted, warmup: !!warm, decision: dec,
				triggers: dec.hits.length > 0 && (dec.decision === 'notify' || dec.decision === 'verify_candidate' || dec.decision === 'request_action') ? 1 : 0,
				actionRequests: dec.decision === 'request_action' ? 1 : 0, verifyRequests: dec.decision === 'verify_candidate' ? 1 : 0, cls: r.cls};
		}
		if (!r.accepted) {
			return pack({eventId: evId, decision: 'ignore', hits: [], candidate: null, reason: r.reason, rejected: [],
				cooldownUntilMs: st.cooldownUntilMs, requestId: null, successStreak: st.successStreak, attempts: st.attempts, warmupRemaining: st.warmupRemaining}, false, false);
		}
		var ctx = Object.assign({}, o.ctx || {}, {systemUid: st.systemUid, currentSample: sample});
		if (prevEvalId) ctx.lastSampleId = prevEvalId;
		if (prevEvalSeq !== null && prevEvalSeq !== undefined) ctx.lastSeq = prevEvalSeq;
		if (prevEvalMono !== null && prevEvalMono !== undefined) ctx.lastSampleMonoMs = prevEvalMono;
		if (st.lastActionEndMs !== null && st.lastActionEndMs !== undefined && ctx.lastActionEndMs === undefined) ctx.lastActionEndMs = st.lastActionEndMs;
		var rw = evaluateHealthModel({req: {
			epoch: st.epoch, policy: o.policy, window: st.window, candidates: o.candidates || [], nowMs: isUint(o.nowMs) ? o.nowMs : sample.monoMs,
			order: o.order || [st.systemUid], system: st.systemUid, cooldownUntilMs: st.cooldownUntilMs, attempts: st.attempts,
			successStreak: st.successStreak, warmupRemaining: evalWarm, eventId: evId
		}, ctx: ctx});
		if (rw.fault) {
			return pack({eventId: evId, decision: 'ignore', hits: [], candidate: null, reason: rw.fault.code, rejected: [],
				cooldownUntilMs: st.cooldownUntilMs, requestId: null, successStreak: st.successStreak, attempts: st.attempts, warmupRemaining: r.warmup ? evalWarm : st.warmupRemaining}, true, !!r.warmup);
		}
		var dec = rw.out;
		st.successStreak = dec.successStreak; st.attempts = dec.attempts; st.cooldownUntilMs = dec.cooldownUntilMs;
		st.warmupRemaining = dec.warmupRemaining; st.lastEvalSampleId = sample.sampleId;
		st.lastEvalSeq = sample.seq; st.lastEvalMonoMs = sample.monoMs;
		if (st.successStreak >= STREAK_RESET) st.restartLocked = false;
		st.log = appendHealthEvent(st.log, {kind: 'decision', eventId: dec.eventId, roundId: sample.sampleId, reason: dec.reason,
			decision: dec.decision, hits: dec.hits, candidate: dec.candidate, seq: sample.seq, monoMs: sample.monoMs, status: 'completed'});
		return pack(dec, true, !!r.warmup);
	}

	function actionCooldownSec(attemptsAfter) {
		var n = numVal(attemptsAfter);
		if (n === null || n <= 1) return 60;
		if (n === 2) return 180;
		return 300;
	}
	function cooldownFromEnd(lastEnd, attemptsAfter, unitMs) {
		var delay = actionCooldownSec(attemptsAfter);
		var mult = unitMs === false ? 1 : 1000;
		return {delaySec: delay, cooldownUntilMs: lastEnd + delay * mult};
	}
	function checkCooldown(input) {
		var i = input || {};
		var cd = isUint(i.cooldownUntilMs) ? i.cooldownUntilMs : 0;
		var now = isUint(i.nowMs) ? i.nowMs : 0;
		var okTime = now >= cd;
		var okSample = isUint(i.lastActionEndMs) ? (isUint(i.lastMonoMs) && i.lastMonoMs > i.lastActionEndMs) : true;
		var okWin = i.fullWindow !== false;
		return {eligible: okTime && okSample && okWin, remainingMs: Math.max(0, cd - now)};
	}
	function applyActionOutcome(state, outcome) {
		var st = deepClone(state), o = outcome || {};
				if (o.accepted === false || o.status === 'not_accepted' || o.status === 'rejected') {
			st.pendingAction = false;
			return {state: st, accepted: false, busy: false, counted: false, queued: 0, reason: 'ACTION_NOT_ACCEPTED'};
		}
		if (o.busy === true || o.status === 'busy') {
			st.pendingAction = false;
			return {state: st, accepted: false, busy: true, counted: false, queued: 0, reason: 'BUSY'};
		}
		var ended = o.status === 'finished' || o.status === 'completed' || o.status === 'ok' || o.status === 'failed' ||
			o.finished === true || o.executed === true || isUint(o.endMonoMs) || isUint(o.endedAtMs);
		if (!ended) {
			st.pendingAction = true; st.inFlight = true;
			return {state: st, accepted: true, busy: false, counted: false, queued: 0, reason: 'STARTED'};
		}
		var end = isUint(o.endMonoMs) ? o.endMonoMs : (isUint(o.endedAtMs) ? o.endedAtMs : (isUint(o.nowMs) ? o.nowMs : 0));
		var na = (isUint(st.attempts) ? st.attempts : 0) + 1;
		var delay = actionCooldownSec(na);
		var mult = o.unit === 's' ? 1 : 1000;
		st.attempts = na; st.cooldownUntilMs = end + delay * mult; st.lastActionEndMs = end;
		st.successStreak = 0; st.window = []; st.warmupRemaining = WARMUP_COUNT;
		st.pendingAction = false; st.inFlight = false;
		if ((o.action || st.action) === 'restart') st.restartLocked = st.restartLocked === true || na >= RESTART_MAX;
		return {state: st, accepted: true, busy: false, counted: true, executed: 1, attempts: na, delaySec: delay,
			cooldownUntilMs: st.cooldownUntilMs, restartLocked: !!st.restartLocked, reason: 'EXECUTED'};
	}
	function restorePrimaryMode(info) {
		return {mode: 'manual', autoReturn: false, requiresPreview: true, targetUid: alt(info && info.original, alt(info && info.originalSystem, null))};
	}

	function readFailoverBackup(kv, schema) {
		var sc = Number(schema) === 2 ? 2 : 1;
		var k = sc === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
		var v = kv ? kv[k] : undefined;
		if (v === undefined || v === null || v === '') return null;
		if (typeof v === 'number') return v;
		if (typeof v === 'string' && /^[0-9]+$/.test(v)) return parseInt(v, 10);
		return String(v);
	}
	function readFailoverBackupIdentity(kv, schema) {
		var sc = Number(schema) === 2 ? 2 : 1, keys = sc === 2 ? ['fss_node_failover_identity', 'fss_failover_node_identity'] : ['fss_failover_node_identity', 'ss_failover_node_identity'];
		for (var i = 0; i < keys.length; i++) {
			var v = kv ? kv[keys[i]] : null;
			if (v !== undefined && v !== null && v !== '') return String(v);
		}
		return null;
	}
	function previewClearBackup(input) {
		var i = isObj(input) ? input : {};
		var kv = isObj(i.kv) ? deepClone(i.kv) : {};
		var sc = Number(alt(i.schema, kv.fss_data_schema)) === 2 ? 2 : 1;
		var bkKey = sc === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
		var idKeys = sc === 2 ? ['fss_node_failover_identity', 'fss_failover_node_identity'] : ['fss_failover_node_identity', 'ss_failover_node_identity'];
		var changes = [{field: bkKey, before: kv[bkKey] !== undefined && kv[bkKey] !== null ? String(kv[bkKey]) : '', after: ''}];
		kv[bkKey] = '';
		for (var ki = 0; ki < idKeys.length; ki++) {
			var ik = idKeys[ki];
			var bv = kv[ik] !== undefined && kv[ik] !== null ? String(kv[ik]) : '';
			if (ki === 0 || bv !== '') {
				changes.push({field: ik, before: bv, after: ''});
				kv[ik] = '';
			}
		}
		var pol = isObj(i.policy) ? deepClone(i.policy) : null;
		var stg = pol ? normalizeStrategy(pol.strategy) : null;
		var downgraded = pol !== null && pol.mode === 'auto' && stg === 'backup';
		var nextPol = null;
		if (pol !== null) {
			nextPol = deepClone(pol);
			nextPol.backup = null;
			if (downgraded) nextPol.mode = 'notify';
		}
		return {
			schema: sc,
			changes: changes,
			nextKv: kv,
			policy: nextPol,
			modeBefore: pol ? pol.mode : null,
			modeAfter: nextPol ? nextPol.mode : null,
			strategyPreserved: pol ? (nextPol.strategy === pol.strategy) : true,
			downgradedToNotify: downgraded,
			requiresConfirm: true,
			staleId: readFailoverBackupIdentity(kv, sc) !== null
		};
	}

	function migratePolicy(input) {
		var i = isObj(input) ? input : {}, kv = isObj(i.kv) ? i.kv : i;
		function kvNum(k) { return numVal(kv[k]); }
		function hasNonEmpty(k) { return own(kv, k) && kv[k] !== null && kv[k] !== undefined && String(kv[k]) !== ''; }
		var raw = {};
		['ss_failover_enable', 'ss_failover_s4_1', 'ss_failover_s4_2', 'ss_failover_s4_3',
			'ss_failover_c1', 'ss_failover_s1', 'ss_failover_c2', 'ss_failover_s2_1', 'ss_failover_s2_2',
			'ss_failover_c3', 'ss_failover_s3_1', 'ss_failover_s3_2', 'ss_basic_interval', 'ss_failover_s5',
			'ss_basic_mode', 'fss_data_schema', 'fss_node_failover_backup', 'fss_node_failover_identity',
			'fss_failover_node_identity', 'testPeriodSec'].forEach(function(k) {
			if (own(kv, k) && kv[k] !== undefined) raw[k] = kv[k];
		});
		var hasEnable = hasNonEmpty('ss_failover_enable');
		var enable = hasEnable ? kvNum('ss_failover_enable') : null;
		var isUpgrade = i.isUpgrade === true || (i.newInstall !== true && hasEnable);

		var hasS41 = hasNonEmpty('ss_failover_s4_1');
		var rawS41 = hasS41 ? kv.ss_failover_s4_1 : null;
		var s41Valid = !hasS41 ? (!isUpgrade) : includes([0, 1, 2, '0', '1', '2', 'close', 'stop', 'restart', 'switch'], rawS41);
		var action = hasS41 ? (s41Valid ? normalizeAction(rawS41) : String(rawS41)) : 'switch';
		var shunt = i.shunt === true || String(kv.ss_basic_mode || '') === '7';

		var c1raw = own(kv, 'ss_failover_c1') && kv.ss_failover_c1 !== null && kv.ss_failover_c1 !== undefined ? String(kv.ss_failover_c1) : '0';
		var c2raw = own(kv, 'ss_failover_c2') && kv.ss_failover_c2 !== null && kv.ss_failover_c2 !== undefined ? String(kv.ss_failover_c2) : '0';
		var c3raw = own(kv, 'ss_failover_c3') && kv.ss_failover_c3 !== null && kv.ss_failover_c3 !== undefined ? String(kv.ss_failover_c3) : '0';
		var consecutive = c1raw === '1' ? kvNum('ss_failover_s1') : null;
		var countWindow = c2raw === '1' ? kvNum('ss_failover_s2_1') : null;
		var maxFailures = c2raw === '1' ? kvNum('ss_failover_s2_2') : null;
		var meanWindow = c3raw === '1' ? kvNum('ss_failover_s3_1') : null;
		var maxMeanMs = c3raw === '1' ? kvNum('ss_failover_s3_2') : null;
		var condIncomplete = (c1raw === '1' && consecutive === null) ||
			(c2raw === '1' && (countWindow === null || maxFailures === null)) ||
			(c3raw === '1' && (meanWindow === null || maxMeanMs === null));

		var hasS42 = hasNonEmpty('ss_failover_s4_2');
		var rawS42 = hasS42 ? kv.ss_failover_s4_2 : null;
		var s42Valid = !hasS42 || includes([1, 2, 3, '1', '2', '3', 'backup', 'next', 'best_latency', 'latency', 'min_latency'], rawS42);
		var strategy = hasS42 ? (s42Valid ? normalizeStrategy(rawS42) : String(rawS42)) : 'backup';

		var sc = kvNum('fss_data_schema') || numVal(i.schema) || 1;
		var rawBk = sc === 2 ? alt(kv.fss_node_failover_backup, null) : alt(kv.ss_failover_s4_3, null);
		var backup = null;
		if (i.backupUid) backup = i.backupUid;
		else if (rawBk !== null && rawBk !== undefined && String(rawBk) !== '') {
			var rs = String(rawBk);
			if (i.uidByLocator && i.uidByLocator[rs]) backup = i.uidByLocator[rs];
			else if (Array.isArray(i.nodes)) {
				for (var ni = 0; ni < i.nodes.length; ni++) if (String(i.nodes[ni].locator) === rs) { backup = i.nodes[ni].uid; break; }
			}
			if (!backup) backup = rs;
		}
		var hasIc = hasNonEmpty('ss_basic_interval');
		var ic = hasIc ? kvNum('ss_basic_interval') : null;
		var intervalClass = !hasIc ? 2 : (ic !== null ? ic : kv.ss_basic_interval);
		var hasHl = hasNonEmpty('ss_failover_s5');
		var hl = hasHl ? kvNum('ss_failover_s5') : null;
		var historyLines = !hasHl ? 2000 : (hl !== null ? hl : kv.ss_failover_s5);
		var hasTp = hasNonEmpty('testPeriodSec') || (i.testPeriodSec !== undefined && i.testPeriodSec !== null && String(i.testPeriodSec) !== '');
		var tpRaw = hasNonEmpty('testPeriodSec') ? kv.testPeriodSec : (i.testPeriodSec !== undefined ? i.testPeriodSec : null);
		var tp = hasTp ? numVal(tpRaw) : null;
		var testPeriodSec = !hasTp ? null : (tp !== null ? tp : tpRaw);

		var mode = 'notify', autoAllowed = false, reason = 'NEW_INSTALL_NOTIFY', grantId = alt(i.grantId, kv.fss4_failover_grant_id || null);
		if (hasEnable && (enable === 0 || kv.ss_failover_enable === false)) {
			mode = 'off'; reason = 'LEGACY_OFF';
		} else if (!isUpgrade) {
			mode = 'notify'; reason = 'NEW_INSTALL_NOTIFY';
		} else {
			var draft = {mode: 'auto', grantId: grantId || 'G_LEGACY', action: action, strategy: strategy, backup: backup,
				consecutive: consecutive, countWindow: countWindow, maxFailures: maxFailures, meanWindow: meanWindow, maxMeanMs: maxMeanMs,
				testPeriodSec: testPeriodSec, intervalClass: intervalClass, historyLines: historyLines};
			if (!s41Valid) reason = 'ACTION_UNKNOWN';
			else if (!s42Valid) reason = 'STRATEGY_UNKNOWN';
			else if (shunt && action === 'close') reason = 'MULTI_CLOSE_TO_NOTIFY';
			else if (shunt && action === 'restart') reason = 'MULTI_RESTART_TO_NOTIFY';
			else if (action === 'close' && i.closeConfirmed !== true && i.restoreDirectConfirmed !== true) reason = 'SINGLE_CLOSE_UNCONFIRMED';
			else if (i.scopeMatch !== true || i.grantVerified === false) reason = 'SCOPE_UNPROVEN';
			else if (condIncomplete || !policyThresholdsValid(draft)) reason = 'THRESHOLD_INVALID';
			else if (action === 'switch' && strategy === 'backup' && (!backup || backup === '')) reason = 'BACKUP_MISSING';
			else { mode = 'auto'; autoAllowed = true; reason = 'SCOPE_VERIFIED'; }
		}
		var policy = {mode: mode, grantId: mode === 'auto' ? (grantId || 'G_LEGACY') : grantId, action: action, strategy: strategy, backup: backup,
			consecutive: consecutive, countWindow: countWindow, maxFailures: maxFailures, meanWindow: meanWindow, maxMeanMs: maxMeanMs,
			testPeriodSec: testPeriodSec, intervalClass: intervalClass, historyLines: historyLines};
		return {mode: mode, autoAllowed: autoAllowed, policy: policy, raw: raw, reason: reason,
			requiresConfirm: isUpgrade && mode === 'notify' && !(hasEnable && enable === 0)};
	}

	function createHealthAdapter(opts) {
		var o = opts || {};
		function runRemote(method, req, cb) {
			if (typeof o.send !== 'function') throw new Error('health adapter requires internal send(rawJson, meta) channel');
			return o.send(JSON.stringify(req), {method: method, readOnly: method === EVAL_METHOD}).then(function(raw) {
				var obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
				if (cb) cb(null, obj);
				return obj;
			});
		}
		return {
			evaluate: function(req, cb) { return runRemote(EVAL_METHOD, req, cb); },
			evaluateLocal: function(data, ctx) { return computeEvaluateEnvelope(makeRequest(EVAL_METHOD, data), ctx || {}); },
			handoffServerLocal: function(data, serverCtx) { return computeHandoffEnvelope(makeRequest(HANDOFF_METHOD, data), serverCtx || {}); }
		};
	}

	return {
		EVAL_METHOD: EVAL_METHOD, HANDOFF_METHOD: HANDOFF_METHOD, METHOD: EVAL_METHOD,
		EPOCH_KEYS: EPOCH_KEYS.slice(), ENVELOPE_KEYS: ENVELOPE_KEYS.slice(), FAULT_KEYS: FAULT_KEYS.slice(),
		SAMPLE_KEYS: SAMPLE_KEYS.slice(), POLICY_KEYS: POLICY_KEYS.slice(), EVAL_DATA_KEYS: EVAL_DATA_KEYS.slice(), EVAL_OUT_KEYS: EVAL_OUT_KEYS.slice(),
		HANDOFF_DATA_KEYS: HANDOFF_DATA_KEYS.slice(), HANDOFF_OUT_KEYS: HANDOFF_OUT_KEYS.slice(), DECISIONS: DECISIONS.slice(),
		MAX_WINDOW: MAX_WINDOW, EVENT_MAX_COUNT: EVENT_MAX_COUNT, EVENT_MAX_BYTES: EVENT_MAX_BYTES, WARMUP_COUNT: WARMUP_COUNT,
		makeEpoch: makeEpoch, makePolicy: makePolicy, makeSample: makeSample, makeEvaluateData: makeEvaluateData, makeHandoffData: makeHandoffData,
		makeRequest: makeRequest, makeEvaluateRequest: makeEvaluateRequest, makeHandoffRequest: makeHandoffRequest,
		exactKeys: exactKeys, cleanStr: cleanStr, isUint: isUint, isId: isId, validEpoch: validEpoch, validSample: validSample, validWindowSample: validWindowSample,
		checkEvaluateData: checkEvaluateData, checkHandoffData: checkHandoffData, checkRequestEnvelope: checkRequestEnvelope,
		validateFaultData: validateFaultData, validateDecisionOut: validateDecisionOut, validateHandoffOut: validateHandoffOut, validateResponse: validateResponse,
		faultEnvelope: faultEnvelope, hasDuplicateJsonKey: hasDuplicateJsonKey, canon: canon, digest: digest, utf8Len: utf8Len,
		isSuccessResult: isSuccessResult, isFailureResult: isFailureResult, epochSameGen: epochSameGen, epochMatches: epochMatches,
		normalizeStrategy: normalizeStrategy, normalizeAction: normalizeAction, intervalRange: intervalRange, backgroundSamplingEnabled: backgroundSamplingEnabled,
		thresholdParams: thresholdParams, policyError: policyError, policyThresholdsValid: policyThresholdsValid, evaluateThresholds: evaluateThresholds, redactValue: redactValue, redactFaultPrim: redactFaultPrim,
		policyPeriodSec: policyPeriodSec, sampleTimeCheck: sampleTimeCheck, sampleAgeEligible: sampleAgeEligible, sampleIdentityMatch: sampleIdentityMatch,
		classifySample: classifySample, attributeSample: classifySample, capForType: capForType, expandNodeChain: expandNodeChain,
		candidateNodeCheck: candidateNodeCheck, selectCandidate: selectCandidate, applySwitchToRefs: applySwitchToRefs, computePostSwitch: computePostSwitch,
		effectiveSystemWindow: effectiveSystemWindow, evaluateHealthModel: evaluateHealthModel, computeHealthEvaluate: evaluateHealthModel,
		computeEvaluateEnvelope: computeEvaluateEnvelope, handoffHealthModel: handoffHealthModel, computeHealthHandoff: handoffHealthModel,
		computeHandoffEnvelope: computeHandoffEnvelope, canonicalOwners: canonicalOwners,
		sanitizeHealthEvent: sanitizeHealthEvent, createEventLog: createEventLog, appendHealthEvent: appendHealthEvent,
		initialHealthState: initialHealthState, ingestSample: ingestSample, applyEpochEvent: applyEpochEvent, arbitrateEvents: arbitrateEvents, stepHealth: stepHealth,
		actionCooldownSec: actionCooldownSec, cooldownFromEnd: cooldownFromEnd, checkCooldown: checkCooldown, applyActionOutcome: applyActionOutcome,
		restorePrimaryMode: restorePrimaryMode, migratePolicy: migratePolicy, readFailoverBackup: readFailoverBackup,
		readFailoverBackupIdentity: readFailoverBackupIdentity, previewClearBackup: previewClearBackup,
		epochStrictMatches: epochStrictMatches, createHealthAdapter: createHealthAdapter
	};
}));
