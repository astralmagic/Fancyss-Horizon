/* Fancyss Horizon 4.0 change.confirm / change.query and #92 receipt view model (Issue #107 PR 2). */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory();
	} else {
		root.Fss4Txn = factory();
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function() {
	'use strict';

	var CONFIRM_METHOD = 'change.confirm';
	var QUERY_METHOD = 'change.query';
	var MAX_SAFE_UINT = 9007199254740991;
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var CONFIRM_DATA_KEYS = ['planId', 'requestId', 'inputDigest'];
	var QUERY_DATA_KEYS = ['requestId'];
	var RECEIPT_KEYS = ['requestId', 'state', 'savedRevision', 'loadedRevision', 'bootId', 'wanEpoch', 'runEpoch', 'components', 'guardState', 'rollback', 'nextAction', 'failure'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var RECEIPT_STATES = ['accepted', 'saved', 'loading', 'loaded', 'saved_only', 'old_running', 'failed', 'protected', 'unknown'];
	var COMPONENT_STATES = ['pending', 'unchanged', 'verified', 'restored', 'failed', 'unknown', 'skipped'];
	var LOADED_COMPONENT_STATES = ['verified', 'unchanged', 'skipped'];
	var GUARD_STATES = ['unchanged', 'active', 'restored', 'unknown'];
	var ROLLBACK_STATES = ['not_required', 'verified', 'restored', 'unavailable', 'failed', 'not_attempted'];
	var NEXT_ACTIONS = ['none', 'apply', 'query', 'reconcile', 'preview', 'repair'];
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated'];
	var QUERY_CAPABILITIES = ['authenticated', 'sameOrigin', 'queryableResponse'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(obj, key) { return hasOwn.call(obj, key); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= MAX_SAFE_UINT; }
	function isId(s) {
		return typeof s === 'string' && s.length >= 1 && s.length <= 128 &&
			s !== '.' && s !== '..' &&
			s.charAt(0) !== '\n' && s.charAt(0) !== '\r' && s.charAt(s.length - 1) !== '\n' && s.charAt(s.length - 1) !== '\r' &&
			s.indexOf('\n') === -1 && s.indexOf('\r') === -1 && ID_RE.test(s);
	}

	function exactKeys(obj, keys) {
		if (!isObj(obj)) return false;
		var actual = Object.keys(obj);
		if (actual.length !== keys.length) return false;
		for (var i = 0; i < keys.length; i++) if (!own(obj, keys[i])) return false;
		return true;
	}

	function deepClone(v) {
		if (Array.isArray(v)) {
			var arr = [];
			for (var i = 0; i < v.length; i++) arr.push(deepClone(v[i]));
			return arr;
		}
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}

	function includes(list, v) { return list.indexOf(v) !== -1; }

	// Duplicate-key aware JSON scan (same semantics as PR1; JSON.parse alone collapses duplicates).
	function hasDuplicateJsonKey(text) {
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
				pos++;
				ws();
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
				pos++;
				ws();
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

	function faultEnvelope(method, code, path, retry, writes, requestId, expected, observed) {
		return {
			v: 1,
			method: method,
			kind: 'error',
			data: {
				code: code,
				path: path,
				retry: retry,
				writes: writes,
				requestId: requestId,
				expected: expected === undefined ? null : expected,
				observed: observed === undefined ? null : observed
			}
		};
	}

	// Builders preserve all caller fields (never silently strip unknown keys); adapter validates and rejects extras.
	function makeConfirmRequest(data) {
		return {v: 1, method: CONFIRM_METHOD, kind: 'request', data: data === undefined ? null : deepClone(data)};
	}

	function makeConfirmFromPlan(plan, requestId) {
		return {v: 1, method: CONFIRM_METHOD, kind: 'request', data: {
			planId: plan && plan.planId, requestId: requestId, inputDigest: plan && plan.inputDigest
		}};
	}

	function makeQueryRequest(requestIdOrData) {
		if (isObj(requestIdOrData)) return {v: 1, method: QUERY_METHOD, kind: 'request', data: deepClone(requestIdOrData)};
		return {v: 1, method: QUERY_METHOD, kind: 'request', data: {requestId: requestIdOrData}};
	}

	// Mirrors shell fss4_txn_request_validate order, paths and codes.
	function checkConfirmDataEnvelope(msg) {
		function invalid(p) { return {ok: false, code: 'INVALID_REQUEST', path: p, retry: 'repair'}; }
		if (!exactKeys(msg, ENVELOPE_KEYS)) return invalid('request');
		if (!isUint(msg.v) || msg.v !== 1) return invalid('v');
		if (msg.method !== CONFIRM_METHOD) return invalid('method');
		if (msg.kind !== 'request') return invalid('kind');
		if (!isObj(msg.data)) return invalid('data');
		var d = msg.data;
		if (!exactKeys(d, CONFIRM_DATA_KEYS)) return invalid('data');
		if (!isId(d.planId) || d.planId.indexOf('P') !== 0) return invalid('planId');
		if (!isId(d.requestId)) return invalid('requestId');
		if (!isId(d.inputDigest)) return invalid('inputDigest');
		return {ok: true, data: {planId: d.planId, requestId: d.requestId, inputDigest: d.inputDigest}};
	}

	function checkQueryDataEnvelope(msg) {
		function invalid(p) { return {ok: false, code: 'INVALID_REQUEST', path: p, retry: 'repair'}; }
		if (!exactKeys(msg, ENVELOPE_KEYS)) return invalid('request');
		if (!isUint(msg.v) || msg.v !== 1) return invalid('v');
		if (msg.method !== QUERY_METHOD) return invalid('method');
		if (msg.kind !== 'request') return invalid('kind');
		if (!isObj(msg.data)) return invalid('data');
		if (!exactKeys(msg.data, QUERY_DATA_KEYS)) return invalid('data');
		if (!isId(msg.data.requestId)) return invalid('requestId');
		return {ok: true, data: {requestId: msg.data.requestId}};
	}

	function validateFailure(f) {
		if (f === null) return true;
		if (!exactKeys(f, ['code', 'path'])) return false;
		return typeof f.code === 'string' && f.code.length > 0 && typeof f.path === 'string' && f.path.length > 0;
	}

	function validateReceipt(r, expectedRequestId) {
		if (!exactKeys(r, RECEIPT_KEYS)) return false;
		if (!isId(r.requestId)) return false;
		if (expectedRequestId !== undefined && expectedRequestId !== null && r.requestId !== expectedRequestId) return false;
		if (!includes(RECEIPT_STATES, r.state)) return false;
		if (!isUint(r.savedRevision)) return false;
		if (r.loadedRevision !== null && !isUint(r.loadedRevision)) return false;
		if (typeof r.bootId !== 'string') return false;
		if (!isUint(r.wanEpoch) || !isUint(r.runEpoch)) return false;
		if (!isObj(r.components)) return false;
		var ckeys = Object.keys(r.components);
		if (ckeys.length < 1) return false;
		for (var i = 0; i < ckeys.length; i++) {
			if (!includes(COMPONENT_STATES, r.components[ckeys[i]])) return false;
		}
		if (!includes(GUARD_STATES, r.guardState)) return false;
		if (!includes(ROLLBACK_STATES, r.rollback)) return false;
		if (!includes(NEXT_ACTIONS, r.nextAction)) return false;
		if (!validateFailure(r.failure)) return false;
		if (r.state === 'loaded') {
			if (!(r.loadedRevision !== null && r.loadedRevision === r.savedRevision && r.nextAction === 'none')) return false;
			for (var li = 0; li < ckeys.length; li++) {
				if (!includes(LOADED_COMPONENT_STATES, r.components[ckeys[li]])) return false;
			}
		}
		return true;
	}

	function isPrimitiveOrNull(v) {
		return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
	}

	function validateFaultData(d, expectedRequestId) {
		if (!exactKeys(d, FAULT_KEYS)) return false;
		if (typeof d.code !== 'string' || d.code.length === 0) return false;
		if (typeof d.path !== 'string' || d.path.length === 0) return false;
		if (typeof d.retry !== 'string' || d.retry.length === 0) return false;
		if (d.writes !== 0 && d.writes !== null) return false;
		if (d.requestId !== null && !isId(d.requestId)) return false;
		if (expectedRequestId !== undefined && expectedRequestId !== null && d.requestId !== null && d.requestId !== expectedRequestId) return false;
		return isPrimitiveOrNull(d.expected) && isPrimitiveOrNull(d.observed);
	}

	function validateResponseEnvelope(msg, method, expectedRequestId) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== method) return false;
		if (msg.kind === 'response') return validateReceipt(msg.data, expectedRequestId);
		if (msg.kind === 'error') return validateFaultData(msg.data, expectedRequestId);
		return false;
	}

	function probeTransport(info) {
		info = info || {};
		var transport = info.transport || info.kind || null;
		var method = info.method === QUERY_METHOD ? QUERY_METHOD : CONFIRM_METHOD;
		var caps = isObj(info.capabilities) ? info.capabilities : {};
		var required = method === QUERY_METHOD ? QUERY_CAPABILITIES : TRANSPORT_CAPABILITIES;
		var missing = [];
		var proven = {};
		for (var i = 0; i < TRANSPORT_CAPABILITIES.length; i++) {
			proven[TRANSPORT_CAPABILITIES[i]] = caps[TRANSPORT_CAPABILITIES[i]] === true;
		}
		for (var j = 0; j < required.length; j++) {
			if (!proven[required[j]]) missing.push(required[j]);
		}
		var kindOk = transport === 'http' || transport === 'ws';
		if (!kindOk || missing.length > 0) {
			return {
				ok: false,
				code: 'TRANSPORT_UNAVAILABLE',
				transport: transport,
				method: method,
				readAllowed: true,
				writes: 0,
				missing: kindOk ? missing : missing.concat(['transportKind']),
				capabilities: proven,
				error: faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', kindOk ? ('transport.' + missing[0]) : 'transport', 'repair', 0, null, null, null)
			};
		}
		return {
			ok: true, code: null, transport: transport, method: method, readAllowed: true, writes: 0, missing: [],
			capabilities: proven,
			allowedMethods: method === QUERY_METHOD ? [QUERY_METHOD] : [CONFIRM_METHOD, QUERY_METHOD],
			error: null
		};
	}

	function createTxnAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires an internal send(rawJson, meta) channel');
		var transport = opts.transport || opts.kind;
		var send = opts.send;

		function invoke(method, msg, reqId, cb) {
			function deliverResult(res) {
				if (typeof cb === 'function') cb(null, res);
				return res;
			}
			var result;
			try { result = run(method, msg, reqId); } catch (e) {
				result = faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, reqId, null, null);
			}
			if (result && typeof result.then === 'function') {
				return result.then(deliverResult, function() {
					return deliverResult(faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, reqId, null, null));
				});
			}
			return deliverResult(result);
		}

		function run(method, msg, reqId) {
			var probe = probeTransport({transport: transport, capabilities: opts.capabilities, method: method});
			if (!probe.ok) {
				probe.error.method = method;
				return probe.error;
			}
			var chk = method === CONFIRM_METHOD ? checkConfirmDataEnvelope(msg) : checkQueryDataEnvelope(msg);
			if (!chk.ok) return faultEnvelope(method, chk.code, chk.path, chk.retry, 0, null, null, null);

			var wire;
			try { wire = JSON.stringify(msg); } catch (e) {
				return faultEnvelope(method, 'INVALID_REQUEST', 'request', 'repair', 0, null, null, null);
			}
			var meta = {transport: probe.transport, method: method, contentType: 'application/json', prewrite: false};
			function handleReply(reply) {
				try {
					var parsed = reply;
					if (typeof reply === 'string') {
						if (hasDuplicateJsonKey(reply)) return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'query', null, reqId, null, null);
						parsed = JSON.parse(reply);
					}
					if (!validateResponseEnvelope(parsed, method, reqId)) {
						return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'query', null, reqId, null, null);
					}
					return parsed;
				} catch (e) {
					return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'query', null, reqId, null, null);
				}
			}
			var reply;
			try { reply = send(wire, meta); } catch (e) {
				return faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, reqId, null, null);
			}
			if (reply && typeof reply.then === 'function') {
				return reply.then(handleReply, function() {
					return faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'query', null, reqId, null, null);
				});
			}
			return handleReply(reply);
		}

		function confirm(dataOrRequest, cb) {
			var msg;
			if (isObj(dataOrRequest) && own(dataOrRequest, 'v')) msg = dataOrRequest;
			else if (isObj(dataOrRequest)) msg = makeConfirmRequest(dataOrRequest);
			else msg = null;
			var reqId = (msg && isObj(msg.data) && typeof msg.data.requestId === 'string') ? msg.data.requestId : null;
			return invoke(CONFIRM_METHOD, msg, reqId, cb);
		}

		function query(requestIdOrDataOrRequest, cb) {
			var msg;
			if (isObj(requestIdOrDataOrRequest) && own(requestIdOrDataOrRequest, 'v')) msg = requestIdOrDataOrRequest;
			else msg = makeQueryRequest(requestIdOrDataOrRequest);
			var reqId = (msg && isObj(msg.data) && typeof msg.data.requestId === 'string') ? msg.data.requestId : null;
			return invoke(QUERY_METHOD, msg, reqId, cb);
		}

		return {
			transport: transport,
			probe: function() { return probeTransport({transport: transport, capabilities: opts.capabilities}); },
			confirm: confirm,
			sendConfirm: confirm,
			query: query,
			sendQuery: query,
			queryOriginal: function(requestId, cb) { return query(requestId, cb); }
		};
	}

	var COMPONENT_LABELS = {
		pending: '待加载', unchanged: '未变更', verified: '已验证', restored: '已恢复',
		failed: '失败', unknown: '未知', skipped: '已跳过'
	};
	var STATE_LABELS = {
		loaded: '已加载并验证', saved_only: '已保存，未应用', old_running: '已保存，仍在运行旧版',
		protected: '已进入保护状态', unknown: '状态未知，需人工对账', failed: '提交失败（未写入）',
		accepted: '已受理，待执行', saved: '已保存，处理中', loading: '正在加载'
	};
	var GUARD_LABELS = {unchanged: '未变化', active: '保护已激活', restored: '已恢复保护', unknown: '保护状态未知'};
	var ROLLBACK_LABELS = {
		not_required: '无需补偿', verified: '补偿已验证', restored: '已回滚并验证',
		unavailable: '补偿结果不可用', failed: '补偿失败', not_attempted: '未尝试补偿'
	};

	function uniquePush(arr, v) { if (arr.indexOf(v) === -1) arr.push(v); }

	// #92 read-only view model. Full envelopes must be exact {v:1, method: change.confirm|change.query, kind: response|error, data}.
	// Full envelopes must be exact {v:1, method: change.confirm|change.query, kind: response|error, data}.
	function receiptViewModel(receiptOrEnvelope) {
		if (!isObj(receiptOrEnvelope)) return null;
		var isEnvelope = own(receiptOrEnvelope, 'v') || own(receiptOrEnvelope, 'method') || own(receiptOrEnvelope, 'kind') || own(receiptOrEnvelope, 'data');
		var r;
		if (isEnvelope) {
			if (!exactKeys(receiptOrEnvelope, ENVELOPE_KEYS) || receiptOrEnvelope.v !== 1) return null;
			if (receiptOrEnvelope.method !== CONFIRM_METHOD && receiptOrEnvelope.method !== QUERY_METHOD) return null;
			if (receiptOrEnvelope.kind === 'response') {
				if (!validateReceipt(receiptOrEnvelope.data, null)) return null;
				r = receiptOrEnvelope.data;
			} else if (receiptOrEnvelope.kind === 'error') {
				if (!validateFaultData(receiptOrEnvelope.data, null)) return null;
				return faultViewModel(receiptOrEnvelope);
			} else {
				return null;
			}
		} else {
			r = receiptOrEnvelope;
			if (!validateReceipt(r, null)) return null;
		}

		var state = r.state;
		var loadedVerified = state === 'loaded' && r.loadedRevision !== null && r.loadedRevision === r.savedRevision;
		var compRows = Object.keys(r.components).map(function(name) {
			var st = r.components[name];
			return {name: name, status: st, label: COMPONENT_LABELS[st] || st};
		});
		var reconcileVisible = state === 'unknown' || state === 'protected' || r.nextAction === 'reconcile';
		var repairVisible = state === 'protected';
		var applyVisible = (state === 'saved_only' || state === 'old_running');
		var manualActions = [];
		switch (state) {
		case 'saved_only':
		case 'old_running':
			uniquePush(manualActions, 'apply');
			uniquePush(manualActions, 'query');
			break;
		case 'protected':
			uniquePush(manualActions, 'reconcile');
			uniquePush(manualActions, 'repair');
			uniquePush(manualActions, 'query');
			break;
		case 'unknown':
			uniquePush(manualActions, 'reconcile');
			uniquePush(manualActions, 'query');
			break;
		case 'failed':
			uniquePush(manualActions, 'preview');
			uniquePush(manualActions, 'query');
			break;
		case 'accepted':
		case 'saved':
		case 'loading':
			uniquePush(manualActions, 'query');
			break;
		default:
			uniquePush(manualActions, 'query');
			break;
		}

		return {
			kind: 'receipt',
			requestId: r.requestId,
			state: state,
			title: STATE_LABELS[state] || state,
			badge: state,
			savedRevision: r.savedRevision,
			loadedRevision: r.loadedRevision,
			loadedVerified: loadedVerified,
			isLoaded: loadedVerified,
			bootId: r.bootId,
			wanEpoch: r.wanEpoch,
			runEpoch: r.runEpoch,
			versionsText: '保存版 ' + r.savedRevision + ' / 已加载版 ' + (r.loadedRevision === null ? '未知' : r.loadedRevision),
			components: deepClone(r.components),
			componentList: compRows,
			guardState: r.guardState,
			guardActive: r.guardState === 'active',
			protection: {
				state: r.guardState,
				active: r.guardState === 'active',
				label: GUARD_LABELS[r.guardState] || r.guardState
			},
			rollback: r.rollback,
			compensation: {
				action: r.rollback,
				label: ROLLBACK_LABELS[r.rollback] || r.rollback
			},
			failure: deepClone(r.failure),
			nextAction: r.nextAction,
			autoApply: false,
			autoRetry: false,
			draftKept: !loadedVerified,
			manualOnly: true,
			manualActions: manualActions,
			queryEntry: {visible: true, method: QUERY_METHOD, requestId: r.requestId, label: '按原任务号查单'},
			reconcileEntry: {
				visible: reconcileVisible, method: QUERY_METHOD, requestId: r.requestId,
				label: state === 'protected' ? '人工对账 / 查看保护详情' : '人工对账', manual: true
			},
			repairEntry: {visible: repairVisible, action: 'repair', manual: true, label: '修复入口'},
			applyEntry: {visible: applyVisible, action: 'apply', manual: true, requiresPreview: true, label: '确认应用'}
		};
	}

	function faultViewModel(input) {
		var env = (input.kind === 'error') ? input : null;
		if (!env || !exactKeys(env, ENVELOPE_KEYS) || env.v !== 1 || (env.method !== CONFIRM_METHOD && env.method !== QUERY_METHOD)) return null;
		var d = env.data;
		if (!d || !validateFaultData(d, null)) return null;
		var rid = d.requestId;
		var inFlight = d.code === 'BUSY' && typeof d.observed === 'string' ? d.observed : null;
		var canQuery = Boolean(rid);
		return {
			kind: 'fault',
			requestId: rid,
			state: 'error',
			code: d.code,
			path: d.path,
			retry: d.retry,
			writes: d.writes,
			title: d.code === 'BUSY' ? '有任务正在写入' : ('提交未受理：' + d.code),
			savedRevision: null,
			loadedRevision: null,
			loadedVerified: false,
			isLoaded: false,
			inFlightRequestId: inFlight,
			nextAction: d.retry,
			autoApply: false,
			autoRetry: false,
			draftKept: true,
			manualOnly: true,
			manualActions: canQuery ? ['query'] : [],
			queryEntry: {visible: canQuery || Boolean(inFlight), method: QUERY_METHOD, requestId: (inFlight || rid), label: '查询原任务'},
			reconcileEntry: {visible: false, method: QUERY_METHOD, requestId: rid, label: '人工对账', manual: true},
			repairEntry: {visible: false, action: 'repair', manual: true},
			applyEntry: {visible: false, action: 'apply', manual: true, requiresPreview: true}
		};
	}

	return {
		CONFIRM_METHOD: CONFIRM_METHOD,
		QUERY_METHOD: QUERY_METHOD,
		RECEIPT_KEYS: deepClone(RECEIPT_KEYS),
		FAULT_KEYS: deepClone(FAULT_KEYS),
		RECEIPT_STATES: deepClone(RECEIPT_STATES),
		COMPONENT_STATES: deepClone(COMPONENT_STATES),
		GUARD_STATES: deepClone(GUARD_STATES),
		ROLLBACK_STATES: deepClone(ROLLBACK_STATES),
		NEXT_ACTIONS: deepClone(NEXT_ACTIONS),
		TRANSPORT_CAPABILITIES: deepClone(TRANSPORT_CAPABILITIES),
		QUERY_CAPABILITIES: deepClone(QUERY_CAPABILITIES),
		isId: isId,
		makeConfirmRequest: makeConfirmRequest,
		makeConfirmFromPlan: makeConfirmFromPlan,
		makeQueryRequest: makeQueryRequest,
		checkConfirmDataEnvelope: checkConfirmDataEnvelope,
		checkQueryDataEnvelope: checkQueryDataEnvelope,
		validateReceipt: validateReceipt,
		validateFaultData: validateFaultData,
		validateResponseEnvelope: validateResponseEnvelope,
		probeTransport: probeTransport,
		createTxnAdapter: createTxnAdapter,
		hasDuplicateJsonKey: hasDuplicateJsonKey,
		receiptViewModel: receiptViewModel,
		buildReceiptViewModel: receiptViewModel,
		faultViewModel: faultViewModel,
		faultEnvelope: faultEnvelope
	};
}));
