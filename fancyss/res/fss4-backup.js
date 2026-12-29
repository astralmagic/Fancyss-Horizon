/* Fancyss Horizon 4.0 backup/restore/clear client model and internal adapter (Issue #104 on #107 PR 3). */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-txn.js'), require('./fss4-change.js'));
	} else {
		root.Fss4Backup = factory(root.Fss4Txn, root.Fss4Change);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Txn, Change) {
	'use strict';

	if (!Txn) throw new Error('Fss4Backup requires Fss4Txn');
	var STAGE_METHOD = 'input.stage';
	var PREFLIGHT_METHOD = 'input.preflight';
	var PREFLIGHT_ALIAS_METHOD = 'backup.preflight';
	var PREVIEW_METHOD = 'change.preview';
	var RESTORE_SCOPE = 'backup.restore';
	var CLEAR_SCOPE = 'backup.clear';
	var SCOPE_NAMES = [RESTORE_SCOPE, CLEAR_SCOPE];
	var CLEAR_MODES = ['all', 'nodes', 'subscriptions'];
	var OPT_KEYS = ['ss_basic_fw_batch_restore', 'ss_basic_fp_reuse_dnsmasq', 'ss_basic_fp_reuse_chnroute', 'ss_basic_fp_reuse_xray', 'ss_basic_fp_reuse_airport_dns'];
	var NODE_SUMMARY_KEYS = ['locator', 'id', 'type', 'hasIdentity', 'sourceKind'];
	var SUMMARY_KEYS = ['format', 'storageSchema', 'nodeCount', 'order', 'nodes', 'current', 'failover', 'mode', 'dns', 'fallback', 'front', 'ipv6Node', 'acl', 'references', 'preferences', 'capabilities', 'oldProgram'];
	var STAGE_FORMATS = ['json', 'legacy', 'auto'];
	var STAGED_FORMATS = ['json', 'legacy'];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var FAULT_KEYS = Txn.FAULT_KEYS;
	var PLAN_KEYS = ['baseRevision', 'epoch', 'op', 'scope', 'changes', 'planId', 'inputDigest', 'effects', 'untouched', 'snapshotId', 'expiresAt', 'ttlSec'];
	var PREFLIGHT_KEYS = ['inputHandle', 'fileDigest', 'format', 'byteCount', 'pkgType', 'state', 'allowed', 'summary', 'issues', 'losses', 'quarantinedNodeIds', 'filteredKeys', 'defaultsApplied', 'businessWrites'];
	var SHA256_RE = /^[0-9a-f]{64}$/;
	var UTC_SEC_RE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$/;
	var UPLOAD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(obj, key) { return hasOwn.call(obj, key); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isId(s) { return Txn.isId(s) && s !== '.' && s !== '..'; }
	function isSha(s) { return typeof s === 'string' && SHA256_RE.test(s); }
	function isUtcSecondString(s) { return typeof s === 'string' && s.length === 20 && UTC_SEC_RE.test(s); }
	function includes(arr, v) { return arr.indexOf(v) !== -1; }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}
	function exactKeys(obj, keys) {
		if (!isObj(obj)) return false;
		var a = Object.keys(obj).sort();
		var b = keys.slice().sort();
		if (a.length !== b.length) return false;
		for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
		return true;
	}
	function validEpoch(ep) {
		if (Change && typeof Change.validateEpoch === 'function') return Change.validateEpoch(ep);
		return isObj(ep) && typeof ep.bootId === 'string' && isUint(ep.wanEpoch) && isUint(ep.runEpoch) && isUint(ep.savedRevision);
	}

	function fault(method, code, path, retry, writes, requestId, expected, observed) {
		return {
			v: 1, method: method, kind: 'error',
			data: {
				code: code, path: path, retry: retry, writes: writes,
				requestId: requestId === undefined ? null : requestId,
				expected: expected === undefined ? null : expected,
				observed: observed === undefined ? null : observed,
			},
		};
	}

	function validUploadId(s) {
		return typeof s === 'string' && UPLOAD_ID_RE.test(s) && s.indexOf('..') === -1 && s.length <= 128;
	}

	function checkEnvelopeShape(msg, method) {
		if (!exactKeys(msg, ENVELOPE_KEYS)) return false;
		if (msg.v !== 1 || msg.kind !== 'request' || msg.method !== method || !isObj(msg.data)) return false;
		return true;
	}

	function checkStageData(d) {
		var keys = Object.keys(d);
		var base = ['byteCount', 'format', 'uploadId'];
		if (keys.length < 3 || keys.length > 4) return false;
		for (var i = 0; i < keys.length; i++) {
			if (!includes(base, keys[i]) && keys[i] !== 'filename') return false;
		}
		for (var j = 0; j < base.length; j++) if (!own(d, base[j])) return false;
		if (!validUploadId(d.uploadId)) return false;
		if (!includes(STAGE_FORMATS, d.format)) return false;
		if (!isUint(d.byteCount)) return false;
		if (own(d, 'filename')) {
			if (typeof d.filename !== 'string' || d.filename.length < 1 || d.filename.length > 255) return false;
			if (d.filename === '.' || d.filename === '..' || d.filename.indexOf('..') !== -1 || /[\\/]/.test(d.filename)) return false;
		}
		return true;
	}

	function checkPreflightData(d) {
		return exactKeys(d, ['inputHandle']) && isId(d.inputHandle);
	}

	function checkPreviewData(d) {
		var reqKeys = ['baseRevision', 'epoch', 'op', 'scope', 'changes', 'inputHandle', 'grantId'];
		if (!exactKeys(d, reqKeys)) return false;
		if (!isUint(d.baseRevision) || !validEpoch(d.epoch) || d.op !== 'apply') return false;
		if (!Array.isArray(d.scope) || d.scope.length !== 1 || !includes(SCOPE_NAMES, d.scope[0])) return false;
		if (!isId(d.grantId)) return false;
		if (d.inputHandle !== null && !isId(d.inputHandle)) return false;
		if (d.scope[0] === RESTORE_SCOPE && d.inputHandle === null) return false;
		if (d.scope[0] === CLEAR_SCOPE && d.inputHandle !== null) return false;
		if (!Array.isArray(d.changes)) return false;
		if (d.scope[0] === RESTORE_SCOPE && d.changes.length !== 0) return false;
		if (d.scope[0] === CLEAR_SCOPE && d.changes.length > 1) return false;
		for (var i = 0; i < d.changes.length; i++) {
			var c = d.changes[i];
			if (!exactKeys(c, ['field', 'before', 'after'])) return false;
			if (c.field !== 'backup.clearMode' || c.before !== 'none' || !includes(CLEAR_MODES, c.after)) return false;
		}
		return true;
	}

	function validateFaultEnvelope(msg, method, expectedRequestId) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== method || msg.kind !== 'error') return false;
		return Txn.validateFaultData(msg.data, expectedRequestId === undefined ? null : expectedRequestId);
	}

	function validateStageDataOut(d) {
		if (!exactKeys(d, ['inputHandle', 'fileDigest', 'format', 'byteCount', 'expiresAt'])) return false;
		if (!isId(d.inputHandle) || !isSha(d.fileDigest) || !includes(STAGED_FORMATS, d.format) || !isUint(d.byteCount)) return false;
		return d.expiresAt === null || isUtcSecondString(d.expiresAt);
	}

	function hasForbiddenKeyDeep(obj) {
		if (Array.isArray(obj)) {
			for (var i = 0; i < obj.length; i++) if (hasForbiddenKeyDeep(obj[i])) return true;
			return false;
		}
		if (!isObj(obj)) return false;
		var keys = Object.keys(obj);
		for (var k = 0; k < keys.length; k++) {
			if (/^(password|passwd|secret|secretKey|preSharedKey|privateKey|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|token|uuid|server|url|host|grantId)$/i.test(keys[k])) return true;
			if (hasForbiddenKeyDeep(obj[keys[k]])) return true;
		}
		return false;
	}

	function validRefVal(v) {
		return typeof v === 'string' && /^(|NONE|none|follow|inherit|direct|reject|[0-9]{1,9})$/.test(v);
	}
	function validRefObj(o) {
		return exactKeys(o, ['value', 'binding']) && validRefVal(o.value) &&
			includes(['fixed', 'follow', 'inherit', 'none', 'direct', 'reject', 'empty', 'invalid'], o.binding);
	}
	function validPrefObj(o) {
		return exactKeys(o, ['present', 'effective']) && typeof o.present === 'boolean' && (o.effective === '0' || o.effective === '1');
	}
	function hasUrlString(obj) {
		if (typeof obj === 'string') return obj.indexOf('://') !== -1 || obj.indexOf('\n') !== -1 || obj.indexOf('\r') !== -1;
		if (Array.isArray(obj)) {
			for (var i = 0; i < obj.length; i++) if (hasUrlString(obj[i])) return true;
			return false;
		}
		if (isObj(obj)) {
			var ks = Object.keys(obj);
			for (var j = 0; j < ks.length; j++) if (hasUrlString(obj[ks[j]])) return true;
		}
		return false;
	}

	function validateSummaryStrict(s, pkgType) {
		if (!exactKeys(s, SUMMARY_KEYS)) return false;
		if (s.format !== 'json' && s.format !== 'legacy') return false;
		if (s.storageSchema !== '1' && s.storageSchema !== '2') return false;
		if (!isUint(s.nodeCount) || !Array.isArray(s.order) || !Array.isArray(s.nodes)) return false;
		if (s.order.length !== s.nodeCount || s.nodes.length !== s.nodeCount) return false;
		for (var i = 0; i < s.order.length; i++) {
			if (typeof s.order[i] !== 'string' || !/^[1-9][0-9]{0,8}$/.test(s.order[i])) return false;
		}
		for (var j = 0; j < s.nodes.length; j++) {
			var n = s.nodes[j];
			if (!exactKeys(n, NODE_SUMMARY_KEYS)) return false;
			if (!isUint(n.locator) || n.locator < 1 || n.id !== String(n.locator)) return false;
			if (typeof n.type !== 'string' || !/^[0-9]{1,2}$/.test(n.type)) return false;
			if (typeof n.hasIdentity !== 'boolean' || !includes(['local', 'subscribe', 'other'], n.sourceKind)) return false;
		}
		var scalarSafe = ['current', 'failover', 'mode', 'dns', 'fallback', 'front', 'ipv6Node'];
		for (var k = 0; k < scalarSafe.length; k++) {
			var sv = s[scalarSafe[k]];
			if (typeof sv !== 'string' || sv.length > 32 || !/^[A-Za-z0-9._:-]*$/.test(sv)) return false;
		}
		if (!exactKeys(s.acl, ['matchCount', 'emptyMatchCount', 'defaultMode', 'defaultPorts'])) return false;
		if (!isUint(s.acl.matchCount) || !isUint(s.acl.emptyMatchCount) || s.acl.emptyMatchCount > s.acl.matchCount) return false;
		if (typeof s.acl.defaultMode !== 'string' || !/^[A-Za-z0-9_-]{0,16}$/.test(s.acl.defaultMode)) return false;
		if (typeof s.acl.defaultPorts !== 'string' || !/^[0-9,:\-]{0,128}$/.test(s.acl.defaultPorts)) return false;

		var refs = s.references;
		if (!exactKeys(refs, ['system', 'failover', 'fallback', 'front', 'ipv6Node', 'webrtc', 'rules'])) return false;
		if (!validRefObj(refs.system) || !validRefObj(refs.failover) || !validRefObj(refs.fallback) || !validRefObj(refs.front) || !validRefObj(refs.ipv6Node)) return false;
		if (!exactKeys(refs.webrtc, ['enabled', 'action', 'node', 'ipv6']) || !validRefObj(refs.webrtc.node)) return false;
		if (typeof refs.webrtc.enabled !== 'string' || !/^[01]?$/.test(refs.webrtc.enabled) || typeof refs.webrtc.ipv6 !== 'string' || !/^[01]?$/.test(refs.webrtc.ipv6)) return false;
		if (typeof refs.webrtc.action !== 'string' || !/^[A-Za-z0-9_]{0,16}$/.test(refs.webrtc.action)) return false;
		if (!exactKeys(refs.rules, ['count', 'ipv6Modes']) || !isUint(refs.rules.count) || !isObj(refs.rules.ipv6Modes)) return false;
		var rk = Object.keys(refs.rules.ipv6Modes);
		for (var r = 0; r < rk.length; r++) {
			if (!/^[A-Za-z0-9_]{1,32}$/.test(rk[r]) || !isUint(refs.rules.ipv6Modes[rk[r]])) return false;
		}

		var prefs = s.preferences;
		if (!exactKeys(prefs, ['ipv4Only', 'optimization']) || !validPrefObj(prefs.ipv4Only) || !isObj(prefs.optimization)) return false;
		if (!exactKeys(prefs.optimization, OPT_KEYS)) return false;
		for (var o = 0; o < OPT_KEYS.length; o++) if (!validPrefObj(prefs.optimization[OPT_KEYS[o]])) return false;

		if (!exactKeys(s.capabilities, ['pkgType', 'supportedTypes', 'fullOnlyTypes']) || s.capabilities.pkgType !== pkgType) return false;
		if (!Array.isArray(s.capabilities.supportedTypes) || !Array.isArray(s.capabilities.fullOnlyTypes)) return false;
		for (var t = 0; t < s.capabilities.supportedTypes.length; t++) if (!isUint(s.capabilities.supportedTypes[t])) return false;
		for (var t2 = 0; t2 < s.capabilities.fullOnlyTypes.length; t2++) if (!isUint(s.capabilities.fullOnlyTypes[t2])) return false;

		if (!exactKeys(s.oldProgram, ['oldBinaryRecoverable', 'oldDependencies'])) return false;
		if (typeof s.oldProgram.oldBinaryRecoverable !== 'boolean' || typeof s.oldProgram.oldDependencies !== 'boolean') return false;

		if (hasForbiddenKeyDeep(s) || hasUrlString(s)) return false;
		return true;
	}

	function validatePreflightDataOut(d) {
		if (!exactKeys(d, PREFLIGHT_KEYS)) return false;
		if (!isId(d.inputHandle) || !isSha(d.fileDigest) || !includes(STAGED_FORMATS, d.format) || !isUint(d.byteCount)) return false;
		if (d.pkgType !== 'full' && d.pkgType !== 'lite') return false;
		if (!includes(['ready', 'needs_review', 'invalid'], d.state)) return false;
		if (typeof d.allowed !== 'boolean' || d.businessWrites !== 0) return false;
		if (!isObj(d.summary) || !Array.isArray(d.issues) || !Array.isArray(d.losses) || !Array.isArray(d.quarantinedNodeIds) || !Array.isArray(d.filteredKeys) || !Array.isArray(d.defaultsApplied)) return false;
		var errCount = 0, warnCount = 0;
		for (var i = 0; i < d.issues.length; i++) {
			var it = d.issues[i];
			if (!exactKeys(it, ['code', 'path', 'severity'])) return false;
			if (typeof it.code !== 'string' || !/^[A-Z0-9_]{1,64}$/.test(it.code)) return false;
			if (typeof it.path !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(it.path)) return false;
			if (it.severity !== 'error' && it.severity !== 'warning') return false;
			if (it.severity === 'error') errCount++;
			else warnCount++;
		}
		for (var l = 0; l < d.losses.length; l++) if (typeof d.losses[l] !== 'string' || !/^[A-Za-z0-9_]{1,64}$/.test(d.losses[l])) return false;
		for (var q = 0; q < d.quarantinedNodeIds.length; q++) if (typeof d.quarantinedNodeIds[q] !== 'string' || !/^[1-9][0-9]{0,8}$/.test(d.quarantinedNodeIds[q])) return false;
		for (var fk = 0; fk < d.filteredKeys.length; fk++) if (typeof d.filteredKeys[fk] !== 'string' || !/^[A-Za-z0-9_]{1,128}$/.test(d.filteredKeys[fk])) return false;
		for (var dk = 0; dk < d.defaultsApplied.length; dk++) if (typeof d.defaultsApplied[dk] !== 'string' || !/^[A-Za-z0-9_]{1,128}$/.test(d.defaultsApplied[dk])) return false;

		var expectedAllowed = errCount === 0;
		var expectedState = errCount > 0 ? 'invalid' : (warnCount > 0 ? 'needs_review' : 'ready');
		if (d.allowed !== expectedAllowed || d.state !== expectedState) return false;
		if (!validateSummaryStrict(d.summary, d.pkgType)) return false;
		return true;
	}

	function validatePlanDataOut(d) {
		if (!exactKeys(d, PLAN_KEYS)) return false;
		if (!isId(d.planId) || !isSha(d.inputDigest) || d.planId !== ('P' + d.inputDigest) || d.ttlSec !== 300) return false;
		if (!isId(d.snapshotId)) return false;
		if (!isUint(d.baseRevision) || !validEpoch(d.epoch) || d.op !== 'apply') return false;
		if (!Array.isArray(d.scope) || d.scope.length !== 1 || !includes(SCOPE_NAMES, d.scope[0])) return false;
		if (!Array.isArray(d.changes) || !Array.isArray(d.effects) || !Array.isArray(d.untouched)) return false;
		var isRestore = d.scope[0] === RESTORE_SCOPE;
		var allowedFields = isRestore ? ['backup.fileDigest', 'backup.candidateDigest'] : ['backup.clearMode', 'backup.candidateDigest'];
		if (d.changes.length !== 2) return false;
		var seen = Object.create(null);
		for (var i = 0; i < d.changes.length; i++) {
			var c = d.changes[i];
			if (!exactKeys(c, ['field', 'before', 'after']) || typeof c.field !== 'string' || !includes(allowedFields, c.field) || own(seen, c.field)) return false;
			seen[c.field] = true;
			if (typeof c.before !== 'string' || typeof c.after !== 'string') return false;
			if (c.field === 'backup.clearMode') {
				if (isRestore || c.before !== 'none' || !includes(CLEAR_MODES, c.after)) return false;
			} else if (!isSha(c.before) || !isSha(c.after)) {
				return false;
			}
		}
		if (!own(seen, 'backup.candidateDigest') || (!isRestore && !own(seen, 'backup.clearMode')) || (isRestore && !own(seen, 'backup.fileDigest'))) return false;
		for (var j = 0; j < d.effects.length; j++) {
			if (typeof d.effects[j] !== 'string' || !/^[a-z0-9_]{1,64}$/.test(d.effects[j])) return false;
		}
		if (hasUrlString(d.changes) || hasUrlString(d.effects) || hasUrlString(d.untouched)) return false;
		return d.expiresAt === null || isUtcSecondString(d.expiresAt);
	}

	function validateResponse(msg, method, expectedRequestId) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== method) return false;
		if (msg.kind === 'error') {
			if (!validateFaultEnvelope(msg, method, expectedRequestId)) return false;
			if (method === PREVIEW_METHOD && !(msg.data.retry === 'preview' || msg.data.retry === 'repair')) return false;
			return true;
		}
		if (msg.kind !== 'response') return false;
		if (method === STAGE_METHOD) return validateStageDataOut(msg.data);
		if (method === PREFLIGHT_METHOD || method === PREFLIGHT_ALIAS_METHOD) return validatePreflightDataOut(msg.data);
		if (method === PREVIEW_METHOD) return validatePlanDataOut(msg.data);
		return false;
	}

	function makeStageRequest(data) {
		return {v: 1, method: STAGE_METHOD, kind: 'request', data: data === undefined ? null : deepClone(data)};
	}
	function makePreflightRequest(inputOrData, method) {
		var m = method || PREFLIGHT_METHOD;
		var data = (typeof inputOrData === 'string') ? {inputHandle: inputOrData} : deepClone(inputOrData);
		return {v: 1, method: m, kind: 'request', data: data};
	}
	function makeRestorePreviewData(snap, inputHandle, grantId) {
		return {
			baseRevision: snap.baseRevision, epoch: deepClone(snap.epoch), op: 'apply',
			scope: [RESTORE_SCOPE], changes: [], inputHandle: inputHandle, grantId: grantId,
		};
	}
	function makeClearPreviewData(snap, grantId, clearMode) {
		var changes = clearMode ? [{field: 'backup.clearMode', before: 'none', after: clearMode}] : [];
		return {
			baseRevision: snap.baseRevision, epoch: deepClone(snap.epoch), op: 'apply',
			scope: [CLEAR_SCOPE], changes: changes, inputHandle: null, grantId: grantId,
		};
	}
	function makePreviewRequest(data) {
		return {v: 1, method: PREVIEW_METHOD, kind: 'request', data: data === undefined ? null : deepClone(data)};
	}

	// Session draft for backup.restore / backup.clear. Pure local memory: never calls send/DBus/files.
	// Selection is ONLY changed by explicit selectInput; adding a second upload never switches selection.
	function createDraftSession() {
		var staged = {};
		var selectedHandle = null;
		var scope = null;
		var clearMode = 'all';

		function addStage(stageDataOrEnvelope) {
			var d = (isObj(stageDataOrEnvelope) && own(stageDataOrEnvelope, 'v')) ? stageDataOrEnvelope.data : stageDataOrEnvelope;
			if (!validateStageDataOut(d)) return {ok: false, code: 'INVALID_RESPONSE'};
			staged[d.inputHandle] = {
				inputHandle: d.inputHandle, fileDigest: d.fileDigest, format: d.format, byteCount: d.byteCount,
			};
			return {ok: true, inputHandle: d.inputHandle, fileDigest: d.fileDigest};
		}

		function selectInput(inputHandle, expectedFileDigest) {
			if (!own(staged, inputHandle)) return {ok: false, code: 'INPUT_CHANGED'};
			if (expectedFileDigest !== undefined && expectedFileDigest !== staged[inputHandle].fileDigest) {
				return {ok: false, code: 'INPUT_CHANGED'};
			}
			selectedHandle = inputHandle;
			return {ok: true, inputHandle: selectedHandle, fileDigest: staged[selectedHandle].fileDigest};
		}

		function setScope(nextScope, nextClearMode) {
			if (!includes(SCOPE_NAMES, nextScope)) return {ok: false, code: 'SCOPE_DENIED'};
			var cm = nextClearMode || 'all';
			if (!includes(CLEAR_MODES, cm)) return {ok: false, code: 'INVALID_INPUT'};
			scope = nextScope;
			clearMode = cm;
			return {ok: true};
		}

		function buildPreviewRequest(snap, grantId) {
			if (!scope) {
				var e1 = new Error('draft scope not set');
				e1.code = 'SCOPE_DENIED';
				throw e1;
			}
			var data;
			if (scope === RESTORE_SCOPE) {
				if (!selectedHandle || !own(staged, selectedHandle)) {
					var e2 = new Error('no selected input');
					e2.code = 'INPUT_REQUIRED';
					throw e2;
				}
				data = makeRestorePreviewData(snap, selectedHandle, grantId);
			} else {
				data = makeClearPreviewData(snap, grantId, clearMode);
			}
			return makePreviewRequest(data);
		}

		function cancel() {
			selectedHandle = null;
			scope = null;
			clearMode = 'all';
			return {cancelled: true, businessWrites: 0, draftKept: false};
		}

		return {
			addStage: addStage,
			selectInput: selectInput,
			setScope: setScope,
			buildPreviewRequest: buildPreviewRequest,
			cancel: cancel,
			getSelection: function() {
				if (!selectedHandle || !own(staged, selectedHandle)) return null;
				return deepClone(staged[selectedHandle]);
			},
			getDraft: function() {
				return {scope: scope, clearMode: clearMode, inputHandle: selectedHandle, hasDraft: Boolean(scope)};
			},
			listStaged: function() {
				return Object.keys(staged).map(function(k) { return deepClone(staged[k]); });
			},
		};
	}

	function createBackupAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires an internal send(rawJson, meta) channel');
		var transport = opts.transport || opts.kind;
		var send = opts.send;
		var txnAdapter = Txn.createTxnAdapter({transport: transport, capabilities: opts.capabilities, send: send});

		function deliver(method, msg, cb, checkReq, checkResp, expectedRequestId) {
			function done(res) {
				if (typeof cb === 'function') cb(null, res);
				return res;
			}
			var probeMethod = (method === PREFLIGHT_METHOD || method === PREFLIGHT_ALIAS_METHOD) ? 'change.query' : 'change.confirm';
			var probe = Txn.probeTransport({transport: transport, capabilities: opts.capabilities, method: probeMethod});
			if (!probe.ok) {
				var perr = deepClone(probe.error);
				perr.method = method;
				return done(perr);
			}
			if (!checkReq(msg)) {
				return done(fault(method, 'INVALID_REQUEST', 'request', 'repair', 0, null, null, null));
			}
			var wire;
			try { wire = JSON.stringify(msg); } catch (e) {
				return done(fault(method, 'INVALID_REQUEST', 'request', 'repair', 0, null, null, null));
			}
			var meta = {transport: probe.transport, method: method, contentType: 'application/json', prewrite: false};
			function handleReply(reply) {
				try {
					var parsed = reply;
					if (typeof reply === 'string') {
						if (Txn.hasDuplicateJsonKey(reply)) return fault(method, 'INVALID_RESPONSE', 'response', (method === PREVIEW_METHOD ? 'preview' : 'repair'), null, expectedRequestId || null, null, null);
						parsed = JSON.parse(reply);
					}
					if (!checkResp(parsed)) return fault(method, 'INVALID_RESPONSE', 'response', (method === PREVIEW_METHOD ? 'preview' : 'repair'), null, expectedRequestId || null, null, null);
					return parsed;
				} catch (e) {
					return fault(method, 'INVALID_RESPONSE', 'response', (method === PREVIEW_METHOD ? 'preview' : 'repair'), null, expectedRequestId || null, null, null);
				}
			}
			function transportFail() {
				return fault(method, 'TRANSPORT_UNAVAILABLE', 'transport', (method === 'change.confirm' || method === 'change.query' ? 'query' : (method === PREVIEW_METHOD ? 'preview' : 'repair')), 0, expectedRequestId || null, null, null);
			}
			try {
				var reply = send(wire, meta);
				if (reply && typeof reply.then === 'function') return reply.then(handleReply, function() { return transportFail(); }).then(done);
				return done(handleReply(reply));
			} catch (e) {
				return done(transportFail());
			}
		}

		function checkStageReq(msg) {
			if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== STAGE_METHOD || msg.kind !== 'request') return false;
			return checkStageData(msg.data);
		}
		function checkPreflightReq(msg) {
			if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || (msg.method !== PREFLIGHT_METHOD && msg.method !== PREFLIGHT_ALIAS_METHOD) || msg.kind !== 'request') return false;
			return checkPreflightData(msg.data);
		}
		function checkPreviewReq(msg) {
			return checkEnvelopeShape(msg, PREVIEW_METHOD) && checkPreviewData(msg.data);
		}

		function stage(dataOrReq, cb) {
			var msg = (isObj(dataOrReq) && own(dataOrReq, 'v')) ? dataOrReq : makeStageRequest(dataOrReq);
			return deliver(STAGE_METHOD, msg, cb, checkStageReq, function(r) { return validateResponse(r, STAGE_METHOD); }, null);
		}

		function preflight(inputOrData, cb, method) {
			if (typeof cb === 'string') { method = cb; cb = arguments[2]; }
			var m = method || (isObj(inputOrData) && inputOrData.method ? inputOrData.method : PREFLIGHT_METHOD);
			if (m !== PREFLIGHT_METHOD && m !== PREFLIGHT_ALIAS_METHOD) {
				return fault(PREFLIGHT_METHOD, 'INVALID_REQUEST', 'method', 'repair', 0, null, null, null);
			}
			var msg = (isObj(inputOrData) && own(inputOrData, 'v')) ? inputOrData : makePreflightRequest(inputOrData, m);
			var actualMethod = msg && typeof msg.method === 'string' ? msg.method : m;
			return deliver(actualMethod, msg, cb, checkPreflightReq, function(r) { return validateResponse(r, actualMethod); }, null);
		}

		function preview(dataOrReq, cb) {
			var msg = (isObj(dataOrReq) && own(dataOrReq, 'v')) ? dataOrReq : makePreviewRequest(dataOrReq);
			return deliver(PREVIEW_METHOD, msg, cb, checkPreviewReq, function(r) { return validateResponse(r, PREVIEW_METHOD); }, null);
		}

		return {
			transport: transport,
			stage: stage,
			inputStage: stage,
			preflight: preflight,
			preview: preview,
			confirm: txnAdapter.confirm,
			sendConfirm: txnAdapter.confirm,
			query: txnAdapter.query,
			sendQuery: txnAdapter.query,
			queryOriginal: txnAdapter.queryOriginal,
		};
	}

	return {
		STAGE_METHOD: STAGE_METHOD,
		PREFLIGHT_METHOD: PREFLIGHT_METHOD,
		PREFLIGHT_ALIAS_METHOD: PREFLIGHT_ALIAS_METHOD,
		PREVIEW_METHOD: PREVIEW_METHOD,
		RESTORE_SCOPE: RESTORE_SCOPE,
		CLEAR_SCOPE: CLEAR_SCOPE,
		SCOPE_NAMES: deepClone(SCOPE_NAMES),
		CLEAR_MODES: deepClone(CLEAR_MODES),
		PLAN_KEYS: deepClone(PLAN_KEYS),
		PREFLIGHT_KEYS: deepClone(PREFLIGHT_KEYS),
		makeStageRequest: makeStageRequest,
		makePreflightRequest: makePreflightRequest,
		makePreviewRequest: makePreviewRequest,
		makeRestorePreviewData: makeRestorePreviewData,
		makeClearPreviewData: makeClearPreviewData,
		checkStageData: checkStageData,
		checkPreflightData: checkPreflightData,
		checkPreviewData: checkPreviewData,
		validateStageDataOut: validateStageDataOut,
		validatePreflightDataOut: validatePreflightDataOut,
		validatePlanDataOut: validatePlanDataOut,
		validateResponse: validateResponse,
		createDraftSession: createDraftSession,
		createBackupAdapter: createBackupAdapter,
		fault: fault,
	};
}));
