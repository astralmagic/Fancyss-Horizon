/* Fancyss Horizon 4.0 editor/session draft model, change.preview adapter and transport probe (Issue #107 PR 1). */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory();
	} else {
		root.Fss4Change = factory();
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function() {
	'use strict';

	var METHOD = 'change.preview';
	var SCOPE_DNS_PLAN = 'dns.plan';
	var DNS_FIELD = 'ss_basic_dns_plan';
	var TTL_SEC = 300;
	var MAX_SAFE_UINT = 9007199254740991;
	var DNS_SAVE_EFFECTS = [];
	var DNS_APPLY_EFFECTS = ['reload_dns', 'verify_udp_tcp', 'verify_query'];
	var DNS_UNTOUCHED = ['nodes', 'fallback', 'profiles', 'businessIPv6'];
	var EPOCH_KEYS = ['bootId', 'wanEpoch', 'runEpoch', 'savedRevision', 'loadedRevision', 'resourceDigest', 'capabilityDigest'];
	var REQUEST_DATA_KEYS = ['baseRevision', 'epoch', 'op', 'scope', 'changes', 'inputHandle', 'grantId'];
	var PLAN_KEYS = ['baseRevision', 'epoch', 'op', 'scope', 'changes', 'planId', 'inputDigest', 'effects', 'untouched', 'snapshotId', 'expiresAt', 'ttlSec'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var SHA256_RE = /^[0-9a-f]{64}$/;
	var UTC_SEC_RE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$/;
	var FIELD_RE = /^[A-Za-z0-9_]{1,64}$/;
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(obj, key) {
		return hasOwn.call(obj, key);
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

	function isSha256Hex(s) {
		return typeof s === 'string' && s.length === 64 && SHA256_RE.test(s);
	}

	function isUtcSecondString(s) {
		return typeof s === 'string' && s.length === 20 && UTC_SEC_RE.test(s);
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

	function deepFreeze(v) {
		if (Array.isArray(v)) {
			for (var i = 0; i < v.length; i++) deepFreeze(v[i]);
			Object.freeze(v);
		} else if (isObj(v)) {
			var keys = Object.keys(v);
			for (var j = 0; j < keys.length; j++) deepFreeze(v[keys[j]]);
			Object.freeze(v);
		}
		return v;
	}

	function deepEqual(a, b) {
		if (a === b) return true;
		if (Array.isArray(a) || Array.isArray(b)) {
			if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
			for (var i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
			return true;
		}
		if (isObj(a) && isObj(b)) {
			var ka = Object.keys(a), kb = Object.keys(b);
			if (ka.length !== kb.length) return false;
			for (var j = 0; j < ka.length; j++) {
				if (!own(b, ka[j]) || !deepEqual(a[ka[j]], b[ka[j]])) return false;
			}
			return true;
		}
		return false;
	}

	function validateEpoch(epoch) {
		if (!exactKeys(epoch, EPOCH_KEYS)) return false;
		if (typeof epoch.bootId !== 'string' || typeof epoch.resourceDigest !== 'string' || typeof epoch.capabilityDigest !== 'string') return false;
		if (!isUint(epoch.wanEpoch) || !isUint(epoch.runEpoch) || !isUint(epoch.savedRevision)) return false;
		return epoch.loadedRevision === null || isUint(epoch.loadedRevision);
	}

	// Mirrors ss_fss4_change.sh validation order and error codes/paths for data payloads.
	function checkPreviewData(data) {
		function invalid(path) {
			return {ok: false, code: 'INVALID_REQUEST', path: path, retry: 'preview'};
		}
		if (!exactKeys(data, REQUEST_DATA_KEYS)) return invalid('data');
		if (!isUint(data.baseRevision)) return invalid('baseRevision');
		if (!validateEpoch(data.epoch)) return invalid('epoch');
		if (data.op !== 'save' && data.op !== 'apply') return invalid('op');
		if (data.inputHandle !== null && !isId(data.inputHandle)) return invalid('inputHandle');
		if (data.grantId !== null && !isId(data.grantId)) return invalid('grantId');

		if (!Array.isArray(data.scope)) return invalid('scope');
		for (var s = 0; s < data.scope.length; s++) {
			if (typeof data.scope[s] !== 'string') return invalid('scope');
		}
		if (data.scope.length !== 1 || data.scope[0] !== SCOPE_DNS_PLAN) {
			var badScope = null;
			for (var bi = 0; bi < data.scope.length; bi++) {
				if (data.scope[bi] !== SCOPE_DNS_PLAN) { badScope = bi; break; }
			}
			return {ok: false, code: 'SCOPE_DENIED', path: badScope !== null ? ('scope.' + badScope) : 'scope', retry: 'preview'};
		}

		if (!Array.isArray(data.changes)) return invalid('changes');
		for (var i = 0; i < data.changes.length; i++) {
			var c = data.changes[i];
			if (!exactKeys(c, ['field', 'before', 'after']) || typeof c.field !== 'string' || typeof c.before !== 'string') {
				return invalid('changes');
			}
		}
		var seen = Object.create(null);
		for (var d = 0; d < data.changes.length; d++) {
			var f = data.changes[d].field;
			if (own(seen, f)) {
				return {ok: false, code: 'INVALID_REQUEST', path: 'changes.' + d + '.field', retry: 'preview'};
			}
			seen[f] = true;
		}
		for (var w = 0; w < data.changes.length; w++) {
			if (data.changes[w].field !== DNS_FIELD) {
				return {ok: false, code: 'SCOPE_DENIED', path: 'changes.' + w + '.field', retry: 'preview'};
			}
		}
		if (data.changes.length > 1) return invalid('changes');
		if (data.changes.length === 1 && data.changes[0].after !== '1' && data.changes[0].after !== '2') {
			return {ok: false, code: 'INVALID_INPUT', path: 'changes.0.after', retry: 'preview'};
		}
		return {ok: true};
	}

	function validatePreviewData(data) {
		return checkPreviewData(data).ok;
	}

	function faultData(code, path, retry, expected, observed) {
		return {
			code: code,
			path: path,
			retry: retry,
			writes: 0,
			requestId: null,
			expected: expected === undefined ? null : expected,
			observed: observed === undefined ? null : observed
		};
	}

	function faultEnvelope(code, path, retry, expected, observed) {
		return {v: 1, method: METHOD, kind: 'error', data: faultData(code, path, retry, expected, observed)};
	}

	function makeRequest(data) {
		return {v: 1, method: METHOD, kind: 'request', data: deepClone(data)};
	}

	// Reject duplicate object keys that JSON.parse would silently collapse.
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
				if (c === '\\') {
					pos++;
				} else if (c === '"') {
					try {
						return JSON.parse(text.slice(start, pos));
					} catch (e) {
						return null;
					}
				} else if (c.charCodeAt(0) < 0x20) {
					return null;
				}
			}
			return null;
		}
		function val() {
			ws();
			var ch = text.charAt(pos);
			if (ch === '{') {
				pos++;
				ws();
				var seen = Object.create(null), keys = [];
				if (text.charAt(pos) === '}') { pos++; return keys; }
				while (pos < len) {
					ws();
					var k = str();
					if (k === null || own(seen, k)) return null;
					seen[k] = true;
					keys.push(k);
					ws();
					if (text.charAt(pos++) !== ':') return null;
					if (val() === null) return null;
					ws();
					var sep = text.charAt(pos++);
					if (sep === '}') return keys;
					if (sep !== ',') return null;
				}
				return null;
			}
			if (ch === '[') {
				pos++;
				ws();
				if (text.charAt(pos) === ']') { pos++; return []; }
				while (pos < len) {
					if (val() === null) return null;
					ws();
					var asep = text.charAt(pos++);
					if (asep === ']') return [];
					if (asep !== ',') return null;
				}
				return null;
			}
			if (ch === '"') return str() === null ? null : [true];
			var rest = text.slice(pos);
			var m = /^(true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(rest);
			if (!m) return null;
			pos += m[0].length;
			return [true];
		}
		var root = val();
		ws();
		return root === null || pos !== len;
	}

	function selectorFieldForRole(role, schema) {
		if (role === 'system') return schema === 2 ? 'fss_node_current' : 'ssconf_basic_node';
		if (role === 'fallback') return 'ss_basic_shunt_default_node';
		if (role === 'ipv6') return 'ss_basic_proxy_ipv6_node';
		return String(role);
	}

	function createSession(savedSnapshot) {
		if (!isObj(savedSnapshot) || (savedSnapshot.schema !== 1 && savedSnapshot.schema !== 2)) {
			throw new Error('savedSnapshot.schema must be 1 or 2');
		}
		if (!isObj(savedSnapshot.kv) || !validateEpoch(savedSnapshot.epoch)) {
			throw new Error('savedSnapshot requires kv and a 7-field epoch');
		}
		var baseRevision = own(savedSnapshot, 'baseRevision') ? savedSnapshot.baseRevision : savedSnapshot.epoch.savedRevision;
		if (!isUint(baseRevision)) throw new Error('invalid baseRevision');
		if (own(savedSnapshot, 'loadedKv') && savedSnapshot.loadedKv !== null && !isObj(savedSnapshot.loadedKv)) {
			throw new Error('loadedKv must be an object when provided');
		}
		var savedKv = deepClone(savedSnapshot.kv);
		var savedDns = own(savedKv, DNS_FIELD) && savedKv[DNS_FIELD] !== null ? String(savedKv[DNS_FIELD]) : '1';
		var loadedKvIn = isObj(savedSnapshot.loadedKv) ? savedSnapshot.loadedKv : {};
		var loadedDns = own(loadedKvIn, DNS_FIELD) && loadedKvIn[DNS_FIELD] !== null ? String(loadedKvIn[DNS_FIELD]) : savedDns;
		var loadedKv = deepClone(loadedKvIn);
		loadedKv[DNS_FIELD] = loadedDns;

		var saved = deepFreeze({
			schema: savedSnapshot.schema,
			snapshotId: typeof savedSnapshot.snapshotId === 'string' ? savedSnapshot.snapshotId : ('R' + baseRevision),
			baseRevision: baseRevision,
			epoch: deepClone(savedSnapshot.epoch),
			kv: savedKv,
			loadedKv: loadedKv
		});
		var drafts = {};
		var editor = {open: false, role: null, field: null, values: {}, entryValues: {}};

		function savedValue(field) {
			if (own(saved.kv, field) && saved.kv[field] !== null && saved.kv[field] !== undefined) {
				return String(saved.kv[field]);
			}
			return field === DNS_FIELD ? '1' : '';
		}

		function effectiveValue(field) {
			return own(drafts, field) ? drafts[field].after : savedValue(field);
		}

		function setDraftField(field, value) {
			if (typeof field !== 'string' || !FIELD_RE.test(field)) throw new Error('invalid draft field');
			var val = String(value);
			if (val === savedValue(field)) {
				delete drafts[field];
			} else {
				drafts[field] = {field: field, before: savedValue(field), after: val};
			}
			return Object.keys(drafts).length;
		}

		return {
			getSavedSnapshot: function() {
				return deepClone(saved);
			},
			getLoadedValue: function(field) {
				return own(saved.loadedKv, field) ? String(saved.loadedKv[field]) : '';
			},
			hasSavedLoadedDnsDiff: function() {
				return saved.loadedKv[DNS_FIELD] !== savedValue(DNS_FIELD);
			},
			beginEditor: function(role) {
				if (typeof role !== 'string' || role === '') throw new Error('invalid editor role');
				var key = selectorFieldForRole(role, saved.schema);
				var values = {};
				values[key] = effectiveValue(key);
				editor = {open: true, role: role, field: key, values: values, entryValues: deepClone(values)};
				return this.getEditorCopy();
			},
			selectNode: function(locator) {
				if (!editor.open) throw new Error('editor is not open');
				editor.values[editor.field] = String(locator);
				return editor.values[editor.field];
			},
			setEditorValue: function(field, value) {
				if (!editor.open) throw new Error('editor is not open');
				editor.values[field] = String(value);
			},
			getEditorCopy: function() {
				return {
					open: editor.open,
					role: editor.role,
					field: editor.field,
					selection: editor.field && own(editor.values, editor.field) ? editor.values[editor.field] : null,
					values: deepClone(editor.values)
				};
			},
			getSelectorValue: function(role) {
				var key = selectorFieldForRole(role, saved.schema);
				if (editor.open && editor.field === key && own(editor.values, key)) return editor.values[key];
				return effectiveValue(key);
			},
			cancelEditor: function() {
				if (!editor.open) return false;
				editor.values = deepClone(editor.entryValues);
				editor.open = false;
				return true;
			},
			commitEditor: function() {
				if (!editor.open) return 0;
				var keys = Object.keys(editor.values);
				for (var i = 0; i < keys.length; i++) setDraftField(keys[i], editor.values[keys[i]]);
				editor.open = false;
				return Object.keys(drafts).length;
			},
			setDraftField: setDraftField,
			getSessionDraft: function() {
				return deepClone(drafts);
			},
			listDrafts: function() {
				return Object.keys(drafts).sort().map(function(k) { return deepClone(drafts[k]); });
			},
			getDraftCount: function() {
				return Object.keys(drafts).length;
			},
			revertDraft: function(field) {
				if (!own(drafts, field)) return false;
				delete drafts[field];
				return true;
			},
			discardDrafts: function() {
				drafts = {};
			},
			buildPreviewData: function(op, opts) {
				if (op !== 'save' && op !== 'apply') throw new Error('op must be save or apply');
				opts = opts || {};
				var before = savedValue(DNS_FIELD);
				var after = own(opts, 'after') ? String(opts.after) : effectiveValue(DNS_FIELD);
				var changes = after === before ? [] : [{field: DNS_FIELD, before: before, after: after}];
				return {
					baseRevision: baseRevision,
					epoch: deepClone(saved.epoch),
					op: op,
					scope: [SCOPE_DNS_PLAN],
					changes: changes,
					inputHandle: own(opts, 'inputHandle') ? opts.inputHandle : null,
					grantId: own(opts, 'grantId') ? opts.grantId : null
				};
			},
			buildPreviewRequest: function(op, opts) {
				return makeRequest(this.buildPreviewData(op, opts));
			}
		};
	}

	function probeTransport(info) {
		info = info || {};
		var transport = info.transport || info.kind || null;
		var caps = isObj(info.capabilities) ? info.capabilities : {};
		var missing = [];
		var proven = {};
		for (var i = 0; i < TRANSPORT_CAPABILITIES.length; i++) {
			var name = TRANSPORT_CAPABILITIES[i];
			proven[name] = caps[name] === true;
			if (!proven[name]) missing.push(name);
		}
		var kindOk = transport === 'http' || transport === 'ws';
		if (!kindOk || missing.length > 0) {
			return {
				ok: false,
				code: 'TRANSPORT_UNAVAILABLE',
				transport: transport,
				readAllowed: true,
				writes: 0,
				missing: kindOk ? missing : missing.concat(['transportKind']),
				capabilities: proven,
				error: faultEnvelope('TRANSPORT_UNAVAILABLE', kindOk ? ('transport.' + missing[0]) : 'transport', 'repair', true, false)
			};
		}
		return {
			ok: true,
			code: null,
			transport: transport,
			readAllowed: true,
			writes: 0,
			missing: [],
			capabilities: proven,
			allowedMethods: [METHOD],
			error: null
		};
	}

	function isPrimitiveOrNull(v) {
		return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
	}

	function validateFaultData(d) {
		if (!exactKeys(d, FAULT_KEYS)) return false;
		if (typeof d.code !== 'string' || d.code.length === 0) return false;
		if (typeof d.path !== 'string' || d.path.length === 0) return false;
		if (typeof d.retry !== 'string' || d.retry.length === 0) return false;
		if (d.writes !== 0 || d.requestId !== null) return false;
		return isPrimitiveOrNull(d.expected) && isPrimitiveOrNull(d.observed);
	}

	function validatePlanForRequest(p, reqData) {
		if (!exactKeys(p, PLAN_KEYS)) return false;
		if (p.baseRevision !== reqData.baseRevision || !isUint(p.baseRevision)) return false;
		if (!validateEpoch(p.epoch) || !deepEqual(p.epoch, reqData.epoch)) return false;
		if (p.op !== reqData.op || (p.op !== 'save' && p.op !== 'apply')) return false;
		if (!deepEqual(p.scope, reqData.scope)) return false;
		if (!deepEqual(p.changes, reqData.changes)) return false;
		var expectedEffects = reqData.op === 'apply' ? DNS_APPLY_EFFECTS : DNS_SAVE_EFFECTS;
		if (!deepEqual(p.effects, expectedEffects)) return false;
		if (!deepEqual(p.untouched, DNS_UNTOUCHED)) return false;
		if (!isId(p.snapshotId)) return false;
		if (!isSha256Hex(p.inputDigest)) return false;
		if (p.planId !== ('P' + p.inputDigest)) return false;
		if (p.ttlSec !== TTL_SEC) return false;
		return p.expiresAt === null || isUtcSecondString(p.expiresAt);
	}

	function validateResponseEnvelope(msg, reqData) {
		if (!exactKeys(msg, ['v', 'method', 'kind', 'data']) || msg.v !== 1 || msg.method !== METHOD) return false;
		if (msg.kind === 'error') return validateFaultData(msg.data);
		if (msg.kind === 'response') return validatePlanForRequest(msg.data, reqData);
		return false;
	}

	function createPreviewAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires an internal send(rawJson, meta) channel');
		var transport = opts.transport || opts.kind;
		var send = opts.send;

		function deliver(dataOrRequest, cb) {
			var result;
			try {
				result = runPreview(dataOrRequest);
			} catch (e) {
				result = faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'repair', null, null);
			}
			if (result && typeof result.then === 'function') {
				return result.then(function(v) {
					if (typeof cb === 'function') cb(null, v);
					return v;
				}, function() {
					var f = faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'repair', null, null);
					if (typeof cb === 'function') cb(null, f);
					return f;
				});
			}
			if (typeof cb === 'function') cb(null, result);
			return result;
		}

		function runPreview(dataOrRequest) {
			var probe = probeTransport({transport: transport, capabilities: opts.capabilities});
			if (!probe.ok) return probe.error;

			var msg;
			if (isObj(dataOrRequest) && own(dataOrRequest, 'v')) {
				msg = dataOrRequest;
			} else if (isObj(dataOrRequest)) {
				msg = makeRequest(dataOrRequest);
			} else {
				return faultEnvelope('INVALID_REQUEST', 'request', 'preview', null, null);
			}
			if (!exactKeys(msg, ['v', 'method', 'kind', 'data'])) return faultEnvelope('INVALID_REQUEST', 'request', 'preview', null, null);
			if (typeof msg.v !== 'number' || msg.v !== 1) return faultEnvelope('INVALID_REQUEST', 'v', 'preview', null, null);
			if (typeof msg.method !== 'string' || msg.method !== METHOD) return faultEnvelope('INVALID_REQUEST', 'method', 'preview', null, null);
			if (typeof msg.kind !== 'string' || msg.kind !== 'request') return faultEnvelope('INVALID_REQUEST', 'kind', 'preview', null, null);
			if (!isObj(msg.data)) return faultEnvelope('INVALID_REQUEST', 'data', 'preview', null, null);
			var localCheck = checkPreviewData(msg.data);
			if (!localCheck.ok) {
				return faultEnvelope(localCheck.code, localCheck.path, localCheck.retry, null, null);
			}

			// One serialized message model for both HTTP bodies and WS frames; never legacy fields/script dispatch.
			var raw;
			try {
				raw = JSON.stringify(msg);
			} catch (e) {
				return faultEnvelope('INVALID_REQUEST', 'request', 'preview', null, null);
			}
			var meta = {transport: probe.transport, method: METHOD, contentType: 'application/json', prewrite: false};
			var reqData = msg.data;

			function handleReply(reply) {
				try {
					var parsed = reply;
					if (typeof reply === 'string') {
						if (hasDuplicateJsonKey(reply)) return faultEnvelope('INVALID_RESPONSE', 'response', 'repair', null, null);
						parsed = JSON.parse(reply);
					}
					if (!validateResponseEnvelope(parsed, reqData)) return faultEnvelope('INVALID_RESPONSE', 'response', 'repair', null, null);
					return parsed;
				} catch (e) {
					return faultEnvelope('INVALID_RESPONSE', 'response', 'repair', null, null);
				}
			}

			var reply;
			try {
				reply = send(raw, meta);
			} catch (e) {
				return faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'repair', null, null);
			}
			if (reply && typeof reply.then === 'function') {
				return reply.then(handleReply, function() {
					return faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'repair', null, null);
				});
			}
			return handleReply(reply);
		}

		return {
			transport: transport,
			probe: function() {
				return probeTransport({transport: transport, capabilities: opts.capabilities});
			},
			preview: deliver,
			sendPreview: deliver
		};
	}

	return {
		METHOD: METHOD,
		SCOPE_DNS_PLAN: SCOPE_DNS_PLAN,
		DNS_FIELD: DNS_FIELD,
		TTL_SEC: TTL_SEC,
		DNS_SAVE_EFFECTS: deepClone(DNS_SAVE_EFFECTS),
		DNS_APPLY_EFFECTS: deepClone(DNS_APPLY_EFFECTS),
		DNS_UNTOUCHED: deepClone(DNS_UNTOUCHED),
		EPOCH_KEYS: deepClone(EPOCH_KEYS),
		TRANSPORT_CAPABILITIES: deepClone(TRANSPORT_CAPABILITIES),
		createSession: createSession,
		makeRequest: makeRequest,
		validateEpoch: validateEpoch,
		validatePreviewData: validatePreviewData,
		checkPreviewData: checkPreviewData,
		validateResponseEnvelope: validateResponseEnvelope,
		probeTransport: probeTransport,
		createPreviewAdapter: createPreviewAdapter,
		hasDuplicateJsonKey: hasDuplicateJsonKey,
		faultEnvelope: faultEnvelope
	};
}));
