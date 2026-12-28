/* Fancyss Horizon 4.0 read-only refs.plan model, capability matrix and adapter (#106 PR 2 / #89). */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-txn.js'));
	} else {
		root.Fss4Refs = factory(root.Fss4Txn);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Txn) {
	'use strict';

	if (!Txn) throw new Error('Fss4Refs requires Fss4Txn');

	var METHOD = 'refs.plan';
	var OPS = ['delete', 'batch.delete', 'profile.remove', 'profile.purge', 'subscription.refresh', 'restore', 'edition.change'];
	var BINDINGS = ['fixed', 'follow', 'legacy', 'direct', 'reject', 'none', 'inherit'];
	var FRONT_MODES = ['inherit', 'none', 'fixed'];
	var FAMILIES = ['4', '6', 'both'];
	var STATUSES = ['ok', 'unchanged', 'changed', 'paused', 'blocked', 'unknown'];
	var REPAIR_ACTIONS = ['retain', 'replace', 'local', 'pause'];
	var FULL_TYPES = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
	var LITE_TYPES = [0, 1, 3, 4, 5, 8, 10];
	var LOSS_REASONS = ['CAPABILITY_LOSS', 'ACTIVE_UNSUPPORTED'];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var DATA_KEYS = ['snapshotId', 'epoch', 'op', 'subjects', 'candidateId', 'nextEdition', 'draftRefs'];
	var EPOCH_KEYS = ['bootId', 'wanEpoch', 'runEpoch', 'savedRevision', 'loadedRevision', 'resourceDigest', 'capabilityDigest'];
	var DRAFT_REF_KEYS = ['owner', 'role', 'family', 'active', 'binding', 'uid', 'locator', 'front', 'frontUid'];
	var IMPACT_KEYS = ['view', 'owner', 'role', 'family', 'path', 'status', 'reason'];
	var OUT_KEYS = ['allowed', 'impacts', 'losses', 'issues', 'requiresConfirm'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var LBL_RE = /^[A-Za-z0-9._:-]{1,64}$/;
	var CODE_RE = /^[A-Z0-9_]{1,64}$/;
	var REASON_RE = /^[A-Z0-9_]{1,64}$/;
	var SAFE_PATH_ITEM_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'queryableResponse'];
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(obj, key) { return hasOwn.call(obj, key); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function alt(a, b) { return (a === null || a === undefined || a === false) ? b : a; }
	function mget(m, k) { return (m !== null && m !== undefined && own(m, k)) ? m[k] : null; }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isEpochStr(s) { return typeof s === 'string' && s.length >= 1 && s.length <= 128 && !/[\x00-\x1f\x7f]/.test(s); }
	function isId(s) { return typeof s === 'string' && ID_RE.test(s) && s !== '.' && s !== '..'; }
	function isLbl(s) { return typeof s === 'string' && LBL_RE.test(s) && s !== '.' && s !== '..'; }
	function isPosLoc(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 1 && n <= 999999999; }
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }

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

	function nstr(v) {
		if (v === null || v === undefined) return '';
		return typeof v === 'string' ? v : String(v);
	}
	function safeLabel(v) {
		var s = nstr(v).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 64);
		return s.length > 0 ? s : 'x';
	}
	function normType(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 0 && v <= 999) return v;
		if (typeof v === 'string' && /^[0-9]{1,3}$/.test(v)) return parseInt(v, 10);
		return null;
	}
	function normLoc(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 1 && v <= 999999999) return v;
		if (typeof v === 'string' && /^[0-9]{1,9}$/.test(v) && parseInt(v, 10) >= 1) return parseInt(v, 10);
		return null;
	}
	function sensKeyText(s) {
		var parts = nstr(s).toLowerCase().split(/[^a-z0-9]+/).filter(function(x) { return x.length > 0; });
		var exact = ['password', 'passwd', 'pass', 'passphrase', 'secret', 'token', 'uuid', 'apikey', 'privatekey', 'privkey', 'psk', 'preshared', 'fmpass', 'finalmask'];
		for (var i = 0; i < parts.length; i++) {
			var p = parts[i];
			if (includes(exact, p) || /password$|passwd$|passphrase$|secret$|uuid$|token$|apikey$|privkey$|preshared$/.test(p)) return true;
		}
		return false;
	}
	function issueSensitive(code, pathRaw) {
		return sensKeyText(pathRaw) || /PASSWORD|PASSWD|TOKEN|UUID|SECRET|CREDENTIAL/.test(String(code));
	}
	function sanitizePrim(v) {
		if (v === null || v === undefined || typeof v === 'boolean') return v === undefined ? null : v;
		if (typeof v === 'number') return v;
		if (typeof v === 'string') {
			if (v.indexOf('://') !== -1 || /[\n\r]/.test(v) || /password|passwd/.test(v.toLowerCase())) return null;
			return v.slice(0, 64);
		}
		return null;
	}
	function cleanIssuePath(rawP, sens) {
		var p0 = sens ? String(rawP).split('.').map(function(seg) { return sensKeyText(seg) ? 'redacted' : seg; }).join('.') : String(rawP);
		var p1 = p0.replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128);
		return p1.length > 0 ? p1 : 'snapshot';
	}

	function isUseJson(v) {
		if (v === true || v === 1 || v === '1') return true;
		if (isObj(v)) {
			return v.v2ray_use_json === '1' || v.v2ray_use_json === true || v.v2ray_use_json === 1 ||
				v.xray_use_json === '1' || v.xray_use_json === true || v.xray_use_json === 1 ||
				v.use_json === '1' || v.use_json === true || v.use_json === 1 ||
				v.useJson === true || v.useJson === '1' || v.useJson === 1;
		}
		return false;
	}

	function l3AddrListHasV6(raw) {
		var items = nstr(raw).split(/[,;\s]+/);
		for (var i = 0; i < items.length; i++) {
			var s = items[i].replace(/\/[0-9]+$/, '').replace(/^\s+|\s+$/g, '');
			if (s.indexOf(':') !== -1 && /^[0-9A-Fa-f:.]+$/.test(s)) return true;
		}
		return false;
	}

	function l3MetaForNode(n, extras) {
		var node = isObj(n) ? n : {};
		var loc = node.locator !== undefined && node.locator !== null ? String(node.locator) : '';
		var ex = (loc && isObj(extras) && isObj(extras[loc])) ? extras[loc] : {};
		var tn = normType(node.type);
		var customProto = nstr(alt(mget(ex, 'customL3Proto'), mget(node, 'customL3Proto'))).toLowerCase();
		var isL3 = (tn === 10) || customProto === 'wireguard' || customProto === 'masque';
		if (!isL3) {
			return {isL3: false, proto: null, masqueMode: null, masqueAlpn: null, requiresUdpFront: false, v6Ready: true, mtu: null, hasFinalMask: false};
		}
		var proto = (tn === 10)
			? (nstr(alt(mget(ex, 'l3Proto'), alt(mget(node, 'l3_proto'), mget(node, 'l3Proto')))).toLowerCase() || 'wireguard')
			: customProto;
		if (proto !== 'masque') proto = 'wireguard';
		var mMode = proto === 'masque' ? (nstr(alt(mget(ex, 'masqueMode'), alt(mget(node, 'masque_mode'), mget(node, 'masqueMode')))).toLowerCase() || 'standard') : null;
		var mAlpn = proto === 'masque' ? (nstr(alt(mget(ex, 'masqueAlpn'), alt(mget(node, 'masque_alpn'), mget(node, 'masqueAlpn')))).toLowerCase() || 'h3') : null;
		var reqUdp = proto === 'wireguard' || (proto === 'masque' && mAlpn !== 'h2');
		var v6Ready = true;
		if (own(ex, 'l3V6Ready') && typeof ex.l3V6Ready === 'boolean') {
			v6Ready = ex.l3V6Ready;
		} else if (own(node, 'l3V6Ready') && typeof node.l3V6Ready === 'boolean') {
			v6Ready = node.l3V6Ready;
		} else if (tn === 10) {
			if (proto === 'masque') {
				if (mMode === 'warp') {
					var mAddr = alt(mget(ex, 'masqueLocalAddr'), alt(mget(node, 'masque_local_addr'), mget(node, 'masqueLocalAddr')));
					v6Ready = (mAddr !== null && mAddr !== undefined && nstr(mAddr) !== '') ? l3AddrListHasV6(mAddr) : false;
				} else {
					var mStack = nstr(alt(mget(ex, 'masqueIpStack'), alt(mget(node, 'masque_ip_stack'), mget(node, 'masqueIpStack')))).toLowerCase();
					if (mStack === 'v4only') v6Ready = false;
				}
			} else {
				var wAddr = alt(mget(ex, 'wgLocalAddr'), alt(mget(node, 'wg_local_addr'), mget(node, 'wgLocalAddr')));
				v6Ready = (wAddr !== null && wAddr !== undefined && nstr(wAddr) !== '') ? l3AddrListHasV6(wAddr) : false;
			}
		}
		var mtuRaw = alt(mget(ex, 'wgMtu'), alt(mget(node, 'wg_mtu'), mget(node, 'wgMtu')));
		var mtu = (mtuRaw !== null && mtuRaw !== undefined && /^[0-9]+$/.test(nstr(mtuRaw))) ? parseInt(nstr(mtuRaw), 10) : null;
		var fmMode = nstr(alt(mget(ex, 'wgFmMode'), alt(mget(node, 'wg_fm_mode'), mget(node, 'wgFmMode')))).toLowerCase();
		var hasFm = ex.l3HasFm === true || node.l3HasFm === true ||
			(proto === 'wireguard' && fmMode !== '' && fmMode !== '0') ||
			nstr(alt(mget(node, 'l3_finalmask_json'), mget(node, 'l3FinalmaskJson'))) !== '';
		return {
			isL3: true,
			proto: proto,
			masqueMode: mMode,
			masqueAlpn: mAlpn,
			requiresUdpFront: reqUdp,
			v6Ready: v6Ready,
			mtu: mtu,
			hasFinalMask: hasFm
		};
	}

	function capForType(t, obfs0, ed, au, useJson0) {
		var obfs = alt(obfs0, '').toString();
		var tn = normType(t);
		var inFull = includes(FULL_TYPES, tn);
		var inLite = includes(LITE_TYPES, tn);
		var inPkg = ed === 'lite' ? inLite : inFull;
		var ssOk = (obfs === '' || obfs === '0' || obfs === 'http');
		var customJson = isUseJson(useJson0);
		if (inFull && inPkg && tn !== null) {
			var res = {
				save: true,
				run: true,
				shunt: (tn === 0 && ssOk) || includes([3, 4, 5, 8, 10], tn),
				front: (tn === 0 && ssOk) || includes([3, 4, 5, 8], tn),
				udp: tn === 6 ? false : (tn === 9 ? au === '1' : true),
				share: !customJson,
			};
			if (customJson) res.shareReason = 'UNSUPPORTED_SHARE';
			return res;
		}
		return {save: false, run: false, shunt: false, front: false, udp: false, share: false};
	}

	function capabilityMatrix(ed, au) {
		var out = {};
		[0, 1, 3, 4, 5, 6, 7, 8, 9, 10].forEach(function(t) {
			out[String(t)] = capForType(t, '0', ed, au);
		});
		return out;
	}

	function nodeCap(n, extras, ed, au) {
		var ex = mget(extras, String(n.locator)) || {};
		var cap = capForType(n.type === undefined ? null : n.type, alt(mget(ex, 'ssObfs'), ''), ed, au, isUseJson(n) || isUseJson(ex));
		if (l3MetaForNode(n, extras).isL3) {
			cap.front = false;
		}
		return cap;
	}
	function frontCapAt(g, loc) {
		return nodeCap(g.byLoc[String(loc)] || {type: null}, g.extras, g.edition, g.anytlsUdp).front;
	}

	function repairOptions(op, active) {
		if (op === 'profile.remove') return ['retain', 'local', 'pause'];
		if (op === 'profile.purge') return ['replace', 'local', 'pause', 'retain'];
		if (op === 'subscription.refresh') return ['replace', 'local', 'pause', 'retain'];
		if (op === 'delete' || op === 'batch.delete') return ['replace', 'pause', 'retain'];
		return ['retain', 'replace', 'pause'];
	}

	function makeMap() { return Object.create(null); }

	function keyOfLoc(g, loc) {
		var n = mget(g.byLoc, String(loc));
		var u = n ? alt(n.uid, null) : null;
		if (u !== null && typeof u === 'string' && ID_RE.test(u)) return u;
		return 'loc:' + String(loc);
	}
	function safeIssuePath(g, loc) {
		var p = 'nodes.' + keyOfLoc(g, loc);
		return /^[A-Za-z0-9_.:-]{1,128}$/.test(p) ? p : ('nodes.loc.' + String(loc));
	}
	function safeRefPath(r) {
		var q = ('refs.' + safeLabel(r.owner) + '.' + safeLabel(r.role) + '.' + String(r.family))
			.replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128);
		return q.length > 0 ? q : 'refs.unknown';
	}

	function makeGraph(view, roleBindings, anytlsUdp, edition, useRb) {
		var nodes = alt(view.nodes, []) || [];
		var refs = alt(view.refs, []) || [];
		var byLoc = makeMap(), byUid = makeMap(), refByKey = makeMap();
		nodes.forEach(function(n) { byLoc[String(n.locator)] = n; });
		nodes.forEach(function(n) {
			if (typeof n.uid === 'string' && n.uid.length > 0) byUid[n.uid] = n;
		});
		refs.forEach(function(r) { refByKey[r.owner + '|' + r.role + '|' + r.family] = r; });
		var sysRef = null, defRef = null, i;
		for (i = 0; i < refs.length; i++) {
			if (refs[i].role === 'system' && refs[i].owner === 'sys') { sysRef = refs[i]; break; }
		}
		if (!sysRef) {
			for (i = 0; i < refs.length; i++) {
				if (refs[i].role === 'system') { sysRef = refs[i]; break; }
			}
		}
		for (i = 0; i < refs.length; i++) {
			if (refs[i].role === 'fallback' && refs[i].owner === 'def') { defRef = refs[i]; break; }
		}
		if (!defRef) {
			for (i = 0; i < refs.length; i++) {
				if (refs[i].role === 'fallback') { defRef = refs[i]; break; }
			}
		}
		return {
			nodes: nodes, refs: refs,
			extras: alt(view.extras, {}) || {}, fronts: alt(view.fronts, {}) || {},
			kvFlags: alt(view.kvFlags, {}) || {}, roleBindings: alt(roleBindings, {}) || {},
			anytlsUdp: anytlsUdp, edition: edition, useRb: !!useRb,
			byLoc: byLoc, byUid: byUid, refByKey: refByKey, sysRef: sysRef, defRef: defRef,
		};
	}

	function targetInfo(g, r, depth) {
		var b = alt(r.binding, '');
		if (b === 'fixed') {
			var loc = r.locator;
			if (loc === null || loc === undefined || typeof loc !== 'number') {
				return {kind: 'unresolved', loc: null, code: 'REFERENCE_DANGLING', expected: null, observed: null};
			}
			var u = alt(r.uid, null);
			var nL = mget(g.byLoc, String(loc));
			var rb = g.useRb ? mget(g.roleBindings, r.owner + '|' + r.role + '|' + r.family) : null;
			if (u !== null && typeof u === 'string' && u.length > 0) {
				var nU = mget(g.byUid, u);
				if (!nU) {
					return {
						kind: 'unresolved', loc: loc,
						code: (nL && nL.uid !== null && nL.uid !== undefined) ? 'IDENTITY_MISMATCH' : 'REFERENCE_DANGLING',
						expected: u, observed: (nL && nL.uid !== null && nL.uid !== undefined) ? String(nL.uid) : null,
					};
				}
				if (nU.state === 'invalid') {
					return {kind: 'unresolved', loc: nU.locator, code: 'REFERENCE_DANGLING', expected: null, observed: null};
				}
				if (nU.state !== null && nU.state !== undefined && nU.state !== 'ready') {
					return {kind: 'unresolved', loc: nU.locator, code: 'REFERENCE_PENDING', expected: null, observed: null};
				}
				if (rb !== null && rb !== undefined && typeof rb === 'string' && rb.length > 0 && nU.uid !== null && nU.uid !== undefined && rb !== nU.uid) {
					return {kind: 'unresolved', loc: nU.locator, code: 'IDENTITY_MISMATCH', expected: rb, observed: String(nU.uid)};
				}
				return {kind: 'node', loc: nU.locator, code: null, expected: null, observed: null};
			}
			if (!nL || nL.state === 'invalid') {
				return {kind: 'unresolved', loc: loc, code: 'REFERENCE_DANGLING', expected: null, observed: null};
			}
			if (rb !== null && rb !== undefined && typeof rb === 'string' && rb.length > 0 && alt(nL.uid, null) !== rb) {
				return {
					kind: 'unresolved', loc: loc, code: 'IDENTITY_MISMATCH', expected: rb,
					observed: (nL.uid !== null && nL.uid !== undefined) ? String(nL.uid) : ('loc:' + String(loc)),
				};
			}
			if (nL.state !== null && nL.state !== undefined && nL.state !== 'ready') {
				return {kind: 'unresolved', loc: loc, code: 'REFERENCE_PENDING', expected: null, observed: null};
			}
			return {kind: 'node', loc: nL.locator, code: null, expected: null, observed: null};
		}
		if (b === 'follow') {
			var sys = alt(g.sysRef, null);
			if (!sys || depth >= 6 || (sys.owner === r.owner && sys.role === r.role && sys.family === r.family)) {
				return {kind: 'unresolved', loc: null, code: 'REFERENCE_DANGLING', expected: null, observed: null};
			}
			var st = targetInfo(g, sys, depth + 1);
			if (st.kind === 'node') return {kind: 'node', loc: st.loc, code: null, expected: null, observed: null};
			return {kind: 'unresolved', loc: st.loc, code: alt(st.code, 'REFERENCE_DANGLING'), expected: alt(st.expected, null), observed: alt(st.observed, null)};
		}
		if (b === 'legacy') {
			var ll = mget(g.kvFlags, 'legacySysLoc');
			ll = alt(ll, null);
			var ln = (ll !== null && typeof ll === 'number') ? mget(g.byLoc, String(ll)) : null;
			if (ll !== null && typeof ll === 'number' && ln) {
				if (ln.state === 'invalid') {
					return {kind: 'unresolved', loc: ll, code: 'REFERENCE_DANGLING', expected: null, observed: null};
				}
				if (ln.state !== null && ln.state !== undefined && ln.state !== 'ready') {
					return {kind: 'unresolved', loc: ll, code: 'REFERENCE_PENDING', expected: null, observed: null};
				}
				return {kind: 'node', loc: ln.locator, code: null, expected: null, observed: null};
			}
			return {kind: 'none', loc: null, code: null, expected: null, observed: null};
		}
		if (b === 'inherit') {
			var mk = r.family === '6' ? (r.owner + '|' + r.role + '|4') : null;
			var mr = mk !== null ? mget(g.refByKey, mk) : null;
			if (mk !== null && mr && depth < 6 && (mr.owner !== r.owner || mr.role !== r.role || mr.family !== r.family)) {
				return targetInfo(g, mr, depth + 1);
			}
			var sys2 = alt(g.sysRef, null);
			if (sys2 && depth < 6 && (sys2.owner !== r.owner || sys2.role !== r.role || sys2.family !== r.family)) {
				return targetInfo(g, sys2, depth + 1);
			}
			return {kind: 'none', loc: null, code: null, expected: null, observed: null};
		}
		return {kind: 'none', loc: null, code: null, expected: null, observed: null};
	}

	function parseDialer(raw) {
		var d = nstr(alt(raw, '')).replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, '');
		var dl = d.toLowerCase();
		if (dl === '' || dl === 'none' || dl === '0' || dl === 'inherit' || dl === 'direct') return {stop: true, loc: null, invalid: false};
		if (/^[0-9]{1,9}$/.test(d)) {
			var n = parseInt(d, 10);
			if (n <= 0) return {stop: false, loc: null, invalid: true};
			return {stop: false, loc: n, invalid: false};
		}
		return {stop: false, loc: null, invalid: true};
	}

	function resolveFixedFront(g, r) {
		var fu = alt(r.frontUid, null);
		var fmInfo = mget(g.fronts, r.owner + '|' + r.role + '|' + r.family);
		if (fu !== null && typeof fu === 'string' && fu.length > 0) {
			var fn = mget(g.byUid, fu);
			if (!fn || fn.state === 'invalid') {
				if (fmInfo && fmInfo.loc !== null && fmInfo.loc !== undefined) {
					var fOcc = mget(g.byLoc, String(fmInfo.loc));
					if (fOcc && fOcc.state !== 'invalid' && fOcc.uid !== null && fOcc.uid !== undefined && fOcc.uid !== fu) {
						return {loc: null, ident: null, code: 'IDENTITY_MISMATCH'};
					}
				}
				return {loc: null, ident: null, code: 'FRONT_DANGLING'};
			}
			if (fn.state !== null && fn.state !== undefined && fn.state !== 'ready') {
				return {loc: null, ident: null, code: 'FRONT_PENDING'};
			}
			return {loc: fn.locator, ident: null, code: null};
		}
		if (fmInfo && fmInfo.loc !== null && fmInfo.loc !== undefined) {
			var fnL = mget(g.byLoc, String(fmInfo.loc));
			if (!fnL || fnL.state === 'invalid') return {loc: null, ident: null, code: 'FRONT_DANGLING'};
			var fIdent = alt(fmInfo.ident, '');
			if (fIdent !== '' && alt(fnL.identity, null) !== fIdent) return {loc: null, ident: null, code: 'IDENTITY_MISMATCH'};
			if (fnL.state !== null && fnL.state !== undefined && fnL.state !== 'ready') return {loc: null, ident: null, code: 'FRONT_PENDING'};
			return {loc: fnL.locator, ident: null, code: null};
		}
		return {loc: null, ident: null, code: 'FRONT_DANGLING'};
	}

	function frontFirst(g, r, landingLoc) {
		var fm = alt(r.front, 'inherit');
		if (fm === 'none') return {loc: null, ident: null, code: null};
		if (fm === 'fixed') return resolveFixedFront(g, r);
		if (fm === 'inherit') {
			var r4 = (r.role === 'service' && r.family === '6' && r.binding === 'inherit')
				? mget(g.refByKey, r.owner + '|' + r.role + '|4') : null;
			if (r4 && r4.front === 'fixed') return resolveFixedFront(g, r4);
			if (r4 && r4.front === 'none') return {loc: null, ident: null, code: null};
			var exL = mget(g.extras, String(landingLoc)) || {};
			var dRaw = alt(exL.dialerRaw, '');
			var dp = parseDialer(dRaw);
			if (!dp.invalid && !dp.stop) {
				var di = alt(exL.dialerIdent, null);
				return {loc: dp.loc, ident: (di !== null && di !== '') ? di : null, code: null};
			}
			if (dp.invalid) return {loc: null, ident: null, code: 'INVALID_FRONT_TARGET'};
			return {loc: null, ident: null, code: null};
		}
		return {loc: null, ident: null, code: null};
	}

	function walkLoop(g, seq0, cur0, expIdent0) {
		var seq = seq0.slice();
		var cur = cur0, expIdent = expIdent0;
		while (cur !== null && cur !== undefined) {
			var ix = seq.indexOf(cur);
			if (ix !== -1) {
				return {code: 'CHAIN_CYCLE', seq: seq, cycle: seq.slice(ix).concat([cur]).map(function(l) { return keyOfLoc(g, l); })};
			}
			var cn = mget(g.byLoc, String(cur));
			if (!cn || cn.state === 'invalid') return {code: 'FRONT_DANGLING', seq: seq, cycle: []};
			if (expIdent !== null && expIdent !== undefined && expIdent !== '' && alt(cn.identity, null) !== expIdent) {
				return {code: 'IDENTITY_MISMATCH', seq: seq, cycle: []};
			}
			if (cn.state !== null && cn.state !== undefined && cn.state !== 'ready') return {code: 'FRONT_PENDING', seq: seq, cycle: []};
			if (l3MetaForNode(cn, g.extras).isL3) return {code: 'L3_FRONT_DISALLOWED', seq: seq, cycle: []};
			seq.push(cur);
			if (seq.length > 8) return {code: 'CHAIN_DEPTH', seq: seq.slice(0, 8), cycle: []};
			var exC = mget(g.extras, String(cur)) || {};
			var dp = parseDialer(alt(exC.dialerRaw, ''));
			if (dp.invalid) return {code: 'INVALID_FRONT_TARGET', seq: seq, cycle: []};
			if (dp.stop) return {code: null, seq: seq, cycle: []};
			var ndi0 = alt(exC.dialerIdent, null);
			cur = dp.loc;
			expIdent = (ndi0 !== null && ndi0 !== '') ? ndi0 : null;
		}
		return {code: null, seq: seq, cycle: []};
	}

	function walkChain(g, landingLoc, first) {
		var ln = mget(g.byLoc, String(landingLoc));
		if (!ln || ln.state === 'invalid') return {code: 'REFERENCE_DANGLING', seq: [landingLoc], cycle: []};
		if (first.code !== null && first.code !== undefined) return {code: first.code, seq: [landingLoc], cycle: []};
		return walkLoop(g, [landingLoc], first.loc, first.ident);
	}

	function expandRefChain(g, r) {
		var t = targetInfo(g, r, 0);
		if (t.kind === 'none') {
			return {code: t.code, kind: 'none', loc: null, seq: [], path: [], cycle: [], expected: t.expected, observed: t.observed};
		}
		if (t.loc === null || t.loc === undefined) {
			return {code: alt(t.code, 'REFERENCE_DANGLING'), kind: 'unresolved', loc: null, seq: [], path: [], cycle: [], expected: t.expected, observed: t.observed};
		}
		if (t.kind === 'unresolved') {
			return {code: t.code, kind: 'unresolved', loc: t.loc, seq: [t.loc], path: ['loc:' + String(t.loc)], cycle: [], expected: t.expected, observed: t.observed};
		}
		var f = frontFirst(g, r, t.loc);
		var w = walkChain(g, t.loc, f);
		var rev = w.seq.slice().reverse();
		return {
			code: w.code, kind: 'node', loc: t.loc, seq: w.seq,
			path: rev.map(function(l) { return keyOfLoc(g, l); }).slice(0, 8),
			cycle: w.cycle, expected: t.expected, observed: t.observed,
		};
	}

	function walkNodeFronts(g, landingLoc) {
		return walkChain(g, landingLoc, frontFirst(g, {front: 'inherit', owner: '', role: '', family: '4', frontUid: null}, landingLoc));
	}

	function expandNodeChain(view, landingLoc, anytlsUdp, edition) {
		var g = makeGraph(view, {}, anytlsUdp, edition, false);
		var w = walkNodeFronts(g, landingLoc);
		var p = w.seq.slice().reverse().map(function(l) { return keyOfLoc(g, l); }).slice(0, 8);
		return {code: w.code, path: p, nodes: p, cycle: w.cycle.slice(0, 8)};
	}

	function effectiveFront(view, r, anytlsUdp, edition) {
		var g = makeGraph(view, {}, anytlsUdp, edition, false);
		var t = targetInfo(g, r, 0);
		if (t.loc === null || t.loc === undefined) return {effective: null, front: alt(r.front, 'inherit'), collapsed: false};
		var f = frontFirst(g, r, t.loc);
		return {effective: f.code === null ? f.loc : null, front: alt(r.front, 'inherit'), collapsed: false};
	}

	function nodeRequiredCap(r, kvFlags) {
		if (r.role === 'service' || r.role === 'ipv6' || r.role === 'webrtc') return 'shunt';
		if (r.role === 'fallback') return (kvFlags.mode === '7' || kvFlags.mode === '') ? 'shunt' : 'run';
		return 'run';
	}

	function normPatch(p) {
		var o = isObj(p) ? p : {};
		return {
			hasType: isObj(p) && own(o, 'type'),
			type: normType(o.type),
			hasSsObfs: isObj(p) && (own(o, 'ssObfs') || own(o, 'ss_obfs')),
			ssObfs: (typeof o.ssObfs === 'string') ? o.ssObfs : ((typeof o.ss_obfs === 'string') ? o.ss_obfs : ''),
		};
	}

	function normOverrides(raw) {
		if (!isObj(raw)) return {};
		var out = {};
		Object.keys(raw).forEach(function(k) { out[k] = normPatch(raw[k]); });
		return out;
	}

	function applyOverrides(view, ovNorm) {
		var nodes = [], extras = Object.assign({}, alt(view.extras, {}) || {});
		(alt(view.nodes, []) || []).forEach(function(n) {
			var p = mget(ovNorm, String(n.locator));
			if (!p && n.uid !== null && n.uid !== undefined) p = mget(ovNorm, n.uid);
			if (!p) {
				nodes.push(n);
				return;
			}
			nodes.push(p.hasType ? Object.assign({}, n, {type: p.type}) : n);
			if (p.hasSsObfs) {
				var ls = String(n.locator);
				extras[ls] = Object.assign({}, extras[ls] || {}, {ssObfs: p.ssObfs});
			}
		});
		return Object.assign({}, view, {nodes: nodes, extras: extras});
	}

	function normIncoming(n, defSrc) {
		var o = isObj(n) ? n : {};
		var lraw = typeof o.locator === 'number' ? o.locator : (o._id !== undefined && o._id !== null ? o._id : (o.id !== undefined && o.id !== null ? o.id : alt(o.locator, null)));
		return {
			locator: normLoc(lraw),
			uid: (typeof o.uid === 'string' && o.uid.length > 0) ? o.uid : null,
			identity: (typeof o.identity === 'string' && o.identity.length > 0) ? o.identity : ((typeof o._identity === 'string' && o._identity.length > 0) ? o._identity : null),
			source: (typeof o.source === 'string' && o.source.length > 0) ? o.source : ((typeof o._profile_id === 'string' && o._profile_id.length > 0) ? o._profile_id : defSrc),
			type: normType(o.type),
			hasSsObfs: own(o, 'ssObfs') || own(o, 'ss_obfs'),
			ssObfs: (typeof o.ssObfs === 'string') ? o.ssObfs : ((typeof o.ss_obfs === 'string') ? o.ss_obfs : ''),
		};
	}

	function overlayDraft(baseRefs, draftRefs) {
		var list = baseRefs.slice();
		(draftRefs || []).forEach(function(d) {
			var k = d.owner + '|' + d.role + '|' + d.family;
			var ix = -1;
			for (var i = 0; i < list.length; i++) {
				if (list[i].owner + '|' + list[i].role + '|' + list[i].family === k) { ix = i; break; }
			}
			if (ix >= 0) list[ix] = d;
			else list.push(d);
		});
		return list;
	}

	function evaluateCandidate(g, r, candId, removeLocs) {
		var cr = expandRefChain(g, r);
		var seq = cr.seq.slice();
		var removedInChain = [];
		seq.forEach(function(x) {
			if (removeLocs.indexOf(x) !== -1 && removedInChain.indexOf(x) === -1) removedInChain.push(x);
		});
		var cand = mget(g.byUid, candId);
		if (!cand || (cand.state !== null && cand.state !== undefined && cand.state !== 'ready')) return {ok: false, reason: 'CANDIDATE_MISSING'};
		if (removeLocs.indexOf(cand.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
		if (seq.length === 0 || removedInChain.length === 0) return {ok: false, reason: 'IN_USE'};
		if (removedInChain.length > 1) return {ok: false, reason: 'IN_USE'};

		var remIdx = -1;
		for (var ri = 0; ri < seq.length; ri++) {
			if (removeLocs.indexOf(seq[ri]) !== -1) { remIdx = ri; break; }
		}
		if (remIdx > 0 && seq.slice(0, remIdx).indexOf(cand.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
		if (remIdx === 0 && r.front === 'fixed' && seq.slice(1).indexOf(cand.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};

		var newSeq;
		if (remIdx === 0) {
			var f0 = frontFirst(g, r, cand.locator);
			var w0 = walkChain(g, cand.locator, f0);
			if (w0.code !== null && w0.code !== undefined) return {ok: false, reason: w0.code};
			newSeq = w0.seq;
		} else {
			var iw = walkNodeFronts(g, cand.locator);
			if (iw.code !== null && iw.code !== undefined) return {ok: false, reason: iw.code};
			newSeq = seq.slice(0, remIdx).concat(iw.seq, iw.seq.length === 1 ? seq.slice(remIdx + 1) : []);
		}

		if (newSeq.length === 0) return {ok: false, reason: 'REFERENCE_DANGLING'};
		if (newSeq.length > 8) return {ok: false, reason: 'CHAIN_DEPTH'};
		for (var i = 0; i < newSeq.length; i++) {
			if (newSeq.indexOf(newSeq[i]) !== i) return {ok: false, reason: 'CHAIN_CYCLE'};
		}
		if (newSeq.some(function(x) { return removeLocs.indexOf(x) !== -1; })) return {ok: false, reason: 'IN_USE'};

		for (var k = 0; k < newSeq.length; k++) {
			var cn = mget(g.byLoc, String(newSeq[k]));
			if (!cn || (cn.state !== null && cn.state !== undefined && cn.state !== 'ready')) return {ok: false, reason: 'REFERENCE_DANGLING'};
		}
		var landNode = mget(g.byLoc, String(newSeq[0])) || {type: null};
		var landOk = nodeCap(landNode, g.extras, g.edition, g.anytlsUdp)[nodeRequiredCap(r, g.kvFlags)] === true;
		var frontsOk = true;
		for (var f = 1; f < newSeq.length; f++) {
			if (!frontCapAt(g, newSeq[f])) { frontsOk = false; break; }
		}
		if (!landOk || !frontsOk) return {ok: false, reason: 'CAPABILITY_LOSS'};
		return {ok: true, path: newSeq.slice().reverse().map(function(l) { return keyOfLoc(g, l); })};
	}

	function listRepairCandidates(view, r, removeLocs, roleBindings, anytlsUdp, edition) {
		var g = makeGraph(view, roleBindings, anytlsUdp, edition, false);
		var seen = makeMap(), cands = [], rejected = {};
		(alt(view.nodes, []) || []).forEach(function(n) {
			var u = alt(n.uid, null);
			if (u !== null && typeof u === 'string' && seen[u] !== true) {
				seen[u] = true;
				var res = evaluateCandidate(g, r, u, removeLocs);
				if (res.ok) cands.push(u);
				else rejected[u] = res.reason;
			}
		});
		return {candidates: cands, rejected: rejected};
	}

	function isRuleRef(r) {
		return r.role !== 'system' && r.role !== 'fallback' && r.role !== 'backup' && r.role !== 'webrtc' && r.role !== 'ipv6';
	}

	function effectiveRules(g, refs, removeLocs, candidateId) {
		var candId = candidateId === undefined ? null : candidateId;
		var out = [];
		(refs || []).forEach(function(r) {
			if (isRuleRef(r) && r.active === true) {
				var cr = expandRefChain(g, r);
				var clean = cr.code === null || cr.code === undefined;
				var removedHit = cr.seq.some(function(x) { return removeLocs.indexOf(x) !== -1; });
				if ((r.binding === 'direct' || r.binding === 'reject') && clean) {
					out.push(r);
				} else if (cr.kind === 'node' && clean && !removedHit) {
					out.push(r);
				} else if (cr.kind === 'node' && clean && removedHit && candId !== null &&
					(r.binding === 'fixed' || r.binding === 'follow' || r.binding === 'inherit') &&
					evaluateCandidate(g, r, candId, removeLocs).ok === true) {
					out.push(r);
				}
			}
		});
		return out;
	}

	function buildUsageGraph(view, roleBindings, anytlsUdp, edition) {
		var g = makeGraph(view, roleBindings, anytlsUdp, edition, false);
		var paths = {}, nodeCons = makeMap(), edgeMap = makeMap();
		g.refs.forEach(function(r) {
			var rk = r.owner + '|' + r.role + '|' + r.family;
			var cr = expandRefChain(g, r);
			paths[rk] = cr.path;
			var nks = [];
			cr.seq.forEach(function(l) {
				var k = keyOfLoc(g, l);
				if (nks.indexOf(k) === -1) nks.push(k);
			});
			nks.forEach(function(k) {
				if (!nodeCons[k]) nodeCons[k] = [];
				nodeCons[k].push(rk);
			});
			var edges = [];
			if (cr.seq.length > 0) {
				edges.push({from: 'ref:' + rk, to: keyOfLoc(g, cr.seq[0])});
				for (var i = 0; i < cr.seq.length - 1; i++) {
					edges.push({from: keyOfLoc(g, cr.seq[i]), to: keyOfLoc(g, cr.seq[i + 1])});
				}
			}
			edges.forEach(function(e) {
				var ek = e.from + '\u0000' + e.to;
				if (!edgeMap[ek]) edgeMap[ek] = {from: e.from, to: e.to, count: 0};
				edgeMap[ek].count += 1;
			});
		});
		var edgesOut = Object.keys(edgeMap).map(function(k) { return edgeMap[k]; });
		edgesOut.sort(function(a, b) {
			if (a.from < b.from) return -1;
			if (a.from > b.from) return 1;
			if (a.to < b.to) return -1;
			if (a.to > b.to) return 1;
			return 0;
		});
		var nodeConsumers = {};
		Object.keys(nodeCons).forEach(function(k) {
			var vals = nodeCons[k].slice().sort();
			nodeConsumers[k] = vals.filter(function(v, i) { return i === 0 || vals[i - 1] !== v; });
		});
		return {edges: edgesOut, nodeConsumers: nodeConsumers, paths: paths};
	}

	function graphRefTargets(view, roleBindings, anytlsUdp, edition) {
		var g = makeGraph(view, roleBindings, anytlsUdp, edition, false);
		return g.refs.map(function(r) {
			var cr = expandRefChain(g, r);
			return {
				owner: r.owner, role: r.role, family: r.family, binding: r.binding, kind: cr.kind,
				locator: cr.kind === 'node' ? cr.loc : null, path: cr.path,
			};
		});
	}

	function safeImpactItem(viewName, r, status, reason, path) {
		return {
			view: viewName,
			owner: safeLabel(r.owner),
			role: safeLabel(r.role),
			family: (r.family === '4' || r.family === '6' || r.family === 'both') ? r.family : 'both',
			path: (alt(path, []) || []).slice(0, 8).map(function(x) {
				return String(x).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 128);
			}),
			status: status,
			reason: reason,
		};
	}

	function srcNodeFor(g, r, nT) {
		if (nT !== null && nT !== undefined) return nT;
		if (r.locator !== null && r.locator !== undefined) return mget(g.byLoc, String(r.locator));
		return null;
	}

	function evalView(viewName, view, roleBindings, anytlsUdp, edition, removeLocs, candidateId, opts) {
		var g = makeGraph(view, roleBindings, anytlsUdp, edition, !!opts.useRb);
		var impacts = [], issues = [];
		g.refs.forEach(function(r) {
			var cr = expandRefChain(g, r);
			var hitLocs = cr.seq.filter(function(x) { return removeLocs.indexOf(x) !== -1; });
			var hit = hitLocs.length > 0;
			var nT = cr.loc !== null && cr.loc !== undefined ? mget(g.byLoc, String(cr.loc)) : null;
			var tCap = nT ? nodeCap(nT, g.extras, edition, anytlsUdp) : {run: false, shunt: false, front: false};
			var editionBad = !!(opts.checkEdition && r.active === true && cr.seq.length > 0 && cr.seq.some(function(hl) {
				var hn = mget(g.byLoc, String(hl));
				return !!(hn && nodeCap(hn, g.extras, edition, anytlsUdp).run === false);
			}));
			var tReqOk = tCap[nodeRequiredCap(r, g.kvFlags)] === true;
			var frontCapsOk = true;
			for (var j = 1; j < cr.seq.length; j++) {
				if (!frontCapAt(g, cr.seq[j])) { frontCapsOk = false; break; }
			}
			var capLoss = !!(opts.checkCap && r.active === true && nT && (!tReqOk || !frontCapsOk));
			var srcNode = srcNodeFor(g, r, nT);
			var pSrcs = opts.profileSources || [];
			var inProfTarget = !!(srcNode && pSrcs.indexOf(srcNode.source) !== -1);
			var inProfChain = cr.seq.some(function(l) {
				var cn = mget(g.byLoc, String(l));
				return !!(cn && cn.source !== null && cn.source !== undefined && pSrcs.indexOf(cn.source) !== -1);
			});
			var inProf = inProfTarget || inProfChain;
			var qLocs = opts.quarantineLocs || [];
			var inQuar = cr.seq.some(function(x) { return qLocs.indexOf(x) !== -1; });
			var include = hit ||
				(cr.code !== null && cr.code !== undefined && (r.binding === 'fixed' || cr.kind !== 'none')) ||
				(r.active === true && (editionBad || capLoss)) ||
				(opts.profileMode === 'unbind' && inProf) ||
				(opts.profileMode === 'syncKeepOld' && inProf && r.active === true) ||
				(inQuar && r.active === false);
			if (!include) return;

			var candTry = !!(opts.allowCandidate && candidateId !== null && candidateId !== undefined &&
				(r.binding === 'fixed' || r.binding === 'follow' || r.binding === 'inherit') && hit);
			var cres = candTry ? evaluateCandidate(g, r, candidateId, removeLocs) : {ok: false, reason: ''};
			var d;
			if (opts.profileMode === 'unbind' && inProf && !hit && (cr.code === null || cr.code === undefined)) {
				d = {st: 'ok', rs: 'UNBIND_TO_LOCAL', p: cr.path, blk: false};
			} else if (opts.profileMode === 'syncKeepOld' && inProf && r.active === true) {
				d = {st: 'unchanged', rs: opts.syncKeepOldReason, p: cr.path, blk: false};
			} else if (r.active === false) {
				if (candTry && cres.ok) d = {st: 'changed', rs: 'REPLACED', p: cres.path, blk: false};
				else {
					var rsInact = cr.code !== null && cr.code !== undefined ? cr.code :
						(editionBad ? 'ACTIVE_UNSUPPORTED' : (inQuar ? 'QUARANTINE_FULL_ONLY' : (hit ? 'TARGET_REMOVED' : 'PAUSED')));
					d = {st: 'paused', rs: rsInact, p: cr.path, blk: false};
				}
			} else {
				if (candTry) d = cres.ok ? {st: 'changed', rs: 'REPLACED', p: cres.path, blk: false} : {st: 'blocked', rs: cres.reason, p: cr.path, blk: true};
				else if (cr.code !== null && cr.code !== undefined) d = {st: 'blocked', rs: cr.code, p: cr.path, blk: true};
				else if (editionBad) d = {st: 'blocked', rs: 'ACTIVE_UNSUPPORTED', p: cr.path, blk: true};
				else if (capLoss) d = {st: 'blocked', rs: 'CAPABILITY_LOSS', p: cr.path, blk: true};
				else if (hit) d = {st: 'blocked', rs: 'IN_USE', p: cr.path, blk: true};
				else d = {st: 'changed', rs: 'UPDATED', p: cr.path, blk: false};
			}

			impacts.push(safeImpactItem(viewName, r, d.st, d.rs, d.p));
			if (!d.blk) return;
			if (d.rs === 'IN_USE') {
				hitLocs.forEach(function(hl) {
					issues.push({code: 'IN_USE', path: safeIssuePath(g, hl), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null});
				});
			} else {
				issues.push({
					code: d.rs,
					path: (d.rs === 'CANDIDATE_SELF' || d.rs === 'CANDIDATE_MISSING') ? 'candidateId' : safeRefPath(r),
					retry: 'repair', writes: 0, requestId: null,
					expected: d.rs === 'IDENTITY_MISMATCH' ? sanitizePrim(cr.expected) : null,
					observed: d.rs === 'IDENTITY_MISMATCH' ? sanitizePrim(cr.observed) : null,
				});
			}
		});
		return {impacts: impacts, issues: issues};
	}

	function cleanIssues(issues) {
		var out = [];
		(alt(issues, []) || []).forEach(function(i) {
			if (!isObj(i)) return;
			var c0 = nstr(i.code);
			var praw = nstr(i.path);
			var sens = issueSensitive(c0, praw);
			var cOk = typeof c0 === 'string' && CODE_RE.test(c0);
			out.push({
				code: cOk ? c0 : 'SNAPSHOT_ISSUE',
				path: cleanIssuePath(praw, sens),
				retry: (i.retry === 'repair' || i.retry === 'preview') ? i.retry : 'preview',
				writes: 0, requestId: null,
				expected: sens ? null : sanitizePrim(i.expected),
				observed: sens ? null : sanitizePrim(i.observed),
			});
		});
		return out;
	}

	function dedupIssues(issues) {
		var seen = makeMap(), out = [];
		issues.forEach(function(i) {
			var k = i.code + '|' + i.path;
			if (seen[k] !== true) { seen[k] = true; out.push(i); }
		});
		return out;
	}
	function itemKey(i) {
		return [i.view, i.owner, i.role, i.family, i.status, i.reason, i.path.join(',')].join('|');
	}
	function dedupItems(items) {
		var seen = makeMap(), out = [];
		items.forEach(function(i) {
			var k = itemKey(i);
			if (seen[k] !== true) { seen[k] = true; out.push(i); }
		});
		return out;
	}
	function mergeUniqueLocs(arr) {
		var out = [];
		arr.forEach(function(x) { if (out.indexOf(x) === -1) out.push(x); });
		return out.sort(function(a, b) { return a - b; });
	}

	function normLoaded(loaded, ep) {
		var hasKv = loaded.kvProvided === true && alt(loaded.view, null) !== null;
		if (!hasKv) return {known: false, reason: 'LOADED_EVIDENCE_MISSING'};
		if (ep.loadedRevision === null || ep.loadedRevision === undefined) return {known: false, reason: 'LOADED_REVISION_UNKNOWN'};
		var ev = alt(loaded.evidence, null);
		if (ev === null || !isObj(ev)) return {known: false, reason: 'LOADED_EVIDENCE_MISSING'};
		if (!own(ev, 'verified') || !own(ev, 'loadedRevision') || !own(ev, 'runEpoch') || !own(ev, 'bootId') || !own(ev, 'wanEpoch') || !own(ev, 'kvDigest')) return {known: false, reason: 'LOADED_EVIDENCE_MISSING'};
		if (ev.verified !== true) return {known: false, reason: 'LOADED_EVIDENCE_UNVERIFIED'};
		if (ev.loadedRevision === null || ev.runEpoch === null || ev.bootId === null || ev.wanEpoch === null || ev.kvDigest === null) return {known: false, reason: 'LOADED_EVIDENCE_MISSING'};
		if (ev.loadedRevision !== ep.loadedRevision || ev.runEpoch !== ep.runEpoch || ev.bootId !== ep.bootId || ev.wanEpoch !== ep.wanEpoch) return {known: false, reason: 'LOADED_EVIDENCE_STALE'};
		if (ev.kvDigest !== loaded.kvDigest) return {known: false, reason: 'LOADED_EVIDENCE_MISMATCH'};
		if (loaded.view.state === 'invalid') return {known: false, reason: 'LOADED_SNAPSHOT_INVALID'};
		return {known: true, reason: 'OK'};
	}

	function refreshContext(op, sim) {
		if (op !== 'subscription.refresh') return {mode: null, inc: null, profile: null};
		if (!own(sim, 'refreshResult') || !isObj(sim.refreshResult)) return {mode: 'input_required', inc: null, profile: null};
		var rr = sim.refreshResult;
		var prof = (typeof rr.profile === 'string' && rr.profile.length > 0) ? rr.profile : null;
		if (rr.status === 'unchanged') return {mode: 'unchanged', inc: null, profile: prof};
		if (rr.status === 'empty') return {mode: 'empty', inc: null, profile: prof};
		if (rr.status === 'failed') return {mode: 'failed', inc: null, profile: prof};
		if (rr.status === 'ok' && Array.isArray(rr.nodes) && rr.nodes.length > 0) return {mode: 'ok', inc: rr.nodes, profile: prof};
		if (rr.status === 'ok' && Array.isArray(rr.nodes) && rr.nodes.length === 0) return {mode: 'empty', inc: null, profile: prof};
		return {mode: 'input_required', inc: null, profile: prof};
	}

	function refreshIdentMatch(inp, nid, nsrc) {
		return nid !== null && nid !== undefined && nid !== '' &&
			inp.identity !== null && inp.identity !== undefined && inp.identity === nid &&
			(inp.source === null || inp.source === undefined || inp.source === nsrc);
	}

	function refreshPlan(savedNodes, subjects, refCtx) {
		if (refCtx.mode !== 'ok' || refCtx.inc === null || refCtx.inc === undefined) return {extraRem: [], ov: {}, amb: false, conflicts: []};
		var pSrcs = (typeof refCtx.profile === 'string' && refCtx.profile.length > 0) ? [refCtx.profile] : subjects;
		var p0 = subjects.length > 0 ? subjects[0] : null;
		var incN = refCtx.inc.map(function(x) { return normIncoming(x, p0); });
		var byIncLoc = makeMap();
		incN.forEach(function(inp) {
			if (inp.locator !== null) {
				var ls = String(inp.locator);
				if (!byIncLoc[ls]) byIncLoc[ls] = [];
				byIncLoc[ls].push(inp);
			}
		});
		var acc = {extraRem: [], ov: {}, amb: false, conflicts: []};
		(savedNodes || []).forEach(function(n) {
			var st0Conflicts = acc.conflicts.slice();
			var nls = String(n.locator);
			var atLoc = byIncLoc[nls] || [];
			if (pSrcs.indexOf(n.source) !== -1) {
				var nid = alt(n.identity, null);
				if (nid === null || nid === '') {
					acc.amb = true;
				} else {
					var m = incN.filter(function(inp) { return refreshIdentMatch(inp, nid, n.source); });
					if (m.length === 1) {
						var patch = {};
						if (m[0].type !== null) patch.type = m[0].type;
						if (m[0].ssObfs !== '') patch.ssObfs = m[0].ssObfs;
						if (Object.keys(patch).length > 0) acc.ov[nls] = patch;
					} else if (m.length === 0) {
						acc.extraRem.push(n.locator);
					} else {
						acc.amb = true;
					}
				}
				var locOther = atLoc.filter(function(inp) { return !refreshIdentMatch(inp, nid, n.source); });
				if (locOther.length > 0 && st0Conflicts.indexOf(n.locator) === -1) acc.conflicts.push(n.locator);
			} else {
				if (atLoc.length > 0 && st0Conflicts.indexOf(n.locator) === -1) acc.conflicts.push(n.locator);
			}
		});
		return acc;
	}

	function restoreSameNode(occ, inp) {
		return occ.uid !== null && occ.uid !== undefined && inp.uid !== null && inp.uid !== undefined && occ.uid === inp.uid &&
			(inp.identity === null || inp.identity === undefined || alt(occ.identity, null) === inp.identity) &&
			(inp.source === null || inp.source === undefined || alt(occ.source, null) === inp.source);
	}

	function restoreApply(view, restInRaw) {
		var restIn = (Array.isArray(restInRaw) ? restInRaw : []).map(function(x) { return normIncoming(x, null); }).filter(function(x) { return x.locator !== null; });
		var nodes = view.nodes.slice(), extras = Object.assign({}, view.extras), conflicts = [];
		restIn.forEach(function(inp) {
			var iloc = inp.locator, locIx = -1, uidIx = -1, i;
			for (i = 0; i < nodes.length; i++) { if (nodes[i].locator === iloc) { locIx = i; break; } }
			if (inp.uid !== null) {
				for (i = 0; i < nodes.length; i++) { if (nodes[i].uid === inp.uid) { uidIx = i; break; } }
			}
			if (locIx < 0 && uidIx < 0) {
				nodes.push({uid: inp.uid, source: alt(inp.source, 'local'), identity: inp.identity, locator: iloc, type: inp.type,
					state: inp.uid !== null ? 'ready' : 'pending', connectionDigest: null});
				extras[String(iloc)] = {ssObfs: inp.ssObfs, dialerRaw: '', dialerIdent: ''};
			} else if (locIx < 0) {
				var occU = nodes[uidIx];
				if (!restoreSameNode(occU, inp)) {
					if (conflicts.indexOf(iloc) === -1) conflicts.push(iloc);
				} else {
					var mui = uidIx;
					if (inp.type !== null) nodes[mui] = Object.assign({}, nodes[mui], {type: inp.type});
					if (inp.hasSsObfs && inp.ssObfs !== '') {
						var mls0 = String(nodes[mui].locator);
						extras[mls0] = Object.assign({}, extras[mls0] || {dialerRaw: '', dialerIdent: ''}, {ssObfs: inp.ssObfs});
					}
				}
			} else {
				var occ = nodes[locIx];
				if (!restoreSameNode(occ, inp)) {
					if (conflicts.indexOf(iloc) === -1) conflicts.push(iloc);
				} else {
					nodes[locIx] = Object.assign({}, occ, {type: inp.type !== null ? inp.type : occ.type});
					if (inp.hasSsObfs && inp.ssObfs !== '') {
						var mls1 = String(nodes[locIx].locator);
						extras[mls1] = Object.assign({}, extras[mls1] || {dialerRaw: '', dialerIdent: ''}, {ssObfs: inp.ssObfs});
					}
				}
			}
		});
		return {nodes: nodes, extras: extras, conflicts: conflicts};
	}

	function normQuarantineList(raw) {
		var out = [];
		if (Array.isArray(raw)) {
			raw.forEach(function(item) {
				if (!isObj(item)) return;
				var ni = normIncoming(item, null);
				if (ni.locator !== null) out.push(ni);
			});
		} else if (isObj(raw)) {
			Object.keys(raw).forEach(function(k) {
				var v = raw[k];
				if (!isObj(v)) return;
				var copy = Object.assign({}, v);
				if (copy.locator === undefined && copy._id === undefined && copy.id === undefined && copy.nodeId === undefined && /^[1-9][0-9]{0,8}$/.test(k)) {
					copy.locator = parseInt(k, 10);
				}
				if ((copy.uid === undefined || copy.uid === null) && k.length > 0 && !/^[0-9]+$/.test(k)) {
					copy.uid = k;
				}
				var ni = normIncoming(copy, null);
				if (ni.locator !== null) out.push(ni);
			});
		}
		return out;
	}

	function normTombstoneList(raw) {
		var out = [];
		if (Array.isArray(raw)) {
			raw.forEach(function(item) {
				if (typeof item === 'string' && item.length > 0) {
					out.push({uid: item, source: null, identity: null});
				} else if (isObj(item)) {
					var uid = (typeof item.uid === 'string' && item.uid.length > 0) ? item.uid : null;
					var src = (typeof item.source === 'string' && item.source.length > 0) ? item.source : null;
					var idt = (typeof item.identity === 'string' && item.identity.length > 0) ? item.identity :
						((typeof item._identity === 'string' && item._identity.length > 0) ? item._identity : null);
					if (uid !== null || idt !== null) out.push({uid: uid, source: src, identity: idt});
				}
			});
		} else if (isObj(raw)) {
			Object.keys(raw).forEach(function(k) {
				var v = raw[k];
				if (isObj(v)) {
					var uid = (typeof v.uid === 'string' && v.uid.length > 0) ? v.uid : (k.length > 0 ? k : null);
					var src = (typeof v.source === 'string' && v.source.length > 0) ? v.source : null;
					var idt = (typeof v.identity === 'string' && v.identity.length > 0) ? v.identity :
						((typeof v._identity === 'string' && v._identity.length > 0) ? v._identity : null);
					out.push({uid: uid, source: src, identity: idt});
				} else if (k.length > 0) {
					out.push({uid: k, source: null, identity: null});
				}
			});
		}
		return out;
	}

	function tombstoneHits(incoming, savedNodes, tombs) {
		if (!tombs.length || !incoming.length) return [];
		var sByLoc = makeMap();
		(savedNodes || []).forEach(function(n) { sByLoc[String(n.locator)] = n; });
		return incoming.filter(function(ni) {
			var sn = mget(sByLoc, String(ni.locator));
			var uidHit = ni.uid !== null && tombs.some(function(t) { return t.uid !== null && t.uid === ni.uid; });
			var alreadyActive = !!(sn && sn.state === 'ready' && sn.uid !== null && ni.uid !== null && sn.uid === ni.uid && !uidHit);
			var idHit = ni.identity !== null && !alreadyActive && tombs.some(function(t) {
				return t.identity !== null && t.identity === ni.identity && (t.source === null || ni.source === null || t.source === ni.source);
			});
			return uidHit || idHit;
		});
	}

	function subjectResolve(savedNodes, metaUidMap, subjects) {
		var byUid = makeMap(), byLoc = makeMap(), mByUid = makeMap();
		(savedNodes || []).forEach(function(n) {
			if (typeof n.uid === 'string' && n.uid.length > 0) byUid[n.uid] = n;
			if (n.locator !== null && n.locator !== undefined) byLoc[String(n.locator)] = n;
		});
		(metaUidMap || []).forEach(function(m) {
			if (m && typeof m.uid === 'string' && m.uid.length > 0) mByUid[m.uid] = m;
		});
		var out = {locs: [], unresIdx: [], conflicts: []};
		(subjects || []).forEach(function(s, i) {
			var n = mget(byUid, s), me = mget(mByUid, s);
			if (n) {
				var badM = (me && me.locator !== null && me.locator !== undefined && me.locator !== n.locator) ||
					(me && (me.source !== null && me.source !== undefined) && (n.source !== null && n.source !== undefined) && me.source !== n.source) ||
					(me && (me.identity !== null && me.identity !== undefined) && (n.identity !== null && n.identity !== undefined) && me.identity !== n.identity);
				if (badM) {
					out.conflicts.push({index: i, loc: me.locator !== null && me.locator !== undefined ? me.locator : n.locator, expected: s, observed: n.uid !== null && n.uid !== undefined ? n.uid : null});
				} else if (out.locs.indexOf(n.locator) === -1) out.locs.push(n.locator);
			} else {
				var occ = (me && typeof me.locator === 'number') ? mget(byLoc, String(me.locator)) : null;
				if (occ) {
					out.conflicts.push({
						index: i, loc: me.locator, expected: s,
						observed: occ.uid !== null && occ.uid !== undefined ? String(occ.uid) : ('loc:' + String(me.locator)),
					});
				} else out.unresIdx.push(i);
			}
		});
		return out;
	}

	function computeRefsPlanModel(input0) {
		var input = input0 || {};
		var sim0 = alt(input.sim, {}) || {};
		var req0 = input.req || {};
		var rc0 = refreshContext(req0.op, sim0);
		if (req0.op === 'subscription.refresh' && rc0.mode === 'input_required') {
			return {__fault: {code: 'REFRESH_INPUT_REQUIRED', path: 'refreshResult', retry: 'preview', expected: null, observed: null}};
		}
		if (req0.op === 'restore' && (!own(sim0, 'restoreNodes') || !Array.isArray(sim0.restoreNodes))) {
			return {__fault: {code: 'RESTORE_INPUT_REQUIRED', path: 'restoreNodes', retry: 'preview', expected: null, observed: null}};
		}

		var rootSaved = input.saved || {};
		var req = req0;
		var sim = sim0;
		var refCtx = refreshContext(req.op, sim);
		var roleBindings = alt(input.roleBindings, {}) || {};
		var metaUidMap = alt(input.metaUidMap, []) || [];
		var candidateId = alt(req.candidateId, null);
		var baseEdition = alt(input.edition, 'full');
		var au = alt(input.anytlsUdp, '0');
		var capEdition = alt(req.nextEdition, baseEdition);
		var op = req.op;
		var subj = Array.isArray(req.subjects) ? req.subjects : [];

		var delRes = subjectResolve(rootSaved.nodes || [], metaUidMap, subj);
		var subjInfo;
		if (op === 'delete' || op === 'batch.delete') {
			subjInfo = delRes;
		} else if (op === 'profile.purge' || op === 'profile.remove') {
			var uIdx = [], pLocs = [];
			subj.forEach(function(s, i) {
				if (!(rootSaved.nodes || []).some(function(n) { return n.source === s; })) uIdx.push(i);
			});
			if (op === 'profile.purge') {
				(rootSaved.nodes || []).forEach(function(n) { if (subj.indexOf(n.source) !== -1) pLocs.push(n.locator); });
			}
			subjInfo = {unresIdx: uIdx, locs: pLocs, conflicts: []};
		} else subjInfo = {unresIdx: [], locs: [], conflicts: []};

		var refPlan = refreshPlan(alt(rootSaved.nodes, []) || [], subj, refCtx);
		var mergedOvRaw = Object.assign({}, alt(sim.nodeOverrides, {}) || {});
		Object.keys(refPlan.ov || {}).forEach(function(k) {
			mergedOvRaw[k] = Object.assign({}, mergedOvRaw[k] || {}, refPlan.ov[k]);
		});
		var mergedOv = normOverrides(mergedOvRaw);
		var candBase0 = input.hasKvPatch === true ? alt(input.candidate, rootSaved) : rootSaved;
		var candBase1 = applyOverrides(candBase0, mergedOv);

		var restAllRaw = (Array.isArray(sim.restoreNodes) ? sim.restoreNodes : []).filter(function(x) {
			return normIncoming(x, null).locator !== null;
		});
		var restInRaw;
		if (op === 'restore' && subj.length > 0) {
			restInRaw = [];
			restAllRaw.forEach(function(raw) {
				var ni = normIncoming(raw, null);
				if ((ni.uid !== null && subj.indexOf(ni.uid) !== -1) || subj.indexOf(String(ni.locator)) !== -1) restInRaw.push(raw);
			});
		} else if (op === 'restore') restInRaw = restAllRaw;
		else restInRaw = [];
		var quarRestoreIn = [];
		if (op === 'edition.change' && req.nextEdition === 'full') {
			var qCombined = normQuarantineList(input.metaQuarantine || []).concat(normQuarantineList(sim.quarantineIndex || []));
			var qSeen = makeMap();
			qCombined.forEach(function(q) {
				var qk = String(q.locator) + '|' + (q.uid !== null ? q.uid : '');
				if (qSeen[qk] !== true) { qSeen[qk] = true; quarRestoreIn.push(q); }
			});
		}
		var allTombs = normTombstoneList(input.metaTombstones || []).concat(normTombstoneList(sim.tombstones || []));
		var restAcc;
		if (op === 'restore') restAcc = restoreApply(candBase1, restInRaw);
		else if (quarRestoreIn.length > 0) restAcc = restoreApply(candBase1, quarRestoreIn);
		else restAcc = {nodes: candBase1.nodes, extras: candBase1.extras, conflicts: []};
		var tombHits = op === 'restore'
			? tombstoneHits(restInRaw.map(function(x) { return normIncoming(x, null); }).filter(function(x) { return x.locator !== null; }), rootSaved.nodes || [], allTombs)
			: (quarRestoreIn.length > 0 ? tombstoneHits(quarRestoreIn, rootSaved.nodes || [], allTombs) : []);
		var afterBaseView = Object.assign({}, candBase1, {nodes: restAcc.nodes, extras: restAcc.extras});

		var removeLocs = mergeUniqueLocs(subjInfo.locs.concat(refPlan.extraRem || []));
		var candRefs = afterBaseView.refs || [];
		var draftRefsAll = (req.draftRefs && req.draftRefs.length > 0) ? overlayDraft(candRefs, req.draftRefs) : candRefs;
		var draftIncluded = (req.draftRefs && req.draftRefs.length > 0) || input.hasKvPatch === true ||
			(isObj(sim.nodeOverrides) ? Object.keys(sim.nodeOverrides).length > 0 : false) ||
			Object.keys(refPlan.ov || {}).length > 0 || op === 'restore' || (refCtx.inc !== null && refCtx.inc !== undefined) || quarRestoreIn.length > 0;
		var proposedBaseRefs = draftIncluded ? draftRefsAll : candRefs;

		var afterGraph = makeGraph(Object.assign({}, afterBaseView, {refs: proposedBaseRefs}), {}, au, capEdition, false);
		var loadedIn = alt(input.loaded, {}) || {};
		var lNorm = normLoaded(loadedIn, req.epoch);
		var loadedGraph = lNorm.known ? makeGraph(loadedIn.view, {}, au, capEdition, false) : null;
		var activeChainLocs = [];
		afterGraph.refs.forEach(function(r) {
			if (r.active === true) expandRefChain(afterGraph, r).seq.forEach(function(l) { activeChainLocs.push(l); });
		});
		var lActiveChainLocs = [];
		if (loadedGraph) {
			loadedGraph.refs.forEach(function(r) {
				if (r.active === true) expandRefChain(loadedGraph, r).seq.forEach(function(l) { lActiveChainLocs.push(l); });
			});
		}
		var fullOnlyNodes = (op === 'edition.change' && req.nextEdition === 'lite') ?
			(rootSaved.nodes || []).filter(function(n) { return LITE_TYPES.indexOf(n.type) === -1; }) : [];
		var quarNodes = fullOnlyNodes.filter(function(fn) {
			return activeChainLocs.concat(lActiveChainLocs).indexOf(fn.locator) === -1;
		});
		var quarLocs = quarNodes.map(function(n) { return n.locator; });

		var savedGraph0 = makeGraph(rootSaved, roleBindings, au, baseEdition, false);
		var effBefore0 = effectiveRules(savedGraph0, savedGraph0.refs, []);
		var proposedGraph = makeGraph(Object.assign({}, afterBaseView, {refs: proposedBaseRefs}), {}, au, capEdition, false);
		var effAfter0 = effectiveRules(proposedGraph, proposedGraph.refs, removeLocs, candidateId);
		function uniqueVals(arr) { return arr.filter(function(v, i, a) { return a.indexOf(v) === i; }); }
		var dirB0 = uniqueVals(effBefore0.filter(function(r) { return r.binding === 'direct'; }).map(function(r) { return r.owner; }));
		var dirA0 = uniqueVals(effAfter0.filter(function(r) { return r.binding === 'direct'; }).map(function(r) { return r.owner; }));
		var dirGone = dirB0.length > 0 && dirA0.length === 0;
		var beforeOwners = uniqueVals(effBefore0.map(function(r) { return r.owner; }));
		var afterOwners = uniqueVals(effAfter0.map(function(r) { return r.owner; }));
		var allRulesGone = beforeOwners.length > 0 && afterOwners.length === 0;
		var defAfter0 = alt(proposedGraph.defRef, null), defBefore0 = alt(savedGraph0.defRef, null);
		var defBeforeNonNode = defBefore0 && (defBefore0.binding === 'reject' || defBefore0.binding === 'direct');
		var recompTriggered = dirGone || allRulesGone ||
			(defBeforeNonNode && (!defAfter0 || defAfter0.binding !== defBefore0.binding || defAfter0.active !== defBefore0.active));

		var baseEvalOpts = {
			useRb: true, checkCap: false, checkEdition: req.nextEdition !== null && req.nextEdition !== undefined,
			allowCandidate: true,
			profileSources: (op === 'profile.remove' || op === 'subscription.refresh') ? subj : [],
			profileMode: op === 'profile.remove' ? 'unbind' : (op === 'subscription.refresh' && (refCtx.mode === 'failed' || refCtx.mode === 'empty') ? 'syncKeepOld' : null),
			syncKeepOldReason: refCtx.mode === 'empty' ? 'EMPTY_RESULT_KEEP_OLD' : 'KEEP_OLD_ON_SYNC_FAIL',
			quarantineLocs: quarLocs,
		};

		var savedEv = evalView('saved', rootSaved, roleBindings, au, capEdition, removeLocs, candidateId, baseEvalOpts);
		var loadedEv;
		if (lNorm.known) {
			loadedEv = evalView('loaded', loadedIn.view, {}, au, capEdition, removeLocs, null, Object.assign({}, baseEvalOpts, {
				useRb: false, allowCandidate: false, profileSources: [], profileMode: null, checkCap: false,
				checkEdition: req.nextEdition !== null && req.nextEdition !== undefined,
			}));
		} else {
			var luImp = [];
			if (loadedIn.view !== null && loadedIn.view !== undefined) {
				var luGraph = makeGraph(loadedIn.view, {}, au, capEdition, false);
				luGraph.refs.forEach(function(lr) {
					if (lr.active !== true) return;
					var lcr = expandRefChain(luGraph, lr);
					var lhit = lcr.seq.some(function(x) { return removeLocs.indexOf(x) !== -1; });
					if ((lcr.code !== null && lcr.code !== undefined) || lhit) luImp.push(safeImpactItem('loaded', lr, 'unknown', lNorm.reason, lcr.path));
				});
			}
			if (luImp.length === 0) {
				subj.slice(0, 16).forEach(function(s) {
					luImp.push({view: 'loaded', owner: 'loaded', role: 'usage', family: 'both', path: [s], status: 'unknown', reason: lNorm.reason});
				});
			}
			loadedEv = {
				impacts: luImp,
				issues: [{code: lNorm.reason, path: 'loaded', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}],
			};
		}

		var draftEv = draftIncluded ? evalView('draft', Object.assign({}, afterBaseView, {refs: draftRefsAll}), {}, au, capEdition, removeLocs, candidateId,
			Object.assign({}, baseEvalOpts, {useRb: false, checkCap: true, checkEdition: true})) : {impacts: [], issues: []};

		var quarImp = quarNodes.map(function(qn) {
			return {view: 'saved', owner: 'quarantine', role: 'node', family: 'both', path: [keyOfLoc(savedGraph0, qn.locator)], status: 'changed', reason: 'QUARANTINE_FULL_ONLY'};
		});
		var quarRestoreImp = quarRestoreIn.filter(function(qi) {
			if (restAcc.conflicts.indexOf(qi.locator) !== -1) return false;
			return !(candBase1.nodes || []).some(function(n) {
				return n.locator === qi.locator || (qi.uid !== null && n.uid === qi.uid);
			});
		}).map(function(qi) {
			return {view: 'saved', owner: 'quarantine', role: 'node', family: 'both', path: [qi.uid !== null ? qi.uid : ('loc:' + String(qi.locator))], status: 'changed', reason: 'RESTORE_FULL_ONLY'};
		});
		var savedImpAll = savedEv.impacts.concat(quarImp, quarRestoreImp);

		var subjIss = subjInfo.unresIdx.map(function(i) {
			return {code: 'SUBJECT_NOT_FOUND', path: 'subjects.' + String(i), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null};
		});
		var subjMismatchIss = (subjInfo.conflicts || []).map(function(c) {
			return {
				code: 'IDENTITY_MISMATCH',
				path: 'subjects.' + String(c.index),
				retry: 'repair', writes: 0, requestId: null,
				expected: sanitizePrim(c.expected), observed: sanitizePrim(c.observed),
			};
		});
		var subjMismatchImp = (subjInfo.conflicts || []).map(function(c) {
			return {view: 'saved', owner: 'subject', role: 'identity', family: 'both', path: [keyOfLoc(savedGraph0, c.loc)], status: 'blocked', reason: 'IDENTITY_MISMATCH'};
		});
		var invIss = rootSaved.state === 'invalid' ? [{code: 'SNAPSHOT_INVALID', path: 'snapshot', retry: 'repair', writes: 0, requestId: null, expected: null, observed: null}] : [];
		var refConfIss = (refPlan.conflicts || []).map(function(l) {
			return {code: 'IDENTITY_MISMATCH', path: safeIssuePath(savedGraph0, l), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null};
		});
		var refConfImp = (refPlan.conflicts || []).map(function(l) {
			return {view: draftIncluded ? 'draft' : 'saved', owner: 'refresh', role: 'identity', family: 'both', path: [keyOfLoc(savedGraph0, l)], status: 'blocked', reason: 'IDENTITY_MISMATCH'};
		});
		var refAmbIss = refPlan.amb ? [{code: 'AMBIGUOUS', path: 'subscription.refresh', retry: 'repair', writes: 0, requestId: null, expected: null, observed: null}] : [];
		var syncIss = [];
		if (op === 'subscription.refresh' && refCtx.mode === 'failed') syncIss = [{code: 'SUBSCRIPTION_SYNC_FAILED', path: 'subscription.refresh', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}];
		else if (op === 'subscription.refresh' && refCtx.mode === 'empty') syncIss = [{code: 'SUBSCRIPTION_EMPTY_RESULT', path: 'subscription.refresh', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}];
		var mergeIss = (restAcc.conflicts || []).map(function(l) {
			return {code: 'MERGE_CONFLICT', path: safeIssuePath(proposedGraph, l), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null};
		});
		var mergeImp = (restAcc.conflicts || []).map(function(l) {
			return {view: draftIncluded ? 'draft' : 'saved', owner: 'restore', role: 'merge', family: 'both', path: [keyOfLoc(proposedGraph, l)], status: 'blocked', reason: 'MERGE_CONFLICT'};
		});
		var tombIss = tombHits.map(function(th) {
			return {
				code: 'TOMBSTONE_REUSED',
				path: 'nodes.' + (th.uid !== null ? th.uid : ('loc:' + String(th.locator))),
				retry: 'repair', writes: 0, requestId: null, expected: null,
				observed: sanitizePrim(th.identity !== null ? th.identity : th.uid),
			};
		});
		var tombImp = tombHits.map(function(th) {
			return {view: draftIncluded ? 'draft' : 'saved', owner: 'restore', role: 'identity', family: 'both', path: [th.uid !== null ? th.uid : ('loc:' + String(th.locator))], status: 'blocked', reason: 'TOMBSTONE_REUSED'};
		});
		var recompImp = recompTriggered ? [{view: draftIncluded ? 'draft' : 'saved', owner: 'def', role: 'fallback', family: 'both', path: [], status: 'blocked', reason: 'RECOMPILATION_REQUIRED'}] : [];
		var recompIss = recompTriggered ? [{code: 'RECOMPILATION_REQUIRED', path: 'routes.compile', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}] : [];

		var allImpactsRaw = subjMismatchImp.concat(savedImpAll, loadedEv.impacts, draftIncluded ? draftEv.impacts : [], refConfImp, mergeImp, tombImp, recompImp);
		var anyImpactBlocked = allImpactsRaw.some(function(i) { return i.status === 'blocked' || i.status === 'unknown'; });
		var loadedClear = lNorm.known && !loadedEv.impacts.some(function(i) { return i.status === 'blocked'; });
		var metaBad = (rootSaved.issues || []).some(function(i) {
			return i.code === 'METADATA_REVISION_MISMATCH' || i.code === 'METADATA_STORAGE_DIGEST_MISMATCH' ||
				i.code === 'CORRUPT_RULES' || i.code === 'CORRUPT_RULE_ENTRY' || i.code === 'TOMBSTONE_REUSED';
		});
		var globalBlock = subjInfo.unresIdx.length > 0 || (subjInfo.conflicts || []).length > 0 || rootSaved.state === 'invalid' || metaBad ||
			(op === 'subscription.refresh' && (refCtx.mode === 'failed' || refCtx.mode === 'empty')) ||
			refPlan.amb === true || (refPlan.conflicts || []).length > 0 || (restAcc.conflicts || []).length > 0 || tombHits.length > 0 || recompTriggered;
		var allowed = !(globalBlock || anyImpactBlocked || !loadedClear);

		var impFinal = dedupItems(allImpactsRaw);
		var lossFinal = dedupItems(impFinal.filter(function(i) { return LOSS_REASONS.indexOf(i.reason) !== -1; }));
		var rawAllIss = (rootSaved.issues || []).concat(savedEv.issues, loadedEv.issues, draftEv.issues, subjIss, subjMismatchIss, invIss, refConfIss, refAmbIss, syncIss, mergeIss, tombIss, recompIss);
		var issFinal = dedupIssues(cleanIssues(rawAllIss));
		var reqConf = allowed && (impFinal.length > 0 || candidateId !== null || removeLocs.length > 0 || op === 'delete' || op === 'batch.delete' ||
			op === 'profile.remove' || op === 'profile.purge' || op === 'restore' || op === 'edition.change');
		return {allowed: allowed, impacts: impFinal, losses: lossFinal, issues: issFinal, requiresConfirm: reqConf};
	}

	function computeRefsPlanEnvelope(modelInput) {
		var out = computeRefsPlanModel(modelInput);
		if (isObj(out) && own(out, '__fault')) {
			return {
				v: 1, method: METHOD, kind: 'error',
				data: {
					code: out.__fault.code, path: out.__fault.path, retry: out.__fault.retry,
					writes: 0, requestId: null,
					expected: out.__fault.expected === undefined ? null : out.__fault.expected,
					observed: out.__fault.observed === undefined ? null : out.__fault.observed,
				},
			};
		}
		return {v: 1, method: METHOD, kind: 'response', data: out};
	}

	// ---- Strict protocol validators ----

	function validEpoch(ep) {
		if (!exactKeys(ep, EPOCH_KEYS)) return false;
		if (!isEpochStr(ep.bootId) || !isEpochStr(ep.resourceDigest) || !isEpochStr(ep.capabilityDigest)) return false;
		if (!isUint(ep.wanEpoch) || !isUint(ep.runEpoch) || !isUint(ep.savedRevision)) return false;
		return ep.loadedRevision === null || isUint(ep.loadedRevision);
	}

	function validDraftItem(x) {
		if (!exactKeys(x, DRAFT_REF_KEYS)) return false;
		if (!isLbl(x.owner) || !isLbl(x.role)) return false;
		if (!includes(FAMILIES, x.family) || typeof x.active !== 'boolean') return false;
		if (!includes(BINDINGS, x.binding)) return false;
		if (x.uid !== null && !isId(x.uid)) return false;
		if (x.locator !== null && !isPosLoc(x.locator)) return false;
		if (!includes(FRONT_MODES, x.front)) return false;
		if (x.frontUid !== null && !isId(x.frontUid)) return false;
		if (x.binding === 'fixed' && x.locator === null) return false;
		if (x.binding !== 'fixed' && (x.uid !== null || x.locator !== null)) return false;
		if (x.front === 'fixed' && x.frontUid === null) return false;
		if (x.front !== 'fixed' && x.frontUid !== null) return false;
		return true;
	}

	function checkRequestData(d) {
		if (!exactKeys(d, DATA_KEYS)) return false;
		if (!isId(d.snapshotId) || !validEpoch(d.epoch)) return false;
		if (!includes(OPS, d.op)) return false;
		if (!Array.isArray(d.subjects) || d.subjects.length > 512) return false;
		for (var i = 0; i < d.subjects.length; i++) if (!isId(d.subjects[i])) return false;
		var seenSubj = Object.create(null);
		for (var j = 0; j < d.subjects.length; j++) {
			if (seenSubj[d.subjects[j]]) return false;
			seenSubj[d.subjects[j]] = true;
		}
		if (d.op !== 'edition.change' && d.op !== 'restore' && d.subjects.length === 0) return false;
		if (d.candidateId !== null && !isId(d.candidateId)) return false;
		if (d.nextEdition !== null && d.nextEdition !== 'full' && d.nextEdition !== 'lite') return false;
		if (d.op === 'edition.change' && d.nextEdition !== 'full' && d.nextEdition !== 'lite') return false;
		if (!Array.isArray(d.draftRefs) || d.draftRefs.length > 256) return false;
		var seenSlot = Object.create(null);
		for (var k = 0; k < d.draftRefs.length; k++) {
			var dr = d.draftRefs[k];
			if (!validDraftItem(dr)) return false;
			var sk = dr.owner + '|' + dr.role + '|' + dr.family;
			if (seenSlot[sk]) return false;
			seenSlot[sk] = true;
		}
		return true;
	}

	function checkRequestEnvelope(msg) {
		return exactKeys(msg, ENVELOPE_KEYS) && msg.v === 1 && msg.method === METHOD && msg.kind === 'request' &&
			isObj(msg.data) && checkRequestData(msg.data);
	}

	function validFaultPath(p) {
		return typeof p === 'string' && p.length >= 1 && p.length <= 128 && !/[\x00-\x1f\x7f]/.test(p) && p.indexOf('://') === -1;
	}
	function validPrim(v) {
		if (v === null || typeof v === 'boolean') return true;
		if (typeof v === 'number') return isFinite(v);
		if (typeof v === 'string') return v.length <= 256 && !/[\n\r]/.test(v);
		return false;
	}

	function validateFaultData(d) {
		if (!exactKeys(d, FAULT_KEYS)) return false;
		if (typeof d.code !== 'string' || !CODE_RE.test(d.code)) return false;
		if (!validFaultPath(d.path)) return false;
		if (d.retry !== 'preview' && d.retry !== 'repair') return false;
		if (d.writes !== 0 || d.requestId !== null) return false;
		return validPrim(d.expected) && validPrim(d.observed);
	}

	function validateImpactItem(i) {
		if (!exactKeys(i, IMPACT_KEYS)) return false;
		if (!includes(['saved', 'loaded', 'draft'], i.view)) return false;
		if (!isLbl(i.owner) || !isLbl(i.role)) return false;
		if (!includes(FAMILIES, i.family)) return false;
		if (!Array.isArray(i.path) || i.path.length > 8) return false;
		for (var k = 0; k < i.path.length; k++) {
			if (typeof i.path[k] !== 'string' || !SAFE_PATH_ITEM_RE.test(i.path[k])) return false;
		}
		if (!includes(STATUSES, i.status)) return false;
		if (typeof i.reason !== 'string' || !REASON_RE.test(i.reason)) return false;
		return true;
	}

	function validatePlanDataOut(d) {
		if (!exactKeys(d, OUT_KEYS)) return false;
		if (typeof d.allowed !== 'boolean' || typeof d.requiresConfirm !== 'boolean') return false;
		if (d.requiresConfirm && !d.allowed) return false;
		if (!Array.isArray(d.impacts) || d.impacts.length > 20000) return false;
		if (!Array.isArray(d.losses) || d.losses.length > 20000) return false;
		if (!Array.isArray(d.issues) || d.issues.length > 20000) return false;
		var k;
		for (k = 0; k < d.impacts.length; k++) {
			if (!validateImpactItem(d.impacts[k])) return false;
			if (d.allowed && (d.impacts[k].status === 'blocked' || d.impacts[k].status === 'unknown')) return false;
		}
		for (k = 0; k < d.losses.length; k++) if (!validateImpactItem(d.losses[k])) return false;
		for (k = 0; k < d.issues.length; k++) if (!validateFaultData(d.issues[k])) return false;
		return true;
	}

	function validateResponse(msg) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== METHOD) return false;
		if (msg.kind === 'response') return validatePlanDataOut(msg.data);
		if (msg.kind === 'error') return validateFaultData(msg.data);
		return false;
	}

	function faultEnvelope(code, path, retry, writes) {
		return {
			v: 1, method: METHOD, kind: 'error',
			data: {
				code: code, path: path, retry: retry,
				writes: writes === undefined ? 0 : writes,
				requestId: null, expected: null, observed: null,
			},
		};
	}

	function makeRequest(data) {
		return {v: 1, method: METHOD, kind: 'request', data: deepClone(data)};
	}
	function makeRefsData(fields) {
		var base = {
			snapshotId: fields.snapshotId,
			epoch: deepClone(fields.epoch),
			op: fields.op,
			subjects: (fields.subjects || []).slice(),
			candidateId: fields.candidateId === undefined ? null : fields.candidateId,
			nextEdition: fields.nextEdition === undefined ? null : fields.nextEdition,
			draftRefs: deepClone(fields.draftRefs || []),
		};
		return base;
	}

	function createRefsAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires an internal send(rawJson, meta) channel');
		var send = opts.send;
		var transport = opts.transport || opts.kind || 'internal';

		function missingCaps() {
			var caps = isObj(opts.capabilities) ? opts.capabilities : {};
			return TRANSPORT_CAPABILITIES.filter(function(k) { return caps[k] !== true; });
		}

		function plan(reqOrData, cb) {
			function done(res) { if (typeof cb === 'function') cb(null, res); return res; }
			var missing = missingCaps();
			if (missing.length) {
				return done(faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'preview', 0));
			}
			var msg = (isObj(reqOrData) && own(reqOrData, 'v')) ? reqOrData : makeRequest(reqOrData || {});
			if (!checkRequestEnvelope(msg)) {
				return done(faultEnvelope('INVALID_REQUEST', 'request', 'repair', 0));
			}
			var wire;
			try { wire = JSON.stringify(msg); } catch (e) {
				return done(faultEnvelope('INVALID_REQUEST', 'request', 'repair', 0));
			}
			var reply;
			try {
				reply = send(wire, {transport: transport, method: METHOD, contentType: 'application/json', prewrite: false, readOnly: true});
			} catch (e) {
				return done(faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'preview', 0));
			}
			function handle(val) {
				try {
					var parsed = val;
					if (typeof val === 'string') {
						if (Txn.hasDuplicateJsonKey(val)) return faultEnvelope('INVALID_RESPONSE', 'response', 'preview', 0);
						parsed = JSON.parse(val);
					}
					if (!validateResponse(parsed)) return faultEnvelope('INVALID_RESPONSE', 'response', 'preview', 0);
					return parsed;
				} catch (e) {
					return faultEnvelope('INVALID_RESPONSE', 'response', 'preview', 0);
				}
			}
			if (reply && typeof reply.then === 'function') {
				return reply.then(handle, function() { return faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'preview', 0); }).then(done);
			}
			return done(handle(reply));
		}

		function previewLocal(modelInput) {
			var env = computeRefsPlanEnvelope(modelInput);
			if (!validateResponse(env)) return faultEnvelope('INVALID_RESPONSE', 'localModel', 'preview', 0);
			return env;
		}

		return {plan: plan, preview: plan, previewLocal: previewLocal};
	}

	return {
		METHOD: METHOD,
		OPS: deepClone(OPS),
		BINDINGS: deepClone(BINDINGS),
		FRONT_MODES: deepClone(FRONT_MODES),
		FAMILIES: deepClone(FAMILIES),
		STATUSES: deepClone(STATUSES),
		REPAIR_ACTIONS: deepClone(REPAIR_ACTIONS),
		FULL_TYPES: deepClone(FULL_TYPES),
		LITE_TYPES: deepClone(LITE_TYPES),
		ENVELOPE_KEYS: deepClone(ENVELOPE_KEYS),
		FAULT_KEYS: deepClone(FAULT_KEYS),
		DATA_KEYS: deepClone(DATA_KEYS),
		DRAFT_REF_KEYS: deepClone(DRAFT_REF_KEYS),
		IMPACT_KEYS: deepClone(IMPACT_KEYS),
		OUT_KEYS: deepClone(OUT_KEYS),
		TRANSPORT_CAPABILITIES: deepClone(TRANSPORT_CAPABILITIES),
		overlayDraft: overlayDraft,
		isId: isId,
		exactKeys: exactKeys,
		validEpoch: validEpoch,
		makeRequest: makeRequest,
		makeRefsData: makeRefsData,
		checkRequestData: checkRequestData,
		checkRequestEnvelope: checkRequestEnvelope,
		validateFaultData: validateFaultData,
		validateImpactItem: validateImpactItem,
		validatePlanDataOut: validatePlanDataOut,
		validateResponse: validateResponse,
		faultEnvelope: faultEnvelope,
		createRefsAdapter: createRefsAdapter,
		capForType: capForType,
		nodeCap: nodeCap,
		l3MetaForNode: l3MetaForNode,
		l3AddrListHasV6: l3AddrListHasV6,
		capabilityMatrix: capabilityMatrix,
		repairOptions: repairOptions,
		expandNodeChain: expandNodeChain,
		expandRefChainForView: function(view, r, anytlsUdp, edition) {
			return expandRefChain(makeGraph(view, {}, anytlsUdp || '0', edition || 'full', false), r);
		},
		effectiveFront: effectiveFront,
		effectiveRules: function(view, removeLocs, anytlsUdp, edition, candidateId) {
			var g = makeGraph(view, {}, alt(anytlsUdp, '0') || '0', alt(edition, 'full') || 'full', false);
			return effectiveRules(g, g.refs, removeLocs || [], candidateId === undefined ? null : candidateId);
		},
		listRepairCandidates: listRepairCandidates,
		buildUsageGraph: buildUsageGraph,
		graphRefTargets: graphRefTargets,
		computeRefsPlanModel: computeRefsPlanModel,
		computeRefsPlanEnvelope: computeRefsPlanEnvelope,
		restoreApply: restoreApply,
		subjectResolve: subjectResolve,
		cleanIssues: cleanIssues,
		normIncoming: normIncoming,
		evaluateCandidateForView: function(view, r, candId, removeLocs, anytlsUdp, edition) {
			var g = makeGraph(view, {}, alt(anytlsUdp, '0'), alt(edition, 'full'), false);
			return evaluateCandidate(g, r, candId, removeLocs || []);
		},
		// Pure helpers re-exported for #89 lifecycle precheck parity; implementations unchanged.
		makeGraph: makeGraph,
		keyOfLoc: keyOfLoc,
		expandRefChain: expandRefChain,
		walkNodeFronts: walkNodeFronts,
		frontCapAt: frontCapAt,
		parseDialer: parseDialer,
		normType: normType,
		normOverrides: normOverrides,
		applyOverrides: applyOverrides,
		mergeUniqueLocs: mergeUniqueLocs,
		normLoaded: normLoaded,
		refreshContext: refreshContext,
		refreshIdentMatch: refreshIdentMatch,
		refreshPlan: refreshPlan,
		normQuarantineList: normQuarantineList,
		isRuleRef: isRuleRef,
	};
}));
