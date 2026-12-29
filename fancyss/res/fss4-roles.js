/* Fancyss Horizon 4.0 outlet roles, migration preview and mode roundtrip model (Issue #81).
 * Pure model + session draft reducers. Does not call legacy push_data/dummy_script, never writes node mode 7,
 * and never enables real business role migration (scope roles.plan is intentionally unregistered in executors).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-change.js'));
	} else {
		root.Fss4Roles = factory(root.Fss4Change);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Change) {
	'use strict';

	var ROLES_SCOPE = 'roles.plan';
	var SCOPE_DNS_PLAN = 'dns.plan';
	var DNS_FIELD = 'ss_basic_dns_plan';
	var BINDINGS = ['fixed', 'follow', 'legacy', 'direct', 'reject', 'none', 'inherit'];
	var FRONT_MODES = ['inherit', 'none', 'fixed'];
	var SINGLE_MODES = ['1', '2', '3', '5'];
	var PLAN_MODES = ['1', '2', '3', '5', '7'];
	var ENTRY_MODES = ['2', '5'];
	var LITE_TYPES = [0, 1, 3, 4, 5, 8, 10];
	var FULL_TYPES = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
	var INSTALL_STAGES = ['capture', 'verify', 'stage', 'compare', 'publish'];
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(obj, key) { return hasOwn.call(obj, key); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}
	function sortObj(v) {
		if (Array.isArray(v)) return v.map(sortObj);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).sort().forEach(function(k) { out[k] = sortObj(v[k]); });
			return out;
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
	function uniqueSorted(arr) {
		return Array.from(new Set(arr)).sort();
	}
	function uniqueKeep(arr) {
		var out = [];
		arr.forEach(function(x) { if (out.indexOf(x) === -1) out.push(x); });
		return out;
	}
	function nstr(v) {
		if (v === null || v === undefined) return '';
		return typeof v === 'string' ? v : String(v);
	}
	function nes(v) {
		var s = nstr(v);
		return s.length > 0 ? s : null;
	}
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isId(s) { return typeof s === 'string' && ID_RE.test(s) && s !== '.' && s !== '..'; }
	function exactKeys(obj, keys) {
		if (!isObj(obj)) return false;
		var a = Object.keys(obj).sort(), b = keys.slice().sort();
		if (a.length !== b.length) return false;
		for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
		return true;
	}
	function b64ToUtf8(b64str) {
		if (typeof Buffer !== 'undefined') return Buffer.from(b64str, 'base64').toString('utf8');
		var bin = atob(b64str);
		var bytes = [];
		for (var i = 0; i < bin.length; i++) bytes.push(bin.charCodeAt(i) & 0xff);
		return new TextDecoder().decode(new Uint8Array(bytes));
	}
	function utf8ToB64(str) {
		if (typeof Buffer !== 'undefined') return Buffer.from(str, 'utf8').toString('base64');
		var bytes = new TextEncoder().encode(str);
		var bin = '';
		for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
		return btoa(bin);
	}

	function canonPairs(o) {
		var keys = Object.keys(o || {}).sort(), parts = [];
		keys.forEach(function(k) {
			var v = (o[k] === null || o[k] === undefined) ? '' : String(o[k]);
			parts.push(k + '=' + String(v.length) + ':' + v);
		});
		return parts.join('\n');
	}
	function computeCanonInputs(kv) {
		kv = kv || {};
		function pick(pred) {
			var out = {};
			Object.keys(kv).forEach(function(k) { if (pred(k)) out[k] = kv[k]; });
			return out;
		}
		var dnsAll = pick(function(k) { return k.indexOf('ss_basic_') === 0 && k.indexOf('dns') !== -1; });
		var aclAll = pick(function(k) { return k.indexOf('ss_acl_') === 0; });
		var ip6All = pick(function(k) {
			return k === 'ss_basic_proxy_ipv6' || k === 'ss_basic_proxy_ipv6_node' || k === 'ss_basic_proxy_ipv6_node_identity' || k.indexOf('ss_basic_block_webrtc') === 0;
		});
		var nodesKv = pick(function(k) { return /^fss_node_[0-9]+$/.test(k) || /^ssconf_basic_.+_[0-9]{1,9}$/.test(k); });
		return {kv: canonPairs(kv), rules: nstr(kv.ss_basic_shunt_rules), dns: canonPairs(dnsAll), acl: canonPairs(aclAll), ipv6: canonPairs(ip6All), nodeBlobs: canonPairs(nodesKv)};
	}

	function parseRules(kv) {
		var raw = nstr(kv && kv.ss_basic_shunt_rules);
		if (raw === '') return {rules: [], present: false, corrupt: false};
		var j = null;
		try {
			var txt = b64ToUtf8(raw);
			j = JSON.parse(txt);
		} catch (e) { j = null; }
		if (!Array.isArray(j)) {
			try { j = JSON.parse(raw); } catch (e2) { j = null; }
		}
		if (Array.isArray(j)) return {rules: j, present: true, corrupt: false};
		return {rules: [], present: true, corrupt: true};
	}

	function isValidNodePreferenceMode(m) {
		return typeof m === 'string' && SINGLE_MODES.indexOf(m) !== -1;
	}
	function isValidPlanMode(m) { return typeof m === 'string' && PLAN_MODES.indexOf(m) !== -1; }
	function isValidEntryMode(m) { return typeof m === 'string' && ENTRY_MODES.indexOf(m) !== -1; }

	function targetTokenToBinding(raw, emptyMode) {
		var r = raw === null || raw === undefined ? '' : String(raw), u = r.toUpperCase();
		if (r === '') return emptyMode || 'legacy';
		if (u === 'DIRECT') return 'direct';
		if (u === 'REJECT') return 'reject';
		if (u === 'FOLLOW') return 'follow';
		if (u === 'NONE') return 'none';
		if (u === 'INHERIT') return 'inherit';
		if (/^[0-9]{1,9}$/.test(r) && Number(r) >= 1 && Number(r) <= 999999999) return 'fixed';
		return 'legacy';
	}
	function frontTokenToMode(raw) {
		var r = raw === null || raw === undefined ? '' : String(raw), u = r.toUpperCase();
		if (r === '') return 'inherit';
		if (u === 'NONE' || u === 'DIRECT') return 'none';
		if (/^[0-9]{1,9}$/.test(r) && Number(r) >= 1 && Number(r) <= 999999999) return 'fixed';
		return 'invalid';
	}

	function resolveOne(details, sysDetail, d, depth) {
		if (depth > 6) return {targetKind: 'unresolved', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		var b = d.binding;
		if (b === 'fixed') {
			if (d.state === 'ok') return {targetKind: 'node', resolvedLocator: d.locator, resolvedUid: d.uid, resolvedIdentity: d.identity, viaFollow: false};
			return {targetKind: 'unresolved', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		}
		if (b === 'follow') {
			if (sysDetail && sysDetail.binding === 'fixed' && sysDetail.state === 'ok') {
				return {targetKind: 'node', resolvedLocator: sysDetail.locator, resolvedUid: sysDetail.uid, resolvedIdentity: sysDetail.identity, viaFollow: true};
			}
			return {targetKind: 'unresolved', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		}
		if (b === 'inherit') {
			var r4 = d.family === '6' ? (details[d.owner + '|' + d.role + '|4'] || null) : null;
			if (r4 && r4.binding !== 'inherit') return resolveOne(details, sysDetail, r4, depth + 1);
			var keySelf = d.owner + '|' + d.role + '|' + d.family;
			if (sysDetail && sysDetail.binding === 'fixed' && sysDetail.state === 'ok' && keySelf !== 'sys|system|both') {
				return {targetKind: 'node', resolvedLocator: sysDetail.locator, resolvedUid: sysDetail.uid, resolvedIdentity: sysDetail.identity, viaFollow: false};
			}
			return {targetKind: 'unresolved', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		}
		if (b === 'direct') return {targetKind: 'direct', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		if (b === 'reject') return {targetKind: 'reject', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		if (b === 'none') return {targetKind: 'none', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
		return {targetKind: 'legacy', resolvedLocator: null, resolvedUid: null, resolvedIdentity: null, viaFollow: false};
	}

	// Mirrors pure jq `resolve_against_system` (also used by `roles.resolve` on the shell side).
	function resolveAgainstSystem(input, maybeTarget) {
		var model = isObj(input) && isObj(input.model) ? input.model : input;
		var t = isObj(input) && isObj(input.target) && !maybeTarget ? input.target : maybeTarget;
		var sn;
		if (t.binding === 'fixed') {
			var matches = model.nodes.filter(function(n) { return n.locator === t.locator; });
			var n = matches.length ? matches[0] : null;
			if (!n || n.type === null || n.type === undefined) sn = {binding: 'fixed', state: 'unresolved', locator: t.locator, uid: null, identity: t.identity};
			else if (t.identity !== null && t.identity !== undefined && n.identity !== t.identity) sn = {binding: 'fixed', state: 'identity_mismatch', locator: t.locator, uid: null, identity: t.identity};
			else sn = {binding: 'fixed', state: 'ok', locator: n.locator, uid: n.uid, identity: n.identity};
		} else if (t.binding === 'direct') {
			sn = {binding: 'direct', state: 'ok', locator: null, uid: null, identity: null};
		} else {
			sn = {binding: 'reject', state: 'ok', locator: null, uid: null, identity: null};
		}
		var resolved = model.refs.map(function(rf) {
			var rk = rf.owner + '|' + rf.role + '|' + rf.family;
			var d = model.roleDetails[rk];
			var res = resolveOne(model.roleDetails, sn, d, 0);
			return {
				owner: d.owner, role: d.role, family: d.family, active: d.active, binding: d.binding,
				targetKind: res.targetKind, resolvedLocator: res.resolvedLocator, resolvedUid: res.resolvedUid,
				resolvedIdentity: res.resolvedIdentity, viaFollow: res.viaFollow,
				frontEffectiveLocator: d.frontEffectiveLocator, frontApplicable: d.frontApplicable
			};
		});
		return {
			systemTarget: {
				binding: t.binding,
				locator: t.binding === 'fixed' ? t.locator : null,
				uid: sn.uid, identity: sn.identity, state: sn.state
			},
			resolved: resolved,
			writes: 0
		};
	}

	function selKeysOk(o, keys) { return exactKeys(o, keys); }
	function roleAllowedBindings(rk, fam) {
		if (rk === 'sys|system|both') return ['fixed'];
		if (rk === 'def|fallback|both') return ['fixed', 'follow', 'direct'];
		if (rk === 'bk|backup|both') return ['fixed', 'follow', 'none'];
		if (rk === 'sys|ipv6|6') return ['fixed', 'follow', 'inherit', 'none'];
		if (fam === '6') return ['fixed', 'follow', 'direct', 'reject', 'inherit'];
		return ['fixed', 'follow', 'direct', 'reject'];
	}
	function validFixedLoc(v) { return typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 1 && v <= 999999999; }

	function evalNodeFixedSel(nodes, loc, ident) {
		if (!validFixedLoc(loc)) return {ok: false, proposed: null, node: null, err: 'INVALID_LOCATOR'};
		if (ident !== null && ident !== undefined && (typeof ident !== 'string' || ident.length === 0 || ident.length > 128)) {
			return {ok: false, proposed: null, node: null, err: 'INVALID_IDENTITY'};
		}
		var found = nodes.filter(function(n) { return n.locator === loc; });
		var n = found.length ? found[0] : null;
		if (!n || n.type === null || n.type === undefined) return {ok: false, proposed: null, node: null, err: 'REFERENCE_DANGLING'};
		if (ident !== null && ident !== undefined && n.identity !== ident) return {ok: false, proposed: null, node: null, err: 'IDENTITY_MISMATCH'};
		return {ok: true, proposed: {locator: n.locator, uid: n.uid === undefined ? null : n.uid, identity: n.identity}, node: n, err: null};
	}

	function evalRoleSel(nodes, s, allowed, rk, edition) {
		if (!selKeysOk(s, ['binding', 'locator', 'identity'])) return {ok: false, proposed: null, err: 'INVALID_SELECTION'};
		if (allowed.indexOf(s.binding) === -1) return {ok: false, proposed: null, err: 'BINDING_NOT_ALLOWED'};
		if (s.binding === 'fixed') {
			var r = evalNodeFixedSel(nodes, s.locator, s.identity);
			if (!r.ok) return {ok: false, proposed: null, err: r.err};
			var needShunt = requiresShuntCap(rk);
			if ((needShunt && !isCompatShuntType(r.node.type, jqAlt(r.node.obfs, ''))) ||
				(!needShunt && !isRunType(r.node.type, edition || 'full'))) {
				return {ok: false, proposed: null, err: 'INCOMPATIBLE_PROTOCOL'};
			}
			return {ok: true, proposed: Object.assign({binding: 'fixed'}, r.proposed), err: null};
		}
		if (s.locator !== null && s.locator !== undefined) return {ok: false, proposed: null, err: 'INVALID_SELECTION'};
		if (s.identity !== null && s.identity !== undefined && s.identity !== '') return {ok: false, proposed: null, err: 'INVALID_SELECTION'};
		return {ok: true, proposed: {binding: s.binding, locator: null, uid: null, identity: null}, err: null};
	}

	function evalFrontSel(nodes, s, targetLoc) {
		if (!selKeysOk(s, ['front', 'locator', 'identity'])) return {ok: false, proposed: null, err: 'INVALID_SELECTION'};
		if ((s.front === 'inherit' || s.front === 'none') && (s.locator === null || s.locator === undefined) &&
			(s.identity === null || s.identity === undefined || s.identity === '')) {
			return {ok: true, proposed: {front: s.front, locator: null, uid: null, identity: null}, err: null};
		}
		if (s.front === 'fixed') {
			var r = evalNodeFixedSel(nodes, s.locator, s.identity);
			if (!r.ok) return {ok: false, proposed: null, err: r.err};
			if (targetLoc !== null && targetLoc !== undefined && r.proposed.locator === targetLoc) {
				return {ok: false, proposed: null, err: 'CHAIN_CYCLE'};
			}
			if (!isCompatShuntType(r.node.type, jqAlt(r.node.obfs, ''))) {
				return {ok: false, proposed: null, err: 'INCOMPATIBLE_PROTOCOL'};
			}
			return {ok: true, proposed: Object.assign({front: 'fixed'}, r.proposed), err: null};
		}
		return {ok: false, proposed: null, err: 'INVALID_FRONT_TARGET'};
	}

	function simpleModeSel(s, allowed, errCode) {
		if (!selKeysOk(s, ['mode'])) return {ok: false, err: 'INVALID_SELECTION'};
		if (typeof s.mode !== 'string') return {ok: false, err: errCode};
		if (allowed.indexOf(s.mode) === -1) return {ok: false, err: errCode};
		return {ok: true, err: null};
	}

	function refFollowsSystem(m, resMap, x) {
		var xk = x.owner + '|' + x.role + '|' + x.family;
		if (xk === 'sys|system|both') return false;
		if (x.binding === 'follow') return true;
		if (x.binding === 'inherit' && x.family === '6' && x.owner !== 'sys') {
			var r4 = m.roleDetails && m.roleDetails[x.owner + '|' + x.role + '|4'];
			if (r4 && r4.binding === 'follow') return true;
		}
		if (xk === 'sys|ipv6|6' && (x.binding === 'inherit' || x.binding === 'follow')) return true;
		if (resMap[xk] && resMap[xk].viaFollow === true) return true;
		return false;
	}

	function migrationPreview(input, maybeSel) {
		var m = isObj(input) && isObj(input.model) ? input.model : input;
		var sel = (isObj(input) && own(input, 'selections')) ? (input.selections || {}) : (maybeSel || {});
		var resMap = {};
		(m.resolvedRefs || []).forEach(function(x) { resMap[x.owner + '|' + x.role + '|' + x.family] = x; });
		var activeRuleCount = m.activeRuleCount || 0;
		var sysActiveFollow = uniqueSorted(m.refs.filter(function(x) { return x.active === true && refFollowsSystem(m, resMap, x); }).map(function(x) { return x.owner + '|' + x.role + '|' + x.family; }));
		var sysInactiveFollow = uniqueSorted(m.refs.filter(function(x) { return x.active !== true && refFollowsSystem(m, resMap, x); }).map(function(x) { return x.owner + '|' + x.role + '|' + x.family; }));

		var roleRows = m.refs.map(function(rf) {
			var rk = rf.owner + '|' + rf.role + '|' + rf.family;
			var d = m.roleDetails[rk];
			var allowedB = roleAllowedBindings(rk, d.family);
			var isLegacyLink = d.legacyLinkage !== null && d.legacyLinkage !== undefined && d.legacyLinkage.unconfirmed === true;
			var proposed, req, err;
			if (sel[rk] !== null && sel[rk] !== undefined) {
				var ev = evalRoleSel(m.nodes, sel[rk], allowedB, rk, m.edition || 'full');
				if (ev.ok) {
					if (rk === 'def|fallback|both' && ev.proposed.binding === 'direct' && activeRuleCount < 1) {
						proposed = ev.proposed; req = true; err = 'DIRECT_NO_ACTIVE_RULE';
					} else { proposed = ev.proposed; req = false; err = null; }
				} else { proposed = ev.proposed; req = true; err = ev.err; }
			} else {
				if (d.binding === 'legacy' || isLegacyLink) { proposed = null; req = true; err = null; }
				else if (d.binding === 'fixed') {
					if (d.state === 'ok') {
						proposed = {binding: 'fixed', locator: d.locator, uid: d.uid, identity: d.identity !== null && d.identity !== undefined ? d.identity : (d.identityRaw !== '' ? d.identityRaw : null)};
						req = false; err = null;
					} else if (d.state === 'identity_missing') {
						proposed = null; req = true; err = null;
					} else {
						proposed = {binding: 'fixed', locator: d.locator, uid: d.uid, identity: d.identity !== null && d.identity !== undefined ? d.identity : (d.identityRaw !== '' ? d.identityRaw : null)};
						req = true; err = null;
					}
				} else {
					proposed = {binding: d.binding, locator: null, uid: null, identity: null};
					req = (rk === 'def|fallback|both' && d.binding === 'direct' && activeRuleCount < 1);
					err = req ? 'DIRECT_NO_ACTIVE_RULE' : null;
				}
			}
			var impact = rk === 'sys|system|both' ? uniqueSorted(['sys|system|both'].concat(sysActiveFollow)) : [rk];
			var inactiveImpact = rk === 'sys|system|both' ? sysInactiveFollow.slice() : [];
			var repairIssue = err === 'DIRECT_NO_ACTIVE_RULE' ? '#88' : (req ? (d.repairIssue !== null && d.repairIssue !== undefined ? d.repairIssue : '#89') : null);
			return {
				slot: rk, kind: 'role', owner: d.owner, role: d.role, family: d.family,
				legacyValue: {raw: d.raw, present: d.present, identityRaw: d.identityRaw, identityPresent: d.identityPresent},
				legacyLinkage: isLegacyLink,
				currentInterpretation: {
					binding: d.binding, state: d.state, code: d.code, relationOrigin: d.relationOrigin,
					resolvedLocator: resMap[rk] ? resMap[rk].resolvedLocator : null, legacyLinkage: d.legacyLinkage,
					frontMode: d.front.mode, frontState: d.front.state
				},
				proposedRelation: proposed, requiresChoice: req, choices: allowedB, selectionError: err,
				repairIssue: repairIssue, impactScope: impact, inactiveImpactScope: inactiveImpact
			};
		});

		var rolePropMap = {};
		roleRows.forEach(function(rr) { rolePropMap[rr.slot] = rr.proposedRelation; });
		var propBindMap = {};
		m.refs.forEach(function(rf) {
			var rk = rf.owner + '|' + rf.role + '|' + rf.family;
			var s = sel[rk];
			propBindMap[rk] = (s !== null && s !== undefined && typeof s === 'object' && typeof s.binding === 'string') ? s.binding : rf.binding;
		});

		var frontRows = [];
		m.refs.forEach(function(rf) {
			var rk = rf.owner + '|' + rf.role + '|' + rf.family;
			if (rk === 'sys|system|both' || rk === 'bk|backup|both' || rk === 'rtc|webrtc|4' || rk === 'rtc|webrtc|6') return;
			var d = m.roleDetails[rk];
			var tb = propBindMap[rk] || d.binding;
			var appl = tb !== 'direct' && tb !== 'reject' && tb !== 'none';
			var tLocForFront = null;
			if (rolePropMap[rk] && rolePropMap[rk].binding === 'fixed') tLocForFront = rolePropMap[rk].locator;
			else if (d.binding === 'fixed') tLocForFront = d.locator;
			else if (d.binding === 'inherit' && d.family === '6' && d.owner !== 'sys') {
				var k4 = d.owner + '|' + d.role + '|4';
				tLocForFront = (rolePropMap[k4] && rolePropMap[k4].locator !== undefined && rolePropMap[k4].locator !== null)
					? rolePropMap[k4].locator : (m.roleDetails[k4] && m.roleDetails[k4].locator !== undefined ? m.roleDetails[k4].locator : null);
			}
			var slot = 'front:' + rk;
			var proposed, req, err;
			if (sel[slot] !== null && sel[slot] !== undefined) {
				var ev = evalFrontSel(m.nodes, sel[slot], tLocForFront);
				proposed = ev.proposed; req = !ev.ok; err = ev.ok ? null : ev.err;
			} else {
				proposed = d.front.state === 'identity_missing' ? null : {front: d.front.mode, locator: d.front.locator, uid: d.front.uid, identity: d.front.identity};
				req = appl && d.front.state !== 'ok' && d.front.state !== 'inherit' && d.front.state !== 'none';
				err = null;
			}
			frontRows.push({
				slot: slot, kind: 'front', owner: d.owner, role: d.role, family: d.family,
				legacyValue: {raw: d.front.raw, present: d.front.present, identityRaw: d.front.identityRaw, identityPresent: d.front.identityPresent},
				currentInterpretation: {front: d.front.mode, state: d.front.state, effectiveLocator: d.frontEffectiveLocator, applicable: d.frontApplicable},
				proposedRelation: proposed, requiresChoice: req, choices: ['inherit', 'none', 'fixed'],
				selectionError: err, repairIssue: req ? '#89' : null, impactScope: [rk]
			});
		});

		var pmr, ser, smr;
		if (sel.planMode !== null && sel.planMode !== undefined) {
			var pm = simpleModeSel(sel.planMode, PLAN_MODES, 'INVALID_PLAN_MODE');
			pmr = {proposed: pm.ok ? {planMode: sel.planMode.mode} : null, req: !pm.ok, err: pm.err};
		} else pmr = {proposed: {planMode: m.mode.planMode}, req: m.mode.planMode === null, err: null};

		if (sel.shuntEntry !== null && sel.shuntEntry !== undefined) {
			var se = simpleModeSel(sel.shuntEntry, ENTRY_MODES, 'INVALID_ENTRY_MODE');
			ser = {proposed: se.ok ? {entryMode: sel.shuntEntry.mode} : null, req: !se.ok, err: se.err};
		} else ser = {proposed: {entryMode: m.mode.shuntEntry.effective}, req: false, err: null};

		if (sel.singleMode !== null && sel.singleMode !== undefined) {
			var errSm = (sel.singleMode.mode === '7' || sel.singleMode.mode === 7) ? 'INVALID_NODE_MODE' : 'INVALID_SINGLE_MODE';
			var sm = simpleModeSel(sel.singleMode, SINGLE_MODES, errSm);
			smr = {proposed: sm.ok ? {singleMode: sel.singleMode.mode} : null, req: !sm.ok, err: sm.err};
		} else smr = {proposed: {singleMode: m.mode.lastSingleMode || '2', source: m.mode.lastSingleMode !== null && m.mode.lastSingleMode !== undefined ? 'saved_non7' : 'scheme_default_hint'}, req: false, err: null};

		var nodeRows = m.nodeModes.map(function(nm) {
			var slot = 'nodeMode:' + String(nm.locator);
			var proposed, req, err, inv7 = false;
			if (sel[slot] !== null && sel[slot] !== undefined) {
				var ns = simpleModeSel(sel[slot], SINGLE_MODES, 'INVALID_NODE_MODE');
				if (ns.ok) { proposed = {mode: sel[slot].mode}; req = false; err = null; }
				else {
					proposed = {mode: null}; req = true; err = 'INVALID_NODE_MODE';
					inv7 = (sel[slot].mode === '7' || sel[slot].mode === 7);
				}
			} else { proposed = {mode: nm.mode}; req = nm.needsReselect; err = null; }
			return {
				slot: slot, kind: 'nodeMode', locator: nm.locator,
				legacyValue: {raw: nm.raw, present: nm.present},
				currentInterpretation: {mode: nm.mode, needsReselect: nm.needsReselect, requiresReselect: nm.requiresReselect === undefined ? nm.needsReselect : nm.requiresReselect, legacyEffective: nm.legacyEffective, globalFillForbidden: true},
				proposedRelation: proposed, requiresChoice: req, choices: ['1', '2', '3', '5'],
				selectionError: err, invalidNodeMode7: inv7, impactScope: ['node:' + String(nm.locator)]
			};
		});

		var modeRows = [
			{slot: 'planMode', kind: 'mode', legacyValue: {raw: m.mode.raw, present: m.mode.present}, currentInterpretation: {planMode: m.mode.planMode, usage: m.mode.usage}, proposedRelation: pmr.proposed, requiresChoice: pmr.req, choices: ['7', '1', '2', '3', '5'], selectionError: pmr.err, impactScope: ['scheme']},
			{slot: 'shuntEntry', kind: 'mode', legacyValue: {raw: m.mode.shuntEntry.raw, present: m.mode.shuntEntry.present}, currentInterpretation: {effective: m.mode.shuntEntry.effective}, proposedRelation: ser.proposed, requiresChoice: ser.req, choices: ['2', '5'], selectionError: ser.err, impactScope: ['shuntEntry']},
			{slot: 'singleMode', kind: 'mode', legacyValue: {raw: m.mode.lastSingleMode, present: m.mode.lastSingleMode !== null && m.mode.lastSingleMode !== undefined}, currentInterpretation: {mode: m.mode.lastSingleMode}, proposedRelation: smr.proposed, requiresChoice: smr.req, choices: ['1', '2', '3', '5'], selectionError: smr.err, impactScope: ['singleScheme']}
		];
		var allRows = modeRows.concat(roleRows, frontRows, nodeRows);
		var blockers = allRows.filter(function(r) { return r.requiresChoice; }).map(function(r) { return r.slot; });
		var blocked = blockers.length > 0;
		var ep = m.epoch || {};
		return {
			schema: m.schema, edition: m.edition, view: m.view, snapshotId: m.snapshotId, epoch: deepClone(m.epoch),
			state: m.state, migrationState: blocked ? 'needs_review' : 'ready_to_confirm',
			semanticConfirmed: false, businessPayload: null, canConfirm: !blocked, confirmBlockers: blockers,
			base: {schema: m.schema, savedRevision: ep.savedRevision === undefined || ep.savedRevision === null ? null : ep.savedRevision, kvDigest: m.preserved.kvDigest},
			rows: allRows, writes: 0, businessWrites: 0, cron: 0, preserved: deepClone(m.preserved)
		};
	}

	function putIf(obj, k, v, allow) {
		if (allow === true && (own(obj, k) || v !== '')) obj[k] = v;
		return obj;
	}
	function putIfPresent(obj, k, v) {
		if (own(obj, k)) obj[k] = v;
		return obj;
	}
	function targetKvPair(prop) {
		if (!prop) return {target: '', ident: ''};
		if (prop.binding === 'fixed') return {target: String(prop.locator), ident: prop.identity || ''};
		if (prop.binding === 'follow') return {target: 'FOLLOW', ident: ''};
		if (prop.binding === 'direct') return {target: 'DIRECT', ident: ''};
		if (prop.binding === 'reject') return {target: 'REJECT', ident: ''};
		if (prop.binding === 'inherit') return {target: '', ident: ''};
		return {target: 'NONE', ident: ''};
	}
	function frontKvPair(fprop) {
		if (!fprop) return {front: '', frontIdent: ''};
		if (fprop.front === 'fixed') return {front: String(fprop.locator), frontIdent: fprop.identity || ''};
		if (fprop.front === 'none') return {front: 'NONE', frontIdent: ''};
		return {front: '', frontIdent: ''};
	}
	function nullish(v) { return v === undefined || v === null ? null : v; }
	function altStr(v) { return v === undefined || v === null || v === false ? '' : String(v); }

	function buildMigrationPayload(input) {
		var kv = input.kv || {}, m = input.model, pv = input.preview, sel = input.selections || {};
		var rows = pv.rows || [];
		var roleProp = {}, frontProp = {};
		rows.forEach(function(r) {
			if (r.kind === 'role') roleProp[r.slot] = r.proposedRelation;
			if (r.kind === 'front') frontProp[r.slot] = r.proposedRelation;
		});
		var nodeRows = rows.filter(function(r) { return r.kind === 'nodeMode'; });
		var defProp = roleProp['def|fallback|both'];
		var defFProp = frontProp['front:def|fallback|both'] || {front: m.fallback.front.mode, locator: m.fallback.front.locator, uid: m.fallback.front.uid, identity: m.fallback.front.identity};
		var defTp = targetKvPair(defProp), defFp0 = frontKvPair(defFProp);
		var defFp = (defProp && (defProp.binding === 'direct' || defProp.binding === 'reject')) ? {front: '', frontIdent: ''} : defFp0;
		var defSel = sel['def|fallback|both'] !== null && sel['def|fallback|both'] !== undefined;
		var defFSel = (sel['front:def|fallback|both'] !== null && sel['front:def|fallback|both'] !== undefined) || defSel;
		var schema = m.schema || 1;
		function rowProp(slot) { return rows.filter(function(r) { return r.slot === slot; })[0].proposedRelation; }
		var pmMode = rowProp('planMode').planMode, entryMode = rowProp('shuntEntry').entryMode, smMode = rowProp('singleMode').singleMode;

		var kv1 = Object.assign({}, kv);
		putIf(kv1, 'ss_basic_mode', pmMode, sel.planMode !== null && sel.planMode !== undefined);
		putIf(kv1, 'ss_basic_shunt_ingress_mode', entryMode, sel.shuntEntry !== null && sel.shuntEntry !== undefined);
		putIf(kv1, 'ss_basic_shunt_default_node', defTp.target, defSel);
		putIf(kv1, 'ss_basic_shunt_default_node_identity', defTp.ident, defSel);
		putIf(kv1, 'ss_basic_shunt_default_dialer_node', defFp.front, defFSel);
		putIf(kv1, 'ss_basic_shunt_default_dialer_node_identity', defFp.frontIdent, defFSel);
		var kv2 = Object.assign({}, kv1);
		if (sel['sys|system|both'] !== null && sel['sys|system|both'] !== undefined) {
			var stp = targetKvPair(roleProp['sys|system|both']);
			if (schema === 2) { kv2.fss_node_current = stp.target; kv2.fss_node_current_identity = stp.ident; }
			else {
				putIf(kv2, 'ssconf_basic_node', stp.target, true);
				kv2.fss_current_node_identity = stp.ident === undefined || stp.ident === null ? '' : stp.ident;
				putIfPresent(kv2, 'fss_node_current_identity', stp.ident);
			}
		}
		if (sel['bk|backup|both'] !== null && sel['bk|backup|both'] !== undefined) {
			var bp = roleProp['bk|backup|both'];
			var bt = bp.binding === 'none' ? '' : targetKvPair(bp).target, bi = bp.identity || '';
			if (schema === 2) { kv2.fss_node_failover_backup = bt; kv2.fss_node_failover_identity = bi; }
			else {
				putIf(kv2, 'ss_failover_s4_3', bt, true);
				putIf(kv2, 'fss_failover_node_identity', bi, true);
				putIfPresent(kv2, 'fss_node_failover_identity', bi);
			}
		}
		if (sel['sys|ipv6|6'] !== null && sel['sys|ipv6|6'] !== undefined) {
			var tp6g = targetKvPair(roleProp['sys|ipv6|6']);
			putIf(kv2, 'ss_basic_proxy_ipv6_node', tp6g.target, true);
			putIf(kv2, 'ss_basic_proxy_ipv6_node_identity', tp6g.ident, true);
		}

		var r4map = {}, r6map = {};
		Object.keys(m.roleDetails).forEach(function(k) {
			var v = m.roleDetails[k];
			if (v.ruleIndex !== undefined && v.ruleIndex !== null && v.family === '4') r4map[String(v.ruleIndex)] = {rk: k, d: v};
			if (v.ruleIndex !== undefined && v.ruleIndex !== null && v.family === '6') r6map[String(v.ruleIndex)] = {rk: k, d: v};
		});
		var pr = parseRules(kv);
		var ruleList = pr.rules.slice(), ruleChanged = false;
		for (var i = 0; i < pr.rules.length; i++) {
			var r4i = r4map[String(i)] || {rk: null, d: null}, r6i = r6map[String(i)] || {rk: null, d: null};
			var s4 = r4i.rk !== null ? (sel[r4i.rk] !== null && sel[r4i.rk] !== undefined || sel['front:' + r4i.rk] !== null && sel['front:' + r4i.rk] !== undefined) : false;
			var s6 = r6i.rk !== null ? (sel[r6i.rk] !== null && sel[r6i.rk] !== undefined || sel['front:' + r6i.rk] !== null && sel['front:' + r6i.rk] !== undefined) : false;
			var rOrig = pr.rules[i];
			var rNew;
			if (!isObj(rOrig) || !(s4 || s6)) rNew = rOrig;
			else {
				rNew = deepClone(rOrig);
				if (s4 && roleProp[r4i.rk] != null) {
					var p4 = roleProp[r4i.rk];
					var t4p = targetKvPair(p4);
					var f4def = frontProp['front:' + r4i.rk] || {front: r4i.d.front.mode, locator: r4i.d.front.locator, identity: r4i.d.front.identity};
					var f4p = frontKvPair(f4def);
					var f4u = (p4.binding === 'direct' || p4.binding === 'reject') ? {front: '', frontIdent: ''} : f4p;
					var s4r = sel[r4i.rk] !== null && sel[r4i.rk] !== undefined;
					if (s4r || t4p.target !== nullish(r0Field(rOrig, 'target_node_id')) || t4p.ident !== altStr(nullish(rOrig.target_node_identity))) rNew.target_node_id = t4p.target;
					if (t4p.ident !== '' || own(rOrig, 'target_node_identity') || s4r) rNew.target_node_identity = t4p.ident;
					if (f4u.front !== '' || own(rOrig, 'dialer_node_id') || s4) rNew.dialer_node_id = f4u.front;
					if (f4u.frontIdent !== '' || own(rOrig, 'dialer_node_identity') || s4) rNew.dialer_node_identity = f4u.frontIdent;
				}
				if (s6 && r6i.rk !== null && roleProp[r6i.rk] != null) {
					var p6 = roleProp[r6i.rk];
					var f6def = frontProp['front:' + r6i.rk] || {front: r6i.d.front.mode, locator: r6i.d.front.locator, identity: r6i.d.front.identity};
					var f6p = frontKvPair(f6def);
					if (p6.binding === 'inherit') rNew.ipv6_mode = 'inherit';
					else if (p6.binding === 'direct') rNew.ipv6_mode = 'direct';
					else if (p6.binding === 'reject') rNew.ipv6_mode = 'reject';
					else {
						var t6p = targetKvPair(p6);
						rNew.ipv6_mode = 'node'; rNew.ipv6_node_id = t6p.target; rNew.ipv6_node_identity = t6p.ident;
					}
					if (f6p.front !== '' || own(rOrig, 'ipv6_dialer_node_id') || s6) rNew.ipv6_dialer_node_id = f6p.front;
					if (f6p.frontIdent !== '' || own(rOrig, 'ipv6_dialer_node_identity') || s6) rNew.ipv6_dialer_node_identity = f6p.frontIdent;
				}
			}
			ruleList[i] = rNew;
			if (!deepEqual(rNew, rOrig)) ruleChanged = true;
		}
		var kv3 = Object.assign({}, kv2);
		if (ruleChanged) kv3.ss_basic_shunt_rules = utf8ToB64(JSON.stringify(sortObj(ruleList)));

		var nmMap = {};
		(m.nodeModes || []).forEach(function(nm) { nmMap[String(nm.locator)] = nm; });
		var kvAcc = {kv: kv3, changes: []};
		nodeRows.forEach(function(nr) {
			var locs = nr.slot.replace(/^nodeMode:/, ''), nm = nmMap[locs] || null;
			var mode = (nr.proposedRelation && nr.proposedRelation.mode !== undefined) ? nr.proposedRelation.mode : null;
			if (!nm || mode === null || mode === '7') return;
			if (nm.raw !== mode || !nm.present) {
				kvAcc.changes.push({
					locator: nm.locator, field: 'mode', before: nm.present ? nm.raw : null, beforePresent: !!nm.present,
					after: mode, storageKey: nm.storageKey, inKvPatch: schema === 1, applyVia: schema === 1 ? 'kv' : 'node_editor'
				});
				if (schema === 1) kvAcc.kv['ssconf_basic_mode_' + locs] = mode;
			}
		});
		var kvFinal = kvAcc.kv;
		var allK = Array.from(new Set(Object.keys(kvFinal).concat(Object.keys(kv)))).sort();
		var changes = allK.filter(function(f) { return nullish(kvFinal[f]) !== nullish(kv[f]); }).map(function(f) {
			return {field: f, before: own(kv, f) ? kv[f] : '', beforePresent: own(kv, f), after: kvFinal[f]};
		});
		var changedFields = changes.map(function(c) { return c.field; });
		var addedKeys = changes.filter(function(c) { return !c.beforePresent; }).map(function(c) { return c.field; });
		var kvPatch = {};
		changes.forEach(function(c) { kvPatch[c.field] = c.after; });
		var rbPatch = {};
		Object.keys(roleProp).forEach(function(k) {
			var v = roleProp[k];
			if ((k === 'def|fallback|both' || (sel[k] !== null && sel[k] !== undefined)) && v !== null && v !== undefined) {
				rbPatch[k] = {binding: v.binding, uid: v.binding === 'fixed' ? (v.uid === undefined ? null : v.uid) : null};
			}
		});
		var rulesCh = changedFields.indexOf('ss_basic_shunt_rules') !== -1;
		var ip6Ch = changedFields.indexOf('ss_basic_proxy_ipv6_node') !== -1 || changedFields.indexOf('ss_basic_proxy_ipv6_node_identity') !== -1;
		var ingCh = changedFields.indexOf('ss_basic_shunt_ingress_mode') !== -1;
		var bkT = schema === 2 && (changedFields.indexOf('fss_node_failover_backup') !== -1 || changedFields.indexOf('fss_node_failover_identity') !== -1);
		var bkL = schema === 1 && (changedFields.indexOf('ss_failover_s4_3') !== -1 || changedFields.indexOf('fss_failover_node_identity') !== -1);
		var untouched = ['dns', 'devices', 'acl', 'recoveryPolicy', 'nodeBlobs', 'hiddenFields', 'nodePasswords'];
		if (!rulesCh) untouched.push('rules');
		if (!(rulesCh || ip6Ch)) untouched.push('businessIPv6');
		if (!ingCh) untouched.push('ingress');
		if (!(bkT || bkL)) untouched.push('backup');

		var cd0 = computeCanonInputs(kv), cd1 = computeCanonInputs(kvFinal);
		var presOk = cd0.dns === cd1.dns && cd0.acl === cd1.acl && nullish(kv.ss_basic_fw_batch_restore) === nullish(kvFinal.ss_basic_fw_batch_restore);
		var nodeRowsModes = nodeRows.map(function(nr) { return {locator: nr.locator, mode: nr.proposedRelation.mode}; });
		return {
			ready: pv.migrationState === 'ready_to_confirm' && pv.confirmBlockers.length === 0 && presOk,
			businessPayload: {
				scope: ROLES_SCOPE, persisted: false, writes: 0, businessWrites: 0,
				planMode: pmMode, entryMode: entryMode, singleMode: smMode,
				kvPatch: kvPatch, changes: changes, changedFields: changedFields, addedKeys: addedKeys,
				nodeModeChanges: kvAcc.changes, roleBindings: rbPatch, metadataRoleBindingsPatch: deepClone(rbPatch),
				untouched: untouched, preservedVerified: presOk,
				shuntPlan: {mode: '7', entryMode: entryMode, rulesDigest: m.preserved.rules.digest, rulesChanged: rulesCh, fallback: roleProp['def|fallback|both']},
				singlePlan: {mode: smMode, nodeModes: nodeRowsModes}
			}
		};
	}
	function r0Field(o, k) { return o && own(o, k) ? o[k] : null; }


	function jqAlt(v, alt) { return (v === null || v === undefined || v === false) ? alt : v; }

	function utf8Bytes(str) {
		var s = String(str), out = [];
		for (var i = 0; i < s.length; i++) {
			var cp = s.codePointAt(i);
			if (cp > 0xffff) i++;
			if (cp < 0x80) out.push(cp);
			else if (cp < 0x800) { out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f)); }
			else if (cp < 0x10000) { out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)); }
			else { out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)); }
		}
		return out;
	}

	function sha256Hex(str) {
		var K = [
			0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
			0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
			0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
			0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
			0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
			0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
			0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
		];
		var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
		var bytes = utf8Bytes(str);
		var bitLenHi = Math.floor(bytes.length / 0x20000000);
		var bitLenLo = (bytes.length << 3) >>> 0;
		bytes.push(0x80);
		while ((bytes.length % 64) !== 56) bytes.push(0);
		bytes.push((bitLenHi >>> 24) & 0xff, (bitLenHi >>> 16) & 0xff, (bitLenHi >>> 8) & 0xff, bitLenHi & 0xff);
		bytes.push((bitLenLo >>> 24) & 0xff, (bitLenLo >>> 16) & 0xff, (bitLenLo >>> 8) & 0xff, bitLenLo & 0xff);
		function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
		for (var off = 0; off < bytes.length; off += 64) {
			var w = new Array(64);
			for (var t = 0; t < 16; t++) {
				w[t] = ((bytes[off + t * 4] << 24) | (bytes[off + t * 4 + 1] << 16) | (bytes[off + t * 4 + 2] << 8) | bytes[off + t * 4 + 3]) >>> 0;
			}
			for (var u = 16; u < 64; u++) {
				var s0 = rotr(w[u - 15], 7) ^ rotr(w[u - 15], 18) ^ (w[u - 15] >>> 3);
				var s1 = rotr(w[u - 2], 17) ^ rotr(w[u - 2], 19) ^ (w[u - 2] >>> 10);
				w[u] = (w[u - 16] + s0 + w[u - 7] + s1) >>> 0;
			}
			var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
			for (var r = 0; r < 64; r++) {
				var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
				var ch = (e & f) ^ (~e & g);
				var t1 = (h + S1 + ch + K[r] + w[r]) >>> 0;
				var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
				var maj = (a & b) ^ (a & c) ^ (b & c);
				var t2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
			H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
		}
		return H.map(function(x) { return ('00000000' + x.toString(16)).slice(-8); }).join('');
	}

	function storageDigestOf(kv) {
		return sha256Hex(computeCanonInputs(kv || {}).kv);
	}
	function savedRevisionOf(kv) {
		var raw = kv && own(kv, 'fss4_saved_revision') ? String(kv.fss4_saved_revision) : '';
		if (/^[0-9]{1,15}$/.test(raw)) return Number(raw);
		return 0;
	}
	function makeRecoveryDescriptor(jobId, kv) {
		return {jobId: jobId, verified: true, storageDigest: storageDigestOf(kv), savedRevision: savedRevisionOf(kv)};
	}
	function checkRecoveryDescriptor(rec, kv, epochSavedRevision) {
		if (!isObj(rec) || rec.verified !== true || typeof rec.jobId !== 'string' || rec.jobId.length === 0 ||
			typeof rec.storageDigest !== 'string' || !/^[0-9a-f]{64}$/.test(rec.storageDigest) ||
			!isUint(rec.savedRevision)) {
			return {ok: false, code: 'NO_SNAPSHOT', path: 'recovery'};
		}
		if (rec.storageDigest !== storageDigestOf(kv) || rec.savedRevision !== savedRevisionOf(kv)) {
			return {ok: false, code: 'CONFLICT', path: 'recovery'};
		}
		if (epochSavedRevision !== undefined && epochSavedRevision !== null && rec.savedRevision !== epochSavedRevision) {
			return {ok: false, code: 'CONFLICT', path: 'recovery'};
		}
		return {ok: true};
	}

	function posloc(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 1 && v <= 999999999) return v;
		if (typeof v === 'string' && /^[0-9]{1,9}$/.test(v)) {
			var n = Number(v);
			if (n >= 1 && n <= 999999999) return n;
		}
		return null;
	}
	function normType(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 0 && v <= 999) return v;
		if (typeof v === 'string' && /^[0-9]{1,3}$/.test(v)) return Number(v);
		return null;
	}
	function sourceOf(doc) {
		var pid = nes(doc._profile_id), scope = nes(doc._source_scope);
		if (pid !== null) return pid;
		if (scope !== null && scope !== 'local') return scope;
		if (doc._source === 'manual' || doc._source === 'local') return 'local';
		if (doc._schema === 2) return 'local';
		return null;
	}
	function isCompatShuntType(t, obfs) {
		if (t === 0) return obfs === '' || obfs === '0' || obfs === 'http';
		return t === 3 || t === 4 || t === 5 || t === 8;
	}
	function isRunType(t, ed) {
		if (ed === 'lite') return LITE_TYPES.indexOf(t) !== -1;
		return FULL_TYPES.indexOf(t) !== -1;
	}
	function requiresShuntCap(rk) {
		return rk !== 'sys|system|both' && rk !== 'bk|backup|both';
	}
	function cleanOwnerLocal(v, fb) {
		var s = nstr(v);
		if (s.length === 0 || s.indexOf('://') !== -1) return fb;
		var c = s.replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 64);
		return c.length > 0 && c !== '.' && c !== '..' ? c : fb;
	}
	function safePrim(v) {
		if (v === null || v === undefined || typeof v === 'number' || typeof v === 'boolean') return v === undefined ? null : v;
		if (typeof v === 'string') {
			if (v.indexOf('://') !== -1 || /[\x00-\x1f]/.test(v) || /password|passwd|_pass|passphrase|secret|preshared|privkey|privatekey|finalmask|fmpass|fm_pass|token|uuid|publickey|shortid|online_links|base64_links|_json|subscribe_profile_payload/.test(v.toLowerCase())) return null;
			return v.slice(0, 64);
		}
		return null;
	}
	function issueItem(code, path, retry, exp, obs) {
		return {
			code: code, path: String(path).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128), retry: retry,
			writes: 0, requestId: null, expected: safePrim(exp), observed: safePrim(obs)
		};
	}

	function normRbEntry(key, v) {
		if (typeof v === 'string') return v.length > 0 ? {key: key, binding: 'fixed', uid: v} : null;
		if (!isObj(v)) return null;
		var o = nstr(jqAlt(v.owner, '')), r = nstr(jqAlt(v.role, ''));
		var k = (o.length > 0 && r.length > 0) ? (o + '|' + r + '|' + nstr(jqAlt(v.family, 'both'))) : key;
		var b = v.binding !== undefined && v.binding !== null ? v.binding : null;
		var u = nes(v.uid);
		var bb = (b === 'follow' || b === 'fixed') ? b : (u !== null ? 'fixed' : null);
		if (bb === null || k.length === 0) return null;
		return {key: k, binding: bb, uid: u};
	}
	function metaRbMap(m) {
		var raw = m || {}, list = [];
		if (isObj(raw)) Object.keys(raw).forEach(function(k) {
			var e = normRbEntry(k, raw[k]);
			if (e) list.push(e);
		});
		else if (Array.isArray(raw)) raw.forEach(function(item) {
			if (isObj(item)) { var e = normRbEntry('', item); if (e) list.push(e); }
		});
		var out = {};
		list.forEach(function(e) { out[e.key] = {binding: e.binding, uid: e.uid}; });
		return out;
	}

	function b64Strict(str) {
		var c = String(str).replace(/\s+/g, '');
		if (c.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(c) || (c.length % 4) === 1) return null;
		try {
			while (c.length % 4 !== 0) c += '=';
			return b64ToUtf8(c);
		} catch (e) { return null; }
	}
	function parseBlob(present, raw) {
		if (!present) return {status: 'missing', doc: null};
		if (raw === '') return {status: 'empty', doc: null};
		var t = b64Strict(raw);
		if (t === null) return {status: 'bad_base64', doc: null};
		try {
			var d = JSON.parse(t);
			if (isObj(d)) return {status: 'ok', doc: d};
		} catch (e) {}
		return {status: 'bad_json', doc: null};
	}
	function parsePhaseA(kv) {
		kv = kv || {};
		var sraw = kv.fss_data_schema || '';
		var schema = sraw === '2' ? 2 : (sraw === '1' || sraw === '' ? 1 : 0);
		if (schema === 2) {
			var opresent = own(kv, 'fss_node_order');
			var oval = jqAlt(kv.fss_node_order, '');
			var orderEmpty = opresent && oval === '';
			var tokens = (!opresent || oval === '') ? [] : oval.split(',');
			var items = tokens.map(function(t, i) {
				if (/^[0-9]{1,9}$/.test(t)) {
					var loc = Number(t);
					if (loc > 0) {
						var ls = String(loc), key = 'fss_node_' + ls;
						return Object.assign(parseBlob(own(kv, key), jqAlt(kv[key], '')), {index: i, token: t, locator: loc});
					}
					return {index: i, token: t, locator: null, status: 'bad_token', doc: null};
				}
				return {index: i, token: t, locator: null, status: 'bad_token', doc: null};
			});
			var om = {};
			items.forEach(function(it) { if (it.locator !== null) om[String(it.locator)] = true; });
			var diskMap = {};
			Object.keys(kv).forEach(function(k) {
				if (/^fss_node_[0-9]{1,9}$/.test(k)) {
					var n = Number(k.slice('fss_node_'.length));
					if (n > 0) diskMap[String(n)] = true;
				}
			});
			var diskLocs = Object.keys(diskMap).map(Number).sort(function(a, b) { return a - b; });
			var orphans = [];
			diskLocs.forEach(function(l) {
				if (!own(om, String(l))) orphans.push(Object.assign(parseBlob(true, jqAlt(kv['fss_node_' + String(l)], '')), {locator: l}));
			});
			return {schema: schema, orderPresent: opresent, orderEmpty: orderEmpty, items: items, orphans: orphans};
		}
		if (schema === 1) {
			var entries = [];
			Object.keys(kv).sort().forEach(function(k) {
				if (!/^ssconf_basic_.+_[0-9]{1,9}$/.test(k)) return;
				var rest = k.slice('ssconf_basic_'.length), ui = rest.lastIndexOf('_');
				if (ui <= 0) return;
				var f = rest.slice(0, ui), idStr = rest.slice(ui + 1);
				var idn = Number(idStr);
				if (idn > 0) entries.push({sid: idStr, id: idn, field: f, value: kv[k]});
			});
			entries.sort(function(a, b) { return a.sid < b.sid ? -1 : (a.sid > b.sid ? 1 : 0); });
			var groups = [];
			entries.forEach(function(e) {
				var g = groups.length ? groups[groups.length - 1] : null;
				if (!g || g.sid !== e.sid) { g = {sid: e.sid, locator: e.id, doc: {}}; groups.push(g); }
				g.doc[e.field] = e.value;
			});
			groups.sort(function(a, b) { return a.locator !== b.locator ? a.locator - b.locator : (a.sid < b.sid ? -1 : (a.sid > b.sid ? 1 : 0)); });
			var s1Items = groups.map(function(g, i) {
				return {sid: g.sid, locator: g.locator, doc: g.doc, index: i, token: g.sid, status: 'ok'};
			});
			return {schema: 1, orderPresent: true, orderEmpty: false, items: s1Items, orphans: []};
		}
		return {schema: 0, orderPresent: false, orderEmpty: false, items: [], orphans: []};
	}

	function buildNodeBase(ctx) {
		var kv = ctx.kv, pa = ctx.pa, mr = ctx.metaRaw, gmode = jqAlt(kv.ss_basic_mode, '');
		var lc = {};
		pa.items.forEach(function(it) { if (it.locator !== null) { var ls = String(it.locator); lc[ls] = (own(lc, ls) ? lc[ls] : 0) + 1; } });
		var um = isObj(mr) ? jqAlt(mr.uidMap, {}) : {};
		var uentries = [];
		if (isObj(um)) {
			Object.keys(um).forEach(function(k) {
				if (!/^[0-9]{1,9}$/.test(k)) return;
				var v = um[k], e;
				if (typeof v === 'string') e = {uid: v.length > 0 ? v : null, source: null, identity: null};
				else if (isObj(v)) e = {uid: nes(v.uid), source: typeof v.source === 'string' ? nes(v.source) : null, identity: typeof v.identity === 'string' ? nes(v.identity) : null};
				else e = {uid: null, source: null, identity: null};
				uentries.push({l: Number(k), e: e});
			});
		} else if (Array.isArray(um)) {
			um.forEach(function(o) {
				if (!isObj(o)) return;
				var l = posloc(jqAlt(jqAlt(jqAlt(o.locator, o._id), o.id), null));
				if (l === null) return;
				var e = isObj(o) ? {uid: nes(o.uid), source: typeof o.source === 'string' ? nes(o.source) : null, identity: typeof o.identity === 'string' ? nes(o.identity) : null} : {uid: null};
				uentries.push({l: l, e: e});
			});
		}
		uentries = uentries.filter(function(u) { return u.e.uid !== null; });
		var ucnt = {};
		uentries.forEach(function(u) { var ls = String(u.l); ucnt[ls] = (own(ucnt, ls) ? ucnt[ls] : 0) + 1; });
		var nb0 = [];
		pa.items.forEach(function(it) {
			if (it.locator === null || it.locator === undefined) return;
			var ls = String(it.locator), lcN = own(lc, ls) ? lc[ls] : 1, d = it.doc || {};
			var itemOk = it.status === 'ok';
			var idt = itemOk ? nes(d._identity) : null, src = itemOk ? sourceOf(d) : null, typ = itemOk ? normType(d.type) : null;
			var uid0 = null;
			if ((own(ucnt, ls) ? ucnt[ls] : 0) === 1) {
				for (var i = 0; i < uentries.length; i++) {
					var u = uentries[i];
					if (u.l === it.locator && u.e.uid !== null &&
						(u.e.identity === null || (idt !== null && u.e.identity === idt)) &&
						(u.e.source === null || src === null || u.e.source === src)) { uid0 = u.e.uid; break; }
				}
			}
			var present, mraw, cross = false;
			if (pa.schema === 2) {
				present = own(d, 'mode');
				var dv = d.mode;
				mraw = (dv === null || dv === undefined) ? null : (typeof dv === 'string' ? dv : (typeof dv === 'number' || typeof dv === 'boolean' ? String(dv) : ''));
				var ckey = kv['ssconf_basic_mode_' + ls];
				cross = ckey !== null && ckey !== undefined && jqAlt(ckey, '') !== jqAlt(mraw, '');
			} else {
				present = own(kv, 'ssconf_basic_mode_' + ls);
				mraw = present ? jqAlt(kv['ssconf_basic_mode_' + ls], '') : null;
			}
			var hasMode = isValidNodePreferenceMode(mraw);
			nb0.push({
				locator: it.locator, index: it.index, status: it.status, token: it.token, doc: d,
				source: src, identity: idt, type: typ, obfs: nstr(d.ss_obfs), uid0: uid0,
				dupLoc: lcN > 1, itemOk: itemOk,
				modePresent: present, modeRaw: present ? jqAlt(mraw, '') : null,
				mode: hasMode ? mraw : null,
				needsReselect: !hasMode,
				requiresReselect: !hasMode,
				reselectReason: hasMode ? null : (!present ? 'missing' : (mraw === '7' ? 'shunt_mode_7' : (jqAlt(mraw, '') === '' ? 'empty' : 'invalid_mode'))),
				legacyEffective: hasMode ? mraw : (gmode === '7' ? '2' : '1'),
				crossFormatResidual: cross
			});
		});
		var uidFreq = {}, idCnt = {};
		nb0.forEach(function(n) {
			if (n.uid0 !== null) { var uk = String(n.uid0); uidFreq[uk] = (own(uidFreq, uk) ? uidFreq[uk] : 0) + 1; }
			if (n.identity !== null) { var ik0 = (n.source || '') + '\u0000' + n.identity; idCnt[ik0] = (own(idCnt, ik0) ? idCnt[ik0] : 0) + 1; }
		});
		return nb0.map(function(n) {
			var dupU = n.uid0 !== null && uidFreq[String(n.uid0)] > 1;
			var ik = (n.source || '') + '\u0000' + (n.identity || '');
			var ambId = ((own(idCnt, ik) ? idCnt[ik] : 0) > 1) || dupU;
			return Object.assign({}, n, {
				uid: dupU ? null : n.uid0, ambId: ambId,
				baseOk: n.itemOk && !n.dupLoc && !ambId && n.type !== null && n.identity !== null,
				storageKey: pa.schema === 2 ? ('fss_node_' + String(n.locator) + '.mode') : ('ssconf_basic_mode_' + String(n.locator))
			});
		});
	}

	function chainHasCycle(g, cur, visited, depth) {
		if (cur === null || cur === undefined || depth > 8) return false;
		if (visited.indexOf(cur) !== -1) return true;
		var n = g.byLoc[String(cur)] || null;
		if (!n) return false;
		var dr = nstr(n.doc._dialer_proxy);
		var next = (/^[0-9]{1,9}$/.test(dr) && Number(dr) >= 1 && Number(dr) <= 999999999) ? Number(dr) : null;
		if (next === null) return false;
		return chainHasCycle(g, next, visited.concat([cur]), depth + 1);
	}

	function nodeDialerEval(g, loc) {
		if (loc === null || loc === undefined) return {ok: true, effectiveLocator: null, state: 'inherit', code: null};
		var n = g.byLoc[String(loc)] || null;
		if (!n) return {ok: true, effectiveLocator: null, state: 'inherit', code: null};
		var dr = nstr(n.doc._dialer_proxy), du = dr.toUpperCase();
		if (dr === '' || du === 'NONE' || du === '0' || du === 'DIRECT') {
			return {ok: true, effectiveLocator: null, state: 'inherit', code: null};
		}
		if (/^[0-9]{1,9}$/.test(dr) && Number(dr) >= 1 && Number(dr) <= 999999999) {
			var dl = Number(dr), fn = g.byLocAll[String(dl)] || null, didt = nes(n.doc._dialer_proxy_identity);
			if (dl === loc || chainHasCycle(g, dl, [loc], 0)) {
				return {ok: false, effectiveLocator: null, state: 'cycle', code: 'CHAIN_CYCLE'};
			}
			if (!fn) return {ok: false, effectiveLocator: null, state: 'dangling', code: 'REFERENCE_DANGLING'};
			if (fn.dupLoc) return {ok: false, effectiveLocator: null, state: 'ambiguous', code: 'DUPLICATE_LOCATOR'};
			if (didt !== null && (fn.identity === null || fn.identity !== didt)) {
				return {ok: false, effectiveLocator: null, state: 'identity_mismatch', code: 'IDENTITY_MISMATCH', expectedIdent: didt, observedIdent: fn.identity};
			}
			if (fn.type === null || !fn.itemOk) return {ok: false, effectiveLocator: null, state: 'invalid', code: 'INVALID_NODE_TYPE'};
			if (!isCompatShuntType(fn.type, fn.obfs)) return {ok: false, effectiveLocator: null, state: 'incompatible', code: 'INCOMPATIBLE_PROTOCOL'};
			return {ok: true, effectiveLocator: dl, state: 'inherit', code: null};
		}
		return {ok: false, effectiveLocator: null, state: 'invalid', code: 'INVALID_FRONT_TARGET'};
	}

	function makeModelCtx(ctx) {
		var kv = ctx.kv, pa = ctx.pa, nb = buildNodeBase(ctx), byLoc = {}, byLocAll = {};
		nb.forEach(function(n) {
			var ls = String(n.locator);
			if (!n.dupLoc) byLoc[ls] = n;
			if (!own(byLocAll, ls) || !isObj(byLocAll[ls])) byLocAll[ls] = n;
		});
		var metaRaw = isObj(ctx.metaRaw) ? ctx.metaRaw : {};
		var rb = metaRbMap(isObj(metaRaw) ? jqAlt(metaRaw.roleBindings, {}) : {});
		var pr = parseRules(kv), gmode = jqAlt(kv.ss_basic_mode, '');
		var cip = jqAlt(kv.fss_node_current_identity, ''), cil = jqAlt(kv.fss_current_node_identity, '');
		var fip = jqAlt(kv.fss_node_failover_identity, ''), fil = jqAlt(kv.fss_failover_node_identity, '');
		var schema2 = pa.schema === 2;
		return {
			kv: kv, pa: pa, metaRaw: metaRaw, metaPresent: ctx.metaPresent === true,
			edition: ctx.edition || 'full',
			nodes: nb, byLoc: byLoc, byLocAll: byLocAll, metaRb: rb, rules: pr, gmode: gmode,
			activeRuleLocs: [], activeRuleCount: 0,
			sysRaw: nstr(schema2 ? kv.fss_node_current : kv.ssconf_basic_node),
			sysPresent: own(kv, schema2 ? 'fss_node_current' : 'ssconf_basic_node'),
			sysIdentRaw: cip !== '' ? cip : jqAlt(kv.fss_current_node_identity, ''),
			sysIdentConflict: cip !== '' && cil !== '' && cip !== cil,
			bkRaw: nstr(schema2 ? kv.fss_node_failover_backup : kv.ss_failover_s4_3),
			bkPresent: own(kv, schema2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3'),
			bkIdentRaw: fip !== '' ? fip : jqAlt(kv.fss_failover_node_identity, '')
		};
	}

	function evalTargetModel(g, raw, identRaw, present, rk, emptyMode) {
		var r = jqAlt(raw, ''), u = r.toUpperCase(), idt = nes(identRaw), t;
		var m = own(g.metaRb, rk) ? g.metaRb[rk] : null;
		if (r === '') {
			if (emptyMode === 'none') t = {binding: 'none', state: 'ok', code: null, uid: null, locator: null, identity: null};
			else if (emptyMode === 'inherit') t = {binding: 'inherit', state: 'ok', code: null, uid: null, locator: null, identity: null};
			else if (emptyMode === 'follow') t = {binding: 'follow', state: 'ok', code: null, uid: null, locator: null, identity: null};
			else t = {binding: 'legacy', state: 'unconfirmed', code: null, uid: null, locator: null, identity: null};
		} else if (u === 'DIRECT') t = {binding: 'direct', state: 'ok', code: null, uid: null, locator: null, identity: null};
		else if (u === 'REJECT') t = {binding: 'reject', state: 'ok', code: null, uid: null, locator: null, identity: null};
		else if (u === 'FOLLOW') t = {binding: 'follow', state: 'ok', code: null, uid: null, locator: null, identity: null};
		else if (u === 'NONE') t = {binding: 'none', state: 'ok', code: null, uid: null, locator: null, identity: null};
		else if (u === 'INHERIT') t = {binding: 'inherit', state: 'ok', code: null, uid: null, locator: null, identity: null};
		else if (/^[0-9]{1,9}$/.test(r) && Number(r) >= 1 && Number(r) <= 999999999) {
			var loc = Number(r), n = g.byLocAll[String(loc)] || null;
			if (!n) t = {binding: 'fixed', state: 'dangling', code: 'REFERENCE_DANGLING', uid: null, locator: loc, identity: idt};
			else if (n.dupLoc) t = {binding: 'fixed', state: 'ambiguous', code: 'DUPLICATE_LOCATOR', uid: null, locator: loc, identity: idt};
			else if (idt !== null && (n.identity === null || n.identity !== idt)) t = {binding: 'fixed', state: 'identity_mismatch', code: 'IDENTITY_MISMATCH', uid: null, locator: loc, identity: idt, expectedIdent: idt, observedIdent: n.identity};
			else if (n.identity === null) t = {binding: 'fixed', state: 'identity_missing', code: 'MISSING_IDENTITY', uid: null, locator: loc, identity: null};
			else if (n.ambId) t = {binding: 'fixed', state: 'ambiguous', code: 'AMBIGUOUS_IDENTITY', uid: null, locator: loc, identity: n.identity};
			else if (n.type === null || !n.itemOk) t = {binding: 'fixed', state: 'invalid', code: 'INVALID_NODE_TYPE', uid: null, locator: loc, identity: n.identity};
			else {
				var metaFix = g.metaPresent === true && m !== null && m.binding === 'fixed' && m.uid !== null;
				if (metaFix && (n.uid === null || m.uid !== n.uid)) {
					t = {binding: 'fixed', state: 'identity_mismatch', code: 'IDENTITY_MISMATCH', uid: null, locator: loc, identity: idt, expectedIdent: m.uid, observedIdent: n.uid};
				} else if (idt === null && !metaFix) {
					t = {binding: 'fixed', state: 'identity_missing', code: 'MISSING_REFERENCE_IDENTITY', uid: null, locator: loc, identity: null, relationOrigin: 'legacy_unverified'};
				} else if ((requiresShuntCap(rk) && !isCompatShuntType(n.type, n.obfs)) ||
					(!requiresShuntCap(rk) && !isRunType(n.type, g.edition))) {
					t = {binding: 'fixed', state: 'incompatible', code: 'INCOMPATIBLE_PROTOCOL', uid: n.uid, locator: loc, identity: n.identity};
					if (idt === null && metaFix) t.relationOrigin = 'metadata';
				} else {
					t = {binding: 'fixed', state: 'ok', code: null, uid: n.uid, locator: loc, identity: n.identity};
					if (idt === null && metaFix) t.relationOrigin = 'metadata';
				}
			}
		} else if (u === 'UNRESOLVED') t = {binding: 'legacy', state: 'invalid_target', code: 'UNRESOLVED_TARGET', uid: null, locator: null, identity: idt};
		else t = {binding: 'legacy', state: 'invalid_target', code: 'INVALID_REFERENCE_TARGET', uid: null, locator: null, identity: idt};

		if (g.metaPresent === true && m !== null) {
			if (m.binding === 'follow' && (t.binding === 'legacy' || t.binding === 'fixed' || t.binding === 'follow')) {
				t = Object.assign({}, t, {binding: 'follow', state: 'ok', code: null, uid: null, locator: null, identity: null, relationOrigin: 'metadata'});
			} else if (m.binding === 'fixed' && m.uid !== null && t.binding === 'fixed' && (t.state === 'ok' || t.state === 'identity_missing') && (t.uid === null || m.uid !== t.uid)) {
				t = Object.assign({}, t, {uid: null, state: 'identity_mismatch', code: 'IDENTITY_MISMATCH', expectedIdent: m.uid, observedIdent: t.uid});
			}
		}
		var origin = own(t, 'relationOrigin') ? t.relationOrigin : (t.binding === 'follow' && u === 'FOLLOW' ? 'explicit_key' : (t.binding === 'legacy' ? 'legacy_unconfirmed' : 'key'));
		return Object.assign({}, t, {
			raw: r, present: present === true,
			identityRaw: identRaw === null || identRaw === undefined ? '' : nstr(identRaw),
			identityPresent: identRaw !== null && identRaw !== undefined && nstr(identRaw) !== '',
			relationOrigin: origin
		});
	}

	function evalFrontModel(g, raw, identRaw, present, targetLoc) {
		var r = jqAlt(raw, ''), u = r.toUpperCase(), idt = nes(identRaw), f;
		if (r === '') f = {mode: 'inherit', state: 'inherit', code: null, uid: null, locator: null, identity: null};
		else if (u === 'NONE' || u === 'DIRECT') f = {mode: 'none', state: 'none', code: null, uid: null, locator: null, identity: null};
		else if (/^[0-9]{1,9}$/.test(r) && Number(r) >= 1 && Number(r) <= 999999999) {
			var loc = Number(r), n = g.byLocAll[String(loc)] || null;
			if (!n) f = {mode: 'fixed', state: 'dangling', code: 'REFERENCE_DANGLING', uid: null, locator: loc, identity: idt};
			else if (n.dupLoc) f = {mode: 'fixed', state: 'ambiguous', code: 'DUPLICATE_LOCATOR', uid: null, locator: loc, identity: idt};
			else if (idt !== null && (n.identity === null || n.identity !== idt)) f = {mode: 'fixed', state: 'identity_mismatch', code: 'IDENTITY_MISMATCH', uid: null, locator: loc, identity: idt, expectedIdent: idt, observedIdent: n.identity};
			else if (n.identity === null) f = {mode: 'fixed', state: 'identity_missing', code: 'MISSING_IDENTITY', uid: null, locator: loc, identity: null};
			else if (n.ambId) f = {mode: 'fixed', state: 'ambiguous', code: 'AMBIGUOUS_IDENTITY', uid: null, locator: loc, identity: n.identity};
			else if (n.type === null || !n.itemOk) f = {mode: 'fixed', state: 'invalid', code: 'INVALID_NODE_TYPE', uid: null, locator: loc, identity: n.identity};
			else if (idt === null) f = {mode: 'fixed', state: 'identity_missing', code: 'MISSING_REFERENCE_IDENTITY', uid: null, locator: loc, identity: null};
			else if ((targetLoc !== null && targetLoc !== undefined && (loc === targetLoc || chainHasCycle(g, loc, [targetLoc], 0))) ||
				((targetLoc === null || targetLoc === undefined) && chainHasCycle(g, loc, [], 0))) {
				f = {mode: 'fixed', state: 'cycle', code: 'CHAIN_CYCLE', uid: n.uid, locator: loc, identity: n.identity};
			} else if (!isCompatShuntType(n.type, n.obfs)) {
				f = {mode: 'fixed', state: 'incompatible', code: 'INCOMPATIBLE_PROTOCOL', uid: n.uid, locator: loc, identity: n.identity};
			} else f = {mode: 'fixed', state: 'ok', code: null, uid: n.uid, locator: loc, identity: n.identity};
		} else f = {mode: 'fixed', state: 'invalid', code: 'INVALID_FRONT_TARGET', uid: null, locator: null, identity: idt};
		return Object.assign({}, f, {
			raw: r, present: present === true,
			identityRaw: identRaw === null || identRaw === undefined ? '' : nstr(identRaw),
			identityPresent: identRaw !== null && identRaw !== undefined && nstr(identRaw) !== ''
		});
	}

	function buildDetailModel(g, owner, role, family, active, raw, identRaw, present, emptyMode, fraw, fidentRaw, fpresent, inheritTargetLoc) {
		var rk = owner + '|' + role + '|' + family;
		var t = evalTargetModel(g, raw, identRaw, present, rk, emptyMode);
		var effTargetLoc = t.binding === 'fixed' ? t.locator : (t.binding === 'inherit' ? (inheritTargetLoc === undefined ? null : inheritTargetLoc) : null);
		var f0 = evalFrontModel(g, fraw, fidentRaw, fpresent, effTargetLoc);
		var noFront = t.binding === 'direct' || t.binding === 'reject' || t.binding === 'none';
		var fe;
		if (noFront) fe = {applicable: false, effectiveLocator: null, state: f0.state, code: f0.code};
		else if (f0.mode === 'none') fe = {applicable: true, effectiveLocator: null, state: f0.state, code: f0.code};
		else if (f0.mode === 'fixed') fe = {applicable: true, effectiveLocator: f0.state === 'ok' ? f0.locator : null, state: f0.state, code: f0.code};
		else {
			var nd = nodeDialerEval(g, effTargetLoc);
			fe = {applicable: true, effectiveLocator: nd.effectiveLocator, state: nd.state, code: nd.code,
				expectedIdent: jqAlt(nd.expectedIdent, null), observedIdent: jqAlt(nd.observedIdent, null)};
		}
		var front = Object.assign({}, f0, fe, {
			expectedIdent: jqAlt(fe.expectedIdent, jqAlt(f0.expectedIdent, null)),
			observedIdent: jqAlt(fe.observedIdent, jqAlt(f0.observedIdent, null))
		});
		var dirNoRule = rk === 'def|fallback|both' && t.binding === 'direct' && g.activeRuleCount < 1;
		var sysPos = posloc(g.sysRaw);
		var sameSysLegacy = ((!g.metaPresent || !own(g.metaRb, rk)) &&
			rk === 'def|fallback|both' && t.binding === 'fixed' && t.locator !== null &&
			sysPos !== null && sysPos === t.locator);
		var tNeed = t.binding === 'legacy' || sameSysLegacy || (t.binding === 'fixed' && t.state !== 'ok');
		var fNeed = front.applicable && front.state !== 'ok' && front.state !== 'inherit' && front.state !== 'none';
		var ll = null;
		if (t.binding === 'legacy') {
			var sl = sysPos, sn = sl !== null ? (g.byLoc[String(sl)] || null) : null, baseL;
			if (rk === 'sys|system|both') {
				baseL = (sl !== null && sn && sn.type !== null) ? {effectiveLocator: sl, source: 'system_key'} : {effectiveLocator: null, source: 'none'};
			} else {
				if (sl !== null && sn && (sn.baseOk || (sn.type !== null && !sn.dupLoc)) && isCompatShuntType(sn.type, sn.obfs)) {
					baseL = {effectiveLocator: sl, source: 'system_current'};
				} else {
					var rl = g.activeRuleLocs.length ? g.activeRuleLocs[0] : null;
					if (rl !== null && rl !== undefined) baseL = {effectiveLocator: rl, source: 'first_rule'};
					else {
						var fls = g.nodes.filter(function(x) { return x.baseOk && isCompatShuntType(x.type, x.obfs); }).map(function(x) { return x.locator; });
						var fl = fls.length ? fls[0] : null;
						baseL = {effectiveLocator: fl, source: fl !== null ? 'first_node' : 'none'};
					}
				}
			}
			ll = Object.assign({}, baseL, {note: 'legacy 3.6 linkage explanation, unconfirmed', unconfirmed: true, notInferredFollow: true});
		} else if (sameSysLegacy) {
			ll = {
				effectiveLocator: t.locator, source: 'same_locator_as_system', sameLocatorAsSystem: true,
				note: 'legacy 3.6 same-locator fallback, unconfirmed; choose fixed or follow',
				unconfirmed: true, notInferredFollow: true
			};
		}
		return {
			owner: owner, role: role, family: family, active: active === true, binding: t.binding, relationOrigin: t.relationOrigin,
			state: t.state, code: dirNoRule ? 'DIRECT_NO_ACTIVE_RULE' : (t.code !== null && t.code !== undefined ? t.code : (front.applicable ? front.code : null)),
			targetCode: jqAlt(t.code, null), frontCode: front.applicable ? jqAlt(front.code, null) : null,
			raw: t.raw, present: t.present, identityRaw: t.identityRaw, identityPresent: t.identityPresent,
			uid: t.binding === 'fixed' ? t.uid : null, locator: t.binding === 'fixed' ? t.locator : null,
			identity: t.binding === 'fixed' ? t.identity : null,
			expectedIdent: jqAlt(t.expectedIdent, null), observedIdent: jqAlt(t.observedIdent, null),
			front: front, frontApplicable: front.applicable, frontEffectiveLocator: front.effectiveLocator,
			legacyLinkage: ll,
			repairIssue: dirNoRule ? '#88' : ((tNeed || fNeed) ? '#89' : null),
			requiresChoice: tNeed || fNeed || dirNoRule
		};
	}

	function refOfModel(d) {
		return {
			owner: d.owner, role: d.role, family: d.family, active: d.active, binding: d.binding,
			uid: d.binding === 'fixed' ? d.uid : null,
			locator: d.binding === 'fixed' ? d.locator : null,
			front: d.front.mode,
			frontUid: d.front.mode === 'fixed' ? d.front.uid : null
		};
	}
	function ractVal(r) { return String(jqAlt(r.enabled, '1')) !== '0'; }
	function v6mVal(r) { return r.ipv6_mode === null || r.ipv6_mode === undefined ? 'inherit' : String(r.ipv6_mode); }

	function makeV6DetailModel(g, ow, rl, ract, r, v4Loc) {
		var d6raw = jqAlt(r.ipv6_dialer_node_id, ''), d6id = jqAlt(r.ipv6_dialer_node_identity, null);
		var v6m = v6mVal(r), out;
		if (v6m === 'inherit') {
			out = buildDetailModel(g, ow, rl, '6', ract, 'INHERIT', null, true, 'legacy', d6raw, d6id, own(r, 'ipv6_dialer_node_id'), v4Loc);
			out = Object.assign({}, out, {raw: nstr(r.ipv6_node_id), present: own(r, 'ipv6_node_id'), binding: 'inherit', state: 'ok', code: out.frontApplicable ? out.front.code : null});
		} else if (v6m === 'reject' || v6m === 'direct') {
			out = buildDetailModel(g, ow, rl, '6', ract, v6m.toUpperCase(), null, true, 'legacy', '', null, false, null);
		} else if (v6m === 'node') {
			out = buildDetailModel(g, ow, rl, '6', ract, nstr(r.ipv6_node_id), jqAlt(r.ipv6_node_identity, null), own(r, 'ipv6_node_id'), 'legacy', d6raw, d6id, own(r, 'ipv6_dialer_node_id'), null);
			out = Object.assign({}, out, {ipv6Mode: 'node'});
		} else {
			out = buildDetailModel(g, ow, rl, '6', ract, 'INHERIT', null, true, 'legacy', d6raw, d6id, own(r, 'ipv6_dialer_node_id'), v4Loc);
			out = Object.assign({}, out, {code: 'INVALID_IPV6_MODE', targetCode: 'INVALID_IPV6_MODE', state: 'invalid', requiresChoice: true});
		}
		out = Object.assign({}, out, {ipv6Mode: v6m});
		return out;
	}

	function buildRolesModel(ctx) {
		var g0 = makeModelCtx(ctx), gmode = g0.gmode;
		var sysD0 = buildDetailModel(g0, 'sys', 'system', 'both', true, g0.sysRaw, g0.sysIdentRaw, g0.sysPresent, 'legacy', '', null, false, null);
		var sysD = g0.sysIdentConflict ? Object.assign({}, sysD0, {state: 'identity_mismatch', uid: null, code: 'IDENTITY_KEY_CONFLICT', requiresChoice: true}) : sysD0;
		var sysNode = sysD.locator !== null ? (g0.byLoc[String(sysD.locator)] || null) : null;
		var sysShuntOk = sysD.binding === 'fixed' && sysD.state === 'ok' && sysNode !== null && isCompatShuntType(sysNode.type, sysNode.obfs);
		var sysDialerOk = sysD.locator !== null ? nodeDialerEval(g0, sysD.locator).ok === true : false;
		var list = [], used = {sys: true, def: true, bk: true, rtc: true};
		for (var ri = 0; ri < g0.rules.rules.length; ri++) {
			var r0 = g0.rules.rules[ri], r = isObj(r0) ? r0 : {};
			var ow0 = cleanOwnerLocal(nes(r.id) !== null ? nes(r.id) : (nes(r.owner) !== null ? nes(r.owner) : 'rule_' + ri), 'rule_' + ri);
			var rl = isObj(r0) ? cleanOwnerLocal(nes(r.role) !== null ? nes(r.role) : 'service', 'service') : 'service';
			var ow = used[ow0] === true ? (ow0 + '_r' + ri) : ow0;
			used[ow] = true;
			var ract = ractVal(r);
			var e4 = buildDetailModel(g0, ow, rl, '4', ract, nstr(r.target_node_id), jqAlt(r.target_node_identity, null), own(r, 'target_node_id'), 'legacy', jqAlt(r.dialer_node_id, ''), jqAlt(r.dialer_node_identity, null), own(r, 'dialer_node_id'), null);
			var e6b = makeV6DetailModel(g0, ow, rl, ract, r, e4.binding === 'fixed' ? e4.locator : null), f6 = e6b.front;
			var inhF = v6mVal(r) === 'inherit' && f6.mode === 'inherit';
			var e6c = Object.assign({}, e6b, {front: Object.assign({}, f6, {effectiveLocator: inhF ? e4.frontEffectiveLocator : f6.effectiveLocator})});
			var e6 = Object.assign({}, e6c, {frontEffectiveLocator: e6c.front.effectiveLocator});
			list.push({rk: ow + '|' + rl + '|4', d: Object.assign({}, e4, {ruleIndex: ri})}, {rk: ow + '|' + rl + '|6', d: Object.assign({}, e6, {ruleIndex: ri})});
		}
		var activeRuleLocs = [];
		if (!g0.rules.corrupt) {
			list.forEach(function(item) {
				var d = item.d;
				if (d.family !== '4' || d.active !== true) return;
				if (d.front.state !== 'ok' && d.front.state !== 'inherit' && d.front.state !== 'none') return;
				if (d.binding === 'fixed' && d.state === 'ok') {
					activeRuleLocs.push(d.locator);
				} else if (d.binding === 'follow' && d.state === 'ok' && sysShuntOk) {
					var fOk = true;
					if (d.front.mode === 'fixed') {
						fOk = d.front.locator !== sysD.locator && !chainHasCycle(g0, d.front.locator, [sysD.locator], 0);
					} else if (d.front.mode === 'inherit') {
						fOk = sysDialerOk;
					}
					if (fOk) activeRuleLocs.push(sysD.locator);
				}
			});
		}
		var g = Object.assign({}, g0, {activeRuleLocs: activeRuleLocs, activeRuleCount: activeRuleLocs.length});
		var defD = buildDetailModel(g, 'def', 'fallback', 'both', gmode === '7', nstr(g.kv.ss_basic_shunt_default_node), jqAlt(g.kv.ss_basic_shunt_default_node_identity, null), own(g.kv, 'ss_basic_shunt_default_node'), 'legacy', nstr(g.kv.ss_basic_shunt_default_dialer_node), jqAlt(g.kv.ss_basic_shunt_default_dialer_node_identity, null), own(g.kv, 'ss_basic_shunt_default_dialer_node'), null);
		var bkD = buildDetailModel(g, 'bk', 'backup', 'both', true, g.bkRaw, g.bkIdentRaw, g.bkPresent, 'none', '', null, false, null);
		var base3 = [{rk: 'sys|system|both', d: sysD}, {rk: 'def|fallback|both', d: defD}, {rk: 'bk|backup|both', d: bkD}];
		var ip6En = jqAlt(g.kv.ss_basic_proxy_ipv6, '0') === '1';
		var g6 = (nstr(g.kv.ss_basic_proxy_ipv6_node) !== '' || ip6En) ? [{rk: 'sys|ipv6|6', d: buildDetailModel(g, 'sys', 'ipv6', '6', jqAlt(g.kv.ss_basic_proxy_ipv6, '1') !== '0', nstr(g.kv.ss_basic_proxy_ipv6_node), jqAlt(g.kv.ss_basic_proxy_ipv6_node_identity, null), own(g.kv, 'ss_basic_proxy_ipv6_node'), ip6En ? 'follow' : 'inherit', '', null, false, null)}] : [];
		var wAct = jqAlt(g.kv.ss_basic_block_webrtc, '0') === '1' && jqAlt(g.kv.ss_basic_block_webrtc_action, '') === 'proxy';
		var w4D = buildDetailModel(g, 'rtc', 'webrtc', '4', wAct, nstr(g.kv.ss_basic_block_webrtc_node), jqAlt(g.kv.ss_basic_block_webrtc_node_identity, null), own(g.kv, 'ss_basic_block_webrtc_node'), 'follow', '', null, false, null);
		var entries0 = base3.concat(g6, list, [{rk: 'rtc|webrtc|4', d: w4D}]);
		if (jqAlt(g.kv.ss_basic_block_webrtc_ipv6, '0') === '1') entries0.push({rk: 'rtc|webrtc|6', d: Object.assign({}, w4D, {family: '6'})});
		var dmap = {};
		entries0.forEach(function(e) { dmap[e.rk] = Object.assign({}, e.d, {key: e.rk}); });
		var refs = entries0.map(function(e) { return refOfModel(e.d); });
		var resolvedRefs = entries0.map(function(e) {
			var d = e.d, res = resolveOne(dmap, sysD, d, 0);
			return {
				owner: d.owner, role: d.role, family: d.family, active: d.active, binding: d.binding,
				targetKind: res.targetKind, resolvedLocator: res.resolvedLocator, resolvedUid: res.resolvedUid,
				resolvedIdentity: res.resolvedIdentity, viaFollow: res.viaFollow,
				frontEffectiveLocator: d.frontEffectiveLocator, frontApplicable: d.frontApplicable
			};
		});
		return {g: g, entries: entries0, refs: refs, roleDetails: dmap, resolvedRefs: resolvedRefs};
	}

	function freshRecModel(g) {
		var cnt = g.nodes.filter(function(n) { return n.itemOk && !n.dupLoc && n.type !== null && isCompatShuntType(n.type, n.obfs); }).length;
		return {
			recommended: cnt > 0, planMode: '7', entryMode: '2', fallback: {binding: 'follow'},
			autoEnable: false, enableNow: false, writes: 0, compatibleNodeCount: cnt,
			appliesToNewInstallOnly: true, reason: cnt > 0 ? 'compatible_node_available' : 'no_compatible_node'
		};
	}

	function computeDigestsHex(kv) {
		var c = computeCanonInputs(kv || {});
		return {kv: sha256Hex(c.kv), rules: sha256Hex(c.rules), dns: sha256Hex(c.dns), acl: sha256Hex(c.acl), ipv6: sha256Hex(c.ipv6), nodeBlobs: sha256Hex(c.nodeBlobs)};
	}

	function roleModelFromInput(inObj) {
		var kv = inObj.kv || {}, pa = inObj.pa || parsePhaseA(kv), cdig = inObj.digests || computeDigestsHex(kv);
		var inFull = Object.assign({}, inObj, {kv: kv, pa: pa});
		var r = buildRolesModel(inFull), g = r.g, dmap = r.roleDetails;
		var fl = inObj.focusLocator !== undefined && inObj.focusLocator !== null ? inObj.focusLocator : null;
		var focus;
		if (fl === null) focus = {locator: null, uid: null, identity: null, nodeFound: false};
		else {
			var fn = g.byLoc[String(fl)] || null;
			focus = fn ? {locator: fl, uid: fn.uid, identity: fn.identity, nodeFound: true} : {locator: fl, uid: null, identity: null, nodeFound: false};
		}
		var nmodes = g.nodes.map(function(n) {
			return {
				locator: n.locator, uid: n.uid, identity: n.identity, present: n.modePresent, raw: n.modeRaw, mode: n.mode,
				needsReselect: n.needsReselect, requiresReselect: n.requiresReselect, reselectReason: n.reselectReason, legacyEffective: n.legacyEffective,
				legacyExplanationOnly: true, storageKey: n.storageKey, crossFormatResidual: n.crossFormatResidual
			};
		});
		var sysD = dmap['sys|system|both'], sysLoc = sysD.locator;
		var ctxNode = sysLoc !== null ? (g.byLocAll[String(sysLoc)] || null) : null;
		var singlePref = ctxNode ? {
			context: 'system_current_node', nodeLocator: sysLoc, present: ctxNode.modePresent, raw: ctxNode.modeRaw,
			mode: ctxNode.mode, needsReselect: ctxNode.needsReselect, requiresReselect: ctxNode.requiresReselect, reselectReason: ctxNode.reselectReason,
			legacyEffective: ctxNode.legacyEffective, legacyExplanationOnly: true, storageKey: ctxNode.storageKey,
			newNodeDefaultMode: '2', newNodeDefaultSource: 'new_node_default',
			canFillFromGlobal: false, globalFillForbidden: true
		} : {
			context: 'system_current_node', nodeLocator: sysLoc, present: false, raw: null, mode: null,
			needsReselect: true, requiresReselect: true, reselectReason: 'missing', legacyEffective: null, legacyExplanationOnly: true,
			storageKey: null, newNodeDefaultMode: '2', newNodeDefaultSource: 'new_node_default',
			canFillFromGlobal: false, globalFillForbidden: true
		};
		var ip6EnModel = jqAlt(kv.ss_basic_proxy_ipv6, '0') === '1';
		var g6D = buildDetailModel(g, 'sys', 'ipv6', '6', jqAlt(kv.ss_basic_proxy_ipv6, '1') !== '0', nstr(kv.ss_basic_proxy_ipv6_node), jqAlt(kv.ss_basic_proxy_ipv6_node_identity, null), own(kv, 'ss_basic_proxy_ipv6_node'), ip6EnModel ? 'follow' : 'inherit', '', null, false, null);
		var v6rules = r.entries.map(function(e) { return e.d; }).filter(function(d) { return d.ipv6Mode != null; }).map(function(d) {
			return {
				owner: d.owner, role: d.role, family: d.family, ipv6Mode: d.ipv6Mode, binding: d.binding,
				locator: d.locator, uid: d.uid, active: d.active,
				independent: d.ipv6Mode === 'node' && d.binding === 'fixed', front: d.front.mode, frontEffectiveLocator: d.frontEffectiveLocator
			};
		});
		var dnsKeys = Object.keys(kv).filter(function(k) { return k.indexOf('ss_basic_') === 0 && k.indexOf('dns') !== -1; }).length;
		var aclKeys = Object.keys(kv).filter(function(k) { return k.indexOf('ss_acl_') === 0; }).length;
		var aclRows = Object.keys(kv).filter(function(k) { return /^ss_acl_(ip|mode)_[0-9]+$/.test(k); }).length;
		var mraw = jqAlt(kv.ss_basic_mode, '');
		function flag01(v) { return jqAlt(v, '0') === '1' ? '1' : '0'; }
		var baseOut = {
			mode: {
				raw: mraw, present: own(kv, 'ss_basic_mode'),
				planMode: PLAN_MODES.indexOf(mraw) !== -1 ? mraw : null,
				usage: mraw === '7' ? 'shunt' : (mraw === '1' || mraw === '2' || mraw === '3' || mraw === '5' ? 'single' : 'unknown'),
				shuntActive: mraw === '7', lastSingleMode: (mraw === '1' || mraw === '2' || mraw === '3' || mraw === '5') ? mraw : null,
				shuntEntry: {
					raw: jqAlt(kv.ss_basic_shunt_ingress_mode, ''), present: own(kv, 'ss_basic_shunt_ingress_mode'),
					effective: jqAlt(kv.ss_basic_shunt_ingress_mode, '') === '5' ? '5' : '2',
					supported: (jqAlt(kv.ss_basic_shunt_ingress_mode, '2') === '2' || jqAlt(kv.ss_basic_shunt_ingress_mode, '2') === '5')
				},
				enable: {raw: jqAlt(kv.ss_basic_enable, ''), present: own(kv, 'ss_basic_enable'), effective: jqAlt(kv.ss_basic_enable, '0') === '1'}
			},
			focus: focus, system: sysD, fallback: dmap['def|fallback|both'], backup: dmap['bk|backup|both'],
			independent6: {
				enabled: {raw: jqAlt(kv.ss_basic_proxy_ipv6, null), present: own(kv, 'ss_basic_proxy_ipv6'), effective: jqAlt(kv.ss_basic_proxy_ipv6, '0') === '1'},
				global: g6D, globalRefEmitted: nstr(kv.ss_basic_proxy_ipv6_node) !== '' || ip6EnModel, rules: v6rules
			},
			singleNodePreference: singlePref, nodeModes: nmodes,
			nodes: g.nodes.map(function(n) {
				return {
					locator: n.locator, uid: n.uid, source: n.source, identity: n.identity, type: n.type, obfs: n.obfs,
					dialerProxy: safePrim(nes(n.doc._dialer_proxy)),
					dialerProxyIdentity: safePrim(nes(n.doc._dialer_proxy_identity))
				};
			}),
			refs: r.refs, roleDetails: dmap, resolvedRefs: r.resolvedRefs,
			freshRecommendation: freshRecModel(g), metaPresent: inObj.metaPresent === true, activeRuleCount: g.activeRuleCount,
			preserved: {
				mode: {raw: kv.ss_basic_mode !== undefined ? kv.ss_basic_mode : null, present: own(kv, 'ss_basic_mode')},
				enable: {raw: kv.ss_basic_enable !== undefined ? kv.ss_basic_enable : null, present: own(kv, 'ss_basic_enable')},
				ingress: {raw: kv.ss_basic_shunt_ingress_mode !== undefined ? kv.ss_basic_shunt_ingress_mode : null, present: own(kv, 'ss_basic_shunt_ingress_mode')},
				rules: {present: own(kv, 'ss_basic_shunt_rules'), count: g.rules.rules.length, corrupt: g.rules.corrupt, digest: jqAlt(cdig.rules, null)},
				dns: {planRaw: kv.ss_basic_dns_plan !== undefined ? kv.ss_basic_dns_plan : null, planPresent: own(kv, 'ss_basic_dns_plan'), keyCount: dnsKeys, digest: jqAlt(cdig.dns, null)},
				devices: {keyCount: aclKeys, rowCount: aclRows, digest: jqAlt(cdig.acl, null)},
				recovery: {
					batchRestoreRaw: kv.ss_basic_fw_batch_restore !== undefined ? kv.ss_basic_fw_batch_restore : null, batchRestorePresent: own(kv, 'ss_basic_fw_batch_restore'),
					flags: {
						dnsmasq: kv.ss_basic_fp_reuse_dnsmasq !== undefined ? kv.ss_basic_fp_reuse_dnsmasq : null,
						chnroute: kv.ss_basic_fp_reuse_chnroute !== undefined ? kv.ss_basic_fp_reuse_chnroute : null,
						xray: kv.ss_basic_fp_reuse_xray !== undefined ? kv.ss_basic_fp_reuse_xray : null,
						airportDns: kv.ss_basic_fp_reuse_airport_dns !== undefined ? kv.ss_basic_fp_reuse_airport_dns : null
					}
				},
				ipv6: {enabledRaw: kv.ss_basic_proxy_ipv6 !== undefined ? kv.ss_basic_proxy_ipv6 : null, nodeRaw: kv.ss_basic_proxy_ipv6_node !== undefined ? kv.ss_basic_proxy_ipv6_node : null, digest: jqAlt(cdig.ipv6, null)},
				nodeBlobsDigest: jqAlt(cdig.nodeBlobs, null), kvDigest: jqAlt(cdig.kv, null),
				legacyCompat: {
					nodeIpv4Only: jqAlt(kv.ss_basic_node_ipv4_only, '0') === '1',
					nodeIpv4OnlyPresent: own(kv, 'ss_basic_node_ipv4_only'),
					match: jqAlt(kv.ss_acl_match, '') === '' ? 'auto' : jqAlt(kv.ss_acl_match, ''),
					matchPresent: own(kv, 'ss_acl_match'),
					flags: flag01(kv.ss_basic_fw_batch_restore) + flag01(kv.ss_basic_fp_reuse_dnsmasq) + flag01(kv.ss_basic_fp_reuse_chnroute) + flag01(kv.ss_basic_fp_reuse_xray) + flag01(kv.ss_basic_fp_reuse_airport_dns),
					inferredAuthorization: false
				}
			}
		};
		var rawIssues = [];
		pa.items.forEach(function(it) {
			if (it.status === 'bad_token') rawIssues.push(issueItem('INVALID_ORDER_ENTRY', 'order.' + it.index, 'repair', 'positive integer', null));
		});
		pa.items.forEach(function(it) {
			if (it.status !== 'ok' && it.status !== 'bad_token') {
				var c = it.status === 'missing' ? 'MISSING_NODE' : (it.status === 'empty' ? 'EMPTY_NODE' : (it.status === 'bad_base64' ? 'CORRUPT_BASE64' : 'CORRUPT_JSON'));
				rawIssues.push(issueItem(c, 'nodes.' + it.locator, 'repair', 'node record', it.status));
			}
		});
		var dupLocs = Array.from(new Set(g.nodes.filter(function(n) { return n.dupLoc; }).map(function(n) { return n.locator; }))).sort(function(a, b) { return a - b; });
		dupLocs.forEach(function(l) { rawIssues.push(issueItem('DUPLICATE_LOCATOR', 'nodes.' + l, 'repair', 1, null)); });
		pa.orphans.forEach(function(o) { rawIssues.push(issueItem('ORPHAN_NODE', 'nodes.' + o.locator, 'repair', 'in explicit order', 'orphan')); });
		if (pa.schema === 2) {
			if (jqAlt(kv.ssconf_basic_node, '') !== '' && jqAlt(kv.fss_node_current, '') !== jqAlt(kv.ssconf_basic_node, '')) rawIssues.push(issueItem('CROSS_FORMAT_RESIDUAL', 'ssconf_basic_node', 'repair', jqAlt(kv.fss_node_current, ''), kv.ssconf_basic_node));
			if (jqAlt(kv.ss_failover_s4_3, '') !== '' && jqAlt(kv.fss_node_failover_backup, '') !== jqAlt(kv.ss_failover_s4_3, '')) rawIssues.push(issueItem('CROSS_FORMAT_RESIDUAL', 'ss_failover_s4_3', 'repair', jqAlt(kv.fss_node_failover_backup, ''), kv.ss_failover_s4_3));
		} else {
			if (jqAlt(kv.fss_node_current, '') !== '' && jqAlt(kv.ssconf_basic_node, '') !== jqAlt(kv.fss_node_current, '')) rawIssues.push(issueItem('CROSS_FORMAT_RESIDUAL', 'fss_node_current', 'repair', jqAlt(kv.ssconf_basic_node, ''), kv.fss_node_current));
			if (jqAlt(kv.fss_node_failover_backup, '') !== '' && jqAlt(kv.ss_failover_s4_3, '') !== jqAlt(kv.fss_node_failover_backup, '')) rawIssues.push(issueItem('CROSS_FORMAT_RESIDUAL', 'fss_node_failover_backup', 'repair', jqAlt(kv.ss_failover_s4_3, ''), kv.fss_node_failover_backup));
		}
		nmodes.forEach(function(n) {
			if (n.crossFormatResidual) rawIssues.push(issueItem('CROSS_FORMAT_RESIDUAL', 'nodes.' + n.locator + '.mode', 'repair', null, null));
		});
		if (g.sysIdentConflict) rawIssues.push(issueItem('IDENTITY_KEY_CONFLICT', 'fss_node_current_identity', 'repair', null, null));
		if (g.rules.corrupt) rawIssues.push(issueItem('CORRUPT_RULES', 'ss_basic_shunt_rules', 'repair', 'array', 'invalid'));
		g.nodes.forEach(function(n) {
			if (n.itemOk && n.type === null) rawIssues.push(issueItem('MISSING_NODE_FIELD', 'nodes.' + n.locator + '.type', 'repair', 'protocol type', null));
		});
		Object.keys(dmap).sort().forEach(function(k) {
			var d = dmap[k], rp = d.owner + '.' + d.role + '.' + d.family;
			if (d.targetCode !== null) rawIssues.push(issueItem(d.targetCode, 'refs.' + rp, 'repair', safePrim(d.expectedIdent), safePrim(d.observedIdent)));
			if (d.code === 'DIRECT_NO_ACTIVE_RULE') rawIssues.push(issueItem('DIRECT_NO_ACTIVE_RULE', 'refs.' + rp, 'repair', 'active rule', 0));
			if (d.frontApplicable && d.front.code !== null) rawIssues.push(issueItem(d.front.code, 'refs.' + rp + '.front', 'repair', safePrim(d.front.expectedIdent), safePrim(d.front.observedIdent)));
		});
		nmodes.forEach(function(n) {
			if (n.needsReselect) rawIssues.push(issueItem('NODE_MODE_RESELECT', 'nodes.' + n.locator + '.mode', 'preview', 'explicit node mode', n.raw === '7' ? '7' : null));
		});
		if (inObj.metaPresent !== true) rawIssues.push(issueItem('METADATA_MISSING', 'metadata', 'repair', 'metadata-v1', 'missing'));

		var seen = {}, issuesClean = [];
		rawIssues.forEach(function(i) {
			var k = i.code + '|' + i.path;
			if (!own(seen, k)) { seen[k] = true; issuesClean.push(i); }
		});
		var pureEmpty = pa.items.length === 0 && pa.orphans.length === 0;
		var invCodes = ['UNKNOWN_SCHEMA', 'INVALID_ORDER_ENTRY', 'DUPLICATE_LOCATOR', 'MISSING_NODE', 'EMPTY_NODE', 'CORRUPT_BASE64', 'CORRUPT_JSON'];
		var invCount = issuesClean.filter(function(i) { return invCodes.indexOf(i.code) !== -1; }).length;
		var anyRoleChoice = Object.keys(dmap).some(function(k) { return dmap[k].requiresChoice === true; });
		var st = (pa.schema === 0 || invCount > 0) ? 'invalid' : (pureEmpty ? 'empty' : ((issuesClean.length > 0 || nmodes.filter(function(n) { return n.needsReselect; }).length > 0 || anyRoleChoice) ? 'needs_review' : 'ready'));
		return Object.assign({}, baseOut, {
			state: st, writes: 0, inferFollow: false, epoch: inObj.epoch !== undefined ? inObj.epoch : null,
			snapshotId: inObj.snapshotId !== undefined ? inObj.snapshotId : null,
			schema: inObj.schema !== undefined ? inObj.schema : pa.schema,
			edition: inObj.edition !== undefined ? inObj.edition : null,
			view: inObj.view !== undefined ? inObj.view : null,
			issues: pureEmpty ? [] : issuesClean,
			nodes: pureEmpty ? [] : baseOut.nodes,
			refs: pureEmpty ? [] : r.refs,
			resolvedRefs: pureEmpty ? [] : r.resolvedRefs,
			nodeModes: pureEmpty ? [] : nmodes,
			roleDetails: pureEmpty ? {} : dmap
		});
	}

	function projectRoles(input, options) {
		options = options || {};
		if (input && isObj(input.kv)) {
			var outIn = Object.assign({}, input);
			if (!own(outIn, 'pa')) outIn.pa = parsePhaseA(input.kv);
			if (!own(outIn, 'digests')) outIn.digests = computeDigestsHex(input.kv);
			if (!own(outIn, 'schema')) outIn.schema = outIn.pa.schema;
			if (!own(outIn, 'edition')) outIn.edition = 'full';
			if (!own(outIn, 'view')) outIn.view = 'saved';
			if (!own(outIn, 'snapshotId')) outIn.snapshotId = 'PAGE';
			if (!own(outIn, 'epoch')) outIn.epoch = {savedRevision: savedRevisionOf(input.kv)};
			if (!own(outIn, 'metaPresent')) outIn.metaPresent = false;
			if (!own(outIn, 'metaRaw')) outIn.metaRaw = {};
			return roleModelFromInput(outIn);
		}
		var kv = input || {};
		return roleModelFromInput({
			kv: kv, pa: parsePhaseA(kv), digests: computeDigestsHex(kv), metaRaw: options.metaRaw || {},
			metaPresent: options.metaPresent === true, focusLocator: options.focusLocator !== undefined ? options.focusLocator : null,
			epoch: options.epoch || {savedRevision: savedRevisionOf(kv)}, snapshotId: options.snapshotId || 'PAGE',
			schema: parsePhaseA(kv).schema, edition: options.edition || 'full', view: options.view || 'saved'
		});
	}


	function codedError(code, message) {
		var e = new Error(message || code);
		e.code = code;
		return e;
	}

	function findNode(model, locator) {
		var found = (model.nodes || []).filter(function(n) { return n.locator === locator; });
		return found.length ? found[0] : null;
	}

	function createRoleSession(opts) {
		opts = opts || {};
		var model = deepClone(opts.model);
		if (!isObj(model) || (model.schema !== 1 && model.schema !== 2) || !isObj(model.roleDetails) || !Array.isArray(model.nodeModes)) {
			throw new Error('createRoleSession requires a roles.read model');
		}
		var savedKv = deepClone(opts.kv || {});
		var initialFocus = opts.focusLocator !== undefined && opts.focusLocator !== null ? Number(opts.focusLocator)
			: (model.focus && model.focus.locator !== null && model.focus.locator !== undefined ? model.focus.locator
			: (model.system && model.system.locator !== null && model.system.locator !== undefined ? model.system.locator : null));
		if (initialFocus !== null && (!isFinite(initialFocus) || Math.floor(initialFocus) !== initialFocus || initialFocus < 1)) initialFocus = null;
		var focusLocator = initialFocus;
		var entryFocus = initialFocus;

		var activePlanMode = model.mode.planMode;
		var singleMode = isValidNodePreferenceMode(opts.initialSingleMode) ? opts.initialSingleMode
			: (model.mode.lastSingleMode || '2');
		var singleSelectedNode = model.singleNodePreference && model.singleNodePreference.nodeLocator !== null && model.singleNodePreference.nodeLocator !== undefined
			? model.singleNodePreference.nodeLocator : null;
		var nodeModes = {};
		model.nodeModes.forEach(function(nm) { nodeModes[String(nm.locator)] = nm.mode; });

		var shuntDraft = {
			mode: '7',
			entryMode: model.mode.shuntEntry.effective,
			rulesRaw: savedKv.ss_basic_shunt_rules !== undefined ? savedKv.ss_basic_shunt_rules : '',
			rulesDigest: model.preserved.rules.digest,
			ruleCount: model.preserved.rules.count,
			fallback: deepClone(model.fallback),
			fallbackFront: deepClone(model.fallback.front),
			retained: true
		};

		var editor = {open: false, roleKey: null, field: null, locator: null, binding: null, identity: null, entry: null};
		var roleDraft = {};
		var migration = {
			state: model.state === 'empty' ? 'empty' : 'needs_review',
			selections: {},
			preview: null,
			confirmedLocal: null
		};
		var recoveryDesc = opts.recovery !== undefined && opts.recovery !== null ? deepClone(opts.recovery) : null;

		var dnsSession = null;
		function ensureDnsSession() {
			if (dnsSession) return dnsSession;
			var planRaw = model.preserved.dns.planRaw || '1';
			var loadedKv = deepClone(opts.loadedKv || {ss_basic_dns_plan: planRaw});
			if (!own(loadedKv, DNS_FIELD)) loadedKv[DNS_FIELD] = planRaw;
			if (Change && typeof Change.createSession === 'function') {
				dnsSession = Change.createSession({
					schema: model.schema,
					snapshotId: model.snapshotId,
					baseRevision: opts.baseRevision !== undefined ? opts.baseRevision : model.epoch.savedRevision,
					epoch: model.epoch,
					kv: savedKv,
					loadedKv: loadedKv
				});
				return dnsSession;
			}
			var dnsDrafts = {};
			var dnsBaseRev = opts.baseRevision !== undefined ? opts.baseRevision : model.epoch.savedRevision;
			var dnsBefore = own(savedKv, DNS_FIELD) && savedKv[DNS_FIELD] !== null && savedKv[DNS_FIELD] !== undefined ? String(savedKv[DNS_FIELD]) : '1';
			dnsSession = {
				setDraftField: function(field, value) {
					if (field !== DNS_FIELD) throw new Error('only dns.plan field is supported');
					var val = String(value);
					if (val === dnsBefore) delete dnsDrafts[field]; else dnsDrafts[field] = val;
					return Object.keys(dnsDrafts).length;
				},
				buildPreviewRequest: function(op, reqOpts) {
					reqOpts = reqOpts || {};
					var after = own(reqOpts, 'after') ? String(reqOpts.after) : (own(dnsDrafts, DNS_FIELD) ? dnsDrafts[DNS_FIELD] : dnsBefore);
					return {
						v: 1, method: 'change.preview', kind: 'request',
						data: {
							baseRevision: dnsBaseRev, epoch: deepClone(model.epoch), op: op,
							scope: [SCOPE_DNS_PLAN],
							changes: after === dnsBefore ? [] : [{field: DNS_FIELD, before: dnsBefore, after: after}],
							inputHandle: reqOpts.inputHandle || null, grantId: reqOpts.grantId || null
						}
					};
				}
			};
			return dnsSession;
		}

		function getFocus() {
			var n = focusLocator === null ? null : findNode(model, focusLocator);
			return {
				locator: focusLocator,
				uid: n ? n.uid : null,
				identity: n ? n.identity : null,
				nodeFound: !!n
			};
		}
		function getNodePreference(loc) {
			var target = loc === undefined || loc === null ? singleSelectedNode : Number(loc);
			var key = target === null ? '' : String(target);
			var hasKey = own(nodeModes, key) && nodeModes[key] !== null && nodeModes[key] !== undefined;
			return {
				nodeLocator: target,
				mode: hasKey ? nodeModes[key] : null,
				needsReselect: !hasKey,
				canFillFromGlobal: false,
				globalFillForbidden: true
			};
		}
		function getShuntPlan() {
			var out = deepClone(shuntDraft);
			out.rulesUnchanged = out.rulesRaw === (savedKv.ss_basic_shunt_rules !== undefined ? savedKv.ss_basic_shunt_rules : '');
			return out;
		}
		function getSinglePlan() {
			var modesCopy = {};
			Object.keys(nodeModes).forEach(function(k) { modesCopy[k] = nodeModes[k]; });
			return {
				mode: singleMode,
				active: activePlanMode !== '7' && activePlanMode !== null,
				selectedNodeLocator: singleSelectedNode,
				nodeMode: singleSelectedNode === null ? null : nodeModes[String(singleSelectedNode)] || null,
				needsReselect: singleSelectedNode === null ? true : getNodePreference(singleSelectedNode).needsReselect,
				nodeModes: modesCopy
			};
		}

		function openMigrationPreview() {
			var pv = migrationPreview({model: model, selections: migration.selections});
			migration.preview = pv;
			if (migration.state !== 'confirmed_local') migration.state = 'preview';
			return deepClone(pv);
		}

		var api = {
			getModel: function() { return deepClone(model); },
			getSavedKv: function() { return deepClone(savedKv); },
			getFocus: getFocus,
			browseNode: function(locator) {
				var n = Number(locator);
				if (!isFinite(n) || Math.floor(n) !== n || n < 1 || n > 999999999) throw codedError('INVALID_LOCATOR', 'invalid focus locator');
				focusLocator = n;
				return getFocus();
			},
			cancelBrowse: function() {
				focusLocator = entryFocus;
				return getFocus();
			},
			setSingleNodeLocator: function(loc) {
				var n = Number(loc);
				if (!findNode(model, n)) throw codedError('REFERENCE_DANGLING', 'single node target does not exist');
				singleSelectedNode = n;
				return getSinglePlan();
			},
			getSingleNodePreference: getNodePreference,
			getNodePreference: getNodePreference,
			setNodePreference: function(loc, mode) {
				var n = Number(loc);
				if (!findNode(model, n)) throw codedError('REFERENCE_DANGLING', 'preference node does not exist');
				if (!isValidNodePreferenceMode(mode)) throw codedError('INVALID_NODE_MODE', 'node mode preference cannot be 7 or unsupported');
				nodeModes[String(n)] = mode;
				return getNodePreference(n);
			},
			setSingleMode: function(mode) {
				if (!isValidNodePreferenceMode(mode)) throw codedError(mode === '7' ? 'INVALID_NODE_MODE' : 'INVALID_SINGLE_MODE', 'invalid single mode');
				singleMode = mode;
				return getSinglePlan();
			},
			switchMode: function(target) {
				if (target === 'shunt' || target === '7') activePlanMode = '7';
				else if (target === 'single') activePlanMode = singleMode;
				else if (isValidNodePreferenceMode(target)) { singleMode = target; activePlanMode = target; }
				else throw codedError('INVALID_PLAN_MODE', 'unsupported plan mode');
				return api.getDraftState();
			},
			setShuntEntryDraft: function(entry) {
				if (!isValidEntryMode(entry)) throw codedError('INVALID_ENTRY_MODE', 'entry mode must be 2 or 5');
				shuntDraft.entryMode = entry;
				return getShuntPlan();
			},
			beginEditor: function(roleName) {
				var rk = roleName === 'system' ? 'sys|system|both' : roleName === 'fallback' ? 'def|fallback|both' : roleName === 'backup' ? 'bk|backup|both' : String(roleName);
				var d = model.roleDetails[rk];
				if (!d) throw codedError('INVALID_ROLE', 'unknown role key');
				var existing = roleDraft[rk] || null;
				var entry = existing ? deepClone(existing) : {
					binding: d.binding, locator: d.binding === 'fixed' ? d.locator : null,
					identity: d.binding === 'fixed' ? (d.identityRaw || null) : null
				};
				editor = {open: true, roleKey: rk, binding: entry.binding, locator: entry.locator, identity: entry.identity, entry: entry};
				return {open: true, roleKey: rk, binding: editor.binding, locator: editor.locator, identity: editor.identity};
			},
			selectNode: function(bindingOrLocator, locatorOrIdentity, maybeIdentity) {
				if (!editor.open) throw new Error('editor is not open');
				if (typeof bindingOrLocator === 'string' && BINDINGS.indexOf(bindingOrLocator) !== -1) {
					editor.binding = bindingOrLocator;
					editor.locator = locatorOrIdentity === undefined ? null : (locatorOrIdentity === null ? null : Number(locatorOrIdentity));
					editor.identity = maybeIdentity === undefined ? null : maybeIdentity;
				} else {
					editor.binding = 'fixed';
					editor.locator = Number(bindingOrLocator);
					editor.identity = locatorOrIdentity === undefined ? null : locatorOrIdentity;
				}
				return {open: true, roleKey: editor.roleKey, binding: editor.binding, locator: editor.locator, identity: editor.identity};
			},
			cancelEditor: function() {
				if (!editor.open) return false;
				editor = {open: false, roleKey: null, field: null, locator: null, binding: null, identity: null, entry: null};
				return true;
			},
			commitEditor: function() {
				if (!editor.open) return 0;
				roleDraft[editor.roleKey] = {binding: editor.binding, locator: editor.locator, identity: editor.identity};
				editor.open = false;
				return Object.keys(roleDraft).length;
			},
			getRoleDraft: function() { return deepClone(roleDraft); },
			getShuntPlan: getShuntPlan,
			getSinglePlan: getSinglePlan,
			getDraftState: function() {
				return {
					activePlanMode: activePlanMode,
					singleMode: singleMode,
					focusLocator: focusLocator,
					singleSelectedNode: singleSelectedNode,
					shuntPlan: getShuntPlan(),
					singlePlan: getSinglePlan(),
					roleDraft: deepClone(roleDraft),
					migrationState: migration.state,
					writes: 0, businessWrites: 0
				};
			},
			getMigrationState: function() { return migration.state; },
			openMigrationPreview: openMigrationPreview,
			chooseMigration: function(slot, selection) {
				if (typeof slot !== 'string' || !/^[A-Za-z0-9._:|-]{1,160}$/.test(slot)) throw codedError('INVALID_SLOT', 'invalid selection slot');
				migration.selections[slot] = deepClone(selection);
				return openMigrationPreview();
			},
			laterMigration: function() {
				migration.state = 'later';
				return {state: 'later', writes: 0, businessWrites: 0, semanticWrites: 0, persisted: false};
			},
			cancelMigration: function() {
				migration.selections = {};
				migration.preview = null;
				migration.confirmedLocal = null;
				migration.state = model.state === 'empty' ? 'empty' : 'needs_review';
				return {state: migration.state, writes: 0, businessWrites: 0, semanticWrites: 0, persisted: false};
			},
			confirmMigration: function(options) {
				options = options || {};
				if (options.confirmed !== true) return {ok: false, code: 'CONFIRMATION_REQUIRED', path: 'confirmed', writes: 0, businessWrites: 0, persisted: false};
				var recCheck = checkRecoveryDescriptor(recoveryDesc, savedKv, model.epoch && model.epoch.savedRevision);
				if (!recCheck.ok) return {ok: false, code: recCheck.code, path: recCheck.path, writes: 0, businessWrites: 0, persisted: false};
				var pv = migrationPreview({model: model, selections: migration.selections});
				if (pv.migrationState !== 'ready_to_confirm' || pv.confirmBlockers.length > 0) {
					var inv7 = pv.rows.some(function(r) { return r.invalidNodeMode7 === true; });
					return {ok: false, code: inv7 ? 'INVALID_NODE_MODE' : 'CHOICE_REQUIRED', path: 'selections', writes: 0, businessWrites: 0, persisted: false, confirmBlockers: pv.confirmBlockers};
				}
				var cf = buildMigrationPayload({kv: savedKv, model: model, preview: pv, selections: migration.selections});
				if (!cf.ready) return {ok: false, code: 'SCOPE_VIOLATION', path: 'payload', writes: 0, businessWrites: 0, persisted: false};
				migration.confirmedLocal = cf.businessPayload;
				migration.state = 'confirmed_local';
				return {ok: true, confirmed: true, semanticConfirmed: true, persisted: false, writes: 0, businessWrites: 0, payload: deepClone(cf.businessPayload)};
			},
			getConfirmedLocalPayload: function() { return migration.confirmedLocal ? deepClone(migration.confirmedLocal) : null; },
			setDnsPlanDraft: function(after) {
				return ensureDnsSession().setDraftField(DNS_FIELD, String(after));
			},
			getDnsSession: function() { return ensureDnsSession(); },
			buildDnsSavePreviewRequest: function(optsDns) {
				if (optsDns && own(optsDns, 'after')) ensureDnsSession().setDraftField(DNS_FIELD, String(optsDns.after));
				return ensureDnsSession().buildPreviewRequest('save', optsDns || {});
			}
		};
		return api;
	}

	function restoreSameNodeQ(occ, q) {
		return occ.uid !== null && q.uid !== null && occ.uid === q.uid &&
			(q.identity === null || (occ.identity === undefined ? null : occ.identity) === q.identity) &&
			(q.source === null || (occ.source === undefined ? null : occ.source) === q.source);
	}
	function quarRolesFor(m, fn) {
		var rd = (m && isObj(m.roleDetails)) ? m.roleDetails : {};
		var out = [];
		Object.keys(rd).sort().forEach(function(k) {
			var d = rd[k];
			var asT = d.binding === 'fixed' && ((fn.uid !== null && d.uid === fn.uid) || d.locator === fn.locator);
			var asF = d.front && d.front.mode === 'fixed' && ((fn.uid !== null && d.front.uid === fn.uid) || d.front.locator === fn.locator);
			if (!asT && !asF) return;
			out.push({
				slot: d.key, owner: d.owner, role: d.role, family: d.family, binding: d.binding, active: d.active,
				locator: d.locator, uid: d.uid, identity: nes(d.identity) !== null ? nes(d.identity) : nes(d.identityRaw),
				front: d.front.mode, frontLocator: d.front.locator, frontUid: d.front.uid,
				frontIdentity: nes(d.front.identity) !== null ? nes(d.front.identity) : nes(d.front.identityRaw),
				frontRaw: jqAlt(d.front.raw, ''), asTarget: asT, asFront: asF
			});
		});
		return out;
	}
	function quarOriginalDialers(fn, qRoles) {
		var dp = nes(fn.dialerProxy);
		return {
			nodeDialer: dp !== null ? {raw: dp, locator: posloc(dp), identity: nes(fn.dialerProxyIdentity)} : null,
			roleDialers: qRoles.filter(function(r) { return r.asFront || r.front === 'fixed' || r.front === 'none'; }).map(function(r) {
				return {
					slot: r.slot, owner: r.owner, role: r.role, family: r.family, front: r.front,
					locator: r.frontLocator, uid: r.frontUid, identity: r.frontIdentity, raw: r.frontRaw, asFront: r.asFront
				};
			})
		};
	}
	function editionSummary(input) {
		input = input || {};
		var m = input.model || {}, rp = input.refsPlan || {}, ned = input.nextEdition;
		var nodes = Array.isArray(m.nodes) ? m.nodes : [];
		var fullOnly = nodes.filter(function(n) { return n.type === 6 || n.type === 7 || n.type === 9; });
		var rpIssues = Array.isArray(rp.issues) ? rp.issues : [];
		var loadedUnknown = rpIssues.some(function(i) { return String(i && i.code || '').indexOf('LOADED_EVIDENCE_') === 0; });
		if (ned === 'lite') {
			var actUnsup = [];
			var impacts = Array.isArray(rp.impacts) ? rp.impacts : [];
			fullOnly.forEach(function(fn) {
				var k = fn.uid !== null ? fn.uid : ('loc:' + String(fn.locator));
				var bl = impacts.filter(function(imp) {
					return imp && imp.status === 'blocked' && imp.reason === 'ACTIVE_UNSUPPORTED' && Array.isArray(imp.path) && imp.path.indexOf(k) !== -1;
				});
				var savedKeys = uniqueSorted(bl.filter(function(x) { return x.view === 'saved'; }).map(function(x) { return x.owner + '|' + x.role + '|' + x.family; }));
				var lCount = bl.filter(function(x) { return x.view === 'loaded'; }).length;
				if (savedKeys.length > 0 || lCount > 0) {
					var alts = uniqueSorted(nodes.filter(function(n) {
						return isCompatShuntType(n.type, jqAlt(n.obfs, '')) && fn.locator !== n.locator;
					}).map(function(n) {
						return n.uid !== null ? n.uid : ('loc:' + String(n.locator));
					}));
					actUnsup.push({
						uid: fn.uid, locator: fn.locator, identity: fn.identity, source: fn.source, type: fn.type,
						code: 'ACTIVE_UNSUPPORTED', activeRefs: savedKeys, loadedBlockedCount: lCount,
						choices: ['replace', 'disable'], alternatives: alts,
						disableOption: {action: 'disable', draftActive: false, autoApply: false, requiresConfirm: true},
						useFirst: false, autoSelected: null
					});
				}
			});
			var qKeys = impacts.filter(function(imp) { return imp && imp.owner === 'quarantine' && imp.reason === 'QUARANTINE_FULL_ONLY'; })
				.map(function(imp) { return Array.isArray(imp.path) ? imp.path[0] : null; })
				.filter(function(x) { return x !== null && x !== undefined; });
			var quar = [];
			fullOnly.forEach(function(fn) {
				var k = fn.uid !== null ? fn.uid : ('loc:' + String(fn.locator));
				if (qKeys.indexOf(k) === -1) return;
				if (actUnsup.some(function(a) { return a.locator === fn.locator; })) return;
				var qRoles = quarRolesFor(m, fn);
				var origD = quarOriginalDialers(fn, qRoles);
				quar.push({
					locator: fn.locator, uid: fn.uid, source: fn.source, identity: fn.identity, type: fn.type,
					dialerProxy: fn.dialerProxy === undefined ? null : fn.dialerProxy,
					dialerProxyIdentity: fn.dialerProxyIdentity === undefined ? null : fn.dialerProxyIdentity,
					roles: qRoles, originalDialers: origD,
					enabled: false, autoEnable: false
				});
			});
			var allowedLite = actUnsup.length === 0 && rp.allowed === true;
			var codeLite = actUnsup.length > 0 ? 'ACTIVE_UNSUPPORTED' : (rp.allowed === false ? ((rpIssues[0] && rpIssues[0].code) || 'BLOCKED') : null);
			return {
				nextEdition: ned, currentEdition: m.edition, allowed: allowedLite, code: codeLite,
				useFirst: false, autoSelectFirst: false, overwrites: 0, writes: 0, businessWrites: 0,
				activeUnsupported: actUnsup, quarantine: quar, isolated: quar.length, restored: 0, enabled: false,
				loadedUnknown: loadedUnknown, restore: [], conflicts: [], requiresConfirm: rp.requiresConfirm === true, refsPlan: rp
			};
		}
		var qIn = [];
		(Array.isArray(input.quarantineIndex) ? input.quarantineIndex : []).forEach(function(o) {
			if (!isObj(o)) return;
			var loc = posloc(jqAlt(jqAlt(o.locator, o._id), o.id));
			if (loc === null) return;
			var qdp = nes(jqAlt(o.dialerProxy, o._dialer_proxy));
			var qdpi = nes(jqAlt(o.dialerProxyIdentity, o._dialer_proxy_identity));
			var qr = Array.isArray(o.roles) ? o.roles : [];
			var od;
			if (isObj(o.originalDialers)) {
				od = {
					nodeDialer: o.originalDialers.nodeDialer !== undefined && o.originalDialers.nodeDialer !== null ? o.originalDialers.nodeDialer : (qdp !== null ? {raw: qdp, locator: posloc(qdp), identity: qdpi} : null),
					roleDialers: Array.isArray(o.originalDialers.roleDialers) ? o.originalDialers.roleDialers : []
				};
			} else {
				od = {
					nodeDialer: qdp !== null ? {raw: qdp, locator: posloc(qdp), identity: qdpi} : null,
					roleDialers: qr.filter(function(r) { return isObj(r) && (r.asFront === true || r.front === 'fixed' || r.front === 'none'); }).map(function(r) {
						return {
							slot: r.slot || (nstr(r.owner) + '|' + nstr(r.role) + '|' + nstr(r.family)),
							owner: r.owner !== undefined ? r.owner : null, role: r.role !== undefined ? r.role : null, family: r.family !== undefined ? r.family : null,
							front: r.front || 'inherit', locator: r.frontLocator !== undefined ? r.frontLocator : (r.locator !== undefined ? r.locator : null),
							uid: r.frontUid !== undefined ? r.frontUid : null, identity: r.frontIdentity !== undefined ? r.frontIdentity : null,
							raw: r.frontRaw || '', asFront: r.asFront === true
						};
					})
				};
			}
			qIn.push({
				locator: loc, uid: nes(o.uid), source: typeof o.source === 'string' ? nes(o.source) : null,
				identity: typeof o.identity === 'string' ? nes(o.identity) : null, type: normType(o.type),
				dialerProxy: qdp, dialerProxyIdentity: qdpi, roles: qr, originalDialers: od
			});
		});
		var byLoc = {}, byUid = {};
		nodes.forEach(function(n) {
			var ls = String(n.locator);
			if (!own(byLoc, ls)) byLoc[ls] = n;
			if (n.uid !== null && !own(byUid, n.uid)) byUid[n.uid] = n;
		});
		var rdMap = isObj(m.roleDetails) ? m.roleDetails : {};
		var rdKeys = Object.keys(rdMap).sort();
		var restore = qIn.map(function(q) {
			var occ = own(byLoc, String(q.locator)) ? byLoc[String(q.locator)] : null;
			var occU = (q.uid !== null && own(byUid, q.uid)) ? byUid[q.uid] : null;
			var conf = false;
			if (occ === null && occU === null) conf = false;
			else if (occ === null) conf = !restoreSameNodeQ(occU, q);
			else conf = !restoreSameNodeQ(occ, q);
			var cc = conf ? 'MERGE_CONFLICT' : null;
			var savedSlots = uniqueSorted(q.roles.filter(isObj).map(function(r) {
				return r.slot || (nstr(r.owner) + '|' + nstr(r.role) + '|' + nstr(r.family));
			}).filter(function(s) { return s.length > 0; }));
			var rolesInM = [];
			rdKeys.forEach(function(k) {
				var d = rdMap[k];
				var hit = (q.uid !== null && d.uid === q.uid) ||
					(q.uid !== null && d.front && d.front.uid === q.uid) ||
					(d.binding === 'fixed' && d.locator === q.locator && (q.identity === null || d.identityRaw === '' || d.identityRaw === q.identity)) ||
					(d.front && d.front.mode === 'fixed' && d.front.locator === q.locator && (q.identity === null || d.front.identityRaw === '' || d.front.identityRaw === q.identity)) ||
					(savedSlots.indexOf(d.key) !== -1);
				if (!hit) return;
				rolesInM.push({
					slot: d.key, owner: d.owner, role: d.role, family: d.family, binding: d.binding, active: d.active,
					locator: d.locator, identity: nes(d.identity) !== null ? nes(d.identity) : nes(d.identityRaw),
					front: d.front.mode, frontLocator: d.front.locator, frontUid: d.front.uid,
					frontIdentity: nes(d.front.identity) !== null ? nes(d.front.identity) : nes(d.front.identityRaw)
				});
			});
			var nd0 = q.originalDialers.nodeDialer;
			var ndRec = null;
			if (nd0 !== null) {
				var ndl = nd0.locator;
				var ndn = (ndl !== null && own(byLoc, String(ndl))) ? byLoc[String(ndl)] : null;
				var ndSt = !ndn ? 'missing' : (nd0.identity !== null && ndn.identity !== nd0.identity ? 'identity_mismatch' : 'available');
				var occMatch = occ !== null ? (jqAlt(occ.dialerProxy, null) === nd0.raw && (nd0.identity === null || jqAlt(occ.dialerProxyIdentity, null) === nd0.identity)) : null;
				ndRec = {raw: nd0.raw, locator: ndl, identity: nd0.identity, status: ndSt, occupantMatch: occMatch};
			}
			var rdRecs = (q.originalDialers.roleDialers || []).map(function(rd0) {
				var curD = (rd0.slot && own(rdMap, rd0.slot)) ? rdMap[rd0.slot] : null;
				var curFront = curD ? curD.front.mode : null;
				var curLoc = curD ? curD.front.locator : null;
				var curId = curD ? (nes(curD.front.identity) !== null ? nes(curD.front.identity) : nes(curD.front.identityRaw)) : null;
				var matches = curD !== null && curFront === rd0.front && curLoc === rd0.locator && (rd0.identity === null || curId === rd0.identity);
				return {
					slot: rd0.slot, savedFront: rd0.front, savedLocator: rd0.locator, savedIdentity: rd0.identity,
					currentFront: curFront, currentLocator: curLoc, currentIdentity: curId, matches: matches
				};
			});
			var dialerOk = (ndRec === null || (ndRec.status === 'available' && ndRec.occupantMatch !== false)) &&
				rdRecs.every(function(x) { return x.matches === true; });
			return {
				uid: q.uid, source: q.source, identity: q.identity, locator: q.locator, type: q.type,
				dialerProxy: q.dialerProxy, dialerProxyIdentity: q.dialerProxyIdentity,
				originalDialers: q.originalDialers, quarantinedRoles: q.roles,
				dialerRecovery: {nodeDialer: ndRec, roleDialers: rdRecs, allMatched: dialerOk},
				comparison: {
					identity: q.identity, source: q.source,
					identityMatch: occ !== null ? (jqAlt(occ.identity, null) === q.identity) : true,
					sourceMatch: occ !== null ? (jqAlt(occ.source, null) === q.source) : true,
					roleCount: rolesInM.length, savedRoleCount: q.roles.length, dialerMatch: dialerOk
				},
				status: conf ? 'conflict_pending' : 'restored', code: cc, conflictCode: cc,
				occupantUid: conf ? (occ && occ.uid !== undefined ? occ.uid : null) : null,
				overwrites: 0, autoEnable: false, enabled: false, rolesInModel: rolesInM
			};
		});
		var confs = restore.filter(function(r) { return r.status === 'conflict_pending'; }).map(function(r) {
			return {code: r.code, path: 'nodes.' + (r.uid !== null ? r.uid : ('loc:' + String(r.locator))), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null};
		});
		var allowedFull = confs.length === 0 && rp.allowed === true;
		var restoredCnt = restore.filter(function(r) { return r.status === 'restored'; }).length;
		var codeFull = confs.length > 0 ? 'MERGE_CONFLICT' : (rp.allowed === false ? ((rpIssues[0] && rpIssues[0].code) || 'BLOCKED') : null);
		return {
			nextEdition: ned, currentEdition: m.edition, allowed: allowedFull, code: codeFull,
			useFirst: false, autoSelectFirst: false, overwrites: 0, writes: 0, businessWrites: 0,
			activeUnsupported: [], quarantine: [], isolated: 0, restored: restoredCnt, enabled: false,
			restore: restore, conflicts: confs, requiresConfirm: rp.requiresConfirm === true, refsPlan: rp, loadedUnknown: loadedUnknown
		};
	}

	function nodeNewDefaults(nodeType, opts) {
		opts = isObj(opts) ? opts : {};
		var explicit = opts.explicitMode !== undefined ? opts.explicitMode : opts.userChoice;
		if (explicit !== undefined && explicit !== null && explicit !== '') {
			var es = String(explicit);
			if (isValidNodePreferenceMode(es)) {
				return {
					isNew: true, nodeType: normType(nodeType), mode: es, defaultMode: '2', source: 'explicit_new',
					requiresReselect: false, needsReselect: false, reselectReason: null,
					canFillFromGlobal: false, globalFillForbidden: true
				};
			}
			return {
				isNew: true, nodeType: normType(nodeType), mode: null, defaultMode: '2', source: 'invalid_choice',
				requiresReselect: true, needsReselect: true, reselectReason: es === '7' ? 'shunt_mode_7' : 'invalid_mode',
				error: 'INVALID_NODE_MODE', canFillFromGlobal: false, globalFillForbidden: true
			};
		}
		return {
			isNew: true, nodeType: normType(nodeType), mode: '2', defaultMode: '2', source: 'new_node_default',
			requiresReselect: false, needsReselect: false, reselectReason: null,
			canFillFromGlobal: false, globalFillForbidden: true
		};
	}

	function nodeEditDefaults(nodeDoc, opts) {
		opts = isObj(opts) ? opts : {};
		var d = isObj(nodeDoc) ? nodeDoc : {};
		var mp = own(d, 'mode');
		var dv = d.mode;
		var mraw = (dv === null || dv === undefined) ? null : (typeof dv === 'string' ? dv : (typeof dv === 'number' || typeof dv === 'boolean' ? String(dv) : ''));
		var hasMode = isValidNodePreferenceMode(mraw);
		var gmode = opts.globalMode !== undefined && opts.globalMode !== null ? String(opts.globalMode) : '';
		return {
			isNew: false, present: mp, raw: mp ? jqAlt(mraw, '') : null,
			mode: hasMode ? mraw : null,
			requiresReselect: !hasMode, needsReselect: !hasMode,
			reselectReason: hasMode ? null : (!mp ? 'missing' : (mraw === '7' ? 'shunt_mode_7' : (jqAlt(mraw, '') === '' ? 'empty' : 'invalid_mode'))),
			legacyEffective: hasMode ? mraw : (gmode === '7' ? '2' : '1'),
			legacyExplanationOnly: true,
			source: hasMode ? 'stored_node_preference' : 'missing_requires_reselect',
			canFillFromGlobal: false, globalFillForbidden: true
		};
	}

	function nodePreferenceSaveMode(rawNodeMode, globalMode, legacyFallbackMode, opts) {
		var raw = rawNodeMode === null || rawNodeMode === undefined ? '' : String(rawNodeMode);
		var fb = legacyFallbackMode === null || legacyFallbackMode === undefined ? '' : String(legacyFallbackMode);
		var gm = globalMode === null || globalMode === undefined ? '' : String(globalMode);
		if (!isObj(opts)) {
			if (isValidNodePreferenceMode(raw)) return raw;
			if (isValidNodePreferenceMode(fb)) return fb;
			return '2';
		}
		var explicit = opts.explicitMode !== undefined ? opts.explicitMode : opts.userChoice;
		var hasExplicit = explicit !== undefined && explicit !== null && String(explicit) !== '';
		if (opts.isNew === true) {
			if (hasExplicit) {
				var esNew = String(explicit);
				if (isValidNodePreferenceMode(esNew)) {
					return {mode: esNew, requiresReselect: false, needsReselect: false, reselectReason: null, fallbackMode: '2', source: 'explicit_new', isNew: true, canFillFromGlobal: false, globalFillForbidden: true};
				}
				return {mode: null, requiresReselect: true, needsReselect: true, reselectReason: esNew === '7' ? 'shunt_mode_7' : 'invalid_mode', error: 'INVALID_NODE_MODE', fallbackMode: '2', source: 'invalid_choice', isNew: true, canFillFromGlobal: false, globalFillForbidden: true};
			}
			if (isValidNodePreferenceMode(raw)) {
				return {mode: raw, requiresReselect: false, needsReselect: false, reselectReason: null, fallbackMode: '2', source: 'new_form', isNew: true, canFillFromGlobal: false, globalFillForbidden: true};
			}
			return {mode: '2', requiresReselect: false, needsReselect: false, reselectReason: null, fallbackMode: '2', source: 'new_node_default', isNew: true, canFillFromGlobal: false, globalFillForbidden: true};
		}
		if (hasExplicit) {
			var esEdit = String(explicit);
			if (isValidNodePreferenceMode(esEdit)) {
				return {mode: esEdit, requiresReselect: false, needsReselect: false, reselectReason: null, fallbackMode: null, source: 'explicit_choice', isNew: false, canFillFromGlobal: false, globalFillForbidden: true};
			}
			return {mode: null, requiresReselect: true, needsReselect: true, reselectReason: esEdit === '7' ? 'shunt_mode_7' : 'invalid_mode', error: 'INVALID_NODE_MODE', fallbackMode: null, source: 'invalid_choice', isNew: false, canFillFromGlobal: false, globalFillForbidden: true};
		}
		if (isValidNodePreferenceMode(raw)) {
			return {mode: raw, requiresReselect: false, needsReselect: false, reselectReason: null, fallbackMode: null, source: 'stored_node_preference', isNew: false, canFillFromGlobal: false, globalFillForbidden: true};
		}
		var reason = raw === '7' ? 'shunt_mode_7' : (raw === '' ? (rawNodeMode === '' ? 'empty' : 'missing') : 'invalid_mode');
		return {
			mode: null,
			requiresReselect: true, needsReselect: true,
			reselectReason: reason,
			fallbackMode: isValidNodePreferenceMode(fb) ? fb : null,
			legacyEffective: gm === '7' ? '2' : '1',
			legacyExplanationOnly: true,
			source: 'missing_requires_reselect',
			isNew: false, canFillFromGlobal: false, globalFillForbidden: true
		};
	}

	// Page-save fallback mapping reusing role relations: non-7 plan saves never clear fallback target/identity/front;
	// explicit fixed target binds to its own node identity; DIRECT has no front; explicit follow stays follow.
	function legacyFallbackSaveFields(input) {
		input = input || {};
		var mode = input.globalMode !== undefined && input.globalMode !== null ? String(input.globalMode) : '';
		var savedRaw = input.savedRaw === undefined || input.savedRaw === null ? '' : String(input.savedRaw);
		var savedIdent = input.savedIdentity === undefined || input.savedIdentity === null ? '' : String(input.savedIdentity);
		var savedFront = input.savedDialer === undefined || input.savedDialer === null ? '' : String(input.savedDialer);
		var savedFrontIdent = input.savedDialerIdentity === undefined || input.savedDialerIdentity === null ? '' : String(input.savedDialerIdentity);
		var uiFallback = input.uiFallbackId === undefined || input.uiFallbackId === null ? '' : String(input.uiFallbackId);
		var rawUiDialer = input.uiDialer !== undefined ? input.uiDialer : input.uiDialerId;
		var uiDialer = rawUiDialer === undefined || rawUiDialer === null ? '' : String(rawUiDialer);
		var frontFields;
		if (uiDialer.toUpperCase() === 'NONE') frontFields = {front: 'NONE', ident: ''};
		else if (uiDialer === '') frontFields = {front: '', ident: ''};
		else frontFields = {front: uiDialer, ident: input.uiDialerIdentity === undefined || input.uiDialerIdentity === null ? '' : String(input.uiDialerIdentity)};

		if (mode !== '7') {
			return {target: savedRaw, identity: savedIdent, dialer: savedFront, dialerIdentity: savedFrontIdent, preserved: true};
		}
		var savedIsFollow = input.savedFollowConfirmed === true || savedRaw === 'FOLLOW';
		if (savedIsFollow && (uiFallback === '' || uiFallback.toUpperCase() === 'FOLLOW' || uiFallback === savedRaw)) {
			return {target: 'FOLLOW', identity: '', dialer: frontFields.front, dialerIdentity: frontFields.ident, preserved: false};
		}
		var tu = uiFallback.toUpperCase();
		if (tu === 'DIRECT') return {target: 'DIRECT', identity: '', dialer: '', dialerIdentity: '', preserved: false};
		if (tu === 'REJECT') return {target: 'REJECT', identity: '', dialer: '', dialerIdentity: '', preserved: false};
		if (tu === 'FOLLOW') return {target: 'FOLLOW', identity: '', dialer: frontFields.front, dialerIdentity: frontFields.ident, preserved: false};
		if (uiFallback === '') return {target: '', identity: '', dialer: savedFront, dialerIdentity: savedFrontIdent, preserved: true};
		var ident = input.uiTargetIdentity === undefined || input.uiTargetIdentity === null ? '' : String(input.uiTargetIdentity);
		return {target: uiFallback, identity: ident, dialer: frontFields.front, dialerIdentity: frontFields.ident, preserved: false};
	}

	function faultEnvelope(method, code, path, retry) {
		return {v: 1, method: method, kind: 'error', data: {code: code, path: path, retry: retry, writes: 0, requestId: null, expected: null, observed: null}};
	}
	function isPrimitiveOrNull(v) { return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'; }
	function validFaultData(d) {
		if (!exactKeys(d, FAULT_KEYS)) return false;
		return typeof d.code === 'string' && d.code.length > 0 && typeof d.path === 'string' && d.path.length > 0 &&
			typeof d.retry === 'string' && d.retry.length > 0 && d.writes === 0 && d.requestId === null &&
			isPrimitiveOrNull(d.expected) && isPrimitiveOrNull(d.observed);
	}

	function probeTransport(info) {
		info = info || {};
		var transport = info.transport || info.kind || null;
		var caps = isObj(info.capabilities) ? info.capabilities : {};
		var missing = [];
		TRANSPORT_CAPABILITIES.forEach(function(name) { if (caps[name] !== true) missing.push(name); });
		var kindOk = transport === 'http' || transport === 'ws';
		if (!kindOk || missing.length > 0) {
			return {ok: false, transport: transport, missing: kindOk ? missing : missing.concat(['transportKind']), error: faultEnvelope('roles', 'TRANSPORT_UNAVAILABLE', kindOk ? 'transport.' + missing[0] : 'transport', 'repair')};
		}
		return {ok: true, transport: transport, missing: []};
	}

	function hasDuplicateJsonKeyLocal(text) {
		if (typeof text !== 'string') return true;
		var pos = 0, len = text.length;
		function ws() {
			while (pos < len) {
				var ch = text.charAt(pos);
				if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') pos++;
				else break;
			}
		}
		function parseStr() {
			if (text.charAt(pos) !== '"') return null;
			var start = pos++;
			while (pos < len) {
				var c = text.charAt(pos++);
				if (c === '\\') { pos++; }
				else if (c === '"') {
					try { return JSON.parse(text.slice(start, pos)); } catch (e) { return null; }
				} else if (c.charCodeAt(0) < 0x20) return null;
			}
			return null;
		}
		function parseVal() {
			ws();
			if (pos >= len) return false;
			var ch = text.charAt(pos);
			if (ch === '{') {
				pos++; ws();
				var seen = Object.create(null);
				if (text.charAt(pos) === '}') { pos++; return true; }
				while (pos < len) {
					ws();
					var k = parseStr();
					if (k === null || own(seen, k)) return false;
					seen[k] = true;
					ws();
					if (text.charAt(pos) !== ':') return false;
					pos++;
					if (!parseVal()) return false;
					ws();
					var sep = text.charAt(pos);
					if (sep === ',') { pos++; continue; }
					if (sep === '}') { pos++; return true; }
					return false;
				}
				return false;
			}
			if (ch === '[') {
				pos++; ws();
				if (text.charAt(pos) === ']') { pos++; return true; }
				while (pos < len) {
					if (!parseVal()) return false;
					ws();
					var sepA = text.charAt(pos);
					if (sepA === ',') { pos++; continue; }
					if (sepA === ']') { pos++; return true; }
					return false;
				}
				return false;
			}
			if (ch === '"') return parseStr() !== null;
			if (text.slice(pos, pos + 4) === 'true') { pos += 4; return true; }
			if (text.slice(pos, pos + 5) === 'false') { pos += 5; return true; }
			if (text.slice(pos, pos + 4) === 'null') { pos += 4; return true; }
			var mNum = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(pos));
			if (mNum) { pos += mNum[0].length; return true; }
			return false;
		}
		if (!parseVal()) return true;
		ws();
		return pos !== len;
	}

	function checkDuplicateJsonKey(text) {
		if (Change && typeof Change.hasDuplicateJsonKey === 'function') return Change.hasDuplicateJsonKey(text);
		return hasDuplicateJsonKeyLocal(text);
	}

	function createRolesAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires an internal send(rawJson, meta) channel');
		var transport = opts.transport || opts.kind;
		function call(method, dataOrRequest) {
			var p = probeTransport({transport: transport, capabilities: opts.capabilities});
			if (!p.ok) return faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair');
			var msg = (isObj(dataOrRequest) && own(dataOrRequest, 'v')) ? dataOrRequest : {v: 1, method: method, kind: 'request', data: dataOrRequest};
			if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== method || msg.kind !== 'request' || !isObj(msg.data)) {
				return faultEnvelope(method, 'INVALID_REQUEST', 'request', 'preview');
			}
			var raw = JSON.stringify(msg);
			var reply;
			try { reply = opts.send(raw, {transport: p.transport, method: method, contentType: 'application/json', prewrite: false}); }
			catch (e) { return faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair'); }
			function handle(r) {
				try {
					var parsed = typeof r === 'string' ? JSON.parse(r) : r;
					if (typeof r === 'string' && checkDuplicateJsonKey(r)) return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'repair');
					if (!exactKeys(parsed, ENVELOPE_KEYS) || parsed.v !== 1 || parsed.method !== method) return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'repair');
					if (parsed.kind === 'error' && validFaultData(parsed.data)) return parsed;
					if (parsed.kind === 'response' && isObj(parsed.data)) return parsed;
					return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'repair');
				} catch (e) { return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'repair'); }
			}
			if (reply && typeof reply.then === 'function') return reply.then(handle, function() { return faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'repair'); });
			return handle(reply);
		}
		return {
			readRoles: function(data) { return call('roles.read', data); },
			resolveRoles: function(data) { return call('roles.resolve', data); },
			migrationPreview: function(data) { return call('roles.migration.preview', data); },
			migrationConfirm: function(data) { return call('roles.migration.confirm', data); },
			editionPlan: function(data) { return call('roles.edition', data); }
		};
	}

	return {
		ROLES_SCOPE: ROLES_SCOPE,
		SCOPE_DNS_PLAN: SCOPE_DNS_PLAN,
		DNS_FIELD: DNS_FIELD,
		BINDINGS: BINDINGS.slice(),
		FRONT_MODES: FRONT_MODES.slice(),
		SINGLE_MODES: SINGLE_MODES.slice(),
		PLAN_MODES: PLAN_MODES.slice(),
		ENTRY_MODES: ENTRY_MODES.slice(),
		LITE_TYPES: LITE_TYPES.slice(),
		FULL_TYPES: FULL_TYPES.slice(),
		INSTALL_STAGES: INSTALL_STAGES.slice(),
		TRANSPORT_CAPABILITIES: TRANSPORT_CAPABILITIES.slice(),
		isValidNodePreferenceMode: isValidNodePreferenceMode,
		isValidPlanMode: isValidPlanMode,
		isValidEntryMode: isValidEntryMode,
		targetTokenToBinding: targetTokenToBinding,
		frontTokenToMode: frontTokenToMode,
		canonicalDigestInputs: computeCanonInputs,
		sha256Hex: sha256Hex,
		computeDigestsHex: computeDigestsHex,
		storageDigestOf: storageDigestOf,
		savedRevisionOf: savedRevisionOf,
		makeRecoveryDescriptor: makeRecoveryDescriptor,
		checkRecoveryDescriptor: checkRecoveryDescriptor,
		parsePhaseA: parsePhaseA,
		projectRoles: projectRoles,
		roleModelFromInput: roleModelFromInput,
		editionSummary: editionSummary,
		nodeNewDefaults: nodeNewDefaults,
		nodeEditDefaults: nodeEditDefaults,
		nodePreferenceSaveMode: nodePreferenceSaveMode,
		legacyFallbackSaveFields: legacyFallbackSaveFields,
		resolveAgainstSystem: resolveAgainstSystem,
		migrationPreview: migrationPreview,
		buildMigrationPayload: buildMigrationPayload,
		createRoleSession: createRoleSession,
		probeTransport: probeTransport,
		createRolesAdapter: createRolesAdapter,
		deepClone: deepClone,
		deepEqual: deepEqual
	};
}));
