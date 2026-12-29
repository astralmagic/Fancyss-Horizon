/* Fancyss Horizon 4.0 pure route/DNS decision table compiler and tracer (#108 PR 2).
 * routes.compile data keys: snapshotId, epoch, view, resolver, nodeV4Only, entry6, policy6.
 * routes.compile response keys: tableId, order4, order6, dns4, dns6, acl4, acl6, storedRows,
 *   configuredTargets, runtimeTargets, issues. Business blocks return response data with tableId null.
 * routes.trace data keys: tableId, epoch, device. Trace output also carries family (15 keys per sample).
 * Pure functions never touch DOM, DBus, network, localStorage, or process environment config.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-txn.js'), require('./fss4-acl.js'), require('./fss4-refs.js'));
	} else {
		root.Fss4Routes = factory(root.Fss4Txn, root.Fss4Acl, root.Fss4Refs);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Txn, Acl, Refs) {
	'use strict';

	if (!Txn || !Acl || !Refs) throw new Error('Fss4Routes requires Fss4Txn, Fss4Acl and Fss4Refs');

	var COMPILE_METHOD = 'routes.compile';
	var TRACE_METHOD = 'routes.trace';
	var EPOCH_KEYS = ['bootId', 'wanEpoch', 'runEpoch', 'savedRevision', 'loadedRevision', 'resourceDigest', 'capabilityDigest'];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var COMPILE_DATA_KEYS = ['snapshotId', 'epoch', 'view', 'resolver', 'nodeV4Only', 'entry6', 'policy6'];
	var TRACE_DATA_KEYS = ['tableId', 'epoch', 'device'];
	var DEVICE_KEYS = ['entry', 'source4', 'mac', 'family', 'transport', 'port', 'domain', 'address', 'dnsSource'];
	var COMPILE_OUT_KEYS = ['tableId', 'order4', 'order6', 'dns4', 'dns6', 'acl4', 'acl6', 'storedRows', 'configuredTargets', 'runtimeTargets', 'issues'];
	var TRACE_OUT_KEYS = ['entered', 'family', 'aclId', 'ruleId', 'action', 'mode', 'source', 'path', 'nodeLookup', 'dnsA', 'dnsAAAA', 'hijack', 'ext', 'evidence', 'reason'];
	var ACL_ROW_FIELDS = ['match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
	var ACL_DEFAULT_KEYS = ['mode', 'format', 'udp', 'quic', 'ports', 'udpAll', 'blockQuic'];
	var EVIDENCE = ['predicted', 'loaded', 'probe', 'unknown'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var LBL_RE = /^[A-Za-z0-9._:-]{1,64}$/;
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(o, k) { return hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function alt(a, b) { return (a === null || a === undefined || a === false) ? b : a; }
	function mget(o, k) { return isObj(o) && own(o, k) ? o[k] : null; }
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
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isId(s) { return typeof s === 'string' && ID_RE.test(s) && s !== '.' && s !== '..'; }
	function isLbl(s) { return typeof s === 'string' && LBL_RE.test(s) && s !== '.' && s !== '..'; }
	function validIpv4Host(s) { return Acl.validIpv4Host(s); }
	function validIpv6(s) { return Acl.validIpv6(s); }
	function validMac(s) { return Acl.validMac(s); }

	function validEpoch(e) {
		return exactKeys(e, EPOCH_KEYS) && cleanStr(e.bootId, 128) && cleanStr(e.resourceDigest, 128) && cleanStr(e.capabilityDigest, 128) &&
			isUint(e.wanEpoch) && isUint(e.runEpoch) && isUint(e.savedRevision) && (e.loadedRevision === null || isUint(e.loadedRevision));
	}
	function checkCompileRequestData(d) {
		return exactKeys(d, COMPILE_DATA_KEYS) && isId(d.snapshotId) && validEpoch(d.epoch) &&
			includes(['saved', 'loaded', 'draft'], d.view) && includes(['china', 'smart'], d.resolver) &&
			typeof d.nodeV4Only === 'boolean' && typeof d.entry6 === 'boolean' && includes(['override', 'fallback'], d.policy6);
	}
	function checkTraceRequestData(d) {
		if (!exactKeys(d, TRACE_DATA_KEYS) || !isId(d.tableId) || !validEpoch(d.epoch)) return false;
		var dev = d.device;
		if (!exactKeys(dev, DEVICE_KEYS) || !isLbl(dev.entry)) return false;
		if (typeof dev.source4 !== 'string' || (dev.source4 !== '' && !validIpv4Host(dev.source4))) return false;
		if (typeof dev.mac !== 'string' || (dev.mac !== '' && !validMac(dev.mac))) return false;
		if (dev.family !== '4' && dev.family !== '6') return false;
		if (dev.transport !== 'tcp' && dev.transport !== 'udp') return false;
		if (typeof dev.port !== 'number' || Math.floor(dev.port) !== dev.port || dev.port < 1 || dev.port > 65535) return false;
		if (dev.domain !== null && (!cleanStr(dev.domain, 253) || dev.domain.length === 0)) return false;
		if (dev.address !== null && !validIpv4Host(dev.address) && !validIpv6(dev.address)) return false;
		if ((dev.domain === null || dev.domain === '') && (dev.address === null || dev.address === '')) return false;
		return cleanStr(dev.dnsSource, 64);
	}

	function canon(v) {
		if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
		if (isObj(v)) return '{' + Object.keys(v).sort().map(function(k) { return JSON.stringify(k) + ':' + canon(v[k]); }).join(',') + '}';
		return JSON.stringify(v);
	}
	function hex8(n) {
		var h = '', x = n >>> 0;
		for (var i = 7; i >= 0; i--) {
			h += '0123456789abcdef'.charAt(Math.floor(x / Math.pow(2, i * 4)) % 16);
		}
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
	function safeTok(v) { return String(v).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 64); }
	function primOrShort(v) {
		if (v === null || v === undefined) return null;
		if (typeof v === 'number' || typeof v === 'boolean') return v;
		return String(v).replace(/[\r\n]/g, ' ').slice(0, 64);
	}
	function makeIssue(code, path, retry, exp, obs) {
		var p = String(path).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128);
		return {code: code, path: p, retry: retry === 'repair' ? 'repair' : 'preview', writes: 0, requestId: null,
			expected: primOrShort(exp), observed: primOrShort(obs)};
	}
	function blockIssue(code, path) { return makeIssue(code, path, 'repair', null, null); }
	function modelFault(code, path, retry, exp, obs) {
		return {fault: {code: code, path: path, retry: retry, expected: exp === undefined ? null : exp, observed: obs === undefined ? null : obs}};
	}
	function uniq(arr) {
		var out = [];
		(arr || []).forEach(function(x) { if (out.indexOf(x) === -1) out.push(x); });
		return out;
	}
	function arrOf(v) {
		if (v === null || v === undefined) return null;
		if (Array.isArray(v)) return v;
		if (typeof v === 'string' && v.length > 0) return [v];
		return null;
	}
	function firstKey(o, ks) {
		if (!isObj(o)) return null;
		for (var i = 0; i < ks.length; i++) if (own(o, ks[i])) return ks[i];
		return null;
	}
	function firstVal(o, ks) { var k = firstKey(o, ks); return k === null ? null : o[k]; }

	function normDom(s) {
		if (typeof s !== 'string') return '';
		var d = s.toLowerCase().replace(/^[ \t]+|[ \t]+$/g, '').replace(/\.+$/, '')
			.replace(/^\*\./, '').replace(/^domain:/, '').replace(/^full:/, '');
		if (d.length < 1 || d.length > 253 || d.indexOf('..') !== -1 || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(d)) return '';
		return d;
	}
	function domMatch(pat, q) {
		var p = normDom(pat), qq = normDom(q);
		if (p === '' || qq === '') return false;
		return qq === p || qq.endsWith('.' + p);
	}
	function v6Groups(s) {
		if (typeof s !== 'string' || !validIpv6(s)) return null;
		var d = s.toLowerCase().split('::');
		var l = d[0] === '' ? [] : d[0].split(':');
		var r = d.length === 1 || d[1] === '' ? [] : d[1].split(':');
		function hexNum(g) {
			var n = 0;
			for (var i = 0; i < g.length; i++) n = n * 16 + '0123456789abcdef'.indexOf(g.charAt(i));
			return n;
		}
		if (d.length === 1) return l.map(hexNum);
		var lg = l.map(hexNum), rg = r.map(hexNum), fill = [];
		for (var j = 0; j < 8 - (lg.length + rg.length); j++) fill.push(0);
		return lg.concat(fill, rg);
	}
	function ip4Int(s) { var o = s.split('.').map(Number); return o[0] * 16777216 + o[1] * 65536 + o[2] * 256 + o[3]; }
	function ipInCidr(addr, cidr) {
		if (typeof cidr !== 'string' || typeof addr !== 'string') return false;
		var sp = cidr.split('/'), pf, blk, i;
		if (validIpv4Host(addr) && validIpv4Host(sp[0]) && (sp.length === 1 || (sp.length === 2 && /^(0|[1-9][0-9]{0,2})$/.test(sp[1]) && Number(sp[1]) <= 32))) {
			pf = sp.length === 2 ? Number(sp[1]) : 32;
			blk = Math.pow(2, 32 - pf);
			return Math.floor(ip4Int(addr) / blk) === Math.floor(ip4Int(sp[0]) / blk);
		}
		if (validIpv6(addr) && validIpv6(sp[0]) && (sp.length === 1 || (sp.length === 2 && /^(0|[1-9][0-9]{0,3})$/.test(sp[1]) && Number(sp[1]) <= 128))) {
			pf = sp.length === 2 ? Number(sp[1]) : 128;
			var ag = v6Groups(addr), cg = v6Groups(sp[0]);
			if (ag === null || cg === null) return false;
			for (i = 0; i < 8; i++) {
				var rem = pf - 16 * i;
				if (rem <= 0) break;
				var r = rem >= 16 ? 16 : rem;
				if (Math.floor(ag[i] / Math.pow(2, 16 - r)) !== Math.floor(cg[i] / Math.pow(2, 16 - r))) return false;
			}
			return true;
		}
		return false;
	}
	function addrInIps(addr, ips) {
		if (typeof addr !== 'string' || addr === '') return false;
		return (ips || []).some(function(c) { return ipInCidr(addr, c); });
	}
	function portInSpec(p, spec) {
		if (spec === null || spec === undefined || spec === '' || spec === 'all') return true;
		if (typeof spec === 'number') return spec === p;
		if (Array.isArray(spec)) return spec.some(function(x) { return portInSpec(p, x); });
		if (typeof spec !== 'string') return false;
		return spec.split(',').some(function(t) {
			t = t.trim();
			if (/^[0-9]{1,5}$/.test(t)) return Number(t) === p;
			if (/^[0-9]{1,5}-[0-9]{1,5}$/.test(t)) { var ab = t.split('-').map(Number); return ab[0] <= p && p <= ab[1]; }
			return false;
		});
	}
	function validCidr(c) {
		if (typeof c !== 'string') return false;
		var p = c.split('/');
		if (p.length === 1) return validIpv4Host(p[0]) || validIpv6(p[0]);
		if (p.length === 2 && /^[0-9]{1,3}$/.test(p[1])) {
			if (validIpv4Host(p[0])) return Number(p[1]) <= 32;
			if (validIpv6(p[0])) return Number(p[1]) <= 128;
		}
		return false;
	}

	function numD(d, v) {
		if (typeof v === 'number') return v;
		if (typeof v === 'string') { var n = Number(v); return isFinite(n) ? n : d; }
		return d;
	}
	function nodeLookupDecision(input) {
		var x = input || {}, v4 = x.nodeV4Only === true || x.nodeV4Only === '1';
		var naSrc = x.nodeA !== null && x.nodeA !== undefined ? x.nodeA : (x.landingA !== null && x.landingA !== undefined ? x.landingA : 0);
		var na = numD(0, naSrc) || 0, na6 = numD(0, x.nodeAAAA === undefined ? null : x.nodeAAAA) || 0;
		if (x.nodeA !== null && x.nodeA !== undefined && isNaN(Number(x.nodeA))) na = 0;
		if (x.nodeAAAA !== null && x.nodeAAAA !== undefined && isNaN(Number(x.nodeAAAA))) na6 = 0;
		var daRaw = x.dialerA !== undefined && x.dialerA !== null ? x.dialerA : (x.landingA !== undefined && x.landingA !== null ? x.landingA : 1);
		var da = numD(0, daRaw), wan6 = !(x.wan6 === false || x.wan6 === '0');
		var bizAAAA = (Array.isArray(x.business6) ? x.business6 : []).map(function(b) { return b === 'reject' ? 'filter' : 'keep'; });
		if (v4 && na === 0 && na6 > 0) {
			return {code: 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: true, server: 'unavailable',
				routeToDirect: false, preferredFamily: 'none', query: 'A', reuseAAAA: false, path: 'NO_NODE_A',
				businessAAAA: bizAAAA, businessIPv6Changed: false};
		}
		if (v4) {
			var pathOk4 = na > 0 && (x.dialerA === undefined || x.dialerA === null || da > 0);
			return {code: pathOk4 ? null : 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: !pathOk4,
				server: na > 0 ? 'A' : 'unavailable', routeToDirect: false, preferredFamily: na > 0 ? 'A' : 'none',
				query: 'A', reuseAAAA: false, path: pathOk4 ? 'ok' : 'NO_NODE_A',
				dialer: {reuseAAAA: false, query: 'A', cacheDropped: x.dialerCache === 'AAAA', ok: x.dialerA === undefined || x.dialerA === null || da > 0},
				businessAAAA: bizAAAA, businessIPv6Changed: false};
		}
		var pathOk = na > 0 || (na6 > 0 && wan6);
		return {code: pathOk ? null : 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: !pathOk,
			server: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'unavailable'), routeToDirect: false,
			preferredFamily: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'none'), query: na > 0 ? 'A' : 'AAAA', reuseAAAA: true, path: pathOk ? 'ok' : 'NO_NODE_A',
			businessAAAA: bizAAAA, businessIPv6Changed: false};
	}

	function wan6Scenario(input) {
		var x = input || {}, s = isObj(x.snap) ? Object.assign({}, x.snap) : {};
		if (x.rule6 !== null && x.rule6 !== undefined) s.rules = [{ipv6_mode: x.rule6}];
		var pending = (s.wan6 && s.wan6.pending === true) || s.wan6Ready === false || x.pending !== false;
		var ep = x.wanEpoch !== null && x.wanEpoch !== undefined ? x.wanEpoch : 5, cb = x.callback !== null && x.callback !== undefined ? x.callback : 4;
		return {discard: cb !== ep, config6: String(altN(x.rule6, s.rules && s.rules[0] ? s.rules[0].ipv6_mode : null, 'node')),
			runtime6: pending ? 'pending' : 'active', change4: false};
	}
	function wan6Transition(snap, reqEpoch, cbEpoch) {
		var s = snap || {}, w = s.wan6;
		var wobj = isObj(w) && (w.pending === true || w.ready === false);
		var pending = w === false || s.wan6Ready === false || s.ipv6Pending === true || wobj || (isObj(w) && w.wanEpoch !== undefined && w.wanEpoch !== null && w.wanEpoch !== reqEpoch.wanEpoch);
		var rules = Array.isArray(s.rules) ? s.rules : [], refs = Array.isArray(s.refs) ? s.refs : [];
		var m0 = null, rb = null, i;
		for (i = 0; i < rules.length; i++) {
			var r = rules[i];
			if (r && String(r.enabled === undefined || r.enabled === null ? 1 : r.enabled) !== '0') { m0 = r.ipv6_mode || r.v6Mode || 'inherit'; break; }
		}
		for (i = 0; i < refs.length; i++) {
			var rr = refs[i];
			if (rr && ['system', 'fallback', 'backup', 'webrtc'].indexOf(rr.role) === -1 && rr.family === '6' && rr.active !== false) { rb = rr.binding; break; }
		}
		var c6 = m0 || (rb === 'fixed' ? 'node' : rb) || 'inherit';
		return {discard: cbEpoch !== reqEpoch.wanEpoch, config6: c6, runtime6: pending ? 'pending' : 'active', change4: false};
	}

	function b64DecodeBytes(s) {
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', clean = String(s).replace(/\s+/g, ''), out = [], buf = 0, bits = 0;
		for (var i = 0; i < clean.length; i++) {
			var c = clean.charAt(i);
			if (c === '=') break;
			var v = chars.indexOf(c);
			if (v < 0) return null;
			buf = (buf << 6) | v; bits += 6;
			if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
		}
		return out;
	}
	function utf8FromBytes(bytes) {
		var out = '', i = 0;
		while (i < bytes.length) {
			var b0 = bytes[i++];
			if (b0 < 128) { out += String.fromCharCode(b0); continue; }
			if (b0 < 224 && i < bytes.length) { out += String.fromCharCode(((b0 & 31) << 6) | (bytes[i++] & 63)); continue; }
			if (b0 < 240 && i + 1 < bytes.length) {
				var b1 = bytes[i++], b2 = bytes[i++];
				out += String.fromCharCode(((b0 & 15) << 12) | ((b1 & 63) << 6) | (b2 & 63));
				continue;
			}
			if (i + 2 < bytes.length) {
				var c1 = bytes[i++], c2 = bytes[i++], c3 = bytes[i++], cp = ((b0 & 7) << 18) | ((c1 & 63) << 12) | ((c2 & 63) << 6) | (c3 & 63);
				cp -= 0x10000; out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023)); continue;
			}
			return '';
		}
		return out;
	}
	function parseRulesStr(s) {
		if (typeof s !== 'string' || s === '') return [];
		function arrJson(t) { try { var j = JSON.parse(t); return Array.isArray(j) ? j : null; } catch (e) { return null; } }
		var j = arrJson(s);
		if (j !== null) return j;
		var by = b64DecodeBytes(s);
		if (by === null) return [];
		return arrJson(utf8FromBytes(by)) || [];
	}

	function asView(x) {
		if (!isObj(x)) return null;
		if (own(x, 'nodes') || own(x, 'refs') || own(x, 'rules') || own(x, 'kv')) return x;
		if (isObj(x.view)) return x.view;
		return null;
	}
	function overlayRefs(base, patch) {
		var out = deepClone(base || []);
		(patch || []).forEach(function(d) {
			var o = String(d.owner), r = String(d.role), f = String(d.family), ix = -1;
			for (var i = 0; i < out.length; i++) if (String(out[i].owner) === o && String(out[i].role) === r && String(out[i].family) === f) { ix = i; break; }
			if (ix >= 0) out[ix] = deepClone(d); else out.push(deepClone(d));
		});
		return out;
	}
	function ruleKey(r) { return String(r.id !== undefined && r.id !== null ? r.id : (r.ruleId !== undefined && r.ruleId !== null ? r.ruleId : (r.owner || ''))); }
	function applyRuleOps(rules, ops) {
		var out = deepClone(rules || []);
		(ops || []).forEach(function(op) {
			var kind = op.op || '', oid = String(op.id !== undefined && op.id !== null ? op.id : (op.ruleId !== undefined && op.ruleId !== null ? op.ruleId : (op.rowId || '')));
			if (kind === 'delete') out = out.filter(function(r) { return ruleKey(r) !== oid; });
			else if (kind === 'upsert' && isObj(op.rule)) {
				var nr = Object.assign({}, deepClone(op.rule), {id: String(op.rule.id !== undefined && op.rule.id !== null ? op.rule.id : oid)}), ix = -1;
				for (var i = 0; i < out.length; i++) if (ruleKey(out[i]) === oid) { ix = i; break; }
				if (ix >= 0) out[ix] = nr;
				else if (op.position !== null && op.position !== undefined) out = out.slice(0, op.position).concat([nr], out.slice(op.position));
				else out.push(nr);
			} else if (kind === 'order' && Array.isArray(op.order)) {
				var next = [];
				op.order.forEach(function(x) { out.forEach(function(r) { if (ruleKey(r) === String(x)) next.push(r); }); });
				out = next;
			}
		});
		return out;
	}
	function bindOf(raw, fam) {
		if (raw === null || raw === undefined) return fam === '6' ? 'inherit' : 'legacy';
		var u = String(raw).toUpperCase();
		if (u === 'DIRECT') return 'direct';
		if (u === 'REJECT' || u === 'BLOCK') return 'reject';
		if (u === 'FOLLOW') return 'follow';
		if (u === 'INHERIT') return 'inherit';
		if (u === '') return fam === '6' ? 'inherit' : 'legacy';
		return 'fixed';
	}
	function locOf(v) {
		if (v === null || v === undefined) return null;
		if (typeof v === 'number') return Math.floor(v) === v && v >= 1 ? v : null;
		if (/^[1-9][0-9]{0,8}$/.test(String(v))) return Number(v);
		return null;
	}
	function frontFields(raw, nodes) {
		var s = raw === null || raw === undefined ? '' : String(raw);
		if (s === '') return {front: 'inherit', frontUid: null};
		if (s.toUpperCase() === 'NONE') return {front: 'none', frontUid: null};
		var ln = locOf(s), fn = null, i;
		if (ln !== null) { for (i = 0; i < nodes.length; i++) if (nodes[i].locator === ln) { fn = nodes[i]; break; } }
		else { for (i = 0; i < nodes.length; i++) if (nodes[i].uid === s) { fn = nodes[i]; break; } }
		return {front: 'fixed', frontUid: fn !== null && fn.uid !== null && fn.uid !== undefined ? fn.uid : (!/^[0-9]+$/.test(s) ? s : null)};
	}
	function ruleV4Raw(r) { return firstVal(r, ['targetUid4', 'target_node_id', 'targetUid', 'target_node_identity', 'targetNodeId', 'node_id', 'target']); }
	function ruleV6Mode(r) { return String(r.ipv6_mode || r.ipv6Mode || (typeof r.v6 === 'string' ? r.v6 : null) || 'inherit'); }
	function ruleV6Raw(r) { return firstVal(r, ['targetUid6', 'ipv6_node_id', 'ipv6_target_uid', 'ipv6_uid', 'target_node_id_6']); }

	function ruleRef(rule, fam, nodes) {
		var rid = String(rule.id !== undefined && rule.id !== null ? rule.id : (rule.ruleId !== undefined && rule.ruleId !== null ? rule.ruleId : (rule.owner || 'rule')));
		var role = rule.role || 'service';
		var inact = rule.active !== null && rule.active !== undefined && rule.active === false;
		var b0, traw, tg;
		if (fam === '4') b0 = bindOf(ruleV4Raw(rule), '4');
		else {
			var m = ruleV6Mode(rule).toLowerCase();
			b0 = m === 'node' ? 'fixed' : (m === 'reject' || m === 'direct' || m === 'follow' ? m : 'inherit');
		}
		traw = fam === '6' ? (ruleV6Raw(rule) || (ruleV6Mode(rule) === 'node' ? ruleV4Raw(rule) : null)) : ruleV4Raw(rule);
		if (b0 !== 'fixed') tg = {binding: b0, uid: null, locator: null};
		else {
			var tl = locOf(traw), tn = null, i;
			if (tl !== null) { for (i = 0; i < nodes.length; i++) if (nodes[i].locator === tl) { tn = nodes[i]; break; } }
			else { for (i = 0; i < nodes.length; i++) if (nodes[i].uid === String(traw)) { tn = nodes[i]; break; } }
			if (tn !== null) tg = {binding: 'fixed', uid: tn.uid, locator: tn.locator};
			else tg = {binding: 'fixed', uid: traw !== null && String(traw) !== '' && locOf(traw) === null ? String(traw) : null, locator: tl};
		}
		var fraw = fam === '6' ? (rule.ipv6_dialer_node_id || rule.frontUid6 || rule.dialer_node_id || null) : (rule.dialer_node_id || rule.dialerUid || rule.frontUid || null);
		var f = frontFields(fraw, nodes);
		var active = rule.enabled === null || rule.enabled === undefined || String(rule.enabled) !== '0';
		return {owner: rid, role: role, family: fam, active: inact ? false : active, binding: tg.binding, uid: tg.uid, locator: tg.locator, front: f.front, frontUid: f.frontUid};
	}

	function kvFlagsOf(kv) {
		var sysRaw = (kv.fss_data_schema || '') === '2' ? (kv.fss_node_current || '') : (kv.ssconf_basic_node || '');
		return {mode: kv.ss_basic_mode || '7', legacySysLoc: /^[1-9][0-9]*$/.test(sysRaw) ? Number(sysRaw) : null,
			defFrontLoc: /^[1-9][0-9]*$/.test(kv.ss_basic_shunt_default_dialer_node || '') ? Number(kv.ss_basic_shunt_default_dialer_node) : null,
			fallbackRaw: kv.ss_basic_shunt_default_node || ''};
	}
	function nonBusinessRole(role) { return ['system', 'fallback', 'backup', 'webrtc', 'ipv6'].indexOf(role || 'service') !== -1; }

	function normView(snap, req) {
		var views = isObj(snap.views) ? snap.views : {}, rawV;
		if (req.view === 'draft') {
			var base = asView(views.draft) || asView(snap.draftView) || asView(snap.saved) || snap;
			var dr = isObj(snap.draft) ? snap.draft : {};
			var dkv = isObj(dr.kv) ? dr.kv : {};
			var b = Object.assign({}, deepClone(base), {kv: Object.assign({}, base.kv || snap.kv || {}, dkv)});
			if (Array.isArray(dr.rules)) b.rules = deepClone(dr.rules);
			b.rules = applyRuleOps(Array.isArray(b.rules) ? b.rules : [], dr.ops || dr.ruleOps || []);
			b.refs = overlayRefs(dr.replaceRefs === true ? [] : (b.refs || snap.refs || []), dr.refs || []);
			var oa = Array.isArray(b.acl) ? {rows: b.acl} : (isObj(b.acl) ? b.acl : {});
			b.acl = isObj(dr.acl) ? Object.assign({}, oa, deepClone(dr.acl)) : (Array.isArray(dr.acl) ? {rows: deepClone(dr.acl)} : oa);
			b.special = Object.assign({}, b.special || {}, dr.special || {});
			b.global6 = own(dr, 'global6') ? deepClone(dr.global6) : (b.global6 || null);
			if (own(dr, 'fallback')) b.fallback = deepClone(dr.fallback);
			if (own(dr, 'defaultFallback')) b.defaultFallback = deepClone(dr.defaultFallback);
			if (own(dr, 'directFallback')) b.directFallback = deepClone(dr.directFallback);
			if (own(dr, 'lists')) b.lists = deepClone(dr.lists);
			if (own(dr, 'params') && isObj(dr.params)) b.params = Object.assign({}, isObj(b.params) ? b.params : {}, deepClone(dr.params));
			if (own(dr, 'nodeV4Only')) b.nodeV4Only = dr.nodeV4Only;
			else if (own(dkv, 'ss_basic_node_ipv4_only')) { delete b.nodeV4Only; if (isObj(b.params)) delete b.params.nodeV4Only; }
			if (own(dr, 'entry6')) b.entry6 = dr.entry6;
			else if (own(dkv, 'ss_basic_proxy_ipv6')) { delete b.entry6; if (isObj(b.params)) delete b.params.entry6; }
			if (own(dr, 'policy6')) b.policy6 = dr.policy6;
			else if (own(dkv, 'ss_basic_proxy_ipv6_priority')) { delete b.policy6; if (isObj(b.params)) delete b.params.policy6; }
			if (own(dr, 'resolver')) b.resolver = dr.resolver;
			rawV = b;
		} else if (req.view === 'loaded') {
			rawV = asView(views.loaded) || asView(snap.loaded) || (snap.view === 'loaded' ? snap : null) || asView(snap.saved) || snap;
		} else {
			rawV = asView(views.saved) || asView(snap.saved) || snap;
		}
		var v0 = Object.assign({}, deepClone(rawV));
		if (!isObj(v0.kv)) v0.kv = deepClone(snap.kv || {});
		var kvRaw = isObj(v0.kv) ? v0.kv : (isObj(snap.kv) ? snap.kv : {}), kv = {};
		Object.keys(kvRaw).forEach(function(k) { var val = kvRaw[k]; kv[k] = val === null || val === undefined ? '' : (typeof val === 'string' ? val : String(val)); });
		var nodesIn = Array.isArray(v0.nodes || snap.nodes) ? (v0.nodes || snap.nodes) : [];
		var nodes = nodesIn.map(function(n) {
			var loc = alt(alt(n.locator, n._id), alt(n.id, null));
			if (typeof loc === 'string' && /^[0-9]+$/.test(loc)) loc = Number(loc);
			return Object.assign({}, n, {locator: loc});
		});
		var rawRules = null;
		if (Array.isArray(v0.rules)) rawRules = v0.rules;
		else if ((kv.ss_basic_shunt_rules || '') !== '') rawRules = parseRulesStr(kv.ss_basic_shunt_rules);
		var refsIn = Array.isArray(v0.refs || snap.refs) ? (v0.refs || snap.refs) : [];
		var rulesRaw;
		if (rawRules !== null) rulesRaw = rawRules;
		else {
			rulesRaw = [];
			refsIn.forEach(function(r) {
				if (nonBusinessRole(r.role) || r.owner === 'rtc') return;
				var exists = rulesRaw.some(function(x) { return String(x.id) === String(r.owner); });
				if (!exists) rulesRaw.push({id: String(r.owner), enabled: r.active, target_node_id: r.locator !== undefined ? r.locator : null, ipv6_mode: 'inherit'});
			});
		}
		var rules0 = [];
		rulesRaw.forEach(function(r, i) { if (isObj(r)) rules0.push(Object.assign({}, r, {id: String(r.id !== undefined && r.id !== null ? r.id : (r.ruleId !== undefined && r.ruleId !== null ? r.ruleId : (r.owner || 'rule_' + i))), _pos: i})); });
		var refs1 = deepClone(refsIn);
		rules0.forEach(function(r) {
			var has4 = refs1.some(function(x) { return String(x.owner) === r.id && (x.family === '4' || x.family === 'both') && !nonBusinessRole(x.role); });
			if (!has4) refs1.push(ruleRef(r, '4', nodes));
			var has6 = refs1.some(function(x) { return String(x.owner) === r.id && (x.family === '6' || x.family === 'both') && !nonBusinessRole(x.role); });
			if (!has6) refs1.push(ruleRef(r, '6', nodes));
		});
		var refs2 = refs1.slice();
		if (!refs2.some(function(x) { return x.role === 'system'; }) && (kv.fss_node_current || kv.ssconf_basic_node || '') !== '') {
			var sr = kv.fss_node_current || kv.ssconf_basic_node, sl = locOf(sr), sn = nodes.filter(function(n) { return n.locator === sl; })[0] || null;
			refs2.push({owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sn ? sn.uid : null, locator: sl, front: 'inherit', frontUid: null});
		}
		var dff = frontFields(kv.ss_basic_shunt_default_dialer_node || '', nodes);
		var refs3 = refs2.slice();
		if (!refs3.some(function(x) { return x.role === 'fallback'; })) {
			if ((kv.ss_basic_shunt_default_node || '') !== '') {
				var dr0 = kv.ss_basic_shunt_default_node, dl = locOf(dr0), dn = nodes.filter(function(n) { return n.locator === dl; })[0] || null;
				refs3.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: bindOf(dr0, '4'), uid: dn ? dn.uid : null, locator: dl, front: dff.front, frontUid: dff.frontUid});
			} else if (v0.directFallback === true) {
				refs3.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'direct', uid: null, locator: null, front: 'inherit', frontUid: null});
			} else refs3.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow', uid: null, locator: null, front: dff.front, frontUid: dff.frontUid});
		}
		var refs = refs3.map(function(r) {
			var b = r.binding === 'node' || r.binding === 'proxy' ? 'fixed' : (r.binding === 'block' ? 'reject' : (r.binding || 'inherit'));
			var active = typeof r.active === 'boolean' ? r.active : String(r.active === undefined || r.active === null ? 1 : r.active) !== '0';
			return Object.assign({}, r, {owner: String(r.owner), role: r.role || 'service', family: r.family || '4', active: active, binding: b, front: r.front || 'inherit'});
		});
		var byLoc = {}, byUid = {};
		nodes.forEach(function(n) { if (n.locator !== null) byLoc[String(n.locator)] = n; if (typeof n.uid === 'string' && n.uid !== '') byUid[n.uid] = n; });
		var schema = v0.schema !== undefined && v0.schema !== null ? v0.schema : (snap.schema !== undefined && snap.schema !== null ? snap.schema : (kv.fss_data_schema === '1' ? 1 : 2));
		if (typeof schema === 'string') schema = Number(schema);
		var view = Object.assign({}, v0, {
			schema: schema === 1 ? 1 : 2, nodes: nodes, refs: refs, rules: rules0, rawRuleCount: rulesRaw.length,
			extras: v0.extras || snap.extras || {}, fronts: v0.fronts || snap.fronts || {}, kvFlags: kvFlagsOf(kv), kv: kv,
		});
		return {view: view, byLoc: byLoc, byUid: byUid, edition: v0.edition || snap.edition || 'full', anytlsUdp: alt(v0.anytlsUdp !== undefined ? v0.anytlsUdp : snap.anytlsUdp, '0')};
	}

	function aclDefaultsNorm(o) {
		if (!isObj(o)) return null;
		var d = {};
		ACL_DEFAULT_KEYS.forEach(function(k) { d[k] = o[k] === null || o[k] === undefined ? '' : String(o[k]); });
		return d;
	}
	function aclRowsNorm(arr) {
		return (arr || []).filter(isObj).map(function(r) {
			var o = {index: typeof r.index === 'number' ? r.index : null, id: typeof r.id === 'string' ? r.id : null};
			ACL_ROW_FIELDS.forEach(function(k) { o[k] = r[k] === null || r[k] === undefined ? null : String(r[k]); });
			return o;
		});
	}
	function aclInputOf(snap, v, req, probes) {
		var as0 = v.acl !== undefined && v.acl !== null ? v.acl : (snap.acl !== undefined && snap.acl !== null ? snap.acl : (Array.isArray(v.aclRows) ? {rows: v.aclRows} : {}));
		var as = Array.isArray(as0) ? {rows: as0} : (isObj(as0) ? as0 : {});
		var caps = isObj(v.capabilities || snap.capabilities) ? (v.capabilities || snap.capabilities) : {};
		var kv = isObj(v.kv) ? v.kv : {}, akv = null;
		if (isObj(as.kv)) akv = as.kv;
		else if (Array.isArray(as.rows) || Array.isArray(v.aclRows)) akv = null;
		else {
			var skeys = Object.keys(kv).filter(function(k) { return k.indexOf('ss_acl_') === 0; });
			if (skeys.length > 0) { akv = {}; skeys.forEach(function(k) { akv[k] = kv[k]; }); }
		}
		var arows = Array.isArray(as.rows) ? as.rows : (Array.isArray(v.aclRows) ? v.aclRows : (akv === null ? [] : null));
		var ckv = null;
		if (akv !== null) {
			ckv = {};
			Object.keys(akv).forEach(function(k) { if (akv[k] !== null && akv[k] !== undefined) ckv[k] = typeof akv[k] === 'string' ? akv[k] : String(akv[k]); });
		}
		var nbIn = alt(alt(as.neighbors, v.neighbors), snap.neighbors), nb = {};
		if (isObj(nbIn)) Object.keys(nbIn).forEach(function(k) { if (validIpv4Host(k) && validMac(nbIn[k])) nb[k] = String(nbIn[k]).toLowerCase(); });
		var schemaRaw = v.schema !== undefined && v.schema !== null ? v.schema : (snap.schema !== undefined && snap.schema !== null ? snap.schema : 2);
		var schemaN = typeof schemaRaw === 'string' ? Number(schemaRaw) : schemaRaw;
		return {
			snapshotId: req.snapshotId, epoch: deepClone(req.epoch), schema: schemaN === 1 ? 1 : 2, view: req.view,
			kv: ckv, rows: arows === null ? null : aclRowsNorm(arows), rowOrder: as.rowOrder !== undefined ? deepClone(as.rowOrder) : null,
			defaults: aclDefaultsNorm(as.defaults || v.aclDefaults || null),
			mainMode: typeof as.mainMode === 'number' ? as.mainMode : (typeof v.mainMode === 'number' ? v.mainMode : (/^[0123567]$/.test(kv.ss_basic_mode || '') ? Number(kv.ss_basic_mode) : null)),
			capabilities: {udp: caps.udp !== false, ext: caps.ext !== false, mangle: caps.mangle !== false},
			entry6: req.entry6, dnsHijack: typeof as.dnsHijack === 'boolean' ? as.dnsHijack : null, neighbors: nb,
			probes: deepClone(probes || []), previewTargets: ['pa', 'pb'],
			draft: req.view === 'draft' && isObj(as.draft) ? deepClone(as.draft) : null,
		};
	}

	function altN() {
		for (var i = 0; i < arguments.length; i++) {
			var v = arguments[i];
			if (v !== null && v !== undefined && v !== false) return v;
		}
		return null;
	}

	function graphShim(view, byLoc, byUid, au, ed) {
		var refs = view.refs || [], sysRef = null, defRef = null;
		refs.forEach(function(r) {
			if (!sysRef && r.role === 'system' && r.owner === 'sys') sysRef = r;
			if (!defRef && r.role === 'fallback' && r.owner === 'def') defRef = r;
		});
		if (!sysRef) refs.forEach(function(r) { if (!sysRef && r.role === 'system') sysRef = r; });
		if (!defRef) refs.forEach(function(r) { if (!defRef && r.role === 'fallback') defRef = r; });
		return {view: view, nodes: view.nodes || [], refs: refs, extras: view.extras || {}, byLoc: byLoc, byUid: byUid,
			sysRef: sysRef, defRef: defRef, edition: ed || 'full', anytlsUdp: alt(au, '0') || '0'};
	}
	function refFind(refs, owner, fam) {
		var list = Array.isArray(refs) ? refs : [], i;
		for (i = 0; i < list.length; i++) {
			var r = list[i];
			if (String(r.owner) === String(owner) && String(r.family) === String(fam) && ['system', 'fallback', 'backup', 'ipv6', 'webrtc'].indexOf(r.role || 'service') === -1) return r;
		}
		for (i = 0; i < list.length; i++) {
			var r2 = list[i];
			if (String(r2.owner) === String(owner) && r2.family === 'both' && ['system', 'fallback', 'backup', 'ipv6', 'webrtc'].indexOf(r2.role || 'service') === -1) return r2;
		}
		return null;
	}
	function ssObfsAt(g, loc) {
		var ex = isObj(g.extras[String(loc)]) ? g.extras[String(loc)] : {};
		return alt(ex.ssObfs, '');
	}
	function nodeCapAt(g, n) {
		return Refs.nodeCap(n || {type: null}, g.extras, g.edition, g.anytlsUdp);
	}
	function l3MetaAt(g, n) {
		return Refs.l3MetaForNode(n || {type: null}, g.extras);
	}
	function l3ChainDiagnostics(g, seq) {
		var list = Array.isArray(seq) ? seq : [];
		var warnings = [];
		if (list.length === 0) return {blocked: false, blockCode: null, warnings: warnings};
		var ln = g.byLoc[String(list[0])] || null;
		var l3m = l3MetaAt(g, ln);
		if (!l3m.isL3) return {blocked: false, blockCode: null, warnings: warnings};
		for (var i = 1; i < list.length; i++) {
			var fn = g.byLoc[String(list[i])] || null;
			if (!fn) continue;
			if (l3MetaAt(g, fn).isL3) return {blocked: true, blockCode: 'L3_FRONT_DISALLOWED', warnings: warnings};
			var fcap = nodeCapAt(g, fn);
			if (l3m.requiresUdpFront && fcap.udp !== true) {
				return {blocked: true, blockCode: 'FRONT_NO_UDP', warnings: warnings};
			}
			if (l3m.requiresUdpFront && Refs.normType(fn.type) === 0 && fcap.front === true) {
				warnings.push('FRONT_SS_NATIVE_UDP');
			}
		}
		if (list.length > 1) {
			if (l3m.proto === 'wireguard' && l3m.mtu !== null && l3m.mtu > 1280) warnings.push('WG_CHAIN_MTU');
			if (l3m.hasFinalMask) warnings.push('L3_CHAIN_FM_SKIPPED');
		}
		return {blocked: false, blockCode: null, warnings: uniq(warnings)};
	}
	function egressProfile(node, extras, chainPath) {
		var l3m = Refs.l3MetaForNode(node || {type: null}, extras || {});
		var chained = Array.isArray(chainPath) && chainPath.length > 1;
		if (l3m.isL3) {
			var carrier = l3m.proto === 'masque' ? (l3m.masqueAlpn === 'h2' ? 'masque_h2' : 'masque_h3') : 'wireguard';
			var label = l3m.proto === 'masque'
				? (l3m.masqueMode === 'warp' ? ('MASQUE WARP (' + (l3m.masqueAlpn || 'h3').toUpperCase() + ')') : ('MASQUE RFC 9484 (' + (l3m.masqueAlpn || 'h3').toUpperCase() + ')'))
				: (l3m.hasFinalMask ? 'WireGuard L3 + FinalMask' : 'WireGuard L3');
			return {
				carrier: carrier,
				protocolLabel: label,
				transportLayer: 'L3 IP',
				eliminatesRttScissors: true,
				requiresUdpFront: l3m.requiresUdpFront,
				v6Ready: l3m.v6Ready,
				chained: chained
			};
		}
		return {
			carrier: 'l4_proxy',
			protocolLabel: 'L4 TCP/UDP Proxy',
			transportLayer: 'L4 TCP/UDP',
			eliminatesRttScissors: false,
			requiresUdpFront: false,
			v6Ready: true,
			chained: chained
		};
	}
	function chainCapOk(g, cr, needShunt) {
		var seq = cr.seq || [], foundCnt = 0;
		seq.forEach(function(l) { if (g.byLoc[String(l)]) foundCnt++; });
		if (foundCnt !== seq.length) return false;
		for (var i = 1; i < seq.length; i++) {
			var fn = g.byLoc[String(seq[i])];
			if (fn && fn.type !== null && fn.type !== undefined && nodeCapAt(g, fn).front !== true) return false;
		}
		if (seq.length === 0) return true;
		var ln = g.byLoc[String(seq[0])];
		if (!ln || ln.type === null || ln.type === undefined) return true;
		var cap = nodeCapAt(g, ln);
		return (needShunt ? cap.shunt : cap.run) === true;
	}
	function extendObj(dst) {
		var out = isObj(dst) ? dst : {};
		for (var i = 1; i < arguments.length; i++) {
			var src = arguments[i];
			if (!isObj(src)) continue;
			var ks = Object.keys(src);
			for (var j = 0; j < ks.length; j++) out[ks[j]] = src[ks[j]];
		}
		return out;
	}
	function l3V6BlockedAt(g, loc) {
		if (loc === null || loc === undefined) return false;
		var n = g.byLoc[String(loc)] || null;
		if (!n) return false;
		var l3m = l3MetaAt(g, n);
		return Boolean(l3m && l3m.isL3 && !l3m.v6Ready);
	}
	function chainInfo(g, r, needShunt, fam) {
		if (!r) return {path: [], seq: [], code: 'REFERENCE_DANGLING', loc: null, landingUid: null, landingLocator: null, ok: false};
		var viewEff = (r.role || '') === 'fallback' ? g.view : extendObj({}, g.view, {kvFlags: extendObj({}, g.view.kvFlags || {}, {defFrontLoc: null})});
		var cr = Refs.expandRefChainForView(viewEff, r, g.anytlsUdp, g.edition);
		var capBad = cr.kind === 'node' && cr.code === null && !chainCapOk(g, cr, needShunt);
		var seq = Array.isArray(cr.seq) ? cr.seq : [], lloc = seq.length ? seq[0] : null, ln = lloc !== null ? (g.byLoc[String(lloc)] || null) : null;
		var l3Diag = (cr.kind === 'node' && cr.code === null && !capBad) ? l3ChainDiagnostics(g, seq) : {blocked: false, blockCode: null, warnings: []};
		var isFam6 = fam === '6' || ((fam === undefined || fam === null) && (r.family === '6' || r.role === 'ipv6'));
		var l3V6Block = (cr.kind === 'node' && cr.code === null && !capBad && !l3Diag.blocked && isFam6 && ln !== null)
			? l3V6BlockedAt(g, lloc) : false;
		var code = cr.code !== null && cr.code !== undefined ? cr.code
			: (capBad ? 'CAPABILITY_LOSS' : (l3Diag.blocked ? l3Diag.blockCode : (l3V6Block ? 'L3_NO_V6_LOCAL_ADDR' : null)));
		var landingUid = ln && ln.uid ? ln.uid : (lloc !== null ? 'loc:' + String(lloc) : null);
		return {path: Array.isArray(cr.path) ? cr.path : [], seq: seq, code: code, loc: cr.loc === undefined ? null : cr.loc,
			landingUid: landingUid, landingLocator: lloc, ok: code === null && cr.kind === 'node'};
	}
	function fixedRefFor(target, frontRaw, nodes) {
		var ts = target === null || target === undefined ? '' : String(target), tl = locOf(ts), tn = null;
		if (tl !== null) tn = nodes.filter(function(n) { return n.locator === tl; })[0] || null;
		else tn = nodes.filter(function(n) { return n.uid === ts; })[0] || null;
		var ff = frontFields(frontRaw, nodes);
		return {owner: 'tmp', role: 'service', family: '4', active: true, binding: 'fixed',
			uid: tn ? tn.uid : (ts !== '' && tl === null ? ts : null), locator: tn ? tn.locator : tl, front: ff.front, frontUid: ff.frontUid};
	}
	function wan6Pending(v, snap, epoch) {
		var w = v.wan6 !== undefined && v.wan6 !== null ? v.wan6 : (snap.wan6 !== undefined ? snap.wan6 : null);
		var wobj = isObj(w) && (w.pending === true || w.ready === false);
		return w === false || v.wan6Ready === false || snap.wan6Ready === false || v.ipv6Pending === true || snap.ipv6Pending === true || wobj ||
			(isObj(w) && w.wanEpoch !== null && w.wanEpoch !== undefined && w.wanEpoch !== epoch.wanEpoch);
	}
	function nodeDns(g, loc, snap) {
		var nn = (loc !== null && loc !== undefined && g.byLoc[String(loc)]) || {}, servers = isObj(snap.servers) ? snap.servers : {}, nodeServers = isObj(snap.nodeServers) ? snap.nodeServers : {};
		var srv0 = firstVal(nn, ['server', 'host', 'serverHost']);
		var srvMap = alt(servers[String(nn.uid === undefined || nn.uid === null ? '' : nn.uid)], alt(servers[String(loc === undefined || loc === null ? 0 : loc)], null));
		var srvMap2 = alt(nodeServers[String(nn.uid === undefined || nn.uid === null ? '' : nn.uid)], alt(nodeServers[String(loc === undefined || loc === null ? 0 : loc)], null));
		var srvObj = isObj(srvMap) ? firstVal(srvMap, ['server', 'host']) : null;
		var srvRaw = altN(srv0, typeof srvMap === 'string' ? srvMap : null, typeof srvMap2 === 'string' ? srvMap2 : null, srvObj, '');
		var srv = String(srvRaw), lit4 = validIpv4Host(srv), lit6 = validIpv6(srv);
		var dnsRecords = isObj(snap.dnsRecords) ? snap.dnsRecords : {}, dr = own(dnsRecords, srv) ? dnsRecords[srv] : null, drObj = isObj(dr);
		var aNode = arrOf(firstVal(nn, ['a', 'ipv4', 'serverA', 'serverIpv4']));
		var aaaaNode = arrOf(firstVal(nn, ['aaaa', 'ipv6', 'serverAAAA', 'serverIpv6']));
		var aDr = drObj ? arrOf(firstVal(dr, ['a', 'ipv4', 'A'])) : null;
		var aaaaDr = drObj ? arrOf(firstVal(dr, ['aaaa', 'ipv6', 'AAAA'])) : null;
		var aMap = isObj(srvMap) ? arrOf(firstVal(srvMap, ['a', 'ipv4', 'A'])) : null;
		var aaaaMap = isObj(srvMap) ? arrOf(firstVal(srvMap, ['aaaa', 'ipv6', 'AAAA'])) : null;
		var aIn = altN(aNode, aDr, aMap, lit4 ? [srv] : null);
		var aaaaIn = altN(aaaaNode, aaaaDr, aaaaMap, lit6 ? [srv] : null);
		var hasExplicitRec = aNode !== null || aaaaNode !== null || typeof nn.nodeA === 'number' || typeof nn.nodeAAAA === 'number' || drObj || aMap !== null || aaaaMap !== null;
		var noServer = srv === '' && aIn === null && aaaaIn === null && (nn.nodeA === null || nn.nodeA === undefined) && (nn.nodeAAAA === null || nn.nodeAAAA === undefined);
		var na, na6;
		if (typeof nn.nodeA === 'number') na = nn.nodeA;
		else if (lit4) na = aNode !== null ? aNode.length : 1;
		else if (lit6) na = aNode !== null ? aNode.length : 0;
		else if (aIn !== null) na = aIn.length;
		else if (noServer || drObj || hasExplicitRec) na = 0;
		else na = 1;
		if (typeof nn.nodeAAAA === 'number') na6 = nn.nodeAAAA;
		else if (lit6) na6 = aaaaNode !== null ? aaaaNode.length : 1;
		else if (lit4) na6 = aaaaNode !== null ? aaaaNode.length : 0;
		else if (aaaaIn !== null) na6 = aaaaIn.length;
		else if (noServer || drObj || hasExplicitRec) na6 = 0;
		else na6 = 1;
		var cacheObj = isObj(snap.cache) ? snap.cache : {};
		var cacheAaaa = isObj(cacheObj.AAAA) ? cacheObj.AAAA : (isObj(cacheObj.aaaa) ? cacheObj.aaaa : {});
		var cVal = srv !== '' && own(cacheAaaa, srv) ? cacheAaaa[srv] : null;
		var hasCachedAAAA = srv !== '' && cVal !== null && cVal !== false && cVal !== '' && (!Array.isArray(cVal) || cVal.length > 0);
		return {server: srv, literal4: lit4, literal6: lit6, aCount: na, aaaaCount: na6,
			hasInfo: aIn !== null || (nn.nodeA !== null && nn.nodeA !== undefined) || drObj || aaaaIn !== null || (nn.nodeAAAA !== null && nn.nodeAAAA !== undefined),
			noServer: noServer, hasCachedAAAA: hasCachedAAAA};
	}

	function b64Text(s) {
		if (typeof s !== 'string' || s === '') return '';
		var clean = s.replace(/\s+/g, '');
		if (clean.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return '';
		var bytes = b64DecodeBytes(clean);
		return bytes === null ? '' : utf8FromBytes(bytes);
	}
	function b64Json(s) { var t = b64Text(s); if (!t) return null; try { return JSON.parse(t); } catch (e) { return null; } }
	function blankMat() { return {domains: [], fullDomains: [], keywords: [], ips: [], geoips: [], geosites: []}; }
	function matMerge(a, b) {
		var out = {};
		['domains', 'fullDomains', 'keywords', 'ips', 'geoips', 'geosites'].forEach(function(k) { out[k] = uniq((a[k] || []).concat(b[k] || [])); });
		return out;
	}
	function addMat(m, k, v) { var o = Object.assign({}, m); o[k] = uniq((m[k] || []).concat([v])); return o; }
	function domLines(arr) {
		return (arr || []).map(function(x) { var s = String(x); return s.indexOf(':') !== -1 || s.indexOf(',') !== -1 ? s : 'domain:' + s; }).join('\n');
	}
	function matText(text) {
		var out = blankMat();
		if (typeof text !== 'string') return out;
		var lines = text.split('\n');
		for (var i = 0; i < lines.length; i++) {
			var line = lines[i].replace(/\r/g, '').replace(/#.*$/, '').replace(/^[ \t]+|[ \t]+$/g, '').toLowerCase(), d, k, c, g, m;
			if (line === '') continue;
			if (line.indexOf('domain-suffix,') === 0) { d = normDom(line.slice(14).replace(/^[*.]+/, '')); if (d !== '') out = addMat(out, 'domains', d); }
			else if (line.indexOf('domain-keyword,') === 0) { k = line.slice(15).replace(/^[ \t]+|[ \t]+$/g, ''); if (/^[a-z0-9._-]+$/.test(k)) out = addMat(out, 'keywords', k); }
			else if (line.indexOf('domain,') === 0) { d = normDom(line.slice(7).replace(/^[*.]+/, '')); if (d !== '') out = addMat(out, 'fullDomains', d); }
			else if (line.indexOf('keyword:') === 0) { k = line.slice(8).replace(/^[ \t]+|[ \t]+$/g, ''); if (/^[a-z0-9._-]+$/.test(k)) out = addMat(out, 'keywords', k); }
			else if (line.indexOf('full:') === 0) { d = normDom(line.slice(5)); if (d !== '') out = addMat(out, 'fullDomains', d); }
			else if (line.indexOf('domain:') === 0) { d = normDom(line.slice(7).replace(/^[*.]+/, '')); if (d !== '') out = addMat(out, 'domains', d); }
			else if (line.indexOf('ip-cidr:') === 0) { c = line.slice(8).replace(/^[ \t]+|[ \t]+$/g, ''); if (validCidr(c)) out = addMat(out, 'ips', c); }
			else if (line.indexOf('geoip:') === 0) { g = line.slice(6).replace(/^[ \t]+|[ \t]+$/g, ''); if (/^[a-z0-9_-]+$/.test(g)) out = addMat(out, 'geoips', g); }
			else if (validCidr(line)) out = addMat(out, 'ips', line);
			else if (line.indexOf('.') !== -1) { d = normDom(line); if (d !== '') out = addMat(out, 'domains', d); }
		}
		return out;
	}
	function linesText(x) { return Array.isArray(x) ? x.map(String).join('\n') : (typeof x === 'string' ? x : ''); }
	function expandMatAssets(mat, siteAssets, ipAssets) {
		var out = mat;
		(mat.geoips || []).forEach(function(g) { if (ipAssets[g] !== undefined && ipAssets[g] !== null) out = matMerge(out, matText(linesText(ipAssets[g]))); });
		(mat.geosites || []).forEach(function(g) { if (siteAssets[g] !== undefined && siteAssets[g] !== null) out = matMerge(out, matText(linesText(siteAssets[g]))); });
		return out;
	}
	function pickById(raw, id) {
		if (Array.isArray(raw)) return raw.filter(function(x) { return isObj(x) && String(x.id || '') === id; })[0] || null;
		if (isObj(raw)) return raw[id] || null;
		return null;
	}
	function presetMat(pid, v, snap) {
		var kv = isObj(v.kv) ? v.kv : {}, kvCust = b64Json(kv.ss_basic_shunt_custom_presets || '');
		var cpRaw = altN(v.customPresets, snap.customPresets, kvCust), bpRaw = altN(v.presets, snap.presets);
		var cent = pickById(cpRaw, pid), bent = pickById(bpRaw, pid);
		var siteA0 = altN(v.siteAssets, snap.siteAssets, v.geositeAssets, snap.geositeAssets), ipA0 = altN(v.ipAssets, snap.ipAssets, v.geoipAssets, snap.geoipAssets);
		var siteAssets = isObj(siteA0) ? siteA0 : {}, ipAssets = isObj(ipA0) ? ipA0 : {}, m0 = blankMat(), m1;
		if (isObj(cent)) {
			m1 = matMerge(matText(b64Text(cent.domain_b64 || '')), matText(b64Text(cent.ip_b64 || '')));
			if (Array.isArray(cent.domains)) m1 = matMerge(m1, matText(domLines(cent.domains)));
			if (Array.isArray(cent.ips)) m1 = matMerge(m1, matText(linesText(cent.ips)));
		} else m1 = m0;
		if (isObj(bent)) {
			var bd = (typeof bent.domain_b64 === 'string' || Array.isArray(bent.domains))
				? matText(b64Text(bent.domain_b64 || '') + '\n' + domLines(bent.domains || []) + '\n' + linesText(bent.text || '')) : blankMat();
			var bi = (Array.isArray(bent.ips) || typeof bent.ip_b64 === 'string')
				? matText(b64Text(bent.ip_b64 || '') + '\n' + linesText(bent.ips || [])) : blankMat();
			var sm = blankMat();
			(Array.isArray(bent.site) ? bent.site : []).forEach(function(s) {
				if (typeof s !== 'string') return;
				if (s.indexOf('.') !== -1 || s.indexOf(':') !== -1 || s.indexOf(',') !== -1) sm = matMerge(sm, matText(s));
				else if (siteAssets[s] !== undefined && siteAssets[s] !== null) sm = matMerge(sm, matText(linesText(siteAssets[s])));
				else sm = addMat(sm, 'geosites', s);
			});
			var pm2 = blankMat();
			(Array.isArray(bent.ip) ? bent.ip : []).forEach(function(p) {
				if (typeof p !== 'string') return;
				if (p.indexOf(':') !== -1 || p.indexOf('/') !== -1) pm2 = matMerge(pm2, matText(p));
				else if (ipAssets[p] !== undefined && ipAssets[p] !== null) pm2 = matMerge(pm2, matText(linesText(ipAssets[p])));
				else pm2 = addMat(pm2, 'geoips', p);
			});
			return expandMatAssets([m1, bd, bi, sm, pm2].reduce(function(a, b) { return matMerge(a, b); }, blankMat()), siteAssets, ipAssets);
		}
		return m1;
	}
	function ruleMatch(r, v, snap) {
		var rid = String(r.id), msets = altN(v.matchSets, snap.matchSets, v.ruleMaterials, snap.ruleMaterials, {}), ms = isObj(msets) && isObj(msets[rid]) ? msets[rid] : {};
		var rm = isObj(r.match) ? r.match : {};
		var d0 = arrOf(altN(firstVal(r, ['domains', 'domain']), rm.domains, ms.domains)) || [];
		var k0 = arrOf(altN(firstVal(r, ['keywords', 'keyword']), rm.keywords, ms.keywords)) || [];
		var i0 = arrOf(altN(firstVal(r, ['ips', 'ip', 'cidr']), rm.ips, ms.ips)) || [];
		var doms = [];
		d0.forEach(function(x) { var d = normDom(x); if (d !== '' && doms.indexOf(d) === -1) doms.push(d); });
		var kws = [];
		k0.forEach(function(x) { var kw = String(x).replace(/^[ \t]+|[ \t]+$/g, '').toLowerCase(); if (/^[a-z0-9._-]+$/.test(kw) && kws.indexOf(kw) === -1) kws.push(kw); });
		var ips = [];
		i0.forEach(function(x) { if (validCidr(x) && ips.indexOf(x) === -1) ips.push(x); });
		var pr0 = altN(firstVal(r, ['ports', 'port']), rm.ports, ms.ports, 'all'), ports;
		if (typeof pr0 === 'number') ports = String(pr0);
		else if (Array.isArray(pr0)) ports = pr0.map(String);
		else ports = pr0;
		var text = b64Text(r.custom_b64 || '') + '\n' + b64Text(r.domain_b64 || '') + '\n' + b64Text(r.ip_b64 || '') + '\n' +
			(ms.text || ms.customText || '') + '\n' + b64Text(ms.custom_b64 || '') + '\n' + b64Text(ms.domain_b64 || '') + '\n' + b64Text(ms.ip_b64 || '');
		var mBase = matMerge({domains: doms, fullDomains: [], keywords: kws, ips: ips, geoips: [], geosites: []}, matText(text));
		var pm = typeof r.preset === 'string' && r.preset.length > 0 ? presetMat(r.preset, v, snap) : blankMat();
		var sa0 = altN(v.siteAssets, snap.siteAssets, v.geositeAssets, snap.geositeAssets), ia0 = altN(v.ipAssets, snap.ipAssets, v.geoipAssets, snap.geoipAssets);
		var m = expandMatAssets(matMerge(mBase, pm), isObj(sa0) ? sa0 : {}, isObj(ia0) ? ia0 : {});
		var domCount = m.domains.length + m.fullDomains.length, ipCount = m.ips.length + m.geoips.length;
		return {kind: domCount > 0 && m.ips.length > 0 ? 'mixed' : (domCount + m.keywords.length > 0 ? 'domain' : (ipCount > 0 ? 'ip' : 'empty')),
			domains: m.domains, fullDomains: m.fullDomains, keywords: m.keywords, ips: m.ips, geoips: m.geoips, geosites: m.geosites, ports: ports};
	}
	function matchNonEmpty(m) {
		return (m.domains || []).length > 0 || (m.fullDomains || []).length > 0 || (m.keywords || []).length > 0 ||
			(m.ips || []).length > 0 || (m.geoips || []).length > 0 || (m.geosites || []).length > 0;
	}
	function hasMatchFam(m, fam) {
		if ((m.domains || []).length > 0 || (m.fullDomains || []).length > 0 || (m.keywords || []).length > 0 ||
			(m.geoips || []).length > 0 || (m.geosites || []).length > 0) return true;
		return (m.ips || []).some(function(c) {
			var h = String(c).split('/')[0];
			return fam === '4' ? validIpv4Host(h) : validIpv6(h);
		});
	}

	function global6Info(v, snap, kv, g) {
		var g6x = altN(v.global6, snap.global6), g6o = typeof g6x === 'string' ? {mode: g6x} : (isObj(g6x) ? g6x : null);
		var g6ref = g.refs.filter(function(r) { return r.role === 'ipv6' && (r.owner || 'sys') === 'sys'; })[0] || g.refs.filter(function(r) { return r.role === 'ipv6'; })[0] || null;
		var m0 = g6o !== null ? altN(g6o.mode, g6o.outbound, g6o.policy, g6o.binding, 'follow')
			: (g6ref !== null ? (g6ref.binding === 'fixed' ? 'node' : alt(g6ref.binding, 'follow')) : alt(kv.ss_basic_proxy_ipv6_outbound, 'follow'));
		var mode = m0 === 'proxy' || m0 === 'fixed' ? 'node' : (['node', 'follow', 'reject', 'direct'].indexOf(m0) !== -1 ? m0 : 'follow');
		var gid = alt(g6o ? g6o.id : null, 'global6');
		if (mode !== 'node') return {mode: mode, action: mode, path: [], code: null, landingUid: null, landingLocator: null, id: gid, targetIdentity: null, needInbound: mode !== 'follow' || (g6o && g6o.needInbound === true) || false};
		var ci;
		if (g6o && Array.isArray(g6o.path) && g6o.path.length > 0 && alt(g6o.targetUid, alt(g6o.locator, alt(g6o.target, null))) === null) {
			var pUid = g6o.path[g6o.path.length - 1];
			var pNode = g.byUid[pUid] || null;
			if (pNode && l3V6BlockedAt(g, pNode.locator)) {
				ci = {path: g6o.path, code: 'L3_NO_V6_LOCAL_ADDR', ok: false, landingUid: null, landingLocator: null};
			} else {
				ci = {path: g6o.path, code: null, ok: true, landingUid: pUid, landingLocator: pNode ? pNode.locator : null};
			}
		} else if (g6o && altN(g6o.targetUid, g6o.uid, g6o.locator, g6o.target, g6o.nodeId) !== null) {
			var tv = altN(g6o.targetUid, g6o.uid, g6o.locator, g6o.target, g6o.nodeId);
			ci = chainInfo(g, extendObj(fixedRefFor(tv, alt(g6o.front, null), g.nodes), {role: 'ipv6', family: '6'}), true, '6');
		} else if (g6ref !== null) ci = chainInfo(g, g6ref, true, '6');
		else {
			var gn = alt(kv.ss_basic_proxy_ipv6_node, '');
			ci = gn !== '' ? chainInfo(g, extendObj(fixedRefFor(gn, alt(kv.ss_basic_proxy_ipv6_dialer, null), g.nodes), {role: 'ipv6', family: '6'}), true, '6')
				: {path: [], code: 'REFERENCE_DANGLING', ok: false, landingUid: null, landingLocator: null};
		}
		var ln = ci.landingLocator !== null && ci.landingLocator !== undefined ? (g.byLoc[String(ci.landingLocator)] || null) : null;
		return {mode: 'node', action: ci.ok ? 'proxy' : 'reject', path: ci.path, code: ci.code, blocked: !ci.ok,
			landingUid: ci.landingUid, landingLocator: ci.landingLocator, id: gid,
			targetIdentity: ln && ln.identity !== null && ln.identity !== undefined ? ln.identity : ci.landingUid, needInbound: true};
	}
	function defInfoOf(v, g, sysInfo, fam) {
		var effFam = fam === '6' ? '6' : '4';
		var fbx = altN(v.fallback, v.defaultFallback), fo = typeof fbx === 'string' ? {binding: fbx} : (isObj(fbx) ? fbx : null);
		var dr = g.defRef || null, b = alt(fo ? alt(fo.binding, fo.action) : null, alt(dr ? dr.binding : null, 'follow'));
		if (b === 'direct') return {action: 'direct', path: [], blocked: false, code: null, source: 'fallback', landingUid: null, landingLocator: null};
		if (b === 'reject') return {action: 'reject', path: [], blocked: false, code: null, source: 'fallback', landingUid: null, landingLocator: null};
		if (b === 'fixed' || (fo && altN(fo.targetUid, fo.target) !== null)) {
			var ci;
			if (fo && altN(fo.targetUid, fo.target) !== null && (fo.binding || 'fixed') === 'fixed') {
				var fbRef = extendObj(fixedRefFor(altN(fo.targetUid, fo.target), altN(fo.front, v.kv.ss_basic_shunt_default_dialer_node || null), g.nodes), {role: 'fallback'});
				ci = chainInfo(g, fbRef, true, effFam);
			} else ci = chainInfo(g, dr, true, effFam);
			return {action: ci.ok ? 'proxy' : 'reject', path: ci.path, blocked: !ci.ok, code: ci.code, source: 'fallback',
				landingUid: ci.ok ? ci.landingUid : null, landingLocator: ci.ok ? ci.landingLocator : null};
		}
		if (dr !== null && (dr.front === 'fixed' || dr.front === 'none' || (v.kvFlags && v.kvFlags.defFrontLoc !== null && v.kvFlags.defFrontLoc !== undefined && dr.front === 'inherit'))) {
			var ci2 = chainInfo(g, dr, true, effFam);
			return {action: ci2.ok ? 'proxy' : 'reject', path: ci2.path, blocked: !ci2.ok, code: ci2.code, source: 'fallback_follow',
				landingUid: ci2.ok ? ci2.landingUid : null, landingLocator: ci2.ok ? ci2.landingLocator : null};
		}
		var sysV6Blk = effFam === '6' && sysInfo.path.length > 0 && sysInfo.code === null && l3V6BlockedAt(g, sysInfo.landingLocator);
		if (sysV6Blk) {
			return {action: 'reject', path: sysInfo.path, blocked: true, code: 'L3_NO_V6_LOCAL_ADDR', source: 'fallback_follow', landingUid: null, landingLocator: null};
		}
		if (sysInfo.path.length > 0 && sysInfo.code === null) {
			return {action: 'proxy', path: sysInfo.path, blocked: false, code: null, source: 'fallback_follow', landingUid: sysInfo.landingUid, landingLocator: sysInfo.landingLocator};
		}
		return {action: 'reject', path: [], blocked: true, code: sysInfo.code || 'REFERENCE_DANGLING', source: 'fallback_follow', landingUid: null, landingLocator: null};
	}

	function bizRowBase(o) {
		return {
			position: 0, sourcePosition: o.sourcePosition, id: o.id, origId: o.origId, kind: o.kind || 'business', special: null, family: o.family,
			match: o.match, matchDigest: digest(o.match),
			entry: {inboundTags: o.inboundTags !== undefined ? o.inboundTags : null, protocols: ['tcp', 'udp'], ports: o.match.ports !== undefined ? o.match.ports : 'all'},
			action: o.action, path: o.path || [], landingUid: o.landingUid !== undefined ? o.landingUid : null,
			landingLocator: o.landingLocator !== undefined ? o.landingLocator : null, inheritSource: o.inheritSource || null,
			source: o.source, binding: o.binding, refFamily: o.family,
			configInstalled: o.configInstalled === true, installed: o.installed === true, blocked: o.blocked === true,
			stopReason: o.stopReason || null, filterAaaa: o.filterAaaa === true, configTargetIdentity: o.configTargetIdentity !== undefined ? o.configTargetIdentity : null,
		};
	}
	function bizRowFull(o) {
		return Object.assign(bizRowBase(o), {quotaEligible: o.quotaEligible === true, v6Mode: o.v6Mode || null, configTargetUid: o.configTargetUid || null});
	}
	function spRow(o) {
		return {
			position: 0, sourcePosition: null, id: o.id, origId: o.origId || o.id, kind: 'special', special: o.special, family: o.family,
			match: {kind: 'special', service: o.special, domains: [], ips: [], ports: o.ports || 'all', probeOnly: o.probeOnly === true},
			matchDigest: digest({s: o.special, f: o.family}),
			entry: {inboundTags: o.inboundTags || null, protocols: o.protocols || ['tcp', 'udp'], ports: o.ports || 'all'},
			action: o.action, path: o.path || [], landingUid: o.landingUid !== undefined ? o.landingUid : null,
			landingLocator: o.landingLocator !== undefined ? o.landingLocator : null, inheritSource: null, source: 'special',
			binding: o.binding || 'special', refFamily: o.family,
			configInstalled: o.installed === true, installed: o.installed === true, blocked: o.blocked === true,
			stopReason: o.stopReason || null, filterAaaa: false, configTargetIdentity: null,
		};
	}
	function protocolsOf(v, def) {
		var p = v === null || v === undefined ? def : v, out;
		if (Array.isArray(p)) out = p.map(function(x) { return String(x).toLowerCase(); }).filter(function(x) { return x === 'tcp' || x === 'udp'; });
		else if (typeof p === 'string') out = p.toLowerCase().split(',').map(function(s) { return s.trim(); }).filter(function(x) { return x === 'tcp' || x === 'udp'; });
		else out = def;
		return uniq(out);
	}
	function buildV4Row(g, v, snap, r, i, ref4, sysInfo) {
		ref4 = ref4 || {binding: 'inherit', active: true, uid: null, locator: null};
		var rid = String(r.id), b = ref4.binding || 'inherit';
		var en = (r.enabled === null || r.enabled === undefined || String(r.enabled) !== '0') && ref4.active !== false;
		var m = ruleMatch(r, v, snap), hasMatch = matchNonEmpty(m);
		var ci = b === 'fixed' ? chainInfo(g, ref4, true, '4') : {path: [], seq: [], code: null, ok: false, landingUid: null, landingLocator: null}, t;
		if (b === 'fixed') {
			t = ci.ok ? {action: 'proxy', path: ci.path, landingUid: ci.landingUid, landingLocator: ci.landingLocator, blocked: false, err: null}
				: {action: 'reject', path: ci.path, landingUid: null, landingLocator: null, blocked: true, err: ci.code || 'REFERENCE_DANGLING'};
		} else if (b === 'direct') t = {action: 'direct', path: [], landingUid: null, landingLocator: null, blocked: false, err: null};
		else if (b === 'reject') t = {action: 'reject', path: [], landingUid: null, landingLocator: null, blocked: false, err: null};
		else {
			t = sysInfo.path.length > 0 && sysInfo.code === null
				? {action: 'proxy', path: sysInfo.path, landingUid: sysInfo.landingUid, landingLocator: sysInfo.landingLocator, blocked: false, err: null}
				: {action: 'reject', path: [], landingUid: null, landingLocator: null, blocked: true, err: sysInfo.code || 'REFERENCE_DANGLING'};
		}
		var blk = t.blocked === true, ln = t.landingLocator !== null && t.landingLocator !== undefined ? (g.byLoc[String(t.landingLocator)] || null) : null;
		var cfgId = b === 'fixed' ? (ln && ln.identity !== null && ln.identity !== undefined ? ln.identity : (altN(ref4.uid, t.landingUid, String(ref4.locator || 0)))) : null;
		return bizRowFull({
			sourcePosition: i, id: rid, origId: rid, family: '4', match: m, action: t.action, path: t.path,
			landingUid: t.landingUid, landingLocator: t.landingLocator,
			inheritSource: b === 'follow' || b === 'inherit' || b === 'legacy' ? 'system' : null,
			source: b === 'fixed' || b === 'direct' || b === 'reject' ? 'explicit4' : 'follow4', binding: b,
			configInstalled: en && hasMatch, installed: en && hasMatch, blocked: blk,
			stopReason: !en ? 'DISABLED' : (!hasMatch ? 'EMPTY_MATCH_SET' : (blk ? t.err : null)),
			filterAaaa: false, configTargetIdentity: cfgId, configTargetUid: b === 'fixed' ? altN(t.landingUid, ref4.uid, null) : null, quotaEligible: en && b === 'fixed', v6Mode: null,
		});
	}
	function buildV6Row(g, v, snap, r, i, ref6, b4, g6, sysInfo, entry6Eff, wanP, policy6) {
		ref6 = ref6 || {binding: 'inherit', active: true, uid: null, locator: null};
		var rid = String(r.id), b = ref6.binding || 'inherit';
		var en = (r.enabled === null || r.enabled === undefined || String(r.enabled) !== '0') && ref6.active !== false;
		var m = ruleMatch(r, v, snap), hasMatch = matchNonEmpty(m);
		var skipByOverride = g6.mode !== 'follow' && policy6 === 'override';
		var ci = b === 'fixed' ? chainInfo(g, ref6, true, '6') : {path: [], seq: [], code: null, ok: false, landingUid: null, landingLocator: null}, t;
		if (b === 'fixed') {
			t = ci.ok ? {action: 'proxy', path: ci.path, landingUid: ci.landingUid, landingLocator: ci.landingLocator, blocked: false, err: null, skipped: false, src: 'explicit6', inh: null, fAaaa: false}
				: {action: 'reject', path: ci.path, landingUid: null, landingLocator: null, blocked: true, err: ci.code || 'REFERENCE_DANGLING', skipped: false, src: 'explicit6', inh: null, fAaaa: false};
		} else if (b === 'reject') t = {action: 'reject', path: [], landingUid: null, landingLocator: null, blocked: false, err: null, skipped: false, src: 'explicit6', inh: null, fAaaa: true};
		else if (b === 'direct') t = {action: 'direct', path: [], landingUid: null, landingLocator: null, blocked: false, err: null, skipped: false, src: 'explicit6', inh: null, fAaaa: false};
		else if (b === 'follow') {
			var sysL3Blk = sysInfo.path.length > 0 && sysInfo.code === null && l3V6BlockedAt(g, sysInfo.landingLocator);
			t = sysInfo.path.length > 0 && sysInfo.code === null && !sysL3Blk
				? {action: 'proxy', path: sysInfo.path, landingUid: sysInfo.landingUid, landingLocator: sysInfo.landingLocator, blocked: false, err: null, skipped: false, src: 'follow6', inh: 'system', fAaaa: false}
				: {action: 'reject', path: sysL3Blk ? sysInfo.path : [], landingUid: null, landingLocator: null, blocked: true, err: sysL3Blk ? 'L3_NO_V6_LOCAL_ADDR' : (sysInfo.code || 'REFERENCE_DANGLING'), skipped: false, src: 'follow6', inh: 'system', fAaaa: false};
		} else {
			if ((b4.action === 'direct' || b4.action === 'reject') && !b4.blocked) {
				t = {action: b4.action, path: [], landingUid: null, landingLocator: null, blocked: false, err: null, skipped: false, src: 'inherit4', inh: 'v4:' + rid, fAaaa: false};
			} else if (b4.blocked) {
				t = {action: 'reject', path: b4.path || [], landingUid: null, landingLocator: null, blocked: true, err: b4.stopReason || 'REFERENCE_DANGLING', skipped: false, src: 'inherit4', inh: 'v4:' + rid, fAaaa: false};
			} else if (skipByOverride) {
				t = {action: 'proxy', path: b4.path || [], landingUid: b4.landingUid, landingLocator: b4.landingLocator, blocked: false, err: null, skipped: true, src: 'inherit4', inh: 'v4:' + rid, fAaaa: false};
			} else {
				var inhL3Blk = l3V6BlockedAt(g, b4.landingLocator);
				t = inhL3Blk
					? {action: 'reject', path: b4.path || [], landingUid: null, landingLocator: null, blocked: true, err: 'L3_NO_V6_LOCAL_ADDR', skipped: false, src: 'inherit4', inh: 'v4:' + rid, fAaaa: false}
					: {action: 'proxy', path: b4.path || [], landingUid: b4.landingUid, landingLocator: b4.landingLocator, blocked: false, err: null, skipped: false, src: 'inherit4', inh: 'v4:' + rid, fAaaa: false};
			}
		}
		var cfgInst = en && hasMatch && !t.skipped, inst = entry6Eff && !wanP && cfgInst;
		var lnode = t.landingLocator !== null && t.landingLocator !== undefined ? (g.byLoc[String(t.landingLocator)] || null) : null;
		var cfgId = b === 'fixed' ? (lnode && lnode.identity !== null && lnode.identity !== undefined ? lnode.identity : altN(ref6.uid, t.landingUid, String(ref6.locator || 0))) : null;
		return bizRowFull({
			sourcePosition: i, id: rid, origId: rid, family: '6', match: m, action: t.action, path: t.path,
			landingUid: t.landingUid, landingLocator: t.landingLocator, inheritSource: t.inh, source: t.src, binding: b,
			configInstalled: cfgInst, installed: inst, blocked: t.blocked === true,
			stopReason: !entry6Eff ? 'ENTRY6_DISABLED' : (wanP ? 'WAN6_PENDING' : (!en ? 'DISABLED' : (!hasMatch ? 'EMPTY_MATCH_SET' : (t.skipped ? 'IPV6_OVERRIDE_SKIP' : (t.blocked ? t.err : null))))),
			filterAaaa: t.fAaaa === true && en, configTargetIdentity: cfgId, configTargetUid: b === 'fixed' ? altN(t.landingUid, ref6.uid, null) : null, quotaEligible: en && b === 'fixed', v6Mode: b,
		});
	}
	function targetOrSys(g, spObj, defaultInfo, fam) {
		if (altN(spObj.targetUid, spObj.target) !== null) {
			var ci = chainInfo(g, fixedRefFor(altN(spObj.targetUid, spObj.target), alt(spObj.front, null), g.nodes), true, fam);
			var act = spObj.action !== null && spObj.action !== undefined ? spObj.action : (ci.ok ? 'proxy' : 'reject');
			return {action: act, path: ci.ok ? ci.path : [], landingUid: ci.landingUid, landingLocator: ci.landingLocator, ok: ci.ok, code: ci.code, explicitFixed: true};
		}
		var a = altN(spObj.action, alt(defaultInfo.action, 'proxy'));
		if (defaultInfo.blocked === true && (spObj.action === null || spObj.action === undefined || a === 'proxy' || a === 'node' || a === 'fixed')) {
			return {action: 'proxy', path: [], landingUid: null, landingLocator: null, ok: false, code: defaultInfo.code || 'REFERENCE_DANGLING', explicitFixed: false};
		}
		if (fam === '6' && (a === 'proxy' || a === 'node' || a === 'fixed') && l3V6BlockedAt(g, defaultInfo.landingLocator)) {
			return {action: 'proxy', path: [], landingUid: null, landingLocator: null, ok: false, code: 'L3_NO_V6_LOCAL_ADDR', explicitFixed: false};
		}
		return {action: a, path: a === 'proxy' ? (defaultInfo.path || []) : [],
			landingUid: a === 'proxy' ? defaultInfo.landingUid : null, landingLocator: a === 'proxy' ? defaultInfo.landingLocator : null,
			ok: true, code: null, explicitFixed: false};
	}

	function simpleSpecial(fam0, kind, spRaw, C, defInfo) {
		var fam = String(fam0), empty = {rows: [], blockers: [], issues: []};
		if (spRaw === null || spRaw === undefined) return empty;
		var sp = typeof spRaw === 'boolean' ? {enabled: spRaw} : (isObj(spRaw) ? spRaw : {});
		var sw = sp.enabled !== false && sp.switch !== false;
		if (!sw) return empty;
		var skind = kind === 'socks' ? 'socks' : (kind === 'api' ? 'api' : (kind === 'dnsRelay' ? 'dnsRelay' : (kind === 'statusProbe6' ? 'statusProbe6' : 'statusProbe')));
		var sid = alt(sp.id, skind);
		var itRaw = alt(sp.inboundTags, sp.inbounds), itags;
		if (Array.isArray(itRaw)) itags = itRaw;
		else if (kind === 'dnsRelay' && Array.isArray(sp.listenPorts)) itags = sp.listenPorts.map(function(x) { return 'dns_udp_' + String(x); });
		else if (kind === 'socks') itags = ['socks-in'];
		else if (kind === 'api') itags = ['api-in'];
		else if (kind === 'dnsRelay') itags = ['dns_udp_53'];
		else if (kind === 'statusProbe6') itags = ['tproxy-in-v6'];
		else itags = ['tproxy-in'];
		var protos = kind === 'dnsRelay' ? ['udp'] : protocolsOf(altN(sp.protocols, sp.network, sp.proto), kind === 'socks' ? ['tcp', 'udp'] : ['tcp']);
		var pp = altN(sp.ports, sp.port), ports = pp === null ? 'all' : (typeof pp === 'number' ? String(pp) : pp);
		var pOnly = sp.probeOnly !== null && sp.probeOnly !== undefined ? sp.probeOnly : (kind === 'statusProbe' || kind === 'statusProbe6');
		var t = targetOrSys(C.g, sp, defInfo, fam), act0 = t.action === 'node' || t.action === 'fixed' ? 'proxy' : t.action;
		var blk = act0 === 'proxy' && !t.ok, famBlocked = fam === '6' && (!C.entry6Eff || C.wanP);
		var row = spRow({
			id: sid, special: skind, family: fam, inboundTags: itags, protocols: protos, ports: ports, probeOnly: pOnly === true,
			action: blk ? 'reject' : act0, path: act0 === 'proxy' && !blk ? (t.path || []) : [],
			landingUid: act0 === 'proxy' && !blk ? t.landingUid : null, landingLocator: act0 === 'proxy' && !blk ? t.landingLocator : null,
			installed: !famBlocked, blocked: blk,
			stopReason: famBlocked ? (!C.entry6Eff ? 'ENTRY6_DISABLED' : 'WAN6_PENDING') : (blk ? (t.code || 'REFERENCE_DANGLING') : null),
			binding: alt(sp.binding, 'special'),
		});
		var spIssues = (blk && !famBlocked && t.code === 'L3_NO_V6_LOCAL_ADDR') ? [blockIssue('L3_NO_V6_LOCAL_ADDR', 'special.' + safeTok(sid))] : [];
		return {rows: [row], blockers: [], issues: spIssues};
	}
	function webrtcSpecial(fam0, C) {
		var fam = String(fam0), empty = {rows: [], blockers: [], issues: []};
		var wk = fam === '4' ? 'webrtc' : 'webrtc6';
		var spW0 = own(C.spc, wk) ? C.spc[wk] : null;
		var spW = typeof spW0 === 'boolean' ? {enabled: spW0} : (isObj(spW0) ? spW0 : null);
		var wref = C.g.refs.filter(function(r) { return r.role === 'webrtc' && (r.family === fam || r.family === 'both'); })[0] || null;
		var wActKv = (C.kv.ss_basic_block_webrtc_action || '') !== '' ? C.kv.ss_basic_block_webrtc_action : ((C.v.webrtcAction || '') !== '' ? C.v.webrtcAction : 'proxy');
		var wAct = spW && spW.action !== undefined && spW.action !== null && String(spW.action) !== '' ? String(spW.action) : wActKv;
		var sw;
		if (wref !== null && wref.active !== true) sw = false;
		else if (wAct !== 'proxy') sw = false;
		else if (spW !== null) sw = spW.enabled !== false && spW.switch !== false;
		else if (fam === '4') sw = C.kv.ss_basic_block_webrtc === '1' || C.v.blockWebrtc === true || C.v.webrtcEnabled === true;
		else sw = (C.kv.ss_basic_block_webrtc === '1' || C.v.blockWebrtc === true || C.v.webrtcEnabled === true) && (C.kv.ss_basic_block_webrtc_ipv6 || '') !== '0' && C.v.blockWebrtcIpv6 !== false && C.g6.mode === 'follow';
		if (!sw) return empty;
		var ports = alt(spW ? spW.ports : null, (C.kv.ss_basic_block_webrtc_ports || '') === 'all' ? 'all' : '3478-3481,5349,19302-19309');
		var itags = alt(spW ? spW.inboundTags : null, fam === '4' ? ['tproxy-in'] : ['tproxy-in-v6']);
		var wpath = fam === '4' ? 'refs.rtc.webrtc.4' : 'refs.rtc.webrtc.6', t;
		var spTarget = spW ? altN(spW.targetUid, spW.target) : null;
		if (spTarget !== null && spTarget !== 'follow') t = extendObj(chainInfo(C.g, fixedRefFor(spTarget, alt(spW.front, null), C.g.nodes), true, fam), {isFixed: true, kind: 'target'});
		else if (wref !== null && wref.binding === 'fixed') t = extendObj(chainInfo(C.g, wref, true, fam), {isFixed: true, kind: 'target'});
		else if (wref !== null && (wref.binding === 'direct' || wref.binding === 'reject')) t = {action: wref.binding, path: [], ok: true, isFixed: false, landingUid: null, landingLocator: null, code: null, kind: 'action'};
		else if (wref === null && /^[1-9][0-9]{0,8}$/.test(C.kv.ss_basic_block_webrtc_node || '')) t = extendObj(chainInfo(C.g, fixedRefFor(C.kv.ss_basic_block_webrtc_node, null, C.g.nodes), true, fam), {isFixed: true, kind: 'target'});
		else {
			var spath = C.sysInfo.path || [];
			var wSysL3Blk = fam === '6' && spath.length > 0 && C.sysInfo.code === null && l3V6BlockedAt(C.g, C.sysInfo.landingLocator);
			if (wSysL3Blk) {
				t = {action: 'reject', path: spath, ok: false, isFixed: false, landingUid: null, landingLocator: null, code: 'L3_NO_V6_LOCAL_ADDR', kind: 'sys_l3_v6_block'};
			} else {
				t = {action: 'proxy', path: spath, ok: spath.length > 0, isFixed: false, landingUid: C.sysInfo.landingUid, landingLocator: C.sysInfo.landingLocator, code: C.sysInfo.code, kind: 'sys'};
			}
		}
		if (t.isFixed && !t.ok) {
			return {rows: [], blockers: [makeIssue('WEBRTC_TARGET_INVALID', wpath, 'repair', '#89', t.code || 'REFERENCE_DANGLING')],
				issues: [blockIssue(t.code || 'REFERENCE_DANGLING', wpath)]};
		}
		var wL3Blk = t.kind === 'sys_l3_v6_block';
		var isRej = t.kind === 'action' && t.action === 'reject', act = (wL3Blk || isRej) ? 'reject' : (t.kind === 'action' && t.action === 'direct' ? 'direct' : 'proxy');
		var famBlk = fam === '6' && (!C.entry6Eff || C.wanP);
		var row = spRow({
			id: alt(spW ? spW.id : null, fam === '4' ? 'rtc' : 'rtc6'), special: fam === '4' ? 'webrtc' : 'webrtc6', family: fam,
			inboundTags: itags, protocols: ['udp'], ports: ports, probeOnly: false,
			action: act, path: (act === 'proxy' || wL3Blk) ? (t.path || []) : [], landingUid: act === 'proxy' ? t.landingUid : null,
			landingLocator: act === 'proxy' ? t.landingLocator : null, installed: !famBlk, blocked: wL3Blk,
			stopReason: famBlk ? (!C.entry6Eff ? 'ENTRY6_DISABLED' : 'WAN6_PENDING') : (wL3Blk ? 'L3_NO_V6_LOCAL_ADDR' : null),
			binding: t.isFixed ? 'fixed' : (wL3Blk ? 'sys' : (t.kind || 'follow')),
		});
		return {rows: [row], blockers: [], issues: (wL3Blk && !famBlk) ? [blockIssue('L3_NO_V6_LOCAL_ADDR', wpath)] : []};
	}
	function specialsBundle(fam0, C) {
		var fam = String(fam0);
		var socksRaw = own(C.spc, 'socks') ? C.spc.socks : null;
		var apiRaw = own(C.spc, 'api') ? C.spc.api : null;
		var dnsRaw = own(C.spc, 'dnsRelay') ? C.spc.dnsRelay : (own(C.spc, 'dns_relay') ? C.spc.dns_relay : null);
		var s1 = simpleSpecial(fam, 'socks', socksRaw, C, C.sysInfo);
		var s2 = simpleSpecial(fam, 'api', apiRaw, C, {action: 'direct', path: [], landingUid: null, landingLocator: null});
		var s3 = simpleSpecial(fam, 'dnsRelay', dnsRaw, C, C.sysInfo);
		function plusIssues(lists, k) { var out = []; lists.forEach(function(x) { out = out.concat(x[k] || []); }); return out; }
		var pre, post, parts;
		if (fam === '4') {
			var p4raw = own(C.spc, 'statusProbe') ? C.spc.statusProbe : (own(C.spc, 'status_probe') ? C.spc.status_probe : null);
			var p1 = simpleSpecial('4', 'statusProbe', p4raw, C, C.sysInfo), w1 = webrtcSpecial('4', C);
			parts = [s1, s2, s3, p1, w1];
			pre = s1.rows.concat(s2.rows, s3.rows, p1.rows, w1.rows); post = [];
		} else {
			var p6raw = own(C.spc, 'statusProbe6') ? C.spc.statusProbe6 : (own(C.spc, 'status_probe6') ? C.spc.status_probe6 : (C.kv.ss_basic_proxy_ipv6 === '1' && C.g6.mode === 'node' ? {enabled: true} : null));
			var p6 = simpleSpecial('6', 'statusProbe6', p6raw, C, {action: 'proxy', path: C.g6.path || [], landingUid: C.g6.landingUid, landingLocator: C.g6.landingLocator, blocked: C.g6.blocked === true, code: C.g6.code || null});
			var w6 = webrtcSpecial('6', C);
			parts = [s1, s2, s3, p6, w6];
			pre = s1.rows.concat(s2.rows, s3.rows); post = p6.rows.concat(w6.rows);
		}
		return {pre: pre, post: post, blockers: plusIssues(parts, 'blockers'), issues: plusIssues(parts, 'issues')};
	}
	function g6Row(g6, inst, stopR) {
		return {
			position: 0, sourcePosition: null, id: g6.id || 'global6', origId: g6.id || 'global6', kind: 'global6', special: null, family: '6',
			match: {kind: 'any', domains: [], ips: [], ports: 'all'}, matchDigest: digest({kind: 'global6'}),
			entry: {inboundTags: ['tproxy-in-v6'], protocols: ['tcp', 'udp'], ports: 'all'},
			action: g6.action, path: g6.action === 'proxy' ? (g6.path || []) : [], landingUid: g6.action === 'proxy' ? g6.landingUid : null,
			landingLocator: g6.action === 'proxy' ? g6.landingLocator : null, inheritSource: null, source: 'global6', binding: g6.mode, refFamily: '6',
			configInstalled: true, installed: inst, blocked: g6.blocked === true, stopReason: stopR, filterAaaa: false,
			configTargetIdentity: null, quotaEligible: false, v6Mode: null,
		};
	}
	function defRow(defInfo, fam, inst, stopR) {
		return {
			position: 0, sourcePosition: null, id: 'def', origId: 'default', kind: 'default', special: null, family: fam,
			match: {kind: 'any', domains: [], ips: [], ports: 'all'}, matchDigest: digest({kind: 'default'}),
			entry: {inboundTags: null, protocols: ['tcp', 'udp'], ports: 'all'},
			action: defInfo.action, path: defInfo.action === 'proxy' ? (defInfo.path || []) : [],
			landingUid: defInfo.action === 'proxy' ? defInfo.landingUid : null, landingLocator: defInfo.action === 'proxy' ? defInfo.landingLocator : null,
			inheritSource: null, source: defInfo.source, binding: defInfo.action, refFamily: fam,
			configInstalled: true, installed: inst, blocked: defInfo.blocked === true, stopReason: stopR, filterAaaa: false,
			configTargetIdentity: null, quotaEligible: false, v6Mode: null,
		};
	}

	function normLists(v) {
		var larr = Array.isArray(v.lists) ? v.lists : [], occ = [];
		larr.forEach(function(l) {
			if (!isObj(l)) return;
			var s0 = String(l.list || l.kind || l.type || l.side || '').toLowerCase();
			var sd = (s0 === 'direct' || s0 === 'bypass' || s0 === 'white' || s0 === 'whitelist') ? 'direct'
				: ((s0 === 'proxy' || s0 === 'gfw' || s0 === 'black' || s0 === 'blacklist') ? 'proxy' : 'other');
			if (sd === 'other') return;
			var dsRaw = l.domains !== undefined && l.domains !== null ? l.domains : (l.domain || []), dsArr = Array.isArray(dsRaw) ? dsRaw : [dsRaw], ds = [];
			dsArr.forEach(function(x) { var d = normDom(x); if (d !== '' && ds.indexOf(d) === -1) ds.push(d); });
			var isRaw = altN(l.ips, l.ip, l.cidrs, l.cidr, []), isArr = Array.isArray(isRaw) ? isRaw : [isRaw], is = [];
			isArr.forEach(function(x) { if (validCidr(x) && is.indexOf(x) === -1) is.push(x); });
			occ.push({side: sd, line: altN(l.line, l.row, l.index, 0), id: l.id === undefined ? null : l.id, domains: ds, ips: is});
		});
		return occ;
	}
	function listConflicts(occ) {
		var out = [];
		occ.forEach(function(a) {
			if (a.side !== 'direct') return;
			a.domains.forEach(function(d) {
				var b = occ.filter(function(x) { return x.side === 'proxy' && x.domains.indexOf(d) !== -1; })[0] || null;
				if (b !== null) out.push({domain: d, directLine: a.line, proxyLine: b.line});
			});
		});
		return out;
	}
	function listCoverageHints(occ) {
		var out = [], seen = Object.create(null);
		occ.forEach(function(a) {
			a.domains.forEach(function(ad) {
				occ.forEach(function(b) {
					b.domains.forEach(function(bd) {
						if (ad !== bd && bd.endsWith('.' + ad)) {
							var k = ad + '|' + bd + '|' + a.side + '|' + b.side;
							if (!seen[k]) {
								seen[k] = true;
								out.push({parent: ad, child: bd, parentSide: a.side, parentLine: a.line, childSide: b.side, childLine: b.line});
							}
						}
					});
				});
			});
		});
		return out;
	}
	function sourcePolicies(v, snap, nodeV4Only) {
		var srcsRaw = altN(v.dnsSources, snap.dnsSources), srcs = Array.isArray(srcsRaw) ? srcsRaw : [], occ = [];
		srcs.forEach(function(s) {
			if (!isObj(s)) return;
			var d = normDom(s.domain || s.host || '');
			if (d === '') return;
			var pol = isObj(s.policy) ? s.policy : {}, k = String(s.kind || s.role || 'business');
			var grp = altN(pol.group, s.group, k === 'node' || k === 'front' ? 'node' : 'business');
			var up = altN(pol.upstream, s.upstream, 'default'), aaaa = altN(pol.aaaa, s.aaaa, (k === 'node' || k === 'front') && nodeV4Only ? 'filter' : 'keep');
			occ.push({domain: d, kind: k, source: String(altN(s.source, s.origin, 'explicit')).slice(0, 64),
				sourceId: String(altN(s.sourceId, s.uid, s.id, '')).slice(0, 64),
				group: String(grp).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 32), upstream: typeof up === 'string' ? up.slice(0, 64) : 'default', aaaa: aaaa});
		});
		var doms = uniq(occ.map(function(o) { return o.domain; }));
		return doms.map(function(d) {
			var rows = occ.filter(function(o) { return o.domain === d; }), seen = Object.create(null), pols = [];
			rows.forEach(function(r) { var p = {group: r.group, upstream: r.upstream, aaaa: r.aaaa}, k = canon(p); if (!seen[k]) { seen[k] = true; pols.push(p); } });
			var co = alt(v.choiceOrder, snap.choiceOrder), choice;
			if (pols.length <= 1) choice = {p: pols[0] || {group: 'business', upstream: 'default', aaaa: 'keep'}, by: 'single'};
			else if (Array.isArray(co)) {
				var hit = null;
				for (var i = 0; i < co.length && !hit; i++) {
					(function(c) {
						hit = pols.filter(function(p) {
							return isObj(c) ? (canon(p) === canon(c) || p.group === (c.group || '')) : (p.group === String(c) || p.upstream === String(c));
						})[0] || null;
					}(co[i]));
				}
				choice = hit ? {p: hit, by: 'choice_order'} : {p: pols[0], by: 'input_order'};
			} else choice = {p: pols[0], by: 'input_order'};
			var rolesNode = rows.some(function(r) { return r.kind === 'node' || r.kind === 'front'; }), sSeen = Object.create(null);
			var sList = [], nameSeen = Object.create(null), names = [];
			rows.forEach(function(r) {
				var sk = canon({source: r.source, sourceId: r.sourceId, kind: r.kind});
				if (!sSeen[sk]) { sSeen[sk] = true; sList.push({source: r.source, sourceId: r.sourceId, kind: r.kind}); }
				if (!nameSeen[r.source]) { nameSeen[r.source] = true; names.push(r.source); }
			});
			sList.sort(function(a, b) {
				if (a.source !== b.source) return a.source < b.source ? -1 : 1;
				if (a.kind !== b.kind) return a.kind < b.kind ? -1 : 1;
				return a.sourceId < b.sourceId ? -1 : (a.sourceId > b.sourceId ? 1 : 0);
			});
			names.sort();
			return {domain: d, sources: sList, sourceNames: names, policyConflict: pols.length > 1, policy: choice.p, chosenBy: choice.by,
				aaaa: rolesNode && nodeV4Only ? 'filter' : (choice.p.aaaa || 'keep')};
		});
	}
	function aclIdsOf(items) {
		var rids = (items || []).filter(function(x) { return x.kind === 'row' && x.valid === true && x.applicable === true; }).map(function(x) { return x.id; });
		var hasDef = (items || []).some(function(x) { return x.kind === 'default' && x.valid === true && x.applicable === true; });
		if (hasDef) rids.push(rids.indexOf('rest') === -1 ? 'rest' : 'default');
		return rids;
	}
	function loadedOk(snap, req) {
		if (req.view !== 'loaded' || req.epoch.loadedRevision === null) return false;
		var le = altN(snap.loadedEvidence, isObj(snap.loaded) ? snap.loaded.evidence : null);
		if (!isObj(le) || le.verified !== true) return false;
		var comps = altN(le.components, isObj(snap.loaded) ? snap.loaded.components : null), compsOk = false;
		if (comps !== null && isObj(comps) && Object.keys(comps).length > 0) {
			compsOk = Object.keys(comps).every(function(k) { var c = comps[k]; return c === 'verified' || c === 'unchanged' || (isObj(c) && c.verified === true); });
		}
		return le.loadedRevision !== null && le.loadedRevision !== undefined && le.loadedRevision === req.epoch.loadedRevision &&
			le.runEpoch === req.epoch.runEpoch && le.bootId === req.epoch.bootId && le.wanEpoch === req.epoch.wanEpoch &&
			(le.readback === true || le.componentsReadback === true || compsOk);
	}
	function paramConflict(req, snap, v) {
		var kv = isObj(v.kv) ? v.kv : {}, p = isObj(v.params) ? v.params : (isObj(snap.params) ? snap.params : {});
		var bounds = {
			view: p.view !== null && p.view !== undefined ? p.view : (v.view !== null && v.view !== undefined ? v.view : (snap.view !== null && snap.view !== undefined && req.view !== 'draft' ? snap.view : null)),
			resolver: p.resolver !== null && p.resolver !== undefined ? p.resolver : (v.resolver !== null && v.resolver !== undefined ? v.resolver : null),
			nodeV4Only: p.nodeV4Only !== null && p.nodeV4Only !== undefined ? p.nodeV4Only : (v.nodeV4Only !== null && v.nodeV4Only !== undefined ? v.nodeV4Only : (own(kv, 'ss_basic_node_ipv4_only') ? String(kv.ss_basic_node_ipv4_only) === '1' : null)),
			entry6: p.entry6 !== null && p.entry6 !== undefined ? p.entry6 : (v.entry6 !== null && v.entry6 !== undefined ? v.entry6 : (own(kv, 'ss_basic_proxy_ipv6') ? String(kv.ss_basic_proxy_ipv6) === '1' : null)),
			policy6: p.policy6 !== null && p.policy6 !== undefined ? p.policy6 : (v.policy6 !== null && v.policy6 !== undefined ? v.policy6 : (kv.ss_basic_proxy_ipv6_priority === 'override' || kv.ss_basic_proxy_ipv6_priority === 'fallback' ? kv.ss_basic_proxy_ipv6_priority : null)),
		};
		var topBad = snap.snapshotId !== null && snap.snapshotId !== undefined && typeof snap.snapshotId === 'string' && snap.snapshotId !== req.snapshotId ? 'snapshotId'
			: (isObj(snap.epoch) && canon(snap.epoch) !== canon(req.epoch) ? 'epoch' : null);
		if (topBad !== null) return modelFault('CONFLICT', topBad, 'preview', null, null);
		var ks = ['view', 'resolver', 'nodeV4Only', 'entry6', 'policy6'];
		for (var i = 0; i < ks.length; i++) {
			var k = ks[i];
			if (bounds[k] !== null && bounds[k] !== req[k]) return modelFault('CONFLICT', k, 'preview', bounds[k], req[k]);
		}
		return null;
	}
	function hasFaultObj(o) { return isObj(o) && own(o, '__fault'); }

	function compileCore(input) {
		var req = input.req, snap = input.snap || {};
		var nv = normView(snap, req), v = nv.view;
		var pcf = paramConflict(req, snap, v);
		if (pcf !== null) return pcf;
		var g = graphShim(v, nv.byLoc, nv.byUid, nv.anytlsUdp, nv.edition);
		var caps = isObj(alt(v.capabilities, snap.capabilities)) ? alt(v.capabilities, snap.capabilities) : {};
		var entry6Eff = req.entry6 && caps.entry6 !== false && caps.tproxy6 !== false;
		var wanP = wan6Pending(v, snap, req.epoch), runtime6 = !entry6Eff ? 'disabled' : (wanP ? 'pending' : 'active');
		var sysCi = chainInfo(g, g.sysRef, false, '4');
		var sysInfo = {path: sysCi.path || [], landingUid: sysCi.landingUid, landingLocator: sysCi.landingLocator, code: sysCi.code, action: 'proxy'};
		var g6 = global6Info(v, snap, v.kv, g), defInfo = defInfoOf(v, g, sysInfo, '4'), defInfo6 = defInfoOf(v, g, sysInfo, '6');
		var aclIn = aclInputOf(snap, v, req, []), aclRaw = Acl.computeAclNormalizeModel(aclIn);
		if (hasFaultObj(aclRaw)) return modelFault('INVALID_REQUEST', 'acl', 'preview', null, null);
		var aclUseAfter = req.view === 'draft' && aclIn.draft !== null;
		var aclC = aclUseAfter ? aclRaw.after : {acl4: aclRaw.acl4, acl6: aclRaw.acl6, issues: aclRaw.issues};
		var acl4Ids = aclIdsOf(aclC.acl4);
		var acl6Ids = aclIdsOf(aclC.acl6);
		var b4pre = v.rules.map(function(r, i) { return buildV4Row(g, v, snap, r, i, refFind(v.refs, r.id, '4'), sysInfo); });
		var b6 = v.rules.map(function(r, i) { return buildV6Row(g, v, snap, r, i, refFind(v.refs, r.id, '6'), b4pre[i], g6, sysInfo, entry6Eff, wanP, req.policy6); });
		var spc = isObj(v.special) ? v.special : {};
		var C = {v: v, snap: snap, kv: v.kv, g: g, sysInfo: sysInfo, g6: g6, entry6Eff: entry6Eff, wanP: wanP, spc: spc};
		var sb4 = specialsBundle('4', C), sb6 = specialsBundle('6', C);
		var seq4raw = sb4.pre.concat(b4pre, sb4.post, [defRow(defInfo, '4', true, null)]);
		var g6extra = [];
		if (g6.mode !== 'follow') g6extra.push(g6Row(g6, entry6Eff && !wanP, !entry6Eff ? 'ENTRY6_DISABLED' : (wanP ? 'WAN6_PENDING' : (g6.blocked === true ? (g6.code || 'REFERENCE_DANGLING') : null))));
		var def6StopR = !entry6Eff ? 'ENTRY6_DISABLED' : (wanP ? 'WAN6_PENDING' : (defInfo6.blocked === true && defInfo6.code === 'L3_NO_V6_LOCAL_ADDR' ? 'L3_NO_V6_LOCAL_ADDR' : null));
		var seq6raw = sb6.pre.concat(b6, sb6.post, g6extra, [defRow(defInfo6, '6', entry6Eff && !wanP, def6StopR)]);
		var rows4 = seq4raw.map(function(r, i) { return extendObj({}, r, {position: i}); });
		var rows6 = seq6raw.map(function(r, i) { return extendObj({}, r, {position: i}); });
		var allRows = rows4.concat(rows6), allBoth = rows4.concat(rows6);
		var storedRows = v.rawRuleCount !== undefined && v.rawRuleCount !== null ? v.rawRuleCount : v.rules.length;
		var cfgIdent = uniq(allRows.filter(function(r) { return r.kind === 'business' && r.quotaEligible && r.configTargetUid !== null && r.configTargetUid !== undefined; }).map(function(r) { return r.configTargetUid; }));
		var configuredTargets = cfgIdent.length;
		var runtimeTargets = uniq(allBoth.filter(function(r) { return r.installed && !r.blocked && r.action === 'proxy' && r.landingUid !== null; }).map(function(r) { return r.landingUid; })).length;
		var directFb = defInfo.action === 'direct' && !defInfo.blocked;
		var validDirectRules = b4pre.filter(function(r) { return r.installed && !r.blocked && hasMatchFam(r.match, '4'); }).length +
			b6.filter(function(r) { return r.installed && !r.blocked && hasMatchFam(r.match, '6'); }).length;
		var activeUids = [];
		rows4.filter(function(r) { return (r.kind === 'business' || r.kind === 'special') && r.installed && r.action === 'proxy' && !r.blocked; }).forEach(function(r) { r.path.forEach(function(u) { if (activeUids.indexOf(u) === -1) activeUids.push(u); }); });
		rows6.filter(function(r) { return (r.kind === 'business' || r.kind === 'special' || r.kind === 'global6') && r.installed && r.action === 'proxy' && !r.blocked; }).forEach(function(r) { r.path.forEach(function(u) { if (activeUids.indexOf(u) === -1) activeUids.push(u); }); });
		if (sysInfo.code === null) (sysInfo.path || []).forEach(function(u) { if (activeUids.indexOf(u) === -1) activeUids.push(u); });
		if (defInfo.action === 'proxy' && !defInfo.blocked) (defInfo.path || []).forEach(function(u) { if (activeUids.indexOf(u) === -1) activeUids.push(u); });
		var nodeDnsList = activeUids.map(function(u) {
			var n = g.byUid[u] || null;
			if (!n) return null;
			return extendObj(nodeDns(g, n.locator, snap), {uid: u, locator: n.locator});
		}).filter(Boolean);
		var noACountV4 = 0;
		nodeDnsList.forEach(function(nd) {
			if (nd.literal4 || nd.literal6 || (nd.noServer && !req.nodeV4Only)) return;
			var nl = nodeLookupDecision({nodeV4Only: req.nodeV4Only, nodeA: nd.aCount, nodeAAAA: nd.aaaaCount, wan6: !wanP, dialerA: 1, business6: []});
			if (nl.code === 'NO_NODE_A') noACountV4++;
		});
		var noAIss = [];
		if (req.nodeV4Only && noACountV4 > 0) noAIss.push(blockIssue('NO_NODE_A', 'nodeV4Only'));
		else if (noACountV4 > 0) noAIss.push(blockIssue('NO_NODE_A', 'nodeLookup'));
		var lit6Bad = 0;
		nodeDnsList.forEach(function(nd) { if (nd.literal6 && wanP && ((isObj(snap.reachability) && snap.reachability.v6 === false) || snap.wan6 === false)) lit6Bad++; });
		var nLists = normLists(v), lc = listConflicts(nLists), lcov = listCoverageHints(nLists), srcPol = sourcePolicies(v, snap, req.nodeV4Only);
		var nonBlockIssues = [];
		function pushBlockedIssue(r) {
			var sc = r.stopReason && typeof r.stopReason === 'string' && /^[A-Z0-9_]{1,64}$/.test(r.stopReason) ? r.stopReason : 'TARGET_INVALID';
			nonBlockIssues.push(blockIssue(sc, 'rules.' + safeTok(r.id)));
		}
		b4pre.forEach(function(r) { if (r.kind === 'business' && r.blocked && r.stopReason !== null) pushBlockedIssue(r); });
		b6.forEach(function(r) { if (r.kind === 'business' && r.blocked && r.stopReason !== null && entry6Eff && !wanP) pushBlockedIssue(r); });
		if (entry6Eff && !wanP && g6.mode === 'node' && g6.blocked === true && g6.code === 'L3_NO_V6_LOCAL_ADDR') nonBlockIssues.push(blockIssue('L3_NO_V6_LOCAL_ADDR', 'global6'));
		if (entry6Eff && !wanP && g6.mode === 'follow' && defInfo6.blocked === true && defInfo6.code === 'L3_NO_V6_LOCAL_ADDR') nonBlockIssues.push(blockIssue('L3_NO_V6_LOCAL_ADDR', 'fallback.6'));
		if (Array.isArray(aclC.issues)) nonBlockIssues = nonBlockIssues.concat(deepClone(aclC.issues));
		var dnsQueryOk = !(caps.dnsQuery === false || caps.dns === false);
		var dnsAaaaCap = dnsQueryOk && caps.aaaaFilter !== false && caps.dnsAaaaFilter !== false;
		var srcIss = srcPol.filter(function(s) { return s.policyConflict; }).map(function(s) { return makeIssue('DNS_POLICY_CONFLICT', 'dnsSources.' + safeTok(s.domain), 'preview', null, s.policy.group); });
		var dnsCapIss = !dnsAaaaCap ? [makeIssue('DNS_CAPABILITY_LIMITED', 'resolver', 'preview', 'AAAA filter capability', req.resolver)] : [];
		var listIss = lc.map(function(c) { return {code: 'LIST_CONFLICT', path: 'lists.' + safeTok(c.domain), retry: 'preview', writes: 0, requestId: null,
			expected: 'direct row ' + String(c.directLine), observed: 'proxy row ' + String(c.proxyLine)}; });
		var listCovIss = lcov.map(function(h) { return makeIssue('LIST_COVERAGE_HINT', 'lists.' + safeTok(h.child), 'preview', h.parentSide + ' row ' + String(h.parentLine) + ' ' + h.parent, h.childSide + ' row ' + String(h.childLine)); });
		function dupIdsOf(rows) {
			var ids = rows.filter(function(r) { return r.installed; }).map(function(r) { return r.id; }).sort(), cnt = Object.create(null), out = [];
			ids.forEach(function(id) { cnt[id] = (cnt[id] || 0) + 1; });
			ids.forEach(function(id) { if (cnt[id] > 1 && out.indexOf(id) === -1) out.push(id); });
			return out;
		}
		var dupIds = uniq(dupIdsOf(rows4).concat(dupIdsOf(rows6)));
		var dupIss = dupIds.map(function(id) { return makeIssue('DUPLICATE_RULE_ID', 'rules.' + safeTok(id), 'repair', 'unique row id', id); });
		var blockersRaw = sb4.blockers.concat(sb6.blockers, noAIss, dupIss);
		if (storedRows > 16) blockersRaw.push(makeIssue('ROW_LIMIT', 'rules', 'repair', 16, storedRows));
		if (configuredTargets > 8) blockersRaw.push(makeIssue('TARGET_LIMIT', 'configuredTargets', 'repair', 8, configuredTargets));
		if (directFb && validDirectRules === 0) blockersRaw.push(makeIssue('EMPTY_DIRECT_FALLBACK', 'fallback', 'repair', 'add_valid_or_change_default', 0));
		var issuesAll0 = blockersRaw.concat(nonBlockIssues, sb4.issues, sb6.issues, srcIss, dnsCapIss, listIss, listCovIss);
		if (lit6Bad > 0) issuesAll0.push(makeIssue('NODE_UNREACHABLE', 'nodeV4Only', 'repair', null, 'literal6 entry unreachable'));
		var issuesAll = [], issueSeen = Object.create(null);
		issuesAll0.forEach(function(it) { var k = it.code + '|' + it.path; if (!issueSeen[k]) { issueSeen[k] = true; issuesAll.push(it); } });
		var okCompile = blockersRaw.length === 0;
		var order4Full = rows4.filter(function(r) { return r.installed; }).map(function(r) { return r.id; });
		var order6Full = rows6.filter(function(r) { return r.installed; }).map(function(r) { return r.id; });
		function dnsIds(rows) {
			return rows.filter(function(r) { return r.configInstalled && (r.kind === 'business' || r.kind === 'list') && !r.blocked && (r.match.domains.length > 0 || (r.match.fullDomains || []).length > 0 || (r.match.keywords || []).length > 0); }).map(function(r) { return r.id; });
		}
		var dns4Full = dnsIds(rows4), dns6Full = dnsIds(rows6);
		var nluRaw = {};
		nodeDnsList.forEach(function(nd) {
			if (nd.noServer) nluRaw[nd.uid] = 'unavailable';
			else if (req.nodeV4Only) nluRaw[nd.uid] = nd.aCount > 0 || nd.literal4 ? 'A' : (nd.literal6 ? (wanP ? 'unavailable' : 'AAAA') : 'unavailable');
			else nluRaw[nd.uid] = nd.aCount > 0 && nd.aaaaCount > 0 ? 'dual' : (nd.aCount > 0 ? 'A' : (nd.aaaaCount > 0 ? 'AAAA' : 'unavailable'));
		});
		var nluMap = nluRaw;
		if (!req.entry6 || !entry6Eff) {
			nluMap = {};
			Object.keys(nluRaw).forEach(function(k) { nluMap[k] = nluRaw[k] === 'AAAA' ? 'none' : nluRaw[k]; });
		}
		function nnull(x) { return x === undefined ? null : x; }
		var rulesDigestObj = {
			rules: v.rules.map(function(rr) {
				return {id: rr.id, enabled: nnull(rr.enabled), ipv6: ruleV6Mode(rr), target: ruleV4Raw(rr), target6: ruleV6Raw(rr), preset: nnull(rr.preset), customHash: hash32(nnull(rr.custom_b64) === null ? '' : String(rr.custom_b64))};
			}), refs: v.refs,
		};
		var binding = {
			version: {view: req.view, savedRevision: req.epoch.savedRevision, loadedRevision: req.view === 'loaded' ? req.epoch.loadedRevision : null},
			rulesDigest: digest(rulesDigestObj),
			resourcesDigest: digest({matchSets: altN(v.matchSets, snap.matchSets, v.ruleMaterials, snap.ruleMaterials, null), presets: altN(v.presets, snap.presets, null), customPresets: altN(v.customPresets, snap.customPresets, null), siteAssets: altN(v.siteAssets, snap.siteAssets, null), ipAssets: altN(v.ipAssets, snap.ipAssets, null)}),
			global6: g6, global6Spec: altN(v.global6, snap.global6, null), specialSpec: nnull(v.special), fallbackSpec: altN(v.fallback, snap.fallback, null), fallback: defInfo, rows: allRows,
			lists: nLists,
			acl: {input: aclIn, acl4: aclC.acl4, acl6: aclC.acl6},
			nodeLookupMap: nluMap, dnsSourcePolicies: srcPol,
			entryCaps: extendObj({}, caps, {entry6: req.entry6, entry6Eff: entry6Eff, entry6Runtime: entry6Eff}),
			epoch: req.epoch, resolver: req.resolver, policy6: req.policy6, nodeV4Only: req.nodeV4Only,
		};
		var computedTid = 'T' + hash32(canon(binding)), tid = okCompile ? computedTid : null;
		var isLoaded = loadedOk(snap, req), leObj = altN(snap.loadedEvidence, isObj(snap.loaded) ? snap.loaded.evidence : null);
		var sysV6L3Blk = sysInfo.path.length > 0 && sysInfo.code === null && l3V6BlockedAt(g, sysInfo.landingLocator);
		var tbl = {
			schema: 1, kind: 'fss4-route-table', tableId: tid, snapshotId: req.snapshotId, view: req.view, schemaVer: v.schema, resolver: req.resolver,
			nodeV4Only: req.nodeV4Only, entry6: req.entry6, entry6Runtime: entry6Eff, policy6: req.policy6, epoch: deepClone(req.epoch),
			evidence: isLoaded ? 'loaded' : 'predicted', loadedEvidence: isLoaded ? deepClone(leObj) : null,
			rows: allRows, lists: nLists, shuntIngressMode: v.kv.ss_basic_shunt_ingress_mode || '',
			sysInfo: {path: sysInfo.path || [], landingUid: sysInfo.landingUid, landingLocator: sysInfo.landingLocator, code: sysInfo.code, v6L3Blocked: sysV6L3Blk},
			configuredOrder6: seq6raw.filter(function(r) { return r.configInstalled; }).map(function(r) { return r.id; }),
			runtime6: runtime6, aclInput: aclIn, aclUseAfter: aclUseAfter, global6: {mode: g6.mode, id: g6.id, action: g6.action}, defAction: defInfo.action,
			dnsCaps: {queryOk: dnsQueryOk, aaaaFilterOk: dnsAaaaCap}, dnsSourcePolicies: srcPol, nodeLookupMap: nluMap,
			rowDigest: digest(allRows), bindingDigest: digest(binding), issues: issuesAll,
		};
		var candidate = Object.assign({}, tbl, {published: okCompile}), tableOut = okCompile ? tbl : null;
		var out = {
			tableId: tid, order4: okCompile ? order4Full : [], order6: okCompile ? order6Full : [],
			dns4: okCompile ? dns4Full : [], dns6: okCompile ? dns6Full : [], acl4: acl4Ids, acl6: acl6Ids,
			storedRows: storedRows, configuredTargets: configuredTargets, runtimeTargets: runtimeTargets, issues: issuesAll,
		};
		var meta = {
			result: blockersRaw.length === 0 ? 'ok' : blockersRaw[0].code, canApply: okCompile, keepOld: !okCompile,
			repair: blockersRaw.some(function(b) { return b.code === 'EMPTY_DIRECT_FALLBACK'; }) ? 'add_valid_or_change_default' : null,
			hypotheticalOnly: true, applied: false, writes: 0, published: okCompile, runtime6: runtime6,
			config6: v.rules.length > 0 ? (b6[0].v6Mode || 'inherit') : 'inherit', configOrder6: tbl.configuredOrder6, change4: false,
			listConflicts: lc, listCoverageHints: lcov, sourcePolicies: srcPol,
			nodeLookups: nodeDnsList.map(function(nd) {
				return {uid: nd.uid, literal4: nd.literal4, literal6: nd.literal6,
					query: req.nodeV4Only ? 'A' : (nd.aCount > 0 ? 'A' : 'AAAA'), reuseAAAA: !req.nodeV4Only && !nd.literal6,
					cacheDropped: req.nodeV4Only && nd.hasCachedAAAA, aCount: nd.aCount, aaaaCount: nd.aaaaCount};
			}),
		};
		return {out: out, table: tableOut, candidate: candidate, meta: meta};
	}

	function ingressTag(dev) {
		if (dev.entry === 'lan' || dev.entry === 'tproxy-in' || dev.entry === 'tproxy-in-v6') return dev.family === '6' ? 'tproxy-in-v6' : 'tproxy-in';
		return dev.entry;
	}
	function ingressOk(row, dev) {
		var tags = row.entry ? (row.entry.inboundTags !== undefined ? row.entry.inboundTags : null) : null;
		if (row.match.probeOnly === true) {
			if (row.family === '6') return dev.entry === 'status_probe6' || dev.entry === 'statusProbe6' || dev.entry === 'status_probe' || dev.entry === 'statusProbe';
			return dev.entry === 'status_probe' || dev.entry === 'statusProbe';
		}
		if (tags === null || tags.length === 0) return true;
		var it = ingressTag(dev);
		if (tags.indexOf(it) !== -1 || tags.indexOf(dev.entry) !== -1) return true;
		if ((row.special === 'socks' && dev.entry === 'socks') || (row.special === 'api' && dev.entry === 'api')) return true;
		if (row.special === 'dnsRelay' && (dev.entry === 'dns_relay' || dev.entry === 'dnsRelay')) return true;
		if ((row.special === 'webrtc' || row.special === 'webrtc6') && dev.entry === 'webrtc') return true;
		return false;
	}
	function rowMatches(row, dev, dom) {
		if (!row.installed) return false;
		if (row.kind === 'default') return true;
		if (!ingressOk(row, dev)) return false;
		var protos = alt(row.entry.protocols, ['tcp', 'udp']);
		if (Array.isArray(protos) && protos.length > 0 && protos.indexOf(dev.transport) === -1) return false;
		if (!portInSpec(dev.port, row.entry.ports)) return false;
		if (!portInSpec(dev.port, row.match.ports)) return false;
		if (row.kind === 'special' || row.kind === 'global6') return true;
		var dm = dom !== '' && ((row.match.domains || []).some(function(p) { return domMatch(p, dom); }) ||
			(row.match.fullDomains || []).some(function(p) { return p === dom; }) ||
			(row.match.keywords || []).some(function(k) { return dom.indexOf(k) !== -1; }));
		return dm || addrInIps(dev.address, row.match.ips || []);
	}
	function firstMatch(rows, dev, dom) {
		for (var i = 0; i < rows.length; i++) if (rowMatches(rows[i], dev, dom)) return rows[i];
		return null;
	}
	function firstDomRow(rows, dom) {
		if (dom === '') return null;
		for (var i = 0; i < rows.length; i++) {
			var m = rows[i].match || {};
			if ((m.domains || []).some(function(p) { return domMatch(p, dom); }) ||
				(m.fullDomains || []).some(function(p) { return p === dom; }) ||
				(m.keywords || []).some(function(k) { return dom.indexOf(k) !== -1; })) return rows[i];
		}
		return null;
	}
	function isDedicatedEntry(dev, rows) {
		var e = dev.entry;
		if (['lan', 'router', 'ext', 'tproxy-in', 'tproxy-in-v6'].indexOf(e) !== -1) return false;
		if (['socks-in', 'socks', 'api-in', 'api', 'dns_relay', 'dnsRelay', 'status_probe', 'statusProbe', 'status_probe6', 'statusProbe6'].indexOf(e) !== -1) return true;
		if (typeof e === 'string' && e.indexOf('dns_udp_') === 0) return true;
		return (rows || []).some(function(r) {
			return r.kind === 'special' && ['socks', 'api', 'dnsRelay', 'statusProbe', 'statusProbe6'].indexOf(r.special) !== -1 &&
				r.entry && Array.isArray(r.entry.inboundTags) && r.entry.inboundTags.indexOf(e) !== -1;
		});
	}
	function listMatch(lists, side, dom, addr) {
		var arr = Array.isArray(lists) ? lists : [];
		for (var i = 0; i < arr.length; i++) {
			var l = arr[i];
			if (!l || l.side !== side) continue;
			var hitDom = dom !== '' && (l.domains || []).some(function(p) { return domMatch(p, dom); });
			if (hitDom || addrInIps(addr, l.ips || [])) return l;
		}
		return null;
	}
	function pathNodeLookup(t, path, luid) {
		var hops = Array.isArray(path) && path.length > 0 ? path : (luid !== null && luid !== undefined ? [luid] : []);
		if (hops.length === 0) return 'unavailable';
		var nluMap = isObj(t.nodeLookupMap) ? t.nodeLookupMap : {};
		var vals = hops.map(function(u) {
			var v = own(nluMap, u) ? nluMap[u] : 'unavailable';
			return (t.entry6Runtime === false && v === 'AAAA') ? 'none' : v;
		});
		if (vals.indexOf('unavailable') !== -1) return 'unavailable';
		if (vals.indexOf('none') !== -1) return 'none';
		if (vals.every(function(v) { return v === 'dual'; })) return 'dual';
		if (vals.every(function(v) { return v === 'A' || v === 'dual'; })) return 'A';
		if (vals.every(function(v) { return v === 'AAAA' || v === 'dual'; })) return 'AAAA';
		return t.nodeV4Only === true ? 'A' : 'dual';
	}
	function aclModeOf(aclD) {
		return aclD && aclD.effective && aclD.effective.mode !== null && aclD.effective.mode !== undefined ? aclD.effective.mode : null;
	}
	function probeMatches(rec, req, tr) {
		if (!isObj(rec)) return false;
		var d = req.device, init = altN(rec.initiator, rec.origin, '');
		var obs = rec.observed !== undefined && rec.observed !== null ? rec.observed : null;
		var ep = isObj(rec.epoch) ? rec.epoch : {}, rRun = rec.runEpoch !== null && rec.runEpoch !== undefined ? rec.runEpoch : (ep.runEpoch !== undefined ? ep.runEpoch : null);
		var lRev = own(rec, 'loadedRevision') ? rec.loadedRevision : (ep.loadedRevision !== undefined ? ep.loadedRevision : null);
		if (!(own(rec, 'source4') && typeof rec.source4 === 'string' && rec.source4 === d.source4)) return false;
		if (!(own(rec, 'mac') && typeof rec.mac === 'string' && rec.mac.toLowerCase() === d.mac.toLowerCase())) return false;
		if (rec.realRequest !== true || typeof init !== 'string' || init.length === 0 || init === 'router' || init === 'system_probe' || init === 'router_probe') return false;
		if ((rec.scope || '') === 'router' || (rec.initiatorType || '') === 'router') return false;
		if (rec.family !== d.family || (rec.entry !== undefined ? rec.entry : null) !== d.entry || rec.transport !== d.transport || rec.port !== d.port) return false;
		if (d.domain !== null) { if (typeof rec.domain !== 'string' || normDom(rec.domain) !== normDom(d.domain)) return false; }
		else if ((rec.domain !== undefined && rec.domain !== null ? rec.domain : null) !== null) return false;
		if ((rec.address !== undefined && rec.address !== null ? rec.address : null) !== (d.address !== undefined && d.address !== null ? d.address : null)) return false;
		if (rRun === null || rRun !== req.epoch.runEpoch) return false;
		if (req.epoch.loadedRevision === null || req.epoch.loadedRevision === undefined || lRev === null || lRev === undefined || lRev !== req.epoch.loadedRevision) return false;
		if (rec.bootId !== undefined && rec.bootId !== null && rec.bootId !== req.epoch.bootId) return false;
		if (rec.wanEpoch !== undefined && rec.wanEpoch !== null && rec.wanEpoch !== req.epoch.wanEpoch) return false;
		if (isObj(rec.epoch)) {
			if ((ep.bootId !== undefined && ep.bootId !== null && ep.bootId !== req.epoch.bootId) ||
				(ep.wanEpoch !== undefined && ep.wanEpoch !== null && ep.wanEpoch !== req.epoch.wanEpoch) ||
				(ep.runEpoch !== undefined && ep.runEpoch !== null && ep.runEpoch !== req.epoch.runEpoch)) return false;
		}
		if (!isObj(obs) || (obs.action === null || obs.action === undefined) && (obs.ruleId === null || obs.ruleId === undefined) && (obs.path === null || obs.path === undefined)) return false;
		if (obs.action !== null && obs.action !== undefined && obs.action !== tr.action) return false;
		if (obs.ruleId !== null && obs.ruleId !== undefined && obs.ruleId !== tr.ruleId) return false;
		if (obs.path !== null && obs.path !== undefined && JSON.stringify(obs.path) !== JSON.stringify(tr.path)) return false;
		return true;
	}
	function baseEvidence(table, req, aclEv) {
		if (aclEv === 'unknown') return 'unknown';
		if (table.evidence === 'loaded' && table.loadedEvidence && isObj(table.loadedEvidence)) {
			var le = table.loadedEvidence;
			if (le.loadedRevision === req.epoch.loadedRevision && le.runEpoch === req.epoch.runEpoch && le.bootId === req.epoch.bootId && le.wanEpoch === req.epoch.wanEpoch) return 'loaded';
			return 'predicted';
		}
		return 'predicted';
	}
	function aclDecFor(table, req, aclProbe) {
		var ain = Object.assign({}, deepClone(table.aclInput), {probes: [aclProbe], epoch: deepClone(req.epoch)});
		var aout = Acl.computeAclNormalizeModel(ain);
		if (!isObj(aout) || hasFaultObj(aout)) return null;
		var decs = table.aclUseAfter === true ? (aout.after.decisions || []) : (aout.decisions || []);
		for (var i = 0; i < decs.length; i++) if (decs[i].probeId === '__tr' && decs[i].family === req.device.family) return decs[i];
		return null;
	}

	function traceCore(input) {
		var req = input.req, t = input.table || null, ctx = input.ctx || {};
		if (t === null || !isObj(t) || t.tableId !== req.tableId || !Array.isArray(t.rows) || !isObj(t.epoch)) return modelFault('STALE_TABLE', 'tableId', 'preview', null, null);
		var te = t.epoch, re = req.epoch, stale = false;
		if (t.rowDigest !== undefined && t.rowDigest !== null && digest(t.rows) !== t.rowDigest) stale = true;
		else if (te.bootId !== re.bootId || te.wanEpoch !== re.wanEpoch || te.runEpoch !== re.runEpoch || te.savedRevision !== re.savedRevision || te.resourceDigest !== re.resourceDigest || te.capabilityDigest !== re.capabilityDigest) stale = true;
		else if (t.view === 'loaded' && te.loadedRevision !== re.loadedRevision) stale = true;
		if (stale) return modelFault('STALE_TABLE', 'tableId', 'preview', null, null);
		var dev = req.device, dom = normDom(dev.domain);
		if ((dev.family !== '4' && dev.family !== '6') || ((dev.domain === null || dev.domain === '') && (dev.address === null || dev.address === '')) || (dev.domain !== null && dom === '')) {
			return modelFault('INVALID_REQUEST', 'data.device.domain', 'preview', null, null);
		}
		var famRows = t.rows.filter(function(r) { return r.family === dev.family; }).sort(function(a, b) { return a.position - b.position; });
		var isDedicated = isDedicatedEntry(dev, t.rows);
		var aclProbe = {
			id: '__tr', entry: dev.entry === 'router' || dev.entry === 'ext' ? 'router' : 'lan', source4: dev.source4, source6: '',
			mac: dev.mac, transport: dev.transport, port: dev.port, domain: dom === '' ? null : dom, address: dev.address, dnsSource: dev.dnsSource, serviceMatched: null,
		};
		var ad = isDedicated ? null : aclDecFor(t, req, aclProbe);
		var dcaps = t.dnsCaps || {queryOk: true, aaaaFilterOk: true};
		var dns6Rows = t.rows.filter(function(r) { return r.family === '6' && r.configInstalled && (r.kind === 'business' || r.kind === 'list') && !r.blocked && ((r.match.domains || []).length > 0 || (r.match.fullDomains || []).length > 0 || (r.match.keywords || []).length > 0); }).sort(function(a, b) { return a.position - b.position; });
		var dr6 = dom === '' ? null : firstDomRow(dns6Rows, dom);
		var spol = null;
		if (dom !== '') (t.dnsSourcePolicies || []).forEach(function(sp) { if (sp.domain === dom && spol === null) spol = sp; });
		var wantFilterA = (dr6 !== null && dr6.filterAaaa === true) || (spol !== null && spol.aaaa === 'filter');
		var dnsA = dom === '' ? 'not_applicable' : (dcaps.queryOk === false ? 'unknown' : 'keep');
		var dnsAAAA = dom === '' ? 'not_applicable' : (dcaps.queryOk === false ? 'unknown' : (wantFilterA ? (dcaps.aaaaFilterOk !== false ? 'filter' : 'unknown') : 'keep'));
		var aclD = ad || {entered: false, aclId: null, effective: {mode: null, action: 'none'}, source: 'acl', reason: 'ACL_UNAVAILABLE', outcome: 'unknown', notEnteredReason: 'ACL_UNAVAILABLE', evidence: 'unknown', dns: {hijack: false}, result: 'unknown', skipped: []};
		var ev = baseEvidence(t, req, isDedicated ? 'predicted' : (aclD.evidence || 'predicted'));
		var isRouter = dev.entry === 'router' || dev.entry === 'ext';
		var aclHij = isDedicated ? false : (aclD.dns && typeof aclD.dns.hijack === 'boolean' ? aclD.dns.hijack : false);
		var aclMode = aclModeOf(aclD);
		var dpolicy = spol || {aaaa: (dr6 !== null && dr6.filterAaaa === true) ? 'filter' : 'keep', group: null};
		var wrapped;
		if (dev.family === '6' && (t.entry6Runtime === false || t.entry6 === false)) {
			wrapped = {trace: {entered: false, family: dev.family, aclId: null, ruleId: null, action: 'none', mode: null, source: 'entry6', path: [],
				nodeLookup: 'none', dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: false, ext: false, evidence: ev, reason: 'ENTRY6_DISABLED'},
				detail: {result: 'not_entered', outcome: 'not_entered', fallthrough: false, domainInferred: false, landingLocator: null, usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}, notEnteredReason: 'ENTRY6_DISABLED'}};
		} else if (dev.family === '6' && t.runtime6 === 'pending') {
			wrapped = {trace: {entered: false, family: dev.family, aclId: isDedicated ? null : (aclD.aclId || null), ruleId: null, action: 'none', mode: isDedicated ? null : aclMode, source: 'wan6', path: [],
				nodeLookup: 'none', dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: false, evidence: ev, reason: 'WAN6_PENDING'},
				detail: {result: 'pending', outcome: 'pending', fallthrough: false, domainInferred: false, runtime6: 'pending', landingLocator: null, usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}, notEnteredReason: 'WAN6_PENDING'}};
		} else if (!isDedicated && aclD.entered !== true) {
			wrapped = {trace: {entered: false, family: dev.family, aclId: aclD.aclId || null, ruleId: null,
				action: aclD.effective.action === 'direct' || aclD.reason === 'MODE_0_BYPASS' ? 'direct' : 'none',
				mode: aclMode, source: aclD.source || 'acl', path: [], nodeLookup: 'none',
				dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: false,
				evidence: ev, reason: aclD.reason || 'NOT_ENTERED'},
				detail: {result: aclD.outcome || 'not_entered', outcome: aclD.outcome || 'not_entered', fallthrough: false, domainInferred: false, landingLocator: null, usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}, notEnteredReason: aclD.notEnteredReason || aclD.reason}};
		} else if (!isDedicated && aclMode !== null && aclMode !== 7) {
			var hitDir = listMatch(t.lists, 'direct', dom, dev.address), hitPrx = listMatch(t.lists, 'proxy', dom, dev.address), nm;
			if (aclMode === 1) nm = hitDir !== null ? {act: 'direct', src: 'list_direct', rsn: 'LIST_DIRECT'} : (hitPrx !== null ? {act: 'proxy', src: 'list_proxy', rsn: 'LIST_PROXY'} : {act: 'direct', src: 'mode_1', rsn: 'NON_SHUNT_MODE'});
			else if (aclMode === 5) nm = hitDir !== null ? {act: 'direct', src: 'list_direct', rsn: 'LIST_DIRECT'} : {act: 'proxy', src: 'mode_5', rsn: 'NON_SHUNT_MODE'};
			else if (aclMode === 6) nm = hitPrx !== null ? {act: 'proxy', src: 'list_proxy', rsn: 'LIST_PROXY'} : (hitDir !== null ? {act: 'direct', src: 'list_direct', rsn: 'LIST_DIRECT'} : {act: 'direct', src: 'mode_6', rsn: 'NON_SHUNT_MODE'});
			else nm = hitPrx !== null ? {act: 'proxy', src: 'list_proxy', rsn: 'LIST_PROXY'} : (hitDir !== null ? {act: 'direct', src: 'list_direct', rsn: 'LIST_DIRECT'} : {act: 'proxy', src: 'mode_' + String(aclMode), rsn: 'NON_SHUNT_MODE'});
			var si = isObj(t.sysInfo) ? t.sysInfo : {path: [], landingUid: null, landingLocator: null, code: 'REFERENCE_DANGLING'};
			var sL3V6Blk = dev.family === '6' && nm.act === 'proxy' && si.v6L3Blocked === true;
			var sblk = nm.act === 'proxy' && ((si.code !== null && si.code !== undefined) || (si.path || []).length === 0 || sL3V6Blk);
			var mact = sblk ? 'blocked' : nm.act;
			var mpath = mact === 'proxy' ? (si.path || []) : [];
			var mnlu = sblk ? 'unavailable' : (mact !== 'proxy' ? 'none' : pathNodeLookup(t, mpath, si.landingUid));
			wrapped = {trace: {entered: true, family: dev.family, aclId: aclD.aclId || null, ruleId: null, action: mact,
				mode: aclMode, source: nm.src, path: mpath, nodeLookup: mnlu,
				dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: isRouter && aclD.entered === true, evidence: ev,
				reason: sL3V6Blk ? 'L3_NO_V6_LOCAL_ADDR' : (sblk ? (si.code || 'REFERENCE_DANGLING') : nm.rsn)},
				detail: {result: isRouter ? 'ext_policy' : (sblk ? 'blocked' : 'matched'), outcome: sblk ? 'blocked' : 'matched',
					fallthrough: false, domainInferred: false, landingLocator: mact === 'proxy' ? (si.landingLocator !== undefined ? si.landingLocator : null) : null,
					landingUid: mact === 'proxy' ? (si.landingUid !== undefined ? si.landingUid : null) : null, origId: null, kind: 'mode',
					usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}, dnsPolicy: dpolicy,
					skipReasons: aclD.skipped || [], aclReason: aclD.reason || null, probeUsed: false}};
		} else {
			var shuntDirectList = null;
			if (!isDedicated) {
				var hd = listMatch(t.lists, 'direct', dom, dev.address), hp = listMatch(t.lists, 'proxy', dom, dev.address);
				if ((t.shuntIngressMode === '5' && hd !== null) || (t.shuntIngressMode !== '5' && hp === null && hd !== null)) shuntDirectList = hd;
			}
			if (shuntDirectList !== null) {
				wrapped = {trace: {entered: true, family: dev.family, aclId: aclD.aclId || null, ruleId: null, action: 'direct',
					mode: aclMode, source: 'list_direct', path: [], nodeLookup: 'none',
					dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: isRouter && aclD.entered === true, evidence: ev, reason: 'LIST_DIRECT'},
					detail: {result: isRouter ? 'ext_policy' : 'matched', outcome: 'matched',
						fallthrough: false, domainInferred: false, landingLocator: null, landingUid: null, origId: shuntDirectList.id || null, kind: 'list',
						usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}, dnsPolicy: dpolicy,
						skipReasons: aclD.skipped || [], aclReason: aclD.reason || null, probeUsed: false}};
			} else {
				var row = firstMatch(famRows, dev, dom);
				if (!row) {
					wrapped = {trace: {entered: false, family: dev.family, aclId: isDedicated ? null : (aclD.aclId || null), ruleId: null, action: 'none', mode: isDedicated ? null : aclMode, source: 'none', path: [],
						nodeLookup: 'none', dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: !isDedicated && isRouter, evidence: ev, reason: 'NO_ROUTE'},
						detail: {result: 'not_entered', outcome: 'not_entered', fallthrough: false, domainInferred: false, landingLocator: null, usedGlobal: false, dns: {A: dnsA, AAAA: dnsAAAA}}};
				} else {
					var rblk = row.blocked === true, tact = rblk ? 'blocked' : row.action;
					var luid = row.landingUid || (row.path.length > 0 ? row.path[row.path.length - 1] : null);
					var nlu = rblk ? 'unavailable' : (tact !== 'proxy' ? 'none' : pathNodeLookup(t, row.path || [], luid));
					var treason = (row.kind === 'default' && !(rblk && row.stopReason === 'L3_NO_V6_LOCAL_ADDR')) ? 'NO_SERVICE_MATCH' : (rblk ? (row.stopReason || 'TARGET_INVALID') : (!isDedicated && (aclD.result || '') === 'next_acl' ? 'NEXT_ACL' : 'FIRST_MATCH'));
					var dres = (!isDedicated && isRouter) ? 'ext_policy' : (rblk ? 'blocked' : (row.kind === 'default' ? 'fallback' : (!isDedicated && (aclD.result || '') === 'next_acl' ? 'next_acl' : 'matched')));
					wrapped = {trace: {entered: true, family: dev.family, aclId: isDedicated ? null : (aclD.aclId || null), ruleId: row.id || null, action: tact,
						mode: isDedicated ? null : aclMode, source: row.source || 'rule', path: row.path || [], nodeLookup: nlu,
						dnsA: dnsA, dnsAAAA: dnsAAAA, hijack: aclHij, ext: !isDedicated && isRouter && aclD.entered === true, evidence: ev, reason: treason},
						detail: {result: dres, outcome: rblk ? 'blocked' : (row.kind === 'default' ? 'fallback' : 'matched'), fallthrough: false,
							domainInferred: false, landingLocator: row.landingLocator !== undefined ? row.landingLocator : null, landingUid: luid,
							origId: row.origId || row.id, kind: row.kind, usedGlobal: row.kind === 'global6', dns: {A: dnsA, AAAA: dnsAAAA}, dnsPolicy: dpolicy,
							skipReasons: isDedicated ? [] : (aclD.skipped || []), aclReason: isDedicated ? null : (aclD.reason || null), probeUsed: false}};
				}
			}
		}
		var probes = Array.isArray(ctx.probes) ? ctx.probes : [];
		for (var pi = 0; pi < probes.length; pi++) {
			if (wrapped.trace.evidence !== 'unknown' && probeMatches(probes[pi], req, wrapped.trace)) {
				wrapped.trace.evidence = 'probe';
				wrapped.detail.probeUsed = true;
				break;
			}
		}
		return {trace: wrapped.trace, detail: wrapped.detail};
	}

	function faultEnvelope(method, code, path, retry, expected, observed) {
		var c = /^[A-Z0-9_]{1,64}$/.test(String(code)) ? String(code) : 'INVALID_REQUEST';
		var p = typeof path === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(path) ? path : 'data';
		return {v: 1, method: method, kind: 'error', data: {code: c, path: p, retry: retry === 'repair' ? 'repair' : 'preview',
			writes: 0, requestId: null, expected: expected === undefined ? null : expected, observed: observed === undefined ? null : observed}};
	}
	function compileDataPath(d) {
		if (!exactKeys(d, COMPILE_DATA_KEYS)) return 'data';
		if (!isId(d.snapshotId)) return 'data.snapshotId';
		if (!validEpoch(d.epoch)) return 'data.epoch';
		if (!includes(['saved', 'loaded', 'draft'], d.view)) return 'data.view';
		if (!includes(['china', 'smart'], d.resolver)) return 'data.resolver';
		if (typeof d.nodeV4Only !== 'boolean') return 'data.nodeV4Only';
		if (typeof d.entry6 !== 'boolean') return 'data.entry6';
		if (!includes(['override', 'fallback'], d.policy6)) return 'data.policy6';
		return null;
	}
	function traceDataPath(d) {
		if (!exactKeys(d, TRACE_DATA_KEYS)) return 'data';
		if (!isId(d.tableId)) return 'data.tableId';
		if (!validEpoch(d.epoch)) return 'data.epoch';
		var dev = d.device;
		if (!isObj(dev) || !exactKeys(dev, DEVICE_KEYS)) return 'data.device';
		if (!isLbl(dev.entry)) return 'data.device.entry';
		if (typeof dev.source4 !== 'string' || (dev.source4 !== '' && !validIpv4Host(dev.source4))) return 'data.device.source4';
		if (typeof dev.mac !== 'string' || (dev.mac !== '' && !validMac(dev.mac))) return 'data.device.mac';
		if (dev.family !== '4' && dev.family !== '6') return 'data.device.family';
		if (dev.transport !== 'tcp' && dev.transport !== 'udp') return 'data.device.transport';
		if (typeof dev.port !== 'number' || Math.floor(dev.port) !== dev.port || dev.port < 1 || dev.port > 65535) return 'data.device.port';
		if (dev.domain !== null && (!cleanStr(dev.domain, 253) || dev.domain.length === 0)) return 'data.device.domain';
		if (dev.address !== null && !validIpv4Host(dev.address) && !validIpv6(dev.address)) return 'data.device.address';
		if ((dev.domain === null || dev.domain === '') && (dev.address === null || dev.address === '')) return 'data.device.domain';
		if (!cleanStr(dev.dnsSource, 64)) return 'data.device.dnsSource';
		return null;
	}
	function requestFaultPath(method, msg) {
		if (!exactKeys(msg, ENVELOPE_KEYS)) return 'request';
		if (typeof msg.v !== 'number' || msg.v !== 1) return 'v';
		if (msg.method !== method) return 'method';
		if (msg.kind !== 'request') return 'kind';
		return method === COMPILE_METHOD ? compileDataPath(msg.data) : traceDataPath(msg.data);
	}
	function checkRequestEnvelope(method, msg) { return requestFaultPath(method, msg) === null; }
	function looksLikeData(input, method) {
		if (!isObj(input) || own(input, 'v') || own(input, 'method') || own(input, 'kind') || own(input, 'data')) return false;
		return method === COMPILE_METHOD ? own(input, 'snapshotId') : own(input, 'tableId');
	}
	function validateFaultData(x) {
		if (!exactKeys(x, FAULT_KEYS)) return false;
		if (typeof x.code !== 'string' || !/^[A-Z0-9_]{1,64}$/.test(x.code)) return false;
		if (typeof x.path !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(x.path)) return false;
		if (x.retry !== 'preview' && x.retry !== 'repair') return false;
		if (typeof x.writes !== 'number' || !isUint(x.writes) || x.writes !== 0 || x.requestId !== null) return false;
		function prim(v) { return v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && isFinite(v)); }
		return prim(x.expected) && prim(x.observed);
	}
	function stringArr(a) { return Array.isArray(a) && a.every(function(x) { return typeof x === 'string' && x.length > 0 && x.length <= 128; }); }
	function validateCompileOut(d) {
		return exactKeys(d, COMPILE_OUT_KEYS) && (d.tableId === null || isId(d.tableId)) &&
			stringArr(d.order4) && stringArr(d.order6) && stringArr(d.dns4) && stringArr(d.dns6) && stringArr(d.acl4) && stringArr(d.acl6) &&
			isUint(d.storedRows) && isUint(d.configuredTargets) && isUint(d.runtimeTargets) &&
			Array.isArray(d.issues) && d.issues.every(validateFaultData);
	}
	function validateTraceOut(d) {
		if (!exactKeys(d, TRACE_OUT_KEYS)) return false;
		if (typeof d.entered !== 'boolean' || (d.family !== '4' && d.family !== '6') || typeof d.ext !== 'boolean') return false;
		if (d.aclId !== null && typeof d.aclId !== 'string') return false;
		if (d.ruleId !== null && typeof d.ruleId !== 'string') return false;
		if (d.mode !== null && (typeof d.mode !== 'number' || Math.floor(d.mode) !== d.mode)) return false;
		if (typeof d.action !== 'string' || typeof d.source !== 'string' || stringArr(d.path) === false) return false;
		if (typeof d.nodeLookup !== 'string' || typeof d.dnsA !== 'string' || typeof d.dnsAAAA !== 'string' || typeof d.reason !== 'string') return false;
		if (typeof d.hijack !== 'boolean' && d.hijack !== null) return false;
		return includes(EVIDENCE, d.evidence);
	}
	function validateResponse(msg) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1) return false;
		if (msg.method !== COMPILE_METHOD && msg.method !== TRACE_METHOD) return false;
		if (msg.kind === 'response') return msg.method === COMPILE_METHOD ? validateCompileOut(msg.data) : validateTraceOut(msg.data);
		if (msg.kind === 'error') return validateFaultData(msg.data);
		return false;
	}
	function makeEpoch(fields) {
		var e = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
		Object.keys(e).forEach(function(k) { if (isObj(fields) && own(fields, k)) e[k] = fields[k]; });
		return e;
	}
	function makeCompileData(fields) {
		var d = {snapshotId: 'R12', epoch: makeEpoch(), view: 'saved', resolver: 'china', nodeV4Only: false, entry6: true, policy6: 'fallback'};
		if (isObj(fields)) Object.keys(d).forEach(function(k) { if (own(fields, k)) d[k] = deepClone(fields[k]); });
		return d;
	}
	function makeDevice(fields) {
		var d = {entry: 'lan', source4: '192.0.2.26', mac: '02:00:00:00:00:26', family: '4', transport: 'tcp', port: 443, domain: 'video.invalid', address: null, dnsSource: 'trusted'};
		if (isObj(fields)) Object.keys(d).forEach(function(k) { if (own(fields, k)) d[k] = deepClone(fields[k]); });
		return d;
	}
	function makeTraceData(fields) {
		var f = isObj(fields) ? fields : {}, d = {tableId: f.tableId !== undefined ? f.tableId : 'T12', epoch: f.epoch !== undefined ? deepClone(f.epoch) : makeEpoch(), device: f.device !== undefined ? deepClone(f.device) : makeDevice()};
		return d;
	}
	function makeRequest(method, data) { return {v: 1, method: method, kind: 'request', data: deepClone(data)}; }
	function makeCompileRequest(data) { return makeRequest(COMPILE_METHOD, data); }
	function makeTraceRequest(data) { return makeRequest(TRACE_METHOD, data); }

	function modelToCompileEnv(res) {
		if (res && res.fault) return faultEnvelope(COMPILE_METHOD, res.fault.code, res.fault.path, res.fault.retry, res.fault.expected, res.fault.observed);
		if (!res || !validateCompileOut(res.out)) return faultEnvelope(COMPILE_METHOD, 'INVALID_RESPONSE', 'localModel', 'preview');
		return {v: 1, method: COMPILE_METHOD, kind: 'response', data: res.out};
	}
	function modelToTraceEnv(res) {
		if (res && res.fault) return faultEnvelope(TRACE_METHOD, res.fault.code, res.fault.path, res.fault.retry, res.fault.expected, res.fault.observed);
		if (!res || !validateTraceOut(res.trace)) return faultEnvelope(TRACE_METHOD, 'INVALID_RESPONSE', 'localModel', 'preview');
		return {v: 1, method: TRACE_METHOD, kind: 'response', data: res.trace};
	}
	function resolveSnapshotFrom(opt, sid) {
		if (!isObj(opt)) return null;
		if (isObj(opt.snapshot)) return opt.snapshot;
		if (opt.snapshots !== undefined) {
			if (isObj(opt.snapshots) && isObj(opt.snapshots[sid])) return opt.snapshots[sid];
			if (Array.isArray(opt.snapshots)) {
				for (var i = 0; i < opt.snapshots.length; i++) {
					var s = opt.snapshots[i];
					if (isObj(s) && (s.snapshotId || s.id) === sid) return s;
				}
			}
			return null;
		}
		if (opt.snapshotId === sid || own(opt, 'rules') || own(opt, 'nodes') || own(opt, 'refs') || own(opt, 'kv') || own(opt, 'views')) return opt;
		return null;
	}
	function resolveTableFrom(opt, tid) {
		if (opt === null || opt === undefined) return null;
		if (Array.isArray(opt)) {
			for (var i = 0; i < opt.length; i++) if (isObj(opt[i]) && opt[i].tableId === tid) return opt[i];
			return null;
		}
		if (!isObj(opt)) return null;
		if (opt.kind === 'fss4-route-table' || (Array.isArray(opt.rows) && own(opt, 'tableId'))) return opt.tableId === tid ? opt : null;
		if (isObj(opt.table)) return opt.table.tableId === tid ? opt.table : null;
		if (own(opt, 'tableId')) return opt.tableId === tid ? opt : null;
		if (isObj(opt.tables)) {
			if (isObj(opt.tables[tid])) return opt.tables[tid];
		} else if (Array.isArray(opt.tables)) {
			for (var j = 0; j < opt.tables.length; j++) if (opt.tables[j] && opt.tables[j].tableId === tid) return opt.tables[j];
		}
		if (typeof opt.tableResolver === 'function') return opt.tableResolver(tid) || null;
		return null;
	}
	function computeRoutesCompileDetailed(input, snapOrOptions) {
		var d, p;
		if (looksLikeData(input, COMPILE_METHOD)) {
			p = compileDataPath(input);
			if (p !== null) return {env: faultEnvelope(COMPILE_METHOD, 'INVALID_REQUEST', p, 'preview'), table: null, candidate: null, detail: null};
			d = input;
		} else {
			p = requestFaultPath(COMPILE_METHOD, input);
			if (p !== null) return {env: faultEnvelope(COMPILE_METHOD, 'INVALID_REQUEST', p, 'preview'), table: null, candidate: null, detail: null};
			d = input.data;
		}
		var snap = resolveSnapshotFrom(snapOrOptions, d.snapshotId);
		if (!snap) return {env: faultEnvelope(COMPILE_METHOD, 'SNAPSHOT_NOT_FOUND', 'snapshotId', 'preview'), table: null, candidate: null, detail: null};
		var ctx = isObj(snapOrOptions) && isObj(snapOrOptions.ctx) ? snapOrOptions.ctx : {};
		var res = compileCore({req: d, snap: snap, ctx: ctx});
		return {env: modelToCompileEnv(res), table: res.table || null, candidate: res.candidate || null, detail: res.meta || null, model: res};
	}
	function computeRoutesCompileModel(d, snap, ctx) {
		var res = compileCore({req: d, snap: snap || {}, ctx: ctx || {}});
		return res.fault ? {__fault: {code: res.fault.code, path: res.fault.path, retry: res.fault.retry}} : res.out;
	}
	function computeRoutesCompileEnvelope(input, snapOrOptions) {
		return computeRoutesCompileDetailed(input, snapOrOptions).env;
	}
	function computeRoutesTraceDetailed(input, tableOrOptions, ctxArg) {
		var d, p;
		if (looksLikeData(input, TRACE_METHOD)) {
			p = traceDataPath(input);
			if (p !== null) return {env: faultEnvelope(TRACE_METHOD, 'INVALID_REQUEST', p, 'preview'), trace: null, detail: null};
			d = input;
		} else {
			p = requestFaultPath(TRACE_METHOD, input);
			if (p !== null) return {env: faultEnvelope(TRACE_METHOD, 'INVALID_REQUEST', p, 'preview'), trace: null, detail: null};
			d = input.data;
		}
		var table = resolveTableFrom(tableOrOptions, d.tableId), ctx = isObj(ctxArg) ? ctxArg : {};
		if (!table && isObj(tableOrOptions) && isObj(tableOrOptions.ctx)) ctx = tableOrOptions.ctx;
		else if (!ctxArg && isObj(tableOrOptions) && Array.isArray(tableOrOptions.probes)) ctx = {probes: tableOrOptions.probes};
		var res = traceCore({req: d, table: table, ctx: ctx});
		return {env: modelToTraceEnv(res), trace: res.trace || null, detail: res.detail || null};
	}
	function computeRoutesTraceModel(d, table, ctx) {
		var res = traceCore({req: d, table: table || null, ctx: ctx || {}});
		return res.fault ? {__fault: {code: res.fault.code, path: res.fault.path, retry: res.fault.retry}} : res.trace;
	}
	function computeRoutesTraceEnvelope(input, tableOrOptions, ctxArg) {
		return computeRoutesTraceDetailed(input, tableOrOptions, ctxArg).env;
	}
	function compileResult(out) {
		if (!out || !isObj(out)) return {result: 'INVALID_RESPONSE', canApply: false, keepOld: true, repair: null};
		var blockCodes = ['DUPLICATE_RULE_ID', 'ROW_LIMIT', 'TARGET_LIMIT', 'EMPTY_DIRECT_FALLBACK', 'NO_NODE_A', 'WEBRTC_TARGET_INVALID'];
		var code = 'ok';
		if (out.tableId === null) {
			code = out.issues.length > 0 ? out.issues[0].code : 'BLOCKED';
			for (var i = 0; i < blockCodes.length; i++) if (out.issues.some(function(x) { return x.code === blockCodes[i]; })) { code = blockCodes[i]; break; }
		}
		return {result: code, canApply: out.tableId !== null, keepOld: out.tableId === null,
			repair: code === 'EMPTY_DIRECT_FALLBACK' ? 'add_valid_or_change_default' : null};
	}
	function traceStatus(trace) {
		if (!trace || !isObj(trace)) return 'unknown';
		if (trace.action === 'blocked') return 'blocked';
		if (trace.reason === 'WAN6_PENDING') return 'pending';
		if (!trace.entered) return 'not_entered';
		return 'matched';
	}
	function traceResultLabel(trace) {
		if (!trace || !isObj(trace)) return 'unknown';
		if (trace.ext === true) return 'ext_policy';
		if (trace.action === 'blocked') return 'blocked';
		if (!trace.entered) return 'not_entered';
		if (trace.reason === 'NEXT_ACL') return 'next_acl';
		if (trace.reason === 'NO_SERVICE_MATCH') return 'fallback';
		return 'matched';
	}

	function createRoutesAdapter(opts) {
		opts = opts || {};
		var caps = isObj(opts.capabilities) ? opts.capabilities : {};
		function missingCaps() { return ['authenticated', 'sameOrigin', 'queryableResponse'].filter(function(k) { return caps[k] !== true; }); }
		var localTables = Object.create(null);
		if (isObj(opts.tables)) Object.keys(opts.tables).forEach(function(k) { localTables[k] = deepClone(opts.tables[k]); });
		function sendMethod(method, reqOrData, cb) {
			function done(res) { if (typeof cb === 'function') cb(null, res); return res; }
			if (missingCaps().length) return done(faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'preview'));
			var msg = (method === COMPILE_METHOD ? looksLikeData(reqOrData, COMPILE_METHOD) : looksLikeData(reqOrData, TRACE_METHOD))
				? makeRequest(method, reqOrData) : reqOrData;
			var rp = requestFaultPath(method, msg);
			if (rp !== null) return done(faultEnvelope(method, 'INVALID_REQUEST', rp, 'preview'));
			if (typeof opts.send !== 'function') return done(faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'preview'));
			var wire, reply;
			try { wire = JSON.stringify(msg); reply = opts.send(wire, {transport: opts.transport || 'internal', method: method, contentType: 'application/json', prewrite: false, readOnly: true}); }
			catch (e) { return done(faultEnvelope(method, 'TRANSPORT_UNAVAILABLE', 'transport', 'preview')); }
			function handle(val) {
				try {
					var parsed = val;
					if (typeof val === 'string') { if (Txn.hasDuplicateJsonKey(val)) return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'preview'); parsed = JSON.parse(val); }
					return validateResponse(parsed) && parsed.method === method ? parsed : faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'preview');
				} catch (e) { return faultEnvelope(method, 'INVALID_RESPONSE', 'response', 'preview'); }
			}
			if (reply && typeof reply.then === 'function') return reply.then(handle).then(done);
			return done(handle(reply));
		}
		function previewCompileLocal(input, snapOrOptions) {
			var r = computeRoutesCompileDetailed(input, snapOrOptions === undefined ? {snapshots: opts.snapshots} : snapOrOptions);
			if (r.table && r.table.tableId) localTables[r.table.tableId] = deepClone(r.table);
			return r.env;
		}
		function previewCompileDetailed(input, snapOrOptions) {
			var r = computeRoutesCompileDetailed(input, snapOrOptions === undefined ? {snapshots: opts.snapshots} : snapOrOptions);
			if (r.table && r.table.tableId) localTables[r.table.tableId] = deepClone(r.table);
			return r;
		}
		function traceLocal(input, ctx) {
			var tbls = Object.assign({}, localTables, isObj(opts.tables) ? opts.tables : {});
			return computeRoutesTraceEnvelope(input, {tables: tbls, probes: isObj(ctx) && ctx.probes ? ctx.probes : []});
		}
		function traceLocalDetailed(input, ctx) {
			var tbls = Object.assign({}, localTables, isObj(opts.tables) ? opts.tables : {});
			return computeRoutesTraceDetailed(input, {tables: tbls}, ctx);
		}
		return {
			compile: function(r, cb) { return sendMethod(COMPILE_METHOD, r, cb); },
			trace: function(r, cb) { return sendMethod(TRACE_METHOD, r, cb); },
			previewLocal: previewCompileLocal, previewCompileLocal: previewCompileLocal, previewCompileDetailed: previewCompileDetailed,
			traceLocal: traceLocal, traceLocalDetailed: traceLocalDetailed,
		};
	}

	return {
		COMPILE_METHOD: COMPILE_METHOD, TRACE_METHOD: TRACE_METHOD, METHOD: COMPILE_METHOD,
		EPOCH_KEYS: EPOCH_KEYS.slice(), ENVELOPE_KEYS: ENVELOPE_KEYS.slice(), FAULT_KEYS: FAULT_KEYS.slice(),
		COMPILE_DATA_KEYS: COMPILE_DATA_KEYS.slice(), TRACE_DATA_KEYS: TRACE_DATA_KEYS.slice(), DEVICE_KEYS: DEVICE_KEYS.slice(),
		COMPILE_OUT_KEYS: COMPILE_OUT_KEYS.slice(), TRACE_OUT_KEYS: TRACE_OUT_KEYS.slice(),
		makeEpoch: makeEpoch, makeCompileData: makeCompileData, makeTraceData: makeTraceData, makeDevice: makeDevice,
		makeRequest: makeRequest, makeCompileRequest: makeCompileRequest, makeTraceRequest: makeTraceRequest,
		exactKeys: exactKeys, isId: isId, isUint: isUint, canon: canon, hash32: hash32, digest: digest,
		normDom: normDom, domMatch: domMatch, portInSpec: portInSpec, ipInCidr: ipInCidr, validCidr: validCidr,
		validIpv4Host: validIpv4Host, validIpv6: validIpv6, validMac: validMac,
		nodeLookupDecision: nodeLookupDecision, computeNodeLookup: nodeLookupDecision, wan6Transition: wan6Transition, wan6Scenario: wan6Scenario,
		checkCompileRequestData: checkCompileRequestData, checkTraceRequestData: checkTraceRequestData, checkRequestEnvelope: checkRequestEnvelope,
		validateFaultData: validateFaultData, validateCompileOut: validateCompileOut, validateTraceOut: validateTraceOut, validateResponse: validateResponse,
		compileCore: compileCore, traceCore: traceCore,
		computeRoutesCompileModel: computeRoutesCompileModel, computeRoutesCompileDetailed: computeRoutesCompileDetailed, computeRoutesCompileEnvelope: computeRoutesCompileEnvelope,
		computeRoutesTraceModel: computeRoutesTraceModel, computeRoutesTraceDetailed: computeRoutesTraceDetailed, computeRoutesTraceEnvelope: computeRoutesTraceEnvelope,
		computeCompile: computeRoutesCompileEnvelope, computeTrace: computeRoutesTraceEnvelope, computeModel: computeRoutesCompileModel,
		compileResult: compileResult, loadedOk: loadedOk, traceStatus: traceStatus, traceResultLabel: traceResultLabel,
		egressProfile: egressProfile, l3ChainDiagnostics: l3ChainDiagnostics,
		faultEnvelope: faultEnvelope, hasDuplicateJsonKey: function(text) { return Txn.hasDuplicateJsonKey(text); },
		createRoutesAdapter: createRoutesAdapter,
	};
}));
